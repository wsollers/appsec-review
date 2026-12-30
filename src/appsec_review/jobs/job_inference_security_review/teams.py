"""Review-team handler for one intake lane (design "Two-lane intake and review teams", R1, R2, R6).

A lane unit takes its packages in canonical order (rank, then ``package_id``) and launches one
review team per package under the run-wide :class:`ReviewTeamSemaphore`, the deterministic
fair-share allocation, and the attempt's :class:`JobBudget`. A team runs:

1. configured red cells (lane A: ``red_team_analyst`` with the configured prefix of the three
   stack, preconditions and failure-mode lenses; lane B: the ``hunt-panel/1`` (strategy, persona)
   pairs as ``hypothesis_hunter``), each
   returning one admitted ``red-discovery-result/1`` (``review.red_discovery``);
2. package-local normalization of the red proposals (``review.claims``), their evidence references
   and observed taint hops, evidence requests, named gaps, lead accounting and chain seeds, then the
   lane B triage gate or the lane A cap;
3. for every admitted claim, optional ``blue_control`` and ``blue_reachability`` refuters and one blind
   ``independent_verifier`` whose request carries only the claim's identity fields;
4. for the claims ``roles.adjudication_judge.when`` selects (``all``, ``disagreement``, or ``conflict``),
   ``judges_per_claim`` ``adjudication_judge`` cells that see the package and the red and blue positions as sides A
   and B in a deterministic shuffled order (docs/architecture/review-judge-and-poc.md). A judge records a
   ``judge_verdict`` and relations with provenance ``adjudication_judge``. By default
   (``r3_tiebreak_enabled = false``), the judge is strictly advisory: its provenance relations are never counted and
   R5 and R6 do not read its verdict. When ``r3_tiebreak_enabled = true``, the judge exercises bounded R3 conflict
   tie-break authority (``r3-verifier-judge-tiebreak/1``) only on contested predicates where a blind independent
   verifier's own receipted evidence and every admitted judge verdict agree on the winning side.

Every cell runs through ``review.cells.reuse_or_run``; every cited relation is re-resolved through
``review.evidence.resolve_relation``; every failure is a typed gap with exactly one terminal cell
record. Only :class:`IntegrityError`, a fault of this machine and a stop before vetting is paid for
(:class:`VettingStoppedError`) propagate; the step then runs once more, unless the error forbids it. The lane's events are sealed into one ledger shard.
"""
from __future__ import annotations

from collections.abc import Iterator

import copy
from collections import defaultdict, deque
from concurrent.futures import as_completed
from appsec_review.storage.shared import PublicationThreadPoolExecutor as ThreadPoolExecutor
from dataclasses import asdict, dataclass, field, is_dataclass, replace
import importlib
import json
import os
import re
import itertools
from itertools import zip_longest
from pathlib import Path
import threading
import time
from typing import Any, Callable, Collection, Iterable, Mapping, Sequence
from uuid import uuid4

from appsec_review.config.inference_review import InferenceSecurityReviewSettings, ModelProfileSettings, TeamPackageBudget
from appsec_review.config.limits import ALL, AUTO, CountOrAuto
from appsec_review.guidance import compose_bundle, hunt_panel, pin_bundle, render_prompt, route_persona, route_stack
from appsec_review.guidance.compose import load_registry
from appsec_review.guidance.skills import select_querying_attachment
from appsec_review.guidance.cards import populated_review_tools, review_population, review_query_sources
from appsec_review.guidance.routing import unit_sources
from appsec_review.guidance.routing import rank_personas
from appsec_review.jobs.job_security_tagging.taxonomy import FACET_NAMESPACES
from appsec_review.inference import ModelRequest, ModelResult, ReviewModelRequest
from appsec_review.inference.execution import CallContext
from appsec_review.inference.refusal_fallback import resolve_refusal_fallback_models
from appsec_review.inference.recording import MODE_ENVIRONMENT
from appsec_review.inference.usage import Usage
from appsec_review.machine_faults import raise_machine_fault, shows_machine_fault
from appsec_review.retrieval.core import RetrievalGap, RetrievalIntegrityError, retrieval_caller
from appsec_review.retrieval.index import INDEX_NAMES
from appsec_review.retrieval.model import EntityKind
from appsec_review.retrieval.observations import SEVERITY_ORDER

BINARY_INDEX = "binary"
BUILD_SECURITY_INDEX = "build_security"
PEELF_ENTITY_PREFIXES = (f"asr:{EntityKind.BINARY_FUNCTION.value}:",)
BINARY_ENTITY_PREFIXES = tuple(f"asr:{kind.value}:" for kind in (
    EntityKind.BINARY_FUNCTION, EntityKind.BINARY_CALL_SITE, EntityKind.BINARY_IMPORT, EntityKind.BINARY_STRING))
from appsec_review.inference.response_remediation import resolve_response_remediation_attempts
from appsec_review.review.budget import JobBudget
from appsec_review.review.adjudication import adjudicate
from appsec_review.review.capability import (
    EXPAND_TOOL,
    NAVIGATION_TOOLS,
    READ_SOURCE_TOOL,
    IN_PROCESS_TOOLS,
    SCANNER_BLIND_FORBIDDEN_INDEXES,
    SCANNER_BLIND_FORBIDDEN_TOOLS,
    TOOL_OBSERVATION_PREFIX,
    CellCapability,
    share_entity_sets,
    with_entities,
)
from appsec_review.review.cells import (
    DEFAULT_MAX_WINDOW_LINES,
    MAX_REQUESTS_PER_TURN,
    MIN_REQUESTS_PER_TURN,
    CellBudgetExceeded,
    CellNotLaunched,
    CellOutcome,
    CellSpec,
    cell_fingerprint,
    reuse_or_run,
)
from appsec_review.review.result_cache import Memo
from appsec_review.review.claim_gate import gate_claims
from appsec_review.review.claims import merge_preconditions, normalize_claim
from appsec_review.review.compact import Expander, expand_blue, expand_judge, expand_red, expand_verifier
from appsec_review.review.fact_summary import summarize_fact
from appsec_review.review.evidence import bound_check, resolve_relation, resolve_warranted_relation, satisfies
from appsec_review.review.evidence_obligations import (
    BudgetDisposition,
    EvidenceObligation,
    FollowupPackageInput,
    LANE_OBLIGATIONS_SCHEMA,
    OBLIGATION_POLICY_VERSION,
    ObligationReasonCode,
    ObligationState,
    coalesce_obligations,
    ledger_closure_for_obligation,
    obligation_json,
    pending_followup_requests,
    reconcile_obligations,
    select_packages_for_followup_round,
    semantic_round_fingerprint,
    submission_from_request,
)
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.independence import (
    BLINDNESS_FAILURE_REASONS,
    VERIFIER_REQUEST_CHECK_NAME,
    ActorRecord,
    blindness_receipt_passed,
    is_valid_sha256_hex,
    is_valid_verifier_request_check,
    model_distinct,
    provider_distinct,
    verify_independence,
)

JUDGE_REQUEST_CHECK_NAME = "judge-request-check"
"""Stem of the file that keeps the check of one judge attempt's request beside its receipt."""


def _verifier_row_blindness_ok(row: Mapping[str, Any]) -> bool:
    if not isinstance(row, Mapping):
        return False
    if "audit" in row:
        return blindness_receipt_passed(row["audit"])
    return row.get("independent") is True


def _verifier_row_independent_ok(row: Mapping[str, Any]) -> bool:
    return isinstance(row, Mapping) and (row.get("independent") is True) and _verifier_row_blindness_ok(row)


def _is_valid_judge_request_check(
    check: object,
    *,
    cell_id: str,
    attempt: int,
    markers_sha256: str,
) -> bool:
    if not isinstance(check, Mapping):
        return False
    expected = {
        "schema",
        "cell_id",
        "attempt",
        "markers_sha256",
        "request_sha256s",
        "contains_forbidden_marker",
        "leaked",
    }
    if set(check) != expected:
        return False
    if check["schema"] != "appsec-review/judge-request-check/1":
        return False
    if check["cell_id"] != cell_id:
        return False
    if type(check["attempt"]) is not int or check["attempt"] != attempt:
        return False
    if check["markers_sha256"] != markers_sha256:
        return False
    if type(check["contains_forbidden_marker"]) is not bool:
        return False
    req_shas = check["request_sha256s"]
    if not isinstance(req_shas, list) or not req_shas or not all(is_valid_sha256_hex(x) for x in req_shas):
        return False
    leaked = check["leaked"]
    if not isinstance(leaked, list) or not all(isinstance(x, str) and x for x in leaked):
        return False
    return True
from appsec_review.review.lane_accounting import lane_accounting
from appsec_review.review.judge import (
    JUDGE_PERSONA, JUDGE_TASK, PROVENANCE, blue_side, present, red_affirms, red_side, selected,
    side_assignment,
)
from appsec_review.review.ledger import (
    EvidenceRequestOutcome,
    LedgerWriter,
    cell_from_json,
    cell_json,
    claim_from_json,
    claim_json,
    gap_from_json,
    gap_json,
    judge_verdict_json,
    relation_from_json,
    relation_json,
)
from appsec_review.review import hunter_activity
from appsec_review.review.lead_first_check import VettingStoppedError
from appsec_review.review.lead_triage import menu_effective_severity
from appsec_review.graph.contract import (
    ADMISSIBILITY_RULE as GRAPH_FACT_ADMISSIBILITY_RULE,
    GRAPH_FACT_SCHEMA,
    ineligibility_reasons as graph_ineligibility_reasons,
)
from appsec_review.review import admission as predicate_admission
from appsec_review.review.models import (
    SECURITY_PREDICATE_CWE_ROLLUP, Admissibility, BlueTask, CellRecord, CellStatus, Claim, ClaimState,
    EvidenceRelation, Gap, GapClass, HuntStrategy, IntegrityError, JudgePredicateVerdict, JudgeVerdict,
    JudgeVerdictValue, Lane, Predicate, RelationKind, Role, SecurityPredicate, make_gap,
)
from appsec_review.review.numeric_reasoning import is_numeric_weakness
from appsec_review.review.obligations import ADMISSIBILITY_RULES_VERSION, required_predicates_for
from appsec_review.review.package_view import (
    PackageView,
    ViewLimits,
    audit_scanner_blind_leakage,
    build_view,
)
from appsec_review.review import red_discovery
from appsec_review.review.red_discovery import RED_ROLES, Citation, RedInvocation
import heapq
from appsec_review.review.packages import (
    DEFAULT_SCA_PERSONA,
    SCA_TIER_LIBRARY_LINKED,
    SCA_TIER_SYMBOL_REACHABLE,
    resolve_sca_review_lens,
)
from appsec_review.review.request_store import RequestStore
from appsec_review.review.streaming_pipeline import (
    AtomicMaildirSpool,
    ClaimedSpoolTicket,
    CooperatingStagePipeline,
    PipelineHandle,
    ReanalysisTicket,
    ReanalysisTriggerReason,
    SpoolTicketRef,
    StageTransitionEvent,
    _StageWorkEnvelope,
    compute_claim_evidence_digest,
    evaluate_reanalysis_eligibility,
    sanitize_reanalysis_questions,
)
from contextlib import contextmanager, nullcontext, suppress
from appsec_review.review.teams import (
    MAX_TEAMS,
    TEAM_DIRECTORY,
    FairShareScheduler,
    QueuedPackage,
    ReviewTeamSemaphore,
    TeamSlot,
    TeamUnavailable,
)
from appsec_review.review.asked_source import Lines, lines_shown, next_source, reads_of, texts_of, together
from appsec_review.review.source_reads import source_reads
from appsec_review.review.verifier_context import HANDED_SOURCE, VerifierContext, claim_context
from appsec_review.review.verifier_models import (
    VerifierSlot, models_beside, panel_slots, stand_in_allowed, stand_ins_for,
)
from appsec_review.review.verifier_pair import (
    VerifierPanel, cell_answer, every_verifier_answered, record_answer,
)
from appsec_review.review.warrants import (
    PredicateWarrant,
    WARRANT_RULE_VERSION,
    WarrantScope,
    warrant_from_json,
    warrant_json,
)
from appsec_review.runtime.capacity import CapacityExecutor, model_slots
from appsec_review.stall import work_finished
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from appsec_review.storage.lock import FileLock, LockUnavailable

from .schemas import SchemaSet
from .evidence_fulfillment import (
    MAX_COVERAGE_GAPS_SUMMARY_BYTES,
    attach_querying_skill_to_bundle,
    fulfill_evidence_requests,
    summarize_coverage_gaps_bounded,
)

LANE_SCHEMA = "appsec-review/inference-review-lane/1"
LANE_COMPLETED_SCHEMA = "appsec-review/inference-review-lane-completed/1"
SETTLED_CLAIM_SPOOL_SCHEMA = "appsec-review/settled-lane-claim/1"
MAX_CROSS_LANE_REVIEW_TEAMS = 8
MAX_DUAL_LANE_BASE_TEAMS = 4
REDUCED_CONCURRENCY_MAX_TEAMS = 2
MAX_FULFILLED_EVIDENCE_BYTES = 256 * 1024
MAX_ROUTED_VIEW_BYTES = 256 * 1024


def _reduced_concurrency_enabled() -> bool:
    return os.environ.get("APPSEC_REVIEW_REDUCED_CONCURRENCY", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def boosted_review_teams(review_teams: int) -> int:
    """Dynamic team ceiling once the sibling lane finishes: ``min(2 * review_teams, 8)``
    (or ``min(2 * review_teams, 2)`` when ``APPSEC_REVIEW_REDUCED_CONCURRENCY=1``)."""
    base = max(1, int(review_teams))
    if _reduced_concurrency_enabled():
        return min(2 * base, REDUCED_CONCURRENCY_MAX_TEAMS)
    return min(2 * base, MAX_CROSS_LANE_REVIEW_TEAMS)


def lane_completed_marker_path(attempt_root: Path, lane: Lane | str) -> Path:
    """Path to the atomic sibling-completion marker inside ``attempt_root``."""
    return Path(attempt_root) / f"lane_{Lane(lane).value}_completed.json"


def write_lane_completed_marker(
    attempt_root: Path, lane: Lane | str, *, status: str = "COMPLETED"
) -> Path:
    """Atomically publish ``<attempt_root>/lane_<lane>_completed.json`` via ``.tmp-<uuid> -> os.replace``."""
    selected = Lane(lane)
    target = lane_completed_marker_path(attempt_root, selected)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.parent / f".{target.name}.tmp-{uuid4().hex}"
    payload = canonical_json({
        "schema": LANE_COMPLETED_SCHEMA,
        "lane": selected.value,
        "status": status,
    })
    try:
        with tmp.open("wb") as stream:
            stream.write(payload)
            stream.flush()
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
    return target


def is_lane_completed_on_disk(attempt_root: Path | None, lane: Lane | str) -> bool:
    """Return True when a valid JSON object completion marker exists on disk for ``lane``."""
    if attempt_root is None:
        return False
    marker = lane_completed_marker_path(attempt_root, lane)
    if not marker.is_file():
        return False
    try:
        doc = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(doc, Mapping)


class CrossLaneTeamSemaphore(ReviewTeamSemaphore):
    """Run-wide kernel file-lock semaphore that partitions active lanes across ``0 .. boosted_slots - 1``.

    While both ``lead`` and ``hunt`` are active, ``lead`` acquires from ``0 .. base_slots - 1`` and
    ``hunt`` acquires from ``boosted_slots - 1`` down to ``boosted_slots - base_slots`` (up to ``4 + 4 = 8``
    disjoint slots by default, or ``1 + 1 = 2`` under ``APPSEC_REVIEW_REDUCED_CONCURRENCY=1``) so both lanes
    utilize the ``0 .. boosted_slots - 1`` pool without leaving upper slots idle. Once the sibling
    lane finishes — observed either via a shared in-process ``threading.Event`` or via
    ``<attempt_root>/lane_<sibling>_completed.json`` in Dagster multiprocess — ``candidate_slots(lane)``
    opens the full ``0 .. boosted_slots - 1`` range (``min(2 * review_teams, 8)``, or ``2`` under
    ``APPSEC_REVIEW_REDUCED_CONCURRENCY=1``) without altering ``ctx.settings.teams.review_teams``,
    package routing, or ``cell_fingerprint``.
    """

    def __init__(
        self,
        root: Path,
        slots: int,
        *,
        attempt_root: Path | None = None,
        lane_events: Mapping[Lane, threading.Event] | None = None,
        boosted_slots: int | None = None,
        wait_seconds: float = 3600.0,
        poll_seconds: float = 0.05,
    ) -> None:
        super().__init__(root, slots, wait_seconds=wait_seconds, poll_seconds=poll_seconds)
        if isinstance(boosted_slots, bool):
            raise ValueError(f"boosted review team slots must be an integer between 1 and {MAX_TEAMS}")
        unreduced_boosted = (
            min(2 * max(1, int(slots)), MAX_CROSS_LANE_REVIEW_TEAMS)
            if boosted_slots is None
            else int(boosted_slots)
        )
        raw_boosted = boosted_review_teams(slots) if boosted_slots is None else int(boosted_slots)
        if type(raw_boosted) is not int or not 1 <= raw_boosted <= MAX_TEAMS:
            raise ValueError(f"boosted review team slots must be an integer between 1 and {MAX_TEAMS}")
        self._explicit_boosted_slots = boosted_slots is not None
        self._reduced = _reduced_concurrency_enabled()
        self._full_boosted_slots = max(1, min(unreduced_boosted, MAX_TEAMS))
        if self._reduced:
            self.boosted_slots = min(raw_boosted, REDUCED_CONCURRENCY_MAX_TEAMS)
            self.base_slots = (
                1 if (slots > 1 and self.boosted_slots >= 2) else min(slots, self.boosted_slots)
            )
        else:
            self.base_slots = min(slots, MAX_DUAL_LANE_BASE_TEAMS)
            self.boosted_slots = raw_boosted
        if not self.base_slots <= self.boosted_slots <= MAX_TEAMS:
            raise ValueError(
                f"boosted review team slots must be an integer between {self.base_slots} and {MAX_TEAMS}"
            )
        self.attempt_root = Path(attempt_root) if attempt_root is not None else None
        self._events: dict[Lane, threading.Event] = {
            Lane.LEAD: (
                lane_events[Lane.LEAD]
                if lane_events is not None and Lane.LEAD in lane_events
                else threading.Event()
            ),
            Lane.HUNT: (
                lane_events[Lane.HUNT]
                if lane_events is not None and Lane.HUNT in lane_events
                else threading.Event()
            ),
        }
        self._latched_completed: dict[Lane, bool] = {Lane.LEAD: False, Lane.HUNT: False}
        self._listeners_lock = threading.Lock()
        self._listeners: list[Callable[[], None]] = []

    @classmethod
    def for_run(
        cls,
        run_root: Path,
        slots: int,
        *,
        attempt_root: Path | None = None,
        lane_events: Mapping[Lane, threading.Event] | None = None,
        boosted_slots: int | None = None,
        **kwargs: float,
    ) -> "CrossLaneTeamSemaphore":
        return cls(
            Path(run_root) / TEAM_DIRECTORY,
            slots,
            attempt_root=attempt_root,
            lane_events=lane_events,
            boosted_slots=boosted_slots,
            **kwargs,
        )

    @staticmethod
    def sibling_lane(lane: Lane | str) -> Lane:
        return Lane.HUNT if Lane(lane) is Lane.LEAD else Lane.LEAD

    def sibling_event(self, lane: Lane | str) -> threading.Event:
        return self._events[self.sibling_lane(lane)]

    def add_listener(self, callback: Callable[[], None]) -> None:
        with self._listeners_lock:
            self._listeners.append(callback)

    def _notify_listeners(self) -> None:
        with self._listeners_lock:
            callbacks = list(self._listeners)
        for cb in callbacks:
            cb()

    def is_lane_completed(self, lane: Lane | str) -> bool:
        # Callers ask this while holding their own lock, so it never runs the listeners: two callers that
        # both see the marker first would each wait for the other's lock. Every waiter polls anyway.
        selected = Lane(lane)
        if self._latched_completed[selected]:
            return True
        if self._events[selected].is_set():
            self._latched_completed[selected] = True
            return True
        if is_lane_completed_on_disk(self.attempt_root, selected):
            self._latched_completed[selected] = True
            self._events[selected].set()
            return True
        return False

    def is_sibling_completed(self, lane: Lane | str) -> bool:
        return self.is_lane_completed(self.sibling_lane(lane))

    def effective_slots(self, lane: Lane | str) -> int:
        return self.boosted_slots if self.is_sibling_completed(lane) else self.base_slots

    def candidate_slots(self, lane: Lane | str) -> tuple[int, ...]:
        selected = Lane(lane)
        if self.is_sibling_completed(selected):
            return tuple(range(self.boosted_slots))
        if selected is Lane.LEAD:
            return tuple(range(self.base_slots))
        return tuple(range(self.boosted_slots - 1, self.boosted_slots - self.base_slots - 1, -1))

    def lock_slots(self, lane: Lane | str) -> tuple[int, ...]:
        """Physical lock-file slot indices for ``lane``.

        Under ``APPSEC_REVIEW_REDUCED_CONCURRENCY=1``, ``hunt`` locks from the top of the unreduced
        cross-lane ceiling (e.g. ``team-07`` / ``team-07..06``) so a reduced-concurrency ``hunt_review``
        retry never collides with an active normal-concurrency ``lead_review`` holding ``team-00..03``.
        """
        selected = Lane(lane)
        if not self._reduced:
            return self.candidate_slots(selected)
        limit = self.boosted_slots if self.is_sibling_completed(selected) else self.base_slots
        if selected is Lane.LEAD:
            return tuple(range(limit))
        top = max(limit, self._full_boosted_slots)
        return tuple(range(top - 1, top - limit - 1, -1))

    def mark_lane_completed(
        self,
        lane: Lane | str,
        *,
        status: str = "COMPLETED",
        write_marker: bool = True,
    ) -> Path | None:
        selected = Lane(lane)
        marker: Path | None = None
        if write_marker and self.attempt_root is not None:
            marker = write_lane_completed_marker(self.attempt_root, selected, status=status)
        self._latched_completed[selected] = True
        self._events[selected].set()
        self._notify_listeners()
        return marker

    def _try_any_for(self, lane: Lane) -> tuple[int, FileLock] | None:
        for slot in self.lock_slots(lane):
            lock = FileLock(self.slot_path(slot))
            try:
                lock.__enter__()
            except LockUnavailable:
                continue
            return slot, lock
        return None

    @contextmanager
    def acquire(self, lane: Lane | str, *, wait_seconds: float | None = None) -> Iterator[TeamSlot]:
        selected_lane = Lane(lane)
        other_event = self.sibling_event(selected_lane)
        deadline = time.monotonic() + (self.wait_seconds if wait_seconds is None else wait_seconds)
        while (acquired := self._try_any_for(selected_lane)) is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TeamUnavailable(f"no review team became free within the wait bound: {self.root}")
            wait_step = min(self.poll_seconds, remaining)
            if not other_event.is_set():
                other_event.wait(timeout=wait_step)
            else:
                time.sleep(wait_step)
        slot, lock = acquired
        try:
            yield TeamSlot(selected_lane, slot, self.slot_path(slot))
        finally:
            lock.__exit__(None, None, None)


class OpenTeamSemaphore(CrossLaneTeamSemaphore):
    """``review_teams = "auto"``: a team never waits here, the shared dispatcher decides about each model call.

    Lane completion markers, events and listeners work as with a fixed number of teams.
    """

    def __init__(self, root: Path, **kwargs: Any) -> None:
        super().__init__(root, 1, **kwargs)
        self._team_numbers = itertools.count()

    @contextmanager
    def acquire(self, lane: Lane | str, *, wait_seconds: float | None = None) -> Iterator[TeamSlot]:
        number = next(self._team_numbers)
        yield TeamSlot(Lane(lane), number, self.slot_path(number))


def team_semaphore_for_run(
    run_root: Path,
    review_teams: CountOrAuto,
    *,
    attempt_root: Path | None = None,
    lane_events: Mapping[Lane, threading.Event] | None = None,
) -> CrossLaneTeamSemaphore:
    """The team gate of one run: open for ``"auto"``, otherwise one lock file for each team."""
    if review_teams == AUTO:
        return OpenTeamSemaphore(Path(run_root) / TEAM_DIRECTORY, attempt_root=attempt_root, lane_events=lane_events)
    return CrossLaneTeamSemaphore.for_run(
        Path(run_root), review_teams, attempt_root=attempt_root, lane_events=lane_events)


VALIDATOR_VERSION = "inference-review-results/4"
CHAIN_SEEDS_SCHEMA = "appsec-review/red-chain-seeds/1"
POC_BASIS_SCHEMA = "appsec-review/red-poc-basis/1"
WARRANTS_SCHEMA = "appsec-review/lane-predicate-warrants/1"
RESULT_SCHEMAS = {Role.RED_TEAM_ANALYST: red_discovery.SCHEMA_NAME, Role.HYPOTHESIS_HUNTER: red_discovery.SCHEMA_NAME,
                  Role.BLUE_TEAM_REFUTER: "blue-result", Role.INDEPENDENT_VERIFIER: "verifier-result",
                  Role.ADJUDICATION_JUDGE: "judge-result"}
# The schema a model is told to answer in is the compact one (review-protocol/2); the application expands it
# into RESULT_SCHEMAS[role] (``review.compact``) before any validator runs.
OUTPUT_SCHEMAS = {red_discovery.SCHEMA_NAME: "appsec-review/red-compact/1",
                  "blue-result": "appsec-review/blue-compact/1",
                  "verifier-result": "appsec-review/verifier-compact/1",
                  "judge-result": "appsec-review/judge-result-compact/1"}
LEAD_LENSES = ("lead_red_stack", "lead_red_preconditions", "lead_red_failure_modes")
VERIFIER_TASK = "blind_verifier"
# Relation kinds each role may author (the registry ``outputs`` of each role; red evidence travels
# with its proposed claim). Anything else is a schema error and never reaches the ledger.
ROLE_RELATION_KINDS = {
    Role.RED_TEAM_ANALYST: frozenset({RelationKind.SUPPORTS, RelationKind.QUALIFIES}),
    Role.HYPOTHESIS_HUNTER: frozenset({RelationKind.SUPPORTS, RelationKind.QUALIFIES}),
    Role.BLUE_TEAM_REFUTER: frozenset({RelationKind.CONTRADICTS, RelationKind.QUALIFIES}),
    Role.INDEPENDENT_VERIFIER: frozenset({RelationKind.SUPPORTS, RelationKind.CONTRADICTS, RelationKind.QUALIFIES}),
    # A judge's relations are derived from its verdict (supports / contradicts, qualifies when not direct); they carry
    # provenance and are never counted by R5.
    Role.ADJUDICATION_JUDGE: frozenset({RelationKind.SUPPORTS, RelationKind.CONTRADICTS, RelationKind.QUALIFIES}),
}
GRAPH_FACT_KINDS = frozenset({"sink_site", "range_fact", "guard_fact", "call_site", "entry_point", "dataflow_path",
                              "flow_summary", "symbol"})
MIN_MARKER_CHARACTERS = 16
# Both ids are built from receipts, which differ in every attempt. A seed keeps them as a record, but no request
# may hold them: a restarted run could not find its recorded answers again.
_SEED_LEDGER_IDS = frozenset({"evidence_relations", "adjudication_id"})
MAX_RESULT_BYTES: int | None = None


def _has_configured_binary_index(indexes: Any) -> bool:
    if not isinstance(indexes, (Mapping, set, frozenset, list, tuple)) or BINARY_INDEX not in indexes:
        return False
    if isinstance(indexes, Mapping):
        shards = indexes.get(BINARY_INDEX)
        if (
            isinstance(shards, (tuple, list))
            and shards
            and all(
                isinstance(s, Mapping)
                and isinstance(s.get("producer"), Mapping)
                and s["producer"].get("coverage_only") is True
                and not s["producer"].get("binary_id")
                for s in shards
            )
        ):
            return False
    return True


def has_peelf_dissection_evidence(core: Any) -> bool:
    """Return True iff ``core`` exposes ``build_security`` with at least one ``binary_function`` entity."""
    indexes = getattr(core, "indexes", None)
    if (
        core is None
        or not isinstance(indexes, (Mapping, set, frozenset, list, tuple))
        or BUILD_SECURITY_INDEX not in indexes
        or not hasattr(core, "find")
    ):
        return False
    with retrieval_caller(
        job_id="job_inference_security_review",
        caller_kind="admission_population",
        if_unset=True,
    ):
        try:
            response = core.find(
                kind=EntityKind.BINARY_FUNCTION.value,
                indexes=(BUILD_SECURITY_INDEX,),
                limit=1,
            )
        except RetrievalIntegrityError as exc:
            raise IntegrityError("accepted shard failed verification during dissection lookup") from exc
        except TypeError:
            try:
                response = core.find(kind=EntityKind.BINARY_FUNCTION.value, limit=1)
            except RetrievalIntegrityError as exc:
                raise IntegrityError("accepted shard failed verification during dissection lookup") from exc
            except Exception as exc:
                raise_machine_fault(exc)
                return False
            results = response.get("results") if isinstance(response, Mapping) else ()
            return any(
                isinstance(item, Mapping)
                and item.get("index") in (None, BUILD_SECURITY_INDEX)
                and item.get("kind") in (None, EntityKind.BINARY_FUNCTION.value)
                for item in (results or ())
            )
        except Exception as exc:
            raise_machine_fault(exc)
            return False
    results = response.get("results") if isinstance(response, Mapping) else ()
    return bool(results)


def has_binary_or_dissection_evidence(core: Any) -> bool:
    """Return True when ``core`` holds third-party ``binary`` shards or ``peelf_dissection`` ``binary_function`` rows."""
    if core is None:
        return False
    if _has_configured_binary_index(getattr(core, "indexes", None)):
        return True
    return has_peelf_dissection_evidence(core)


def _ctx_has_peelf_dissection(ctx: Any) -> bool:
    cached = getattr(ctx, "_peelf_dissection_present", None)
    if isinstance(cached, bool):
        return cached
    lock = getattr(ctx, "_lock", None)
    if lock is not None:
        with lock:
            cached = getattr(ctx, "_peelf_dissection_present", None)
            if isinstance(cached, bool):
                return cached
    present = has_peelf_dissection_evidence(getattr(ctx, "core", None))
    if lock is not None:
        with lock:
            try:
                ctx._peelf_dissection_present = present
            except AttributeError:
                pass
    else:
        try:
            ctx._peelf_dissection_present = present
        except AttributeError:
            pass
    return present


def _ctx_has_binary_or_dissection(ctx: Any) -> bool:
    cached = getattr(ctx, "_binary_or_dissection_present", None)
    if isinstance(cached, bool):
        return cached
    core = getattr(ctx, "core", None)
    present = (
        _has_configured_binary_index(getattr(core, "indexes", None))
        or _ctx_has_peelf_dissection(ctx)
    )
    lock = getattr(ctx, "_lock", None)
    if lock is not None:
        with lock:
            try:
                ctx._binary_or_dissection_present = present
            except AttributeError:
                pass
    else:
        try:
            ctx._binary_or_dissection_present = present
        except AttributeError:
            pass
    return present


# ------------------------------------------------------------------------------------------------
# Context and package records


@dataclass(frozen=True, slots=True)
class PackageWork:
    package_id: str
    lane: Lane
    sha256: str
    document: Mapping[str, Any]
    rank: tuple[int, str]
    basis: str                          # dependency fingerprint used as the cell reuse basis
    entities: tuple[str, ...]           # capability entity scope (guidance/evaluator files removed)
    unit_key: str | None
    round_index: int = 0
    known_claims: tuple[Mapping[str, Any], ...] = ()
    prior_claim_ids: tuple[str, ...] = ()
    pending_requests: tuple[Mapping[str, Any], ...] = ()
    fulfilled_evidence: tuple[Mapping[str, Any], ...] = ()



@dataclass(frozen=True, slots=True)
class _PopulationKey:
    run_id: str | None
    manifest_sha256: str | None
    read_view_sha256: str | None
    indexes: tuple[str, ...]

    @classmethod
    def from_binding(cls, binding: Any, indexes: Sequence[str]) -> _PopulationKey:
        return cls(getattr(binding, "run_id", None), getattr(binding, "manifest_sha256", None),
                   getattr(binding, "read_view_sha256", None), tuple(sorted(set(indexes))))


def _joined_gaps(kept: tuple[str, ...], found: tuple[str, ...]) -> tuple[str, ...]:
    """``found`` after ``kept``, without what an earlier build of the same view already reported."""
    return (*kept, *(text for text in found if text not in kept))


@dataclass
class ReviewContext:
    run_root: Path
    run_id: str
    repository_root: Path
    settings: InferenceSecurityReviewSettings
    core: Any
    infer: Callable[..., ModelResult]
    receipts_root: Path
    budget: JobBudget
    semaphore: ReviewTeamSemaphore
    vocabulary: Any
    crosswalk: Any
    covers: Mapping[str, Sequence[str]]
    role_tools: Mapping[str, tuple[str, ...]]
    schemas: SchemaSet
    accepted_cwe_ids: frozenset[str]
    rule_predicates: Mapping[str, tuple[Predicate, ...]]
    source_languages: Mapping[str, str]
    build_unit_languages: Mapping[str, tuple[str, ...]]
    index_names: tuple[str, ...]
    available_sources: tuple[str, ...]
    max_page_size: int = 20
    max_depth: int = 4
    attempt_id: str = "-"
    allow_new_calls: bool = True
    # The run's blue-cell result memo (``review.result_cache``); ``None`` when disabled.
    result_cache: Any = None
    # Lane A's accepted (R5/R6) seeds, supplied to lane B so hunters do not re-propose lead claims
    # and can hunt variants of confirmed ones; ``None`` when no other lane's results were supplied.
    cross_lane_seeds: tuple[Mapping[str, Any], ...] | None = None
    admitted_scope_entities: Sequence[str] | frozenset[str] | None = None
    # Rates a package's claims and checks them for reachability before vetting; ``None`` when nothing is filtered.
    issue_gate: Any = None
    # Accepted native link facts for derived chain continuity (``chains._native_facts``): injected, or
    # loaded once from the run when ``attack_chains.derived_continuity`` names ``same_native_executable``.
    native_continuity: Any = None
    _native_continuity_loaded: bool = False
    attempt_root: Path | None = None
    response_remediation_attempts: int | None = None
    _red_pool: Any = field(default=None, repr=False, compare=False)
    _review_pool: Any = field(default=None, repr=False, compare=False)
    _judge_pool: Any = field(default=None, repr=False, compare=False)
    _bundles: dict[str, dict[str, Any]] = field(default_factory=dict)
    _populations: dict[_PopulationKey, dict[str, Any]] = field(default_factory=dict)
    _population_lock: threading.Lock = field(default_factory=threading.Lock)
    _abort_event: threading.Event = field(default_factory=threading.Event, repr=False, compare=False)
    _symbols: dict[str, str | None] = field(default_factory=dict)
    _path_symbols: dict[str, tuple[tuple[int, int | None, str], ...]] = field(default_factory=dict)
    _pinned: set[str] = field(default_factory=set)
    _views: dict[str, PackageView] = field(default_factory=dict)
    # Per package: the failed evidence lookups of a view that is no longer kept, and each entity list its cells share.
    _released_gaps: dict[str, tuple[str, ...]] = field(default_factory=dict, repr=False, compare=False)
    _entity_sets: dict[str, dict[tuple[str, ...], tuple[str, ...]]] = field(
        default_factory=dict, repr=False, compare=False)
    # Holds the requests of finished verifier and judge cells for the blindness checks.
    _request_store: RequestStore | None = field(default=None, repr=False, compare=False)
    _resolves: dict[str, bool] = field(default_factory=dict)
    _names: dict[str, str | None] = field(default_factory=dict)
    _locations: dict[str, Mapping[str, Any] | None] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _peelf_dissection_present: bool | None = None
    _binary_or_dissection_present: bool | None = None
    _attempted_package_ids: set[str] = field(default_factory=set)
    _had_prior_receipts: bool | None = None
    _last_stage_transitions: tuple[StageTransitionEvent, ...] = field(
        default_factory=tuple, repr=False, compare=False
    )
    _last_spool_root: Path | None = field(default=None, repr=False, compare=False)
    _on_transition: Callable[[StageTransitionEvent], None] | None = field(
        default=None, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        if self._had_prior_receipts is None:
            self._had_prior_receipts = _dir_has_cell_receipts(self.receipts_root)
        if self._request_store is None or self._request_store.directory != self.receipts_root:
            self._request_store = RequestStore(self.receipts_root)

    def profile(
        self,
        role: Role,
        *,
        lane: Lane | None = None,
        origin_red_actors: Sequence[ActorRecord] | None = None,
    ) -> ModelProfileSettings:
        if role is Role.INDEPENDENT_VERIFIER:
            selected, _, _ = resolve_verifier_profile_for_distinct(
                self.settings,
                origin_red_actors=origin_red_actors,
                lane=lane,
            )
            return selected
        return self.settings.profile_for(role)

    def _population(self, indexes: Sequence[str]) -> dict[str, Any]:
        core = getattr(self, "core", None)
        cache = getattr(self, "_populations", None)
        if core is None or cache is None:
            return review_population(core, indexes, job_id="job_inference_security_review")
        key = _PopulationKey.from_binding(core, indexes)
        with self._population_lock:
            cached = cache.get(key)
        if cached is None:
            measured = review_population(core, key.indexes, job_id="job_inference_security_review",
                                         index_families=key.read_view_sha256 is not None)
            with self._population_lock:
                cached = cache.setdefault(key, measured)
        # Per-index directory rows do not change grant selection, bundle inputs or receipt totals.
        return copy.deepcopy({name: row for name, row in cached.items() if not name.startswith("index/")})

    def reported_issue_population(self, core: Any, capability: CellCapability) -> dict[str, Any]:
        """Only published population metadata is shared; no cell evidence or seed receipts."""
        key = _PopulationKey.from_binding(capability, capability.indexes)
        if (self.run_id != capability.run_id or capability.read_view_sha256 is None
                or key != _PopulationKey.from_binding(core, capability.indexes)):
            raise IntegrityError("reviewer population differs from the accepted run, manifest or read view")
        with self._population_lock:
            cached = self._populations.get(key)
        if cached is None:
            raise IntegrityError("no grant population for the reviewer's exact admitted indexes and view")
        return copy.deepcopy(cached)

    def cell_population(self, core: Any, capability: CellCapability) -> dict[str, Any]:
        """Cached non-directory dataset population for the cell's exact admitted indexes."""
        if (self.run_id != capability.run_id
                or getattr(core, "run_id", None) != capability.run_id
                or getattr(core, "manifest_sha256", None) != capability.manifest_sha256
                or getattr(self.core, "manifest_sha256", None) != capability.manifest_sha256
                or (capability.read_view_sha256 is not None
                    and getattr(core, "read_view_sha256", None) != capability.read_view_sha256)):
            raise IntegrityError("cell population differs from the accepted run or manifest")
        if core is not self.core:
            return review_population(core, capability.indexes, job_id="job_inference_security_review",
                                     index_families=False)
        return self._population(capability.indexes)

    def review_grant(self, role: Role, indexes: Sequence[str], *, expand: bool = False):
        population = self._population(indexes)
        candidates = set(self.role_tools.get(role.value, ())) & IN_PROCESS_TOOLS
        if expand:
            candidates.add(EXPAND_TOOL)
        if role is Role.INDEPENDENT_VERIFIER:
            candidates.add(READ_SOURCE_TOOL)
        tools = populated_review_tools(sorted(candidates), indexes, population)
        return candidates, tools, population

    def bundle(self, *, role: Role, persona: str, stack: str, task: str, lane: Lane,
               capability: CellCapability, population: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """Compose (once) and pin a hash-pinned guidance bundle; conflicting guidance raises."""
        # Navigation tools are the application's, not the registry's: the role allowlist and the receipt omit them.
        receipt = {"granted_tools": [name for name in capability.tools if name not in NAVIGATION_TOOLS],
                   "max_queries": capability.max_queries,
                   "max_turns": capability.max_turns, "page_size": capability.page_size}
        if population is None:
            population = ReviewContext._population(self, capability.indexes)
        binary = (
            (BINARY_INDEX in capability.indexes and population.get("binary", {}).get("known_row_count", 0) > 0)
            or (
                BUILD_SECURITY_INDEX in capability.indexes
                and _ctx_has_peelf_dissection(self)
                and _ctx_has_binary_or_dissection(self)
            )
        )
        query_sources = review_query_sources(capability.tools, population)
        receipt["query_sources"] = list(query_sources)
        selected = (select_querying_attachment(load_registry(self.repository_root), role.value, query_sources)
                    if query_sources and capability.max_queries > 0 else {})
        receipt["query_procedures"] = selected
        key = sha256_hex({"role": role.value, "persona": persona, "stack": stack, "task": task,
                          "lane": lane.value, "receipt": receipt, "binary_evidence": binary})
        with self._lock:
            cached = self._bundles.get(key)
        if cached is None:
            composed = compose_bundle(self.repository_root, role=role.value, persona=persona, stack=stack, task=task,
                                      task_input={"lane": lane.value}, capability=receipt,
                                      vocabulary=self.vocabulary, crosswalk=self.crosswalk, binary_evidence=binary)
            if selected:
                composed = attach_querying_skill_to_bundle(self.repository_root, composed, role=role, task=task)
            built = {"bundle": composed, "text": render_prompt(composed)}
            with self._lock:
                cached = self._bundles.setdefault(key, built)
        identity = cached["bundle"]["sha256"]
        with self._lock:
            already_pinned = identity in self._pinned
        if not already_pinned:
            pin_bundle(self.run_root, cached["bundle"])
            with self._lock:
                self._pinned.add(identity)
        return cached

    def package_view(self, work: PackageWork) -> PackageView:
        """The labelled, budgeted model-facing view of a package (built once per package; ``package-view/6``)."""
        blind = bool(work.lane is Lane.HUNT and self.settings.lanes.hunt_scanner_blind)
        with self._lock:
            cached = self._views.get(work.package_id)
        if cached is None:
            cached = build_view(
                work.document,
                self.core,
                ViewLimits.from_settings(self.settings.packages),
                scanner_blind=blind,
            )
            if blind:
                leaks = audit_scanner_blind_leakage(work.document, dict(cached.document))
                if leaks:
                    raise IntegrityError(
                        f"scanner_blind_leakage: hunt package {work.package_id} leaked scanner fields: "
                        f"{', '.join(leaks[:5])}"
                    )
            with self._lock:
                cached = self._views.setdefault(work.package_id, cached)
        return cached

    def lookup_gaps(self) -> tuple[tuple[str, str], ...]:
        """(package ID, text) of every evidence lookup that failed while the package views were built."""
        with self._lock:
            gaps = dict(self._released_gaps)
            for package_id, view in self._views.items():
                gaps[package_id] = _joined_gaps(gaps.get(package_id, ()), view.lookup_gaps)
        return tuple((package_id, text) for package_id in sorted(gaps) for text in gaps[package_id])

    def shared_entities(self, work: PackageWork, entities: Iterable[str]) -> tuple[str, ...]:
        """``entities`` sorted and unique, as one object for all cells of the package that are granted the same."""
        ordered = tuple(sorted(set(entities)))
        if ordered == work.entities:
            return work.entities
        with self._lock:
            return self._entity_sets.setdefault(work.package_id, {}).setdefault(ordered, ordered)

    def release_package(self, package_id: str) -> None:
        """Forget a finished package's view and entity lists. Both are built again if something still asks for them."""
        with self._lock:
            self._entity_sets.pop(package_id, None)
            view = self._views.pop(package_id, None)
            if view is not None:
                self._released_gaps[package_id] = _joined_gaps(
                    self._released_gaps.get(package_id, ()), view.lookup_gaps)

    @retrieval_caller(job_id="job_inference_security_review", caller_kind="identity_resolution", if_unset=True)
    def resolves(self, identity: str) -> bool:
        with self._lock:
            if identity in self._resolves:
                return self._resolves[identity]
        try:
            response = self.core.find(identity=identity, limit=1)
        except RetrievalIntegrityError as exc:
            raise IntegrityError("accepted shard failed verification during evidence lookup") from exc
        except (ValueError, LookupError):
            return False
        if response.get("status") != "ok":
            return False
        found = bool(response["results"])
        with self._lock:
            self._resolves[identity] = found
        return found

    @retrieval_caller(job_id="job_inference_security_review", caller_kind="identity_resolution", if_unset=True)
    def enclosing_symbol(self, identity: str) -> str | None:
        """The accepted ``symbol`` enclosing a site identity (claim identity fold, R7), or ``None``.

        A graph fact names its function (``enclosing_function`` on a sink or entry fact, ``caller`` on a call
        site); any other located entity is matched against the symbols indexed on its path: the tightest range
        that contains its line when the index records extents, else the nearest preceding definition, as
        ``packages.GraphContext.function_at`` chooses. Run ``2026-11-15-0006`` showed the accepted symbol rows
        carry only their declaration line, so the range match alone folded nothing.
        """
        with self._lock:
            if identity in self._symbols:
                return self._symbols[identity]
        symbol = None
        try:
            rows = self.core.find(identity=identity, limit=1)["results"]
        except (ValueError, LookupError):
            rows = []
        row = rows[0] if rows else None
        if row is not None:
            payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
            result = payload.get("result") if isinstance(payload.get("result"), Mapping) else {}
            named = None
            for key in ("enclosing_function", "caller"):
                function = result.get(key) if isinstance(result.get(key), Mapping) else {}
                candidate = function.get("symbol")
                if isinstance(candidate, str) and candidate.startswith("asr:symbol:") and self.resolves(candidate):
                    named = candidate
                    break
            if named is not None:
                symbol = named
            else:
                location = row.get("location") if isinstance(row.get("location"), Mapping) else {}
                symbol = self._symbol_at(location.get("path"), location.get("start_line"))
        with self._lock:
            self._symbols[identity] = symbol
        return symbol

    @retrieval_caller(job_id="job_inference_security_review", caller_kind="identity_resolution", if_unset=True)
    def _symbol_at(self, path: Any, line: Any) -> str | None:
        if not isinstance(path, str) or not isinstance(line, int):
            return None
        with self._lock:
            spans = self._path_symbols.get(path)
        if spans is None:
            collected: list[tuple[int, int | None, str]] = []
            cursor = None
            for _page in range(16):
                try:
                    page = self.core.find(
                        kind=EntityKind.SYMBOL.value, path=path, limit=self.max_page_size, cursor=cursor,
                    )
                except (ValueError, LookupError):
                    return None
                for row in page.get("results", ()):
                    location = row.get("location") if isinstance(row.get("location"), Mapping) else {}
                    start, end = location.get("start_line"), location.get("end_line")
                    if isinstance(start, int):
                        collected.append((start, end if isinstance(end, int) else None, str(row["identity"])))
                cursor = page.get("next_cursor") or page.get("cursor")
                if not page.get("has_more") or not cursor:
                    break
            spans = tuple(collected)
            with self._lock:
                self._path_symbols[path] = spans
        enclosing: tuple[int, str] | None = None        # tightest extent containing the line
        preceding: tuple[int, str] | None = None        # nearest definition at or before the line
        extents = False                                 # does this path's index record function extents at all?
        for start, end, identity in spans:
            if end is not None and end > start:
                extents = True
                if start <= line <= end:
                    candidate = (end - start, identity)
                    if enclosing is None or candidate < enclosing:
                        enclosing = candidate
            if start <= line:
                candidate = (-start, identity)
                if preceding is None or candidate < preceding:
                    preceding = candidate
        if enclosing is not None:
            return enclosing[1]
        # With extents recorded, a line outside every function is file scope and stays unfolded; without them
        # (declaration lines only, as the accepted index carries today) the nearest preceding definition is the
        # best evidence of the enclosing function (packages.GraphContext.function_at makes the same choice).
        return preceding[1] if preceding and not extents else None

    @retrieval_caller(job_id="job_inference_security_review", caller_kind="identity_resolution", if_unset=True)
    def entity_name(self, identity: str) -> str | None:
        with self._lock:
            if identity in self._names:
                return self._names[identity]
        try:
            results = self.core.find(identity=identity, limit=1)["results"]
            name = str(results[0].get("name")) if results else None
        except (ValueError, LookupError):
            name = None
        with self._lock:
            self._names[identity] = name
        return name

    @retrieval_caller(job_id="job_inference_security_review", caller_kind="identity_resolution", if_unset=True)
    def location(self, identity: str) -> Mapping[str, Any] | None:
        """The accepted source location of ``identity`` (``None`` when it has none)."""
        with self._lock:
            if identity in self._locations:
                return self._locations[identity]
        try:
            results = self.core.find(identity=identity, limit=1)["results"]
            location = results[0].get("location") if results else None
        except (ValueError, LookupError):
            location = None
        location = location if isinstance(location, Mapping) else None
        with self._lock:
            self._locations[identity] = location
        return location

    @retrieval_caller(job_id="job_inference_security_review", caller_kind="identity_resolution", if_unset=True)
    def describe(self, identity: str, limit: int) -> str:
        """Bounded resolved content of one accepted identity, for a row re-presented to a judge (``J`` label)."""
        try:
            results = self.core.find(identity=identity, limit=1)["results"]
        except (ValueError, LookupError):
            results = []
        if not results:
            return "not resolvable in the accepted index"[:limit]
        row = results[0]
        kind, location = str(row.get("kind")), row.get("location") if isinstance(row.get("location"), Mapping) else {}
        payload = row.get("payload")
        parts = [kind]
        if kind in GRAPH_FACT_KINDS and isinstance(payload, Mapping):
            parts.append(summarize_fact(kind, payload, line=location.get("start_line")))
        elif row.get("name"):
            parts.append(str(row["name"]))
        if location:
            parts.append(f"{location.get('path')}:{location.get('start_line')}-{location.get('end_line')}")
            try:
                excerpt = self.core.read_excerpt(identity=identity, context_lines=0)["results"]
            except (ValueError, LookupError, OSError):
                excerpt = []
            if excerpt:
                lines = str(excerpt[0]["excerpt"]).splitlines()
                if len(lines) > 3:
                    parts.append(f"(first 3 of {len(lines)} lines; read_excerpt reads the rest)")
                parts.append("| " + " / ".join(lines[:3]))
        text = " ".join(" ".join(parts).split())
        return text if len(text) <= limit else text[:max(0, limit - 4)] + " ..."

    def shard_sha256(self, label: str) -> str | None:
        """The accepted manifest's hash of shard ``<index>/<shard_id>``."""
        for item in self.core.manifest["indexes"]:
            if f"{item['name']}/{item.get('shard_id', 'default')}" == label:
                return str(item["sha256"])
        return None

    def red_validator_version(self) -> str:
        """Red cells' validator version: the admission rules and the resolved closed limits."""
        return (f"{VALIDATOR_VERSION};{red_discovery.ADMISSION_RULES_VERSION};"
                f"limits={sha256_hex(self.settings.red_output.record())[:16]}")


@dataclass
class TeamResult:
    package_id: str
    lane: Lane
    unit_key: str | None
    routing: dict[str, Any] = field(default_factory=dict)
    cells: list[CellRecord] = field(default_factory=list)
    claims: list[Claim] = field(default_factory=list)
    relations: list[EvidenceRelation] = field(default_factory=list)
    warrants: dict[str, PredicateWarrant] = field(default_factory=dict)
    gaps: list[Gap] = field(default_factory=list)
    requests: list[dict[str, Any]] = field(default_factory=list)
    independence: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    verifier_gaps: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    coverage: list[dict[str, Any]] = field(default_factory=list)
    capabilities: list[dict[str, Any]] = field(default_factory=list)
    security_events: list[Mapping[str, Any]] = field(default_factory=list)
    triage: list[dict[str, Any]] = field(default_factory=list)
    audit_proposals: list[dict[str, Any]] = field(default_factory=list)
    hunter_assignments: dict[str, dict[str, Any]] = field(default_factory=dict)
    leads: tuple[str, ...] = ()                                   # the package's lead menu
    lead_entries: list[tuple[str, str, str]] = field(default_factory=list)   # (cell, lead, outcome)
    chain_seeds: list[dict[str, Any]] = field(default_factory=list)
    poc_basis: list[dict[str, Any]] = field(default_factory=list)
    judge_verdicts: list[JudgeVerdict] = field(default_factory=list)
    judging: dict[str, Any] = field(default_factory=dict)         # claim id -> judge cells / why none was selected
    rounds: list[dict[str, Any]] = field(default_factory=list)
    seeds: list[dict[str, Any]] = field(default_factory=list)   # the last round's accepted R5/R6 seeds
    package_entities: frozenset[str] | None = None
    warrant_scope: WarrantScope = field(default_factory=WarrantScope)
    withdrawn_claims: dict[str, BudgetDisposition] = field(default_factory=dict)
    cutoff_obligation_ids: set[str] = field(default_factory=set)
    obligations: tuple[EvidenceObligation, ...] = ()
    terminal_obligations_reconciled: bool = False
    launched: bool = False
    stage_transitions: tuple[StageTransitionEvent, ...] = ()
    counts: dict[str, int] = field(default_factory=lambda: {"cells_run": 0, "cells_reused": 0,
                                                            "cells_memo_reused": 0, "cells_not_launched": 0,
                                                            "memo_cache_unavailable": 0,
                                                            "evidence_requests_fulfilled": 0,
                                                            "evidence_requests_unfulfilled": 0})


@dataclass
class _Cell:
    spec: CellSpec
    capability: CellCapability
    kind: str                            # red | blue | verifier | judge
    strategy: str | None = None
    invocation: RedInvocation | None = None   # red cells: what the result must echo and account for
    outcome: CellOutcome | None = None
    record: CellRecord | None = None
    requests: Sequence[bytes] = field(default_factory=list)   # in the context's request store once the cell has run
    assignment: dict[str, Any] | None = None
    promoted_for_distinct: bool = False
    effective_fallback: ModelProfileSettings | None = None
    profile_override: ModelProfileSettings | None = None
    verifier_slot: str | None = None     # which of several configured verifiers this cell is; None with one
    _cell_id: str | None = field(default=None, repr=False, compare=False)

    @property
    def cell_id(self) -> str:
        """The cell's fingerprint, computed once: its specification and capability don't change."""
        if self._cell_id is None:
            self._cell_id = cell_fingerprint(self.spec, self.capability)
        return self._cell_id

    def release(self) -> None:
        """Drop what only running the cell needed. Its ID, actor, record, result and requests stay."""
        if self.record is None:
            return
        self._cell_id = self.cell_id
        self.spec = replace(self.spec, task_input={}, evidence_set=(), guidance_text="", view=None, expand=None,
                            admission=None)


def _verifier_slots(ctx: Any) -> tuple[VerifierSlot, ...]:
    """The configured verifiers when a claim needs several of them, else empty."""
    return panel_slots(getattr(ctx, "settings", None))


def _verifier_profiles(ctx: Any, *, lane: Lane | None = None) -> tuple[ModelProfileSettings, ...]:
    """The model profile of every verifier one claim is given to."""
    slots = _verifier_slots(ctx)
    if not slots:
        return (_profile_for(ctx, Role.INDEPENDENT_VERIFIER, lane=lane),)
    return tuple(ctx.settings.models[slot.name] for slot in slots)


def _review_workers(ctx: Any) -> int:
    """Cells one team checks claims with at the same time: its refuters, and every verifier of its claims."""
    teams = ctx.settings.teams
    return max(1, int(teams.blue_per_team) + int(teams.verifier_per_team) * max(1, len(_verifier_slots(ctx))))


def _verifier_cells(ctx: ReviewContext, work: PackageWork, routing: Mapping[str, Any], *,
                    origin_red_actors: Sequence[ActorRecord], **request: Any) -> tuple[_Cell, ...]:
    """One blind cell per configured verifier; all of them get the same request in their own conversation."""
    slots = _verifier_slots(ctx)
    if not slots:
        return (_cell(ctx, work, routing, role=Role.INDEPENDENT_VERIFIER, task=VERIFIER_TASK, kind="verifier",
                      origin_red_actors=origin_red_actors, **request),)
    return tuple(_cell(ctx, work, routing, role=Role.INDEPENDENT_VERIFIER, task=VERIFIER_TASK, kind="verifier",
                       verifier_slot=slot.name, **request) for slot in slots)


@dataclass(frozen=True, slots=True)
class _VerifierSource:
    """What the verifiers of one round are given beside the package, and the lines each had been shown before it."""

    context: VerifierContext
    seen: tuple[Lines, ...] = ()

    def request(self, view: PackageView, task_input: Mapping[str, Any]) -> dict[str, Any]:
        """The arguments of the verifier cells. Only their view can name what is added here."""
        handed = self.context.identities
        labelled, labels = view.with_extra(handed) if handed else (view, {})
        return {"view": labelled, "task_input": {**task_input, **self.context.task_input(labels)}, "extra_entities": handed}


def _verifier_source(ctx: Any, work: PackageWork, claim: Claim, view: PackageView, *, reachability: Any = None,
                     before: _VerifierSource | None = None, asked: Sequence[_Cell] = ()) -> _VerifierSource:
    """The claimed functions, their calls and the known route; in a later round also what ``asked`` named as missing."""
    reader = source_reads(ctx.core, job_id="job_inference_security_review")
    if before is not None and (reader is None or not asked):
        return before
    given: Lines = {}
    for row in view.document.get("source") or ():
        lines = {int(match[0]) for text in row.get("text") or () if (match := re.match(r"\d+", str(text)))}
        given = together(given, {str(row.get("path")): lines})
    indexes = tuple(name for name in ctx.index_names if name in INDEX_NAMES)
    room = min(HANDED_SOURCE, *(profile.max_input_tokens for profile in _verifier_profiles(ctx, lane=work.lane)))
    if before is None:
        places = {(str(at["path"]), int(at["start_line"]), int(at.get("end_line") or at["start_line"]))
                  for entity in claim.affected_entities
                  if (at := ctx.location(entity)) and at.get("path") and at.get("start_line")}
        return _VerifierSource(claim_context(
            reader, ctx.core, places=sorted(places), texts=claim.preconditions,
            known_callers=ctx.issue_gate.known_callers if ctx.issue_gate is not None else None,
            known_callees=ctx.issue_gate.known_callees if ctx.issue_gate is not None else None,
            reachability=reachability, given=given, indexes=indexes, room=room))
    context = before.context
    in_request = together(given, lines_shown(context.rows))
    earlier = before.seen if len(before.seen) == len(asked) else ({},) * len(asked)
    seen = tuple(together(shown, in_request, reads_of(cell.outcome)) for shown, cell in zip(earlier, asked, strict=True))
    near = {str(at["path"]) for entity in claim.affected_entities if (at := ctx.location(entity)) and at.get("path")}
    return _VerifierSource(context.with_source(next_source(
        reader, [texts_of(cell.outcome) for cell in asked], seen, given=together(given, lines_shown(context.claimed)),
        read=seen, near=sorted(near), indexes=indexes, room=max(0, room - context.claimed_bytes))), seen)


def _panel_row(verifier: _Cell, reds: Sequence[_Cell], gaps: Iterable[Gap] = ()) -> dict[str, Any]:
    """What an independence row also records when a claim has several verifiers; empty with one.

    ``gaps`` are those of the failed cell, or those of its independence check.
    """
    if verifier.verifier_slot is None:
        return {}
    outcome, record = verifier.outcome, verifier.record
    result = (outcome.result if outcome is not None and record is not None
              and record.status is CellStatus.SUCCEEDED else None)
    actor = _actor(verifier)
    return {
        "verifier": record_answer(cell_answer(
            verifier.verifier_slot, verifier.cell_id, result=result, gaps=gaps, position=verifier.spec.round,
            status=(record.status if record is not None else CellStatus.NOT_LAUNCHED).value,
            provider=actor.provider, model=actor.model, missing=texts_of(outcome) if result is not None else ())),
        "finder_models": sorted({f"{item.provider}/{item.model}" for item in map(_actor, reds)}),
    }


def _with_verifier_gaps(known: Sequence[Mapping[str, Any]], verifier: _Cell, gaps: Sequence[Gap]) -> list[Any]:
    """The claim's verifier gaps after this cell failed: with several verifiers one's gaps join the others'."""
    rows = [gap_json(gap) for gap in gaps]
    if verifier.verifier_slot is None:
        return rows
    return [*known, *(row for row in rows if row["gap_id"] not in {item["gap_id"] for item in known})]


def _streaming_panel(ctx: Any, cs: _StreamingClaimState) -> VerifierPanel | None:
    """The claim's verifier answers so far, for a provisional decision; call it under the package lock."""
    slots = _verifier_slots(ctx)
    if not slots:
        return None
    rows = []
    for bounce, _blues, cell, _found, _independent in cs.verifier_runs:
        row = _panel_row(cell, cs.canonical_red_cells_up_to(bounce), cell.outcome.gaps if cell.outcome else ())
        if cell.cell_id not in cs.blind_verifier_cell_ids:
            row["verifier"]["blind"] = False
        rows.append({"verifier_cell_id": cell.cell_id, **row})
    return VerifierPanel.from_rows(slots, rows)


def resolve_verifier_profile_for_distinct(
    settings: Any,
    *,
    origin_red_actors: Sequence[ActorRecord] | None = None,
    lane: Lane | None = None,
    verifier_profile: ModelProfileSettings | None = None,
    require_distinct: bool | None = None,
) -> tuple[ModelProfileSettings, ModelProfileSettings | None, bool]:
    """Resolve ``independent_verifier`` profile, promoting to ``models.fallback`` when needed for distinctness."""
    base_verifier = (
        verifier_profile
        if verifier_profile is not None
        else settings.profile_for(Role.INDEPENDENT_VERIFIER)
    )
    raw_models = getattr(settings, "models", None)
    raw_fallback_profile = raw_models.get("fallback") if isinstance(raw_models, Mapping) else None
    fallback_profile = (
        raw_fallback_profile
        if raw_fallback_profile is not None and getattr(raw_fallback_profile, "enabled", True)
        else None
    )
    if not getattr(base_verifier, "enabled", True) and fallback_profile is not None:
        base_verifier = fallback_profile

    if origin_red_actors:
        origin_reds = list(origin_red_actors)
    elif lane is not None and hasattr(settings, "profile_for"):
        red_role = Role.RED_TEAM_ANALYST if lane is Lane.LEAD else Role.HYPOTHESIS_HUNTER
        red_prof = settings.profile_for(red_role)
        origin_reds = [
            ActorRecord(f"probe-{red_role.value}", red_prof.provider, red_prof.model, f"probe-{red_role.value}")
        ]
    elif hasattr(settings, "profile_for"):
        origin_reds = [
            ActorRecord(
                f"probe-{role.value}",
                settings.profile_for(role).provider,
                settings.profile_for(role).model,
                f"probe-{role.value}",
            )
            for role in sorted(RED_ROLES, key=lambda item: item.value)
        ]
    else:
        origin_reds = []

    effective_require_distinct = (
        require_distinct
        if require_distinct is not None
        else bool(
            getattr(
                getattr(settings, "verification", None),
                "require_distinct_model_for_ship_blocking",
                True,
            )
        )
    )
    selected_profile = base_verifier
    effective_fallback = fallback_profile
    promoted_for_distinct = False
    if effective_require_distinct and fallback_profile is not None and origin_reds:
        primary_probe = ActorRecord("probe-primary", base_verifier.provider, base_verifier.model, "probe-primary")
        fallback_probe = ActorRecord("probe-fallback", fallback_profile.provider, fallback_profile.model, "probe-fallback")
        if not model_distinct(primary_probe, origin_reds) and model_distinct(
            fallback_probe, origin_reds
        ):
            selected_profile = fallback_profile
            promoted_for_distinct = True
            effective_fallback = (
                base_verifier
                if getattr(base_verifier, "enabled", True)
                and (base_verifier.provider, base_verifier.model)
                != (selected_profile.provider, selected_profile.model)
                else None
            )
    return selected_profile, effective_fallback, promoted_for_distinct


_CHAIN_UNIT_TASK_IDS: Mapping[str, str] = {
    "chain_composer": "compose_candidates",
    "chain_refuter": "refute_edges",
    "chain_weakest_link_verifier": "verify_weakest_links",
}


def _resolve_cell_telemetry_ids(
    cell: _Cell,
    *,
    step_id: str | None = None,
    task_id: str | None = None,
) -> tuple[str, str]:
    spec = cell.spec
    default_chain_task = _CHAIN_UNIT_TASK_IDS.get(spec.task)
    if default_chain_task is not None or spec.role is Role.ATTACK_CHAIN_ANALYST:
        return (
            step_id or "attack_chains",
            task_id or default_chain_task or spec.task or "attack_chains",
        )
    return (
        step_id or f"{spec.lane.value}_review",
        task_id or "teams",
    )


# ------------------------------------------------------------------------------------------------
# Allocation (deterministic, work-conserving)


def lane_allocation(lead_count: int, hunt_count: int, lead_share: float,
                    budget_team_packages: TeamPackageBudget) -> dict[Lane, int]:
    """Team-packages each lane may launch: the fair-share scheduler run over both declared queues.

    Shares split ``budget_team_packages``; a lane whose queue empties releases its unused share to the
    other lane. The result depends only on the queue lengths and configuration, never on timing.
    ``"all"`` admits both complete queues without a lane-share quota.
    """
    if budget_team_packages == "all":
        return {Lane.LEAD: lead_count, Lane.HUNT: hunt_count}
    scheduler = FairShareScheduler(lead_share, budget_team_packages)
    queues = {Lane.LEAD: [QueuedPackage(0, f"lead-{index:06d}") for index in range(lead_count)],
              Lane.HUNT: [QueuedPackage(0, f"hunt-{index:06d}") for index in range(hunt_count)]}
    consumed = {Lane.LEAD: 0, Lane.HUNT: 0}
    while (decision := scheduler.choose(queues, consumed)) is not None:
        lane, package_id = decision
        queues[lane] = [item for item in queues[lane] if item.package_id != package_id]
        consumed[lane] += 1
    return consumed


# ------------------------------------------------------------------------------------------------
# Cell construction


def _claim_view(claim: Claim, *, statement: bool, labels: Mapping[str, str] | None = None,
                names: Callable[[str], str | None] = lambda _ref: None) -> dict[str, Any]:
    """The claim as a blue or verifier cell sees it: affected entities by label, never by raw identity."""
    view = {"claim_id": claim.claim_id,
            "affected": [{"label": (labels or {}).get(ref, "?"), "name": names(ref)}
                         for ref in claim.affected_entities],
            "weakness_cwe": claim.weakness_cwe, "security_predicate": str(claim.security_predicate),
            "preconditions": list(claim.preconditions),
            "required_predicates": sorted(item.value for item in required_predicates_for(claim))}
    if statement:
        view["statement"] = claim.statement
    else:
        view["hypothesis"] = {
            "condition": str(claim.security_predicate),
            "affected_labels": [(labels or {}).get(ref, "?") for ref in claim.affected_entities],
            "weakness_cwe": claim.weakness_cwe, "preconditions": list(claim.preconditions),
        }
    return view


def _bound_fulfilled_evidence(
    items: Sequence[Mapping[str, Any]],
    *,
    max_bytes: int = MAX_FULFILLED_EVIDENCE_BYTES,
) -> list[dict[str, Any]]:
    """Strip per-citation raw ``coverage_gaps`` and enforce a hard serialized UTF-8 byte ceiling."""
    normalized: list[dict[str, Any]] = []
    for raw_item in items:
        if not isinstance(raw_item, Mapping):
            continue
        item_copy = dict(raw_item)
        folded_gaps: list[Any] = []
        raw_item_gaps = item_copy.pop("coverage_gaps", None)
        if isinstance(raw_item_gaps, Sequence) and not isinstance(raw_item_gaps, (str, bytes)):
            folded_gaps.extend(raw_item_gaps)
        clean_cits: list[dict[str, Any]] = []
        for raw_cit in item_copy.get("resolved_citations", ()) or ():
            if not isinstance(raw_cit, Mapping):
                continue
            cit_copy = dict(raw_cit)
            cit_gaps = cit_copy.pop("coverage_gaps", None)
            if isinstance(cit_gaps, Sequence) and not isinstance(cit_gaps, (str, bytes)):
                folded_gaps.extend(cit_gaps)
            clean_cits.append(cit_copy)
        item_copy["resolved_citations"] = clean_cits
        if folded_gaps and "coverage_gaps_summary" not in item_copy:
            summary = summarize_coverage_gaps_bounded(
                folded_gaps,
                max_bytes=MAX_COVERAGE_GAPS_SUMMARY_BYTES,
            )
            if summary is not None:
                item_copy["coverage_gaps_summary"] = summary
        elif isinstance(item_copy.get("coverage_gaps_summary"), Mapping):
            raw_sum_bytes = canonical_json(item_copy["coverage_gaps_summary"])
            if len(raw_sum_bytes) > MAX_COVERAGE_GAPS_SUMMARY_BYTES:
                cnt = int(item_copy["coverage_gaps_summary"].get("count") or 0)
                item_copy["coverage_gaps_summary"] = {"count": cnt, "unique_codes": []}
        normalized.append(item_copy)

    if len(canonical_json(normalized)) <= max_bytes:
        return normalized

    # Pass 1: shorten citation summaries and questions progressively.
    for summary_cap, q_cap in ((160, 240), (80, 120), (0, 80)):
        for entry in normalized:
            if "question" in entry and isinstance(entry["question"], str):
                entry["question"] = entry["question"][:q_cap]
            for cit in entry.get("resolved_citations", ()):
                if "summary" in cit and isinstance(cit["summary"], str):
                    cit["summary"] = cit["summary"][:summary_cap]
        if len(canonical_json(normalized)) <= max_bytes:
            return normalized

    # Pass 2: cap citations per request to 1.
    for entry in normalized:
        cits = entry.get("resolved_citations", ())
        if isinstance(cits, list) and len(cits) > 1:
            entry["omitted_citations"] = len(cits) - 1
            entry["resolved_citations"] = cits[:1]
    if len(canonical_json(normalized)) <= max_bytes:
        return normalized

    # Pass 3: drop trailing items deterministically until strictly <= max_bytes.
    while normalized and len(canonical_json(normalized)) > max_bytes:
        normalized.pop()
    return normalized


def _bound_routed_view(
    doc: Mapping[str, Any],
    *,
    max_bytes: int = MAX_ROUTED_VIEW_BYTES,
) -> dict[str, Any]:
    """Enforce a hard serialized UTF-8 byte ceiling on routed ``PackageView`` documents."""
    bounded = dict(doc)
    if len(canonical_json(bounded)) <= max_bytes:
        return bounded

    bounded["view_truncated"] = True
    # Trim dynamic expansion / excerpt lists largest-first while preserving core identity fields.
    list_keys = [
        "scope_additions",
        "excerpts",
        "snippets",
        "files",
        "source_files",
        "facts",
        "observations",
        "lead_menu",
        "entities",
    ]
    for key in list_keys:
        val = bounded.get(key)
        if not isinstance(val, list) or not val:
            continue
        cur_list = list(val)
        while cur_list and len(canonical_json(bounded)) > max_bytes:
            step = max(1, len(cur_list) // 2)
            cur_list = cur_list[: len(cur_list) - step]
            bounded[key] = cur_list
        if len(canonical_json(bounded)) <= max_bytes:
            return bounded

    # Fallback: trim any remaining large strings or lists/mappings other than core routing keys.
    protected = {"schema", "package_id", "kind", "lane", "persona", "stack_profile", "view_truncated"}
    for key in sorted(k for k in list(bounded.keys()) if k not in protected):
        if len(canonical_json(bounded)) <= max_bytes:
            break
        val = bounded[key]
        if isinstance(val, str) and len(val) > 256:
            bounded[key] = val[:256]
        elif isinstance(val, list) and val:
            bounded[key] = []
        elif isinstance(val, Mapping) and len(canonical_json(val)) > 1024:
            bounded[key] = {}
    return bounded


def _routed(view: PackageView, routing: Mapping[str, Any], persona: str) -> dict[str, Any]:
    """The view document of one cell: the package view plus the cell's persona and stack profile."""
    return _bound_routed_view({**view.document, "persona": persona, "stack_profile": routing.get("stack")})


def _admission_summary(candidates: set[str], capability: CellCapability, population: Mapping[str, Any],
                       bundle: Mapping[str, Any]) -> dict[str, Any]:
    """Project the actual selection and pinned guidance, without feeding metrics back into either."""
    counts = dict.fromkeys(("available", "partial", "unavailable", "not_admitted"), 0)
    for dataset in population.values():
        counts[dataset["availability"]] += 1
    sections = {section["name"]: section for section in bundle["sections"]}
    receipt = sections["receipt"]["capability"]
    return {"candidate_tool_count": len(candidates), "admitted_tool_count": len(capability.tools),
            "omitted_unavailable_tools": sorted(candidates.difference(capability.tools)),
            "dataset_availability_counts": counts, "query_sources": receipt["query_sources"],
            "attached_skills": [item["id"] for item in sections["procedures"]["items"]],
            "query_procedures": receipt["query_procedures"]}


def _cell(ctx: ReviewContext, work: PackageWork, routing: Mapping[str, Any], *, role: Role, persona: str,
          task: str, kind: str, task_input: Mapping[str, Any], claim: Claim | None = None,
          strategy: str | None = None, view: PackageView | None = None,
          side_map: Mapping[str, str] | None = None, extra_entities: Sequence[str] = (),
          origin_red_actors: Sequence[ActorRecord] | None = None,
          verifier_slot: str | None = None) -> _Cell:
    invocation = None
    expand: Expander
    schema_errors = ctx.schemas.errors
    if role in RED_ROLES:
        invocation = RedInvocation(role, work.round_index, work.basis, _lead_ids(work))
        expand = lambda compact, labels: expand_red(  # noqa: E731
            compact, labels, invocation=invocation, schema_errors=schema_errors)
    elif role is Role.BLUE_TEAM_REFUTER:
        expand = lambda compact, labels: expand_blue(  # noqa: E731
            compact, labels, claim_id=claim.claim_id, task=task, schema_errors=schema_errors)
    elif role is Role.ADJUDICATION_JUDGE:
        expand = lambda compact, labels: expand_judge(  # noqa: E731
            compact, labels, claim_id=claim.claim_id, side_map=dict(side_map or {}), schema_errors=schema_errors)
    else:
        expand = lambda compact, labels: expand_verifier(  # noqa: E731
            compact, labels, claim_id=claim.claim_id, schema_errors=schema_errors)
    if verifier_slot is not None:
        # Each of several verifiers keeps its own model: a swap could put two of them on the same one.
        profile, effective_fallback, promoted_for_distinct = ctx.settings.models[verifier_slot], None, False
    elif role is Role.INDEPENDENT_VERIFIER:
        base_ver = (
            ctx.settings.profile_for(role)
            if isinstance(ctx, ReviewContext)
            else (ctx.profile(role) if callable(getattr(ctx, "profile", None)) else ctx.settings.profile_for(role))
        )
        profile, effective_fallback, promoted_for_distinct = resolve_verifier_profile_for_distinct(
            ctx.settings,
            origin_red_actors=origin_red_actors,
            lane=work.lane,
            verifier_profile=base_ver if not isinstance(ctx, ReviewContext) else None,
        )
    else:
        profile = _profile_for(ctx, role, lane=work.lane)
        effective_fallback = None
        promoted_for_distinct = False
    blind = bool(work.lane is Lane.HUNT and ctx.settings.lanes.hunt_scanner_blind)
    has_peelf = _ctx_has_peelf_dissection(ctx)
    raw_index_names = set(ctx.index_names)
    if has_peelf and BUILD_SECURITY_INDEX in (getattr(ctx.core, "indexes", None) or {}):
        raw_index_names.add(BUILD_SECURITY_INDEX)
    indexes = tuple(
        sorted(
            name for name in raw_index_names
            if name in INDEX_NAMES and (not blind or name not in SCANNER_BLIND_FORBIDDEN_INDEXES)
        )
    )
    candidates, tools, population = ctx.review_grant(role, indexes, expand=True)
    if blind:
        tools = tuple(item for item in tools if item not in SCANNER_BLIND_FORBIDDEN_TOOLS)
    granted_entities = ctx.shared_entities(work, (
        item for item in (*work.entities, *extra_entities)
        if not blind or not str(item).startswith(TOOL_OBSERVATION_PREFIX)
    ))
    capability = CellCapability.issue(
        run_id=ctx.run_id, manifest_sha256=ctx.core.manifest_sha256, package_id=work.package_id,
        package_sha256=work.sha256, role=role, round=work.round_index, tools=tools,
        indexes=indexes,
        read_view_sha256=(getattr(ctx.core, "read_view_sha256", None)
                          if role in {Role.BLUE_TEAM_REFUTER, Role.INDEPENDENT_VERIFIER, Role.ADJUDICATION_JUDGE}
                          or (work.lane == Lane.LEAD and role in RED_ROLES)
                          else None),
        entities=granted_entities,
        # Configured binaries and first-party peelf_dissection functions are review inputs granted by kind.
        entity_prefixes=(
            BINARY_ENTITY_PREFIXES
            if BINARY_INDEX in indexes
            else PEELF_ENTITY_PREFIXES
            if has_peelf and BUILD_SECURITY_INDEX in indexes
            else ()
        ),
        graph_scopes=tuple((work.document.get("retrieval") or {}).get("graph_scopes", ())),
        max_queries=profile.max_queries, max_turns=profile.max_turns,
        page_size=min(100, ctx.max_page_size), max_depth=min(8, ctx.max_depth),
        max_result_bytes=MAX_RESULT_BYTES, scanner_blind=blind)
    stack = str(routing["stack"])
    guidance = ctx.bundle(role=role, persona=persona, stack=stack, task=task, lane=work.lane,
                          capability=capability, population=population)
    schema = RESULT_SCHEMAS[role]
    bounded_task_input = dict(task_input)
    if isinstance(bounded_task_input.get("package"), Mapping):
        bounded_task_input["package"] = _bound_routed_view(bounded_task_input["package"])
    if "fulfilled_evidence" in bounded_task_input and isinstance(
        bounded_task_input["fulfilled_evidence"], Sequence
    ):
        bounded_fe = _bound_fulfilled_evidence(bounded_task_input["fulfilled_evidence"])
        if bounded_fe:
            bounded_task_input["fulfilled_evidence"] = bounded_fe
        else:
            bounded_task_input.pop("fulfilled_evidence", None)
    bounded_work_fe = _bound_fulfilled_evidence(work.fulfilled_evidence) if work.fulfilled_evidence else []
    spec = CellSpec(
        manifest_sha256=ctx.core.manifest_sha256, lane=work.lane, package_id=work.package_id,
        package_sha256=work.sha256, claim_id=claim.claim_id if claim else None, role=role, persona=persona,
        stack_profile=stack, strategy=strategy, task=task, task_input=bounded_task_input, round=work.round_index,
        round_delta_sha256=sha256_hex({**{"round": work.round_index,
                                          "known_claims": [{key: value for key, value in seed.items()
                                                            if key not in _SEED_LEDGER_IDS}
                                                           for seed in work.known_claims],
                                          "prior_claim_ids": work.prior_claim_ids,
                                          "pending_requests": work.pending_requests},
                                       **({"fulfilled_evidence": bounded_work_fe}
                                          if bounded_work_fe else {})}),
        evidence_set=capability.entities,
        guidance_bundle_sha256=guidance["bundle"]["sha256"], guidance_text=guidance["text"],
        provider=profile.provider, model=profile.model, reasoning=profile.reasoning,
        max_input_tokens=profile.max_input_tokens,
        max_output_tokens=profile.max_output_tokens,
        timeout_seconds=profile.timeout_seconds, output_schema=OUTPUT_SCHEMAS[schema],
        validator_version=ctx.red_validator_version() if invocation else VALIDATOR_VERSION, reuse_basis=work.basis,
        view=view if view is not None else ctx.package_view(work), expand=expand,
        admission=_admission_summary(candidates, capability, population, guidance["bundle"]))
    cell = _Cell(
        spec,
        capability,
        kind,
        strategy,
        invocation,
        promoted_for_distinct=promoted_for_distinct,
        effective_fallback=effective_fallback,
        profile_override=profile,
        verifier_slot=verifier_slot,
    )
    if role == Role.HYPOTHESIS_HUNTER:
        cell.assignment = hunter_activity.assignment(spec, capability, work.document, routing, guidance["bundle"],
            configured=(work.unit_key in getattr(ctx.settings.lanes, "hunt_unit_keys", ()) or str(work.unit_key or "").split("@area:", 1)[0] in getattr(ctx.settings.lanes, "hunt_unit_keys", ())))
    return cell


def _lead_ids(work: PackageWork) -> tuple[str, ...]:
    return tuple(str(lead["observation_id"]) for lead in work.document.get("lead_menu", ()))


def _validator(ctx: ReviewContext, role: Role, *, claim_id: str | None = None, task: str | None = None,
               invocation: RedInvocation | None = None) -> Callable[[Mapping[str, Any]], list[str]]:
    schema = RESULT_SCHEMAS[role]

    def validate(result: Mapping[str, Any]) -> list[str]:
        errors = ctx.schemas.errors(schema, result)
        if invocation is not None and not errors and isinstance(result, Mapping):
            errors.extend(red_discovery.admission_errors(result, invocation, ctx.settings.red_output))
        if claim_id is not None and isinstance(result, Mapping) and result.get("claim_id") != claim_id:
            errors.append("result names a different claim")
        if task is not None and isinstance(result, Mapping) and result.get("task") != task:
            errors.append("result names a different blue task")
        return errors

    return validate


def _dir_has_cell_receipts(receipts_root: Path | None) -> bool:
    if not isinstance(receipts_root, Path):
        return False
    try:
        with os.scandir(receipts_root) as entries:
            return any(entry.is_dir(follow_symlinks=False) and entry.name.startswith("cell-") for entry in entries)
    except OSError:
        return False


def _may_have_reusable_red_cells(ctx: Any, package_id: str) -> bool:
    if getattr(ctx, "cell_cache", None) is not None:
        return True
    lock = getattr(ctx, "_lock", None)
    attempted = getattr(ctx, "_attempted_package_ids", None)
    if attempted is not None:
        if lock is not None:
            with lock:
                if package_id in attempted:
                    return True
        elif package_id in attempted:
            return True
    prior = getattr(ctx, "_had_prior_receipts", None)
    if prior is None:
        prior = _dir_has_cell_receipts(getattr(ctx, "receipts_root", None))
        try:
            ctx._had_prior_receipts = prior
        except AttributeError:
            pass
    return bool(prior)


def _mark_package_attempted(ctx: Any, package_id: str) -> None:
    attempted = getattr(ctx, "_attempted_package_ids", None)
    if attempted is None:
        return
    lock = getattr(ctx, "_lock", None)
    if lock is not None:
        with lock:
            attempted.add(package_id)
    else:
        attempted.add(package_id)


def _suppress_fault_context(exc: CellBudgetExceeded, ctx: Any) -> CellBudgetExceeded:
    """Prevent expected budget denials from emitting ERROR FAULT_CONTEXT snapshots."""
    try:
        from appsec_review.fault_context import _Frozen
        run_root = getattr(ctx, "run_root", None)
        if isinstance(run_root, Path):
            vars(exc)["_appsec_frozen_fault"] = _Frozen(
                run_root,
                str(getattr(ctx, "run_id", "-")),
                "job_inference_security_review",
                str(getattr(ctx, "attempt_id", "-")),
                {},
            )
    except Exception:
        pass
    return exc


def _call_budget_exhaustion(
    budget: Any,
    *,
    input_tokens: int,
    output_tokens: int,
    replay: bool = False,
    include_team_packages: bool = False,
) -> str | None:
    reason_fn = getattr(budget, "exhaustion_reason_for", None)
    if callable(reason_fn):
        return reason_fn(
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            replay=replay,
            include_team_packages=include_team_packages,
        )
    if include_team_packages:
        can_launch = getattr(budget, "can_launch", None)
        if callable(can_launch) and not can_launch():
            snap_fn = getattr(budget, "snapshot", None)
            snap = snap_fn() if callable(snap_fn) else None
            return getattr(snap, "exhausted", None) or "budget_team_packages"
    allowed_fn = getattr(budget, "cell_launch_allowed", None)
    if callable(allowed_fn) and not allowed_fn():
        exhausted_fn = getattr(budget, "usage_exhausted", None)
        return (exhausted_fn() if callable(exhausted_fn) else None) or "call_reservation_denied"
    return None


def _can_afford_cell_turn(
    budget: Any,
    *,
    input_tokens: int,
    output_tokens: int,
    replay: bool = False,
) -> bool:
    afford_fn = getattr(budget, "can_reserve_call", None)
    if callable(afford_fn):
        return bool(afford_fn(input_tokens=input_tokens, output_tokens=output_tokens, replay=replay))
    allowed_fn = getattr(budget, "cell_launch_allowed", None)
    if callable(allowed_fn):
        return bool(allowed_fn())
    return True


class CellCallAccounting:
    """Reserve and settle physical dispatches against the launched team's shared job budget."""

    def __init__(self, ctx: ReviewContext, cell_id: str) -> None:
        self.ctx = ctx
        self.owner_id = f"{ctx.attempt_id}:{cell_id}:{uuid4().hex}"
        self.active_started = False
        self.denial_reason: str | None = None

    def reserve(self, request: ModelRequest | ReviewModelRequest) -> str:
        from appsec_review.runtime import execution_safety as safety
        safety.check_running()
        if _is_aborted(self.ctx) or not getattr(self.ctx, "allow_new_calls", True):
            self.denial_reason = "lane_aborted" if _is_aborted(self.ctx) else "team_package_not_admitted"
            raise _suppress_fault_context(CellBudgetExceeded(self.denial_reason), self.ctx)
        replay = os.environ.get(MODE_ENVIRONMENT) == "replay"
        exhausted = _call_budget_exhaustion(
            self.ctx.budget,
            input_tokens=request.max_input_tokens,
            output_tokens=request.max_output_tokens,
            replay=replay,
        )
        if exhausted is not None:
            self.denial_reason = exhausted
            raise _suppress_fault_context(CellBudgetExceeded(f"job budget exhausted ({exhausted})"), self.ctx)
        if not self.active_started and self.ctx.budget.snapshot().timing_mode == "active_v2":
            self.ctx.budget.resume_execution(self.owner_id)
            self.active_started = True
        reservation = self.ctx.budget.reserve_call(
            owner_id=self.owner_id, input_tokens=request.max_input_tokens,
            output_tokens=request.max_output_tokens,
            replay=replay)
        if reservation is None:
            ceiling = (
                _call_budget_exhaustion(
                    self.ctx.budget,
                    input_tokens=request.max_input_tokens,
                    output_tokens=request.max_output_tokens,
                    replay=replay,
                )
                or getattr(self.ctx.budget, "usage_exhausted", lambda: None)()
                or "call_reservation_denied"
            )
            self.denial_reason = ceiling
            raise _suppress_fault_context(CellBudgetExceeded(f"job budget exhausted ({ceiling})"), self.ctx)
        return reservation

    def settle(self, reservation: str, *, usage: Usage, dispatched: bool) -> None:
        self.ctx.budget.settle_call(reservation, usage=usage if dispatched else None, dispatched=dispatched)


class _Guard(CellCallAccounting):
    def __init__(self, ctx: ReviewContext, cell: _Cell, profile: ModelProfileSettings, *, capture: bool) -> None:
        super().__init__(ctx, cell.cell_id)
        self.cell, self.profile, self.capture = cell, profile, capture
        self.dispatches = 0

    def dispatch(self, request: ModelRequest | ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        if self.capture:
            self.cell.requests.append(json.dumps(asdict(request), sort_keys=True, default=str).encode("utf-8"))
        self.dispatches += 1
        return self.ctx.infer(request, timeout_seconds=timeout_seconds)

    def __call__(self, request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        from appsec_review.runtime import execution_safety as safety
        reservation = self.reserve(request)
        usage, dispatched = Usage.from_result(None), False
        try:
            safety.check_running()
            dispatched = True
            result = self.dispatch(request, timeout_seconds=timeout_seconds)
            usage = Usage.from_result(result)
            return usage.normalize(result)
        finally:
            self.settle(reservation, usage=usage, dispatched=dispatched)


def _is_aborted(ctx: Any) -> bool:
    event = getattr(ctx, "_abort_event", None)
    return bool(event.is_set()) if isinstance(event, threading.Event) else bool(getattr(ctx, "_aborted", False))


def _mark_aborted(ctx: Any) -> None:
    event = getattr(ctx, "_abort_event", None)
    if isinstance(event, threading.Event):
        event.set()
        return
    try:
        ctx._aborted = True
    except Exception:
        pass


def _await_ordered(futures: Sequence[Any], *, ctx: Any | None = None) -> list[Any]:
    for done in as_completed(futures):
        if done.exception() is not None:
            if ctx is not None:
                _mark_aborted(ctx)
            for pending in futures:
                pending.cancel()
            done.result()
    return [future.result() for future in futures]


def _not_launched(cell: _Cell, reason: str, gap_class: GapClass = GapClass.BUDGET_GAP) -> tuple[CellRecord, Gap]:
    gap = make_gap(gap_class, cell.cell_id, f"not_launched: {reason}")
    record = CellRecord(cell_id=cell.cell_id, lane=cell.spec.lane, package_id=cell.spec.package_id,
                        role=cell.spec.role, persona=cell.spec.persona, stack_profile=cell.spec.stack_profile,
                        task=cell.spec.task, claim_id=cell.spec.claim_id, status=CellStatus.NOT_LAUNCHED,
                        attempts=0, gap_ids=(gap.gap_id,), receipt_sha256=None)
    return record, gap


def _close_thread_retrieval_pools(ctx: Any) -> None:
    core = getattr(ctx, "core", None)
    if core is not None and hasattr(core, "_close_current_thread_pool"):
        core._close_current_thread_pool()
    from appsec_review.retrieval.core import close_current_thread_retrieval_pools

    close_current_thread_retrieval_pools()


def _resolve_ctx_remediation_attempts(
    ctx: Any,
    retry: Any = None,
    explicit: int | None = None,
) -> int:
    chosen = explicit if explicit is not None else getattr(ctx, "response_remediation_attempts", None)
    settings_obj = getattr(ctx, "settings", None)
    run_root = getattr(ctx, "run_root", None)
    if chosen is not None:
        return resolve_response_remediation_attempts(chosen, settings=settings_obj, run_root=run_root)
    eff_retry = retry if retry is not None else getattr(settings_obj, "retry", None)
    if eff_retry is not None and (
        getattr(eff_retry, "max_attempts", 2) <= 1
        or getattr(eff_retry, "retry_on_invalid_output", True) is False
    ):
        return 0
    return resolve_response_remediation_attempts(None, settings=settings_obj, run_root=run_root)


def _run(ctx: ReviewContext, cell: _Cell, validate: Callable[[Mapping[str, Any]], list[str]], *,
         capture: bool = False,
         request_check: str | None = None,
         response_remediation_attempts: int | None = None,
         step_id: str | None = None,
         task_id: str | None = None) -> None:
    """Run or reuse one cell; ordinary failures end in a terminal record, never an exception.

    ``request_check`` names the blindness check that settling a claim writes beside this cell's answer; an
    answer without it is asked for again, not reused."""
    try:
        _run_cell_inner(
            ctx,
            cell,
            validate,
            capture=capture,
            request_check=request_check,
            response_remediation_attempts=response_remediation_attempts,
            step_id=step_id,
            task_id=task_id,
        )
        _store_requests(ctx, cell)
    finally:
        _close_thread_retrieval_pools(ctx)


def _store_requests(ctx: ReviewContext, cell: _Cell) -> None:
    """Move a finished cell's requests to disk. If that fails they stay in memory: the answer is already paid for."""
    store = getattr(ctx, "_request_store", None)
    if store is not None and cell.requests:
        with suppress(OSError):
            cell.requests = store.put(cell.requests)


def _run_cell_inner(ctx: ReviewContext, cell: _Cell, validate: Callable[[Mapping[str, Any]], list[str]], *,
                    capture: bool = False,
                    request_check: str | None = None,
                    response_remediation_attempts: int | None = None,
                    step_id: str | None = None,
                    task_id: str | None = None) -> None:
    from appsec_review.observability import PipelineLog
    started = time.monotonic()
    eff_step_id, eff_task_id = _resolve_cell_telemetry_ids(cell, step_id=step_id, task_id=task_id)

    def completed(outcome: CellOutcome, dispatches: int) -> None:
        spec = cell.spec
        PipelineLog(ctx.run_root).write("INFERENCE_REVIEW_CELL_COMPLETED", run_id=ctx.run_id,
            job_id="job_inference_security_review", attempt_id=ctx.attempt_id,
            step_id=eff_step_id, task_id=eff_task_id, details={
                "cell_id": cell.cell_id, "package_id": spec.package_id, "lane": spec.lane.value,
                "role": spec.role.value, "persona": spec.persona,
                "terminal_status": outcome.record.status.value, "reused": outcome.reused,
                "reuse_source": outcome.reuse_source, "memo": outcome.memo_status,
                "model_dispatches": dispatches, "counts": dict(outcome.counts),
                "gap_count": len(outcome.gaps),
                "duration_ms": max(0, int((time.monotonic() - started) * 1000))})

    profile = (
        cell.profile_override
        if cell.profile_override is not None
        else _profile_for(ctx, cell.spec.role, lane=cell.spec.lane)
    )
    if not profile.enabled:
        cell.record, gap = _not_launched(cell, "model_profile_disabled", GapClass.COVERAGE_GAP)
        cell.outcome = CellOutcome(cell.record, None, (gap,), (), (), False, {})
        completed(cell.outcome, 0)
        return
    retry = ctx.settings.retry
    eff_remediation = _resolve_ctx_remediation_attempts(
        ctx, retry=retry, explicit=response_remediation_attempts
    )
    budgets = getattr(ctx.settings, "budgets", None)
    raw_models = getattr(getattr(ctx, "settings", None), "models", None)
    raw_fb = raw_models.get("fallback") if isinstance(raw_models, Mapping) else None
    fb_prof = (
        cell.effective_fallback
        if cell.promoted_for_distinct
        else (raw_fb if raw_fb is not None and getattr(raw_fb, "enabled", True) else None)
    )
    eff_fallback_model = (
        fb_prof.model
        if not cell.promoted_for_distinct
        and fb_prof is not None
        and str(fb_prof.provider).strip().lower() == str(cell.spec.provider).strip().lower()
        and str(fb_prof.model).strip().lower() != str(cell.spec.model).strip().lower()
        else None
    )
    stand_ins: dict[str, Any] = {}
    if cell.verifier_slot is not None:
        slots = _verifier_slots(ctx)
        if eff_fallback_model is not None and not stand_in_allowed(
                eff_fallback_model, models_beside(slots, cell.verifier_slot)):
            eff_fallback_model = None
        stand_ins["refusal_models"] = stand_ins_for(
            slots, cell.verifier_slot, resolve_refusal_fallback_models(run_root=ctx.run_root))
    guard = _Guard(ctx, cell, profile, capture=capture)
    try:
        outcome = reuse_or_run(cell.spec, infer=guard.dispatch, core=ctx.core, capability=cell.capability,
                               receipts_root=ctx.receipts_root, validate_final=validate, memo=_memo(ctx, cell),
                               grant_population=(
                                   (lambda core, cap: (
                                       ctx.reported_issue_population(core, cap)
                                       if cell.spec.uses_reviewer_directory(cap)
                                       else ctx.cell_population(core, cap)
                                   ))
                                   if hasattr(ctx, "cell_population")
                                   else None
                               ),
                               max_attempts=retry.max_attempts, retry_on_timeout=retry.retry_on_timeout,
                               retry_on_provider_error=retry.retry_on_provider_error,
                               retry_on_invalid_output=retry.retry_on_invalid_output,
                               backoff_seconds=retry.backoff_seconds,
                               fallback_model=eff_fallback_model,
                               response_remediation_attempts=eff_remediation,
                               request_check=request_check,
                               **stand_ins,
                               min_requests_per_turn=getattr(budgets, "min_requests_per_turn", MIN_REQUESTS_PER_TURN),
                               max_requests_per_turn=getattr(budgets, "max_requests_per_turn", MAX_REQUESTS_PER_TURN),
                               max_window_lines=getattr(budgets, "max_window_lines", DEFAULT_MAX_WINDOW_LINES),
                               accounting=guard,
                               launch_allowed=lambda: not _is_aborted(ctx)
                                   and getattr(ctx, "allow_new_calls", True)
                                   and _can_afford_cell_turn(
                                       ctx.budget,
                                       input_tokens=getattr(cell.spec, "max_input_tokens", getattr(profile, "max_input_tokens", 0)),
                                       output_tokens=getattr(cell.spec, "max_output_tokens", getattr(profile, "max_output_tokens", 0)),
                                       replay=os.environ.get(MODE_ENVIRONMENT) == "replay",
                                   ),
                               execution_context=CallContext(ctx.run_root, ctx.run_id,
                                   "job_inference_security_review", ctx.attempt_id,
                                   eff_step_id, eff_task_id,
                                   package_id=cell.spec.package_id, lane=cell.spec.lane.value))
    except CellNotLaunched:
        replay = os.environ.get(MODE_ENVIRONMENT) == "replay"
        exhausted = (
            _call_budget_exhaustion(
                ctx.budget,
                input_tokens=getattr(cell.spec, "max_input_tokens", getattr(profile, "max_input_tokens", 0)),
                output_tokens=getattr(cell.spec, "max_output_tokens", getattr(profile, "max_output_tokens", 0)),
                replay=replay,
            )
            or getattr(ctx.budget, "usage_exhausted", lambda: None)()
            or "call_reservation_denied"
        )
        reason = ("lane aborted after contract failure" if _is_aborted(ctx) else
                  "team package is not admitted" if not getattr(ctx, "allow_new_calls", True) else
                  f"job budget exhausted ({exhausted})")
        cell.record, gap = _not_launched(cell, reason)
        cell.outcome = CellOutcome(cell.record, None, (gap,), (), (), False, {})
        completed(cell.outcome, 0)
        return
    except IntegrityError:
        _mark_aborted(ctx)
        raise
    except RetrievalGap:
        raise
    except Exception as exc:
        _mark_aborted(ctx)
        if shows_machine_fault(exc):
            raise  # As an IntegrityError the step would not run again.
        raise IntegrityError(f"review execution contract failed: {type(exc).__name__}") from exc
    if outcome.reused:
        work_finished()
    elif outcome.counts.get("queries"):
        ctx.budget.charge(retrieval_queries=int(outcome.counts["queries"]))
    if guard.active_started:
        terminal_receipt = outcome.receipt_paths[-1]
        ctx.budget.pause_execution(guard.owner_id, cessation_evidence=(
            f"{terminal_receipt.relative_to(ctx.run_root).as_posix()}#sha256={file_sha256(terminal_receipt)}"))
    cell.outcome, cell.record = outcome, outcome.record
    completed(outcome, guard.dispatches)


def _memo(ctx: ReviewContext, cell: _Cell) -> Memo | None:
    """The run's result memo for a claim-bound blue cell of a configured role; never for red, the blind
    verifier (R6: no shared cache entry) or the judge."""
    if ctx.result_cache is None:
        return None
    memo = ctx.settings.result_cache
    if (not memo.enabled or cell.spec.role is not Role.BLUE_TEAM_REFUTER
            or cell.spec.task not in memo.roles or not cell.spec.claim_id):
        return None
    return Memo(ctx.result_cache, ctx.run_id)


def _seen(cell: _Cell) -> set[str]:
    if cell.outcome is None or not cell.outcome.receipt_paths:
        return set()
    receipt = json.loads(Path(cell.outcome.receipt_paths[-1]).read_text(encoding="utf-8"))
    return set(receipt.get("seen_identities", ()))


def _warrants_enabled(ctx: Any) -> bool:
    settings = getattr(ctx, "settings", None)
    policy = getattr(settings, "warrant_policy", None)
    return bool(getattr(policy, "enabled", False))


def _r3_tiebreak_enabled(ctx: Any) -> bool:
    settings = getattr(ctx, "settings", None)
    judge = getattr(settings, "judge", None)
    return bool(getattr(judge, "r3_tiebreak_enabled", False))


def _warrant_scope(work: PackageWork) -> WarrantScope:
    scope = work.document.get("scope") if isinstance(work.document, Mapping) else {}
    if not isinstance(scope, Mapping):
        scope = {}
    operation = scope.get("operation")
    op_id = operation.get("operation_id") if isinstance(operation, Mapping) else None
    build_id = scope.get("build_unit_id")
    snapshot = work.document.get("target_snapshot") if isinstance(work.document, Mapping) else None
    return WarrantScope(
        target_snapshot=str(snapshot) if isinstance(snapshot, str) and snapshot else None,
        build_scope_id=str(build_id) if isinstance(build_id, str) and build_id else None,
        operation_id=str(op_id) if isinstance(op_id, str) and op_id else None,
    )


_BLIND_ANALYST_CONSTRUCT_KINDS: frozenset[str] = frozenset({
    "symbol",
    "source_span",
    "ast_node",
    "ir_entity",
    "binary_function",
    "binary_call_site",
    "executable",
    "build_artifact",
    "evidence_artifact",
})

_BLIND_GRAPH_CONSTRUCT_KINDS: frozenset[str] = frozenset({
    "sink_site",
    "call_site",
    "entry_point",
})

_BLIND_GRAPH_CONSTRUCT_PREDICATES: frozenset[Predicate] = frozenset({
    Predicate.AFFECTED_CONSTRUCT,
    Predicate.ATTACKER_INPUT_CONTROL,
    Predicate.SOURCE_TO_SINK_REACHABILITY,
    Predicate.MISSING_OR_INEFFECTIVE_GUARD,
})

_NUMERIC_GUARD_PREDICATES: frozenset[SecurityPredicate] = frozenset({
    SecurityPredicate.MEMORY_CORRUPTION,
    SecurityPredicate.OUT_OF_BOUNDS_READ,
    SecurityPredicate.INTEGER_ERROR,
})


def _uses_blind_construct_admissibility(cell: Any) -> bool:
    role = getattr(getattr(cell, "spec", None), "role", None)
    if role in {Role.INDEPENDENT_VERIFIER, Role.HYPOTHESIS_HUNTER}:
        return True
    return bool(getattr(getattr(cell, "capability", None), "scanner_blind", False))


def _is_direct_eligible_graph_construct(core: Any, entity_id: str, entity_kind: str) -> bool:
    if entity_kind not in _BLIND_GRAPH_CONSTRUCT_KINDS or core is None:
        return False
    try:
        rows = core.find(identity=entity_id, limit=1).get("results", ())
    except Exception as exc:
        raise_machine_fault(exc)
        return False
    if not rows:
        return False
    payload = rows[0].get("payload")
    if not isinstance(payload, Mapping):
        return False
    if payload.get("schema") != GRAPH_FACT_SCHEMA or payload.get("family") != entity_kind:
        return False
    block = payload.get("admissibility")
    if not isinstance(block, Mapping) or block.get("rule") != GRAPH_FACT_ADMISSIBILITY_RULE:
        return False
    if block.get("direct_eligible") is not True or list(block.get("ineligibility_reasons") or ()) != []:
        return False
    return not graph_ineligibility_reasons(payload)


def _rebind_relation(
    core: Any,
    rel: EvidenceRelation,
    *,
    admissibility: Admissibility,
    kind: RelationKind | None = None,
    reason: str | None | object = ...,
) -> EvidenceRelation:
    eff_kind = rel.kind if kind is None else kind
    eff_reason = rel.reason if reason is ... else reason
    body: dict[str, Any] = {
        "claim_id": rel.claim_id,
        "predicate": rel.predicate.value,
        "kind": eff_kind.value,
        "entity_id": rel.entity_id,
        "entity_kind": rel.entity_kind,
        "admissibility": admissibility.value,
        "shard_id": rel.shard_id,
        "content_sha256": rel.content_sha256,
        "locator": rel.locator,
        "complete": rel.complete,
        "producing_cell_id": rel.producing_cell_id,
        "retrieval_receipt_sha256": rel.retrieval_receipt_sha256,
        "manifest_sha256": getattr(core, "manifest_sha256", ""),
        "admissibility_rules": ADMISSIBILITY_RULES_VERSION,
        "predicate_admission": predicate_admission.VERSION,
    }
    if eff_reason is not None:
        body["reason"] = eff_reason
    return replace(
        rel,
        relation_id=make_id("evidence_relation", 1, body),
        kind=eff_kind,
        admissibility=admissibility,
        reason=eff_reason,
    )


def _qualify_blind_construct_relation(
    core: Any,
    rel: EvidenceRelation,
    claim: Claim,
    requested_kind: RelationKind,
    *,
    role: Role,
    name_bound_check: bool = False,
    cited: Collection[str] = (),
) -> EvidenceRelation:
    """Qualify scanner-blind / blind-verifier construct citations while preserving numeric-reasoning-guardrail/1.

    ``name_bound_check`` records why no machine check backs a cited missing bound, for the decision over several
    verifiers; ``cited`` are the entities the same answer cites. The citation stays unqualified.
    """
    if not rel.complete or rel.predicate is Predicate.SECURITY_IMPACT:
        return rel
    if rel.admissibility in {Admissibility.DIRECT, Admissibility.DIRECT_FOR_MAPPED_PREDICATE}:
        if (
            requested_kind is RelationKind.CONTRADICTS
            and rel.kind is RelationKind.QUALIFIES
            and rel.entity_kind not in {"guard_fact", "range_fact"}
        ):
            return _rebind_relation(core, rel, admissibility=rel.admissibility, kind=RelationKind.CONTRADICTS, reason=None)
        return rel

    is_num = (
        is_numeric_weakness(claim.weakness_cwe)
        or claim.security_predicate in _NUMERIC_GUARD_PREDICATES
    )
    if rel.predicate is Predicate.MISSING_OR_INEFFECTIVE_GUARD and is_num:
        check = bound_check(core, rel, claim, cited=cited) if name_bound_check else None
        return rel if check is None else _rebind_relation(core, rel, admissibility=rel.admissibility, reason=check.value)

    can_upgrade = False
    if rel.entity_kind in _BLIND_ANALYST_CONSTRUCT_KINDS and rel.admissibility is Admissibility.ANALYST_ASSESSED:
        can_upgrade = True
    elif (
        rel.entity_kind in _BLIND_GRAPH_CONSTRUCT_KINDS
        and rel.predicate in _BLIND_GRAPH_CONSTRUCT_PREDICATES
        and _is_direct_eligible_graph_construct(core, rel.entity_id, rel.entity_kind)
    ):
        can_upgrade = True

    if not can_upgrade:
        return rel

    if requested_kind is RelationKind.CONTRADICTS and role in {Role.INDEPENDENT_VERIFIER, Role.BLUE_TEAM_REFUTER}:
        return _rebind_relation(
            core,
            rel,
            admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE,
            kind=RelationKind.CONTRADICTS,
            reason=None,
        )

    if requested_kind is RelationKind.SUPPORTS and rel.kind is RelationKind.SUPPORTS:
        return _rebind_relation(
            core,
            rel,
            admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE,
        )

    return rel


def _relations(ctx: ReviewContext, cell: _Cell, claim_id: str, items: Iterable[Mapping[str, Any]],
               seen: set[str], *, claim: Claim | None = None, scope: WarrantScope | None = None,
               warrants: dict[str, PredicateWarrant] | None = None) -> tuple[list[EvidenceRelation], list[Gap]]:
    relations: list[EvidenceRelation] = []
    gaps: list[Gap] = []
    allowed = ROLE_RELATION_KINDS[cell.spec.role]
    receipt = cell.record.receipt_sha256 if cell.record else None
    warrants_enabled = _warrants_enabled(ctx) and claim is not None
    qualify_blind = not warrants_enabled and claim is not None and _uses_blind_construct_admissibility(cell)
    name_bound_check = cell.spec.role is Role.INDEPENDENT_VERIFIER and bool(_verifier_slots(ctx))
    items = list(items)
    cited = {str(item["entity_id"]) for item in items if item["kind"] == RelationKind.SUPPORTS.value}
    for item in items:
        kind = RelationKind(item["kind"])
        predicate = Predicate(item["predicate"])
        if kind not in allowed:
            gaps.append(make_gap(GapClass.SCHEMA_ERROR, cell.cell_id,
                                 f"relation kind {kind.value} is outside the {cell.spec.role.value} authority",
                                 predicate=predicate))
            continue
        entity = str(item["entity_id"])
        if warrants_enabled and claim is not None:
            warranted = resolve_warranted_relation(
                ctx.core, claim=claim, predicate=predicate, kind=kind, entity_id=entity,
                producing_cell_id=cell.cell_id, retrieval_receipt_sha256=receipt if entity in seen else None,
                rule_predicates=ctx.rule_predicates.get(entity, ()), role=cell.spec.role.value, scope=scope)
            if isinstance(warranted, Gap):
                gaps.append(warranted)
            else:
                relation, warrant = warranted
                relations.append(relation)
                if warrants is not None:
                    warrants[relation.relation_id] = warrant
        else:
            resolved = resolve_relation(ctx.core, claim_id=claim_id, predicate=predicate, kind=kind, entity_id=entity,
                                        producing_cell_id=cell.cell_id,
                                        retrieval_receipt_sha256=receipt if entity in seen else None,
                                        rule_predicates=ctx.rule_predicates.get(entity, ()),
                                        role=cell.spec.role.value)
            if isinstance(resolved, EvidenceRelation):
                if qualify_blind and claim is not None:
                    resolved = _qualify_blind_construct_relation(
                        ctx.core, resolved, claim, kind, role=cell.spec.role, name_bound_check=name_bound_check,
                        cited=cited)
                relations.append(resolved)
            else:
                gaps.append(resolved)
    return relations, gaps


def _requests(cell: _Cell, claim_id: str, items: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    found = []
    for item in items:
        body = {"claim_id": claim_id, "predicate": item["predicate"], "requested_kind": item["requested_kind"],
                "anchors": sorted(item.get("anchors", ())), "origin_cell_id": cell.cell_id,
                "round": cell.spec.round}
        body.update({key: item[key] for key in ("question", "specialist") if item.get(key) is not None})
        found.append({**body, "request_id": make_id("evidence_request", 1, body)})
    return found


def _narratives(result: Mapping[str, Any]) -> list[str]:
    """Blue prose (rationales) that must never reach the blind verifier (R6 markers)."""
    texts = [str(result.get("rationale", ""))]
    texts.extend(str(item.get("rationale", "")) for item in result.get("proposed_relations", ()))
    return _markers(texts)


def _markers(texts: Iterable[str]) -> list[str]:
    return [text for text in texts if len(text.strip()) >= MIN_MARKER_CHARACTERS]


def _red_relations(ctx: ReviewContext, cell: _Cell, claim_id: str, red: Mapping[str, Any],
                   proposal: Mapping[str, Any], seen: set[str], *, claim: Claim | None = None,
                   scope: WarrantScope | None = None,
                   warrants: dict[str, PredicateWarrant] | None = None) -> tuple[list[EvidenceRelation], list[Gap]]:
    """Relations for one red proposal: its cited references and its observed taint hops.

    ``nominates`` references and hops whose basis is ``analyst_hypothesis`` never become relations.
    Every other citation is re-resolved through ``resolve_relation`` (accepted graph facts included);
    a cited shard or source locator that disagrees with the re-resolved entity is an ``evidence_gap``.
    """
    relations: list[EvidenceRelation] = []
    gaps: list[Gap] = []
    for citation in red_discovery.proposal_citations(red, proposal):
        if citation.kind is None:
            continue
        candidates: dict[str, PredicateWarrant] = {}
        found, failed = _relations(ctx, cell, claim_id, [{"kind": citation.kind.value, "entity_id": citation.entity_id,
                                                          "predicate": citation.predicate.value}], seen,
                                   claim=claim, scope=scope, warrants=candidates if warrants is not None else None)
        gaps.extend(failed)
        for relation in found:
            mismatch = _citation_mismatch(ctx, relation, citation)
            if mismatch is None:
                relations.append(relation)
                if warrants is not None and relation.relation_id in candidates:
                    warrants[relation.relation_id] = candidates[relation.relation_id]
            else:
                gaps.append(make_gap(GapClass.EVIDENCE_GAP, claim_id, mismatch, predicate=relation.predicate))
    return relations, gaps


def _citation_mismatch(ctx: ReviewContext, relation: EvidenceRelation, citation: Citation) -> str | None:
    if citation.shard_id is not None and citation.shard_id != relation.shard_id:
        return "cited shard is not the accepted shard the entity re-resolves to"
    if citation.shard_sha256 is not None and citation.shard_sha256 != ctx.shard_sha256(relation.shard_id):
        return "cited shard hash does not match the accepted manifest"
    if citation.locator.get("kind") == "source_line":
        location = ctx.location(relation.entity_id)
        if location is None:
            return "source-line locator cites an entity without an accepted source location"
        if (citation.locator["path"], citation.locator["file_sha256"]) != (location.get("path"),
                                                                           location.get("file_sha256")):
            return "source-line locator names a different file than the re-resolved entity"
        if (int(citation.locator["end_line"]) < int(location.get("start_line", 0)) or
                int(citation.locator["start_line"]) > int(location.get("end_line", 0))):
            return "source-line locator lies outside the re-resolved entity's lines"
    return None


def _worker_gap(cell: _Cell, item: Mapping[str, Any]) -> Gap:
    """A gap the red worker named: missing or partial coverage, never evidence of a clean target."""
    gap_class = GapClass.EVIDENCE_GAP if item["kind"] in ("unresolved", "ambiguous") else GapClass.COVERAGE_GAP
    return make_gap(gap_class, cell.cell_id, f"worker_named_gap:{item['kind']}:{item['local_id']}: {item['scope']}")


# ------------------------------------------------------------------------------------------------
# Routing


_LANGUAGE_TAGS = {"c": "lang:c", "c++": "lang:cpp", "cpp": "lang:cpp", "c#": "lang:csharp", "csharp": "lang:csharp",
                  "python": "lang:python", "java": "lang:java", "kotlin": "lang:kotlin", "go": "lang:go",
                  "rust": "lang:rust", "javascript": "lang:javascript", "typescript": "lang:typescript",
                  "php": "lang:php", "swift": "lang:swift", "c-cpp-header": "lang:c-cpp-header"}


def _is_sca_lead_package(document: Mapping[str, Any]) -> bool:
    if document.get("lead_family") == "dependency_advisory":
        return True
    menu = document.get("lead_menu")
    return bool(menu) and isinstance(menu, Sequence) and all(
        isinstance(item, Mapping) and item.get("lead_family") == "dependency_advisory"
        for item in menu
    )


def _lead_persona(covers: Mapping[str, Any], document: Mapping[str, Any], tags: Mapping[str, float]) -> dict[str, Any]:
    """The specialist of a finding-lead package. The package names every tag it was built with by how near it is to
    its leads; ``tags``, those of its context entries, stand in for a document without that record."""
    near = document.get("routing_tags") or {"file": sorted(tag for tag in tags if not tag.startswith("cwe:"))}
    return route_persona(covers, leads=[row for row in document.get("lead_menu") or () if isinstance(row, Mapping)],
                         line_tags=near.get("line", ()), location_tags=near.get("file", ()),
                         component_tags=near.get("component", ()))


def _apply_sca_lead_routing(
    covers: Mapping[str, Any],
    document: Mapping[str, Any],
    routing: dict[str, Any],
    *,
    lead_cwes: list[str],
    tags: Mapping[str, float],
    gaps: list[Gap],
    package_id: str,
) -> bool:
    if not _is_sca_lead_package(document):
        return False
    fallback_persona = route_persona(covers, leads=[{"rule_cwe": lead_cwes}],
                                     location_tags=sorted(tag for tag in tags if not tag.startswith("cwe:")))
    selected_persona = (
        DEFAULT_SCA_PERSONA
        if DEFAULT_SCA_PERSONA in covers
        else str(fallback_persona["persona"])
    )
    matched = sorted({*fallback_persona.get("matched_tags", ()), "cwe:1395"})
    routing.update(
        persona=selected_persona,
        persona_basis="lead_family:dependency_advisory",
        matched_tags=matched,
        review_lens=resolve_sca_review_lens("dependency_advisory"),
    )
    return True


def route(ctx: ReviewContext, work: PackageWork) -> dict[str, Any]:
    """persona-routing/2 and stack-routing/1 for one package, with every basis recorded."""
    document = work.document
    scope = document["scope"]
    languages: dict[str, float] = {}
    for identity in scope.get("source_ids", ()):
        language = ctx.source_languages.get(identity)
        if language and (tag := _LANGUAGE_TAGS.get(language.lower())):
            languages[tag] = languages.get(tag, 0.0) + 1.0
    for language in ctx.build_unit_languages.get(str(scope.get("build_unit_id")), ()):
        if tag := _LANGUAGE_TAGS.get(language.lower()):
            languages[tag] = languages.get(tag, 0.0) + 1.0
    tags: dict[str, float] = {}
    for entry in document.get("context", ()):
        if entry.get("kind") == "tag_assignment" and (name := entry.get("tag") or ctx.entity_name(entry["id"])):
            tags[name] = tags.get(name, 0.0) + 1.0
    lead_cwes = sorted({cwe for lead in document.get("lead_menu", ()) for cwe in lead.get("rule_cwe", ())})
    if _is_sca_lead_package(document) and not lead_cwes:
        lead_cwes = ["CWE-1395"]
    for cwe in lead_cwes:
        tag = "cwe:" + cwe.split("-", 1)[-1].lstrip("0")
        tags[tag] = tags.get(tag, 0.0) + 1.0
    subject = sorted(tag for tag in tags if tag.startswith(("infra:", "func:")))
    facets = sorted(tag for tag in tags if tag.split(":", 1)[0] in FACET_NAMESPACES)
    components = sorted(tag for tag in tags if tag.startswith("component:"))
    build_facts: set[str] = set()
    interfaces: set[str] = set()
    fact_refs: set[str] = set()
    for entry in document.get("context", ()):
        if entry.get("kind") not in {"build_unit", "build_action", "component"}:
            continue
        with retrieval_caller(job_id="job_inference_security_review", caller_kind="package_assembly", if_unset=True):
            rows = ctx.core.find(identity=entry["id"], limit=1)["results"]
        if not rows:
            continue
        payload = rows[0].get("payload") or {}
        for field_name, destination in (("build_facts", build_facts), ("interfaces", interfaces)):
            facts = payload.get(field_name, ())
            if isinstance(facts, (list, tuple)):
                destination.update(item for item in facts if isinstance(item, str))
                if facts:
                    fact_refs.add(entry["id"])
    build = (document.get("neighborhood") or {}).get("build") or {}
    flags = set(build.get("flags", ()))
    for flag, fact in (("-ffreestanding", "freestanding"), ("-nostdlib", "no-libc")):
        if flag in flags:
            build_facts.add(fact)
            fact_refs.add(build["ref"])
    if build.get("compiler") in {"emcc", "em++", "emcc.py"}:
        build_facts.add("wasm")
        fact_refs.add(build["ref"])
    stack = route_stack(languages=languages, components=components, build_facts=build_facts,
                        interfaces=interfaces, subject_tags=subject, facet_tags=facets)
    gaps: list[Gap] = []
    if stack.get("routing_gap"):
        gaps.append(make_gap(GapClass.ROUTING_GAP, f"{work.package_id}:routing:stack", stack.get("reason", "")))
    routing: dict[str, Any] = {"stack": stack["stack"], "stack_basis": stack["basis"], "tags": sorted(tags),
                               "facets": facets,
                               "round": work.round_index, "fact_refs": sorted(fact_refs),
                               "exploration": _exploratory(work)}
    if work.lane is Lane.LEAD:
        if not _apply_sca_lead_routing(
            ctx.covers,
            document,
            routing,
            lead_cwes=lead_cwes,
            tags=tags,
            gaps=gaps,
            package_id=work.package_id,
        ):
            persona = _lead_persona(ctx.covers, document, tags)
            routing.update(persona=persona["persona"], persona_basis=persona["basis"],
                           matched_tags=persona["matched_tags"])
            if persona.get("routing_gap"):
                gaps.append(make_gap(GapClass.ROUTING_GAP, f"{work.package_id}:routing:persona",
                                     persona.get("reason", "")))
    else:
        # Graph-backed strategies unlock per unit, from the families accepted for the package scope.
        sources = unit_sources(ctx.available_sources, (document.get("retrieval") or {}).get("graph_families", ()))
        if any(item["state"] == ClaimState.CONFIRMED.value for item in work.known_claims):
            sources = (*sources, "confirmed_claims")
        panel = hunt_panel(ctx.covers, unit_tags=tags, available_sources=sources, round_index=work.round_index,
                           size=ctx.settings.teams.red_per_team)
        routing.update(persona=panel["cells"][0]["persona"], panel=panel["cells"], panel_rule=panel["rule"])
        for item in panel["gaps"]:
            gaps.append(make_gap(GapClass.COVERAGE_GAP, f"{work.package_id}:strategy:{item['strategy']}",
                                 item["reason"]))
        if panel.get("routing_gap"):
            gaps.append(make_gap(GapClass.ROUTING_GAP, f"{work.package_id}:routing:panel",
                                 "panel_includes_generalist"))
        routing["strategy_gaps"] = list(panel["gaps"])
        expected_strategies = {"sink_up", "entry_down", "control_gap"}
        if work.round_index:
            expected_strategies.add("variant")
        accounted = {item["strategy"] for item in panel["cells"]} | {item["strategy"] for item in panel["gaps"]}
        for strategy in sorted(expected_strategies - accounted):
            item = {"strategy": strategy, "reason": "panel_size_cutoff", "gap_class": GapClass.COVERAGE_GAP.value}
            routing["strategy_gaps"].append(item)
            gaps.append(make_gap(GapClass.COVERAGE_GAP, f"{work.package_id}:strategy:{strategy}",
                                 item["reason"], round=work.round_index))
        routing["expected_strategies"] = sorted(expected_strategies)
    expected = [item["persona"] for item in rank_personas(ctx.covers, tags) if item["score"] > 0]
    selected_personas = {item["persona"] for item in routing.get("panel", ())} or {routing["persona"]}
    routing["expected_personas"] = expected
    routing["missing_personas"] = sorted(set(expected) - selected_personas)
    for persona_id in routing["missing_personas"]:
        gaps.append(make_gap(GapClass.COVERAGE_GAP, f"{work.package_id}:specialist:{persona_id}",
                             "expected_specialist_not_scheduled", round=work.round_index))
    routing["gaps"] = gaps
    return routing


_CRYPTO_PERSONA = "cryptography_data_protection"
_CRYPTO_CWE_NUMBERS: frozenset[str] = frozenset({
    "208", "256", "259", "261", "295", "296", "297", "310", "311", "312", "319",
    "320", "321", "322", "323", "324", "325", "326", "327", "328", "329", "330",
    "331", "335", "338", "345", "347", "522", "759", "760", "798", "916", "1240",
})
_CRYPTO_TAG_PREFIXES: tuple[str, ...] = ("func:crypto:", "func:secrets:")
_CRYPTO_EXACT_TAGS: frozenset[str] = frozenset({
    "role:crypto", "asset:keys", "asset:credentials", "asset:session-tokens",
})
_NON_CRYPTO_GENERIC_TAGS: frozenset[str] = frozenset({"role:logging", "asset:pii"})
_CRYPTO_EXACT_TOKENS: frozenset[str] = frozenset({
    "crypt", "crypto", "cryptography", "encrypt", "encrypted", "encryption",
    "decrypt", "decrypted", "decryption", "hmac", "sha", "sha1", "sha2", "sha3",
    "sha224", "sha256", "sha384", "sha512", "md4", "md5", "aes", "aes128", "aes192",
    "aes256", "des", "3des", "rc4", "chacha", "chacha20", "poly1305", "rsa", "dsa",
    "ecdsa", "ecdh", "ed25519", "x25519", "jwt", "jwk", "jwks", "tls", "mtls", "dtls",
    "ssl", "openssl", "boringssl", "mbedtls", "wolfssl", "libsodium", "evp", "x509",
    "pkcs", "pkcs1", "pkcs7", "pkcs8", "pkcs11", "pkcs12", "cert", "certs",
    "certificate", "certificates", "cipher", "ciphers", "ciphertext", "digest",
    "digests", "nonce", "nonces", "iv", "ivs", "pbkdf", "pbkdf2", "hkdf", "kdf",
    "bcrypt", "argon", "argon2", "argon2i", "argon2id", "scrypt", "rand", "srand",
    "urandom", "getrandom", "random", "randint", "randbytes", "securerandom",
    "csprng", "prng", "secret", "secrets", "key", "keys", "pubkey", "privkey",
    "keypair", "keystore", "sign", "signed", "signer", "signing", "signature",
    "signatures", "verify", "verified", "verifier", "verification", "token", "tokens",
    "crc", "crc8", "crc16", "crc32", "crc64",
})
_CRYPTO_TOKEN_PREFIXES: tuple[str, ...] = (
    "crypt", "encrypt", "decrypt", "hmac", "pbkdf", "bcrypt", "scrypt", "argon2",
    "x509", "ecdsa", "ed25519",
)
_CAMEL_UPPER_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_CAMEL_LOWER_RE = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _cwe_is_crypto(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    cleaned = value.strip().upper()
    for prefix in ("CWE-", "CWE:"):
        if cleaned.startswith(prefix):
            return cleaned[len(prefix):].lstrip("0") in _CRYPTO_CWE_NUMBERS
    return False


def _text_has_crypto_keyword(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    stripped = value.strip()
    if stripped.startswith("asr:") or _HEX64_RE.fullmatch(stripped):
        return False
    split_upper = _CAMEL_UPPER_RE.sub(r"\1_\2", stripped)
    split_all = _CAMEL_LOWER_RE.sub(r"\1_\2", split_upper).lower()
    words = [tok for tok in _NON_ALNUM_RE.split(split_all) if tok]
    for idx, word in enumerate(words):
        if word in _CRYPTO_EXACT_TOKENS or word.startswith(_CRYPTO_TOKEN_PREFIXES):
            return True
        if idx + 1 < len(words):
            nxt = words[idx + 1]
            if (word == "md" and nxt in {"4", "5"}) or (
                word == "sha" and nxt in {"1", "2", "3", "224", "256", "384", "512"}
            ):
                return True
    return False


def _tag_is_crypto(tag: Any) -> bool:
    if not isinstance(tag, str) or not tag:
        return False
    lowered = tag.strip().lower()
    if lowered in _NON_CRYPTO_GENERIC_TAGS or lowered.startswith("func:telemetry:"):
        return False
    if lowered.startswith("cwe:"):
        return _cwe_is_crypto(lowered)
    if lowered in _CRYPTO_EXACT_TAGS or lowered.startswith(_CRYPTO_TAG_PREFIXES):
        return True
    if ":" in lowered:
        ns, rest = lowered.split(":", 1)
        return False if ns in {"lang", "exposure", "trust"} else _text_has_crypto_keyword(rest)
    return _text_has_crypto_keyword(lowered)


def _neighborhood_has_crypto_signal(nb: Any) -> bool:
    if not isinstance(nb, Mapping):
        return False
    fn = nb.get("function")
    if isinstance(fn, Mapping) and (
        _text_has_crypto_keyword(fn.get("name")) or _text_has_crypto_keyword(fn.get("path"))
    ):
        return True
    for section in ("sinks", "entries", "guards", "ranges", "callers", "callees", "flows"):
        for row in nb.get(section) or ():
            if not isinstance(row, Mapping):
                continue
            if _cwe_is_crypto(row.get("cwe_family")):
                return True
            for key in ("sink_class", "name", "symbol_name", "callee", "caller", "summary", "expression", "guard", "path"):
                if _text_has_crypto_keyword(row.get(key)):
                    return True
    return False


def _package_has_crypto_signal(
    ctx: Any, work: PackageWork, routing: Mapping[str, Any], *, view: PackageView | None = None,
) -> bool:
    for tag_list_key in ("tags", "matched_tags", "facets"):
        if any(_tag_is_crypto(t) for t in (routing.get(tag_list_key) or ())):
            return True
    for item in routing.get("panel") or ():
        if isinstance(item, Mapping) and item.get("persona") == _CRYPTO_PERSONA:
            if any(_tag_is_crypto(t) for t in (item.get("matched_tags") or ())):
                return True
    if routing.get("persona") == _CRYPTO_PERSONA and routing.get("persona_basis") in {"lead_cwe", "lead_rule"}:
        return True
    for seed in work.known_claims:
        if isinstance(seed, Mapping) and (
            seed.get("security_predicate") == SecurityPredicate.CRYPTO_WEAKNESS.value
            or _cwe_is_crypto(seed.get("weakness_cwe"))
        ):
            return True
    doc = work.document if isinstance(work.document, Mapping) else {}
    unit_facets = doc.get("unit_facets")
    if isinstance(unit_facets, Mapping):
        for fvals in unit_facets.values():
            if isinstance(fvals, (list, tuple)) and any(_tag_is_crypto(ft) for ft in fvals):
                return True
    cached_names = getattr(ctx, "_names", None) or {}
    for entry in doc.get("context") or ():
        if isinstance(entry, Mapping) and entry.get("kind") == "tag_assignment":
            if _tag_is_crypto(entry.get("tag") or entry.get("name") or cached_names.get(entry.get("id"))):
                return True
    for lead in doc.get("lead_menu") or ():
        if isinstance(lead, Mapping):
            if any(_cwe_is_crypto(c) for c in (lead.get("rule_cwe") or ())):
                return True
            if any(_text_has_crypto_keyword(lead.get(k)) for k in ("rule_id", "native_rule_id", "message", "lead_family")):
                return True
    scope = doc.get("scope")
    if isinstance(scope, Mapping):
        if any(_text_has_crypto_keyword(scope.get(k)) for k in ("path", "function_name", "symbol_name")):
            return True
        if any(_text_has_crypto_keyword(p) for p in (scope.get("paths") or ())):
            return True
        op = scope.get("operation")
        if isinstance(op, Mapping) and any(_text_has_crypto_keyword(op.get(k)) for k in ("name", "path", "route", "summary")):
            return True
    if _neighborhood_has_crypto_signal(doc.get("neighborhood")):
        return True
    if view is not None:
        if any(_text_has_crypto_keyword(p) for p in view.locator_paths):
            return True
        vdoc = view.document if isinstance(view.document, Mapping) else {}
        if _neighborhood_has_crypto_signal(vdoc.get("neighborhood")):
            return True
        for lead in vdoc.get("leads") or ():
            if isinstance(lead, Mapping):
                if any(_cwe_is_crypto(c) for c in (lead.get("cwe") or ())):
                    return True
                if any(_text_has_crypto_keyword(lead.get(k)) for k in ("rule", "message", "family")):
                    return True
                for wk in lead.get("weaknesses") or ():
                    if isinstance(wk, Mapping) and (_cwe_is_crypto(wk.get("cwe")) or _text_has_crypto_keyword(wk.get("name"))):
                        return True
        for tag_row in vdoc.get("tags") or ():
            if isinstance(tag_row, Mapping) and (_tag_is_crypto(tag_row.get("tag")) or _tag_is_crypto(tag_row.get("name"))):
                return True
        source_rows = vdoc.get("source") or ()
        for srow in source_rows:
            if isinstance(srow, Mapping):
                if _text_has_crypto_keyword(srow.get("path")):
                    return True
                for line in srow.get("text") or ():
                    if isinstance(line, str) and _text_has_crypto_keyword(line.split("| ", 1)[-1] if "| " in line else line):
                        return True
        if not source_rows and isinstance(scope, Mapping):
            src_ids = scope.get("source_ids") or ()
            core = getattr(ctx, "core", None)
            if src_ids and hasattr(core, "read_source_lines"):
                for src_id in src_ids:
                    try:
                        located, _ = core.read_source_lines(identity=src_id)
                    except Exception as exc:
                        raise_machine_fault(exc)
                        located = None
                    if isinstance(located, Mapping):
                        loc = located.get("location")
                        if isinstance(loc, Mapping) and _text_has_crypto_keyword(loc.get("path")):
                            return True
                        if any(_text_has_crypto_keyword(ln) for ln in located.get("lines") or ()):
                            return True
    return False


def _select_hunt_panel_items(
    ctx: Any, work: PackageWork, routing: Mapping[str, Any], *, view: PackageView | None = None,
) -> list[Mapping[str, Any]]:
    panel_all = list(routing.get("panel") or ())
    limit = max(1, int(ctx.settings.teams.red_per_team))
    panel_slice = panel_all[:limit]
    if not any(item.get("persona") == _CRYPTO_PERSONA for item in panel_slice):
        return panel_slice
    if _package_has_crypto_signal(ctx, work, routing, view=view):
        return panel_slice
    kept = [item for item in panel_slice if item.get("persona") != _CRYPTO_PERSONA]
    if kept:
        return kept
    for backup in panel_all[limit:]:
        if backup.get("persona") != _CRYPTO_PERSONA:
            return [{
                **dict(panel_slice[0]),
                "persona": backup["persona"],
                "persona_basis": backup.get("persona_basis", panel_slice[0].get("persona_basis")),
                "matched_tags": list(backup.get("matched_tags", ())),
            }]
    return panel_slice


def _evidence_sha256(counted: Iterable[EvidenceRelation]) -> str:
    """What the counted evidence of an accepted seed says, without the receipts it was read from."""
    return sha256_hex(sorted([item.entity_id, item.predicate.value, item.kind.value, item.admissibility.value,
                              item.content_sha256, item.complete] for item in counted))


def _red_cells(ctx: ReviewContext, work: PackageWork, routing: Mapping[str, Any]) -> list[_Cell]:
    view = ctx.package_view(work)
    fulfilled_entities = {
        str(cit["entity_id"])
        for item in work.fulfilled_evidence
        for cit in item.get("resolved_citations", ())
        if cit.get("entity_id")
    }
    entities = sorted({identity for seed in work.known_claims for identity in seed["evidence_entities"]}
                      | {identity for request in work.pending_requests for identity in request["anchors"]}
                      | fulfilled_entities)
    view, labels = view.with_extra(entities)
    known = [{key: value for key, value in seed.items()
              if key not in {"evidence_entities", "affected_entities", *_SEED_LEDGER_IDS}}
             | {"affected_labels": [labels.get(identity, "?") for identity in seed["affected_entities"]],
                "evidence_labels": [labels.get(identity, "?") for identity in seed["evidence_entities"]]}
             for seed in work.known_claims]
    requests = [{key: value for key, value in item.items() if key != "anchors"}
                | {"anchors": [labels[identity] for identity in item["anchors"]]}
                for item in work.pending_requests]
    fulfilled = _bound_fulfilled_evidence([
        {**dict(item),
         "resolved_citations": [
             {**dict(cit), "label": labels.get(str(cit["entity_id"]), "?")}
             for cit in item.get("resolved_citations", ())
         ]}
        for item in work.fulfilled_evidence
    ])
    extra_input = {"fulfilled_evidence": fulfilled} if fulfilled else {}
    if work.lane is Lane.LEAD:
        document = _routed(view, routing, routing["persona"])
        return [_cell(ctx, work, routing, role=Role.RED_TEAM_ANALYST, persona=routing["persona"], task=lens,
                      kind="red", view=view, extra_entities=tuple(sorted(fulfilled_entities)),
                      task_input={"package": document, "lens": lens, "round": work.round_index,
                                  "known_claims": known,
                                  "evidence_requests": requests,
                                  "prior_claim_ids": list(work.prior_claim_ids),
                                  **extra_input})
                for lens in LEAD_LENSES[:ctx.settings.teams.red_per_team]]
    return [_cell(ctx, work, routing, role=Role.HYPOTHESIS_HUNTER, persona=item["persona"], task=item["strategy"],
                  kind="red", strategy=item["strategy"], view=view, extra_entities=tuple(sorted(fulfilled_entities)),
                  task_input={"package": _routed(view, routing, item["persona"]), "strategy": item["strategy"],
                              "round": work.round_index, "known_claims": known,
                              "evidence_requests": requests,
                              "prior_claim_ids": list(work.prior_claim_ids),
                              "variant_seeds": [dict(seed) for seed in known
                                                if seed["state"] == ClaimState.CONFIRMED.value],
                              **extra_input})
            for item in _select_hunt_panel_items(ctx, work, routing, view=view)]


# ------------------------------------------------------------------------------------------------
# One team


def _record(result: TeamResult, cell: _Cell) -> None:
    assert cell.record is not None and cell.outcome is not None
    result.cells.append(cell.record)
    if cell.assignment is not None:
        result.hunter_assignments[cell.record.cell_id] = {**cell.assignment, "reused": cell.outcome.reused}
    result.gaps.extend(cell.outcome.gaps)
    result.security_events.extend(cell.outcome.security_events)
    result.capabilities.append({"cell_id": cell.record.cell_id, "role": cell.spec.role.value,
                                "package_id": cell.spec.package_id, **cell.capability.body(),
                                "entities": cell.capability.entities,   # the package's shared tuple, not a copy
                                "capability_sha256": cell.capability.capability_sha256})
    key = ("cells_not_launched" if cell.record.status is CellStatus.NOT_LAUNCHED
           else "cells_memo_reused" if cell.outcome.reuse_source == "memo"
           else "cells_reused" if cell.outcome.reused else "cells_run")
    result.counts[key] += 1
    if cell.outcome.memo_status == "unavailable":
        result.counts["memo_cache_unavailable"] += 1


def _coverage_row(work: PackageWork, cell: _Cell) -> dict[str, Any]:
    status = cell.record.status if cell.record else CellStatus.NOT_LAUNCHED
    state = ("reviewed" if status is CellStatus.SUCCEEDED else
             "not_launched" if status is CellStatus.NOT_LAUNCHED else "gap")
    reason = None
    if state != "reviewed":
        reason = next((gap.reason for gap in cell.outcome.gaps), status.value) if cell.outcome else status.value
    return {"unit_key": work.unit_key, "package_id": work.package_id, "strategy": cell.strategy,
            "round": cell.spec.round,
            "persona": cell.spec.persona, "status": state, "cell_id": cell.cell_id, "reason": reason}


_UNLAUNCHED_GUIDANCE_FALLBACK: dict[str, Any] = {
    "bundle": {
        "sha256": "0" * 64,
        "sections": [
            {"name": "receipt", "capability": {"query_sources": [], "query_procedures": {}}},
            {"name": "procedures", "items": []},
        ],
    },
    "text": "",
}


def _covers_for_unlaunched(ctx: Any, min_count: int) -> Mapping[str, Sequence[str]]:
    raw = getattr(ctx, "covers", None) or {}
    covers: dict[str, Sequence[str]] = dict(raw)
    covers.setdefault("generalist", ())
    if len(covers) < min_count:
        repo_root = getattr(ctx, "repository_root", None)
        if isinstance(repo_root, Path):
            try:
                reg = load_registry(repo_root)
                for pid, record in (reg.get("personas") or {}).items():
                    if isinstance(record, Mapping) and "path" in record:
                        covers.setdefault(str(pid), ())
            except Exception:
                pass
    return covers


def _route_without_sqlite(ctx: ReviewContext, work: PackageWork) -> dict[str, Any]:
    """Pure in-memory routing for unlaunched packages (0 SQLite queries)."""
    document = work.document if isinstance(work.document, Mapping) else {}
    scope = document.get("scope") if isinstance(document.get("scope"), Mapping) else {}
    source_languages = getattr(ctx, "source_languages", None) or {}
    build_unit_languages = getattr(ctx, "build_unit_languages", None) or {}
    languages: dict[str, float] = {}
    for identity in scope.get("source_ids", ()):
        language = source_languages.get(identity)
        if language and (tag := _LANGUAGE_TAGS.get(language.lower())):
            languages[tag] = languages.get(tag, 0.0) + 1.0
    for language in build_unit_languages.get(str(scope.get("build_unit_id")), ()):
        if tag := _LANGUAGE_TAGS.get(language.lower()):
            languages[tag] = languages.get(tag, 0.0) + 1.0
    tags: dict[str, float] = {}
    cached_names = getattr(ctx, "_names", None) or {}
    for entry in document.get("context", ()):
        if not isinstance(entry, Mapping):
            continue
        if entry.get("kind") == "tag_assignment":
            raw_name = entry.get("tag") or entry.get("name") or cached_names.get(entry.get("id"))
            if isinstance(raw_name, str) and raw_name:
                tags[raw_name] = tags.get(raw_name, 0.0) + 1.0
    unit_facets = document.get("unit_facets")
    if isinstance(unit_facets, Mapping):
        for facet_list in unit_facets.values():
            if isinstance(facet_list, (list, tuple)):
                for facet_tag in facet_list:
                    if isinstance(facet_tag, str) and facet_tag:
                        tags[facet_tag] = tags.get(facet_tag, 0.0) + 1.0
    lead_cwes = sorted({
        cwe for lead in document.get("lead_menu", ()) if isinstance(lead, Mapping)
        for cwe in lead.get("rule_cwe", ()) if isinstance(cwe, str)
    })
    if _is_sca_lead_package(document) and not lead_cwes:
        lead_cwes = ["CWE-1395"]
    for cwe in lead_cwes:
        tag = "cwe:" + cwe.split("-", 1)[-1].lstrip("0")
        tags[tag] = tags.get(tag, 0.0) + 1.0
    subject = sorted(tag for tag in tags if tag.startswith(("infra:", "func:")))
    facets = sorted(tag for tag in tags if tag.split(":", 1)[0] in FACET_NAMESPACES)
    components = sorted(tag for tag in tags if tag.startswith("component:"))
    build_facts: set[str] = set()
    fact_refs: set[str] = set()
    neighborhood = document.get("neighborhood")
    build = (neighborhood.get("build") or {}) if isinstance(neighborhood, Mapping) else {}
    flags = set(build.get("flags", ())) if isinstance(build, Mapping) else set()
    for flag, fact in (("-ffreestanding", "freestanding"), ("-nostdlib", "no-libc")):
        if flag in flags:
            build_facts.add(fact)
            if build.get("ref"):
                fact_refs.add(build["ref"])
    if isinstance(build, Mapping) and build.get("compiler") in {"emcc", "em++", "emcc.py"}:
        build_facts.add("wasm")
        if build.get("ref"):
            fact_refs.add(build["ref"])
    stack = route_stack(
        languages=languages,
        components=components,
        build_facts=build_facts,
        interfaces=(),
        subject_tags=subject,
        facet_tags=facets,
    )
    gaps: list[Gap] = []
    if stack.get("routing_gap"):
        gaps.append(make_gap(GapClass.ROUTING_GAP, f"{work.package_id}:routing:stack", stack.get("reason", "")))
    routing: dict[str, Any] = {
        "stack": stack["stack"],
        "stack_basis": stack["basis"],
        "tags": sorted(tags),
        "facets": facets,
        "round": work.round_index,
        "fact_refs": sorted(fact_refs),
        "exploration": _exploratory(work),
    }
    red_size = max(1, int(ctx.settings.teams.red_per_team))
    covers = _covers_for_unlaunched(ctx, red_size if work.lane is Lane.HUNT else 1)
    if work.lane is Lane.LEAD:
        if not _apply_sca_lead_routing(
            covers,
            document,
            routing,
            lead_cwes=lead_cwes,
            tags=tags,
            gaps=gaps,
            package_id=work.package_id,
        ):
            persona = _lead_persona(covers, document, tags)
            routing.update(
                persona=persona["persona"],
                persona_basis=persona["basis"],
                matched_tags=persona["matched_tags"],
            )
            if persona.get("routing_gap"):
                gaps.append(make_gap(
                    GapClass.ROUTING_GAP,
                    f"{work.package_id}:routing:persona",
                    persona.get("reason", ""),
                ))
    else:
        retrieval_doc = document.get("retrieval") if isinstance(document.get("retrieval"), Mapping) else {}
        sources = unit_sources(getattr(ctx, "available_sources", ()), retrieval_doc.get("graph_families", ()))
        if any(item["state"] == ClaimState.CONFIRMED.value for item in work.known_claims):
            sources = (*sources, "confirmed_claims")
        panel = hunt_panel(
            covers,
            unit_tags=tags,
            available_sources=sources,
            round_index=work.round_index,
            size=red_size,
        )
        routing.update(persona=panel["cells"][0]["persona"], panel=panel["cells"], panel_rule=panel["rule"])
        for item in panel["gaps"]:
            gaps.append(make_gap(
                GapClass.COVERAGE_GAP,
                f"{work.package_id}:strategy:{item['strategy']}",
                item["reason"],
            ))
        if panel.get("routing_gap"):
            gaps.append(make_gap(
                GapClass.ROUTING_GAP,
                f"{work.package_id}:routing:panel",
                "panel_includes_generalist",
            ))
        routing["strategy_gaps"] = list(panel["gaps"])
        expected_strategies = {"sink_up", "entry_down", "control_gap"}
        if work.round_index:
            expected_strategies.add("variant")
        accounted = {item["strategy"] for item in panel["cells"]} | {item["strategy"] for item in panel["gaps"]}
        for strategy in sorted(expected_strategies - accounted):
            item = {"strategy": strategy, "reason": "panel_size_cutoff", "gap_class": GapClass.COVERAGE_GAP.value}
            routing["strategy_gaps"].append(item)
            gaps.append(make_gap(
                GapClass.COVERAGE_GAP,
                f"{work.package_id}:strategy:{strategy}",
                item["reason"],
                round=work.round_index,
            ))
        routing["expected_strategies"] = sorted(expected_strategies)
    expected = [item["persona"] for item in rank_personas(covers, tags) if item["score"] > 0]
    selected_personas = {item["persona"] for item in routing.get("panel", ())} or {routing["persona"]}
    routing["expected_personas"] = expected
    routing["missing_personas"] = sorted(set(expected) - selected_personas)
    for persona_id in routing["missing_personas"]:
        gaps.append(make_gap(
            GapClass.COVERAGE_GAP,
            f"{work.package_id}:specialist:{persona_id}",
            "expected_specialist_not_scheduled",
            round=work.round_index,
        ))
    routing["gaps"] = gaps
    return routing


def _profile_for(
    ctx: Any,
    role: Role,
    *,
    lane: Lane | None = None,
    origin_red_actors: Sequence[ActorRecord] | None = None,
) -> ModelProfileSettings:
    if isinstance(ctx, ReviewContext):
        return ctx.profile(role, lane=lane, origin_red_actors=origin_red_actors)
    profile_fn = getattr(ctx, "profile", None)
    base_profile = profile_fn(role) if callable(profile_fn) else ctx.settings.profile_for(role)
    if role is Role.INDEPENDENT_VERIFIER and hasattr(ctx, "settings"):
        selected, _, _ = resolve_verifier_profile_for_distinct(
            ctx.settings,
            origin_red_actors=origin_red_actors,
            lane=lane,
            verifier_profile=base_profile,
        )
        return selected
    return base_profile


def _without_new_calls(ctx: Any) -> Any:
    if is_dataclass(ctx):
        return replace(ctx, allow_new_calls=False)
    from types import SimpleNamespace
    return SimpleNamespace(**{**vars(ctx), "allow_new_calls": False})


def _unlaunched_red_cell(
    ctx: ReviewContext,
    work: PackageWork,
    routing: Mapping[str, Any],
    *,
    role: Role,
    persona: str,
    task: str,
    strategy: str | None = None,
) -> _Cell:
    profile = _profile_for(ctx, role)
    blind = bool(work.lane is Lane.HUNT and ctx.settings.lanes.hunt_scanner_blind)
    granted_entities = tuple(
        sorted({
            item for item in work.entities
            if not blind or not str(item).startswith(TOOL_OBSERVATION_PREFIX)
        })
    )
    manifest_sha256 = (
        getattr(getattr(ctx, "core", None), "manifest_sha256", None)
        or (
            str(work.document["manifest_sha256"])
            if isinstance(work.document, Mapping) and work.document.get("manifest_sha256")
            else None
        )
        or "0" * 64
    )
    read_view_sha256 = (
        getattr(getattr(ctx, "core", None), "read_view_sha256", None)
        if work.lane == Lane.LEAD
        else None
    )
    run_id = str(getattr(ctx, "run_id", None) or "0000-00-00-0000")
    # A cell that never starts reads nothing: no tools, no indexes and so no graph scopes either.
    capability = CellCapability.issue(
        run_id=run_id,
        manifest_sha256=manifest_sha256,
        package_id=work.package_id,
        package_sha256=work.sha256,
        role=role,
        round=work.round_index,
        tools=(),
        indexes=(),
        read_view_sha256=read_view_sha256,
        entities=granted_entities,
        entity_prefixes=(),
        graph_scopes=(),
        max_queries=profile.max_queries,
        max_turns=profile.max_turns,
        page_size=min(100, getattr(ctx, "max_page_size", 20)),
        max_depth=min(8, getattr(ctx, "max_depth", 4)),
        max_result_bytes=MAX_RESULT_BYTES,
        scanner_blind=blind,
    )
    stack = str(routing["stack"])
    guidance = _UNLAUNCHED_GUIDANCE_FALLBACK
    if (
        role is Role.HYPOTHESIS_HUNTER
        and callable(getattr(ctx, "bundle", None))
        and isinstance(getattr(ctx, "repository_root", None), Path)
    ):
        try:
            guidance = ctx.bundle(
                role=role,
                persona=persona,
                stack=stack,
                task=task,
                lane=work.lane,
                capability=capability,
                population={},
            )
        except Exception:
            guidance = _UNLAUNCHED_GUIDANCE_FALLBACK
    schema = RESULT_SCHEMAS[role]
    invocation = RedInvocation(role, work.round_index, work.basis, _lead_ids(work))
    validator_ver = (
        ctx.red_validator_version()
        if callable(getattr(ctx, "red_validator_version", None))
        else VALIDATOR_VERSION
    )
    spec = CellSpec(
        manifest_sha256=manifest_sha256,
        lane=work.lane,
        package_id=work.package_id,
        package_sha256=work.sha256,
        claim_id=None,
        role=role,
        persona=persona,
        stack_profile=stack,
        strategy=strategy,
        task=task,
        task_input={"package_id": work.package_id, "task": task, "round": work.round_index},
        round=work.round_index,
        round_delta_sha256=sha256_hex({
            "round": work.round_index,
            "known_claims": work.known_claims,
            "prior_claim_ids": work.prior_claim_ids,
            "pending_requests": work.pending_requests,
        }),
        evidence_set=granted_entities,
        guidance_bundle_sha256=guidance["bundle"]["sha256"],
        guidance_text=guidance["text"],
        provider=profile.provider,
        model=profile.model,
        reasoning=profile.reasoning,
        max_input_tokens=profile.max_input_tokens,
        max_output_tokens=profile.max_output_tokens,
        timeout_seconds=profile.timeout_seconds,
        output_schema=OUTPUT_SCHEMAS[schema],
        validator_version=validator_ver,
        reuse_basis=work.basis,
        view=None,
        expand=None,
        admission=_admission_summary(set(), capability, {}, guidance["bundle"]),
    )
    cell = _Cell(spec, capability, "red", strategy, invocation)
    if role == Role.HYPOTHESIS_HUNTER:
        cell.assignment = hunter_activity.assignment(
            spec,
            capability,
            work.document,
            routing,
            guidance["bundle"],
            configured=(work.unit_key in getattr(ctx.settings.lanes, "hunt_unit_keys", ()) or str(work.unit_key or "").split("@area:", 1)[0] in getattr(ctx.settings.lanes, "hunt_unit_keys", ())),
        )
    return cell


def _unlaunched_red_cells(ctx: ReviewContext, work: PackageWork, routing: Mapping[str, Any]) -> list[_Cell]:
    if work.lane is Lane.LEAD:
        return [
            _unlaunched_red_cell(
                ctx, work, routing,
                role=Role.RED_TEAM_ANALYST,
                persona=routing["persona"],
                task=lens,
            )
            for lens in LEAD_LENSES[:ctx.settings.teams.red_per_team]
        ]
    return [
        _unlaunched_red_cell(
            ctx, work, routing,
            role=Role.HYPOTHESIS_HUNTER,
            persona=item["persona"],
            task=item["strategy"],
            strategy=item["strategy"],
        )
        for item in _select_hunt_panel_items(ctx, work, routing, view=None)
    ]


def _fast_drain_exhaustion(ctx: ReviewContext, work: PackageWork) -> str | None:
    if work.round_index != 0:
        return None
    red_role = Role.RED_TEAM_ANALYST if work.lane is Lane.LEAD else Role.HYPOTHESIS_HUNTER
    red_profile = _profile_for(ctx, red_role)
    if not getattr(red_profile, "enabled", True):
        return None
    if _may_have_reusable_red_cells(ctx, work.package_id):
        return None
    if not getattr(ctx, "allow_new_calls", True):
        return "team_package_not_admitted"
    replay = os.environ.get(MODE_ENVIRONMENT) == "replay"
    return _call_budget_exhaustion(
        ctx.budget,
        input_tokens=red_profile.max_input_tokens,
        output_tokens=red_profile.max_output_tokens,
        replay=replay,
        include_team_packages=True,
    )


def _record_budget_drained_team(result: TeamResult, work: PackageWork, reds: list[_Cell], exhausted: str) -> None:
    reason = (
        f"cell_budget_exceeded:{exhausted}"
        if exhausted == "team_package_not_admitted"
        else f"cell_budget_exceeded:job budget exhausted ({exhausted})"
    )
    result.gaps.append(make_gap(GapClass.BUDGET_GAP, work.package_id, reason, round=work.round_index))
    for cell in reds:
        gap = make_gap(GapClass.BUDGET_GAP, cell.cell_id, reason, round=work.round_index)
        cell.record = CellRecord(
            cell_id=cell.cell_id,
            lane=cell.spec.lane,
            package_id=cell.spec.package_id,
            role=cell.spec.role,
            persona=cell.spec.persona,
            stack_profile=cell.spec.stack_profile,
            task=cell.spec.task,
            claim_id=cell.spec.claim_id,
            status=CellStatus.NOT_LAUNCHED,
            attempts=0,
            gap_ids=(gap.gap_id,),
            receipt_sha256=None,
        )
        cell.outcome = CellOutcome(cell.record, None, (gap,), (), (), False, {})
        _record(result, cell)
        if work.lane is Lane.HUNT:
            result.coverage.append(_coverage_row(work, cell))


def run_team(ctx: ReviewContext, work: PackageWork, *, launch: bool, not_launched_reason: str = "") -> TeamResult:
    """Run one package's team to terminal records. Only an :class:`IntegrityError` or a fault of this machine escapes."""
    from contextlib import nullcontext
    from appsec_review.storage.validation import current_validation, validation_scope

    run_root = getattr(ctx, "run_root", None)
    fast = (not launch) or _is_aborted(ctx) or (_fast_drain_exhaustion(ctx, work) is not None)
    if isinstance(run_root, Path):
        scope_cm = (
            nullcontext()
            if fast and current_validation(run_root) is not None
            else validation_scope(run_root, use_run_snapshot=not fast)
        )
    else:
        scope_cm = nullcontext()
    with scope_cm:
        if _use_streaming_pipeline(ctx):
            return _run_team_streaming(ctx, work, launch=launch, not_launched_reason=not_launched_reason)
        return _run_team_scoped(ctx, work, launch=launch, not_launched_reason=not_launched_reason)


def _run_team_scoped(ctx: ReviewContext, work: PackageWork, *, launch: bool,
                     not_launched_reason: str = "") -> TeamResult:
    result = TeamResult(work.package_id, work.lane, work.unit_key, leads=_lead_ids(work),
                        package_entities=frozenset(work.entities), warrant_scope=_warrant_scope(work))
    reds: list[_Cell] = []
    try:
        if not launch:
            routing = _route_without_sqlite(ctx, work)
            result.routing = {key: value for key, value in routing.items() if key != "gaps"}
            result.gaps.extend(routing["gaps"])
            reds = _unlaunched_red_cells(ctx, work, routing)
            _skip(result, work, reds, not_launched_reason or "not launched", GapClass.BUDGET_GAP)
            return result
        if _is_aborted(ctx):
            routing = _route_without_sqlite(ctx, work)
            result.routing = {key: value for key, value in routing.items() if key != "gaps"}
            result.gaps.extend(routing["gaps"])
            reds = _unlaunched_red_cells(ctx, work, routing)
            _skip(result, work, reds, "lane aborted after contract failure", GapClass.BUDGET_GAP)
            return result
        exhausted = _fast_drain_exhaustion(ctx, work)
        if exhausted is not None:
            routing = _route_without_sqlite(ctx, work)
            result.routing = {key: value for key, value in routing.items() if key != "gaps"}
            result.gaps.extend(routing["gaps"])
            reds = _unlaunched_red_cells(ctx, work, routing)
            _record_budget_drained_team(result, work, reds, exhausted)
            return result
        _mark_package_attempted(ctx, work.package_id)
        routing = route(ctx, work)
        result.routing = {key: value for key, value in routing.items() if key != "gaps"}
        result.gaps.extend(routing["gaps"])
        reds = _red_cells(ctx, work, routing)
        admitted = ctx.budget.reserve(work.lane)
        if not admitted:
            ctx = _without_new_calls(ctx)
            result.gaps.append(make_gap(GapClass.BUDGET_GAP, work.package_id,
                                        f"new team work not admitted: job budget exhausted ({ctx.budget.snapshot().exhausted})"))
        bypass_team_sem = _is_borrowed_analysis_slot() and (
            not isinstance(ctx.semaphore, CrossLaneTeamSemaphore)
            or not getattr(ctx.semaphore, "_explicit_boosted_slots", False)
        )
        sem_cm = nullcontext() if bypass_team_sem else ctx.semaphore.acquire(work.lane)
        with sem_cm:
            if _is_aborted(ctx):
                _skip(result, work, reds, "lane aborted after contract failure", GapClass.BUDGET_GAP)
                return result
            result.launched = admitted
            _run_rounds(ctx, work, routing, reds, result)
    except TeamUnavailable:
        _skip(result, work, reds, "no review team became free within the wait bound", GapClass.WORKER_GAP)
    except IntegrityError:
        _mark_aborted(ctx)
        raise
    except Exception as exc:  # Preserve completed rounds and their accounting when later work fails.
        if shows_machine_fault(exc):
            _mark_aborted(ctx)
            raise
        from appsec_review.runtime import execution_safety as safety
        safety.retain_failure("review.team", exc, package_id=work.package_id)
        safety.fail(f"review team failed: {type(exc).__name__}", action="review.team")
        failed = result
        failed.gaps.append(make_gap(GapClass.WORKER_GAP, work.package_id, f"team failure: {type(exc).__name__}",
                                   round=max((cell.spec.round for cell in reds), default=work.round_index)))
        recorded = {item.cell_id for item in failed.cells}
        for cell in reds:
            if cell.cell_id in recorded:
                continue
            if cell.record is None:
                gap = make_gap(GapClass.WORKER_GAP, cell.cell_id, f"team failure: {type(exc).__name__}",
                               round=cell.spec.round)
                cell.record = CellRecord(cell_id=cell.cell_id, lane=work.lane, package_id=work.package_id,
                                         role=cell.spec.role, persona=cell.spec.persona,
                                         stack_profile=cell.spec.stack_profile, task=cell.spec.task, claim_id=None,
                                         status=CellStatus.FAILED, attempts=0, gap_ids=(gap.gap_id,))
                cell.outcome = CellOutcome(cell.record, None, (gap,), (), (), False, {})
            _record(failed, cell)
            if work.lane is Lane.HUNT:
                failed.coverage.append(_coverage_row(work, cell))
        return failed
    return result


def _reconcile_team(
    ctx: ReviewContext | None,
    team: TeamResult,
    *,
    current_round: int,
    terminal: bool,
    gaps: Sequence[Gap] | None = None,
    round_stop_reason: str | None = None,
) -> tuple[EvidenceObligation, ...]:
    """Coalesce and reconcile canonical ``TRI-C`` obligations for ``team``."""
    dedup_requests = [
        req for _, req in sorted({item["request_id"]: item for item in team.requests}.items())
    ]
    if not dedup_requests:
        return ()
    claims_by_id = {claim.claim_id: claim for claim in team.claims}
    core = getattr(ctx, "core", None) if ctx is not None else None
    coalesced = coalesce_obligations(
        [submission_from_request(req) for req in dedup_requests],
        claims_by_id=claims_by_id,
        core=core,
        scope=team.warrant_scope,
        scope_ceiling=team.package_id,
        admissible_producer_ids=getattr(ctx, "available_sources", ()) if ctx is not None else (),
    )
    return reconcile_obligations(
        coalesced,
        claims_by_id=claims_by_id,
        relations=team.relations,
        warrants_by_relation_id=team.warrants,
        core=core,
        scope=team.warrant_scope,
        package_entities=team.package_entities,
        cell_roles={cell.cell_id: cell.role.value for cell in team.cells},
        cells=team.cells,
        gaps=gaps if gaps is not None else team.gaps,
        cutoff_obligation_ids=team.cutoff_obligation_ids,
        withdrawn_claims=team.withdrawn_claims,
        round_stop_reason=round_stop_reason,
        evaluated_round=current_round,
        terminal=terminal,
    )


def _claim_adjudications(
    ctx: ReviewContext, work: PackageWork, result: TeamResult,
) -> list[tuple[Claim, list[EvidenceRelation], Any]]:
    decisions: list[tuple[Claim, list[EvidenceRelation], Any]] = []
    warrants_enabled = _warrants_enabled(ctx)
    tiebreak_enabled = _r3_tiebreak_enabled(ctx)
    for claim in sorted(result.claims, key=lambda item: item.claim_id):
        relations = [item for item in result.relations if item.claim_id == claim.claim_id]
        indep_rows = result.independence.get(claim.claim_id, ())
        independent = any(_verifier_row_independent_ok(item) for item in indep_rows)
        blind_verifier_ids = {
            str(item["verifier_cell_id"])
            for item in indep_rows
            if isinstance(item, Mapping) and item.get("verifier_cell_id") and _verifier_row_blindness_ok(item)
        }
        verifier_cell_ids = {
            cell.cell_id for cell in result.cells
            if cell.role is Role.INDEPENDENT_VERIFIER
            and cell.claim_id == claim.claim_id
            and cell.status is CellStatus.SUCCEEDED
            and cell.cell_id in blind_verifier_ids
        }
        claim_judge_verdicts = [item for item in result.judge_verdicts if item.claim_id == claim.claim_id]
        claim_warrants = ([result.warrants[item.relation_id] for item in relations if item.relation_id in result.warrants]
                          if warrants_enabled else None)
        decision = adjudicate(claim, relations, independent, work.entities, (), round=work.round_index,
                              warrants=claim_warrants, warrant_policy_enabled=warrants_enabled,
                              verifier_cell_ids=verifier_cell_ids, judge_verdicts=claim_judge_verdicts,
                              r3_tiebreak_enabled=tiebreak_enabled,
                              verifier_panel=VerifierPanel.from_rows(_verifier_slots(ctx), indep_rows))
        decisions.append((claim, relations, decision))
    return decisions


def _round_state(ctx: ReviewContext, work: PackageWork, result: TeamResult) -> tuple[list[dict[str, Any]], str]:
    """Only deterministic R5 states, with R6 independence, can supply accepted seed facts."""
    known = []
    states = []
    for claim, relations, decision in _claim_adjudications(ctx, work, result):
        states.append({"claim_id": claim.claim_id, "state": decision.state.value,
                       "predicates": [(item.predicate.value, item.outcome.value) for item in decision.predicates]})
        if decision.state not in {ClaimState.SUPPORTED, ClaimState.CONFIRMED}:
            continue
        counted = [item for item in relations if item.relation_id in decision.counted_relation_ids]
        entities = sorted({*claim.affected_entities, *(item.entity_id for item in counted)})
        if not set(entities).issubset(work.entities) or not all(ctx.resolves(identity) for identity in entities):
            result.gaps.append(make_gap(GapClass.EVIDENCE_GAP, claim.claim_id,
                                        "accepted_seed_source_unavailable_or_outside_package", round=work.round_index))
            continue
        known.append({"claim_id": claim.claim_id, "state": decision.state.value,
                      "security_predicate": str(claim.security_predicate), "weakness_cwe": claim.weakness_cwe,
                      "preconditions": list(claim.preconditions), "affected_entities": list(claim.affected_entities),
                      "evidence_entities": entities, "evidence_sha256": _evidence_sha256(counted),
                      "evidence_relations": sorted(decision.counted_relation_ids),
                      "adjudication_id": decision.adjudication_id, "policy_sha256": decision.policy_sha256})
    result.obligations = _reconcile_team(ctx, result, current_round=work.round_index, terminal=False)
    obligation_fp = semantic_round_fingerprint(result.obligations)
    # Actor/receipt/round identity is not new evidence and cannot defeat convergence.
    semantic_evidence = sorted({(item.claim_id, item.entity_id, item.predicate.value, item.kind.value,
                                item.admissibility.value, item.complete)
                               for item in result.relations if item.provenance is None})
    state_body: dict[str, Any] = {"states": states, "evidence": semantic_evidence}
    if obligation_fp:
        state_body["obligations"] = obligation_fp
    return known, sha256_hex(state_body)


def _run_rounds(ctx: ReviewContext, work: PackageWork, routing: Mapping[str, Any], reds: list[_Cell],
                result: TeamResult) -> None:
    previous = None
    stable = 0
    stop = "max_rounds"
    round_index = 0
    effective_max_rounds = ctx.settings.rounds.max_rounds
    selective_followup = bool(getattr(ctx.settings.rounds, "selective_followup_enabled", False))
    while round_index < effective_max_rounds:
        _team_body(ctx, work, routing, reds, result)
        known, fingerprint = _round_state(ctx, work, result)
        result.seeds = [dict(item) for item in known]
        stable = stable + 1 if fingerprint == previous else 0
        result.rounds.append({"round": round_index, "state_sha256": fingerprint, "stable_rounds": stable,
                              "accepted_claim_ids": [item["claim_id"] for item in known],
                              "variant_seed_ids": [item["claim_id"] for item in known
                                                   if item["state"] == ClaimState.CONFIRMED.value],
                              "seed_sha256": sha256_hex(known)})
        if stable >= ctx.settings.rounds.stable_rounds_required:
            stop = "stable"
            break
        if _is_aborted(ctx):
            stop = "lane_aborted"
            break
        if reds and all(cell.record is not None and cell.record.status is not CellStatus.SUCCEEDED for cell in reds):
            stop = "red_cells_failed"
            break
        red_role = Role.RED_TEAM_ANALYST if work.lane is Lane.LEAD else Role.HYPOTHESIS_HUNTER
        red_profile = _profile_for(ctx, red_role)
        round_exhausted = (
            _call_budget_exhaustion(
                ctx.budget,
                input_tokens=red_profile.max_input_tokens,
                output_tokens=red_profile.max_output_tokens,
                replay=os.environ.get(MODE_ENVIRONMENT) == "replay",
            )
            if getattr(red_profile, "enabled", True)
            and not getattr(ctx, "_had_prior_receipts", False)
            and getattr(ctx, "cell_cache", None) is None
            else (
                getattr(ctx.budget, "usage_exhausted", lambda: None)()
                if not ctx.budget.cell_launch_allowed()
                else None
            )
        )
        if round_exhausted is not None:
            stop = str(round_exhausted)
            break
        if selective_followup and round_index == 0:
            prior_cutoffs = len(result.cutoff_obligation_ids)
            pending = _pending_requests(ctx, work, result)
            if not pending:
                break
            new_cutoffs = max(0, len(result.cutoff_obligation_ids) - prior_cutoffs)
            outside_unfulfilled = sum(
                1 for req in result.requests
                if req["claim_id"] not in result.withdrawn_claims
                and not set(req["anchors"]).issubset(work.entities)
            )
            admitted_scope = getattr(ctx, "admitted_scope_entities", None)
            fulfillment = fulfill_evidence_requests(
                ctx.core,
                work.entities,
                pending,
                unfulfilled_prior=new_cutoffs + outside_unfulfilled,
                max_requests=ctx.settings.red_output.max_evidence_requests,
                admitted_scope_entities=admitted_scope,
                enable_one_hop_expansion=True,
            )
            claim_adjs = [dec for _claim, _rels, dec in _claim_adjudications(ctx, work, result)]
            pkg_input = FollowupPackageInput(
                package_id=work.package_id,
                obligations=result.obligations,
                fulfilled_items=fulfillment.fulfilled_items,
                claim_adjudications=claim_adjs,
            )
            decisions = select_packages_for_followup_round([pkg_input], max_followup_packages=1)
            result.counts["evidence_requests_fulfilled"] += fulfillment.fulfilled_count
            result.counts["evidence_requests_unfulfilled"] += fulfillment.unfulfilled_count
            result.rounds[-1]["evidence_requests_fulfilled"] = fulfillment.fulfilled_count
            result.rounds[-1]["evidence_requests_unfulfilled"] = fulfillment.unfulfilled_count
            if not decisions or not decisions[0].selected:
                break
            effective_max_rounds = max(effective_max_rounds, 2)
            widened_entities = tuple(sorted(set(work.entities) | set(fulfillment.extra_entities)))
            result.package_entities = frozenset(widened_entities)
            previous = fingerprint
            round_index += 1
            work = replace(work, round_index=round_index, entities=widened_entities,
                           known_claims=tuple(known),
                           prior_claim_ids=tuple(sorted(item.claim_id for item in result.claims)),
                           pending_requests=pending,
                           fulfilled_evidence=fulfillment.fulfilled_items)
            routing = route(ctx, work)
            result.gaps.extend(routing["gaps"])
            reds[:] = _red_cells(ctx, work, routing)
            continue
        if round_index + 1 >= effective_max_rounds:
            break
        previous = fingerprint
        prior_cutoffs = len(result.cutoff_obligation_ids)
        pending = _pending_requests(ctx, work, result)
        new_cutoffs = max(0, len(result.cutoff_obligation_ids) - prior_cutoffs)
        outside_unfulfilled = sum(
            1 for req in result.requests
            if req["claim_id"] not in result.withdrawn_claims
            and not set(req["anchors"]).issubset(work.entities)
        )
        fulfillment = fulfill_evidence_requests(
            ctx.core,
            work.entities,
            pending,
            unfulfilled_prior=new_cutoffs + outside_unfulfilled,
            max_requests=ctx.settings.red_output.max_evidence_requests,
        )
        result.counts["evidence_requests_fulfilled"] += fulfillment.fulfilled_count
        result.counts["evidence_requests_unfulfilled"] += fulfillment.unfulfilled_count
        result.rounds[-1]["evidence_requests_fulfilled"] = fulfillment.fulfilled_count
        result.rounds[-1]["evidence_requests_unfulfilled"] = fulfillment.unfulfilled_count
        round_index += 1
        work = replace(work, round_index=round_index, known_claims=tuple(known),
                       prior_claim_ids=tuple(sorted(item.claim_id for item in result.claims)),
                       pending_requests=pending,
                       fulfilled_evidence=fulfillment.fulfilled_items)
        routing = route(ctx, work)
        result.gaps.extend(routing["gaps"])
        # Keep the outer failure handler pointed at the current round's workers.
        reds[:] = _red_cells(ctx, work, routing)
    result.rounds[-1]["stop_reason"] = stop
    if stop != "stable":
        result.gaps.append(make_gap(GapClass.COVERAGE_GAP, work.package_id,
                                    f"follow_up_cutoff:{stop}", round=work.round_index))
    # Lane B hunts variants of lane A's accepted seeds (``cross_lane_seeds``); a hunt team that ran
    # without them names the missing supply. Lane A runs first and has no other lane to draw on.
    if work.lane is Lane.HUNT and getattr(ctx, "cross_lane_seeds", None) is None:
        result.gaps.append(make_gap(GapClass.COVERAGE_GAP, work.package_id,
                                    "cross_package_and_cross_lane_variant_seeds_unavailable"))


def _pending_requests(ctx: ReviewContext, work: PackageWork, result: TeamResult) -> tuple[Mapping[str, Any], ...]:
    existing_gap_ids = {gap.gap_id for gap in result.gaps}
    added_outside = False
    for request in result.requests:
        if request["claim_id"] in result.withdrawn_claims:
            continue
        if not set(request["anchors"]).issubset(work.entities):
            gap = make_gap(GapClass.EVIDENCE_GAP, request["request_id"],
                           "follow_up_request_anchor_outside_package")
            if gap.gap_id not in existing_gap_ids:
                existing_gap_ids.add(gap.gap_id)
                result.gaps.append(gap)
                added_outside = True
    if result.package_entities is None:
        result.package_entities = frozenset(work.entities)
    if added_outside or not result.obligations:
        result.obligations = _reconcile_team(ctx, result, current_round=work.round_index, terminal=False)
    limit = ctx.settings.red_output.max_evidence_requests
    pending, cutoff_ids = pending_followup_requests(result.obligations, max_requests=limit)
    if cutoff_ids:
        result.cutoff_obligation_ids.update(cutoff_ids)
        result.gaps.append(make_gap(GapClass.COVERAGE_GAP, work.package_id, "follow_up_evidence_request_cutoff",
                                    round=work.round_index))
    return pending


def _skip(result: TeamResult, work: PackageWork, reds: list[_Cell], reason: str, gap_class: GapClass) -> None:
    result.gaps.append(make_gap(gap_class, work.package_id, f"package not launched: {reason}"))
    for cell in reds:
        cell.record, gap = _not_launched(cell, reason, gap_class)
        cell.outcome = CellOutcome(cell.record, None, (gap,), (), (), False, {})
        _record(result, cell)
        if work.lane is Lane.HUNT:
            result.coverage.append(_coverage_row(work, cell))


@contextmanager
def _borrow_or_create_pool(
    shared_pool: Any,
    *,
    max_workers: int,
    thread_name_prefix: str,
) -> Iterator[ThreadPoolExecutor]:
    if shared_pool is not None:
        yield shared_pool
        return
    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix=thread_name_prefix) as pool:
        yield pool


def _shutdown_idle_copilot_daemons() -> None:
    """Shut down any idle Copilot CLI worker-pool daemons immediately after LLM stages finish."""
    for module_name in (
        "appsec_review.inference",
        "appsec_review.inference.copilot_sdk",
        "appsec_review.inference._copilot_worker",
    ):
        try:
            mod = importlib.import_module(module_name)
        except ImportError:
            continue
        shutdown_fn = getattr(mod, "shutdown_copilot_worker_pool", None)
        if callable(shutdown_fn):
            try:
                shutdown_fn()
            except Exception:  # noqa: BLE001
                pass
            break


def requeue_orphaned_claimed_tickets(spool: AtomicMaildirSpool) -> int:
    """Move any orphaned ``<stage>_claimed/<ticket>.<worker>`` files back into ``<stage>_inbox/``.

    When an isolated worker process is terminated by OOM ``SIGKILL`` mid-flight and retried,
    claimed tickets left in ``*_claimed/`` would otherwise remain stranded forever.
    """
    spool_root = Path(spool.root)
    if not spool_root.is_dir():
        return 0
    staging_dir = spool_root / "staging"
    if staging_dir.is_dir():
        for partial in sorted(staging_dir.iterdir()):
            if partial.is_file():
                try:
                    partial.unlink(missing_ok=True)
                except OSError:
                    pass
    requeued = 0
    for claimed_dir in sorted(spool_root.glob("*_claimed")):
        if not claimed_dir.is_dir():
            continue
        stage = claimed_dir.name[: -len("_claimed")]
        inbox_dir = spool_root / f"{stage}_inbox"
        done_dir = spool_root / f"{stage}_done"
        inbox_dir.mkdir(parents=True, exist_ok=True)
        for orphan in sorted(claimed_dir.iterdir()):
            if not orphan.is_file():
                continue
            name = orphan.name
            json_idx = name.find(".json")
            base_name = name[: json_idx + 5] if json_idx != -1 else name
            if (done_dir / base_name).is_file():
                try:
                    orphan.unlink(missing_ok=True)
                except OSError:
                    pass
                continue
            dest = inbox_dir / base_name
            if dest.is_file():
                try:
                    orphan.unlink(missing_ok=True)
                except OSError:
                    pass
                continue
            try:
                os.replace(orphan, dest)
                requeued += 1
            except OSError:
                continue
    return requeued


def _open_maildir_spool(spool_root: Path) -> AtomicMaildirSpool:
    spool = AtomicMaildirSpool(spool_root, fsync=False)
    requeue_orphaned_claimed_tickets(spool)
    return spool


@contextmanager
def _lane_worker_pools(
    ctx: ReviewContext,
    *,
    lane: Lane,
    boosted_teams: int | None,
    max_analysis_workers: int | None = None,
    max_judging_workers: int | None = None,
) -> Iterator[None]:
    """The lane's shared cell pools; without ``boosted_teams`` they follow the shared dispatcher."""
    if boosted_teams is None:
        pools = [CapacityExecutor(model_slots, thread_name_prefix=f"{lane.value}-{name}")
                 for name in ("red", "review", "judge")]
    else:
        teams_cfg = ctx.settings.teams
        judge_cfg = ctx.settings.judge
        eff_analysis = max(boosted_teams, max_analysis_workers or boosted_teams)
        eff_judging = max(boosted_teams, max_judging_workers or boosted_teams)
        red_workers = max(1, eff_analysis * max(1, int(teams_cfg.red_per_team)))
        review_workers = max(
            1,
            eff_judging * _review_workers(ctx),
        )
        judge_workers = max(1, eff_judging * max(1, int(judge_cfg.workers) if judge_cfg else 1))
        pools = [ThreadPoolExecutor(max_workers=workers, thread_name_prefix=f"{lane.value}-{name}")
                 for name, workers in (("red", red_workers), ("review", review_workers), ("judge", judge_workers))]
    prev_red, prev_review, prev_judge = ctx._red_pool, ctx._review_pool, ctx._judge_pool
    try:
        with pools[0] as red_pool, pools[1] as review_pool, pools[2] as judge_pool:
            ctx._red_pool = red_pool
            ctx._review_pool = review_pool
            ctx._judge_pool = judge_pool
            try:
                yield
            finally:
                ctx._red_pool = prev_red
                ctx._review_pool = prev_review
                ctx._judge_pool = prev_judge
    finally:
        _shutdown_idle_copilot_daemons()


def _team_body(ctx: ReviewContext, work: PackageWork, routing: Mapping[str, Any], reds: list[_Cell],
               result: TeamResult) -> None:
    teams = ctx.settings.teams
    with _borrow_or_create_pool(
        ctx._red_pool,
        max_workers=max(1, teams.red_per_team),
        thread_name_prefix="red",
    ) as pool:
        futures = [pool.submit(_run, ctx, cell, _validator(ctx, cell.spec.role, invocation=cell.invocation))
                   for cell in reds]
        _await_ordered(futures, ctx=ctx)
    for cell in reds:
        _record(result, cell)
        if work.lane is Lane.HUNT:
            result.coverage.append(_coverage_row(work, cell))
    if work.lane is Lane.HUNT:
        for persona in routing.get("missing_personas", ()):
            result.coverage.append({"unit_key": work.unit_key, "package_id": work.package_id,
                                    "round": work.round_index, "strategy": None, "persona": persona,
                                    "status": "gap", "cell_id": None, "reason": "expected_specialist_not_scheduled"})
        for item in routing.get("strategy_gaps", ()):
            result.coverage.append({"unit_key": work.unit_key, "package_id": work.package_id,
                                    "round": work.round_index,
                                    "strategy": item["strategy"], "persona": None, "status": "gap",
                                    "cell_id": None, "reason": item["reason"]})

    groups = _normalize(ctx, work, reds, result)
    admitted = _triage(ctx, work, groups, result)
    reviews: list[tuple[dict[str, Any], tuple[_Cell, ...], tuple[_Cell, ...]]] = []
    for group in admitted:
        claim: Claim = group["claim"]
        extra_affected = (
            tuple(e for e in claim.affected_entities if not str(e).startswith(TOOL_OBSERVATION_PREFIX))
            if work.lane is Lane.HUNT and ctx.settings.lanes.hunt_scanner_blind
            else claim.affected_entities
        )
        claim_view, added = ctx.package_view(work).with_extra(extra_affected)
        document = _routed(claim_view, routing, group["persona"])
        blue_input = {"claim": _claim_view(claim, statement=True, labels=added, names=ctx.entity_name),
                      "package": document}
        # The blind verifier\'s request is built here and only here: the claim\'s identity fields and the package.
        verifier_input = {"claim": _claim_view(claim, statement=False, labels=added, names=ctx.entity_name),
                          "package": document}
        # The blue refuter is opt-in (review protocol v3, D8): with ``teams.blue_per_team`` 0 no blue cell is built
        # and the verifier alone answers the claim; the judge, when enabled, then sees no blue side.
        blues: tuple[_Cell, ...] = ()
        if teams.blue_per_team > 0:
            blues = (
                _cell(ctx, work, routing, role=Role.BLUE_TEAM_REFUTER, persona=group["persona"],
                      task=BlueTask.CONTROL.value, kind="blue", claim=claim, view=claim_view,
                      task_input={**blue_input, "task": BlueTask.CONTROL.value}),
                _cell(ctx, work, routing, role=Role.BLUE_TEAM_REFUTER, persona=group["persona"],
                      task=BlueTask.REACHABILITY.value, kind="blue", claim=claim, view=claim_view,
                      task_input={**blue_input, "task": BlueTask.REACHABILITY.value}),
            )
        verifiers = _verifier_cells(ctx, work, routing, persona=group["persona"], claim=claim,
                                    **_verifier_source(ctx, work, claim, claim_view).request(claim_view, verifier_input),
                                    origin_red_actors=tuple(_actor(c) for c in group["cells"]))
        reviews.append((group, blues, verifiers))
    workers = _review_workers(ctx)
    with _borrow_or_create_pool(
        ctx._review_pool,
        max_workers=workers,
        thread_name_prefix="review",
    ) as pool:
        futures = []
        for group, blues, verifiers in reviews:
            claim_id = group["claim"].claim_id
            for blue in blues:
                futures.append(pool.submit(_run, ctx, blue, _validator(
                    ctx, Role.BLUE_TEAM_REFUTER, claim_id=claim_id, task=blue.spec.task)))
            for verifier in verifiers:
                futures.append(pool.submit(_run, ctx, verifier, _validator(
                    ctx, Role.INDEPENDENT_VERIFIER, claim_id=claim_id), capture=True,
                    request_check=VERIFIER_REQUEST_CHECK_NAME))
        _await_ordered(futures, ctx=ctx)
    judges = _plan_judges(ctx, work, routing, reviews, result)
    _run_judges(ctx, judges)
    warrant_scope = _warrant_scope(work) if _warrants_enabled(ctx) else None
    for group, blues, verifiers in reviews:
        _review(ctx, group, blues, verifiers[0], result, scope=warrant_scope, peers=verifiers[1:])
    for plan in judges:
        _judged(ctx, plan, result)


@dataclass
class _JudgePlan:
    """One planned judge cell: the claim it judges, the side-to-role map and the cells behind the two sides."""

    group: Mapping[str, Any]
    cell: _Cell
    assignment: dict[str, str]
    blues: tuple[_Cell, ...]
    markers: tuple[str, ...]
    index: int
    verifiers: tuple[_Cell, ...] = ()    # with several verifiers: whose identities must not reach the judge


def _blindness_markers(ctx: ReviewContext, actors: Sequence[_Cell], judge: ModelProfileSettings,
                       verifiers: Sequence[_Cell] = ()) -> tuple[str, ...]:
    """Identifiers of the red and blue side that must not reach a judge: their role names, and for the cells behind
    the two sides their task, strategy and persona names, cell and actor identities, and a model name the judge does
    not itself run on. (Only identifiers: a generic word such as ``variant`` is not an identity.)"""
    found = {role.value for role in (*RED_ROLES, Role.BLUE_TEAM_REFUTER)}
    for cell in actors:
        found |= {cell.cell_id, _actor(cell).actor_id}
        for name in (cell.spec.task, cell.spec.strategy, cell.spec.persona):
            if name and "_" in name and name != JUDGE_PERSONA:
                found.add(name)
        found |= {cell.spec.model, _actor(cell).model} - {judge.model}
    for cell in verifiers:
        found |= {cell.cell_id, _actor(cell).actor_id}
        found |= {cell.spec.model, _actor(cell).model} - {judge.model}
    return tuple(sorted(item for item in found if item))


def _plan_judges(ctx: ReviewContext, work: PackageWork, routing: Mapping[str, Any],
                 reviews: Sequence[tuple[dict[str, Any], tuple[_Cell, ...], tuple[_Cell, ...]]], result: TeamResult
                 ) -> list[_JudgePlan]:
    """Judge cells for the admitted claims ``roles.adjudication_judge.when`` selects; the rest are accounted."""
    settings = ctx.settings.judge
    if settings is None:
        return []
    plans: list[_JudgePlan] = []
    profile = ctx.profile(Role.ADJUDICATION_JUDGE)
    for group, blues, verifiers in reviews:
        claim: Claim = group["claim"]
        if not profile.enabled:
            result.judging[claim.claim_id] = {"selected": False, "reason": "model_profile_disabled"}
            result.gaps.append(make_gap(GapClass.COVERAGE_GAP, claim.claim_id,
                                        "judge_not_convened:model_profile_disabled"))
            continue
        red = red_side((proposal, red_result) for _cell_, proposal, red_result, _seen_ in group["items"])
        blue, dispositions = blue_side(
            cell.outcome.result if cell.record is not None and cell.record.status is CellStatus.SUCCEEDED else None
            for cell in blues)
        if not selected(settings.when, red_affirmed=red_affirms(red), blue_dispositions=dispositions):
            result.judging[claim.claim_id] = {
                "selected": False,
                "reason": "red_not_affirmed" if not red_affirms(red) else (
                    "no_conflict" if settings.when == "conflict" else "no_disagreement")}
            continue
        extra_affected = (
            tuple(e for e in claim.affected_entities if not str(e).startswith(TOOL_OBSERVATION_PREFIX))
            if work.lane is Lane.HUNT and ctx.settings.lanes.hunt_scanner_blind
            else claim.affected_entities
        )
        claim_view, added = ctx.package_view(work).with_extra(extra_affected)
        actors = (*group["cells"], *blues)
        panel = tuple(verifiers) if _verifier_slots(ctx) else ()
        markers = _blindness_markers(ctx, actors, profile, panel)
        entries = []
        for index in range(settings.judges_per_claim):
            assignment = side_assignment(ctx.core.manifest_sha256, claim.claim_id, index)
            shown = present({"red": red, "blue": blue}, assignment, claim_view, max_why=settings.max_why_chars,
                            max_rows=settings.max_cited_rows_per_side, markers=markers,
                            describe=lambda ref: ctx.describe(ref, settings.max_cited_row_chars))
            task_input = {"task": JUDGE_TASK,
                          "claim": _claim_view(claim, statement=True, labels=added, names=ctx.entity_name),
                          "package": _routed(shown.view, routing, JUDGE_PERSONA),
                          "sides": shown.sides, "cited_rows": shown.cited_rows}
            cell = _cell(ctx, work, routing, role=Role.ADJUDICATION_JUDGE, persona=JUDGE_PERSONA, task=JUDGE_TASK,
                         kind="judge", claim=claim, strategy=f"judge-{index + 1}", view=shown.view,
                         task_input=task_input, side_map=assignment, extra_entities=shown.rows)
            plans.append(_JudgePlan(group, cell, assignment, blues, markers, index, panel))
            entries.append(cell.cell_id)
        result.judging[claim.claim_id] = {"selected": True, "cells": entries}
    return plans


def _run_judges(ctx: ReviewContext, plans: Sequence[_JudgePlan]) -> None:
    if not plans:
        return
    settings = ctx.settings.judge
    workers = max(1, min(settings.workers if settings else 1, len(plans)))
    with _borrow_or_create_pool(
        ctx._judge_pool,
        max_workers=workers,
        thread_name_prefix="judge",
    ) as pool:
        futures = [pool.submit(_run, ctx, plan.cell, _validator(ctx, Role.ADJUDICATION_JUDGE,
                                                                claim_id=plan.group["claim"].claim_id),
                               capture=True, request_check=JUDGE_REQUEST_CHECK_NAME) for plan in plans]
        _await_ordered(futures, ctx=ctx)
    for plan in plans:
        # The side-to-role map is part of the terminal record and of nothing the model sees.
        plan.cell.record = replace(plan.cell.record, side_map=tuple(sorted(plan.assignment.items())))


def _without_fallback_model(request: bytes, model: str) -> bytes:
    """A request without its ``model`` field if another model took it over from ``model``: that field only routes
    the call, and the other side may have run on the same fallback model."""
    try:
        document = json.loads(request)
    except ValueError:
        return request
    if not isinstance(document, dict) or document.get("model") == model:
        return request
    document.pop("model", None)
    return json.dumps(document, sort_keys=True).encode("utf-8")


def _judge_request_blind(plan: _JudgePlan) -> tuple[bool, str]:
    """Whether the stored judge request holds none of the red or blue identifiers, and why not (fails closed).

    A fresh run checks the exact request bytes and records the result beside the receipt (hashes and the offending
    identifier). A reused cell sent no request; its recorded check is used when the markers are unchanged, and
    otherwise the check fails closed.
    """
    cell = plan.cell
    digest = sha256_hex(list(plan.markers))
    check_name = f"{JUDGE_REQUEST_CHECK_NAME}-{cell.record.attempts}.json"
    sidecar = Path(cell.outcome.receipt_paths[-1]).with_name(check_name) \
        if cell.outcome.receipt_paths else None
    if requests := tuple(cell.requests):
        if any(not req for req in requests):
            return False, "judge_request_unverified"
        joined = b"\n".join(_without_fallback_model(item, cell.spec.model) for item in requests)
        leaked = sorted(marker for marker in plan.markers if marker.encode("utf-8") in joined)
        if sidecar is not None:
            _publish_check(sidecar, {"schema": "appsec-review/judge-request-check/1", "cell_id": cell.cell_id,
                                  "attempt": cell.record.attempts, "markers_sha256": digest,
                                  "request_sha256s": [sha256_hex(item.decode("utf-8")) for item in requests],
                                  "contains_forbidden_marker": bool(leaked), "leaked": leaked[:8]})
        return not leaked, (f"judge_request_contains_identifier:{leaked[0]}" if leaked else "")
    if cell.record is None or sidecar is None:
        return False, "judge_request_unverified"
    try:
        check = json.loads(sidecar.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        check = None
    if not _is_valid_judge_request_check(
        check, cell_id=cell.cell_id, attempt=cell.record.attempts, markers_sha256=digest
    ):
        return False, "judge_request_unverified"
    _consume_check(sidecar)
    if check["contains_forbidden_marker"] is not False:
        return False, f"judge_request_contains_identifier:{(check.get('leaked') or ['?'])[0]}"
    return True, ""


def _judge_relations(ctx: ReviewContext, cell: _Cell, claim_id: str, per_predicate: Mapping[str, Any],
                     seen: set[str]) -> tuple[list[EvidenceRelation], list[Gap]]:
    """Evidence relations from a judge\'s citations, with provenance ``adjudication_judge``.

    Siding with red on a predicate records ``supports`` for each direct citation, siding with blue ``contradicts``;
    a citation that is not a direct, complete row records ``qualifies``. ``both``, ``neither`` and ``unresolved``
    record none. Admissibility is the ordinary re-resolution; a judge cannot make a row direct.
    """
    relations: list[EvidenceRelation] = []
    gaps: list[Gap] = []
    receipt = cell.record.receipt_sha256 if cell.record else None
    for name, entry in sorted(per_predicate.items()):        # receipts store keys sorted; so does a fresh run
        verdict = entry["verdict"]
        if verdict not in (JudgeVerdictValue.RED_CORRECT.value, JudgeVerdictValue.BLUE_CORRECT.value):
            continue
        decided = RelationKind.SUPPORTS if verdict == JudgeVerdictValue.RED_CORRECT.value else RelationKind.CONTRADICTS
        for ref in entry["cites"]:
            resolved: EvidenceRelation | Gap | None = None
            for kind in (decided, RelationKind.QUALIFIES):
                resolved = resolve_relation(
                    ctx.core, claim_id=claim_id, predicate=Predicate(name), kind=kind, entity_id=ref,
                    producing_cell_id=cell.cell_id, retrieval_receipt_sha256=receipt if ref in seen else None,
                    rule_predicates=ctx.rule_predicates.get(ref, ()))
                if not isinstance(resolved, EvidenceRelation) or satisfies(resolved):
                    break                      # a gap, or a direct complete row, stands as decided
            if isinstance(resolved, EvidenceRelation):
                relations.append(replace(resolved, provenance=PROVENANCE))
            elif resolved is not None:
                gaps.append(resolved)
    return relations, gaps


def _judged(ctx: ReviewContext, plan: _JudgePlan, result: TeamResult) -> None:
    """Record one judge cell: its terminal record, and (when it answered and stayed blind) verdict and relations."""
    cell, claim = plan.cell, plan.group["claim"]
    _record(result, cell)
    entry: dict[str, Any] = {"cell_id": cell.cell_id, "status": cell.record.status.value, "verdict": None,
                             "judge_model_distinct": None}
    result.judging.setdefault(claim.claim_id, {}).setdefault("results", []).append(entry)
    if cell.record.status is not CellStatus.SUCCEEDED or cell.outcome.result is None:
        return
    blind, why = _judge_request_blind(plan)
    if not blind:
        # Fail closed: a verdict whose request could carry a side\'s identity is dropped, never trusted.
        result.gaps.append(make_gap(GapClass.AUTHORITY_ERROR, claim.claim_id, why))
        return
    document = cell.outcome.result
    settings = ctx.settings.judge
    named = {role.value for role in (settings.require_distinct_from_roles if settings else ())}
    compared = [_actor(other) for other in (*plan.group["cells"], *plan.blues) if other.spec.role.value in named]
    distinct = model_distinct(_actor(cell), compared)
    verdict = JudgeVerdict(
        verdict_id=make_id("judge_verdict", 1, {"claim_id": claim.claim_id, "cell_id": cell.cell_id}),
        claim_id=claim.claim_id, verdict=JudgeVerdictValue(document["verdict"]),
        per_predicate=tuple(JudgePredicateVerdict(Predicate(name), JudgeVerdictValue(item["verdict"]),
                                                  tuple(sorted(item["cites"])))
                            for name, item in sorted(document["per_predicate"].items())),
        reason=str(document["reason"]), cell_id=cell.cell_id, judge_model_distinct=distinct)
    found, failed = _judge_relations(ctx, cell, claim.claim_id, document["per_predicate"], _seen(cell))
    result.judge_verdicts.append(verdict)
    result.relations.extend(found)
    result.gaps.extend(failed)
    entry.update(verdict=verdict.verdict.value, judge_model_distinct=distinct, verdict_id=verdict.verdict_id)


_CWE_EQUIVALENCE_FAMILIES: tuple[tuple[str, frozenset[str], int], ...] = (
    ("mem_write", frozenset({"CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-787"}), 3),
    ("numeric_conv", frozenset({"CWE-190", "CWE-191", "CWE-195", "CWE-681"}), 2),
    ("path_traversal", frozenset({"CWE-22", "CWE-23"}), 1),
    ("cmd_injection", frozenset({"CWE-74", "CWE-77", "CWE-78", "CWE-88"}), 2),
    ("authn", frozenset({"CWE-287", "CWE-306"}), 1),
    ("authz", frozenset({"CWE-284", "CWE-285", "CWE-862", "CWE-863"}), 2),
)
_CWE_FAMILY_BY_ID: Mapping[str, str] = {
    cwe: f"cwe_fam:{family}"
    for family, members, _max_rank in _CWE_EQUIVALENCE_FAMILIES
    for cwe in members
}
_CWE_FAMILY_MAX_RANK: Mapping[str, int] = {
    f"cwe_fam:{family}": max_rank
    for family, _members, max_rank in _CWE_EQUIVALENCE_FAMILIES
}
_CWE_SPECIFICITY_RANK: Mapping[str, int] = {
    "CWE-119": 0, "CWE-120": 1, "CWE-787": 2, "CWE-121": 3, "CWE-122": 3,
    "CWE-681": 0, "CWE-190": 1, "CWE-191": 1, "CWE-195": 2,
    "CWE-22": 0, "CWE-23": 1,
    "CWE-74": 0, "CWE-77": 1, "CWE-78": 2, "CWE-88": 2,
    "CWE-287": 0, "CWE-306": 1,
    "CWE-284": 0, "CWE-285": 1, "CWE-862": 2, "CWE-863": 2,
}


def _primary_construct_key(ctx: Any, affected_entities: Sequence[str]) -> tuple[str, ...]:
    enclosing_fn = getattr(ctx, "enclosing_symbol", None)
    symbols: set[str] = set()
    for entity_id in affected_entities:
        if entity_id.startswith("asr:symbol:"):
            symbols.add(entity_id)
        elif callable(enclosing_fn):
            resolved = enclosing_fn(entity_id)
            if isinstance(resolved, str) and resolved.startswith("asr:symbol:"):
                symbols.add(resolved)
    return tuple(sorted(symbols)) if symbols else tuple(sorted(affected_entities))


def _semantic_defect_key(ctx: Any, claim: Claim) -> tuple[tuple[str, ...], str | None, str]:
    construct = _primary_construct_key(ctx, claim.affected_entities)
    cwe = claim.weakness_cwe
    cwe_family = _CWE_FAMILY_BY_ID.get(cwe, cwe) if cwe is not None else None
    pred = claim.security_predicate
    if pred is SecurityPredicate.OTHER and cwe is not None:
        pred = SECURITY_PREDICATE_CWE_ROLLUP.get(cwe, pred)
    if cwe_family == "cwe_fam:cmd_injection" and pred in {
        SecurityPredicate.INJECTION,
        SecurityPredicate.COMMAND_INJECTION,
    }:
        pred_group = "injection_cmd"
    elif cwe_family == "cwe_fam:numeric_conv" and pred in {
        SecurityPredicate.INTEGER_ERROR,
        SecurityPredicate.MEMORY_CORRUPTION,
    }:
        pred_group = "numeric_or_memory"
    elif cwe_family == "cwe_fam:authz" and pred in {
        SecurityPredicate.AUTHZ_BYPASS,
        SecurityPredicate.AUTHN_BYPASS,
    }:
        pred_group = "access_control"
    else:
        pred_group = pred.value
    return (construct, cwe_family, pred_group)


def _claim_preference_key(claim: Claim) -> tuple[int, int, int, int, int]:
    cwe_rank = -1 if claim.weakness_cwe is None else _CWE_SPECIFICITY_RANK.get(claim.weakness_cwe, 2)
    cwe_num = (
        int(claim.weakness_cwe.split("-", 1)[1])
        if claim.weakness_cwe and "-" in claim.weakness_cwe and claim.weakness_cwe.split("-", 1)[1].isdigit()
        else 999999
    )
    pred_rank = (
        0 if claim.security_predicate is SecurityPredicate.OTHER
        else 1 if claim.security_predicate is SecurityPredicate.INJECTION
        else 2
    )
    has_symbol = int(any(e.startswith("asr:symbol:") for e in claim.affected_entities))
    return (cwe_rank, pred_rank, has_symbol, -len(claim.affected_entities), -cwe_num)


def _cwe_can_be_outranked(cwe: str | None) -> bool:
    if cwe is None or cwe not in _CWE_FAMILY_BY_ID:
        return False
    return _CWE_SPECIFICITY_RANK.get(cwe, 2) < _CWE_FAMILY_MAX_RANK[_CWE_FAMILY_BY_ID[cwe]]


def _retarget_norm_gaps(gaps: Iterable[Gap], target_claim_id: str) -> list[Gap]:
    return [
        make_gap(gap.gap_class, target_claim_id, gap.reason, round=gap.round, predicate=gap.predicate)
        if gap.subject_id != target_claim_id
        else gap
        for gap in gaps
    ]


def _remap_claim_references(result: TeamResult, old_claim_id: str, new_claim_id: str) -> None:
    if old_claim_id == new_claim_id:
        return
    for entry in result.poc_basis:
        if entry.get("claim_id") == old_claim_id:
            entry["claim_id"] = new_claim_id
    for seed_entry in result.chain_seeds:
        mapping = seed_entry.get("proposal_claims")
        if isinstance(mapping, dict):
            for local_key, mapped_id in list(mapping.items()):
                if mapped_id == old_claim_id:
                    mapping[local_key] = new_claim_id


def _normalize(ctx: ReviewContext, work: PackageWork, reds: list[_Cell], result: TeamResult) -> list[dict[str, Any]]:
    """Package-local normalization of admitted red results: one group per semantic defect.

    Every succeeded red cell contributes its lead accounting, its named gaps and its chain seeds
    (a run-owned artifact, never claims); proposals sharing an exact claim_id or semantic defect key
    within the package coalesce onto the most specific CWE claim before Blue/Verifier/Judge fanout.
    """
    semantic_groups: dict[tuple[tuple[str, ...], str | None, str], dict[str, Any]] = {}
    pending_seeds: list[tuple[_Cell, Mapping[str, Any], dict[str, tuple[tuple[str, ...], str | None, str]]]] = []
    pending_pocs: list[tuple[tuple[tuple[str, ...], str | None, str], _Cell, Mapping[str, Any]]] = []
    for cell in reds:
        if cell.record is None or cell.record.status is not CellStatus.SUCCEEDED or cell.outcome.result is None:
            continue
        red = cell.outcome.result
        seen = _seen(cell)
        result.lead_entries.extend((cell.cell_id, lead, outcome)
                                   for lead, outcome in sorted(red_discovery.lead_outcomes(red).items()))
        result.gaps.extend(_worker_gap(cell, item) for item in red_discovery.named_gaps(red))
        local_sem_keys: dict[str, tuple[tuple[str, ...], str | None, str]] = {}
        for proposal in red["proposals"]:
            reference = str(proposal["local_id"])
            weakness = proposal["weakness"]
            try:
                normalized = normalize_claim(
                    lane=work.lane, package_id=work.package_id, affected_entities=proposal["affected_entities"],
                    weakness_cwe=weakness["id"] if weakness else None,
                    security_predicate=proposal["security_predicate"],
                    preconditions=proposal["attacker_entry"]["preconditions"], statement=proposal["statement"],
                    accepted_cwe_ids=ctx.accepted_cwe_ids, enclosing_symbol=ctx.enclosing_symbol,
                    origin_cell_ids=(cell.cell_id,))
            except (ValueError, KeyError, TypeError) as exc:
                result.gaps.append(make_gap(GapClass.EVIDENCE_GAP, f"hypothesis:{cell.cell_id}:{reference}",
                                            f"gate:closed_vocabulary: {exc}"))
                result.triage.append({"cell_id": cell.cell_id, "claim_ref": reference, "claim_id": None,
                                      "decision": "rejected", "reason": "closed_vocabulary"})
                _audit_proposals(result, work, [(cell, proposal)], None, "rejected", "closed_vocabulary")
                continue
            claim = normalized.claim
            sem_key = _semantic_defect_key(ctx, claim)
            local_sem_keys[reference] = sem_key
            if proposal.get("poc_basis") is not None:
                pending_pocs.append((sem_key, cell, dict(proposal["poc_basis"])))
            group = semantic_groups.get(sem_key)
            if group is None:
                group = {"claim": claim, "cells": [], "items": [], "raw_gaps": [], "persona": cell.spec.persona}
                semantic_groups[sem_key] = group
            else:
                upgrade = _claim_preference_key(claim) > _claim_preference_key(group["claim"])
                preferred = claim if upgrade else group["claim"]
                if upgrade:
                    group["persona"] = cell.spec.persona
                merged_pre = (
                    merge_preconditions(group["claim"], claim)
                    if group["claim"].preconditions != claim.preconditions
                    else preferred.preconditions
                )
                group["claim"] = replace(preferred, preconditions=merged_pre)
            group["cells"].append(cell)
            group["items"].append((cell, proposal, red, seen))
            group["raw_gaps"].extend(normalized.gaps)
        for seed in red_discovery.chain_seeds(red):
            pending_seeds.append((cell, seed, local_sem_keys))
    for sem_key, cell, poc_doc in pending_pocs:
        result.poc_basis.append({"claim_id": semantic_groups[sem_key]["claim"].claim_id,
                                 "package_id": work.package_id, "lane": work.lane.value,
                                 "cell_id": cell.cell_id, "poc_basis": poc_doc})
    for cell, seed, local_sem_keys in pending_seeds:
        steps = sorted({str(step["proposal_id"]) for step in seed["steps"] if step["proposal_id"]})
        result.chain_seeds.append({
            "package_id": work.package_id, "lane": work.lane.value,
            "cell_id": cell.cell_id, "seed_local_id": seed["local_id"],
            "proposal_claims": {
                local: (semantic_groups[local_sem_keys[local]]["claim"].claim_id if local in local_sem_keys else None)
                for local in steps
            },
            "seed": dict(seed),
        })
    groups: dict[str, dict[str, Any]] = {}
    for sem_group in semantic_groups.values():
        cid = sem_group["claim"].claim_id
        sem_group["gaps"] = _retarget_norm_gaps(sem_group["raw_gaps"], cid)
        groups[cid] = sem_group
    ordered = []
    warrant_scope = _warrant_scope(work) if _warrants_enabled(ctx) else None
    for claim_id in sorted(groups):
        group = groups[claim_id]
        cells = sorted({cell.cell_id for cell in group["cells"]})
        group["claim"] = replace(group["claim"], origin_cell_ids=tuple(cells))
        relations: dict[str, EvidenceRelation] = {}
        group_warrants: dict[str, PredicateWarrant] = {}
        gaps = list({gap.gap_id: gap for gap in group["gaps"]}.values())
        requests: list[dict[str, Any]] = []
        for cell, proposal, red, seen in group["items"]:
            found, failed = _red_relations(ctx, cell, claim_id, red, proposal, seen,
                                           claim=group["claim"], scope=warrant_scope, warrants=group_warrants)
            relations.update((relation.relation_id, relation) for relation in found)
            gaps.extend(failed)
            requests.extend(_requests(cell, claim_id, red_discovery.proposal_requests(red, proposal["local_id"])))
        group["relations"] = [relations[key] for key in sorted(relations)]
        group["warrants"] = group_warrants
        group["relation_gaps"] = gaps
        group["requests"] = requests
        group["support"] = len({relation.predicate for relation in relations.values()
                                if relation.kind is RelationKind.SUPPORTS and satisfies(relation)})
        group["narratives"] = [text for _cell_, proposal, _red, _seen in group["items"]
                               for text in _markers(red_discovery.narratives(proposal))]
        ordered.append(group)
    return ordered


def _audit_proposals(result: TeamResult, work: PackageWork, items, claim_id: str | None,
                     decision: str, reason: str | None) -> None:
    """Keep the original proposal membership that the aggregate triage rows cannot recover."""
    for cell, proposal in items:
        result.audit_proposals.append({
            "package_id": work.package_id, "cell_id": cell.cell_id, "round": work.round_index,
            "proposal_ref": proposal["local_id"], "claim_id": claim_id,
            "decision": decision, "reason": reason, "receipt_sha256": cell.record.receipt_sha256})


def _triage(ctx: ReviewContext, work: PackageWork, groups: list[dict[str, Any]],
            result: TeamResult) -> list[dict[str, Any]]:
    """Lane B gate, then every remaining claim in support order. ``*_max_claims_per_package`` is the
    batch size of the streaming path; it never leaves a claim out."""
    candidates = []
    for group in sorted(groups, key=lambda item: (-item["support"], item["claim"].claim_id)):
        claim = group["claim"]
        existing = {item.claim_id for item in result.claims}
        if claim.claim_id not in existing:
            result.claims.append(claim)
        result.gaps.extend(group["relation_gaps"])
        if work.lane is Lane.HUNT:
            unresolved = sorted(identity for _cell_, proposal, red, _seen in group["items"]
                                for identity in red_discovery.cited_entities(red, proposal)
                                if not ctx.resolves(identity))
            if unresolved:
                result.gaps.append(make_gap(GapClass.EVIDENCE_GAP, claim.claim_id,
                                            f"gate:unresolvable_citation ({len(unresolved)} identities)"))
                result.triage.append({"claim_id": claim.claim_id, "decision": "rejected",
                                      "reason": "unresolvable_citation", "support": group["support"]})
                result.requests.extend(group["requests"])
                result.withdrawn_claims.setdefault(claim.claim_id, BudgetDisposition.WITHIN_BUDGET)
                _audit_proposals(result, work, [(c, p) for c, p, _, _ in group["items"]],
                                 claim.claim_id, "rejected", "unresolvable_citation")
                continue
        candidates.append(group)
    candidates.sort(key=lambda group: (-group["support"], group["claim"].claim_id))
    previous_admitted = {item["claim_id"] for item in result.triage if item["decision"] == "admitted"}
    for admitted_id in previous_admitted:
        result.withdrawn_claims.pop(admitted_id, None)
    repeated = [group for group in candidates if group["claim"].claim_id in previous_admitted]
    fresh = [group for group in candidates if group["claim"].claim_id not in previous_admitted]
    admitted = repeated + fresh
    for group in admitted:
        result.withdrawn_claims.pop(group["claim"].claim_id, None)
        if group["claim"].claim_id not in previous_admitted:
            result.triage.append({"claim_id": group["claim"].claim_id, "decision": "admitted", "reason": None,
                                  "support": group["support"]})
        result.relations.extend(group["relations"])
        result.warrants.update(group.get("warrants", {}))
        result.requests.extend(group["requests"])
        _audit_proposals(result, work, [(c, p) for c, p, _, _ in group["items"]],
                         group["claim"].claim_id, "admitted", None)
    return admitted


def _actor(cell: _Cell) -> ActorRecord:
    """The cell as an actor, under the model that answered it (not the configured one, if another took over)."""
    answered = cell.outcome.answered_model if cell.outcome is not None else None
    return ActorRecord(actor_id=make_id("actor", 1, {"cell_id": cell.cell_id}), provider=cell.spec.provider,
                       model=answered or cell.spec.model, conversation_id=cell.cell_id)


def _review(ctx: ReviewContext, group: Mapping[str, Any], blues: tuple[_Cell, ...], verifier: _Cell,
            result: TeamResult, *, scope: WarrantScope | None = None, peers: tuple[_Cell, ...] = ()) -> None:
    """Record the refuters' and verifiers' answers to one claim; ``peers`` are its other verifiers."""
    claim: Claim = group["claim"]
    markers = list(group["narratives"])
    verifiers = (verifier, *peers)
    for cell in (*blues, *verifiers):
        _record(result, cell)
    for cell in blues:
        if cell.record.status is CellStatus.SUCCEEDED and cell.outcome.result is not None:
            found, failed = _relations(ctx, cell, claim.claim_id, cell.outcome.result.get("proposed_relations", ()),
                                       _seen(cell), claim=claim, scope=scope, warrants=result.warrants)
            result.relations.extend(found)
            result.gaps.extend(failed)
            result.requests.extend(_requests(cell, claim.claim_id, cell.outcome.result.get("evidence_requests", ())))
            markers.extend(_narratives(cell.outcome.result))
    for item in verifiers:
        _review_verifier(ctx, group, blues, item, [other for other in verifiers if other is not item], list(markers),
                         result, scope=scope)


def _review_verifier(ctx: ReviewContext, group: Mapping[str, Any], blues: tuple[_Cell, ...], verifier: _Cell,
                     peers: Sequence[_Cell], markers: list[str], result: TeamResult, *,
                     scope: WarrantScope | None) -> None:
    claim: Claim = group["claim"]
    # Decision 2: recorded from the models that answered the cells, whatever the verifier's outcome.
    verifier_model_distinct = model_distinct(_actor(verifier), [_actor(cell) for cell in group["cells"]])
    if verifier.record.status is not CellStatus.SUCCEEDED or verifier.outcome.result is None:
        terminal = [gap for gap in verifier.outcome.gaps if gap.gap_class is not GapClass.AUTHORITY_ERROR]
        result.verifier_gaps[claim.claim_id] = _with_verifier_gaps(
            result.verifier_gaps.get(claim.claim_id, ()), verifier, terminal)
        result.independence.setdefault(claim.claim_id, []).append({
            "verifier_cell_id": verifier.cell_id, "independent": False, "provider_distinct": False,
            "verifier_model_distinct": verifier_model_distinct, "review_id": None, "gap_ids": sorted(gap.gap_id for gap in terminal), "status": verifier.record.status.value,
            **_panel_row(verifier, group["cells"], terminal)})
        return
    seen = _seen(verifier)
    found, failed = _relations(ctx, verifier, claim.claim_id, verifier.outcome.result.get("proposed_relations", ()),
                               seen, claim=claim, scope=scope, warrants=result.warrants)
    result.relations.extend(found)
    result.gaps.extend(failed)
    result.requests.extend(_requests(verifier, claim.claim_id, verifier.outcome.result.get("evidence_requests", ())))
    reviewed = [_actor(cell) for cell in (*group["cells"], *blues)]
    others = [*reviewed, *map(_actor, peers)]
    # Persist the same identity checks R6 applies to fresh bytes, not just narrative checks.
    markers.extend(other.actor_id for other in others)
    marker_digest = sha256_hex(sorted(set(markers)))
    request_bytes, replayed_check = _verifier_request_evidence(ctx, verifier, markers, marker_digest)
    independent, gaps = verify_independence(
        _actor(verifier), others, request_bytes, markers, found, required_predicates_for(claim),
        {verifier.record.receipt_sha256} if verifier.record.receipt_sha256 else set(),
        claim_id=claim.claim_id,
        replayed_request_check=replayed_check)
    result.gaps.extend(gaps)
    result.independence.setdefault(claim.claim_id, []).append({
        "verifier_cell_id": verifier.cell_id, "independent": independent,
        "provider_distinct": provider_distinct(_actor(verifier), reviewed),
        "verifier_model_distinct": verifier_model_distinct,
        "review_id": make_id("review", 1, {"cell_id": verifier.cell_id, "claim_id": claim.claim_id}),
        "gap_ids": sorted(gap.gap_id for gap in gaps), "status": verifier.record.status.value,
        **_panel_row(verifier, group["cells"], gaps)})
    actor = _actor(verifier)
    check_path = ctx.receipts_root / verifier.cell_id / f"{VERIFIER_REQUEST_CHECK_NAME}-{verifier.record.attempts}.json"
    has_verified_request_check = (request_bytes is not None or replayed_check is not None) and check_path.is_file()
    result.independence[claim.claim_id][-1]["audit"] = {
        "schema": "appsec-review/verifier-structure-capture/1",
        "actor_distinct": all(actor.actor_id != other.actor_id for other in others),
        "conversation_fresh": bool(actor.conversation_id) and all(
            actor.conversation_id != other.conversation_id for other in others),
        "prior_response_absent": actor.prior_response_sha256 is None,
        "shared_actor_cache_absent": actor.cache_key is None or all(
            actor.cache_key != other.cache_key for other in others),
        "request_check": ({"path": check_path.relative_to(ctx.run_root).as_posix(),
                           "sha256": file_sha256(check_path)}
                          if has_verified_request_check else None),
        "request_markers_absent": (not any(
            marker.encode("utf-8") in request_bytes for marker in [*markers, *(other.actor_id for other in others)])
            if verifier.requests and request_bytes is not None else None),
    }


def _verifier_request_evidence(
    ctx: ReviewContext, verifier: _Cell, markers: Sequence[str], digest: str
) -> tuple[bytes | None, dict[str, Any] | None]:
    """Return ``(fresh_request_bytes, replayed_request_check)`` for the R6 blindness check.

    A fresh run checks the exact non-empty request bytes and records the sidecar next to the cell
    receipt (hashes only). A reused cell sent no request; its persisted ``verifier-request-check/1``
    is validated against the exact cell, attempt, and complete marker set (including other actors'
    identities). Missing, invalid, or failed checks return ``(None, None)`` so R6 fails closed.
    """
    if verifier.record is None:
        return None, None
    sidecar = ctx.receipts_root / verifier.cell_id / f"independence-attempt-{verifier.record.attempts}.json"
    if requests := tuple(verifier.requests):
        if any(not item for item in requests):
            return None, None
        joined = b"\n".join(requests)
        encoded = [marker.encode("utf-8") for marker in markers]
        _publish_check(sidecar, {"schema": "appsec-review/verifier-request-check/1", "cell_id": verifier.cell_id,
                              "attempt": verifier.record.attempts, "markers_sha256": digest,
                              "request_sha256s": [sha256_hex(item.decode("utf-8")) for item in requests],
                              "contains_forbidden_marker": any(marker in joined for marker in encoded)})
        return joined, None
    try:
        check = json.loads(sidecar.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        check = None
    if not is_valid_verifier_request_check(
        check, cell_id=verifier.cell_id, attempt=verifier.record.attempts, markers_sha256=digest
    ):
        return None, None
    _consume_check(sidecar)
    return None, dict(check)


def _verifier_request_bytes(ctx: ReviewContext, verifier: _Cell, markers: Sequence[str],
                            digest: str) -> bytes | None:
    """Return fresh verifier request bytes when available, else ``None`` (never magic empty bytes)."""
    request_bytes, _replayed = _verifier_request_evidence(ctx, verifier, markers, digest)
    return request_bytes


def _publish_check(path: Path, document: Mapping[str, Any]) -> None:
    from appsec_review.storage import canonical_json
    from appsec_review.storage.shared import current, publish_named
    owner = current()
    publish_named(owner.run_root if owner is not None else path.parent, path,
                  canonical_json(document), namespace="cell-check",
                  computation={"cell_id": document["cell_id"],
                               "markers_sha256": document["markers_sha256"]})


def _consume_check(path: Path) -> None:
    from appsec_review.storage.shared import current, consume_named
    owner = current()
    if owner is not None:
        consume_named(owner.run_root, path, namespace="cell-check")


# ------------------------------------------------------------------------------------------------
# One lane


def run_lane(ctx: ReviewContext, lane: Lane, packages: Sequence[PackageWork], *, other_lane_count: int,
             ledger_path: Path, stream: str, signal_dir: Path) -> dict[str, Any]:
    """Run every package of ``lane`` and seal the lane's ledger shard; returns the lane document."""
    from contextlib import nullcontext
    from appsec_review.storage.validation import validation_scope

    run_root = getattr(ctx, "run_root", None)
    scope_cm = validation_scope(run_root) if isinstance(run_root, Path) else nullcontext()
    with scope_cm:
        return _run_lane_scoped(
            ctx, lane, packages, other_lane_count=other_lane_count,
            ledger_path=ledger_path, stream=stream, signal_dir=signal_dir,
        )


def _allocation_exhausted(lane: Lane, launches: int) -> str:
    return f"lane {lane.value} allocation of {launches} exhausted (budget_team_packages)"


def _run_lane_scoped(ctx: ReviewContext, lane: Lane, packages: Sequence[PackageWork], *, other_lane_count: int,
                     ledger_path: Path, stream: str, signal_dir: Path) -> dict[str, Any]:
    ordered = _ordered_packages(packages)
    counts = {Lane.LEAD: len(ordered), Lane.HUNT: other_lane_count} if lane is Lane.LEAD else {
        Lane.LEAD: other_lane_count, Lane.HUNT: len(ordered)}
    allocation = lane_allocation(counts[Lane.LEAD], counts[Lane.HUNT], ctx.settings.lanes.lead_budget_share,
                                 ctx.settings.budgets.budget_team_packages)
    _signal(signal_dir, lane, ordered, allocation, queue_empty=False)
    other = Lane.HUNT if lane is Lane.LEAD else Lane.LEAD
    declared = _read_signal(signal_dir, other)
    if declared is not None and int(declared["declared"]) != counts[other]:
        raise IntegrityError(f"lane {other.value} declared a different package queue than the accepted manifest")
    launches = allocation[lane]
    if lane is Lane.HUNT and getattr(ctx, "cross_lane_seeds", None) is not None:
        ordered = [seeded_work(work, ctx.cross_lane_seeds) for work in ordered]
    inferred_attempt_root = (
        Path(ctx.attempt_root)
        if getattr(ctx, "attempt_root", None) is not None
        else Path(signal_dir).parent
    )
    if isinstance(ctx.semaphore, CrossLaneTeamSemaphore):
        if ctx.semaphore.attempt_root is None:
            ctx.semaphore.attempt_root = inferred_attempt_root
    elif type(ctx.semaphore) is ReviewTeamSemaphore and ctx.settings.teams.review_teams == AUTO:
        ctx.semaphore = OpenTeamSemaphore(ctx.semaphore.root, attempt_root=inferred_attempt_root)
    elif type(ctx.semaphore) is ReviewTeamSemaphore:
        ctx.semaphore = CrossLaneTeamSemaphore(
            ctx.semaphore.root,
            ctx.semaphore.slots,
            attempt_root=inferred_attempt_root,
            wait_seconds=ctx.semaphore.wait_seconds,
            poll_seconds=ctx.semaphore.poll_seconds,
        )
    lane_completed_status = "COMPLETED"
    base_workers = (
        max(1, ctx.semaphore.base_slots)
        if isinstance(ctx.semaphore, CrossLaneTeamSemaphore)
        else max(1, int(ctx.settings.teams.review_teams))
    )
    boosted_workers = (
        ctx.semaphore.boosted_slots
        if isinstance(ctx.semaphore, CrossLaneTeamSemaphore)
        else base_workers
    )
    try:
        if _use_streaming_pipeline(ctx):
            teams = _run_packages_streaming(
                ctx,
                lane,
                ordered,
                launches=launches,
                spool_root=Path(ledger_path).parent / f"{lane.value}-handoff-spool",
            )
        else:
            open_teams = isinstance(ctx.semaphore, OpenTeamSemaphore)
            with _lane_worker_pools(ctx, lane=lane, boosted_teams=None if open_teams else boosted_workers):
                limiter = _DynamicStageLimiter(
                    base_limit=base_workers,
                    boosted_limit=boosted_workers,
                    is_boosted=(
                        (lambda: ctx.semaphore.is_sibling_completed(lane))
                        if isinstance(ctx.semaphore, CrossLaneTeamSemaphore)
                        else (lambda: False)
                    ),
                )
                if isinstance(ctx.semaphore, CrossLaneTeamSemaphore):
                    ctx.semaphore.add_listener(limiter.notify)

                def _run_team_gated(work_item: PackageWork, *, launch: bool, not_launched_reason: str) -> TeamResult:
                    try:
                        if not launch:
                            return run_team(ctx, work_item, launch=False, not_launched_reason=not_launched_reason)
                        with nullcontext() if open_teams else limiter.slot(should_abort=lambda: _is_aborted(ctx)):
                            return run_team(ctx, work_item, launch=True, not_launched_reason=not_launched_reason)
                    finally:
                        _close_thread_retrieval_pools(ctx)

                with (
                    CapacityExecutor(model_slots, thread_name_prefix=lane.value) if open_teams
                    else ThreadPoolExecutor(max_workers=boosted_workers, thread_name_prefix=lane.value)
                ) as pool:
                    futures = []
                    for index, work in enumerate(ordered):
                        futures.append(
                            pool.submit(
                                _run_team_gated,
                                work,
                                launch=index < launches,
                                not_launched_reason=_allocation_exhausted(lane, launches),
                            )
                        )
                    teams = _await_ordered(futures, ctx=ctx)
    except BaseException:
        lane_completed_status = "FAILED"
        raise
    finally:
        if isinstance(ctx.semaphore, CrossLaneTeamSemaphore):
            ctx.semaphore.mark_lane_completed(lane, status=lane_completed_status)
        elif inferred_attempt_root is not None:
            try:
                write_lane_completed_marker(inferred_attempt_root, lane, status=lane_completed_status)
            except OSError:
                pass
    _signal(signal_dir, lane, ordered, allocation, queue_empty=True)
    return _seal(ctx, lane, teams, allocation, ledger_path, stream,
                 queued=[work.package_id for work in ordered])


def seeded_work(work: PackageWork, seeds: Sequence[Mapping[str, Any]]) -> PackageWork:
    """A hunt work item that knows lane A's claims: every lead claim id is a prior claim, and the
    accepted seeds whose evidence touches the unit's entities are its known claims (variant seeds when
    confirmed). Seeds elsewhere in the target are not pulled into the unit."""
    scope = set(work.entities)
    known = tuple(sorted((dict(seed) for seed in seeds
                          if scope.intersection(seed.get("evidence_entities", ()))
                          or scope.intersection(seed.get("affected_entities", ()))),
                         key=lambda item: str(item["claim_id"])))
    prior = tuple(sorted({str(seed["claim_id"]) for seed in seeds} | set(work.prior_claim_ids)))
    return replace(work, known_claims=known, prior_claim_ids=prior)


def lead_seeds(lane_document: Mapping[str, Any]) -> tuple[Mapping[str, Any], ...]:
    """The accepted seeds a sealed lane document carries (``variant_seeds``), plus one id-only entry for
    every proposed claim that no package accepted, so the other lane knows the whole claim set."""
    seeds: dict[str, Mapping[str, Any]] = {}
    for package_seeds in (lane_document.get("variant_seeds") or {}).values():
        for seed in package_seeds:
            seeds.setdefault(str(seed["claim_id"]), dict(seed))
    for claim_id in lane_document.get("proposals", {}):
        seeds.setdefault(str(claim_id), {"claim_id": str(claim_id), "state": ClaimState.PROPOSED.value,
                                         "affected_entities": [], "evidence_entities": []})
    return tuple(seeds[key] for key in sorted(seeds))


_LEAD_PACKAGE_KEYS = frozenset(("kind", "schema", "package_id"))


def _lead_menu(work: PackageWork) -> Sequence[Mapping[str, Any]]:
    if not isinstance(work.document, Mapping):
        raise IntegrityError(f"package document is not a mapping: {work.package_id}")
    if "lead_menu" not in work.document:
        if work.lane is Lane.LEAD and (_LEAD_PACKAGE_KEYS & work.document.keys()):
            raise IntegrityError(f"lead package has missing lead_menu: {work.package_id}")
        return ()
    menu = work.document["lead_menu"]
    if not isinstance(menu, (list, tuple)):
        raise IntegrityError(f"package has invalid lead_menu: {work.package_id}")
    if work.lane is Lane.LEAD and not menu and (_LEAD_PACKAGE_KEYS & work.document.keys()):
        raise IntegrityError(f"lead package has empty lead_menu: {work.package_id}")
    for entry in menu:
        if not isinstance(entry, Mapping):
            raise IntegrityError(f"package has invalid lead_menu entry: {work.package_id}")
    return menu


def _entry_exploratory(entry: Mapping[str, Any], package_id: str) -> bool:
    reasons = entry.get("admission_reasons")
    if reasons is None:
        return False
    if not isinstance(reasons, (list, tuple)) or not reasons or any(
            not isinstance(reason, str) or not reason for reason in reasons):
        raise IntegrityError(f"lead package has invalid admission_reasons: {package_id}")
    return list(reasons) == ["exploration_reserve"]


def validated_lead_severity(entry: Mapping[str, Any], package_id: str, *, label: str = "lead") -> str:
    if not isinstance(entry, Mapping):
        raise IntegrityError(f"{label} package has invalid lead_menu entry: {package_id}")
    record = entry.get("severity_record")
    if record is not None:
        if not isinstance(record, Mapping) or not isinstance(record.get("effective"), Mapping):
            raise IntegrityError(f"{label} package has invalid severity: {package_id}")
        raw = record["effective"].get("value")
    else:
        raw = entry.get("reported_severity")
    if not isinstance(raw, str):
        raise IntegrityError(f"{label} package has invalid severity: {package_id}")
    severity = menu_effective_severity(entry)
    if severity not in SEVERITY_ORDER:
        raise IntegrityError(f"{label} package has invalid severity: {package_id}")
    return severity


def _exploratory(work: PackageWork) -> bool:
    if work.lane is not Lane.LEAD:
        return False
    menu = _lead_menu(work)
    if not menu:
        return False
    flags = [_entry_exploratory(entry, work.package_id) for entry in menu]
    return all(flags)


def _ordered_packages(packages: Sequence[PackageWork]) -> list[PackageWork]:
    """Reserve discovery capacity for exploration-only packages before the ordinary ranked queue.

    Mixed clusters containing both urgent and exploration-reserve leads remain in the ordinary
    ranked queue at their urgent anchor rank. Pure exploration-reserve packages interleave
    medium/low severities while ordering triage-reclassified severities deterministically
    (critical/high ahead of medium/low, info/unknown after medium/low).
    """
    elevated: list[PackageWork] = []
    populations: dict[str, list[PackageWork]] = {"medium": [], "low": []}
    lower: list[PackageWork] = []
    ordinary: list[PackageWork] = []
    for work in sorted(packages, key=lambda item: (item.rank, item.package_id)):
        if not _exploratory(work):
            menu = _lead_menu(work)
            if work.lane is Lane.LEAD and menu:
                for entry in menu:
                    validated_lead_severity(entry, work.package_id)
            ordinary.append(work)
            continue
        menu = _lead_menu(work)
        severities = [validated_lead_severity(entry, work.package_id, label="exploratory") for entry in menu]
        severity = min(severities, key=SEVERITY_ORDER.__getitem__)
        if severity in populations:
            populations[severity].append(work)
        elif SEVERITY_ORDER[severity] < SEVERITY_ORDER["medium"]:
            elevated.append(work)
        else:
            lower.append(work)
    interleaved = [work for pair in zip_longest(populations["medium"], populations["low"])
                   for work in pair if work is not None]
    return elevated + interleaved + lower + ordinary


def _judge_verdict_from_json(raw: Mapping[str, Any]) -> JudgeVerdict:
    return JudgeVerdict(
        verdict_id=str(raw["verdict_id"]),
        claim_id=str(raw["claim_id"]),
        verdict=JudgeVerdictValue(str(raw["verdict"])),
        per_predicate=tuple(
            JudgePredicateVerdict(
                Predicate(str(item["predicate"])),
                JudgeVerdictValue(str(item["verdict"])),
                tuple(sorted(str(c) for c in item.get("cites", ()))),
            )
            for item in raw.get("per_predicate", ())
        ),
        reason=str(raw.get("reason", "")),
        cell_id=str(raw["cell_id"]),
        judge_model_distinct=bool(raw.get("judge_model_distinct", False)),
    )


def _receipt_exists_with_sha(receipts_root: Path | None, cell_id: str, expected_sha: str | None) -> bool:
    if expected_sha is None or receipts_root is None or not receipts_root.is_dir():
        return True
    cell_dir = receipts_root / cell_id
    if not cell_dir.is_dir():
        return False
    for candidate in sorted(cell_dir.glob("attempt-*.json")):
        if candidate.is_file():
            try:
                if file_sha256(candidate) == expected_sha:
                    return True
            except OSError:
                continue
    return False


def _account_unsettled_claims(team: TeamResult) -> None:
    """Name the claims of a salvaged package that hadn't settled: the ledger has none of them, so no row may point there."""
    settled = {claim.claim_id for claim in team.claims}
    unsettled = set()
    for row in team.audit_proposals:
        claim_id = row.get("claim_id")
        if claim_id is None or claim_id in settled:
            continue
        row["claim_id"] = None
        if row["decision"] == "admitted":
            unsettled.add(claim_id)
            row["decision"], row["reason"] = "set_aside", f"lane_fault_before_settlement: {claim_id}"
        else:
            row["reason"] = f"{row['reason']}: {claim_id}"
    for claim_id in sorted(unsettled):
        team.gaps.append(make_gap(GapClass.WORKER_GAP, team.package_id,
                                  f"claim {claim_id} hadn't settled before the lane fault and was not reviewed"))


def harvest_settled_spool_claims(
    spool_root: Path | None,
    *,
    lane: Lane,
    packages_by_id: Mapping[str, PackageWork],
    receipts_root: Path | None = None,
) -> tuple[dict[str, TeamResult], int]:
    """Harvest valid ``settled_done/*.json`` claim records written to ``spool_root`` before a lane fault."""
    if spool_root is None:
        return {}, 0
    done_dir = Path(spool_root) / "settled_done"
    if not done_dir.is_dir():
        return {}, 0

    salvaged: dict[str, TeamResult] = {}
    salvaged_claims_seen: set[tuple[str, str]] = set()

    for done_file in sorted(done_dir.glob("*.json")):
        if not done_file.is_file():
            continue
        try:
            raw_doc = json.loads(done_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(raw_doc, Mapping):
            continue
        payload = raw_doc.get("payload") if isinstance(raw_doc.get("payload"), Mapping) else raw_doc
        if not isinstance(payload, Mapping) or payload.get("kind") != "settled":
            continue
        pkg_id = str(payload.get("package_id") or "")
        work = packages_by_id.get(pkg_id)
        if work is None or not isinstance(payload.get("claim"), Mapping):
            continue
        try:
            claim = claim_from_json(payload["claim"])
            if claim.lane is not lane or claim.package_id != pkg_id:
                continue
            cells = [cell_from_json(c) for c in payload.get("cells", ()) if isinstance(c, Mapping)]
            relations = [relation_from_json(r) for r in payload.get("relations", ()) if isinstance(r, Mapping)]
            warrants = [warrant_from_json(w) for w in payload.get("warrants", ()) if isinstance(w, Mapping)]
            verdicts = [_judge_verdict_from_json(v) for v in payload.get("judge_verdicts", ()) if isinstance(v, Mapping)]
            claim_gaps = [gap_from_json(g) for g in payload.get("gaps", ()) if isinstance(g, Mapping)]
            entity_sets = payload.get("entity_sets") or {}
            capabilities = [with_entities(c, entity_sets) for c in payload.get("capabilities", ()) if isinstance(c, Mapping)]
        except Exception:  # noqa: BLE001
            continue

        if any(c.lane is not lane or c.package_id != pkg_id for c in cells):
            continue
        if not all(_receipt_exists_with_sha(receipts_root, c.cell_id, c.receipt_sha256) for c in cells):
            continue

        cell_id_set = {c.cell_id for c in cells}
        raw_reqs = [dict(r) for r in payload.get("requests", ()) if isinstance(r, Mapping)]
        referenced_cells = {
            *claim.origin_cell_ids,
            *(r.producing_cell_id for r in relations),
            *(v.cell_id for v in verdicts),
            *(str(req.get("origin_cell_id") or "") for req in raw_reqs if req.get("claim_id") == claim.claim_id),
        }
        if not referenced_cells.issubset(cell_id_set):
            continue

        team = salvaged.get(pkg_id)
        if team is None:
            team = TeamResult(
                work.package_id,
                lane,
                work.unit_key,
                leads=_lead_ids(work),
                package_entities=frozenset(work.entities),
                warrant_scope=_warrant_scope(work),
                launched=True,
            )
            salvaged[pkg_id] = team

        if isinstance(payload.get("routing"), Mapping) and not team.routing:
            team.routing = dict(payload["routing"])

        existing_claim_ids = {c.claim_id for c in team.claims}
        if claim.claim_id not in existing_claim_ids:
            team.claims.append(claim)
            salvaged_claims_seen.add((pkg_id, claim.claim_id))

        existing_cell_ids = {c.cell_id for c in team.cells}
        for cell_rec in cells:
            if cell_rec.cell_id not in existing_cell_ids:
                existing_cell_ids.add(cell_rec.cell_id)
                team.cells.append(cell_rec)

        existing_cap_ids = {str(c.get("cell_id")) for c in team.capabilities}
        for cap in capabilities:
            if str(cap.get("cell_id") or "") in existing_cell_ids:
                cid_str = str(cap["cell_id"])
                if cid_str not in existing_cap_ids:
                    existing_cap_ids.add(cid_str)
                    team.capabilities.append(cap)
        for cell_rec in cells:
            if cell_rec.cell_id not in existing_cap_ids:
                existing_cap_ids.add(cell_rec.cell_id)
                team.capabilities.append({"cell_id": cell_rec.cell_id, "role": cell_rec.role.value, "round": 0})

        existing_rel_ids = {r.relation_id for r in team.relations}
        for rel in relations:
            if rel.relation_id not in existing_rel_ids:
                existing_rel_ids.add(rel.relation_id)
                team.relations.append(rel)

        for war in warrants:
            team.warrants.setdefault(war.relation_id, war)

        existing_req_ids = {str(r.get("request_id")) for r in team.requests}
        for req in raw_reqs:
            rid = str(req.get("request_id") or "")
            if rid and rid not in existing_req_ids:
                existing_req_ids.add(rid)
                team.requests.append(req)

        existing_verdict_ids = {v.verdict_id for v in team.judge_verdicts}
        for ver in verdicts:
            if ver.verdict_id not in existing_verdict_ids:
                existing_verdict_ids.add(ver.verdict_id)
                team.judge_verdicts.append(ver)

        if isinstance(payload.get("judging"), Mapping) and payload["judging"]:
            team.judging.setdefault(claim.claim_id, dict(payload["judging"]))

        raw_indep = payload.get("independence")
        if isinstance(raw_indep, list) and raw_indep:
            cur_indep = team.independence.setdefault(claim.claim_id, [])
            seen_vcids = {str(x.get("verifier_cell_id")) for x in cur_indep if isinstance(x, Mapping)}
            for item in raw_indep:
                if isinstance(item, Mapping) and str(item.get("verifier_cell_id") or "") not in seen_vcids:
                    seen_vcids.add(str(item.get("verifier_cell_id") or ""))
                    cur_indep.append(dict(item))

        raw_vgaps = payload.get("verifier_gaps")
        if isinstance(raw_vgaps, list) and raw_vgaps:
            cur_vgaps = team.verifier_gaps.setdefault(claim.claim_id, [])
            seen_vgids = {str(x.get("gap_id")) for x in cur_vgaps if isinstance(x, Mapping)}
            for item in raw_vgaps:
                if isinstance(item, Mapping) and str(item.get("gap_id") or "") not in seen_vgids:
                    seen_vgids.add(str(item.get("gap_id") or ""))
                    cur_vgaps.append(dict(item))

        for b_item in payload.get("poc_basis", ()):
            if isinstance(b_item, Mapping):
                key = (str(b_item.get("claim_id")), str(b_item.get("cell_id")))
                if not any((str(x.get("claim_id")), str(x.get("cell_id"))) == key for x in team.poc_basis):
                    team.poc_basis.append(dict(b_item))

        for s_item in payload.get("chain_seeds", ()):
            if isinstance(s_item, Mapping) and str(s_item.get("cell_id") or "") in existing_cell_ids:
                key = (str(s_item.get("package_id")), str(s_item.get("cell_id")), str(s_item.get("seed_local_id")))
                if not any(
                    (str(x.get("package_id")), str(x.get("cell_id")), str(x.get("seed_local_id"))) == key
                    for x in team.chain_seeds
                ):
                    team.chain_seeds.append(dict(s_item))

        for t_item in payload.get("triage", ()):
            if isinstance(t_item, Mapping) and t_item.get("claim_id") == claim.claim_id:
                if not any(x.get("claim_id") == claim.claim_id for x in team.triage):
                    team.triage.append(dict(t_item))

        for a_item in payload.get("audit_proposals", ()):
            if isinstance(a_item, Mapping) and str(a_item.get("cell_id") or "") in existing_cell_ids:
                key = (int(a_item.get("round", 0)), str(a_item.get("cell_id")), str(a_item.get("proposal_ref")))
                if not any(
                    (int(x.get("round", 0)), str(x.get("cell_id")), str(x.get("proposal_ref"))) == key
                    for x in team.audit_proposals
                ):
                    team.audit_proposals.append(dict(a_item))

        for le_item in payload.get("lead_entries", ()):
            if isinstance(le_item, (list, tuple)) and len(le_item) == 3 and str(le_item[0]) in existing_cell_ids:
                tup = (str(le_item[0]), str(le_item[1]), str(le_item[2]))
                if tup not in team.lead_entries:
                    team.lead_entries.append(tup)

        for cov_item in payload.get("coverage", ()):
            if isinstance(cov_item, Mapping):
                c_cid = cov_item.get("cell_id")
                if c_cid is None or str(c_cid) in existing_cell_ids:
                    if dict(cov_item) not in team.coverage:
                        team.coverage.append(dict(cov_item))

        raw_ha = payload.get("hunter_assignments")
        if isinstance(raw_ha, Mapping):
            for ha_cid, ha_doc in raw_ha.items():
                if str(ha_cid) in existing_cell_ids and isinstance(ha_doc, Mapping):
                    team.hunter_assignments.setdefault(str(ha_cid), dict(ha_doc))

        existing_gap_ids = {g.gap_id for g in team.gaps}
        for g_obj in claim_gaps:
            if g_obj.gap_id not in existing_gap_ids:
                existing_gap_ids.add(g_obj.gap_id)
                team.gaps.append(g_obj)

    for pkg_id, team in salvaged.items():
        _account_unsettled_claims(team)
        team.claims.sort(key=lambda c: c.claim_id)
        team.cells.sort(key=lambda c: c.cell_id)
        team.relations.sort(key=lambda r: r.relation_id)
        team.judge_verdicts.sort(key=lambda v: v.verdict_id)
        team.counts["cells_run"] = sum(1 for c in team.cells if c.status is not CellStatus.NOT_LAUNCHED)
        max_round = max((int(c.get("round", 0)) for c in team.capabilities), default=0)
        accepted_ids = sorted(c.claim_id for c in team.claims)
        team.rounds = [{
            "round": max_round,
            "state_sha256": sha256_hex({"salvaged_claims": accepted_ids}),
            "stable_rounds": 0,
            "accepted_claim_ids": accepted_ids,
            "variant_seed_ids": [],
            "seed_sha256": sha256_hex([]),
            "stop_reason": "lane_salvaged_after_fault",
        }]

    return salvaged, len(salvaged_claims_seen)


def lane_failure(
    lane: Lane,
    packages: Sequence[PackageWork],
    reason: str,
    ledger_path: Path,
    stream: str,
    *,
    warrants_enabled: bool = False,
    spool_root: Path | None = None,
    receipts_root: Path | None = None,
    ctx: ReviewContext | None = None,
    reopen_core: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Seal a degraded lane while harvesting any valid ``settled_done/*.json`` claims already spooled.

    With ``reopen_core`` the core of ``ctx`` is closed: the files it held are free to read the spool and to write
    the record. Only the open evidence requests of a salvaged package are looked up again; one of them opens a new
    core, which the caller closes.
    """
    ordered_works = sorted(packages, key=lambda item: (item.rank, item.package_id))
    effective_spool = (
        Path(spool_root)
        if spool_root is not None
        else Path(ledger_path).parent / f"{lane.value}-handoff-spool"
    )
    salvaged_by_pkg, salvaged_claim_count = harvest_settled_spool_claims(
        effective_spool,
        lane=lane,
        packages_by_id={w.package_id: w for w in ordered_works},
        receipts_root=receipts_root,
    )
    no_core = ""
    if ctx is not None and reopen_core is not None and any(team.requests for team in salvaged_by_pkg.values()):
        try:
            ctx.core = reopen_core()
        except IntegrityError:
            raise
        except Exception as exc:  # noqa: BLE001 - the requests are then closed without an answer, by name
            ctx.core, no_core = None, type(exc).__name__
    teams: list[TeamResult] = []
    unreviewed_packages: list[str] = []
    for work in ordered_works:
        salvaged_team = salvaged_by_pkg.get(work.package_id)
        if salvaged_team is not None:
            salvaged_team.gaps.append(
                make_gap(
                    GapClass.WORKER_GAP,
                    work.package_id,
                    f"lane degraded after partial settlement ({len(salvaged_team.claims)} claim(s) salvaged): {reason}",
                )
            )
            if no_core and salvaged_team.requests:
                salvaged_team.gaps.append(make_gap(
                    GapClass.WORKER_GAP, work.package_id,
                    f"evidence requests not looked up after the lane failed: {no_core}"))
            teams.append(salvaged_team)
            continue
        unreviewed_packages.append(work.package_id)
        team = TeamResult(work.package_id, lane, work.unit_key, leads=_lead_ids(work),
                          package_entities=frozenset(work.entities), warrant_scope=_warrant_scope(work))
        team.gaps.append(make_gap(GapClass.WORKER_GAP, work.package_id, f"lane failure: {reason}"))
        if lane is Lane.HUNT:
            team.coverage.append({
                "unit_key": work.unit_key,
                "package_id": work.package_id,
                "round": 0,
                "strategy": None,
                "persona": None,
                "status": "gap",
                "cell_id": None,
                "reason": f"lane_failure:{reason}"[:200],
            })
        teams.append(team)
    sealed = _seal(
        ctx,
        lane,
        teams,
        {Lane.LEAD: sum(1 for t in teams if t.launched and lane is Lane.LEAD),
         Lane.HUNT: sum(1 for t in teams if t.launched and lane is Lane.HUNT)},
        ledger_path,
        stream,
        warrants_enabled=warrants_enabled,
        queued=[work.package_id for work in ordered_works],
    )
    sealed["salvaged_claims"] = salvaged_claim_count
    sealed["unreviewed_packages"] = unreviewed_packages
    return sealed


def _signal(signal_dir: Path, lane: Lane, ordered: Sequence[PackageWork], allocation: Mapping[Lane, int], *,
            queue_empty: bool) -> None:
    atomic_json(Path(signal_dir) / f"{lane.value}.json", {
        "schema": "appsec-review/inference-review-lane-queue/1", "lane": lane.value, "declared": len(ordered),
        "package_ids": [work.package_id for work in ordered],
        "allocation": {key.value: value for key, value in allocation.items()}, "queue_empty": queue_empty})


def _read_signal(signal_dir: Path, lane: Lane) -> Mapping[str, Any] | None:
    try:
        return json.loads((Path(signal_dir) / f"{lane.value}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _seal(ctx: ReviewContext | None, lane: Lane, teams: Sequence[TeamResult], allocation: Mapping[Lane, int],
          ledger_path: Path, stream: str, *, warrants_enabled: bool = False,
          queued: Iterable[str] | None = None) -> dict[str, Any]:
    """``queued`` names the packages the lane was given; a package without a team result is an error."""
    writer = LedgerWriter(ledger_path, stream)
    gaps: dict[str, Gap] = {}
    for team in teams:
        cell_rounds = {item["cell_id"]: item["round"] for item in team.capabilities}
        for claim in team.claims:
            writer.propose_claim(claim, round=min((cell_rounds.get(cell, 0) for cell in claim.origin_cell_ids),
                                                  default=0))
        for relation in sorted({item.relation_id: item for item in team.relations}.values(),
                               key=lambda item: item.relation_id):
            writer.add_relation(relation, round=cell_rounds.get(relation.producing_cell_id, 0))
        for verdict in sorted(team.judge_verdicts, key=lambda item: item.verdict_id):
            writer.judge_verdict(verdict, round=cell_rounds.get(verdict.cell_id, 0))
        terminal_round = max(cell_rounds.values(), default=0)
        stop_reason = team.rounds[-1].get("stop_reason") if team.rounds else None
        admitted_claim_ids = {claim.claim_id for claim in team.claims}
        admitted_req_ids = {
            str(item["request_id"])
            for item in team.requests
            if item.get("claim_id") in admitted_claim_ids
        }
        covered_by_existing = {
            rid for ob in team.obligations for rid in ob.origin_request_ids
        }
        can_reuse_terminal_obs = (
            team.terminal_obligations_reconciled
            and (not admitted_req_ids or bool(team.obligations))
            and all(ob.state is not ObligationState.OPEN for ob in team.obligations)
            and admitted_req_ids.issubset(covered_by_existing)
        )
        if can_reuse_terminal_obs:
            reconciled_obs = list(team.obligations)
        else:
            reconciled_obs = list(
                _reconcile_team(
                    ctx, team, current_round=terminal_round, terminal=True,
                    gaps=team.gaps, round_stop_reason=stop_reason,
                )
            )
        final_obs: list[EvidenceObligation] = []
        req_to_ob: dict[str, EvidenceObligation] = {}
        for ob in reconciled_obs:
            if ob.requested_specialist and ob.state is ObligationState.UNSATISFIED:
                gap = make_gap(GapClass.COVERAGE_GAP, ob.primary_request_id,
                               f"unresolved_specialist_referral:{ob.requested_specialist}")
                gaps.setdefault(gap.gap_id, gap)
                ob = replace(ob, remaining_gap_ids=tuple(sorted({*ob.remaining_gap_ids, gap.gap_id})))
            final_obs.append(ob)
            for req_id in ob.origin_request_ids:
                req_to_ob[req_id] = ob
        team.obligations = tuple(final_obs)
        team.terminal_obligations_reconciled = True
        for request in sorted({item["request_id"]: item for item in team.requests}.values(),
                              key=lambda item: item["request_id"]):
            if request["claim_id"] not in admitted_claim_ids:
                continue
            bound_ob = req_to_ob[request["request_id"]]
            writer.open_request(request["request_id"], request["claim_id"], Predicate(request["predicate"]),
                                request["requested_kind"], origin_cell_id=request["origin_cell_id"],
                                round=request.get("round", 0),
                                anchors=request.get("anchors", ()), question=request.get("question"),
                                specialist=request.get("specialist"),
                                obligation_id=bound_ob.obligation_id)
        for ob in sorted(team.obligations, key=lambda item: item.obligation_id):
            if ob.claim_id not in admitted_claim_ids:
                continue
            primary_outcome, primary_reason = ledger_closure_for_obligation(ob)
            writer.close_request(
                ob.primary_request_id, ob.claim_id, primary_outcome,
                reason=primary_reason,
                round=ob.resolution.evaluated_round,
                obligation_id=ob.obligation_id,
                reason_code=ob.resolution.reason_code.value,
                relation_ids=ob.resolution.relation_ids,
                warrant_ids=ob.resolution.warrant_ids,
                superseded_by=ob.resolution.superseded_by,
            )
            superseded_target = ob.resolution.superseded_by or ob.obligation_id
            for dup_request_id in ob.origin_request_ids[1:]:
                writer.close_request(
                    dup_request_id, ob.claim_id, EvidenceRequestOutcome.SUPERSEDED,
                    reason=f"coalesced into canonical obligation {superseded_target}",
                    round=ob.resolution.evaluated_round,
                    obligation_id=ob.obligation_id,
                    reason_code=ObligationReasonCode.SUPERSEDED_BY_OBLIGATION.value,
                    superseded_by=superseded_target,
                )
        for gap in team.gaps:
            gaps.setdefault(gap.gap_id, gap)
    for gap_id in sorted(gaps):
        writer.record_gap(gaps[gap_id])
    for team in teams:
        for record in team.cells:
            writer.cell_terminal(record)
    receipt = writer.seal()
    seeds_path = Path(ledger_path).with_name("chain-seeds.json")
    seeds = _chain_seed_artifact(lane, teams, seeds_path, ctx.settings.red_output.max_chain_seeds if ctx else 0)
    expected_cells = {record.cell_id: lane.value for team in teams for record in team.cells}
    capabilities, entity_sets = share_entity_sets(row for team in teams for row in team.capabilities)
    document = {
        "schema": LANE_SCHEMA, "lane": lane.value,
        "allocation": {key.value: value for key, value in allocation.items()},
        "packages": {team.package_id: lane.value for team in teams},
        "launched": sorted(team.package_id for team in teams if team.launched),
        "expected_cells": dict(sorted(expected_cells.items())),
        "proposals": {claim.claim_id: sorted({team.package_id for team in teams for item in team.claims
                                              if item.claim_id == claim.claim_id})
                      for team in teams for claim in team.claims},
        "independence": _merge_lists(team.independence for team in teams),
        "verifier_gaps": _merge_lists(team.verifier_gaps for team in teams),
        "judging": {claim_id: value for team in teams for claim_id, value in sorted(team.judging.items())},
        "routing": {team.package_id: team.routing for team in teams},
        "rounds": {team.package_id: team.rounds for team in teams},
        "variant_seeds": {team.package_id: team.seeds for team in teams if team.seeds},
        "exploration": {team.package_id: {"status": "explored" if team.launched else "not_launched",
                                         "residual_coverage": "bounded_review_not_clean"
                                         if team.launched else "budget_or_worker_gap"}
                        for team in teams if team.routing.get("exploration")},
        "triage": {team.package_id: team.triage for team in teams},
        "proposal_audit": {"schema": "appsec-review/proposal-membership-capture/1",
                           "items": sorted((item for team in teams for item in team.audit_proposals),
                                           key=lambda item: (item["cell_id"], item["proposal_ref"]))},
        "lead_accounting": {team.package_id: _lead_summary(team) for team in teams},
        "chain_seeds": seeds,
        "poc_basis": _poc_basis_artifact(lane, teams, Path(ledger_path).with_name("poc-basis.json")),
        "evidence_obligations": _obligations_artifact(
            lane, teams, Path(ledger_path).with_name("evidence-obligations.json")
        ),
        "coverage": [row for team in teams for row in team.coverage],
        "capabilities": capabilities,
        "entity_sets": entity_sets,
        **({"hunter_assignments": {key: value for team in teams for key, value in team.hunter_assignments.items()}}
           if lane == Lane.HUNT else {}),
        "security_events": [dict(event) for team in teams for event in team.security_events],
        "counts": {key: sum(team.counts[key] for team in teams)
                   for key in ("cells_run", "cells_reused", "cells_memo_reused", "cells_not_launched",
                               "memo_cache_unavailable", "evidence_requests_fulfilled",
                               "evidence_requests_unfulfilled")},
        "ledger_shard": {"path": str(ledger_path), "stream": stream, "events": receipt.event_count,
                         "sha256": file_sha256(ledger_path)},
    }
    document["accounting"] = lane_accounting(
        lane.value,
        packages=[team.package_id for team in teams] if queued is None else queued,
        claims=sorted({claim.claim_id for team in teams for claim in team.claims}),
        cells=[record for team in teams for record in team.cells],
        judging=document["judging"],
        rejected={claim_id for team in teams for claim_id in team.withdrawn_claims},
        unanswered={claim_id for claim_id, rows in document["independence"].items()
                    if not every_verifier_answered(_verifier_slots(ctx), rows)},
        package_reasons={team.package_id: team.gaps[0].reason for team in teams if team.gaps},
        gap_details={gap_id: gap.reason for gap_id, gap in gaps.items()},
    )
    document["counts"].update(claims=len({claim.claim_id for team in teams for claim in team.claims}),
                              cells=len(expected_cells), gaps=len(gaps))
    if warrants_enabled or _warrants_enabled(ctx):
        document["warrants"] = _warrants_artifact(lane, teams, Path(ledger_path).with_name("warrants.json"))
    return document


def _lead_summary(team: TeamResult) -> dict[str, dict[str, Any]]:
    """Each package lead across the package's succeeded red cells (``red_discovery.summarize_lead``).

    ``no_proposal`` is never clean coverage; ``unaccounted`` means no red cell of the package
    succeeded (its cells already carry the terminal gaps).
    """
    entries: dict[str, dict[str, str]] = {lead: {} for lead in team.leads}
    for cell_id, lead, outcome in team.lead_entries:
        entries.setdefault(lead, {})[cell_id] = outcome
    return {lead: {"outcome": red_discovery.summarize_lead(list(cells.values())), "cells": dict(sorted(cells.items()))}
            for lead, cells in sorted(entries.items())}


def _chain_seed_artifact(lane: Lane, teams: Sequence[TeamResult], path: Path, per_cell: int) -> dict[str, Any]:
    """Persist the lane's red chain seeds for the later chain-composition slice; they are not claims.

    The artifact is bounded: each red cell contributes at most ``settings.red_output.max_chain_seeds``
    admitted seeds, so it holds at most that many per red cell of the lane.
    """
    seeds = sorted((seed for team in teams for seed in team.chain_seeds),
                   key=lambda item: (item["package_id"], item["cell_id"], item["seed_local_id"]))
    cells = {record.cell_id for team in teams for record in team.cells}
    if len(seeds) > per_cell * max(1, len(cells)):
        raise IntegrityError("admitted chain seeds exceed the configured per-cell bound")
    atomic_json(path, {"schema": CHAIN_SEEDS_SCHEMA, "lane": lane.value,
                       "statement": "red chain seeds are hypotheses for later chain composition; they are "
                                    "not claims, findings or confirmed chains",
                       "seeds": seeds})
    return {"path": str(path), "schema": CHAIN_SEEDS_SCHEMA, "count": len(seeds), "sha256": file_sha256(path)}


def _poc_basis_artifact(lane: Lane, teams: Sequence[TeamResult], path: Path) -> dict[str, Any]:
    """Persist the red cells\' proof-of-concept briefs beside the claims, for a later PoC-generation job.

    A brief is neither a claim, nor evidence, nor executable: nothing in adjudication, scoring or the report reads
    it.
    """
    entries = sorted((item for team in teams for item in team.poc_basis),
                     key=lambda item: (item["claim_id"], item["cell_id"]))
    atomic_json(path, {"schema": POC_BASIS_SCHEMA, "lane": lane.value,
                       "statement": "proof-of-concept briefs are inputs to a later job; they are not claims, evidence "
                                    "or executable code, and no claim state depends on them",
                       "briefs": entries})
    return {"path": str(path), "schema": POC_BASIS_SCHEMA, "count": len(entries), "sha256": file_sha256(path)}


def _warrants_artifact(lane: Lane, teams: Sequence[TeamResult], path: Path) -> dict[str, Any]:
    """Persist the lane's ``predicate-warrant/1`` records when ``warrant_policy.enabled`` is on."""
    merged: dict[str, PredicateWarrant] = {}
    for team in teams:
        admitted_relations = {item.relation_id for item in team.relations}
        for relation_id, warrant in team.warrants.items():
            if relation_id not in admitted_relations:
                continue
            existing = merged.get(relation_id)
            if existing is not None and existing != warrant:
                raise IntegrityError(f"conflicting predicate warrants for relation {relation_id}")
            merged[relation_id] = warrant
    items = [warrant_json(merged[key]) for key in sorted(merged, key=lambda rel_id: merged[rel_id].warrant_id)]
    atomic_json(path, {"schema": WARRANTS_SCHEMA, "lane": lane.value, "rule": WARRANT_RULE_VERSION,
                       "count": len(items), "items": items})
    return {"path": str(path), "schema": WARRANTS_SCHEMA, "count": len(items), "sha256": file_sha256(path)}


def _obligations_artifact(lane: Lane, teams: Sequence[TeamResult], path: Path) -> dict[str, Any]:
    """Persist the lane's canonical ``evidence-obligation/1`` records (``TRI-C``)."""
    merged: dict[str, EvidenceObligation] = {}
    for team in teams:
        for ob in team.obligations:
            existing = merged.get(ob.obligation_id)
            if existing is not None and existing != ob:
                raise IntegrityError(f"conflicting evidence obligations for {ob.obligation_id}")
            merged[ob.obligation_id] = ob
    items = [obligation_json(merged[oid]) for oid in sorted(merged)]
    atomic_json(
        path,
        {
            "schema": LANE_OBLIGATIONS_SCHEMA,
            "lane": lane.value,
            "policy_version": OBLIGATION_POLICY_VERSION,
            "count": len(items),
            "items": items,
        },
    )
    return {
        "path": str(path),
        "schema": LANE_OBLIGATIONS_SCHEMA,
        "count": len(items),
        "sha256": file_sha256(path),
    }


def _merge_lists(items: Iterable[Mapping[str, list[Any]]]) -> dict[str, list[Any]]:
    merged: dict[str, list[Any]] = defaultdict(list)
    for item in items:
        for key, values in item.items():
            merged[key].extend(values)
    return {key: merged[key] for key in sorted(merged)}


# ------------------------------------------------------------------------------------------------
# Cooperating streaming discovery <-> verify/refute/judge + bounded re-analysis

_ROLE_SORT_ORDER: Mapping[Role, int] = {
    Role.RED_TEAM_ANALYST: 0,
    Role.HYPOTHESIS_HUNTER: 0,
    Role.BLUE_TEAM_REFUTER: 1,
    Role.INDEPENDENT_VERIFIER: 2,
    Role.ADJUDICATION_JUDGE: 3,
}

_PREDICATE_SYNTHETIC_KIND: Mapping[Predicate, str] = {
    Predicate.AFFECTED_CONSTRUCT: "source_line",
    Predicate.ATTACKER_INPUT_CONTROL: "source_line",
    Predicate.SOURCE_TO_SINK_REACHABILITY: "dataflow",
    Predicate.MISSING_OR_INEFFECTIVE_GUARD: "guard_fact",
    Predicate.CONFIGURATION_ENABLES: "configuration",
    Predicate.SECURITY_IMPACT: "source_line",
}


def _use_streaming_pipeline(ctx: Any) -> bool:
    rounds = getattr(getattr(ctx, "settings", None), "rounds", None)
    if rounds is None or getattr(rounds, "max_rounds", 1) != 1:
        return False
    if (
        run_team is not _DEFAULT_RUN_TEAM
        or _run_rounds is not _DEFAULT_RUN_ROUNDS
        or _normalize is not _DEFAULT_NORMALIZE
    ):
        return False
    return True


@dataclass
class _StreamingClaimState:
    claim: Claim
    persona: str
    origin_red_cell: _Cell
    pass0_red_entries: list[tuple[int, _Cell]] = field(default_factory=list)
    bounce_red_cells: list[tuple[int, _Cell]] = field(default_factory=list)
    pass0_red_items: list[tuple[int, _Cell, Mapping[str, Any], Mapping[str, Any], set[str]]] = field(
        default_factory=list
    )
    pass0_red_raw: list[
        tuple[int, _Cell, Claim, tuple[Gap, ...], Mapping[str, Any], Mapping[str, Any], set[str], list[str]]
    ] = field(default_factory=list)
    bounce_red_items: list[tuple[int, _Cell, Mapping[str, Any], Mapping[str, Any], set[str]]] = field(
        default_factory=list
    )
    round_narratives: list[tuple[int, str]] = field(default_factory=list)
    norm_gaps: dict[str, Gap] = field(default_factory=dict)
    red_relations: dict[str, EvidenceRelation] = field(default_factory=dict)
    red_warrants: dict[str, PredicateWarrant] = field(default_factory=dict)
    red_relation_gaps: list[Gap] = field(default_factory=list)
    red_requests: list[dict[str, Any]] = field(default_factory=list)
    support: int = 0
    admitted: bool = False
    rejected: bool = False
    set_aside: bool = False
    batch: int = 0
    dispatched_bounce: int = -1
    dispatched_preconditions: tuple[str, ...] = ()
    blue_runs: list[tuple[int, tuple[_Cell, ...]]] = field(default_factory=list)
    verifier_runs: list[tuple[int, tuple[_Cell, ...], _Cell, list[EvidenceRelation], bool]] = field(
        default_factory=list
    )
    blind_verifier_cell_ids: set[str] = field(default_factory=set)
    reachability: Any = None                    # what the gate found; None when it did not look
    verifier_sources: dict[int, _VerifierSource] = field(default_factory=dict)      # by round
    judge_runs: list[tuple[int, _JudgePlan, list[EvidenceRelation], list[Gap]]] = field(default_factory=list)
    unselected_judging: dict[str, Any] | None = None
    provisional_verdicts: list[JudgeVerdict] = field(default_factory=list)
    all_relations: dict[str, EvidenceRelation] = field(default_factory=dict)
    all_warrants: dict[str, PredicateWarrant] = field(default_factory=dict)
    all_requests: dict[str, dict[str, Any]] = field(default_factory=dict)
    prior_digests: set[str] = field(default_factory=set)
    entities_by_bounce: dict[int, tuple[str, ...]] = field(default_factory=dict)
    extra_widened_by_bounce: dict[int, tuple[str, ...]] = field(default_factory=dict)
    frontier_entities: tuple[str, ...] = ()
    unresolvable_gap: Gap | None = None
    settled: bool = False
    inflight_token_held: bool = False

    def canonical_red_cells_up_to(self, max_round: int) -> list[_Cell]:
        ordered_pass0 = [cell for _, cell in sorted(self.pass0_red_entries, key=lambda pair: pair[0])]
        ordered_bounces = [
            cell for r_idx, cell in sorted(self.bounce_red_cells, key=lambda pair: (pair[0], pair[1].cell_id))
            if r_idx <= max_round
        ]
        seen_ids: set[str] = set()
        out: list[_Cell] = []
        for cell in (*ordered_pass0, *ordered_bounces):
            if cell.cell_id not in seen_ids:
                seen_ids.add(cell.cell_id)
                out.append(cell)
        return out

    def canonical_red_items_up_to(
        self, max_round: int
    ) -> list[tuple[_Cell, Mapping[str, Any], Mapping[str, Any], set[str]]]:
        pass0 = [
            (cell, prop, red_doc, seen)
            for _, cell, prop, red_doc, seen in sorted(self.pass0_red_items, key=lambda row: row[0])
        ]
        bounces = [
            (cell, prop, red_doc, seen)
            for r_idx, cell, prop, red_doc, seen in sorted(
                self.bounce_red_items, key=lambda row: (row[0], row[1].cell_id)
            )
            if r_idx <= max_round
        ]
        return [*pass0, *bounces]

    def blue_cells_up_to(self, max_round: int) -> list[_Cell]:
        out: list[_Cell] = []
        seen_ids: set[str] = set()
        for r_idx, cells in sorted(self.blue_runs, key=lambda pair: pair[0]):
            if r_idx <= max_round:
                for cell in cells:
                    if cell.cell_id not in seen_ids:
                        seen_ids.add(cell.cell_id)
                        out.append(cell)
        return out

    def prior_verifiers_before(self, round_index: int) -> list[_Cell]:
        out: list[_Cell] = []
        seen_ids: set[str] = set()
        for r_idx, _blues, ver_cell, _rels, _ind in sorted(self.verifier_runs, key=lambda row: row[0]):
            if r_idx < round_index and ver_cell.cell_id not in seen_ids:
                seen_ids.add(ver_cell.cell_id)
                out.append(ver_cell)
        return out

    def peer_verifiers(self, round_index: int, verifier: _Cell) -> list[_Cell]:
        """The claim's other verifiers of the same round."""
        return [run[2] for run in self.verifier_runs if run[0] == round_index and run[2] is not verifier]

    def narratives_up_to(self, max_round: int) -> list[str]:
        return [text for r_idx, text in self.round_narratives if r_idx <= max_round]


@dataclass
class _StreamingPackageState:
    index: int
    initial_work: PackageWork
    work: PackageWork
    launch: bool
    not_launched_reason: str
    ctx: Any
    result: TeamResult
    lock: threading.Lock = field(default_factory=threading.Lock)
    routing: dict[str, Any] = field(default_factory=dict)
    warrant_scope: WarrantScope | None = None
    reds: list[_Cell] = field(default_factory=list)
    red_cells_total: int = 0
    red_cells_finished: int = 0
    claim_batch: int = 1
    claims_by_id: dict[str, _StreamingClaimState] = field(default_factory=dict)
    semantic_claims: dict[tuple[tuple[str, ...], str | None, str], _StreamingClaimState] = field(
        default_factory=dict
    )
    admitted_claim_ids: set[str] = field(default_factory=set)
    proposed_claim_ids: set[str] = field(default_factory=set)
    buffered_claim_ids: set[str] = field(default_factory=set)
    extra_widened_entities: tuple[str, ...] = ()
    last_bounce_added_entities: tuple[str, ...] = ()
    entities_by_round: dict[int, tuple[str, ...]] = field(default_factory=dict)
    bounce_fulfillment_counts: dict[int, tuple[int, int]] = field(default_factory=dict)
    selective_bounced_once: bool = False
    max_executed_bounce: int = 0
    entered_team_body: bool = False
    failed_early: bool = False
    discovery_finished: bool = False
    #: Claims already counted by ``_note_package_settled``; ``None`` until the package has ended.
    counted_claim_ids: set[str] | None = None


#: Written each time a package of a lane has ended; ``observability.funnel`` adds up its findings.
PACKAGE_SETTLED_EVENT = "INFERENCE_REVIEW_PACKAGE_SETTLED"

_ELASTIC_WORKER_TLS = threading.local()
DEFAULT_STREAMING_MIN_INFLIGHT = 12
STREAMING_DAEMON_OVERPROVISION = 4


def _is_borrowed_analysis_slot() -> bool:
    return bool(getattr(_ELASTIC_WORKER_TLS, "is_borrowed_analysis", False))


def resolve_streaming_max_inflight(
    total_configured_workers: int,
    *,
    max_daemons: int | None = None,
) -> int:
    total = max(1, int(total_configured_workers))
    if max_daemons is None:
        try:
            from appsec_review.inference._copilot_worker import max_copilot_daemons

            resolved_daemons = max_copilot_daemons()
        except Exception:
            resolved_daemons = 10
    else:
        resolved_daemons = max(1, int(max_daemons))
    bound = max(DEFAULT_STREAMING_MIN_INFLIGHT, resolved_daemons + STREAMING_DAEMON_OVERPROVISION)
    return min(total, bound)


class StreamingAdjudication(CooperatingStagePipeline):
    """Elastic cooperating stage scheduler sharing ``total_budget = analysis_workers + judging_workers``.

    Within the lane's total concurrency ceiling, ``analysis`` (discovery + reanalysis) and
    ``judging`` (verify_refute + judge_settle) dynamically borrow idle worker slots from each
    other while guaranteeing ``min_reserved`` (>= 2, bounded by ``min(min_reserved, nom_stage)``)
    reserved capacity for each active/pending phase so neither phase can starve or deadlock.
    Once all discovery packages have entered and finished ``analysis`` (and no ``reanalysis``
    items are queued), ``judging`` can scale up to the full ``total_budget``.
    """

    def __init__(
        self,
        *,
        analysis_workers: int,
        judging_workers: int,
        on_discovery: Callable[[Any, PipelineHandle], None],
        on_verify_refute: Callable[[Any, PipelineHandle], None],
        on_reanalysis: Callable[[Any, PipelineHandle], None] | None = None,
        on_judge_settle: Callable[[Any, PipelineHandle], None] | None = None,
        spool: AtomicMaildirSpool | None = None,
        name_prefix: str = "coop",
        base_analysis_workers: int | None = None,
        base_judging_workers: int | None = None,
        is_boosted: Callable[[], bool] | None = None,
        min_reserved: int = 2,
        allow_analysis_borrowing: bool = True,
        poll_seconds: float = 0.02,
        max_inflight_workers: int | None = None,
        max_open_claims: int | None = None,
    ) -> None:
        super().__init__(
            analysis_workers=analysis_workers,
            judging_workers=judging_workers,
            on_discovery=on_discovery,
            on_verify_refute=on_verify_refute,
            on_reanalysis=on_reanalysis,
            on_judge_settle=on_judge_settle,
            spool=spool,
            name_prefix=name_prefix,
        )
        if type(min_reserved) is not int or min_reserved < 1:
            raise ValueError("min_reserved must be an integer >= 1")
        if max_inflight_workers is not None and (
            type(max_inflight_workers) is not int or max_inflight_workers < 1
        ):
            raise ValueError("max_inflight_workers must be an integer >= 1")
        if max_open_claims is not None and (type(max_open_claims) is not int or max_open_claims < 1):
            raise ValueError("max_open_claims must be an integer >= 1")
        self.max_open_claims = max_open_claims
        self.max_inflight_workers = max_inflight_workers
        configured_total = self.analysis_workers + self.judging_workers
        self.total_budget = (
            min(configured_total, max_inflight_workers)
            if max_inflight_workers is not None
            else configured_total
        )
        self.base_analysis_workers = (
            max(1, min(self.analysis_workers, int(base_analysis_workers)))
            if base_analysis_workers is not None
            else self.analysis_workers
        )
        self.base_judging_workers = (
            max(1, min(self.judging_workers, int(base_judging_workers)))
            if base_judging_workers is not None
            else self.judging_workers
        )
        self._is_boosted = is_boosted
        self._latched_boost = is_boosted is None
        self.min_reserved = min_reserved
        self.allow_analysis_borrowing = bool(allow_analysis_borrowing)
        self._poll_seconds = max(0.005, float(poll_seconds))
        self._cond = threading.Condition(threading.RLock())

        self._active_analysis = 0
        self._active_judging = 0
        self._discovery_remaining = 0
        self.peak_active_analysis = 0
        self.peak_active_judging = 0
        self.peak_active_total = 0
        self.borrowed_analysis_dispatches = 0
        self.borrowed_judging_dispatches = 0

    def notify_boost(self) -> None:
        with self._cond:
            if not self._latched_boost and self._is_boosted is not None and self._is_boosted():
                self._latched_boost = True
            self._cond.notify_all()

    def _current_budgets_unlocked(self) -> tuple[int, int, int]:
        if not self._latched_boost and self._is_boosted is not None and self._is_boosted():
            self._latched_boost = True
        raw_a = self.analysis_workers if self._latched_boost else self.base_analysis_workers
        raw_j = self.judging_workers if self._latched_boost else self.base_judging_workers
        raw_total = raw_a + raw_j
        eff_budget = (
            min(raw_total, self.max_inflight_workers)
            if self.max_inflight_workers is not None
            else raw_total
        )
        if raw_total <= eff_budget:
            return raw_a, raw_j, eff_budget
        if eff_budget <= 1:
            return 1, 0, 1
        res_a_cap = min(self.min_reserved, raw_a, max(1, eff_budget // 2))
        res_j_cap = min(self.min_reserved, raw_j, max(1, eff_budget - res_a_cap))
        nom_a = max(res_a_cap, min(eff_budget - res_j_cap, round(eff_budget * raw_a / raw_total)))
        nom_j = max(1, eff_budget - nom_a)
        nom_a = max(1, eff_budget - nom_j)
        return nom_a, nom_j, nom_a + nom_j

    def _discovery_held_unlocked(self) -> bool:
        """The next package waits while ``max_open_claims`` found claims are still to be judged."""
        return (
            self.max_open_claims is not None
            and bool(self._analysis_heap)
            and self._analysis_heap[0][2].kind == "discovery"
            and len(self._judging_heap) + self._active_judging >= self.max_open_claims
        )

    def _elastic_caps_unlocked(self) -> tuple[int, int, int, int, int]:
        nom_a, nom_j, eff_budget = self._current_budgets_unlocked()
        queued_a = 0 if self._discovery_held_unlocked() else len(self._analysis_heap)
        queued_j = len(self._judging_heap)
        active_a = self._active_analysis
        active_j = self._active_judging

        has_analysis_work = queued_a > 0 or active_a > 0 or self._discovery_remaining > 0
        has_judging_or_upstream = queued_j > 0 or active_j > 0 or queued_a > 0 or active_a > 0

        res_a = min(self.min_reserved, nom_a) if has_analysis_work else 0
        res_j = min(self.min_reserved, nom_j) if has_judging_or_upstream else 0

        if self.allow_analysis_borrowing:
            judging_needed = max(res_j, min(nom_j, active_j + queued_j))
            max_a = max(res_a, eff_budget - judging_needed)
        else:
            max_a = nom_a

        analysis_needed = max(res_a, min(nom_a, active_a + queued_a))
        max_j = max(res_j, eff_budget - analysis_needed)
        return nom_a, nom_j, eff_budget, max_a, max_j

    def _enqueue(
        self,
        *,
        pool: str,
        kind: str,
        priority: int,
        payload: Any,
        bounce_index: int,
        spool_payload: Mapping[str, Any] | None = None,
    ) -> None:
        spool_ref: SpoolTicketRef | None = None
        if self.spool is not None and spool_payload is not None:
            spool_ref = self.spool.publish(pool, spool_payload, priority=priority)

        seq = next(self._seq)
        env = _StageWorkEnvelope(
            pool=pool,  # type: ignore[arg-type]
            kind=kind,  # type: ignore[arg-type]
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
            if kind == "discovery":
                self._discovery_remaining += 1
            target_heap = self._analysis_heap if pool == "analysis" else self._judging_heap
            heapq.heappush(target_heap, (priority, seq, env))
            self._cond.notify_all()

    def _pop_elastic(self) -> tuple[_StageWorkEnvelope, str, bool] | None:
        with self._cond:
            while not self._closed and self._error is None:
                if self._pending_units == 0:
                    self._closed = True
                    self._cond.notify_all()
                    return None
                nom_a, nom_j, eff_budget, max_a, max_j = self._elastic_caps_unlocked()
                total_active = self._active_analysis + self._active_judging
                can_a = (bool(self._analysis_heap) and not self._discovery_held_unlocked()
                         and total_active < eff_budget and self._active_analysis < max_a)
                can_j = bool(self._judging_heap) and total_active < eff_budget and self._active_judging < max_j
                if can_a or can_j:
                    break
                self._cond.wait(timeout=self._poll_seconds)

            if self._error is not None:
                return None
            nom_a, nom_j, eff_budget, max_a, max_j = self._elastic_caps_unlocked()
            total_active = self._active_analysis + self._active_judging
            can_a = (bool(self._analysis_heap) and not self._discovery_held_unlocked()
                     and total_active < eff_budget and self._active_analysis < max_a)
            can_j = bool(self._judging_heap) and total_active < eff_budget and self._active_judging < max_j
            if not can_a and not can_j:
                return None

            if can_a and not can_j:
                chosen = "analysis"
            elif can_j and not can_a:
                chosen = "judging"
            else:
                res_a_floor = min(self.min_reserved, nom_a)
                res_j_floor = min(self.min_reserved, nom_j)
                a_under_res = self._active_analysis < res_a_floor
                j_under_res = self._active_judging < res_j_floor
                if self._analysis_heap[0][0] == 0 and self._active_analysis < nom_a and not j_under_res:
                    chosen = "analysis"
                elif a_under_res and not j_under_res:
                    chosen = "analysis"
                elif j_under_res and not a_under_res:
                    chosen = "judging"
                else:
                    ratio_a = self._active_analysis / max(1, nom_a)
                    ratio_j = self._active_judging / max(1, nom_j)
                    chosen = "analysis" if ratio_a < ratio_j else "judging"

            target_heap = self._analysis_heap if chosen == "analysis" else self._judging_heap
            _, _, env = heapq.heappop(target_heap)
            if chosen == "analysis":
                self._active_analysis += 1
                if self._active_analysis > self.peak_active_analysis:
                    self.peak_active_analysis = self._active_analysis
                is_borrowed_analysis = self._active_analysis > nom_a
                if is_borrowed_analysis:
                    self.borrowed_analysis_dispatches += 1
            else:
                self._active_judging += 1
                if self._active_judging > self.peak_active_judging:
                    self.peak_active_judging = self._active_judging
                is_borrowed_analysis = False
                if self._active_judging > nom_j:
                    self.borrowed_judging_dispatches += 1
            new_total = self._active_analysis + self._active_judging
            if new_total > self.peak_active_total:
                self.peak_active_total = new_total
            return env, chosen, is_borrowed_analysis

    def _finish_elastic_unit(self, chosen_pool: str, kind: str, exc: BaseException | None = None) -> None:
        with self._cond:
            if chosen_pool == "analysis":
                self._active_analysis = max(0, self._active_analysis - 1)
            else:
                self._active_judging = max(0, self._active_judging - 1)
            if kind == "discovery":
                self._discovery_remaining = max(0, self._discovery_remaining - 1)
            if exc is not None and self._error is None:
                self._error = exc
                self._closed = True
            self._pending_units = max(0, self._pending_units - 1)
            if self._pending_units == 0:
                self._closed = True
            self._cond.notify_all()

    def _elastic_worker_loop(self, worker_idx: int) -> None:
        handle = PipelineHandle(self)
        wid = f"elastic-{worker_idx}-{uuid4().hex[:8]}"
        while True:
            popped = self._pop_elastic()
            if popped is None:
                return
            env, chosen_pool, is_borrowed_analysis = popped
            claimed: ClaimedSpoolTicket | None = None
            exc_caught: BaseException | None = None
            prev_borrowed = getattr(_ELASTIC_WORKER_TLS, "is_borrowed_analysis", False)
            _ELASTIC_WORKER_TLS.is_borrowed_analysis = is_borrowed_analysis
            try:
                if self.spool is not None and env.spool_ref is not None:
                    claimed = self.spool.claim_by_ref(env.spool_ref, worker_id=wid)
                if env.kind == "discovery":
                    self._on_discovery(env.payload, handle)
                elif env.kind == "reanalysis":
                    if self._on_reanalysis is None:
                        raise RuntimeError("reanalysis ticket dispatched without on_reanalysis handler")
                    self._on_reanalysis(env.payload, handle)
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
                _ELASTIC_WORKER_TLS.is_borrowed_analysis = prev_borrowed
                self._finish_elastic_unit(chosen_pool, env.kind, exc_caught)

    def run(
        self,
        initial_discovery_items: Iterable[Any],
        *,
        spool_serializer: Callable[[Any], Mapping[str, Any]] | None = None,
    ) -> tuple[StageTransitionEvent, ...]:
        seeded = list(initial_discovery_items)
        if not seeded:
            return ()
        for item in seeded:
            spool_doc = spool_serializer(item) if (self.spool is not None and spool_serializer is not None) else None
            self._enqueue(
                pool="analysis", kind="discovery", priority=1,
                payload=item, bounce_index=0, spool_payload=spool_doc,
            )
        with ThreadPoolExecutor(
            max_workers=self.total_budget, thread_name_prefix=f"{self.name_prefix}-elastic"
        ) as pool:
            futs = [pool.submit(self._elastic_worker_loop, idx) for idx in range(self.total_budget)]
            for fut in futs:
                fut.result()
        if self._error is not None:
            raise self._error
        return self.transitions()


class _DynamicStageLimiter:
    """Zero-contention dynamic concurrency cap expanding from ``base_limit`` to ``boosted_limit``
    as soon as the sibling lane completes."""

    def __init__(
        self,
        *,
        base_limit: int,
        boosted_limit: int,
        is_boosted: Callable[[], bool],
        poll_seconds: float = 0.02,
    ) -> None:
        self.base_limit = max(1, int(base_limit))
        self.boosted_limit = max(self.base_limit, int(boosted_limit))
        self._is_boosted = is_boosted
        self._poll_seconds = max(0.001, float(poll_seconds))
        self._cond = threading.Condition(threading.RLock())
        self._active = 0
        self.peak_active = 0
        self._latched_boost = self.base_limit == self.boosted_limit

    def current_limit(self) -> int:
        if not self._latched_boost and self._is_boosted():
            self._latched_boost = True
            self._cond.notify_all()
        return self.boosted_limit if self._latched_boost else self.base_limit

    def notify(self) -> None:
        with self._cond:
            if not self._latched_boost and self._is_boosted():
                self._latched_boost = True
            self._cond.notify_all()

    @contextmanager
    def slot(self, *, should_abort: Callable[[], bool] | None = None) -> Iterator[None]:
        with self._cond:
            while self._active >= self.current_limit():
                if should_abort is not None and should_abort():
                    break
                self._cond.wait(timeout=self._poll_seconds)
            self._active += 1
            if self._active > self.peak_active:
                self.peak_active = self._active
        try:
            yield
        finally:
            with self._cond:
                self._active = max(0, self._active - 1)
                self._cond.notify_all()

    def try_acquire_or_yield_reanalysis(
        self,
        *,
        should_abort: Callable[[], bool],
        has_reanalysis: Callable[[], bool],
    ) -> bool:
        with self._cond:
            while self._active >= self.current_limit():
                if should_abort():
                    break
                if has_reanalysis():
                    return False
                self._cond.wait(timeout=self._poll_seconds)
            self._active += 1
            if self._active > self.peak_active:
                self.peak_active = self._active
            return True

    def release(self) -> None:
        with self._cond:
            self._active = max(0, self._active - 1)
            self._cond.notify_all()


class _StreamingCoordinator:
    """Lane- or team-scoped cooperating coordinator tracking near-ceiling budget pressure
    and dynamic cross-lane stage capacity."""

    def __init__(
        self,
        ctx: Any,
        lane: Lane,
        spool: AtomicMaildirSpool | None,
        *,
        analysis_limiter: _DynamicStageLimiter | None = None,
        judging_limiter: _DynamicStageLimiter | None = None,
    ) -> None:
        self.ctx = ctx
        self.lane = lane
        self.spool = spool
        self.analysis_limiter = analysis_limiter
        self.judging_limiter = judging_limiter
        self._cond = threading.Condition(threading.Lock())
        self._inflight_claims = 0
        self._queued_reanalysis = 0
        #: Packages of the whole lane; ``None`` for a coordinator that runs one package by itself.
        self.packages_total: int | None = None
        self.packages_done = 0
        self._finding_ids: set[str] = set()

    def count_findings(self, claim_ids: Iterable[str], *, package_ended: bool) -> dict[str, Any]:
        """Add a package's findings to the lane's running count and return the count."""
        with self._cond:
            self.packages_done += package_ended
            self._finding_ids.update(claim_ids)
            return {"packages_done": self.packages_done, "packages_total": self.packages_total,
                    "findings": len(self._finding_ids)}

    def emit_transition(
        self,
        handle: PipelineHandle,
        stage: str,
        subject_id: str,
        *,
        package_id: str = "",
        bounce_index: int = 0,
        detail: str = "",
    ) -> None:
        handle.record_transition(
            stage,
            subject_id,
            package_id=package_id,
            bounce_index=bounce_index,
            detail=detail,
        )
        cb = getattr(self.ctx, "_on_transition", None)
        if callable(cb):
            snap = handle._pipeline.transitions()
            if snap:
                cb(snap[-1])

    def inc_inflight_claim(self) -> None:
        with self._cond:
            self._inflight_claims += 1

    def dec_inflight_claim(self) -> None:
        with self._cond:
            self._inflight_claims = max(0, self._inflight_claims - 1)
            if self._inflight_claims == 0:
                self._cond.notify_all()

    def has_queued_reanalysis(self) -> bool:
        with self._cond:
            return self._queued_reanalysis > 0

    def notify_capacity_boost(self) -> None:
        if self.analysis_limiter is not None:
            self.analysis_limiter.notify()
        if self.judging_limiter is not None:
            self.judging_limiter.notify()

    def acquire_discovery_slot_or_yield(
        self, pkg_state: _StreamingPackageState, handle: PipelineHandle
    ) -> bool:
        if self.analysis_limiter is None:
            return True
        acquired = self.analysis_limiter.try_acquire_or_yield_reanalysis(
            should_abort=lambda: _is_aborted(self.ctx),
            has_reanalysis=self.has_queued_reanalysis,
        )
        if not acquired:
            handle.submit_discovery(
                pkg_state,
                spool_payload={
                    "kind": "discovery",
                    "package_id": pkg_state.work.package_id,
                    "lane": pkg_state.work.lane.value,
                } if self.spool is not None else None,
            )
            return False
        return True

    def release_analysis_slot(self) -> None:
        if self.analysis_limiter is not None:
            self.analysis_limiter.release()

    @contextmanager
    def analysis_slot(self) -> Iterator[None]:
        if self.analysis_limiter is None:
            yield
            return
        with self.analysis_limiter.slot(should_abort=lambda: _is_aborted(self.ctx)):
            yield

    @contextmanager
    def judging_slot(self) -> Iterator[None]:
        if self.judging_limiter is None:
            yield
            return
        with self.judging_limiter.slot(should_abort=lambda: _is_aborted(self.ctx)):
            yield

    def inc_reanalysis(self) -> None:
        with self._cond:
            self._queued_reanalysis += 1
            self._cond.notify_all()
        if self.analysis_limiter is not None:
            self.analysis_limiter.notify()

    def dec_reanalysis(self) -> None:
        with self._cond:
            self._queued_reanalysis = max(0, self._queued_reanalysis - 1)

    def _near_budget_ceiling(self, work: PackageWork) -> bool:
        if _is_aborted(self.ctx):
            return False
        budget = getattr(self.ctx, "budget", None)
        snap_fn = getattr(budget, "snapshot", None)
        limits = getattr(budget, "limits", None)
        if not callable(snap_fn) or limits is None:
            return False
        try:
            snap = snap_fn()
        except Exception:
            return False
        if _fast_drain_exhaustion(self.ctx, work) is not None and getattr(snap, "live_reservations", 0) > 0:
            return True
        red_role = Role.RED_TEAM_ANALYST if work.lane is Lane.LEAD else Role.HYPOTHESIS_HUNTER
        red_prof = _profile_for(self.ctx, red_role, lane=work.lane)
        verifiers = _verifier_profiles(self.ctx, lane=work.lane)
        return any(ceiling != ALL and needed > ceiling for ceiling, needed in (
            (limits.max_output_tokens, snap.output_tokens + snap.reserved_output_tokens
             + red_prof.max_output_tokens + sum(item.max_output_tokens for item in verifiers)),
            (limits.max_input_tokens, snap.input_tokens + snap.reserved_input_tokens
             + red_prof.max_input_tokens + sum(item.max_input_tokens for item in verifiers)),
            (limits.max_model_turns, snap.model_turns + snap.reserved_model_turns + 1 + len(verifiers))))

    def wait_if_near_ceiling_or_yield(self, pkg_state: _StreamingPackageState, handle: PipelineHandle) -> bool:
        """Return True if ``pkg_state`` was re-queued so a priority-0 reanalysis item can run first."""
        if pkg_state.index == 0:
            return False
        while True:
            with self._cond:
                inflight = self._inflight_claims
                reanalysis_waiting = self._queued_reanalysis
            if inflight == 0 or _is_aborted(self.ctx):
                return False
            if reanalysis_waiting > 0:
                handle.submit_discovery(
                    pkg_state,
                    spool_payload={
                        "kind": "discovery",
                        "package_id": pkg_state.work.package_id,
                        "lane": pkg_state.work.lane.value,
                    } if self.spool is not None else None,
                )
                return True
            if not self._near_budget_ceiling(pkg_state.work):
                return False
            with self._cond:
                if self._inflight_claims > 0 and self._queued_reanalysis == 0 and not _is_aborted(self.ctx):
                    self._cond.wait(timeout=0.005)


def _new_streaming_package_state(
    ctx: Any,
    index: int,
    work: PackageWork,
    *,
    launch: bool,
    not_launched_reason: str,
) -> _StreamingPackageState:
    lanes = ctx.settings.lanes
    batch = lanes.hunt_max_claims_per_package if work.lane is Lane.HUNT else lanes.lead_max_claims_per_package
    result = TeamResult(
        work.package_id,
        work.lane,
        work.unit_key,
        leads=_lead_ids(work),
        package_entities=frozenset(work.entities),
        warrant_scope=_warrant_scope(work),
    )
    ps = _StreamingPackageState(
        index=index,
        initial_work=work,
        work=work,
        launch=launch,
        not_launched_reason=not_launched_reason,
        ctx=ctx,
        result=result,
        warrant_scope=_warrant_scope(work) if _warrants_enabled(ctx) else None,
        claim_batch=max(1, batch),
    )
    ps.entities_by_round[0] = work.entities
    return ps


def _fast_resolve_unlaunched_package(pkg_state: _StreamingPackageState) -> bool:
    """Handle unlaunched, aborted, or pre-exhausted packages with 0 SQLite queries."""
    ctx = pkg_state.ctx
    work = pkg_state.work
    result = pkg_state.result
    if not pkg_state.launch:
        routing = _route_without_sqlite(ctx, work)
        result.routing = {k: v for k, v in routing.items() if k != "gaps"}
        result.gaps.extend(routing["gaps"])
        reds = _unlaunched_red_cells(ctx, work, routing)
        _skip(result, work, reds, pkg_state.not_launched_reason or "not launched", GapClass.BUDGET_GAP)
        return True
    if _is_aborted(ctx):
        routing = _route_without_sqlite(ctx, work)
        result.routing = {k: v for k, v in routing.items() if k != "gaps"}
        result.gaps.extend(routing["gaps"])
        reds = _unlaunched_red_cells(ctx, work, routing)
        _skip(result, work, reds, "lane aborted after contract failure", GapClass.BUDGET_GAP)
        return True
    exhausted = _fast_drain_exhaustion(ctx, work)
    if exhausted is not None:
        routing = _route_without_sqlite(ctx, work)
        result.routing = {k: v for k, v in routing.items() if k != "gaps"}
        result.gaps.extend(routing["gaps"])
        reds = _unlaunched_red_cells(ctx, work, routing)
        _record_budget_drained_team(result, work, reds, exhausted)
        return True
    return False


def _record_streaming_team_failure(pkg_state: _StreamingPackageState, exc: BaseException) -> None:
    """Record the package's failure as a gap. A fault of this machine stops the lane instead, so that it runs again."""
    from appsec_review.runtime import execution_safety as safety

    if shows_machine_fault(exc):
        _mark_aborted(pkg_state.ctx)
        raise exc
    work = pkg_state.work
    safety.retain_failure("review.team", exc, package_id=work.package_id)
    safety.fail(f"review team failed: {type(exc).__name__}", action="review.team")
    with pkg_state.lock:
        pkg_state.failed_early = True
        reds = list(pkg_state.reds)
        recorded = {item.cell_id for item in pkg_state.result.cells}
    pkg_gap = make_gap(
        GapClass.WORKER_GAP,
        work.package_id,
        f"team failure: {type(exc).__name__}",
        round=max((cell.spec.round for cell in reds), default=work.round_index),
    )
    missing_cells: list[_Cell] = []
    for cell in reds:
        if cell.cell_id in recorded:
            continue
        if cell.record is None:
            gap = make_gap(
                GapClass.WORKER_GAP,
                cell.cell_id,
                f"team failure: {type(exc).__name__}",
                round=cell.spec.round,
            )
            cell.record = CellRecord(
                cell_id=cell.cell_id,
                lane=work.lane,
                package_id=work.package_id,
                role=cell.spec.role,
                persona=cell.spec.persona,
                stack_profile=cell.spec.stack_profile,
                task=cell.spec.task,
                claim_id=None,
                status=CellStatus.FAILED,
                attempts=0,
                gap_ids=(gap.gap_id,),
            )
            cell.outcome = CellOutcome(cell.record, None, (gap,), (), (), False, {})
        missing_cells.append(cell)
    with pkg_state.lock:
        failed = pkg_state.result
        already_recorded = {item.cell_id for item in failed.cells}
        failed.gaps.append(pkg_gap)
        for cell in missing_cells:
            if cell.cell_id in already_recorded:
                continue
            _record(failed, cell)
            if work.lane is Lane.HUNT:
                failed.coverage.append(_coverage_row(work, cell))


def _build_settled_claim_spool_payload(
    pkg_state: _StreamingPackageState,
    claim_id: str,
    *,
    bounce_index: int,
    stop_reason: str,
) -> dict[str, Any]:
    """Build a self-contained ``settled-lane-claim/1`` snapshot so ``lane_failure()`` can salvage it."""
    base_payload: dict[str, Any] = {
        "schema": SETTLED_CLAIM_SPOOL_SCHEMA,
        "kind": "settled",
        "lane": pkg_state.work.lane.value,
        "package_id": pkg_state.work.package_id,
        "unit_key": pkg_state.work.unit_key,
        "claim_id": claim_id,
        "bounce_index": bounce_index,
        "stop_reason": stop_reason,
    }
    try:
        with pkg_state.lock:
            cs = pkg_state.claims_by_id.get(claim_id)
            if cs is None or not cs.admitted:
                return base_payload
            claim = cs.claim
            support = int(cs.support)
            verifier_runs = list(cs.verifier_runs)
            judge_runs = list(cs.judge_runs)
            unselected_judging = dict(cs.unselected_judging) if cs.unselected_judging is not None else None
            all_rels_map = dict(cs.all_relations)
            for rel in pkg_state.result.relations:
                if rel.claim_id == claim_id:
                    all_rels_map.setdefault(rel.relation_id, rel)
            all_wars_map = dict(cs.all_warrants)
            for war in pkg_state.result.warrants.values():
                if war.claim_id == claim_id:
                    all_wars_map.setdefault(war.relation_id, war)
            all_reqs_map = dict(cs.all_requests)
            for req in pkg_state.result.requests:
                if req.get("claim_id") == claim_id and req.get("request_id"):
                    all_reqs_map.setdefault(str(req["request_id"]), dict(req))
            cells_snapshot = list(pkg_state.result.cells)
            caps_snapshot = [dict(c) for c in pkg_state.result.capabilities]
            poc_snapshot = [dict(b) for b in pkg_state.result.poc_basis if b.get("claim_id") == claim_id]
            seeds_snapshot = [dict(s) for s in pkg_state.result.chain_seeds]
            triage_snapshot = [dict(t) for t in pkg_state.result.triage if t.get("claim_id") == claim_id]
            audit_snapshot = [dict(a) for a in pkg_state.result.audit_proposals]
            lead_entries_snapshot = list(pkg_state.result.lead_entries)
            cov_snapshot = [dict(c) for c in pkg_state.result.coverage]
            ha_snapshot = {k: dict(v) for k, v in pkg_state.result.hunter_assignments.items()}
            gaps_snapshot = list(pkg_state.result.gaps)
            routing_snapshot = {k: v for k, v in pkg_state.routing.items() if k != "gaps"}
            reds_records = [c.record for c in pkg_state.reds if c.record is not None]

        ctx = pkg_state.ctx
        indep_rows: list[dict[str, Any]] = []
        vgap_rows: list[dict[str, Any]] = []
        extra_gaps: list[Gap] = []
        extra_rels: list[EvidenceRelation] = []
        verdicts: list[JudgeVerdict] = []
        judging_doc: dict[str, Any] | None = unselected_judging

        for b_idx, _blues, verifier, ver_found, _prov in sorted(verifier_runs, key=lambda row: row[0]):
            reds_up_to_b = cs.canonical_red_cells_up_to(b_idx)
            blues_up_to_b = cs.blue_cells_up_to(b_idx)
            prior_vers = cs.prior_verifiers_before(b_idx)
            narrs_up_to_b = cs.narratives_up_to(b_idx)
            verifier_model_distinct = model_distinct(
                _actor(verifier), [_actor(c) for c in reds_up_to_b]
            )
            if (
                verifier.record is None
                or verifier.record.status is not CellStatus.SUCCEEDED
                or verifier.outcome is None
                or verifier.outcome.result is None
            ):
                terminal = [
                    gap
                    for gap in (verifier.outcome.gaps if verifier.outcome else ())
                    if gap.gap_class is not GapClass.AUTHORITY_ERROR
                ]
                vgap_rows = _with_verifier_gaps(vgap_rows, verifier, terminal)
                indep_rows.append({
                    "verifier_cell_id": verifier.cell_id,
                    "independent": False,
                    "provider_distinct": False,
                    "verifier_model_distinct": verifier_model_distinct,
                    "review_id": None,
                    "gap_ids": sorted(gap.gap_id for gap in terminal),
                    "status": verifier.record.status.value if verifier.record else CellStatus.NOT_LAUNCHED.value,
                    **_panel_row(verifier, reds_up_to_b, terminal),
                })
                continue
            earlier = [_actor(c) for c in (*reds_up_to_b, *blues_up_to_b, *prior_vers)]
            others = [*earlier, *map(_actor, cs.peer_verifiers(b_idx, verifier))]
            markers = [*narrs_up_to_b, *(o.actor_id for o in others)]
            marker_digest = sha256_hex(sorted(set(markers)))
            request_bytes, replayed_check = _verifier_request_evidence(ctx, verifier, markers, marker_digest)
            independent, indep_gaps = verify_independence(
                _actor(verifier),
                others,
                request_bytes,
                markers,
                ver_found,
                required_predicates_for(claim),
                {verifier.record.receipt_sha256} if verifier.record.receipt_sha256 else set(),
                claim_id=claim_id,
                round=b_idx,
                replayed_request_check=replayed_check,
            )
            extra_gaps.extend(indep_gaps)
            actor = _actor(verifier)
            check_name = f"{VERIFIER_REQUEST_CHECK_NAME}-{verifier.record.attempts}.json"
            check_path = ctx.receipts_root / verifier.cell_id / check_name
            has_verified_request_check = (
                (request_bytes is not None or replayed_check is not None) and check_path.is_file()
            )
            indep_rows.append({
                "verifier_cell_id": verifier.cell_id,
                "independent": independent,
                "provider_distinct": provider_distinct(actor, earlier),
                "verifier_model_distinct": verifier_model_distinct,
                "review_id": make_id("review", 1, {"cell_id": verifier.cell_id, "claim_id": claim_id}),
                "gap_ids": sorted(gap.gap_id for gap in indep_gaps),
                "status": verifier.record.status.value,
                **_panel_row(verifier, reds_up_to_b, indep_gaps),
                "audit": {
                    "schema": "appsec-review/verifier-structure-capture/1",
                    "actor_distinct": all(actor.actor_id != other.actor_id for other in others),
                    "conversation_fresh": bool(actor.conversation_id)
                    and all(actor.conversation_id != other.conversation_id for other in others),
                    "prior_response_absent": actor.prior_response_sha256 is None,
                    "shared_actor_cache_absent": actor.cache_key is None
                    or all(actor.cache_key != other.cache_key for other in others),
                    "request_check": (
                        {
                            "path": check_path.relative_to(ctx.run_root).as_posix(),
                            "sha256": file_sha256(check_path),
                        }
                        if has_verified_request_check
                        else None
                    ),
                    "request_markers_absent": (
                        not any(
                            marker.encode("utf-8") in request_bytes
                            for marker in [*markers, *(other.actor_id for other in others)]
                        )
                        if verifier.requests and request_bytes is not None
                        else None
                    ),
                },
            })

        judge_settings = getattr(ctx.settings, "judge", None)
        judge_profile = _profile_for(ctx, Role.ADJUDICATION_JUDGE) if judge_settings is not None else None
        if judge_runs and judge_profile is not None:
            j_cells: list[str] = []
            j_results: list[dict[str, Any]] = []
            for b_idx, plan, j_found, j_failed in sorted(judge_runs, key=lambda row: (row[0], row[1].index)):
                reds_up_to_b = cs.canonical_red_cells_up_to(b_idx)
                plan.markers = _blindness_markers(
                    ctx, (*reds_up_to_b, *plan.blues), judge_profile, plan.verifiers)
                j_cell = plan.cell
                j_cells.append(j_cell.cell_id)
                entry: dict[str, Any] = {
                    "cell_id": j_cell.cell_id,
                    "status": j_cell.record.status.value if j_cell.record else CellStatus.NOT_LAUNCHED.value,
                    "verdict": None,
                    "judge_model_distinct": None,
                }
                j_results.append(entry)
                if (
                    j_cell.record is None
                    or j_cell.record.status is not CellStatus.SUCCEEDED
                    or j_cell.outcome is None
                    or j_cell.outcome.result is None
                ):
                    continue
                blind_ok, why = _judge_request_blind(plan)
                if not blind_ok:
                    extra_gaps.append(make_gap(GapClass.AUTHORITY_ERROR, claim_id, why))
                    continue
                doc = j_cell.outcome.result
                named = {
                    role.value
                    for role in (judge_settings.require_distinct_from_roles if judge_settings else ())
                }
                compared = [
                    _actor(other)
                    for other in (*reds_up_to_b, *plan.blues)
                    if other.spec.role.value in named
                ]
                distinct = model_distinct(_actor(j_cell), compared)
                verdict = JudgeVerdict(
                    verdict_id=make_id("judge_verdict", 1, {"claim_id": claim_id, "cell_id": j_cell.cell_id}),
                    claim_id=claim_id,
                    verdict=JudgeVerdictValue(doc["verdict"]),
                    per_predicate=tuple(
                        JudgePredicateVerdict(
                            Predicate(name),
                            JudgeVerdictValue(item["verdict"]),
                            tuple(sorted(item["cites"])),
                        )
                        for name, item in sorted(doc["per_predicate"].items())
                    ),
                    reason=str(doc["reason"]),
                    cell_id=j_cell.cell_id,
                    judge_model_distinct=distinct,
                )
                verdicts.append(verdict)
                extra_rels.extend(j_found)
                extra_gaps.extend(j_failed)
                entry.update(
                    verdict=verdict.verdict.value,
                    judge_model_distinct=distinct,
                    verdict_id=verdict.verdict_id,
                )
            judging_doc = {"selected": True, "cells": j_cells, "results": j_results}

        for er in extra_rels:
            if er.claim_id == claim_id:
                all_rels_map.setdefault(er.relation_id, er)

        by_cell_id: dict[str, CellRecord] = {rec.cell_id: rec for rec in (*reds_records, *cells_snapshot)}
        for r_cell in cs.canonical_red_cells_up_to(bounce_index):
            if r_cell.record is not None:
                by_cell_id.setdefault(r_cell.cell_id, r_cell.record)
        for b_cell in cs.blue_cells_up_to(bounce_index):
            if b_cell.record is not None:
                by_cell_id.setdefault(b_cell.cell_id, b_cell.record)
        for _b_idx, _blues, v_cell, _vf, _pr in verifier_runs:
            if v_cell.record is not None:
                by_cell_id.setdefault(v_cell.cell_id, v_cell.record)
        for _b_idx, plan, _jf, _jfail in judge_runs:
            if plan.cell.record is not None:
                by_cell_id.setdefault(plan.cell.cell_id, plan.cell.record)

        needed_cell_ids: set[str] = {
            *(rec.cell_id for rec in reds_records),
            *claim.origin_cell_ids,
            *(r.producing_cell_id for r in all_rels_map.values()),
            *(str(req.get("origin_cell_id") or "") for req in all_reqs_map.values()),
            *(str(row.get("verifier_cell_id") or "") for row in indep_rows),
            *(v.cell_id for v in verdicts),
            *(c.cell_id for c in by_cell_id.values() if c.claim_id == claim_id),
        }
        needed_cell_ids.discard("")
        selected_cells = [by_cell_id[cid] for cid in sorted(needed_cell_ids) if cid in by_cell_id]
        selected_cell_id_set = {c.cell_id for c in selected_cells}
        caps_by_id = {str(c.get("cell_id")): c for c in caps_snapshot if str(c.get("cell_id")) in selected_cell_id_set}
        relevant_gaps: dict[str, Gap] = {}
        for g_obj in (*gaps_snapshot, *extra_gaps, *cs.norm_gaps.values(), *cs.red_relation_gaps):
            if g_obj.subject_id in {claim_id, pkg_state.work.package_id, *selected_cell_id_set}:
                relevant_gaps[g_obj.gap_id] = g_obj

        capabilities, entity_sets = share_entity_sets(caps_by_id[cid] for cid in sorted(caps_by_id))
        rich_payload = {
            **base_payload,
            "support": support,
            "routing": routing_snapshot,
            "claim": claim_json(claim),
            "cells": [cell_json(c) for c in selected_cells],
            "capabilities": capabilities,
            "entity_sets": entity_sets,
            "relations": [relation_json(all_rels_map[rid]) for rid in sorted(all_rels_map)],
            "warrants": [warrant_json(all_wars_map[rid]) for rid in sorted(all_wars_map)],
            "requests": [all_reqs_map[rid] for rid in sorted(all_reqs_map)],
            "judge_verdicts": [judge_verdict_json(v) for v in sorted(verdicts, key=lambda item: item.verdict_id)],
            "judging": judging_doc,
            "independence": indep_rows,
            "verifier_gaps": vgap_rows,
            "poc_basis": [b for b in poc_snapshot if str(b.get("cell_id") or "") in selected_cell_id_set],
            "chain_seeds": [s for s in seeds_snapshot if str(s.get("cell_id") or "") in selected_cell_id_set],
            "triage": triage_snapshot,
            "audit_proposals": [a for a in audit_snapshot if str(a.get("cell_id") or "") in selected_cell_id_set],
            "lead_entries": [list(le) for le in lead_entries_snapshot if str(le[0]) in selected_cell_id_set],
            "coverage": [
                c for c in cov_snapshot if c.get("cell_id") is None or str(c.get("cell_id")) in selected_cell_id_set
            ],
            "hunter_assignments": {k: v for k, v in ha_snapshot.items() if k in selected_cell_id_set},
            "gaps": [gap_json(relevant_gaps[gid]) for gid in sorted(relevant_gaps)],
        }
        canonical_json(rich_payload)
        return rich_payload
    except Exception:  # noqa: BLE001
        return base_payload


def _package_stopped(pkg_state: _StreamingPackageState) -> bool:
    with pkg_state.lock:
        return pkg_state.failed_early or _is_aborted(pkg_state.ctx)


def _settle_streaming_claim(
    coord: _StreamingCoordinator,
    pkg_state: _StreamingPackageState,
    claim_id: str,
    handle: PipelineHandle,
    *,
    bounce_index: int,
    stop_reason: str,
) -> None:
    """Takes the package lock itself: never call it while holding that lock."""
    should_dec = False
    with pkg_state.lock:
        cs = pkg_state.claims_by_id.get(claim_id)
        if cs is not None:
            cs.settled = True
            if cs.inflight_token_held:
                cs.inflight_token_held = False
                should_dec = True
    if should_dec:
        coord.dec_inflight_claim()
    coord.emit_transition(
        handle,
        "claim_settled",
        claim_id,
        package_id=pkg_state.work.package_id,
        bounce_index=bounce_index,
        detail=stop_reason,
    )
    if coord.spool is not None:
        settled_payload = _build_settled_claim_spool_payload(
            pkg_state,
            claim_id,
            bounce_index=bounce_index,
            stop_reason=stop_reason,
        )
        sref = coord.spool.publish(
            "settled",
            settled_payload,
            priority=0,
        )
        sclaimed = coord.spool.claim_by_ref(sref)
        if sclaimed is not None:
            coord.spool.complete(sclaimed, result_payload=settled_payload)
    _note_package_settled(coord, pkg_state)
    _release_settled_package(pkg_state)


def _package_has_settled(pkg_state: _StreamingPackageState) -> bool:
    """Whether a package's discovery and all its claims have ended; call it under the package lock."""
    return pkg_state.discovery_finished and (pkg_state.failed_early or not pkg_state.buffered_claim_ids and all(
        cs.settled or cs.rejected for cs in pkg_state.claims_by_id.values()))


def _release_settled_package(pkg_state: _StreamingPackageState) -> None:
    """Free what only a package's running work needed: its view, entity lists, and its cells' questions.

    The end of the lane reads the cells' identities, records, results and requests, which stay. Takes the package
    lock itself: never call it while holding that lock.
    """
    with pkg_state.lock:
        if not _package_has_settled(pkg_state):
            return
        cells = [*pkg_state.reds]
        for cs in pkg_state.claims_by_id.values():
            cells += [cs.origin_red_cell, *(cell for _bounce, cell in (*cs.pass0_red_entries, *cs.bounce_red_cells))]
            cells += [row[1] for row in (*cs.pass0_red_items, *cs.pass0_red_raw, *cs.bounce_red_items)]
            cells += [cell for _bounce, blues in cs.blue_runs for cell in blues]
            cells += [run[2] for run in cs.verifier_runs]
            cells += [run[1].cell for run in cs.judge_runs]
    for cell in cells:
        cell.release()
    pkg_state.ctx.release_package(pkg_state.initial_work.package_id)


def _note_package_settled(coord: _StreamingCoordinator, pkg_state: _StreamingPackageState) -> None:
    """Log the findings a package adds, once its discovery and all its claims have ended.

    Only a report for whoever watches the run: it decides nothing, and an error in it doesn't stop the review.
    Takes the package lock itself: never call it while holding that lock.
    """
    if coord.packages_total is None:
        return
    from appsec_review.observability import PipelineLog

    with suppress(Exception):
        ctx = pkg_state.ctx
        with pkg_state.lock:
            if not _package_has_settled(pkg_state):
                return
            states = pkg_state.claims_by_id.values()
            package_ended = pkg_state.counted_claim_ids is None
            counted = pkg_state.counted_claim_ids = pkg_state.counted_claim_ids or set()
            claims = [_claim_state_inputs(pkg_state, cs) for cs in states
                      if cs.settled and not (cs.rejected or cs.set_aside) and cs.claim.claim_id not in counted
                      and cs.claim.claim_id not in pkg_state.result.withdrawn_claims]
            counted.update(inputs["claim"].claim_id for inputs in claims)
        if not package_ended and not claims:
            return
        found = []
        for inputs in claims:
            state = adjudicate(**inputs).state
            if state in {ClaimState.SUPPORTED, ClaimState.CONFIRMED}:
                claim = inputs["claim"]
                found.append({"claim_id": claim.claim_id, "predicate": claim.security_predicate.value,
                              "state": state.value})
        PipelineLog(ctx.run_root).write(
            PACKAGE_SETTLED_EVENT, run_id=ctx.run_id, job_id="job_inference_security_review",
            attempt_id=ctx.attempt_id, step_id=f"{coord.lane.value}_review",
            details={"lane": coord.lane.value, "package_id": pkg_state.work.package_id,
                     **coord.count_findings([row["claim_id"] for row in found], package_ended=package_ended),
                     "new_findings": found})


def _claim_state_inputs(pkg_state: _StreamingPackageState, cs: _StreamingClaimState) -> dict[str, Any]:
    """The arguments of ``adjudicate`` for everything a claim has so far; call it under the package lock."""
    ctx = pkg_state.ctx
    warrants_enabled = _warrants_enabled(ctx)
    bounce = max((run[0] for run in cs.verifier_runs), default=0)
    return {
        "claim": cs.claim,
        "relations": list(cs.all_relations.values()),
        "verifier_independent": any(run[4] for run in cs.verifier_runs),
        "scope_entities": cs.entities_by_bounce.get(bounce, pkg_state.initial_work.entities),
        "round": bounce,
        "warrants": ([cs.all_warrants[key] for key in cs.all_relations if key in cs.all_warrants]
                     if warrants_enabled else None),
        "warrant_policy_enabled": warrants_enabled,
        "verifier_cell_ids": {
            cell.cell_id for _bounce, _blues, cell, _found, _independent in cs.verifier_runs
            if cell.record is not None and cell.record.status is CellStatus.SUCCEEDED
            and cell.cell_id in cs.blind_verifier_cell_ids},
        "judge_verdicts": list(cs.provisional_verdicts),
        "r3_tiebreak_enabled": _r3_tiebreak_enabled(ctx),
        "verifier_panel": _streaming_panel(ctx, cs),
    }


def _extract_red_cell_outputs(
    pkg_state: _StreamingPackageState,
    cell: _Cell,
    *,
    round_index: int,
) -> dict[str, Any]:
    """Pure outside-lock extraction & resolution of one completed Red cell's proposals and gaps."""
    ctx = pkg_state.ctx
    work = pkg_state.work
    red = cell.outcome.result
    assert red is not None
    seen = _seen(cell)
    lead_entries = [
        (cell.cell_id, lead, outcome)
        for lead, outcome in sorted(red_discovery.lead_outcomes(red).items())
    ]
    named_gaps = [_worker_gap(cell, item) for item in red_discovery.named_gaps(red)]
    rejected_rows: list[tuple[Gap, dict[str, Any], dict[str, Any]]] = []
    parsed_proposals: list[dict[str, Any]] = []
    local_claims: dict[str, str] = {}

    for proposal in red["proposals"]:
        reference = str(proposal["local_id"])
        weakness = proposal["weakness"]
        try:
            normalized = normalize_claim(
                lane=work.lane,
                package_id=work.package_id,
                affected_entities=proposal["affected_entities"],
                weakness_cwe=weakness["id"] if weakness else None,
                security_predicate=proposal["security_predicate"],
                preconditions=proposal["attacker_entry"]["preconditions"],
                statement=proposal["statement"],
                accepted_cwe_ids=ctx.accepted_cwe_ids,
                enclosing_symbol=ctx.enclosing_symbol,
                origin_cell_ids=(cell.cell_id,),
                round=round_index,
            )
        except (ValueError, KeyError, TypeError) as exc:
            gap = make_gap(
                GapClass.EVIDENCE_GAP,
                f"hypothesis:{cell.cell_id}:{reference}",
                f"gate:closed_vocabulary: {exc}",
            )
            triage_row = {
                "cell_id": cell.cell_id,
                "claim_ref": reference,
                "claim_id": None,
                "decision": "rejected",
                "reason": "closed_vocabulary",
            }
            audit_row = {
                "package_id": work.package_id,
                "cell_id": cell.cell_id,
                "round": round_index,
                "proposal_ref": proposal["local_id"],
                "claim_id": None,
                "decision": "rejected",
                "reason": "closed_vocabulary",
                "receipt_sha256": cell.record.receipt_sha256 if cell.record else None,
            }
            rejected_rows.append((gap, triage_row, audit_row))
            continue

        claim = normalized.claim
        local_claims[reference] = claim.claim_id
        cand_warrants: dict[str, PredicateWarrant] = {}
        found_rels, rel_gaps = _red_relations(
            ctx,
            cell,
            claim.claim_id,
            red,
            proposal,
            seen,
            claim=claim,
            scope=pkg_state.warrant_scope,
            warrants=cand_warrants if _warrants_enabled(ctx) else None,
        )
        reqs = _requests(cell, claim.claim_id, red_discovery.proposal_requests(red, proposal["local_id"]))
        narrs = _markers(red_discovery.narratives(proposal))
        unresolved = (
            sorted(
                identity
                for identity in red_discovery.cited_entities(red, proposal)
                if not ctx.resolves(identity)
            )
            if work.lane is Lane.HUNT
            else []
        )
        poc_entry = (
            {
                "claim_id": claim.claim_id,
                "package_id": work.package_id,
                "lane": work.lane.value,
                "cell_id": cell.cell_id,
                "poc_basis": dict(proposal["poc_basis"]),
            }
            if proposal.get("poc_basis") is not None
            else None
        )
        parsed_proposals.append({
            "claim": claim,
            "norm_gaps": normalized.gaps,
            "proposal": proposal,
            "red": red,
            "seen": seen,
            "relations": found_rels,
            "warrants": cand_warrants,
            "relation_gaps": rel_gaps,
            "requests": reqs,
            "narratives": narrs,
            "unresolved": unresolved,
            "poc_entry": poc_entry,
            "unresolvable_gap": (
                make_gap(
                    GapClass.EVIDENCE_GAP,
                    claim.claim_id,
                    f"gate:unresolvable_citation ({len(unresolved)} identities)",
                )
                if unresolved
                else None
            ),
        })

    chain_seeds: list[dict[str, Any]] = []
    for seed in red_discovery.chain_seeds(red):
        steps = sorted({str(step["proposal_id"]) for step in seed["steps"] if step["proposal_id"]})
        chain_seeds.append({
            "package_id": work.package_id,
            "lane": work.lane.value,
            "cell_id": cell.cell_id,
            "seed_local_id": seed["local_id"],
            "proposal_claims": {local: local_claims.get(local) for local in steps},
            "seed": dict(seed),
        })

    return {
        "lead_entries": lead_entries,
        "named_gaps": named_gaps,
        "rejected_rows": rejected_rows,
        "parsed_proposals": parsed_proposals,
        "chain_seeds": chain_seeds,
    }


def _recompute_claim_support(relations: Mapping[str, EvidenceRelation]) -> int:
    return len({
        rel.predicate
        for rel in relations.values()
        if rel.kind is RelationKind.SUPPORTS and satisfies(rel)
    })


def _admit_claim_under_lock(
    pkg_state: _StreamingPackageState,
    cs: _StreamingClaimState,
    *,
    round_index: int,
) -> tuple[str, int, dict[str, Any]]:
    """Mutate in-memory state under ``pkg_state.lock`` to admit ``cs`` and return dispatch tuple."""
    claim_id = cs.claim.claim_id
    result = pkg_state.result
    if claim_id not in pkg_state.proposed_claim_ids:
        pkg_state.proposed_claim_ids.add(claim_id)
        result.claims.append(cs.claim)
    else:
        for idx_c, existing in enumerate(result.claims):
            if existing.claim_id == claim_id:
                result.claims[idx_c] = cs.claim
                break
    pkg_state.buffered_claim_ids.discard(claim_id)
    cs.batch = len(pkg_state.admitted_claim_ids) // pkg_state.claim_batch
    pkg_state.admitted_claim_ids.add(claim_id)
    cs.admitted = True
    cs.dispatched_bounce = round_index
    cs.dispatched_preconditions = cs.claim.preconditions
    cs.inflight_token_held = True
    result.withdrawn_claims.pop(claim_id, None)
    result.gaps.extend(cs.norm_gaps.values())
    result.gaps.extend(cs.red_relation_gaps)
    if not any(row.get("claim_id") == claim_id and row.get("decision") == "admitted" for row in result.triage):
        result.triage.append({
            "claim_id": claim_id,
            "decision": "admitted",
            "reason": None,
            "support": cs.support,
        })
    for rel_id, rel in cs.red_relations.items():
        cs.all_relations[rel_id] = rel
        result.relations.append(rel)
    cs.all_warrants.update(cs.red_warrants)
    result.warrants.update(cs.red_warrants)
    for req in cs.red_requests:
        cs.all_requests[req["request_id"]] = req
        result.requests.append(req)
    recorded_audit_keys = {(a["cell_id"], a["proposal_ref"]) for a in result.audit_proposals}
    for _ridx, c_cell, prop, _rdoc, _seen in cs.pass0_red_items:
        key = (c_cell.cell_id, prop["local_id"])
        if key not in recorded_audit_keys:
            recorded_audit_keys.add(key)
            result.audit_proposals.append({
                "package_id": pkg_state.work.package_id,
                "cell_id": c_cell.cell_id,
                "round": round_index,
                "proposal_ref": prop["local_id"],
                "claim_id": claim_id,
                "decision": "admitted",
                "reason": None,
                "receipt_sha256": c_cell.record.receipt_sha256 if c_cell.record else None,
            })
    return (
        claim_id,
        round_index,
        {
            "kind": "verify_refute",
            "package_id": pkg_state.work.package_id,
            "claim_id": claim_id,
            "bounce_index": round_index,
        },
    )


def _flush_buffered_candidates_under_lock(
    pkg_state: _StreamingPackageState,
) -> list[tuple[str, int, dict[str, Any]]]:
    """Admit every buffered candidate in ``(-support, claim_id)`` order under ``pkg_state.lock``."""
    buffered = [pkg_state.claims_by_id[cid] for cid in pkg_state.buffered_claim_ids]
    pkg_state.buffered_claim_ids.clear()
    buffered.sort(key=lambda item: (-item.support, item.claim.claim_id))
    return [
        _admit_claim_under_lock(pkg_state, cs, round_index=0)
        for cs in buffered
        if not cs.admitted and not cs.rejected
    ]


def _build_sca_tier_claims_under_lock(
    pkg_state: _StreamingPackageState,
) -> list[tuple[_StreamingClaimState, str, list[str]]]:
    """The package's dependency claims with their tier and their leads; records nothing."""
    work = pkg_state.work
    if work.lane is not Lane.LEAD or not _is_sca_lead_package(work.document):
        return []
    if pkg_state.admitted_claim_ids or pkg_state.proposed_claim_ids:
        return []
    primary_pair = next(
        ((idx, c) for idx, c in enumerate(pkg_state.reds)
         if c.record is not None and c.record.status is CellStatus.SUCCEEDED),
        None,
    )
    if primary_pair is None:
        return []
    primary_idx, primary_red = primary_pair
    ctx = pkg_state.ctx
    doc = work.document
    corroboration = (doc.get("neighborhood") or {}).get("corroboration") or ()
    applicable_rows = [
        row for row in corroboration
        if isinstance(row, Mapping)
        and row.get("sca_tier") in {SCA_TIER_SYMBOL_REACHABLE, SCA_TIER_LIBRARY_LINKED}
    ]
    if not applicable_rows:
        return []

    lead_by_id = {
        str(item["observation_id"]): item
        for item in doc.get("lead_menu", ())
        if isinstance(item, Mapping) and isinstance(item.get("observation_id"), str)
    }
    grouped: dict[tuple[str, str], list[Mapping[str, Any]]] = defaultdict(list)
    for row in applicable_rows:
        pkg_name = str(row.get("package_name") or row.get("advisory_id") or "dependency").strip().lower()
        pkg_ver = str(row.get("package_version") or "").strip().lower()
        grouped[(pkg_name, pkg_ver)].append(row)

    entity_set = set(work.entities)
    op = (doc.get("scope") or {}).get("operation") or {}
    op_source_id = op.get("source_id") if isinstance(op.get("source_id"), str) else None
    ctx_build_ids = [
        str(entry["id"]) for entry in doc.get("context", ())
        if isinstance(entry, Mapping) and entry.get("kind") in {"build_action", "compile_unit"}
        and str(entry.get("id")) in entity_set
    ]
    ctx_dep_ids = [
        str(entry["id"]) for entry in doc.get("context", ())
        if isinstance(entry, Mapping) and entry.get("kind") in {"dependency_package", "review_signal"}
        and str(entry.get("id")) in entity_set
    ]
    seen = _seen(primary_red) or set(work.entities)
    routed_persona = str(pkg_state.routing.get("persona") or primary_red.spec.persona)
    built: list[tuple[_StreamingClaimState, str, list[str]]] = []

    for (pkg_name, pkg_ver), rows in sorted(grouped.items()):
        group_tier = (
            SCA_TIER_SYMBOL_REACHABLE
            if any(r.get("sca_tier") == SCA_TIER_SYMBOL_REACHABLE for r in rows)
            else SCA_TIER_LIBRARY_LINKED
        )
        adv_ids = sorted({str(r.get("advisory_id")) for r in rows if isinstance(r.get("advisory_id"), str) and r.get("advisory_id")})
        lead_ids = sorted({
            str(r.get("observation_id") or r.get("lead_id"))
            for r in rows
            if isinstance(r.get("observation_id") or r.get("lead_id"), str)
            and (r.get("observation_id") or r.get("lead_id"))
        })
        candidate_cwes = [
            cwe for lid in lead_ids
            for cwe in (lead_by_id.get(lid) or {}).get("rule_cwe", ())
            if isinstance(cwe, str) and cwe in ctx.accepted_cwe_ids
        ]
        chosen_cwe = candidate_cwes[0] if candidate_cwes else ("CWE-1395" if "CWE-1395" in ctx.accepted_cwe_ids else None)

        affected: list[str] = []
        for r in rows:
            for cand_ref in (r.get("ref"), *(r.get("dependency_entity_ids") or ()), *(r.get("signal_ids") or ())):
                if isinstance(cand_ref, str) and cand_ref in entity_set and not cand_ref.startswith(TOOL_OBSERVATION_PREFIX) and cand_ref not in affected:
                    affected.append(cand_ref)
        for dep_id in ctx_dep_ids:
            if dep_id not in affected:
                affected.append(dep_id)
        for bid in ctx_build_ids[:1]:
            if bid not in affected:
                affected.append(bid)
        if op_source_id and op_source_id in entity_set and op_source_id not in affected:
            affected.append(op_source_id)
        if not affected:
            for sid in (doc.get("scope") or {}).get("source_ids", ()):
                if isinstance(sid, str) and sid in entity_set and sid not in affected:
                    affected.append(sid)
        if not affected:
            continue

        ver_label = f" {pkg_ver}" if pkg_ver else ""
        adv_label = f" ({', '.join(adv_ids)})" if adv_ids else ""
        tier_desc = (
            "with reachable vulnerable API usage in first-party code"
            if group_tier == SCA_TIER_SYMBOL_REACHABLE
            else "linked into the first-party build without a patched version upgrade"
        )
        statement = f"Unpatched vulnerable third-party dependency {pkg_name}{ver_label}{adv_label} is {tier_desc}."
        try:
            normalized = normalize_claim(
                lane=work.lane, package_id=work.package_id, affected_entities=affected,
                weakness_cwe=chosen_cwe, security_predicate=SecurityPredicate.SUPPLY_CHAIN_COMPROMISE.value,
                preconditions=[], statement=statement, accepted_cwe_ids=ctx.accepted_cwe_ids,
                enclosing_symbol=ctx.enclosing_symbol, origin_cell_ids=(primary_red.cell_id,), round=0,
            )
        except (ValueError, KeyError, TypeError):
            continue

        claim = normalized.claim
        raw_rel_items: list[dict[str, str]] = []
        seen_rel_pairs: set[tuple[str, str]] = set()
        for ent in affected:
            pair = (ent, Predicate.AFFECTED_CONSTRUCT.value)
            if pair not in seen_rel_pairs:
                seen_rel_pairs.add(pair)
                raw_rel_items.append({"kind": RelationKind.SUPPORTS.value, "entity_id": ent, "predicate": Predicate.AFFECTED_CONSTRUCT.value})
        config_ents = list(ctx_build_ids)
        if op_source_id and op_source_id in entity_set and op_source_id not in config_ents:
            config_ents.append(op_source_id)
        for sid in (doc.get("scope") or {}).get("source_ids", ()):
            if isinstance(sid, str) and sid in entity_set and sid not in config_ents:
                config_ents.append(sid)
        for ent in config_ents:
            pair = (ent, Predicate.CONFIGURATION_ENABLES.value)
            if pair not in seen_rel_pairs:
                seen_rel_pairs.add(pair)
                raw_rel_items.append({"kind": RelationKind.SUPPORTS.value, "entity_id": ent, "predicate": Predicate.CONFIGURATION_ENABLES.value})

        cand_warrants: dict[str, PredicateWarrant] = {}
        found_rels, rel_gaps = _relations(
            ctx, primary_red, claim.claim_id, raw_rel_items, seen,
            claim=claim, scope=pkg_state.warrant_scope,
            warrants=cand_warrants if _warrants_enabled(ctx) else None,
        )
        rel_map = {rel.relation_id: rel for rel in found_rels}
        support = _recompute_claim_support(rel_map)
        if support < 2:
            continue

        cs = _StreamingClaimState(
            claim=claim, persona=routed_persona, origin_red_cell=primary_red,
            pass0_red_entries=[(primary_idx, primary_red)],
            norm_gaps={g.gap_id: g for g in normalized.gaps},
            red_relations=rel_map, red_warrants=dict(cand_warrants),
            red_relation_gaps=list(rel_gaps), support=support,
            entities_by_bounce={0: work.entities}, frontier_entities=work.entities,
        )
        built.append((cs, group_tier, lead_ids))
    return built


def _register_sca_claim_under_lock(
    pkg_state: _StreamingPackageState,
    cs: _StreamingClaimState,
    lead_ids: Sequence[str],
) -> None:
    result, claim, cell_id = pkg_state.result, cs.claim, cs.origin_red_cell.cell_id
    pkg_state.claims_by_id[claim.claim_id] = cs
    pkg_state.semantic_claims[_semantic_defect_key(pkg_state.ctx, claim)] = cs

    applicable_set = set(lead_ids)
    result.lead_entries = [
        (cid, lid, "proposal" if lid in applicable_set else out)
        for cid, lid, out in result.lead_entries
    ]
    recorded_for_primary = {lid for cid, lid, _ in result.lead_entries if cid == cell_id}
    for lid in lead_ids:
        if lid not in recorded_for_primary:
            result.lead_entries.append((cell_id, lid, "proposal"))


def _admit_sca_claim_under_lock(
    pkg_state: _StreamingPackageState,
    cs: _StreamingClaimState,
    group_tier: str,
) -> tuple[str, int, dict[str, Any]] | None:
    """The dispatch of a claim that is vetted; ``None`` for one that is only linked, which settles here."""
    if group_tier == SCA_TIER_SYMBOL_REACHABLE:
        return _admit_claim_under_lock(pkg_state, cs, round_index=0)
    ctx, result, claim = pkg_state.ctx, pkg_state.result, cs.claim
    pkg_state.proposed_claim_ids.add(claim.claim_id)
    pkg_state.admitted_claim_ids.add(claim.claim_id)
    cs.admitted = True
    cs.settled = True
    cs.inflight_token_held = False
    if ctx.settings.judge and ctx.settings.judge.enabled:
        cs.unselected_judging = {"selected": False, "reason": "no_disagreement"}
    result.claims.append(claim)
    result.gaps.extend(cs.norm_gaps.values())
    result.gaps.extend(cs.red_relation_gaps)
    result.triage.append({"claim_id": claim.claim_id, "decision": "admitted", "reason": None, "support": cs.support})
    for rel_id, rel in cs.red_relations.items():
        cs.all_relations[rel_id] = rel
        result.relations.append(rel)
    cs.all_warrants.update(cs.red_warrants)
    result.warrants.update(cs.red_warrants)
    return None


def _synthesize_sca_tier_claims_under_lock(
    pkg_state: _StreamingPackageState,
) -> list[tuple[str, int, dict[str, Any]]]:
    to_dispatch: list[tuple[str, int, dict[str, Any]]] = []
    for cs, group_tier, lead_ids in _build_sca_tier_claims_under_lock(pkg_state):
        _register_sca_claim_under_lock(pkg_state, cs, lead_ids)
        dispatched = _admit_sca_claim_under_lock(pkg_state, cs, group_tier)
        if dispatched is not None:
            to_dispatch.append(dispatched)
    return to_dispatch


def _ingest_completed_red_cell(
    coord: _StreamingCoordinator,
    pkg_state: _StreamingPackageState,
    red_idx: int,
    cell: _Cell,
    handle: PipelineHandle,
) -> None:
    """Record one completed pass-0 Red cell and stream eligible claims immediately."""
    work = pkg_state.work
    succeeded = (
        cell.record is not None
        and cell.record.status is CellStatus.SUCCEEDED
        and cell.outcome is not None
        and cell.outcome.result is not None
    )
    extracted = _extract_red_cell_outputs(pkg_state, cell, round_index=0) if succeeded else None

    to_dispatch: list[tuple[str, int, dict[str, Any]]] = []
    with pkg_state.lock:
        if pkg_state.failed_early:
            return
        _record(pkg_state.result, cell)
        if work.lane is Lane.HUNT:
            pkg_state.result.coverage.append(_coverage_row(work, cell))
        pkg_state.red_cells_finished += 1
        all_done = pkg_state.red_cells_finished >= pkg_state.red_cells_total

        if extracted is not None:
            result = pkg_state.result
            result.lead_entries.extend(extracted["lead_entries"])
            result.gaps.extend(extracted["named_gaps"])
            result.chain_seeds.extend(extracted["chain_seeds"])
            for rej_gap, triage_row, audit_row in extracted["rejected_rows"]:
                result.gaps.append(rej_gap)
                result.triage.append(triage_row)
                result.audit_proposals.append(audit_row)

            for item in extracted["parsed_proposals"]:
                raw_claim: Claim = item["claim"]
                sem_key = _semantic_defect_key(pkg_state.ctx, raw_claim)
                if item["poc_entry"] is not None:
                    result.poc_basis.append(item["poc_entry"])

                cs = pkg_state.claims_by_id.get(raw_claim.claim_id) or pkg_state.semantic_claims.get(sem_key)
                primary_red = pkg_state.reds[0] if pkg_state.reds else cell
                raw_routed = pkg_state.routing.get("persona")
                if work.lane is Lane.HUNT and raw_routed == _CRYPTO_PERSONA and primary_red.spec.persona != _CRYPTO_PERSONA:
                    routed_persona = str(primary_red.spec.persona)
                else:
                    routed_persona = str(raw_routed or cell.spec.persona)

                rebound_relations = item["relations"]
                rebound_warrants = item["warrants"]
                rebound_rel_gaps = item["relation_gaps"]
                rebound_requests = item["requests"]
                rebound_norm_gaps = list(item["norm_gaps"])

                if cs is None:
                    claim_id = raw_claim.claim_id
                    cs = _StreamingClaimState(
                        claim=raw_claim,
                        persona=routed_persona,
                        origin_red_cell=primary_red,
                        unresolvable_gap=item["unresolvable_gap"],
                    )
                    cs.entities_by_bounce[0] = pkg_state.initial_work.entities
                    cs.extra_widened_by_bounce[0] = ()
                    pkg_state.claims_by_id[claim_id] = cs
                    pkg_state.semantic_claims[sem_key] = cs
                else:
                    old_claim_id = cs.claim.claim_id
                    preference, current = _claim_preference_key(raw_claim), _claim_preference_key(cs.claim)
                    # Equal claims: the hunter that comes first in the plan decides, not the one that answered first.
                    comes_first = raw_claim.claim_id != old_claim_id and red_idx < min(
                        (row[0] for row in cs.pass0_red_raw if row[2].claim_id == old_claim_id), default=red_idx)
                    can_upgrade = (
                        not cs.admitted
                        and not cs.rejected
                        and (preference > current or (preference == current and comes_first))
                    )
                    merged_origins = tuple(sorted({*cs.claim.origin_cell_ids, *raw_claim.origin_cell_ids}))
                    merged_pre = (
                        merge_preconditions(cs.claim, raw_claim)
                        if cs.claim.preconditions != raw_claim.preconditions
                        else (raw_claim.preconditions if can_upgrade else cs.claim.preconditions)
                    )
                    all_raw = sorted(
                        [
                            *cs.pass0_red_raw,
                            (
                                red_idx, cell, raw_claim, tuple(item["norm_gaps"]),
                                item["proposal"], item["red"], item["seen"], list(item["unresolved"]),
                            ),
                        ],
                        key=lambda row: row[0],
                    )
                    cs.origin_red_cell = primary_red
                    cs.persona = routed_persona
                    if can_upgrade:
                        claim_id = raw_claim.claim_id
                        same_cwe_stmts = [row[4]["statement"] for row in all_raw if row[2].claim_id == claim_id]
                        cs.claim = replace(
                            raw_claim,
                            statement=" ".join(str(same_cwe_stmts[0]).split()) if same_cwe_stmts else raw_claim.statement,
                            preconditions=merged_pre,
                            origin_cell_ids=merged_origins,
                        )
                        if old_claim_id != claim_id:
                            pkg_state.claims_by_id.pop(old_claim_id, None)
                            pkg_state.claims_by_id[claim_id] = cs
                            pkg_state.buffered_claim_ids.discard(old_claim_id)
                            if old_claim_id in pkg_state.proposed_claim_ids:
                                pkg_state.proposed_claim_ids.discard(old_claim_id)
                                pkg_state.proposed_claim_ids.add(claim_id)
                                for idx_c, existing in enumerate(result.claims):
                                    if existing.claim_id == old_claim_id:
                                        result.claims[idx_c] = cs.claim
                                        break
                            _remap_claim_references(result, old_claim_id, claim_id)
                        pkg_state.semantic_claims[sem_key] = cs
                        merged_unres = sorted({u for row in all_raw for u in row[7]})
                        cs.unresolvable_gap = (
                            make_gap(GapClass.EVIDENCE_GAP, claim_id, f"gate:unresolvable_citation ({len(merged_unres)} identities)")
                            if merged_unres else None
                        )
                        cs.norm_gaps.clear()
                        cs.red_relations.clear()
                        cs.red_warrants.clear()
                        cs.red_relation_gaps.clear()
                        cs.red_requests.clear()
                        for _pi, p_cell, _pc, p_ng, p_prop, p_red, p_seen, _pu in cs.pass0_red_raw:
                            for ng in _retarget_norm_gaps(p_ng, claim_id):
                                cs.norm_gaps.setdefault(ng.gap_id, ng)
                            p_war: dict[str, PredicateWarrant] = {}
                            p_rels, p_rg = _red_relations(
                                pkg_state.ctx, p_cell, claim_id, p_red, p_prop, p_seen,
                                claim=cs.claim, scope=pkg_state.warrant_scope,
                                warrants=p_war if _warrants_enabled(pkg_state.ctx) else None,
                            )
                            for prel in p_rels:
                                cs.red_relations[prel.relation_id] = prel
                            cs.red_warrants.update(p_war)
                            cs.red_relation_gaps.extend(p_rg)
                            cs.red_requests.extend(
                                _requests(p_cell, claim_id, red_discovery.proposal_requests(p_red, p_prop["local_id"]))
                            )
                        rebound_norm_gaps = _retarget_norm_gaps(item["norm_gaps"], claim_id)
                    else:
                        claim_id = cs.claim.claim_id
                        _remap_claim_references(result, raw_claim.claim_id, claim_id)
                        same_cwe_stmts = [row[4]["statement"] for row in all_raw if row[2].claim_id == claim_id]
                        cs.claim = replace(
                            cs.claim,
                            statement=" ".join(str(same_cwe_stmts[0]).split()) if same_cwe_stmts else cs.claim.statement,
                            preconditions=merged_pre,
                            origin_cell_ids=merged_origins,
                        )
                        if cs.unresolvable_gap is None and item["unresolvable_gap"] is not None:
                            cs.unresolvable_gap = make_gap(GapClass.EVIDENCE_GAP, claim_id, item["unresolvable_gap"].reason)
                        if raw_claim.claim_id != claim_id:
                            rebound_norm_gaps = _retarget_norm_gaps(item["norm_gaps"], claim_id)
                            rebound_warrants = {}
                            rebound_relations, rebound_rel_gaps = _red_relations(
                                pkg_state.ctx, cell, claim_id, item["red"], item["proposal"], item["seen"],
                                claim=cs.claim, scope=pkg_state.warrant_scope,
                                warrants=rebound_warrants if _warrants_enabled(pkg_state.ctx) else None,
                            )
                            rebound_requests = _requests(
                                cell, claim_id, red_discovery.proposal_requests(item["red"], item["proposal"]["local_id"]),
                            )

                cs.pass0_red_entries.append((red_idx, cell))
                cs.pass0_red_items.append((red_idx, cell, item["proposal"], item["red"], item["seen"]))
                cs.pass0_red_raw.append((
                    red_idx, cell, raw_claim, tuple(item["norm_gaps"]),
                    item["proposal"], item["red"], item["seen"], list(item["unresolved"]),
                ))
                for gap in rebound_norm_gaps:
                    cs.norm_gaps.setdefault(gap.gap_id, gap)
                for rel in rebound_relations:
                    cs.red_relations[rel.relation_id] = rel
                cs.red_warrants.update(rebound_warrants)
                cs.red_relation_gaps.extend(rebound_rel_gaps)
                cs.red_requests.extend(rebound_requests)
                for narr in item["narratives"]:
                    cs.round_narratives.append((0, narr))
                cs.support = _recompute_claim_support(cs.red_relations)

                if cs.admitted:
                    for idx_c, existing in enumerate(result.claims):
                        if existing.claim_id == claim_id:
                            result.claims[idx_c] = cs.claim
                            break
                    for rel in rebound_relations:
                        cs.all_relations[rel.relation_id] = rel
                        result.relations.append(rel)
                    cs.all_warrants.update(rebound_warrants)
                    result.warrants.update(rebound_warrants)
                    result.gaps.extend(rebound_norm_gaps)
                    result.gaps.extend(rebound_rel_gaps)
                    for req in rebound_requests:
                        cs.all_requests[req["request_id"]] = req
                        result.requests.append(req)
                    for row in result.triage:
                        if row.get("claim_id") == claim_id and row.get("decision") == "admitted":
                            row["support"] = cs.support
                    result.audit_proposals.append({
                        "package_id": work.package_id,
                        "cell_id": cell.cell_id,
                        "round": 0,
                        "proposal_ref": item["proposal"]["local_id"],
                        "claim_id": claim_id,
                        "decision": "admitted",
                        "reason": None,
                        "receipt_sha256": cell.record.receipt_sha256 if cell.record else None,
                    })
                    continue

                if cs.rejected:
                    for idx_c, existing in enumerate(result.claims):
                        if existing.claim_id == claim_id:
                            result.claims[idx_c] = cs.claim
                            break
                    for req in rebound_requests:
                        cs.all_requests[req["request_id"]] = req
                        result.requests.append(req)
                    result.audit_proposals.append({
                        "package_id": work.package_id,
                        "cell_id": cell.cell_id,
                        "round": 0,
                        "proposal_ref": item["proposal"]["local_id"],
                        "claim_id": claim_id,
                        "decision": "rejected",
                        "reason": "unresolvable_citation",
                        "receipt_sha256": cell.record.receipt_sha256 if cell.record else None,
                    })
                    continue

                if item["unresolved"] or cs.unresolvable_gap is not None:
                    if claim_id not in pkg_state.proposed_claim_ids:
                        pkg_state.proposed_claim_ids.add(claim_id)
                        result.claims.append(cs.claim)
                    cs.rejected = True
                    pkg_state.buffered_claim_ids.discard(claim_id)
                    result.gaps.extend(cs.norm_gaps.values())
                    result.gaps.extend(cs.red_relation_gaps)
                    if cs.unresolvable_gap is not None:
                        result.gaps.append(cs.unresolvable_gap)
                    result.triage.append({
                        "claim_id": claim_id,
                        "decision": "rejected",
                        "reason": "unresolvable_citation",
                        "support": cs.support,
                    })
                    for req in cs.red_requests:
                        cs.all_requests[req["request_id"]] = req
                        result.requests.append(req)
                    result.withdrawn_claims.setdefault(claim_id, BudgetDisposition.WITHIN_BUDGET)
                    for _ridx, c_cell, prop, _rdoc, _seen in cs.pass0_red_items:
                        result.audit_proposals.append({
                            "package_id": work.package_id,
                            "cell_id": c_cell.cell_id,
                            "round": 0,
                            "proposal_ref": prop["local_id"],
                            "claim_id": claim_id,
                            "decision": "rejected",
                            "reason": "unresolvable_citation",
                            "receipt_sha256": c_cell.record.receipt_sha256 if c_cell.record else None,
                        })
                    continue

                # Claims after the first batch wait until every red cell is in, then follow in support order.
                can_admit_immediately = (
                    pkg_state.ctx.issue_gate is None
                    and len(pkg_state.admitted_claim_ids) < pkg_state.claim_batch
                    and (pkg_state.red_cells_total == 1 or cs.support >= 1)
                    and (all_done or not _cwe_can_be_outranked(cs.claim.weakness_cwe))
                )
                if can_admit_immediately:
                    to_dispatch.append(_admit_claim_under_lock(pkg_state, cs, round_index=0))
                else:
                    pkg_state.buffered_claim_ids.add(claim_id)

        # With a gate, ``_gate_package_claims`` does both once the package's discovery ended.
        ungated = pkg_state.ctx.issue_gate is None
        if ungated and all_done and pkg_state.buffered_claim_ids:
            to_dispatch.extend(_flush_buffered_candidates_under_lock(pkg_state))
        if ungated and all_done and not pkg_state.admitted_claim_ids and not pkg_state.proposed_claim_ids:
            to_dispatch.extend(_synthesize_sca_tier_claims_under_lock(pkg_state))

    _dispatch_admitted_claims(coord, pkg_state, handle, to_dispatch)


def _dispatch_admitted_claims(
    coord: _StreamingCoordinator,
    pkg_state: _StreamingPackageState,
    handle: PipelineHandle,
    to_dispatch: Sequence[tuple[str, int, dict[str, Any]]],
) -> None:
    for claim_id, b_idx, spool_doc in to_dispatch:
        coord.inc_inflight_claim()
        handle.record_transition(
            "claim_admitted",
            claim_id,
            package_id=pkg_state.work.package_id,
            bounce_index=b_idx,
        )
        handle.submit_verify_refute(
            (pkg_state, claim_id, b_idx),
            bounce_index=b_idx,
            batch=pkg_state.claims_by_id[claim_id].batch,
            spool_payload=spool_doc if coord.spool is not None else None,
        )


def _account_unvetted_claim_under_lock(
    pkg_state: _StreamingPackageState,
    cs: _StreamingClaimState,
    decision: str,
    reason: str,
) -> None:
    """Record the proposals of a claim that isn't vetted; the claim itself is not part of the ledger."""
    result = pkg_state.result
    recorded = {(row["cell_id"], row["proposal_ref"]) for row in result.audit_proposals}
    for _index, cell, proposal, _red, _seen in cs.pass0_red_items:
        key = (cell.cell_id, proposal["local_id"])
        if key not in recorded:
            recorded.add(key)
            result.audit_proposals.append({
                "package_id": pkg_state.work.package_id,
                "cell_id": cell.cell_id,
                "round": 0,
                "proposal_ref": proposal["local_id"],
                "claim_id": None,
                "decision": decision,
                "reason": f"{reason}: {cs.claim.claim_id}",
                "receipt_sha256": cell.record.receipt_sha256 if cell.record else None,
            })


def _set_claim_aside_under_lock(pkg_state: _StreamingPackageState, cs: _StreamingClaimState, outcome: str) -> None:
    claim_id, result = cs.claim.claim_id, pkg_state.result
    pkg_state.buffered_claim_ids.discard(claim_id)
    pkg_state.proposed_claim_ids.add(claim_id)
    cs.set_aside = cs.settled = True
    result.triage.append({"claim_id": claim_id, "decision": "set_aside", "reason": outcome, "support": cs.support})
    result.poc_basis = [entry for entry in result.poc_basis if entry["claim_id"] != claim_id]
    _account_unvetted_claim_under_lock(pkg_state, cs, "set_aside", outcome)


def _account_claims_of_failed_package(
    pkg_state: _StreamingPackageState,
    dependency_claims: Sequence[tuple[_StreamingClaimState, str, list[str]]] = (),
) -> None:
    with pkg_state.lock:
        for claim_id in sorted(pkg_state.buffered_claim_ids):
            _account_unvetted_claim_under_lock(pkg_state, pkg_state.claims_by_id[claim_id], "rejected", "team_failed")
        pkg_state.buffered_claim_ids.clear()
        for cs, _tier, lead_ids in dependency_claims:  # Their leads made a claim, so they don't end as "no_proposal".
            if cs.set_aside or cs.admitted:
                continue
            _register_sca_claim_under_lock(pkg_state, cs, lead_ids)
            pkg_state.result.triage.append({
                "claim_id": cs.claim.claim_id, "decision": "rejected", "reason": "team_failed", "support": cs.support})


def _gate_package_claims(
    coord: _StreamingCoordinator,
    pkg_state: _StreamingPackageState,
    handle: PipelineHandle,
) -> None:
    """Rate the package's claims and check them for reachability; only those that go on are vetted.

    Runs after the package's discovery, without a team, an analysis slot or a lock.
    """
    ctx = pkg_state.ctx
    if ctx.issue_gate is None:
        return
    if _package_stopped(pkg_state):
        _account_claims_of_failed_package(pkg_state)
        return
    built: list[tuple[_StreamingClaimState, str, list[str]]] = []
    try:
        with pkg_state.lock:
            waiting = [pkg_state.claims_by_id[claim_id] for claim_id in sorted(pkg_state.buffered_claim_ids)]
            candidates = [(cs.claim, [(proposal, red) for _cell, proposal, red, _seen in cs.canonical_red_items_up_to(0)])
                          for cs in waiting]
            built = [] if waiting else _build_sca_tier_claims_under_lock(pkg_state)
        candidates += [(cs.claim, []) for cs, _tier, _leads in built]
        if not candidates:
            return
        records = gate_claims(ctx.issue_gate, ctx, pkg_state.work, candidates,
                              leads={cs.claim.claim_id: lead_ids for cs, _tier, lead_ids in built},
                              stop=lambda: _is_aborted(ctx))
        if _package_stopped(pkg_state):
            _account_claims_of_failed_package(pkg_state, built)
            return
        with pkg_state.lock:
            for cs in waiting:
                record = records[cs.claim.claim_id]
                cs.reachability = record.reachability
                if not record.goes_on:
                    _set_claim_aside_under_lock(pkg_state, cs, record.outcome.value)
            to_dispatch = _flush_buffered_candidates_under_lock(pkg_state)
            for cs, tier, lead_ids in built:
                _register_sca_claim_under_lock(pkg_state, cs, lead_ids)
                record = records[cs.claim.claim_id]
                cs.reachability = record.reachability
                if not record.goes_on:
                    _set_claim_aside_under_lock(pkg_state, cs, record.outcome.value)
                elif (dispatched := _admit_sca_claim_under_lock(pkg_state, cs, tier)) is not None:
                    to_dispatch.append(dispatched)
        _dispatch_admitted_claims(coord, pkg_state, handle, to_dispatch)
    except (IntegrityError, VettingStoppedError):
        _mark_aborted(ctx)
        raise
    except Exception as exc:  # noqa: BLE001
        _record_streaming_team_failure(pkg_state, exc)
        _account_claims_of_failed_package(pkg_state, built)
    finally:
        _close_thread_retrieval_pools(ctx)


def _on_streaming_discovery(
    coord: _StreamingCoordinator,
    pkg_state: _StreamingPackageState,
    handle: PipelineHandle,
) -> None:
    if _discover_package(coord, pkg_state, handle):
        if handle.has_gate and pkg_state.ctx.issue_gate is not None:
            handle.submit_gate(pkg_state)
        else:
            _on_streaming_gate(coord, pkg_state, handle)


def _on_streaming_gate(
    coord: _StreamingCoordinator,
    pkg_state: _StreamingPackageState,
    handle: PipelineHandle,
) -> None:
    _gate_package_claims(coord, pkg_state, handle)
    with pkg_state.lock:
        pkg_state.discovery_finished = True
    _note_package_settled(coord, pkg_state)
    _release_settled_package(pkg_state)


def _discover_package(
    coord: _StreamingCoordinator,
    pkg_state: _StreamingPackageState,
    handle: PipelineHandle,
) -> bool:
    """Run one package's discovery; ``False`` when it went back to the queue to make room."""
    try:
        if _fast_resolve_unlaunched_package(pkg_state):
            return True
    except IntegrityError:
        _mark_aborted(pkg_state.ctx)
        raise
    except Exception as exc:
        _record_streaming_team_failure(pkg_state, exc)
        return True
    if coord.wait_if_near_ceiling_or_yield(pkg_state, handle):
        return False
    if not coord.acquire_discovery_slot_or_yield(pkg_state, handle):
        return False
    try:
        if coord.wait_if_near_ceiling_or_yield(pkg_state, handle):
            return False
        if _fast_resolve_unlaunched_package(pkg_state):
            return True
        ctx = pkg_state.ctx
        work = pkg_state.work
        _mark_package_attempted(ctx, work.package_id)
        routing = route(ctx, work)
        reds = _red_cells(ctx, work, routing)
        admitted = ctx.budget.reserve(work.lane)
        unadmitted_gap: Gap | None = None
        if not admitted:
            ctx = _without_new_calls(ctx)
            pkg_state.ctx = ctx
            unadmitted_gap = make_gap(
                GapClass.BUDGET_GAP,
                work.package_id,
                f"new team work not admitted: job budget exhausted ({ctx.budget.snapshot().exhausted})",
            )
        with pkg_state.lock:
            if unadmitted_gap is not None:
                pkg_state.result.gaps.append(unadmitted_gap)
            pkg_state.routing = routing
            pkg_state.result.routing = {k: v for k, v in routing.items() if k != "gaps"}
            pkg_state.result.gaps.extend(routing["gaps"])
            pkg_state.reds = list(reds)
            pkg_state.red_cells_total = len(reds)

        with ctx.semaphore.acquire(work.lane):
            if _is_aborted(ctx):
                temp_res = TeamResult(work.package_id, work.lane, work.unit_key)
                _skip(temp_res, work, reds, "lane aborted after contract failure", GapClass.BUDGET_GAP)
                with pkg_state.lock:
                    pkg_state.result.gaps.extend(temp_res.gaps)
                    pkg_state.result.cells.extend(temp_res.cells)
                    pkg_state.result.capabilities.extend(temp_res.capabilities)
                    pkg_state.result.coverage.extend(temp_res.coverage)
                    for ck, cv in temp_res.counts.items():
                        pkg_state.result.counts[ck] += cv
                return True
            with pkg_state.lock:
                pkg_state.result.launched = admitted
                pkg_state.entered_team_body = True
            handle.record_transition(
                "discovery_started",
                work.package_id,
                package_id=work.package_id,
                bounce_index=0,
            )
            if reds:
                with _borrow_or_create_pool(
                    ctx._red_pool,
                    max_workers=max(1, ctx.settings.teams.red_per_team),
                    thread_name_prefix="red",
                ) as pool:
                    future_map = {
                        pool.submit(
                            _run,
                            ctx,
                            cell,
                            _validator(ctx, cell.spec.role, invocation=cell.invocation),
                        ): (idx, cell)
                        for idx, cell in enumerate(reds)
                    }
                    for done in as_completed(future_map):
                        idx, cell = future_map[done]
                        if done.exception() is not None:
                            _mark_aborted(ctx)
                            for pending in future_map:
                                pending.cancel()
                            done.result()
                        handle.record_transition(
                            "red_cell_completed",
                            cell.cell_id,
                            package_id=work.package_id,
                            bounce_index=0,
                            detail=cell.spec.task,
                        )
                        _ingest_completed_red_cell(coord, pkg_state, idx, cell, handle)

        if work.lane is Lane.HUNT:
            with pkg_state.lock:
                for persona in routing.get("missing_personas", ()):
                    pkg_state.result.coverage.append({
                        "unit_key": work.unit_key,
                        "package_id": work.package_id,
                        "round": 0,
                        "strategy": None,
                        "persona": persona,
                        "status": "gap",
                        "cell_id": None,
                        "reason": "expected_specialist_not_scheduled",
                    })
                for item in routing.get("strategy_gaps", ()):
                    pkg_state.result.coverage.append({
                        "unit_key": work.unit_key,
                        "package_id": work.package_id,
                        "round": 0,
                        "strategy": item["strategy"],
                        "persona": None,
                        "status": "gap",
                        "cell_id": None,
                        "reason": item["reason"],
                    })
        handle.record_transition(
            "discovery_semaphore_released",
            work.package_id,
            package_id=work.package_id,
            bounce_index=0,
        )
    except TeamUnavailable:
        with pkg_state.lock:
            reds_snap = list(pkg_state.reds)
        temp_res = TeamResult(pkg_state.work.package_id, pkg_state.work.lane, pkg_state.work.unit_key)
        _skip(
            temp_res,
            pkg_state.work,
            reds_snap,
            "no review team became free within the wait bound",
            GapClass.WORKER_GAP,
        )
        with pkg_state.lock:
            pkg_state.result.gaps.extend(temp_res.gaps)
            pkg_state.result.cells.extend(temp_res.cells)
            pkg_state.result.capabilities.extend(temp_res.capabilities)
            pkg_state.result.coverage.extend(temp_res.coverage)
            for ck, cv in temp_res.counts.items():
                pkg_state.result.counts[ck] += cv
    except IntegrityError:
        _mark_aborted(pkg_state.ctx)
        raise
    except Exception as exc:
        _record_streaming_team_failure(pkg_state, exc)
    finally:
        try:
            _close_thread_retrieval_pools(pkg_state.ctx)
        finally:
            coord.release_analysis_slot()
    return True


def _claim_view_for_bounce(
    ctx: ReviewContext,
    pkg_state: _StreamingPackageState,
    claim: Claim,
    *,
    bounce_index: int,
    widened_extra: tuple[str, ...],
) -> tuple[PackageView, dict[str, str]]:
    blind = bool(pkg_state.work.lane is Lane.HUNT and ctx.settings.lanes.hunt_scanner_blind)
    extra_affected = (
        tuple(e for e in claim.affected_entities if not str(e).startswith(TOOL_OBSERVATION_PREFIX))
        if blind
        else claim.affected_entities
    )
    base_view = ctx.package_view(pkg_state.initial_work)
    if bounce_index == 0 or not widened_extra:
        return base_view.with_extra(extra_affected)
    clean_widened = tuple(
        e for e in widened_extra if not (blind and str(e).startswith(TOOL_OBSERVATION_PREFIX))
    )
    combined_refs = tuple(dict.fromkeys([*clean_widened, *extra_affected]))
    widened_view, added = base_view.with_extra(combined_refs)
    scope_additions = [
        {"label": added[eid], "ref": eid, "name": ctx.entity_name(eid)}
        for eid in clean_widened
    ]
    if scope_additions:
        widened_view = replace(
            widened_view,
            document={**widened_view.document, "scope_additions": scope_additions},
        )
    return widened_view, added


def _provisional_verifier_evidence(
    ctx: ReviewContext, verifier: _Cell, markers_sha256: str
) -> tuple[bytes | None, dict[str, Any] | None]:
    if requests := tuple(verifier.requests):
        if any(not item for item in requests):
            return None, None
        return b"\n".join(requests), None
    if verifier.record is None:
        return None, None
    sidecar = ctx.receipts_root / verifier.cell_id / f"{VERIFIER_REQUEST_CHECK_NAME}-{verifier.record.attempts}.json"
    try:
        check = json.loads(sidecar.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, None
    if is_valid_verifier_request_check(
        check,
        cell_id=verifier.cell_id,
        attempt=verifier.record.attempts,
        markers_sha256=markers_sha256,
    ):
        return None, dict(check)
    return None, None


def _on_streaming_verify_refute(
    coord: _StreamingCoordinator,
    payload: tuple[_StreamingPackageState, str, int],
    handle: PipelineHandle,
) -> None:
    try:
        with coord.judging_slot():
            _on_streaming_verify_refute_inner(coord, payload, handle)
    finally:
        _close_thread_retrieval_pools(coord.ctx)


def _on_streaming_verify_refute_inner(
    coord: _StreamingCoordinator,
    payload: tuple[_StreamingPackageState, str, int],
    handle: PipelineHandle,
) -> None:
    pkg_state, claim_id, bounce_index = payload
    ctx = pkg_state.ctx
    try:
        if _package_stopped(pkg_state):
            _settle_streaming_claim(
                coord, pkg_state, claim_id, handle, bounce_index=bounce_index, stop_reason="aborted"
            )
            return
        with pkg_state.lock:
            cs = pkg_state.claims_by_id[claim_id]
            claim = cs.claim
            persona = cs.persona
            routing = dict(pkg_state.routing)
            claim_ents = cs.entities_by_bounce.get(bounce_index, pkg_state.initial_work.entities)
            cur_work = replace(pkg_state.initial_work, round_index=bounce_index, entities=claim_ents)
            widened_extra = cs.extra_widened_by_bounce.get(bounce_index, ())
            origin_red_actors = tuple(_actor(c) for c in cs.canonical_red_cells_up_to(bounce_index))

        teams_cfg = ctx.settings.teams
        claim_view, added = _claim_view_for_bounce(
            ctx, pkg_state, claim, bounce_index=bounce_index, widened_extra=widened_extra
        )
        document = _routed(claim_view, routing, persona)
        blue_input = {
            "claim": _claim_view(claim, statement=True, labels=added, names=ctx.entity_name),
            "package": document,
        }
        # Strict R6 invariant: blind verifier receives ONLY claim identity fields (no statement) + package view.
        verifier_input = {
            "claim": _claim_view(claim, statement=False, labels=added, names=ctx.entity_name),
            "package": document,
        }
        blues: tuple[_Cell, ...] = ()
        if teams_cfg.blue_per_team > 0:
            blues = (
                _cell(
                    ctx,
                    cur_work,
                    routing,
                    role=Role.BLUE_TEAM_REFUTER,
                    persona=persona,
                    task=BlueTask.CONTROL.value,
                    kind="blue",
                    claim=claim,
                    view=claim_view,
                    task_input={**blue_input, "task": BlueTask.CONTROL.value},
                ),
                _cell(
                    ctx,
                    cur_work,
                    routing,
                    role=Role.BLUE_TEAM_REFUTER,
                    persona=persona,
                    task=BlueTask.REACHABILITY.value,
                    kind="blue",
                    claim=claim,
                    view=claim_view,
                    task_input={**blue_input, "task": BlueTask.REACHABILITY.value},
                ),
            )
        with pkg_state.lock:
            before = cs.verifier_sources.get(bounce_index - 1)
            asked = [cell for bounce, _blues, cell, _found, _independent in cs.verifier_runs
                     if bounce == bounce_index - 1]
            reachability = cs.reachability
        source = _verifier_source(ctx, cur_work, claim, claim_view, reachability=reachability, before=before, asked=asked)
        with pkg_state.lock:
            cs.verifier_sources[bounce_index] = source
        verifiers = _verifier_cells(
            ctx,
            cur_work,
            routing,
            persona=persona,
            claim=claim,
            **source.request(claim_view, verifier_input),
            origin_red_actors=origin_red_actors,
        )

        workers = _review_workers(ctx)
        with _borrow_or_create_pool(
            ctx._review_pool,
            max_workers=workers,
            thread_name_prefix="review",
        ) as pool:
            futures = []
            for blue in blues:
                futures.append(
                    pool.submit(
                        _run,
                        ctx,
                        blue,
                        _validator(ctx, Role.BLUE_TEAM_REFUTER, claim_id=claim_id, task=blue.spec.task),
                    )
                )
            for verifier in verifiers:
                futures.append(
                    pool.submit(
                        _run,
                        ctx,
                        verifier,
                        _validator(ctx, Role.INDEPENDENT_VERIFIER, claim_id=claim_id),
                        capture=True,
                        request_check=VERIFIER_REQUEST_CHECK_NAME,
                    )
                )
            _await_ordered(futures, ctx=ctx)

        blue_found_all: list[EvidenceRelation] = []
        blue_failed_all: list[Gap] = []
        blue_warrants: dict[str, PredicateWarrant] = {}
        blue_reqs: list[dict[str, Any]] = []
        blue_narrs: list[str] = []
        for blue in blues:
            if blue.record is not None and blue.record.status is CellStatus.SUCCEEDED and blue.outcome and blue.outcome.result is not None:
                b_found, b_failed = _relations(
                    ctx,
                    blue,
                    claim_id,
                    blue.outcome.result.get("proposed_relations", ()),
                    _seen(blue),
                    claim=claim,
                    scope=pkg_state.warrant_scope,
                    warrants=blue_warrants if _warrants_enabled(ctx) else None,
                )
                blue_found_all.extend(b_found)
                blue_failed_all.extend(b_failed)
                blue_reqs.extend(_requests(blue, claim_id, blue.outcome.result.get("evidence_requests", ())))
                blue_narrs.extend(_narratives(blue.outcome.result))

        with pkg_state.lock:
            cs = pkg_state.claims_by_id[claim_id]
            reds_snapshot = cs.canonical_red_cells_up_to(bounce_index)
            prior_blues_snapshot = cs.blue_cells_up_to(bounce_index)
            prior_vers_snapshot = cs.prior_verifiers_before(bounce_index)
            narrs_snapshot = [*cs.narratives_up_to(bounce_index), *blue_narrs]
        all_blues_now = [*prior_blues_snapshot, *(b for b in blues if b not in prior_blues_snapshot)]
        checked = [
            _check_streaming_verifier(
                pkg_state, claim, verifier, bounce_index=bounce_index, narratives=narrs_snapshot,
                others=(*reds_snapshot, *all_blues_now, *prior_vers_snapshot,
                        *(other for other in verifiers if other is not verifier)),
            )
            for verifier in verifiers
        ]

        with pkg_state.lock:
            result = pkg_state.result
            for cell in (*blues, *verifiers):
                _record(result, cell)
            cs = pkg_state.claims_by_id[claim_id]
            cs.blue_runs.append((bounce_index, blues))
            for narr in blue_narrs:
                cs.round_narratives.append((bounce_index, narr))
            for rel in (*blue_found_all, *(rel for check in checked for rel in check.found)):
                cs.all_relations[rel.relation_id] = rel
                result.relations.append(rel)
            for warrants in (blue_warrants, *(check.warrants for check in checked)):
                cs.all_warrants.update(warrants)
                result.warrants.update(warrants)
            result.gaps.extend(blue_failed_all)
            for check in checked:
                result.gaps.extend(check.failed)
            for req in (*blue_reqs, *(req for check in checked for req in check.requests)):
                cs.all_requests[req["request_id"]] = req
                result.requests.append(req)
            for check in checked:
                if check.blind:
                    cs.blind_verifier_cell_ids.add(check.cell.cell_id)
                cs.verifier_runs.append((bounce_index, blues, check.cell, check.found, check.independent))

        handle.record_transition(
            "verify_refute_completed",
            claim_id,
            package_id=pkg_state.work.package_id,
            bounce_index=bounce_index,
        )
        handle.submit_judge_settle(
            (pkg_state, claim_id, bounce_index),
            bounce_index=bounce_index,
            spool_payload={
                "kind": "judge_settle",
                "package_id": pkg_state.work.package_id,
                "claim_id": claim_id,
                "bounce_index": bounce_index,
            } if coord.spool is not None else None,
        )
    except IntegrityError:
        _mark_aborted(ctx)
        raise
    except Exception as exc:
        _record_streaming_team_failure(pkg_state, exc)
        _settle_streaming_claim(
            coord, pkg_state, claim_id, handle, bounce_index=bounce_index, stop_reason="team_failure"
        )


@dataclass
class _CheckedVerifier:
    """One verifier's evidence for a claim, and whether it was given blind and independently (provisional)."""

    cell: _Cell
    found: list[EvidenceRelation] = field(default_factory=list)
    failed: list[Gap] = field(default_factory=list)
    warrants: dict[str, PredicateWarrant] = field(default_factory=dict)
    requests: list[dict[str, Any]] = field(default_factory=list)
    independent: bool = False
    blind: bool = False


def _check_streaming_verifier(pkg_state: _StreamingPackageState, claim: Claim, verifier: _Cell, *,
                              bounce_index: int, narratives: Sequence[str],
                              others: Sequence[_Cell]) -> _CheckedVerifier:
    ctx = pkg_state.ctx
    checked = _CheckedVerifier(verifier)
    if (
        verifier.record is None
        or verifier.record.status is not CellStatus.SUCCEEDED
        or verifier.outcome is None
        or verifier.outcome.result is None
    ):
        return checked
    checked.found, checked.failed = _relations(
        ctx,
        verifier,
        claim.claim_id,
        verifier.outcome.result.get("proposed_relations", ()),
        _seen(verifier),
        claim=claim,
        scope=pkg_state.warrant_scope,
        warrants=checked.warrants if _warrants_enabled(ctx) else None,
    )
    checked.requests = _requests(verifier, claim.claim_id, verifier.outcome.result.get("evidence_requests", ()))
    actors = [_actor(cell) for cell in others]
    markers = [*narratives, *(actor.actor_id for actor in actors)]
    req_bytes, prov_check = _provisional_verifier_evidence(ctx, verifier, sha256_hex(sorted(set(markers))))
    checked.independent, prov_gaps = verify_independence(
        _actor(verifier),
        actors,
        req_bytes,
        markers,
        checked.found,
        required_predicates_for(claim),
        {verifier.record.receipt_sha256} if verifier.record.receipt_sha256 else set(),
        claim_id=claim.claim_id,
        round=bounce_index,
        replayed_request_check=prov_check,
    )
    checked.blind = not any(gap.reason in BLINDNESS_FAILURE_REASONS for gap in prov_gaps)
    return checked


def _provisional_judge_blind(plan: _JudgePlan) -> bool:
    cell = plan.cell
    if requests := tuple(cell.requests):
        if any(not req for req in requests):
            return False
        joined = b"\n".join(requests)
        return not any(marker.encode("utf-8") in joined for marker in plan.markers)
    if cell.record is None or cell.outcome is None or not cell.outcome.receipt_paths:
        return False
    digest = sha256_hex(list(plan.markers))
    sidecar = Path(cell.outcome.receipt_paths[-1]).with_name(f"{JUDGE_REQUEST_CHECK_NAME}-{cell.record.attempts}.json")
    try:
        check = json.loads(sidecar.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return (
        _is_valid_judge_request_check(
            check, cell_id=cell.cell_id, attempt=cell.record.attempts, markers_sha256=digest
        )
        and check["contains_forbidden_marker"] is False
    )


def _synthesize_missing_predicate_requests(
    claim: Claim,
    missing_predicates: Sequence[Predicate],
    existing_pending: Sequence[Mapping[str, Any]],
    *,
    current_entities: Sequence[str],
    frontier_entities: Sequence[str],
    bounce_index: int,
    origin_cell_id: str,
    max_requests: int,
) -> list[dict[str, Any]]:
    covered = {str(req.get("predicate", "")) for req in existing_pending}
    synthesized: list[dict[str, Any]] = []
    allowed_set = set(current_entities)
    preferred_anchors = [
        eid for eid in (*frontier_entities, *claim.affected_entities)
        if eid in allowed_set and not eid.startswith("asr:source_file:")
    ]
    if not preferred_anchors:
        preferred_anchors = [eid for eid in (*frontier_entities, *claim.affected_entities) if eid in allowed_set]
    if not preferred_anchors:
        return synthesized

    for pred in missing_predicates:
        if pred.value in covered:
            continue
        if len(existing_pending) + len(synthesized) >= max_requests:
            break
        anchor = preferred_anchors[0]
        req_kind = _PREDICATE_SYNTHETIC_KIND.get(pred, "source_line")
        question = f"Resolve cross-file {req_kind} evidence for {pred.value}"
        body = {
            "claim_id": claim.claim_id,
            "predicate": pred.value,
            "requested_kind": req_kind,
            "anchors": [anchor],
            "origin_cell_id": origin_cell_id,
            "round": bounce_index,
            "question": question,
        }
        req_id = make_id("evidence_request", 1, body)
        ob_id = f"obligation-{sha256_hex({'claim_id': claim.claim_id, 'predicate': pred.value, 'anchor': anchor})}"
        synthesized.append({
            **body,
            "request_id": req_id,
            "obligation_id": ob_id,
        })
    return synthesized


def _on_streaming_judge_settle(
    coord: _StreamingCoordinator,
    payload: tuple[_StreamingPackageState, str, int],
    handle: PipelineHandle,
) -> None:
    try:
        with coord.judging_slot():
            _on_streaming_judge_settle_inner(coord, payload, handle)
    finally:
        _close_thread_retrieval_pools(coord.ctx)


def _on_streaming_judge_settle_inner(
    coord: _StreamingCoordinator,
    payload: tuple[_StreamingPackageState, str, int],
    handle: PipelineHandle,
) -> None:
    pkg_state, claim_id, bounce_index = payload
    ctx = pkg_state.ctx
    try:
        if _package_stopped(pkg_state):
            _settle_streaming_claim(
                coord, pkg_state, claim_id, handle, bounce_index=bounce_index, stop_reason="aborted"
            )
            return
        with pkg_state.lock:
            cs = pkg_state.claims_by_id[claim_id]
            claim = cs.claim
            reds_snapshot = cs.canonical_red_cells_up_to(bounce_index)
            red_items_snapshot = cs.canonical_red_items_up_to(bounce_index)
            latest_blues = cs.verifier_runs[-1][1] if cs.verifier_runs else ()
            panel = (tuple(run[2] for run in cs.verifier_runs if run[0] == bounce_index)
                     if _verifier_slots(ctx) else ())
            routing = dict(pkg_state.routing)
            claim_ents = cs.entities_by_bounce.get(bounce_index, pkg_state.initial_work.entities)
            cur_work = replace(pkg_state.initial_work, round_index=bounce_index, entities=claim_ents)
            widened_extra = cs.extra_widened_by_bounce.get(bounce_index, ())

        judge_settings = ctx.settings.judge
        plans: list[_JudgePlan] = []
        unselected_entry: dict[str, Any] | None = None
        disabled_gap: Gap | None = None

        if judge_settings is not None:
            judge_profile = _profile_for(ctx, Role.ADJUDICATION_JUDGE)
            if not judge_profile.enabled:
                unselected_entry = {"selected": False, "reason": "model_profile_disabled"}
                disabled_gap = make_gap(
                    GapClass.COVERAGE_GAP, claim_id, "judge_not_convened:model_profile_disabled"
                )
            else:
                red_pos = red_side((prop, rdoc) for _c, prop, rdoc, _s in red_items_snapshot)
                blue_pos, dispositions = blue_side(
                    cell.outcome.result
                    if cell.record is not None and cell.record.status is CellStatus.SUCCEEDED and cell.outcome
                    else None
                    for cell in latest_blues
                )
                if not selected(
                    judge_settings.when,
                    red_affirmed=red_affirms(red_pos),
                    blue_dispositions=dispositions,
                ):
                    unselected_entry = {
                        "selected": False,
                        "reason": "red_not_affirmed"
                        if not red_affirms(red_pos)
                        else ("no_conflict" if judge_settings.when == "conflict" else "no_disagreement"),
                    }
                else:
                    claim_view, added = _claim_view_for_bounce(
                        ctx, pkg_state, claim, bounce_index=bounce_index, widened_extra=widened_extra
                    )
                    actors = (*reds_snapshot, *latest_blues)
                    markers = _blindness_markers(ctx, actors, judge_profile, panel)
                    group_stub = {"claim": claim, "cells": reds_snapshot, "items": red_items_snapshot}
                    for index in range(judge_settings.judges_per_claim):
                        assignment = side_assignment(ctx.core.manifest_sha256, claim_id, index)
                        shown = present(
                            {"red": red_pos, "blue": blue_pos},
                            assignment,
                            claim_view,
                            max_why=judge_settings.max_why_chars,
                            max_rows=judge_settings.max_cited_rows_per_side,
                            markers=markers,
                            describe=lambda ref: ctx.describe(ref, judge_settings.max_cited_row_chars),
                        )
                        task_input = {
                            "task": JUDGE_TASK,
                            "claim": _claim_view(claim, statement=True, labels=added, names=ctx.entity_name),
                            "package": _routed(shown.view, routing, JUDGE_PERSONA),
                            "sides": shown.sides,
                            "cited_rows": shown.cited_rows,
                        }
                        j_cell = _cell(
                            ctx,
                            cur_work,
                            routing,
                            role=Role.ADJUDICATION_JUDGE,
                            persona=JUDGE_PERSONA,
                            task=JUDGE_TASK,
                            kind="judge",
                            claim=claim,
                            strategy=f"judge-{index + 1}",
                            view=shown.view,
                            task_input=task_input,
                            side_map=assignment,
                            extra_entities=shown.rows,
                        )
                        plans.append(_JudgePlan(group_stub, j_cell, assignment, latest_blues, markers, index, panel))

        if plans:
            _run_judges(ctx, plans)

        executed_judges: list[tuple[int, _JudgePlan, list[EvidenceRelation], list[Gap]]] = []
        new_prov_verdicts: list[JudgeVerdict] = []
        for plan in plans:
            j_found: list[EvidenceRelation] = []
            j_failed: list[Gap] = []
            cell = plan.cell
            if (
                cell.record is not None
                and cell.record.status is CellStatus.SUCCEEDED
                and cell.outcome is not None
                and cell.outcome.result is not None
                and _provisional_judge_blind(plan)
            ):
                doc = cell.outcome.result
                j_found, j_failed = _judge_relations(
                    ctx, cell, claim_id, doc["per_predicate"], _seen(cell)
                )
                named = {role.value for role in (judge_settings.require_distinct_from_roles if judge_settings else ())}
                compared = [_actor(other) for other in (*reds_snapshot, *plan.blues) if other.spec.role.value in named]
                distinct = model_distinct(_actor(cell), compared)
                new_prov_verdicts.append(
                    JudgeVerdict(
                        verdict_id=make_id("judge_verdict", 1, {"claim_id": claim_id, "cell_id": cell.cell_id}),
                        claim_id=claim_id,
                        verdict=JudgeVerdictValue(doc["verdict"]),
                        per_predicate=tuple(
                            JudgePredicateVerdict(
                                Predicate(name),
                                JudgeVerdictValue(item["verdict"]),
                                tuple(sorted(item["cites"])),
                            )
                            for name, item in sorted(doc["per_predicate"].items())
                        ),
                        reason=str(doc["reason"]),
                        cell_id=cell.cell_id,
                        judge_model_distinct=distinct,
                    )
                )
            executed_judges.append((bounce_index, plan, j_found, j_failed))

        with pkg_state.lock:
            result = pkg_state.result
            cs = pkg_state.claims_by_id[claim_id]
            if disabled_gap is not None:
                result.gaps.append(disabled_gap)
            if unselected_entry is not None and not cs.judge_runs:
                cs.unselected_judging = unselected_entry
            for item in executed_judges:
                _record(result, item[1].cell)
                cs.judge_runs.append(item)
            cs.provisional_verdicts.extend(new_prov_verdicts)

            claim = cs.claim
            claim_relations = list(cs.all_relations.values())
            claim_warrants = dict(cs.all_warrants)
            independent = any(v_ind for _b, _bl, _vc, _vf, v_ind in cs.verifier_runs)
            verifier_cell_ids = {
                vc.cell_id
                for _b, _bl, vc, _vf, _vind in cs.verifier_runs
                if vc.record is not None
                and vc.record.status is CellStatus.SUCCEEDED
                and vc.cell_id in cs.blind_verifier_cell_ids
            }
            claim_judge_verdicts = list(cs.provisional_verdicts)
            verifier_panel = _streaming_panel(ctx, cs)
            prior_digests = set(cs.prior_digests)
            claim_requests = list(cs.all_requests.values())
            current_entities = cs.entities_by_bounce.get(bounce_index, pkg_state.initial_work.entities)
            frontier_entities = cs.frontier_entities
            all_cells_snapshot = list(result.cells)
            all_gaps_snapshot = list(result.gaps)
            cutoff_ids_snapshot = set(result.cutoff_obligation_ids)
            withdrawn_snapshot = dict(result.withdrawn_claims)
            origin_cell_id = cs.origin_red_cell.cell_id

        handle.record_transition(
            "judge_completed",
            claim_id,
            package_id=pkg_state.work.package_id,
            bounce_index=bounce_index,
        )

        # Evaluate R5 adjudication and bounded re-analysis eligibility outside all locks.
        max_bounces = int(getattr(ctx.settings.rounds, "max_reanalysis_bounces", 0))
        selective_followup = bool(getattr(ctx.settings.rounds, "selective_followup_enabled", False))
        effective_max_bounces = max_bounces if max_bounces > 0 else (1 if selective_followup else 0)

        warrants_enabled = _warrants_enabled(ctx)
        tiebreak_enabled = _r3_tiebreak_enabled(ctx)
        warrant_list = (
            [claim_warrants[r.relation_id] for r in claim_relations if r.relation_id in claim_warrants]
            if warrants_enabled
            else None
        )
        decision = adjudicate(
            claim,
            claim_relations,
            independent,
            current_entities,
            (),
            round=bounce_index,
            warrants=warrant_list,
            warrant_policy_enabled=warrants_enabled,
            verifier_cell_ids=verifier_cell_ids,
            judge_verdicts=claim_judge_verdicts,
            r3_tiebreak_enabled=tiebreak_enabled,
            verifier_panel=verifier_panel,
        )

        outside_anchor_gaps: list[Gap] = []
        existing_gap_ids = {g.gap_id for g in all_gaps_snapshot}
        for req in claim_requests:
            if claim_id in withdrawn_snapshot:
                continue
            if not set(req["anchors"]).issubset(current_entities):
                ogap = make_gap(
                    GapClass.EVIDENCE_GAP,
                    req["request_id"],
                    "follow_up_request_anchor_outside_package",
                )
                if ogap.gap_id not in existing_gap_ids:
                    existing_gap_ids.add(ogap.gap_id)
                    outside_anchor_gaps.append(ogap)

        claim_obligations: tuple[EvidenceObligation, ...] = ()
        claim_pending: tuple[Mapping[str, Any], ...] = ()
        new_cutoff_ids: tuple[str, ...] = ()
        if claim_requests:
            dedup_reqs = [r for _, r in sorted({item["request_id"]: item for item in claim_requests}.items())]
            coalesced = coalesce_obligations(
                [submission_from_request(r) for r in dedup_reqs],
                claims_by_id={claim_id: claim},
                core=getattr(ctx, "core", None),
                scope=pkg_state.result.warrant_scope,
                scope_ceiling=pkg_state.work.package_id,
                admissible_producer_ids=getattr(ctx, "available_sources", ()),
            )
            claim_obligations = reconcile_obligations(
                coalesced,
                claims_by_id={claim_id: claim},
                relations=claim_relations,
                warrants_by_relation_id=claim_warrants,
                core=getattr(ctx, "core", None),
                scope=pkg_state.result.warrant_scope,
                package_entities=frozenset(current_entities),
                cell_roles={c.cell_id: c.role.value for c in all_cells_snapshot},
                cells=all_cells_snapshot,
                gaps=[*all_gaps_snapshot, *outside_anchor_gaps],
                cutoff_obligation_ids=cutoff_ids_snapshot,
                withdrawn_claims=withdrawn_snapshot,
                round_stop_reason=None,
                evaluated_round=bounce_index,
                terminal=False,
            )
            claim_pending, new_cutoff_ids = pending_followup_requests(
                claim_obligations,
                max_requests=ctx.settings.red_output.max_evidence_requests,
            )

        if outside_anchor_gaps or new_cutoff_ids:
            cutoff_gap = (
                make_gap(
                    GapClass.COVERAGE_GAP,
                    pkg_state.work.package_id,
                    "follow_up_evidence_request_cutoff",
                    round=bounce_index,
                )
                if new_cutoff_ids
                else None
            )
            with pkg_state.lock:
                pkg_state.result.gaps.extend(outside_anchor_gaps)
                if new_cutoff_ids and cutoff_gap is not None:
                    pkg_state.result.cutoff_obligation_ids.update(new_cutoff_ids)
                    pkg_state.result.gaps.append(cutoff_gap)

        blue_disps = [
            cell.outcome.result.get("disposition")
            if (cell.record is not None and cell.record.status is CellStatus.SUCCEEDED and cell.outcome and cell.outcome.result)
            else None
            for cell in latest_blues
        ]

        red_role = Role.RED_TEAM_ANALYST if pkg_state.work.lane is Lane.LEAD else Role.HYPOTHESIS_HUNTER
        red_prof = _profile_for(ctx, red_role, lane=pkg_state.work.lane)
        verifier_profiles = _verifier_profiles(ctx, lane=pkg_state.work.lane)
        replay = os.environ.get(MODE_ENVIRONMENT) == "replay"
        has_reusable = _may_have_reusable_red_cells(ctx, pkg_state.work.package_id) and (
            getattr(ctx, "_had_prior_receipts", False) or getattr(ctx, "cell_cache", None) is not None
        )
        budget_allows = (
            not _is_aborted(ctx)
            and (bool(getattr(ctx, "allow_new_calls", True)) or has_reusable)
            and (
                has_reusable
                or (
                    (
                        not getattr(red_prof, "enabled", True)
                        or _can_afford_cell_turn(
                            ctx.budget,
                            input_tokens=red_prof.max_input_tokens,
                            output_tokens=red_prof.max_output_tokens,
                            replay=replay,
                        )
                    )
                    and all(
                        not getattr(ver_prof, "enabled", True)
                        or _can_afford_cell_turn(
                            ctx.budget,
                            input_tokens=ver_prof.max_input_tokens,
                            output_tokens=ver_prof.max_output_tokens,
                            replay=replay,
                        )
                        for ver_prof in verifier_profiles
                    )
                )
            )
        )

        elig = evaluate_reanalysis_eligibility(
            claim,
            decision,
            claim_relations,
            bounce_index=bounce_index,
            max_reanalysis_bounces=effective_max_bounces,
            prior_digests=prior_digests,
            open_requests=claim_pending,
            blue_dispositions=blue_disps,
            budget_allows=budget_allows,
        )
        with pkg_state.lock:
            pkg_state.claims_by_id[claim_id].prior_digests.add(elig.evidence_digest)

        if not elig.eligible:
            _settle_streaming_claim(
                coord,
                pkg_state,
                claim_id,
                handle,
                bounce_index=bounce_index,
                stop_reason=elig.stop_reason or "settled",
            )
            return

        # Legacy selective_followup_enabled compatibility (max_reanalysis_bounces == 0).
        if max_bounces == 0 and selective_followup:
            if not claim_pending:
                _settle_streaming_claim(
                    coord, pkg_state, claim_id, handle, bounce_index=bounce_index, stop_reason="no_pending_requests"
                )
                return
            with pkg_state.lock:
                if pkg_state.selective_bounced_once:
                    already_selective = True
                else:
                    already_selective = False
            if already_selective:
                _settle_streaming_claim(
                    coord,
                    pkg_state,
                    claim_id,
                    handle,
                    bounce_index=bounce_index,
                    stop_reason="selective_followup_already_used",
                )
                return

        max_req_limit = ctx.settings.red_output.max_evidence_requests
        requests_to_fulfill = [dict(r) for r in claim_pending]
        if max_bounces > 0 and elig.missing_predicates:
            requests_to_fulfill.extend(
                _synthesize_missing_predicate_requests(
                    claim,
                    elig.missing_predicates,
                    requests_to_fulfill,
                    current_entities=current_entities,
                    frontier_entities=frontier_entities,
                    bounce_index=bounce_index,
                    origin_cell_id=origin_cell_id,
                    max_requests=max_req_limit,
                )
            )

        outside_unfulfilled = sum(
            1
            for req in claim_requests
            if claim_id not in withdrawn_snapshot and not set(req["anchors"]).issubset(current_entities)
        )
        admitted_scope = getattr(ctx, "admitted_scope_entities", None)
        fulfillment = fulfill_evidence_requests(
            ctx.core,
            current_entities,
            requests_to_fulfill,
            unfulfilled_prior=len(new_cutoff_ids) + outside_unfulfilled,
            max_requests=max_req_limit,
            admitted_scope_entities=admitted_scope,
            enable_one_hop_expansion=True,
        )

        blind = bool(pkg_state.work.lane is Lane.HUNT and ctx.settings.lanes.hunt_scanner_blind)
        clean_extra = tuple(
            e for e in fulfillment.extra_entities if not (blind and str(e).startswith(TOOL_OBSERVATION_PREFIX))
        )
        clean_fulfilled_items = tuple(
            _bound_fulfilled_evidence(
                [
                    {
                        **dict(item),
                        "resolved_citations": [
                            dict(cit)
                            for cit in item.get("resolved_citations", ())
                            if not (blind and str(cit.get("entity_id", "")).startswith(TOOL_OBSERVATION_PREFIX))
                        ],
                    }
                    for item in fulfillment.fulfilled_items
                ]
            )
        )

        with pkg_state.lock:
            pkg_state.result.counts["evidence_requests_fulfilled"] += fulfillment.fulfilled_count
            pkg_state.result.counts["evidence_requests_unfulfilled"] += fulfillment.unfulfilled_count
            prev_f, prev_u = pkg_state.bounce_fulfillment_counts.get(bounce_index, (0, 0))
            pkg_state.bounce_fulfillment_counts[bounce_index] = (
                prev_f + fulfillment.fulfilled_count,
                prev_u + fulfillment.unfulfilled_count,
            )

        if max_bounces == 0 and selective_followup:
            pkg_input = FollowupPackageInput(
                package_id=pkg_state.work.package_id,
                obligations=claim_obligations,
                fulfilled_items=clean_fulfilled_items,
                claim_adjudications=[decision],
            )
            decisions = select_packages_for_followup_round([pkg_input], max_followup_packages=1)
            if not decisions or not decisions[0].selected:
                _settle_streaming_claim(
                    coord,
                    pkg_state,
                    claim_id,
                    handle,
                    bounce_index=bounce_index,
                    stop_reason="selective_followup_not_selected",
                )
                return
            with pkg_state.lock:
                already_used = pkg_state.selective_bounced_once
                pkg_state.selective_bounced_once = True
            if already_used:
                _settle_streaming_claim(
                    coord,
                    pkg_state,
                    claim_id,
                    handle,
                    bounce_index=bounce_index,
                    stop_reason="selective_followup_already_used",
                )
                return

        raw_questions: list[str] = [
            str(r["question"]) for r in requests_to_fulfill if r.get("question")
        ]
        for b_cell in latest_blues:
            if (
                b_cell.record is not None
                and b_cell.record.status is CellStatus.SUCCEEDED
                and b_cell.outcome is not None
                and b_cell.outcome.result is not None
                and b_cell.outcome.result.get("disposition") in {"qualifies", "narrows", "unresolved"}
            ):
                rat = str(b_cell.outcome.result.get("rationale", "")).strip()
                if rat:
                    raw_questions.append(rat)
        for mpred in elig.missing_predicates:
            raw_questions.append(f"Establish direct evidence for {mpred.value}")

        extra_scrub_markers: set[str] = set()
        for c_item in (*reds_snapshot, *latest_blues):
            extra_scrub_markers.add(c_item.cell_id)
            extra_scrub_markers.add(_actor(c_item).actor_id)
            for attr_val in (c_item.spec.persona, c_item.spec.task, c_item.spec.strategy, c_item.spec.model):
                if attr_val and "_" in str(attr_val):
                    extra_scrub_markers.add(str(attr_val))

        sanitized_qs = sanitize_reanalysis_questions(
            raw_questions,
            scanner_blind=blind,
            extra_markers=extra_scrub_markers,
        )
        next_b = bounce_index + 1
        target_ents = tuple(dict.fromkeys([*claim.affected_entities, *clean_extra]))
        ticket = ReanalysisTicket.build(
            package_id=pkg_state.work.package_id,
            claim_id=claim_id,
            bounce_index=next_b,
            trigger_reasons=elig.trigger_reasons,
            missing_predicates=elig.missing_predicates,
            target_entities=target_ents,
            prior_evidence_digest=elig.evidence_digest,
            sanitized_questions=sanitized_qs,
            pending_requests=requests_to_fulfill,
            fulfilled_evidence=clean_fulfilled_items,
            scanner_blind=blind,
        )
        coord.inc_reanalysis()
        handle.record_transition(
            "reanalysis_bounced",
            claim_id,
            package_id=pkg_state.work.package_id,
            bounce_index=next_b,
            detail=",".join(r.value for r in ticket.trigger_reasons),
        )
        handle.submit_reanalysis(
            (pkg_state, claim_id, ticket, clean_extra),
            bounce_index=next_b,
            spool_payload=ticket.to_json() if coord.spool is not None else None,
        )
    except IntegrityError:
        _mark_aborted(ctx)
        raise
    except Exception as exc:
        _record_streaming_team_failure(pkg_state, exc)
        _settle_streaming_claim(
            coord, pkg_state, claim_id, handle, bounce_index=bounce_index, stop_reason="team_failure"
        )


def _on_streaming_reanalysis(
    coord: _StreamingCoordinator,
    payload: tuple[_StreamingPackageState, str, ReanalysisTicket, tuple[str, ...]],
    handle: PipelineHandle,
) -> None:
    coord.dec_reanalysis()
    try:
        with coord.analysis_slot():
            _on_streaming_reanalysis_inner(coord, payload, handle)
    finally:
        _close_thread_retrieval_pools(coord.ctx)


def _on_streaming_reanalysis_inner(
    coord: _StreamingCoordinator,
    payload: tuple[_StreamingPackageState, str, ReanalysisTicket, tuple[str, ...]],
    handle: PipelineHandle,
) -> None:
    pkg_state, claim_id, ticket, clean_extra = payload
    next_b = ticket.bounce_index
    ctx = pkg_state.ctx
    try:
        if _package_stopped(pkg_state):
            _settle_streaming_claim(
                coord, pkg_state, claim_id, handle, bounce_index=next_b, stop_reason="aborted"
            )
            return
        with pkg_state.lock:
            cs = pkg_state.claims_by_id[claim_id]
            prev_claim_ents = set(cs.entities_by_bounce.get(next_b - 1, pkg_state.initial_work.entities))
            claim_widened_entities = tuple(sorted(prev_claim_ents | set(clean_extra)))
            newly_added_entities = tuple(sorted(set(claim_widened_entities) - prev_claim_ents))
            prev_claim_extra = set(cs.extra_widened_by_bounce.get(next_b - 1, ()))
            claim_extra_widened = tuple(sorted(prev_claim_extra | set(clean_extra)))
            cs.entities_by_bounce[next_b] = claim_widened_entities
            cs.extra_widened_by_bounce[next_b] = claim_extra_widened
            cs.frontier_entities = newly_added_entities

            pkg_widened = tuple(sorted(set(pkg_state.work.entities) | set(clean_extra)))
            pkg_state.work = replace(pkg_state.work, entities=pkg_widened)
            pkg_state.result.package_entities = frozenset(pkg_widened)
            pkg_state.extra_widened_entities = tuple(
                sorted(set(pkg_state.extra_widened_entities) | set(clean_extra))
            )
            pkg_state.last_bounce_added_entities = newly_added_entities
            pkg_state.max_executed_bounce = max(pkg_state.max_executed_bounce, next_b)
            existing_round_ents = set(pkg_state.entities_by_round.get(next_b, pkg_state.initial_work.entities))
            pkg_state.entities_by_round[next_b] = tuple(sorted(existing_round_ents | set(claim_widened_entities)))

            widened_entities = claim_widened_entities
            claim = cs.claim
            origin_cell = cs.origin_red_cell
            max_bounces_cfg = int(getattr(ctx.settings.rounds, "max_reanalysis_bounces", 0))
            prior_claim_ids = (
                tuple(sorted({*pkg_state.initial_work.prior_claim_ids, claim_id}))
                if max_bounces_cfg > 0
                else tuple(sorted(pkg_state.proposed_claim_ids))
            )
            claim_relations = list(cs.all_relations.values())
            claim_warrants = dict(cs.all_warrants)
            independent = any(v_ind for _b, _bl, _vc, _vf, v_ind in cs.verifier_runs)
            verifier_cell_ids = {
                vc.cell_id
                for _b, _bl, vc, _vf, _vind in cs.verifier_runs
                if vc.record is not None
                and vc.record.status is CellStatus.SUCCEEDED
                and vc.cell_id in cs.blind_verifier_cell_ids
            }
            claim_judge_verdicts = list(cs.provisional_verdicts)
            verifier_panel = _streaming_panel(ctx, cs)

        warrants_enabled = _warrants_enabled(ctx)
        tiebreak_enabled = _r3_tiebreak_enabled(ctx)
        warrant_list = (
            [claim_warrants[r.relation_id] for r in claim_relations if r.relation_id in claim_warrants]
            if warrants_enabled
            else None
        )
        prev_decision = adjudicate(
            claim,
            claim_relations,
            independent,
            widened_entities,
            (),
            round=next_b - 1,
            warrants=warrant_list,
            warrant_policy_enabled=warrants_enabled,
            verifier_cell_ids=verifier_cell_ids,
            judge_verdicts=claim_judge_verdicts,
            r3_tiebreak_enabled=tiebreak_enabled,
            verifier_panel=verifier_panel,
        )
        known_seeds: list[dict[str, Any]] = []
        if prev_decision.state in {ClaimState.SUPPORTED, ClaimState.CONFIRMED}:
            counted = [r for r in claim_relations if r.relation_id in prev_decision.counted_relation_ids]
            seed_ents = sorted({*claim.affected_entities, *(r.entity_id for r in counted)})
            if set(seed_ents).issubset(widened_entities) and all(ctx.resolves(eid) for eid in seed_ents):
                known_seeds.append({
                    "claim_id": claim_id,
                    "state": prev_decision.state.value,
                    "security_predicate": str(claim.security_predicate),
                    "weakness_cwe": claim.weakness_cwe,
                    "preconditions": list(claim.preconditions),
                    "affected_entities": list(claim.affected_entities),
                    "evidence_entities": seed_ents,
                    "evidence_sha256": _evidence_sha256(counted),
                    "evidence_relations": sorted(prev_decision.counted_relation_ids),
                    "adjudication_id": prev_decision.adjudication_id,
                    "policy_sha256": prev_decision.policy_sha256,
                })

        reanalysis_work = replace(
            pkg_state.initial_work,
            round_index=next_b,
            entities=widened_entities,
            known_claims=tuple(known_seeds),
            prior_claim_ids=prior_claim_ids,
            pending_requests=ticket.pending_requests,
            fulfilled_evidence=ticket.fulfilled_evidence,
        )
        bounce_routing = route(ctx, reanalysis_work)
        blind = bool(reanalysis_work.lane is Lane.HUNT and ctx.settings.lanes.hunt_scanner_blind)

        fulfilled_ents = {
            str(cit["entity_id"])
            for item in reanalysis_work.fulfilled_evidence
            for cit in item.get("resolved_citations", ())
            if cit.get("entity_id") and not (blind and str(cit["entity_id"]).startswith(TOOL_OBSERVATION_PREFIX))
        }
        view_extra_ents = sorted(
            {eid for seed in reanalysis_work.known_claims for eid in seed["evidence_entities"]}
            | {str(a) for req in reanalysis_work.pending_requests for a in req.get("anchors", ())}
            | fulfilled_ents
            | {e for e in claim_extra_widened if not (blind and e.startswith(TOOL_OBSERVATION_PREFIX))}
        )
        base_view = ctx.package_view(pkg_state.initial_work)
        widened_view, labels = base_view.with_extra(view_extra_ents)
        scope_additions = [
            {"label": labels[eid], "ref": eid, "name": ctx.entity_name(eid)}
            for eid in view_extra_ents
            if eid not in base_view.packaged_refs
        ]
        if scope_additions:
            widened_view = replace(
                widened_view,
                document={**widened_view.document, "scope_additions": scope_additions},
            )

        known_labelled = [
            {k: v for k, v in seed.items()
             if k not in {"evidence_entities", "affected_entities", *_SEED_LEDGER_IDS}}
            | {
                "affected_labels": [labels.get(eid, "?") for eid in seed["affected_entities"]],
                "evidence_labels": [labels.get(eid, "?") for eid in seed["evidence_entities"]],
            }
            for seed in reanalysis_work.known_claims
        ]
        reqs_labelled = [
            {k: v for k, v in item.items() if k != "anchors"}
            | {"anchors": [labels.get(str(eid), "?") for eid in item.get("anchors", ())]}
            for item in reanalysis_work.pending_requests
        ]
        fulfilled_labelled = _bound_fulfilled_evidence([
            {
                **dict(item),
                "resolved_citations": [
                    {**dict(cit), "label": labels.get(str(cit["entity_id"]), "?")}
                    for cit in item.get("resolved_citations", ())
                ],
            }
            for item in reanalysis_work.fulfilled_evidence
        ])
        ticket_view = {
            "bounce_index": ticket.bounce_index,
            "claim_id": claim_id,
            "missing_predicates": [p.value for p in ticket.missing_predicates],
            "trigger_reasons": [r.value for r in ticket.trigger_reasons],
            "questions": list(ticket.sanitized_questions),
        }
        extra_input: dict[str, Any] = {"reanalysis_ticket": ticket_view}
        if fulfilled_labelled:
            extra_input["fulfilled_evidence"] = fulfilled_labelled

        red_role = origin_cell.spec.role
        red_persona = origin_cell.spec.persona
        red_task = origin_cell.spec.task
        red_strategy = origin_cell.strategy
        routed_doc = _routed(widened_view, bounce_routing, red_persona)
        if reanalysis_work.lane is Lane.LEAD:
            red_task_input: dict[str, Any] = {
                "package": routed_doc,
                "lens": red_task,
                "round": next_b,
                "known_claims": known_labelled,
                "evidence_requests": reqs_labelled,
                "prior_claim_ids": list(reanalysis_work.prior_claim_ids),
                **extra_input,
            }
        else:
            red_task_input = {
                "package": routed_doc,
                "strategy": red_strategy or red_task,
                "round": next_b,
                "known_claims": known_labelled,
                "evidence_requests": reqs_labelled,
                "prior_claim_ids": list(reanalysis_work.prior_claim_ids),
                "variant_seeds": [
                    dict(seed) for seed in known_labelled if seed["state"] == ClaimState.CONFIRMED.value
                ],
                **extra_input,
            }

        red_reanalysis_cell = _cell(
            ctx,
            reanalysis_work,
            bounce_routing,
            role=red_role,
            persona=red_persona,
            task=red_task,
            kind="red",
            strategy=red_strategy,
            view=widened_view,
            extra_entities=tuple(sorted(fulfilled_ents)),
            task_input=red_task_input,
        )

        with ctx.semaphore.acquire(reanalysis_work.lane):
            if _is_aborted(ctx):
                cell_rec, skip_gap = _not_launched(
                    red_reanalysis_cell, "lane aborted after contract failure", GapClass.BUDGET_GAP
                )
                red_reanalysis_cell.record = cell_rec
                red_reanalysis_cell.outcome = CellOutcome(cell_rec, None, (skip_gap,), (), (), False, {})
            else:
                _run(
                    ctx,
                    red_reanalysis_cell,
                    _validator(ctx, red_reanalysis_cell.spec.role, invocation=red_reanalysis_cell.invocation),
                )

        handle.record_transition(
            "reanalysis_red_completed",
            claim_id,
            package_id=reanalysis_work.package_id,
            bounce_index=next_b,
            detail=red_reanalysis_cell.cell_id,
        )

        red_ok = (
            red_reanalysis_cell.record is not None
            and red_reanalysis_cell.record.status is CellStatus.SUCCEEDED
            and red_reanalysis_cell.outcome is not None
            and red_reanalysis_cell.outcome.result is not None
        )
        extracted = (
            _extract_red_cell_outputs(pkg_state, red_reanalysis_cell, round_index=next_b)
            if red_ok
            else None
        )

        with pkg_state.lock:
            result = pkg_state.result
            result.gaps.extend(bounce_routing["gaps"])
            _record(result, red_reanalysis_cell)
            if reanalysis_work.lane is Lane.HUNT:
                result.coverage.append(_coverage_row(reanalysis_work, red_reanalysis_cell))
            cs = pkg_state.claims_by_id[claim_id]
            cs.bounce_red_cells.append((next_b, red_reanalysis_cell))

            if extracted is not None:
                result.lead_entries.extend(extracted["lead_entries"])
                result.gaps.extend(extracted["named_gaps"])
                result.chain_seeds.extend(extracted["chain_seeds"])
                for rej_gap, triage_row, audit_row in extracted["rejected_rows"]:
                    result.gaps.append(rej_gap)
                    result.triage.append(triage_row)
                    result.audit_proposals.append(audit_row)

                for item in extracted["parsed_proposals"]:
                    prop_claim: Claim = item["claim"]
                    if prop_claim.claim_id != claim_id and (
                        _semantic_defect_key(ctx, prop_claim) != _semantic_defect_key(ctx, cs.claim)
                    ):
                        result.audit_proposals.append({
                            "package_id": reanalysis_work.package_id,
                            "cell_id": red_reanalysis_cell.cell_id,
                            "round": next_b,
                            "proposal_ref": item["proposal"]["local_id"],
                            "claim_id": None,
                            "decision": "rejected",
                            "reason": "reanalysis_scope_mismatch",
                            "receipt_sha256": (
                                red_reanalysis_cell.record.receipt_sha256
                                if red_reanalysis_cell.record
                                else None
                            ),
                        })
                        continue
                    b_relations = item["relations"]
                    b_warrants = item["warrants"]
                    b_rel_gaps = item["relation_gaps"]
                    b_requests = item["requests"]
                    b_norm_gaps = _retarget_norm_gaps(item["norm_gaps"], claim_id)
                    if prop_claim.claim_id != claim_id:
                        _remap_claim_references(result, prop_claim.claim_id, claim_id)
                        b_warrants = {}
                        b_relations, b_rel_gaps = _red_relations(
                            ctx, red_reanalysis_cell, claim_id, item["red"], item["proposal"], item["seen"],
                            claim=cs.claim, scope=pkg_state.warrant_scope,
                            warrants=b_warrants if _warrants_enabled(ctx) else None,
                        )
                        b_requests = _requests(
                            red_reanalysis_cell, claim_id,
                            red_discovery.proposal_requests(item["red"], item["proposal"]["local_id"]),
                        )
                    merged_origins = tuple(sorted({*cs.claim.origin_cell_ids, red_reanalysis_cell.cell_id}))
                    merged_pre = (
                        merge_preconditions(cs.claim, prop_claim)
                        if cs.claim.preconditions != prop_claim.preconditions
                        else cs.claim.preconditions
                    )
                    cs.claim = replace(cs.claim, preconditions=merged_pre, origin_cell_ids=merged_origins)
                    for idx_c, existing in enumerate(result.claims):
                        if existing.claim_id == claim_id:
                            result.claims[idx_c] = cs.claim
                            break
                    cs.bounce_red_items.append(
                        (next_b, red_reanalysis_cell, item["proposal"], item["red"], item["seen"])
                    )
                    for narr in item["narratives"]:
                        cs.round_narratives.append((next_b, narr))
                    for rel in b_relations:
                        cs.red_relations[rel.relation_id] = rel
                        cs.all_relations[rel.relation_id] = rel
                        result.relations.append(rel)
                    cs.red_warrants.update(b_warrants)
                    cs.all_warrants.update(b_warrants)
                    result.warrants.update(b_warrants)
                    result.gaps.extend(b_norm_gaps)
                    result.gaps.extend(b_rel_gaps)
                    for req in b_requests:
                        cs.all_requests[req["request_id"]] = req
                        result.requests.append(req)
                    if item["poc_entry"] is not None:
                        item["poc_entry"]["claim_id"] = claim_id
                        result.poc_basis.append(item["poc_entry"])
                    result.audit_proposals.append({
                        "package_id": reanalysis_work.package_id,
                        "cell_id": red_reanalysis_cell.cell_id,
                        "round": next_b,
                        "proposal_ref": item["proposal"]["local_id"],
                        "claim_id": claim_id,
                        "decision": "admitted",
                        "reason": None,
                        "receipt_sha256": (
                            red_reanalysis_cell.record.receipt_sha256 if red_reanalysis_cell.record else None
                        ),
                    })

            updated_claim = cs.claim
            updated_rels = list(cs.all_relations.values())
            prior_digests = set(cs.prior_digests)

        if not red_ok:
            _settle_streaming_claim(
                coord, pkg_state, claim_id, handle, bounce_index=next_b, stop_reason="reanalysis_red_failed"
            )
            return

        new_digest = compute_claim_evidence_digest(updated_claim, updated_rels)
        max_bounces = int(getattr(ctx.settings.rounds, "max_reanalysis_bounces", 0))
        if max_bounces > 0 and new_digest in prior_digests and not newly_added_entities:
            _settle_streaming_claim(
                coord,
                pkg_state,
                claim_id,
                handle,
                bounce_index=next_b,
                stop_reason="unchanged_evidence_digest",
            )
            return

        handle.submit_verify_refute(
            (pkg_state, claim_id, next_b),
            bounce_index=next_b,
            spool_payload={
                "kind": "verify_refute",
                "package_id": reanalysis_work.package_id,
                "claim_id": claim_id,
                "bounce_index": next_b,
            } if coord.spool is not None else None,
        )
    except TeamUnavailable:
        unavail_gap = make_gap(
            GapClass.WORKER_GAP,
            pkg_state.work.package_id,
            "no review team became free within the wait bound",
            round=next_b,
        )
        with pkg_state.lock:
            pkg_state.result.gaps.append(unavail_gap)
        _settle_streaming_claim(
            coord, pkg_state, claim_id, handle, bounce_index=next_b, stop_reason="team_unavailable"
        )
    except IntegrityError:
        _mark_aborted(ctx)
        raise
    except Exception as exc:
        _record_streaming_team_failure(pkg_state, exc)
        _settle_streaming_claim(
            coord, pkg_state, claim_id, handle, bounce_index=next_b, stop_reason="team_failure"
        )


def _finalize_streaming_package(
    pkg_state: _StreamingPackageState,
    transitions: tuple[StageTransitionEvent, ...],
) -> None:
    """Seal sidecars once with canonical actor/marker sets, build round records, and sort canonically."""
    result = pkg_state.result
    pkg_transitions = tuple(
        ev for ev in transitions if ev.package_id == pkg_state.work.package_id or not ev.package_id
    )
    result.stage_transitions = pkg_transitions
    if not pkg_state.entered_team_body or pkg_state.failed_early:
        _canonicalize_team_result(pkg_state)
        return

    ctx = pkg_state.ctx
    judge_settings = ctx.settings.judge
    judge_profile = _profile_for(ctx, Role.ADJUDICATION_JUDGE) if judge_settings is not None else None

    # Finalize R6 independence sidecars and Judge blindness sidecars in canonical claim order.
    ordered_claim_states = sorted(
        pkg_state.claims_by_id.values(),
        key=lambda item: (-item.support, item.claim.claim_id),
    )
    for cs in ordered_claim_states:
        if not cs.admitted:
            continue
        claim = cs.claim
        claim_id = claim.claim_id

        for b_idx, blues, verifier, ver_found, _prov in sorted(cs.verifier_runs, key=lambda row: row[0]):
            reds_up_to_b = cs.canonical_red_cells_up_to(b_idx)
            blues_up_to_b = cs.blue_cells_up_to(b_idx)
            prior_vers = cs.prior_verifiers_before(b_idx)
            narrs_up_to_b = cs.narratives_up_to(b_idx)
            verifier_model_distinct = model_distinct(
                _actor(verifier), [_actor(c) for c in reds_up_to_b]
            )
            if (
                verifier.record is None
                or verifier.record.status is not CellStatus.SUCCEEDED
                or verifier.outcome is None
                or verifier.outcome.result is None
            ):
                terminal = [
                    gap
                    for gap in (verifier.outcome.gaps if verifier.outcome else ())
                    if gap.gap_class is not GapClass.AUTHORITY_ERROR
                ]
                result.verifier_gaps[claim_id] = _with_verifier_gaps(
                    result.verifier_gaps.get(claim_id, ()), verifier, terminal)
                result.independence.setdefault(claim_id, []).append({
                    "verifier_cell_id": verifier.cell_id,
                    "independent": False,
                    "provider_distinct": False,
                    "verifier_model_distinct": verifier_model_distinct,
                    "review_id": None,
                    "gap_ids": sorted(gap.gap_id for gap in terminal),
                    "status": verifier.record.status.value if verifier.record else CellStatus.NOT_LAUNCHED.value,
                    **_panel_row(verifier, reds_up_to_b, terminal),
                })
                continue

            earlier = [_actor(c) for c in (*reds_up_to_b, *blues_up_to_b, *prior_vers)]
            others = [*earlier, *map(_actor, cs.peer_verifiers(b_idx, verifier))]
            markers = [*narrs_up_to_b, *(o.actor_id for o in others)]
            marker_digest = sha256_hex(sorted(set(markers)))
            request_bytes, replayed_check = _verifier_request_evidence(ctx, verifier, markers, marker_digest)
            independent, indep_gaps = verify_independence(
                _actor(verifier),
                others,
                request_bytes,
                markers,
                ver_found,
                required_predicates_for(claim),
                {verifier.record.receipt_sha256} if verifier.record.receipt_sha256 else set(),
                claim_id=claim_id,
                round=b_idx,
                replayed_request_check=replayed_check,
            )
            result.gaps.extend(indep_gaps)
            actor = _actor(verifier)
            check_name = f"{VERIFIER_REQUEST_CHECK_NAME}-{verifier.record.attempts}.json"
            check_path = ctx.receipts_root / verifier.cell_id / check_name
            has_verified_request_check = (
                (request_bytes is not None or replayed_check is not None) and check_path.is_file()
            )
            result.independence.setdefault(claim_id, []).append({
                "verifier_cell_id": verifier.cell_id,
                "independent": independent,
                "provider_distinct": provider_distinct(actor, earlier),
                "verifier_model_distinct": verifier_model_distinct,
                "review_id": make_id("review", 1, {"cell_id": verifier.cell_id, "claim_id": claim_id}),
                "gap_ids": sorted(gap.gap_id for gap in indep_gaps),
                "status": verifier.record.status.value,
                **_panel_row(verifier, reds_up_to_b, indep_gaps),
                "audit": {
                    "schema": "appsec-review/verifier-structure-capture/1",
                    "actor_distinct": all(actor.actor_id != other.actor_id for other in others),
                    "conversation_fresh": bool(actor.conversation_id)
                    and all(actor.conversation_id != other.conversation_id for other in others),
                    "prior_response_absent": actor.prior_response_sha256 is None,
                    "shared_actor_cache_absent": actor.cache_key is None
                    or all(actor.cache_key != other.cache_key for other in others),
                    "request_check": (
                        {
                            "path": check_path.relative_to(ctx.run_root).as_posix(),
                            "sha256": file_sha256(check_path),
                        }
                        if has_verified_request_check
                        else None
                    ),
                    "request_markers_absent": (
                        not any(
                            marker.encode("utf-8") in request_bytes
                            for marker in [*markers, *(other.actor_id for other in others)]
                        )
                        if verifier.requests and request_bytes is not None
                        else None
                    ),
                },
            })

        if cs.judge_runs and judge_profile is not None:
            j_cells: list[str] = []
            j_results: list[dict[str, Any]] = []
            for b_idx, plan, j_found, j_failed in sorted(
                cs.judge_runs, key=lambda row: (row[0], row[1].index)
            ):
                reds_up_to_b = cs.canonical_red_cells_up_to(b_idx)
                plan.markers = _blindness_markers(
                    ctx, (*reds_up_to_b, *plan.blues), judge_profile, plan.verifiers)
                j_cell = plan.cell
                j_cells.append(j_cell.cell_id)
                entry: dict[str, Any] = {
                    "cell_id": j_cell.cell_id,
                    "status": j_cell.record.status.value if j_cell.record else CellStatus.NOT_LAUNCHED.value,
                    "verdict": None,
                    "judge_model_distinct": None,
                }
                j_results.append(entry)
                if (
                    j_cell.record is None
                    or j_cell.record.status is not CellStatus.SUCCEEDED
                    or j_cell.outcome is None
                    or j_cell.outcome.result is None
                ):
                    continue
                blind_ok, why = _judge_request_blind(plan)
                if not blind_ok:
                    result.gaps.append(make_gap(GapClass.AUTHORITY_ERROR, claim_id, why))
                    continue
                doc = j_cell.outcome.result
                named = {
                    role.value
                    for role in (judge_settings.require_distinct_from_roles if judge_settings else ())
                }
                compared = [
                    _actor(other)
                    for other in (*reds_up_to_b, *plan.blues)
                    if other.spec.role.value in named
                ]
                distinct = model_distinct(_actor(j_cell), compared)
                verdict = JudgeVerdict(
                    verdict_id=make_id("judge_verdict", 1, {"claim_id": claim_id, "cell_id": j_cell.cell_id}),
                    claim_id=claim_id,
                    verdict=JudgeVerdictValue(doc["verdict"]),
                    per_predicate=tuple(
                        JudgePredicateVerdict(
                            Predicate(name),
                            JudgeVerdictValue(item["verdict"]),
                            tuple(sorted(item["cites"])),
                        )
                        for name, item in sorted(doc["per_predicate"].items())
                    ),
                    reason=str(doc["reason"]),
                    cell_id=j_cell.cell_id,
                    judge_model_distinct=distinct,
                )
                result.judge_verdicts.append(verdict)
                result.relations.extend(j_found)
                result.gaps.extend(j_failed)
                entry.update(
                    verdict=verdict.verdict.value,
                    judge_model_distinct=distinct,
                    verdict_id=verdict.verdict_id,
                )
            result.judging[claim_id] = {"selected": True, "cells": j_cells, "results": j_results}
        elif cs.unselected_judging is not None:
            result.judging[claim_id] = dict(cs.unselected_judging)

    _canonicalize_team_result(pkg_state)

    # Reconstruct deterministic per-round summaries & terminal cutoff/supply gaps.
    cell_rounds = {cap["cell_id"]: int(cap["round"]) for cap in result.capabilities}
    max_r = pkg_state.max_executed_bounce
    previous_fp: str | None = None
    stable = 0
    last_known: list[dict[str, Any]] = []

    for r_idx in range(max_r + 1):
        ents_at_r = pkg_state.entities_by_round.get(r_idx, pkg_state.work.entities)
        work_at_r = replace(pkg_state.work, round_index=r_idx, entities=ents_at_r)
        allowed_cells = {cid for cid, cr in cell_rounds.items() if cr <= r_idx}
        snap_team = TeamResult(
            package_id=result.package_id,
            lane=result.lane,
            unit_key=result.unit_key,
            cells=[c for c in result.cells if c.cell_id in allowed_cells],
            claims=list(result.claims),
            relations=[rel for rel in result.relations if rel.producing_cell_id in allowed_cells],
            warrants=dict(result.warrants),
            gaps=list(result.gaps),
            requests=[req for req in result.requests if int(req.get("round", 0)) <= r_idx],
            independence={
                cid: [row for row in rows if row["verifier_cell_id"] in allowed_cells]
                for cid, rows in result.independence.items()
            },
            judge_verdicts=[jv for jv in result.judge_verdicts if jv.cell_id in allowed_cells],
            package_entities=frozenset(ents_at_r),
            warrant_scope=result.warrant_scope,
            withdrawn_claims=dict(result.withdrawn_claims),
            cutoff_obligation_ids=set(result.cutoff_obligation_ids),
        )
        known, fp = _round_state(ctx, work_at_r, snap_team)
        for g in snap_team.gaps:
            result.gaps.append(g)
        result.obligations = snap_team.obligations
        last_known = known
        stable = stable + 1 if fp == previous_fp else 0
        previous_fp = fp
        round_doc: dict[str, Any] = {
            "round": r_idx,
            "state_sha256": fp,
            "stable_rounds": stable,
            "accepted_claim_ids": [item["claim_id"] for item in known],
            "variant_seed_ids": [
                item["claim_id"] for item in known if item["state"] == ClaimState.CONFIRMED.value
            ],
            "seed_sha256": sha256_hex(known),
        }
        if r_idx in pkg_state.bounce_fulfillment_counts:
            f_cnt, u_cnt = pkg_state.bounce_fulfillment_counts[r_idx]
            round_doc["evidence_requests_fulfilled"] = f_cnt
            round_doc["evidence_requests_unfulfilled"] = u_cnt
        result.rounds.append(round_doc)

    result.seeds = [dict(item) for item in last_known]
    red_role = Role.RED_TEAM_ANALYST if pkg_state.work.lane is Lane.LEAD else Role.HYPOTHESIS_HUNTER
    red_prof = _profile_for(ctx, red_role)
    round_exhausted = (
        _call_budget_exhaustion(
            ctx.budget,
            input_tokens=red_prof.max_input_tokens,
            output_tokens=red_prof.max_output_tokens,
            replay=os.environ.get(MODE_ENVIRONMENT) == "replay",
        )
        if getattr(red_prof, "enabled", True)
        and not getattr(ctx, "_had_prior_receipts", False)
        and getattr(ctx, "cell_cache", None) is None
        else (
            getattr(ctx.budget, "usage_exhausted", lambda: None)()
            if callable(getattr(ctx.budget, "cell_launch_allowed", None))
            and not ctx.budget.cell_launch_allowed()
            else None
        )
    )
    if _is_aborted(ctx):
        stop = "lane_aborted"
    elif stable >= ctx.settings.rounds.stable_rounds_required:
        stop = "stable"
    elif max_r == 0 and round_exhausted is not None:
        stop = str(round_exhausted)
    else:
        stop = "max_rounds"

    result.rounds[-1]["stop_reason"] = stop
    if stop != "stable":
        result.gaps.append(
            make_gap(GapClass.COVERAGE_GAP, pkg_state.work.package_id, f"follow_up_cutoff:{stop}", round=max_r)
        )
    if pkg_state.work.lane is Lane.HUNT and getattr(ctx, "cross_lane_seeds", None) is None:
        result.gaps.append(
            make_gap(
                GapClass.COVERAGE_GAP,
                pkg_state.work.package_id,
                "cross_package_and_cross_lane_variant_seeds_unavailable",
            )
        )
    _canonicalize_team_result(pkg_state)
    terminal_round = max(
        (int(cap.get("round", 0)) for cap in result.capabilities),
        default=max_r,
    )
    result.obligations = _reconcile_team(
        ctx,
        result,
        current_round=terminal_round,
        terminal=True,
        gaps=result.gaps,
        round_stop_reason=stop,
    )
    result.terminal_obligations_reconciled = True


def _canonicalize_team_result(pkg_state: _StreamingPackageState) -> None:
    """Sort all ``TeamResult`` collections deterministically independent of worker completion timing."""
    result = pkg_state.result
    cap_by_id: dict[str, dict[str, Any]] = {}
    for cap in result.capabilities:
        cap_by_id[str(cap["cell_id"])] = cap
    result.capabilities = sorted(
        cap_by_id.values(),
        key=lambda c: (int(c["round"]), _ROLE_SORT_ORDER.get(Role(c["role"]), 9), str(c["cell_id"])),
    )
    cell_rounds = {str(c["cell_id"]): int(c["round"]) for c in result.capabilities}

    cells_by_id: dict[str, CellRecord] = {}
    for rec in result.cells:
        cells_by_id[rec.cell_id] = rec
    result.cells = sorted(
        cells_by_id.values(),
        key=lambda rec: (
            cell_rounds.get(rec.cell_id, 0),
            _ROLE_SORT_ORDER.get(rec.role, 9),
            rec.task or "",
            rec.cell_id,
        ),
    )

    support_by_cid = {cid: cs.support for cid, cs in pkg_state.claims_by_id.items()}
    claims_by_id: dict[str, Claim] = {}
    for claim in result.claims:
        cs = pkg_state.claims_by_id.get(claim.claim_id)
        claims_by_id[claim.claim_id] = cs.claim if cs is not None else claim
    result.claims = sorted(
        claims_by_id.values(),
        key=lambda cl: (-support_by_cid.get(cl.claim_id, 0), cl.claim_id),
    )

    rejected_vocab = sorted(
        (row for row in result.triage if row.get("claim_id") is None),
        key=lambda row: (str(row.get("cell_id", "")), str(row.get("claim_ref", ""))),
    )
    claim_triage_by_id: dict[str, dict[str, Any]] = {}
    for row in result.triage:
        cid = row.get("claim_id")
        if cid is not None:
            updated = dict(row)
            if cid in support_by_cid:
                updated["support"] = support_by_cid[cid]
            claim_triage_by_id[str(cid)] = updated
    ordered_claim_triage = sorted(
        claim_triage_by_id.values(),
        key=lambda row: (-int(row.get("support", 0)), str(row["claim_id"])),
    )
    result.triage = [*rejected_vocab, *ordered_claim_triage]

    rels_by_id = {rel.relation_id: rel for rel in result.relations}
    result.relations = [rels_by_id[rid] for rid in sorted(rels_by_id)]

    verdicts_by_id = {jv.verdict_id: jv for jv in result.judge_verdicts}
    result.judge_verdicts = [verdicts_by_id[vid] for vid in sorted(verdicts_by_id)]

    result.judging = {cid: result.judging[cid] for cid in sorted(result.judging)}
    result.independence = {
        cid: sorted(
            rows,
            key=lambda item: (
                cell_rounds.get(str(item["verifier_cell_id"]), 0),
                str(item["verifier_cell_id"]),
            ),
        )
        for cid, rows in sorted(result.independence.items())
    }
    result.verifier_gaps = {
        cid: sorted(rows, key=lambda item: str(item.get("gap_id", "")))
        for cid, rows in sorted(result.verifier_gaps.items())
    }

    reqs_by_id = {str(req["request_id"]): req for req in result.requests}
    result.requests = [reqs_by_id[rid] for rid in sorted(reqs_by_id)]

    gaps_by_id = {gap.gap_id: gap for gap in result.gaps}
    result.gaps = [gaps_by_id[gid] for gid in sorted(gaps_by_id)]

    result.lead_entries = sorted(set(result.lead_entries))
    audit_dedup: dict[tuple[int, str, str], dict[str, Any]] = {}
    for row in result.audit_proposals:
        audit_dedup[(int(row["round"]), str(row["cell_id"]), str(row["proposal_ref"]))] = row
    result.audit_proposals = [audit_dedup[k] for k in sorted(audit_dedup)]

    seeds_dedup: dict[tuple[str, str, str], dict[str, Any]] = {}
    for seed in result.chain_seeds:
        seeds_dedup[(str(seed["package_id"]), str(seed["cell_id"]), str(seed["seed_local_id"]))] = seed
    result.chain_seeds = [seeds_dedup[k] for k in sorted(seeds_dedup)]

    poc_dedup: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in result.poc_basis:
        poc_dedup[(str(entry["claim_id"]), str(entry["cell_id"]))] = entry
    result.poc_basis = [poc_dedup[k] for k in sorted(poc_dedup)]

    cov_dedup: dict[tuple[int, str, int, str, str, str, str], dict[str, Any]] = {}
    for row in result.coverage:
        key = (
            int(row["round"]),
            str(row["package_id"]),
            0 if row.get("cell_id") is not None else 1,
            str(row.get("strategy") or ""),
            str(row.get("persona") or ""),
            str(row.get("cell_id") or ""),
            str(row.get("reason") or ""),
        )
        cov_dedup[key] = row
    result.coverage = [cov_dedup[k] for k in sorted(cov_dedup)]

    if result.hunter_assignments:
        result.hunter_assignments = {
            cid: result.hunter_assignments[cid] for cid in sorted(result.hunter_assignments)
        }
    if result.rounds:
        result.rounds = sorted(result.rounds, key=lambda r: int(r["round"]))


def _run_packages_open(
    ctx: ReviewContext,
    lane: Lane,
    coord: _StreamingCoordinator,
    to_seed: Sequence[_StreamingPackageState],
    spool_serializer: Callable[[_StreamingPackageState], Mapping[str, Any]] | None,
) -> tuple[StageTransitionEvent, ...]:
    """Every package in order, on as many threads as the shared dispatcher allows."""
    waiting = deque(to_seed)

    def next_package() -> _StreamingPackageState | None:
        # Found claims come first: no package starts while one still waits for its judging.
        if not waiting or (pipeline.judging_waiting() and not _is_aborted(ctx)):
            return None
        return waiting.popleft()

    with _lane_worker_pools(ctx, lane=lane, boosted_teams=None):
        pipeline = CooperatingStagePipeline(
            slots=model_slots,
            more_discovery=next_package,
            on_discovery=lambda item, handle: _on_streaming_discovery(coord, item, handle),
            on_reanalysis=lambda item, handle: _on_streaming_reanalysis(coord, item, handle),
            on_verify_refute=lambda item, handle: _on_streaming_verify_refute(coord, item, handle),
            on_judge_settle=lambda item, handle: _on_streaming_judge_settle(coord, item, handle),
            on_gate=lambda item, handle: _on_streaming_gate(coord, item, handle),
            spool=coord.spool,
            name_prefix=f"{lane.value}-coop",
        )
        try:
            ctx._last_streaming_pipeline = pipeline
        except AttributeError:
            pass
        return pipeline.run((), spool_serializer=spool_serializer)


def _run_packages_fixed(
    ctx: ReviewContext,
    lane: Lane,
    coord: _StreamingCoordinator,
    to_seed: Sequence[_StreamingPackageState],
    spool_serializer: Callable[[_StreamingPackageState], Mapping[str, Any]] | None,
) -> tuple[StageTransitionEvent, ...]:
    """Every package on a configured number of teams."""
    spool = coord.spool
    teams_cfg = ctx.settings.teams
    base_teams = (
        max(1, ctx.semaphore.base_slots)
        if isinstance(ctx.semaphore, CrossLaneTeamSemaphore)
        else max(1, int(teams_cfg.review_teams))
    )
    boosted_teams = (
        ctx.semaphore.boosted_slots
        if isinstance(ctx.semaphore, CrossLaneTeamSemaphore)
        else base_teams
    )
    per_team_judges = _review_workers(ctx)
    base_judging = max(2, base_teams * per_team_judges)
    boosted_judging = max(2, boosted_teams * per_team_judges)
    is_boosted_fn = (
        (lambda: ctx.semaphore.is_sibling_completed(lane))
        if isinstance(ctx.semaphore, CrossLaneTeamSemaphore)
        else (lambda: False)
    )
    poll_sec = getattr(ctx.semaphore, "poll_seconds", 0.02)
    allow_analysis_borrowing = not (
        isinstance(ctx.semaphore, CrossLaneTeamSemaphore)
        and getattr(ctx.semaphore, "_explicit_boosted_slots", False)
    )
    total_base_workers = base_teams + base_judging
    total_boosted_workers = boosted_teams + boosted_judging
    base_inflight_cap = resolve_streaming_max_inflight(total_base_workers)
    boosted_inflight_cap = max(
        base_inflight_cap,
        resolve_streaming_max_inflight(total_boosted_workers),
    )
    base_max_analysis = (
        min(
            max(1, base_inflight_cap - min(2, base_judging)),
            max(base_teams, total_base_workers - min(2, base_judging)),
        )
        if allow_analysis_borrowing else min(base_teams, base_inflight_cap)
    )
    boosted_max_analysis = (
        min(
            max(1, boosted_inflight_cap - min(2, boosted_judging)),
            max(boosted_teams, total_boosted_workers - min(2, boosted_judging)),
        )
        if allow_analysis_borrowing else min(boosted_teams, boosted_inflight_cap)
    )
    base_max_judging = min(total_base_workers, base_inflight_cap)
    boosted_max_judging = min(total_boosted_workers, boosted_inflight_cap)
    analysis_limiter = _DynamicStageLimiter(
        base_limit=base_max_analysis, boosted_limit=boosted_max_analysis,
        is_boosted=is_boosted_fn, poll_seconds=poll_sec,
    )
    judging_limiter = _DynamicStageLimiter(
        base_limit=base_max_judging, boosted_limit=boosted_max_judging,
        is_boosted=is_boosted_fn, poll_seconds=poll_sec,
    )
    coord.analysis_limiter = analysis_limiter
    coord.judging_limiter = judging_limiter
    analysis_workers = boosted_teams
    judging_workers = boosted_judging
    with _lane_worker_pools(
        ctx, lane=lane, boosted_teams=min(boosted_teams, boosted_inflight_cap),
        max_analysis_workers=boosted_max_analysis, max_judging_workers=boosted_max_judging,
    ):
        pipeline = StreamingAdjudication(
            analysis_workers=analysis_workers, judging_workers=judging_workers,
            base_analysis_workers=base_teams, base_judging_workers=base_judging,
            is_boosted=is_boosted_fn, allow_analysis_borrowing=allow_analysis_borrowing,
            poll_seconds=poll_sec, max_inflight_workers=boosted_inflight_cap,
            max_open_claims=ctx.settings.rounds.max_active_claims,
            on_discovery=lambda item, handle: _on_streaming_discovery(coord, item, handle),
            on_reanalysis=lambda item, handle: _on_streaming_reanalysis(coord, item, handle),
            on_verify_refute=lambda item, handle: _on_streaming_verify_refute(coord, item, handle),
            on_judge_settle=lambda item, handle: _on_streaming_judge_settle(coord, item, handle),
            spool=spool, name_prefix=f"{lane.value}-coop",
        )
        if isinstance(ctx.semaphore, CrossLaneTeamSemaphore):
            ctx.semaphore.add_listener(coord.notify_capacity_boost)
            ctx.semaphore.add_listener(pipeline.notify_boost)
        try:
            ctx._last_streaming_pipeline = pipeline
        except AttributeError:
            pass
        return pipeline.run(to_seed, spool_serializer=spool_serializer)


def _run_packages_streaming(
    ctx: ReviewContext,
    lane: Lane,
    ordered: Sequence[PackageWork],
    *,
    launches: int,
    spool_root: Path | None,
) -> list[TeamResult]:
    pkg_states: list[_StreamingPackageState] = []
    to_seed: list[_StreamingPackageState] = []
    for index, work in enumerate(ordered):
        ps = _new_streaming_package_state(
            ctx,
            index,
            work,
            launch=index < launches,
            not_launched_reason=_allocation_exhausted(lane, launches),
        )
        pkg_states.append(ps)
        if not ps.launch or _is_aborted(ctx) or (not to_seed and _fast_drain_exhaustion(ctx, work) is not None):
            _fast_resolve_unlaunched_package(ps)
            _canonicalize_team_result(ps)
        else:
            to_seed.append(ps)

    transitions: tuple[StageTransitionEvent, ...] = ()
    spool: AtomicMaildirSpool | None = None
    if to_seed:
        if spool_root is not None:
            spool = _open_maildir_spool(spool_root)
        coord = _StreamingCoordinator(ctx, lane, spool)
        coord.packages_total = len(ordered)
        coord.packages_done = len(ordered) - len(to_seed)
        try:
            ctx._last_streaming_coordinator = coord
        except AttributeError:
            pass
        run_packages = _run_packages_open if isinstance(ctx.semaphore, OpenTeamSemaphore) else _run_packages_fixed
        transitions = run_packages(
            ctx, lane, coord, to_seed,
            (lambda ps: {"kind": "discovery", "package_id": ps.work.package_id, "lane": lane.value})
            if spool is not None else None,
        )
        # Worker pools & CLI daemons have exited; reconcile package state purely in Python.
        by_package: dict[str, list[StageTransitionEvent]] = defaultdict(list)
        for event in transitions:
            by_package[event.package_id].append(event)
        for ps in to_seed:
            # An event without a package belongs to all of them: then each package picks its own from the whole list.
            _finalize_streaming_package(
                ps, transitions if "" in by_package else tuple(by_package[ps.work.package_id]))

    try:
        ctx._last_stage_transitions = transitions
        ctx._last_spool_root = spool_root if spool is not None else None
    except AttributeError:
        pass
    return [ps.result for ps in pkg_states]


def _run_team_streaming(
    ctx: ReviewContext,
    work: PackageWork,
    *,
    launch: bool,
    not_launched_reason: str = "",
) -> TeamResult:
    ps = _new_streaming_package_state(
        ctx, 0, work, launch=launch, not_launched_reason=not_launched_reason
    )
    if _fast_resolve_unlaunched_package(ps):
        _canonicalize_team_result(ps)
        return ps.result

    receipts_root = getattr(ctx, "receipts_root", None)
    spool_root = (
        receipts_root.parent / "handoff-spool" / f"{work.package_id}-{uuid4().hex[:8]}"
        if isinstance(receipts_root, Path)
        else None
    )
    spool = _open_maildir_spool(spool_root) if spool_root is not None else None
    coord = _StreamingCoordinator(ctx, work.lane, spool)
    teams_cfg = ctx.settings.teams
    judging_workers = max(2, _review_workers(ctx))
    team_inflight_cap = resolve_streaming_max_inflight(1 + judging_workers)
    max_team_analysis = min(
        max(1, team_inflight_cap - min(2, judging_workers)),
        max(1, 1 + judging_workers - min(2, judging_workers)),
    )
    max_team_judging = min(1 + judging_workers, team_inflight_cap)
    with _lane_worker_pools(
        ctx, lane=work.lane, boosted_teams=1,
        max_analysis_workers=max_team_analysis,
        max_judging_workers=max_team_judging,
    ):
        pipeline = StreamingAdjudication(
            analysis_workers=1,
            judging_workers=judging_workers,
            max_inflight_workers=team_inflight_cap,
            on_discovery=lambda item, handle: _on_streaming_discovery(coord, item, handle),
            on_reanalysis=lambda item, handle: _on_streaming_reanalysis(coord, item, handle),
            on_verify_refute=lambda item, handle: _on_streaming_verify_refute(coord, item, handle),
            on_judge_settle=lambda item, handle: _on_streaming_judge_settle(coord, item, handle),
            spool=spool,
            name_prefix=f"{work.lane.value}-team-coop",
        )
        transitions = pipeline.run(
            [ps],
            spool_serializer=(
                (lambda item: {"kind": "discovery", "package_id": item.work.package_id, "lane": work.lane.value})
                if spool is not None
                else None
            ),
        )
    _finalize_streaming_package(ps, transitions)
    try:
        ctx._last_stage_transitions = transitions
        ctx._last_spool_root = spool_root
    except AttributeError:
        pass
    return ps.result


_DEFAULT_RUN_TEAM = run_team
_DEFAULT_RUN_ROUNDS = _run_rounds
_DEFAULT_NORMALIZE = _normalize
