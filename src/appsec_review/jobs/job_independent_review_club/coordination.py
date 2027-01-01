"""Attempt-scoped SQLite component board, assignment ledger, and inbox store.

``ClubCoordinationStore`` owns all mutable coordination state for one ``job_independent_review_club``
attempt on persistent Linux storage (`WAL` + `synchronous=FULL` + `foreign_keys=ON`). Model workers
never receive SQL access or database paths: all reads and mutations happen inside trusted Python
guarded by ``threading.RLock()``, explicit ``BEGIN IMMEDIATE`` transactions, authenticated
``ExecutionToken`` handles, and recipient ``CellCapability`` checks.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
import contextlib
from dataclasses import dataclass, field, replace
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
import threading
import time
from typing import Any

from appsec_review.review.capability import CellCapability, TOOL_OBSERVATION_PREFIX
from appsec_review.review.independent_club import (
    AreaState,
    AssignmentLifecycle,
    CLUB_ROLES,
    ComponentBoardItem,
    FactOrigin,
    FailureLayer,
    InboxDeliveryState,
    InboxKind,
    LOGICAL_ID_RE,
    OPAQUE_ASSIGNMENT_RE,
    OPAQUE_ATTEMPT_RE,
    OPAQUE_MESSAGE_RE,
    OPAQUE_PARTICIPANT_RE,
    OPAQUE_TEAM_RE,
    PiiMetadataRef,
    ReadingDirection,
    SealedObservation,
    SelectionProvenance,
    canonical_digest,
    source_ranges_from,
)
from appsec_review.review.models import IntegrityError, Role
from appsec_review.review.secret_redaction import redact_message_for_people, redact_prose_for_request
from appsec_review.stall import StallClock

CLUB_MANAGER_ROLE = "club_manager"
_NS_PER_SECOND = 1_000_000_000
_MAX_MESSAGE_SUBJECT_CHARS = 256
_MAX_MESSAGE_BODY_CHARS = 4000
_MAX_REASON_CHARS = 2000

_DIRECTION_FOR_REVIEWER_ROLE: Mapping[Role, ReadingDirection] = {
    Role.CLUB_OUTSIDE_IN_REVIEWER: ReadingDirection.OUTSIDE_IN,
    Role.CLUB_INSIDE_OUT_REVIEWER: ReadingDirection.INSIDE_OUT,
}

_FINALIZE_FAILURE_LAYERS: Mapping[AssignmentLifecycle, FailureLayer] = {
    AssignmentLifecycle.SIGNED_OFF_FINAL: FailureLayer.NONE,
    AssignmentLifecycle.NO_CLAIM: FailureLayer.NONE,
    AssignmentLifecycle.WRAPPER_FAILED: FailureLayer.WRAPPER,
    AssignmentLifecycle.CLI_FAILED: FailureLayer.CLI,
    AssignmentLifecycle.MODEL_FAILED: FailureLayer.MODEL,
    AssignmentLifecycle.SCHEMA_FAILED: FailureLayer.SCHEMA,
}

_DDL = """
CREATE TABLE IF NOT EXISTS club_session (
    session_id INTEGER PRIMARY KEY CHECK (session_id = 1),
    run_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    started_at_ns INTEGER NOT NULL,
    original_deadline_ns INTEGER NOT NULL,
    club_deadline_seconds INTEGER NOT NULL CHECK (club_deadline_seconds >= 0),
    stage_stall_seconds INTEGER NOT NULL DEFAULT 0 CHECK (stage_stall_seconds >= 0),
    worker_assignment_timeout_seconds INTEGER NOT NULL CHECK (worker_assignment_timeout_seconds >= 1),
    closed_at_ns INTEGER,
    inflight_count INTEGER NOT NULL DEFAULT 0 CHECK (inflight_count >= 0),
    max_concurrent_inflight_observed INTEGER NOT NULL DEFAULT 0 CHECK (max_concurrent_inflight_observed >= 0),
    area_claim_collisions INTEGER NOT NULL DEFAULT 0 CHECK (area_claim_collisions >= 0),
    deduplicated_resubmissions INTEGER NOT NULL DEFAULT 0 CHECK (deduplicated_resubmissions >= 0),
    expired_post_deadline_skips INTEGER NOT NULL DEFAULT 0 CHECK (expired_post_deadline_skips >= 0),
    recipient_access_denials INTEGER NOT NULL DEFAULT 0 CHECK (recipient_access_denials >= 0),
    next_sequence INTEGER NOT NULL DEFAULT 1 CHECK (next_sequence >= 1),
    id_hmac_key_hex TEXT NOT NULL,
    token_hmac_key_hex TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS teams (
    team_id TEXT PRIMARY KEY,
    team_index INTEGER NOT NULL UNIQUE CHECK (team_index >= 0),
    registered_at_ns INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS participants (
    participant_id TEXT PRIMARY KEY,
    team_id TEXT REFERENCES teams(team_id) ON DELETE RESTRICT,
    role TEXT NOT NULL,
    registered_at_ns INTEGER NOT NULL,
    UNIQUE (team_id, role)
);

CREATE TABLE IF NOT EXISTS component_board (
    area_id TEXT PRIMARY KEY,
    component_id TEXT NOT NULL,
    name TEXT NOT NULL,
    ownership TEXT NOT NULL,
    untagged_first_party INTEGER NOT NULL CHECK (untagged_first_party IN (0, 1)),
    selection_provenance TEXT NOT NULL,
    behavior_tags_json TEXT NOT NULL,
    available_sources_json TEXT NOT NULL,
    missing_sources_json TEXT NOT NULL,
    shared_boundaries_json TEXT NOT NULL,
    pii_metadata_json TEXT NOT NULL,
    entity_ids_json TEXT NOT NULL,
    graph_scopes_json TEXT NOT NULL,
    source_paths_json TEXT NOT NULL,
    source_ranges_json TEXT NOT NULL DEFAULT '[]',
    outside_input_json TEXT NOT NULL DEFAULT '[]',
    same_source_json TEXT NOT NULL DEFAULT '[]',
    state TEXT NOT NULL CHECK (state IN ('available', 'assigned', 'closed')),
    claimed_by_team TEXT REFERENCES teams(team_id) ON DELETE RESTRICT,
    claimed_by_participant TEXT REFERENCES participants(participant_id) ON DELETE RESTRICT,
    selection_reason TEXT,
    claimed_at_ns INTEGER,
    closed_at_ns INTEGER
);

CREATE TABLE IF NOT EXISTS cross_team_collaborations (
    collaboration_id TEXT PRIMARY KEY,
    team_id TEXT NOT NULL REFERENCES teams(team_id) ON DELETE RESTRICT,
    lead_participant_id TEXT NOT NULL REFERENCES participants(participant_id) ON DELETE RESTRICT,
    primary_area_id TEXT NOT NULL,
    boundary_area_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    recorded_at_ns INTEGER NOT NULL,
    UNIQUE (team_id, primary_area_id, boundary_area_id, reason)
);

CREATE TABLE IF NOT EXISTS assignments (
    assignment_id TEXT PRIMARY KEY,
    logical_key TEXT NOT NULL UNIQUE,
    participant_id TEXT NOT NULL REFERENCES participants(participant_id) ON DELETE RESTRICT,
    team_id TEXT REFERENCES teams(team_id) ON DELETE RESTRICT,
    role TEXT NOT NULL,
    area_id TEXT NOT NULL,
    phase_name TEXT NOT NULL,
    lifecycle TEXT NOT NULL,
    failure_layer TEXT NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    latest_attempt_id TEXT,
    final_payload_json TEXT,
    final_payload_sha256 TEXT,
    error_detail TEXT,
    created_at_ns INTEGER NOT NULL,
    updated_at_ns INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS assignment_attempts (
    execution_attempt_id TEXT PRIMARY KEY,
    assignment_id TEXT NOT NULL REFERENCES assignments(assignment_id) ON DELETE RESTRICT,
    attempt_number INTEGER NOT NULL CHECK (attempt_number >= 1),
    participant_id TEXT NOT NULL REFERENCES participants(participant_id) ON DELETE RESTRICT,
    lifecycle TEXT NOT NULL,
    failure_layer TEXT NOT NULL,
    effective_timeout_seconds INTEGER NOT NULL CHECK (effective_timeout_seconds >= 0),
    inflight_active INTEGER NOT NULL CHECK (inflight_active IN (0, 1)),
    dispatched_at_ns INTEGER NOT NULL,
    returned_at_ns INTEGER,
    included_at_ns INTEGER,
    included_in_attempt_id TEXT,
    finalized_at_ns INTEGER,
    return_payload_json TEXT,
    return_payload_sha256 TEXT,
    receipt_sha256 TEXT,
    final_payload_json TEXT,
    error_detail TEXT,
    UNIQUE (assignment_id, attempt_number)
);

CREATE TABLE IF NOT EXISTS sealed_observations (
    observation_id TEXT PRIMARY KEY,
    team_id TEXT NOT NULL REFERENCES teams(team_id) ON DELETE RESTRICT,
    area_id TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('outside_in', 'inside_out')),
    participant_id TEXT NOT NULL REFERENCES participants(participant_id) ON DELETE RESTRICT,
    assignment_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    persona TEXT NOT NULL,
    prediction TEXT NOT NULL,
    observation_summary TEXT NOT NULL,
    citations_json TEXT NOT NULL,
    strongest_counterevidence TEXT NOT NULL,
    counterevidence_citations_json TEXT NOT NULL,
    uncertainty_and_limits TEXT NOT NULL,
    missing_fact TEXT,
    missing_supplier TEXT,
    fact_origin TEXT NOT NULL CHECK (fact_origin = 'independent'),
    sealed_at_ns INTEGER NOT NULL,
    seal_sha256 TEXT NOT NULL,
    UNIQUE (team_id, area_id, direction)
);

CREATE TABLE IF NOT EXISTS observed_facts (
    fact_id INTEGER PRIMARY KEY AUTOINCREMENT,
    team_id TEXT NOT NULL REFERENCES teams(team_id) ON DELETE RESTRICT,
    area_id TEXT NOT NULL,
    participant_id TEXT NOT NULL REFERENCES participants(participant_id) ON DELETE RESTRICT,
    citation_id TEXT NOT NULL,
    fact_origin TEXT NOT NULL CHECK (fact_origin IN ('independent', 'collaborative')),
    source_record_id TEXT NOT NULL,
    recorded_at_ns INTEGER NOT NULL,
    UNIQUE (team_id, area_id, participant_id, citation_id, fact_origin)
);

CREATE TABLE IF NOT EXISTS inbox_messages (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id TEXT NOT NULL UNIQUE,
    inbox_kind TEXT NOT NULL CHECK (inbox_kind IN ('team_inbox', 'cross_team_inbox')),
    logical_key TEXT NOT NULL UNIQUE,
    sender_participant_id TEXT NOT NULL REFERENCES participants(participant_id) ON DELETE RESTRICT,
    sender_team_id TEXT NOT NULL REFERENCES teams(team_id) ON DELETE RESTRICT,
    recipient_participant_id TEXT REFERENCES participants(participant_id) ON DELETE RESTRICT,
    recipient_team_id TEXT REFERENCES teams(team_id) ON DELETE RESTRICT,
    area_id TEXT,
    target_area_id TEXT,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    citations_json TEXT NOT NULL,
    allowed_citations_json TEXT,
    withheld_ungranted_citations_json TEXT NOT NULL DEFAULT '[]',
    delivery_state TEXT NOT NULL CHECK (
        delivery_state IN (
            'queued',
            'included_in_dispatched_turn',
            'answered',
            'unanswered_at_cutoff',
            'denied_access'
        )
    ),
    answer_message_id TEXT,
    answer_body TEXT,
    answer_citations_json TEXT,
    queued_at_ns INTEGER NOT NULL,
    delivered_at_ns INTEGER,
    answered_at_ns INTEGER,
    cutoff_at_ns INTEGER
);

CREATE TABLE IF NOT EXISTS inbox_access_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id TEXT NOT NULL REFERENCES inbox_messages(message_id) ON DELETE RESTRICT,
    sender_participant_id TEXT NOT NULL REFERENCES participants(participant_id) ON DELETE RESTRICT,
    recipient_participant_id TEXT NOT NULL REFERENCES participants(participant_id) ON DELETE RESTRICT,
    event_state TEXT NOT NULL CHECK (event_state = 'denied_access'),
    all_citations_unauthorized INTEGER NOT NULL CHECK (all_citations_unauthorized IN (0, 1)),
    withheld_count INTEGER NOT NULL CHECK (withheld_count >= 1),
    withheld_ungranted_citations_json TEXT NOT NULL,
    capability_sha256 TEXT NOT NULL,
    recorded_at_ns INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_component_board_state
    ON component_board(state);
CREATE INDEX IF NOT EXISTS idx_assignments_team_lifecycle
    ON assignments (team_id, lifecycle);
CREATE INDEX IF NOT EXISTS idx_attempts_assignment
    ON assignment_attempts (assignment_id, attempt_number);
CREATE INDEX IF NOT EXISTS idx_sealed_obs_team_area
    ON sealed_observations (team_id, area_id);
CREATE INDEX IF NOT EXISTS idx_inbox_recipient_state
    ON inbox_messages (recipient_participant_id, delivery_state, sequence);
CREATE INDEX IF NOT EXISTS idx_inbox_target_area_state
    ON inbox_messages (target_area_id, delivery_state, sequence);
"""


def _canonical_json_str(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _role_str(role: Role | str) -> str:
    return role.value if isinstance(role, Role) else str(role)


def _require_nonempty_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _validate_citations(citations: Sequence[str], *, field_name: str = "citations") -> tuple[str, ...]:
    if isinstance(citations, (str, bytes)):
        raise IntegrityError(f"{field_name} must be a sequence of logical identities, not a string")
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in citations:
        if not isinstance(item, str) or not LOGICAL_ID_RE.fullmatch(item):
            raise IntegrityError(f"{field_name} contains non-logical identity: {item!r}")
        if item.startswith(TOOL_OBSERVATION_PREFIX):
            raise IntegrityError(f"{field_name} contains forbidden SAST tool_observation identity")
        if item not in seen:
            seen.add(item)
            cleaned.append(item)
    return tuple(cleaned)


@dataclass(frozen=True, slots=True)
class ExecutionToken:
    """Store-issued capability authenticating a participant's identity, team, and role."""

    participant_id: str
    team_id: str | None
    role: Role | str
    _secret_tag: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class TeamRegistration:
    """Opaque team identity and authenticated execution tokens for one four-role club team."""

    team_index: int
    team_id: str
    lead: ExecutionToken
    outside_in: ExecutionToken
    inside_out: ExecutionToken
    blue: ExecutionToken

    def tokens(self) -> tuple[ExecutionToken, ExecutionToken, ExecutionToken, ExecutionToken]:
        return (self.lead, self.outside_in, self.inside_out, self.blue)

    def token_for_role(self, role: Role) -> ExecutionToken:
        by_role = {
            Role.CLUB_TEAM_LEAD: self.lead,
            Role.CLUB_OUTSIDE_IN_REVIEWER: self.outside_in,
            Role.CLUB_INSIDE_OUT_REVIEWER: self.inside_out,
            Role.CLUB_BLUE_CHALLENGER: self.blue,
        }
        if role not in by_role:
            raise IntegrityError(f"unsupported club team role: {role!r}")
        return by_role[role]


@dataclass(frozen=True, slots=True)
class AssignmentLease:
    """Persist-before-acknowledge lease returned by :meth:`ClubCoordinationStore.begin_assignment`."""

    assignment_id: str
    execution_attempt_id: str | None
    logical_key: str
    participant_id: str
    team_id: str | None
    role: Role | str
    area_id: str
    phase_name: str
    allowed: bool
    lifecycle: AssignmentLifecycle
    effective_timeout_seconds: int
    remaining_club_seconds: float
    attempt_number: int = 0
    deduplicated: bool = False
    cached_payload: Mapping[str, Any] | None = None
    failure_layer: FailureLayer = FailureLayer.NONE

    @property
    def attempt_id(self) -> str | None:
        return self.execution_attempt_id


class ClubCoordinationStore:
    """Thread-safe, attempt-scoped SQLite component board, assignment ledger, and inbox store."""

    def __init__(
        self,
        db_path: Path,
        *,
        run_id: str,
        attempt_id: str,
        club_deadline_seconds: int = 1800,
        stage_stall_seconds: int = 0,
        worker_assignment_timeout_seconds: int = 900,
        clock_ns: Callable[[], int] = time.monotonic_ns,
    ) -> None:
        """Open the store of one attempt; a time limit of 0 is off, and at least one of the two is needed."""
        for name, seconds in (("club_deadline_seconds", club_deadline_seconds),
                              ("stage_stall_seconds", stage_stall_seconds)):
            if type(seconds) is not int or seconds < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if not club_deadline_seconds and not stage_stall_seconds:
            raise ValueError("a club needs club_deadline_seconds or stage_stall_seconds")
        if type(worker_assignment_timeout_seconds) is not int or worker_assignment_timeout_seconds < 1:
            raise ValueError("worker_assignment_timeout_seconds must be a positive integer")
        self._db_path = Path(db_path)
        self._run_id = _require_nonempty_str(run_id, "run_id")
        self._attempt_id = _require_nonempty_str(attempt_id, "attempt_id")
        self._clock_ns = clock_ns
        self._lock = threading.RLock()
        self._tx_depth = 0
        self._closed_conn = False

        is_memory = str(self._db_path) == ":memory:"
        if not is_memory:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)

        self._conn = sqlite3.connect(
            str(self._db_path),
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        try:
            self._configure_pragmas()
            if not is_memory and self._db_path.exists():
                with contextlib.suppress(OSError):
                    self._db_path.chmod(0o600)
            self._initialize_or_reload_session(
                club_deadline_seconds=club_deadline_seconds,
                stage_stall_seconds=stage_stall_seconds,
                worker_assignment_timeout_seconds=worker_assignment_timeout_seconds,
            )
        except BaseException:
            self._conn.close()
            self._closed_conn = True
            raise

    def _configure_pragmas(self) -> None:
        self._conn.execute("PRAGMA busy_timeout = 30000")
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA synchronous = FULL")
        self._conn.execute("PRAGMA foreign_keys = ON")
        fk_enabled = self._conn.execute("PRAGMA foreign_keys").fetchone()[0]
        if int(fk_enabled) != 1:
            raise IntegrityError("SQLite foreign_keys enforcement could not be enabled")

    def _require_open(self) -> sqlite3.Connection:
        if self._closed_conn:
            raise IntegrityError("ClubCoordinationStore connection is closed")
        return self._conn

    @contextlib.contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._require_open()
            if self._tx_depth == 0:
                conn.execute("BEGIN IMMEDIATE")
            self._tx_depth += 1
            try:
                yield conn
            except BaseException:
                self._tx_depth -= 1
                if self._tx_depth == 0 and conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            else:
                self._tx_depth -= 1
                if self._tx_depth == 0 and conn.in_transaction:
                    conn.execute("COMMIT")

    @contextlib.contextmanager
    def _read_tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._require_open()
            started_here = self._tx_depth == 0 and not conn.in_transaction
            if started_here:
                conn.execute("BEGIN DEFERRED")
            self._tx_depth += 1
            try:
                yield conn
            finally:
                self._tx_depth -= 1
                if started_here and conn.in_transaction:
                    conn.execute("COMMIT")

    def _initialize_or_reload_session(
        self,
        *,
        club_deadline_seconds: int,
        stage_stall_seconds: int,
        worker_assignment_timeout_seconds: int,
    ) -> None:
        with self._write_tx() as conn:
            for statement in _DDL.strip().split(";"):
                stmt = statement.strip()
                if stmt:
                    conn.execute(stmt)

            inbox_cols = {
                str(col["name"])
                for col in conn.execute("PRAGMA table_info(inbox_messages)").fetchall()
            }
            if "answer_body" not in inbox_cols:
                conn.execute("ALTER TABLE inbox_messages ADD COLUMN answer_body TEXT")
            if "answer_citations_json" not in inbox_cols:
                conn.execute("ALTER TABLE inbox_messages ADD COLUMN answer_citations_json TEXT")
            board_cols = {str(col["name"]) for col in conn.execute("PRAGMA table_info(component_board)").fetchall()}
            for column in ("source_ranges_json", "outside_input_json", "same_source_json"):
                if column not in board_cols:
                    conn.execute(f"ALTER TABLE component_board ADD COLUMN {column} TEXT NOT NULL DEFAULT '[]'")

            session_cols = {
                str(col["name"])
                for col in conn.execute("PRAGMA table_info(club_session)").fetchall()
            }
            if "stage_stall_seconds" not in session_cols:
                conn.execute(
                    "ALTER TABLE club_session ADD COLUMN stage_stall_seconds INTEGER NOT NULL DEFAULT 0"
                )

            row = conn.execute("SELECT * FROM club_session WHERE session_id = 1").fetchone()
            if row is None:
                now_ns = int(self._clock_ns())
                original_deadline_ns = now_ns + _NS_PER_SECOND * min(
                    seconds for seconds in (club_deadline_seconds, stage_stall_seconds) if seconds
                )
                # The same IDs in every attempt of a run: requests hold them, and a paid answer is reused
                # for an identical request only. Tokens stay secret and belong to one attempt.
                id_key_hex = hashlib.sha256(f"independent-review-club/ids/1|{self._run_id}".encode("utf-8")).hexdigest()
                token_key_hex = secrets.token_hex(32)
                conn.execute(
                    """
                    INSERT INTO club_session (
                        session_id,
                        run_id,
                        attempt_id,
                        started_at_ns,
                        original_deadline_ns,
                        club_deadline_seconds,
                        stage_stall_seconds,
                        worker_assignment_timeout_seconds,
                        id_hmac_key_hex,
                        token_hmac_key_hex
                    ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        self._run_id,
                        self._attempt_id,
                        now_ns,
                        original_deadline_ns,
                        club_deadline_seconds,
                        stage_stall_seconds,
                        worker_assignment_timeout_seconds,
                        id_key_hex,
                        token_key_hex,
                    ),
                )
                self._started_at_ns = now_ns
                self._club_deadline_seconds = club_deadline_seconds
                self._stage_stall_seconds = stage_stall_seconds
                self._worker_assignment_timeout_seconds = worker_assignment_timeout_seconds
                self._id_hmac_key = bytes.fromhex(id_key_hex)
                self._token_hmac_key = bytes.fromhex(token_key_hex)
            else:
                if row["run_id"] != self._run_id or row["attempt_id"] != self._attempt_id:
                    raise IntegrityError(
                        "ClubCoordinationStore db_path belongs to a different run_id or attempt_id"
                    )
                self._started_at_ns = int(row["started_at_ns"])
                original_deadline_ns = int(row["original_deadline_ns"])
                self._club_deadline_seconds = int(row["club_deadline_seconds"])
                self._stage_stall_seconds = int(row["stage_stall_seconds"])
                self._worker_assignment_timeout_seconds = int(row["worker_assignment_timeout_seconds"])
                self._id_hmac_key = bytes.fromhex(row["id_hmac_key_hex"])
                self._token_hmac_key = bytes.fromhex(row["token_hmac_key_hex"])
            self._total_deadline_ns = (
                self._started_at_ns + self._club_deadline_seconds * _NS_PER_SECOND
                if self._club_deadline_seconds else None
            )
            self._stall = (
                StallClock(
                    self._stage_stall_seconds,
                    clock=lambda: self._clock_ns() / _NS_PER_SECOND,
                    remaining=(original_deadline_ns - int(self._clock_ns())) / _NS_PER_SECOND,
                )
                if self._stage_stall_seconds else None
            )

    def close(self) -> None:
        with self._lock:
            if not self._closed_conn:
                self._conn.close()
                self._closed_conn = True

    def __enter__(self) -> "ClubCoordinationStore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def pragma_snapshot(self) -> dict[str, Any]:
        with self._read_tx() as conn:
            journal_mode = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
            synchronous = int(conn.execute("PRAGMA synchronous").fetchone()[0])
            foreign_keys = int(conn.execute("PRAGMA foreign_keys").fetchone()[0])
        return {
            "journal_mode": journal_mode,
            "synchronous": synchronous,
            "foreign_keys": foreign_keys,
        }

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def attempt_id(self) -> str:
        return self._attempt_id

    @property
    def started_at_ns(self) -> int:
        return self._started_at_ns

    @property
    def original_deadline_ns(self) -> int:
        """When the club ends: its total limit, or earlier when nothing finishes until the stall limit.

        With a stall limit this moves on with every finished call, here and in the database column.
        """
        ends = [] if self._total_deadline_ns is None else [self._total_deadline_ns]
        if self._stall is not None:
            ends.append(round(self._stall.deadline() * _NS_PER_SECOND))
        return min(ends)

    def record_progress(self) -> None:
        """Some work of the club finished, so the stall limit starts again."""
        if self._stall is None:
            return
        self._stall.progress()
        # The clock above decides. A busy database must not cost the answer that was just paid for; the next
        # finished call writes the column again.
        with contextlib.suppress(sqlite3.OperationalError), self._write_tx() as conn:
            conn.execute(
                "UPDATE club_session SET original_deadline_ns = ? WHERE session_id = 1",
                (self.original_deadline_ns,),
            )

    @property
    def club_deadline_seconds(self) -> int:
        return self._club_deadline_seconds

    @property
    def stage_stall_seconds(self) -> int:
        return self._stage_stall_seconds

    @property
    def worker_assignment_timeout_seconds(self) -> int:
        return self._worker_assignment_timeout_seconds

    def _session_counter(self, column: str) -> int:
        with self._read_tx() as conn:
            row = conn.execute(f"SELECT {column} FROM club_session WHERE session_id = 1").fetchone()
            return int(row[0]) if row is not None else 0

    @property
    def inflight_count(self) -> int:
        return self._session_counter("inflight_count")

    @property
    def max_concurrent_inflight_observed(self) -> int:
        return self._session_counter("max_concurrent_inflight_observed")

    @property
    def area_claim_collisions(self) -> int:
        return self._session_counter("area_claim_collisions")

    @property
    def deduplicated_resubmissions(self) -> int:
        return self._session_counter("deduplicated_resubmissions")

    @property
    def expired_post_deadline_skips(self) -> int:
        return self._session_counter("expired_post_deadline_skips")

    @property
    def recipient_access_denials(self) -> int:
        return self._session_counter("recipient_access_denials")

    def remaining_seconds(self) -> float:
        if self._stall is not None and self._stall.expired():
            return 0.0
        remaining_ns = self.original_deadline_ns - int(self._clock_ns())
        return max(0.0, remaining_ns / _NS_PER_SECOND)

    def is_expired(self) -> bool:
        return self.remaining_seconds() <= 0

    def total_limit_reached(self) -> bool:
        return self._total_deadline_ns is not None and int(self._clock_ns()) >= self._total_deadline_ns

    def effective_worker_timeout(self) -> int:
        """The limit of one call: cut to what is left of the total limit, never to the stall limit."""
        if self.is_expired():
            return 0
        if self._total_deadline_ns is None:
            return self._worker_assignment_timeout_seconds
        remaining_ns = self._total_deadline_ns - int(self._clock_ns())
        return min(self._worker_assignment_timeout_seconds, max(0, int(remaining_ns / _NS_PER_SECOND)))

    def _derive_id(self, prefix: str, hex_chars: int, material: str) -> str:
        digest = hmac.new(self._id_hmac_key, material.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{prefix}_{digest[:hex_chars]}"

    def _next_seq(self, conn: sqlite3.Connection) -> int:
        row = conn.execute("SELECT next_sequence FROM club_session WHERE session_id = 1").fetchone()
        seq = int(row["next_sequence"])
        conn.execute("UPDATE club_session SET next_sequence = ? WHERE session_id = 1", (seq + 1,))
        return seq

    def _compute_token_tag(self, participant_id: str, team_id: str | None, role: Role | str) -> str:
        payload = _canonical_json_str({
            "run_id": self._run_id,
            "attempt_id": self._attempt_id,
            "participant_id": participant_id,
            "team_id": team_id,
            "role": _role_str(role),
        })
        return hmac.new(self._token_hmac_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def _issue_token(self, participant_id: str, team_id: str | None, role: Role | str) -> ExecutionToken:
        if not OPAQUE_PARTICIPANT_RE.fullmatch(participant_id):
            raise IntegrityError(f"generated participant_id violated opaque format: {participant_id!r}")
        if team_id is not None and not OPAQUE_TEAM_RE.fullmatch(team_id):
            raise IntegrityError(f"generated team_id violated opaque format: {team_id!r}")
        tag = self._compute_token_tag(participant_id, team_id, role)
        return ExecutionToken(
            participant_id=participant_id,
            team_id=team_id,
            role=role,
            _secret_tag=tag,
        )

    def _authenticate_token(
        self,
        conn: sqlite3.Connection,
        token: Any,
        *,
        required_role: Role | str | None = None,
        allowed_roles: Sequence[Role | str] | None = None,
        require_team: bool = False,
    ) -> sqlite3.Row:
        if not isinstance(token, ExecutionToken):
            raise IntegrityError("operation requires an authenticated ExecutionToken")
        if not isinstance(token.participant_id, str) or not OPAQUE_PARTICIPANT_RE.fullmatch(token.participant_id):
            raise IntegrityError("forged or malformed participant_id in ExecutionToken")
        if token.team_id is not None and (
            not isinstance(token.team_id, str) or not OPAQUE_TEAM_RE.fullmatch(token.team_id)
        ):
            raise IntegrityError("forged or malformed team_id in ExecutionToken")
        if not isinstance(token._secret_tag, str) or not token._secret_tag:
            raise IntegrityError("missing authentication tag in ExecutionToken")
        if isinstance(required_role, Role) and token.role is not required_role:
            raise IntegrityError(f"operation requires role {required_role.value}")
        if isinstance(required_role, str) and not isinstance(required_role, Role) and _role_str(token.role) != required_role:
            raise IntegrityError(f"operation requires role {required_role}")
        if allowed_roles is not None and token.role not in allowed_roles and _role_str(token.role) not in {
            _role_str(item) for item in allowed_roles
        }:
            raise IntegrityError("ExecutionToken role is not permitted for this operation")
        if require_team and token.team_id is None:
            raise IntegrityError("operation requires a team-scoped ExecutionToken")

        expected_tag = self._compute_token_tag(token.participant_id, token.team_id, token.role)
        if not hmac.compare_digest(token._secret_tag, expected_tag):
            raise IntegrityError("forged or mismatched ExecutionToken signature")

        row = conn.execute(
            "SELECT participant_id, team_id, role FROM participants WHERE participant_id = ?",
            (token.participant_id,),
        ).fetchone()
        if row is None:
            raise IntegrityError("ExecutionToken references an unregistered participant")
        if row["team_id"] != token.team_id or row["role"] != _role_str(token.role):
            raise IntegrityError("ExecutionToken attributes disagree with persisted participant record")
        return row

    def register_manager(self) -> ExecutionToken:
        participant_id = self._derive_id(
            "ptc",
            24,
            f"participant|{self._run_id}|manager",
        )
        with self._write_tx() as conn:
            existing = conn.execute(
                "SELECT participant_id, team_id, role FROM participants WHERE participant_id = ?",
                (participant_id,),
            ).fetchone()
            if existing is None:
                conn.execute(
                    "INSERT INTO participants (participant_id, team_id, role, registered_at_ns) VALUES (?, NULL, ?, ?)",
                    (participant_id, CLUB_MANAGER_ROLE, int(self._clock_ns())),
                )
            elif existing["team_id"] is not None or existing["role"] != CLUB_MANAGER_ROLE:
                raise IntegrityError("persisted manager participant record is inconsistent")
        return self._issue_token(participant_id, None, CLUB_MANAGER_ROLE)

    def register_team(self, team_index: int) -> TeamRegistration:
        if type(team_index) is not int or team_index < 0:
            raise ValueError("team_index must be a non-negative integer")
        team_id = self._derive_id(
            "tm",
            16,
            f"team|{self._run_id}|{team_index}",
        )
        if not OPAQUE_TEAM_RE.fullmatch(team_id):
            raise IntegrityError(f"generated team_id violated opaque format: {team_id!r}")

        tokens_by_role: dict[Role, ExecutionToken] = {}
        with self._write_tx() as conn:
            now_ns = int(self._clock_ns())
            conn.execute(
                """
                INSERT INTO teams (team_id, team_index, registered_at_ns)
                VALUES (?, ?, ?)
                ON CONFLICT(team_id) DO NOTHING
                """,
                (team_id, team_index, now_ns),
            )
            team_row = conn.execute(
                "SELECT team_index FROM teams WHERE team_id = ?",
                (team_id,),
            ).fetchone()
            if team_row is None or int(team_row["team_index"]) != team_index:
                raise IntegrityError("team registration index collision")

            for role in CLUB_ROLES:
                participant_id = self._derive_id(
                    "ptc",
                    24,
                    f"participant|{self._run_id}|team:{team_index}:{role.value}",
                )
                conn.execute(
                    """
                    INSERT INTO participants (participant_id, team_id, role, registered_at_ns)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(participant_id) DO NOTHING
                    """,
                    (participant_id, team_id, role.value, now_ns),
                )
                tokens_by_role[role] = self._issue_token(participant_id, team_id, role)

        return TeamRegistration(
            team_index=team_index,
            team_id=team_id,
            lead=tokens_by_role[Role.CLUB_TEAM_LEAD],
            outside_in=tokens_by_role[Role.CLUB_OUTSIDE_IN_REVIEWER],
            inside_out=tokens_by_role[Role.CLUB_INSIDE_OUT_REVIEWER],
            blue=tokens_by_role[Role.CLUB_BLUE_CHALLENGER],
        )

    def seed_board(self, items: Sequence[ComponentBoardItem]) -> None:
        with self._write_tx() as conn:
            for item in items:
                if not isinstance(item, ComponentBoardItem):
                    raise TypeError("seed_board expects ComponentBoardItem instances")
                _require_nonempty_str(item.area_id, "item.area_id")
                if any(ref.startswith(TOOL_OBSERVATION_PREFIX) for ref in item.entity_ids):
                    raise IntegrityError("board item contains forbidden SAST tool_observation entity")
                conn.execute(
                    """
                    INSERT INTO component_board (
                        area_id,
                        component_id,
                        name,
                        ownership,
                        untagged_first_party,
                        selection_provenance,
                        behavior_tags_json,
                        available_sources_json,
                        missing_sources_json,
                        shared_boundaries_json,
                        pii_metadata_json,
                        entity_ids_json,
                        graph_scopes_json,
                        source_paths_json,
                        source_ranges_json,
                        outside_input_json,
                        same_source_json,
                        state,
                        claimed_by_team
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(area_id) DO NOTHING
                    """,
                    (
                        item.area_id,
                        item.component_id,
                        item.name,
                        item.ownership,
                        1 if item.untagged_first_party else 0,
                        item.selection_provenance.value,
                        _canonical_json_str(list(item.behavior_tags)),
                        _canonical_json_str(list(item.available_sources)),
                        _canonical_json_str(list(item.missing_sources)),
                        _canonical_json_str(list(item.shared_boundaries)),
                        _canonical_json_str([pii.to_dict() for pii in item.pii_metadata]),
                        _canonical_json_str(list(item.entity_ids)),
                        _canonical_json_str(list(item.graph_scopes)),
                        _canonical_json_str(list(item.source_paths)),
                        _canonical_json_str([span.to_dict() for span in item.source_ranges]),
                        _canonical_json_str(list(item.outside_input)),
                        _canonical_json_str(list(item.same_source)),
                        item.state.value,
                        item.claimed_by_team,
                    ),
                )

    @staticmethod
    def _row_to_board_item(row: sqlite3.Row) -> ComponentBoardItem:
        pii_rows = json.loads(row["pii_metadata_json"])
        return ComponentBoardItem(
            area_id=row["area_id"],
            component_id=row["component_id"],
            name=row["name"],
            ownership=row["ownership"],
            untagged_first_party=bool(row["untagged_first_party"]),
            selection_provenance=SelectionProvenance(row["selection_provenance"]),
            behavior_tags=tuple(json.loads(row["behavior_tags_json"])),
            available_sources=tuple(json.loads(row["available_sources_json"])),
            missing_sources=tuple(json.loads(row["missing_sources_json"])),
            shared_boundaries=tuple(json.loads(row["shared_boundaries_json"])),
            pii_metadata=tuple(PiiMetadataRef(**entry) for entry in pii_rows),
            entity_ids=tuple(json.loads(row["entity_ids_json"])),
            graph_scopes=tuple(json.loads(row["graph_scopes_json"])),
            source_paths=tuple(json.loads(row["source_paths_json"])),
            source_ranges=source_ranges_from(json.loads(row["source_ranges_json"])),
            outside_input=tuple(json.loads(row["outside_input_json"])),
            same_source=tuple(json.loads(row["same_source_json"])),
            state=AreaState(row["state"]),
            claimed_by_team=row["claimed_by_team"],
        )

    def get_board_item(self, area_id: str) -> ComponentBoardItem | None:
        with self._read_tx() as conn:
            row = conn.execute("SELECT * FROM component_board WHERE area_id = ?", (area_id,)).fetchone()
            return None if row is None else self._row_to_board_item(row)

    def available_area_ids(self) -> list[str]:
        """Return the open areas in work order without reading their contents; every claim asks for them."""
        with self._read_tx() as conn:
            return [row[0] for row in conn.execute(
                "SELECT area_id FROM component_board WHERE state = ? ORDER BY rowid", (AreaState.AVAILABLE.value,))]

    def list_board(self, area_ids: Sequence[str] | None = None) -> list[dict[str, Any]]:
        """Return board entries in work order (as seeded) with ownership, state, deadlines, boundaries and coverage."""
        with self._read_tx() as conn:
            if area_ids is None:
                rows = conn.execute("SELECT * FROM component_board ORDER BY rowid").fetchall()
            else:
                marks = ",".join("?" for _ in area_ids)
                rows = conn.execute(
                    f"SELECT * FROM component_board WHERE area_id IN ({marks}) ORDER BY rowid", tuple(area_ids)
                ).fetchall()
            rem_seconds = self.remaining_seconds()
            result: list[dict[str, Any]] = []
            for row in rows:
                item = self._row_to_board_item(row)
                entry = item.to_dict()
                entry.update({
                    "uncovered": item.state is AreaState.AVAILABLE,
                    "selection_reason": row["selection_reason"],
                    "claimed_at_ns": row["claimed_at_ns"],
                    "closed_at_ns": row["closed_at_ns"],
                    "original_deadline_ns": self.original_deadline_ns,
                    "remaining_seconds": rem_seconds,
                })
                result.append(entry)
            return result

    def claim_primary_area(
        self,
        lead_token: ExecutionToken,
        area_id: str,
        selection_reason: str,
    ) -> tuple[bool, AreaState]:
        _require_nonempty_str(area_id, "area_id")
        clean_reason = redact_prose_for_request(
            _require_nonempty_str(selection_reason, "selection_reason"),
            secret_context=False,
        )[:_MAX_REASON_CHARS]

        with self._write_tx() as conn:
            self._authenticate_token(
                conn,
                lead_token,
                required_role=Role.CLUB_TEAM_LEAD,
                require_team=True,
            )
            existing = conn.execute(
                "SELECT state FROM component_board WHERE area_id = ?",
                (area_id,),
            ).fetchone()
            if existing is None:
                raise ValueError(f"unknown board area_id: {area_id!r}")

            if self.is_expired():
                conn.execute(
                    """
                    UPDATE club_session
                       SET expired_post_deadline_skips = expired_post_deadline_skips + 1
                     WHERE session_id = 1
                    """
                )
                return False, AreaState(existing["state"])

            now_ns = int(self._clock_ns())
            cursor = conn.execute(
                """
                UPDATE component_board
                   SET state = 'assigned',
                       claimed_by_team = ?,
                       claimed_by_participant = ?,
                       selection_reason = ?,
                       claimed_at_ns = ?
                 WHERE area_id = ? AND state = 'available'
                """,
                (lead_token.team_id, lead_token.participant_id, clean_reason, now_ns, area_id),
            )
            if cursor.rowcount == 0:
                conn.execute(
                    """
                    UPDATE club_session
                       SET area_claim_collisions = area_claim_collisions + 1
                     WHERE session_id = 1
                    """
                )
                current = conn.execute(
                    "SELECT state FROM component_board WHERE area_id = ?",
                    (area_id,),
                ).fetchone()
                return False, AreaState(current["state"])

            conn.execute(
                """
                UPDATE inbox_messages
                   SET recipient_team_id = ?,
                       recipient_participant_id = ?
                 WHERE inbox_kind = 'cross_team_inbox'
                   AND target_area_id = ?
                   AND recipient_participant_id IS NULL
                   AND delivery_state = 'queued'
                """,
                (lead_token.team_id, lead_token.participant_id, area_id),
            )
            return True, AreaState.ASSIGNED

    def record_cross_team_collaboration(
        self,
        lead_token: ExecutionToken,
        primary_area_id: str,
        boundary_area_id: str,
        reason: str,
    ) -> str:
        _require_nonempty_str(primary_area_id, "primary_area_id")
        _require_nonempty_str(boundary_area_id, "boundary_area_id")
        clean_reason = redact_prose_for_request(
            _require_nonempty_str(reason, "reason"),
            secret_context=False,
        )[:_MAX_REASON_CHARS]

        with self._write_tx() as conn:
            self._authenticate_token(
                conn,
                lead_token,
                required_role=Role.CLUB_TEAM_LEAD,
                require_team=True,
            )
            primary_row = conn.execute(
                "SELECT claimed_by_team FROM component_board WHERE area_id = ?",
                (primary_area_id,),
            ).fetchone()
            if primary_row is None:
                raise ValueError(f"unknown primary_area_id: {primary_area_id!r}")
            if primary_row["claimed_by_team"] != lead_token.team_id:
                raise IntegrityError("lead_token team does not own primary_area_id")

            collab_id = self._derive_id(
                "col",
                24,
                f"collab|{lead_token.team_id}|{primary_area_id}|{boundary_area_id}|{clean_reason}",
            )
            conn.execute(
                """
                INSERT INTO cross_team_collaborations (
                    collaboration_id,
                    team_id,
                    lead_participant_id,
                    primary_area_id,
                    boundary_area_id,
                    reason,
                    recorded_at_ns
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(team_id, primary_area_id, boundary_area_id, reason) DO NOTHING
                """,
                (
                    collab_id,
                    lead_token.team_id,
                    lead_token.participant_id,
                    primary_area_id,
                    boundary_area_id,
                    clean_reason,
                    int(self._clock_ns()),
                ),
            )
            return collab_id

    def list_cross_team_collaborations(self) -> list[dict[str, Any]]:
        with self._read_tx() as conn:
            rows = conn.execute(
                "SELECT * FROM cross_team_collaborations ORDER BY recorded_at_ns ASC, collaboration_id ASC"
            ).fetchall()
            return [dict(row) for row in rows]

    def close_area(self, lead_token: ExecutionToken, area_id: str) -> None:
        _require_nonempty_str(area_id, "area_id")
        with self._write_tx() as conn:
            self._authenticate_token(
                conn,
                lead_token,
                required_role=Role.CLUB_TEAM_LEAD,
                require_team=True,
            )
            row = conn.execute(
                "SELECT state, claimed_by_team FROM component_board WHERE area_id = ?",
                (area_id,),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown board area_id: {area_id!r}")
            if row["claimed_by_team"] != lead_token.team_id:
                raise IntegrityError("cannot close an area not claimed by this team")
            if row["state"] == AreaState.CLOSED.value:
                return
            conn.execute(
                "UPDATE component_board SET state = 'closed', closed_at_ns = ? WHERE area_id = ?",
                (int(self._clock_ns()), area_id),
            )

    def _release_attempt_inflight(self, conn: sqlite3.Connection, execution_attempt_id: str) -> None:
        row = conn.execute(
            "SELECT inflight_active FROM assignment_attempts WHERE execution_attempt_id = ?",
            (execution_attempt_id,),
        ).fetchone()
        if row is not None and int(row["inflight_active"]) == 1:
            conn.execute(
                "UPDATE assignment_attempts SET inflight_active = 0 WHERE execution_attempt_id = ?",
                (execution_attempt_id,),
            )
            conn.execute(
                "UPDATE club_session SET inflight_count = MAX(0, inflight_count - 1) WHERE session_id = 1"
            )

    def _release_all_inflight_for_assignment(self, conn: sqlite3.Connection, assignment_id: str) -> None:
        rows = conn.execute(
            "SELECT execution_attempt_id FROM assignment_attempts WHERE assignment_id = ? AND inflight_active = 1",
            (assignment_id,),
        ).fetchall()
        for row in rows:
            self._release_attempt_inflight(conn, row["execution_attempt_id"])

    @staticmethod
    def _resolve_attempt_id(execution_attempt_id: str | None, attempt_id: str | None) -> str:
        chosen = execution_attempt_id if execution_attempt_id is not None else attempt_id
        if execution_attempt_id is not None and attempt_id is not None and execution_attempt_id != attempt_id:
            raise IntegrityError("conflicting execution_attempt_id and attempt_id")
        if not isinstance(chosen, str) or not OPAQUE_ATTEMPT_RE.fullmatch(chosen):
            raise IntegrityError(f"invalid execution_attempt_id: {chosen!r}")
        return chosen

    def create_planned_assignment(
        self,
        token: ExecutionToken,
        *,
        logical_key: str,
        area_id: str,
        phase_name: str,
    ) -> str:
        _require_nonempty_str(logical_key, "logical_key")
        _require_nonempty_str(area_id, "area_id")
        _require_nonempty_str(phase_name, "phase_name")

        with self._write_tx() as conn:
            self._authenticate_token(conn, token)
            existing = conn.execute(
                "SELECT * FROM assignments WHERE logical_key = ?",
                (logical_key,),
            ).fetchone()
            if existing is not None:
                if (
                    existing["participant_id"] != token.participant_id
                    or existing["area_id"] != area_id
                    or existing["phase_name"] != phase_name
                ):
                    raise IntegrityError("logical_key already bound to a different assignment target")
                return str(existing["assignment_id"])

            assignment_id = self._derive_id(
                "asg",
                24,
                f"assignment|{self._run_id}|{logical_key}",
            )
            if not OPAQUE_ASSIGNMENT_RE.fullmatch(assignment_id):
                raise IntegrityError("generated assignment_id violated opaque format")
            now_ns = int(self._clock_ns())
            conn.execute(
                """
                INSERT INTO assignments (
                    assignment_id,
                    logical_key,
                    participant_id,
                    team_id,
                    role,
                    area_id,
                    phase_name,
                    lifecycle,
                    failure_layer,
                    attempt_count,
                    latest_attempt_id,
                    created_at_ns,
                    updated_at_ns
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)
                """,
                (
                    assignment_id,
                    logical_key,
                    token.participant_id,
                    token.team_id,
                    _role_str(token.role),
                    area_id,
                    phase_name,
                    AssignmentLifecycle.UNSTARTED.value,
                    FailureLayer.NONE.value,
                    now_ns,
                    now_ns,
                ),
            )
            return assignment_id

    @staticmethod
    def _is_assignment_runnable_in_tx(
        conn: sqlite3.Connection,
        row: sqlite3.Row,
        *,
        is_cross_team: bool,
    ) -> bool:
        phase = str(row["phase_name"])
        board_state = str(row["board_state"])
        area_id = str(row["area_id"])
        owner_team = row["board_claimed_by_team"] or row["team_id"]

        if phase.startswith("answer_cross_team_inbox"):
            return not is_cross_team

        if board_state != AreaState.ASSIGNED.value:
            return False

        if phase.startswith(("select_and_frame_area", "reconcile")):
            if is_cross_team:
                return False
            if phase.startswith("reconcile"):
                sealed_rows = conn.execute(
                    """
                    SELECT direction, seal_sha256
                      FROM sealed_observations
                     WHERE team_id = ? AND area_id = ?
                    """,
                    (owner_team, area_id),
                ).fetchall()
                dirs = {
                    str(r["direction"])
                    for r in sealed_rows
                    if isinstance(r["seal_sha256"], str) and len(r["seal_sha256"]) == 64
                }
                return {
                    ReadingDirection.OUTSIDE_IN.value,
                    ReadingDirection.INSIDE_OUT.value,
                } <= dirs
            return True

        if phase in {"outside_in_reading", "inside_out_reading"}:
            target_dir = (
                ReadingDirection.OUTSIDE_IN.value
                if phase == "outside_in_reading"
                else ReadingDirection.INSIDE_OUT.value
            )
            already_sealed = conn.execute(
                """
                SELECT 1 FROM sealed_observations
                 WHERE team_id = ? AND area_id = ? AND direction = ?
                """,
                (owner_team, area_id, target_dir),
            ).fetchone()
            return already_sealed is None

        if phase.startswith("embedded_blue_challenge"):
            blocking_rec = conn.execute(
                """
                SELECT 1 FROM assignments
                 WHERE area_id = ?
                   AND phase_name LIKE 'reconcile%'
                   AND lifecycle IN (?, ?)
                """,
                (
                    area_id,
                    AssignmentLifecycle.UNSTARTED.value,
                    AssignmentLifecycle.DISPATCHED_NO_RESULT.value,
                ),
            ).fetchone()
            return blocking_rec is None

        return True

    def has_runnable_assignments(
        self,
        claimant: TeamRegistration | ExecutionToken,
        *,
        allow_cross_team: bool = True,
        phase_names: Sequence[str] | None = None,
    ) -> bool:
        if self.is_expired() or self.effective_worker_timeout() <= 0:
            return False
        phase_filter = frozenset(str(p) for p in phase_names) if phase_names is not None else None
        if isinstance(claimant, TeamRegistration):
            role_set = {_role_str(t.role) for t in claimant.tokens()}
            claimant_team_id = claimant.team_id
        else:
            role_set = {_role_str(claimant.role)}
            claimant_team_id = claimant.team_id
        with self._read_tx() as conn:
            rows = conn.execute(
                """
                SELECT a.*, b.state AS board_state, b.claimed_by_team AS board_claimed_by_team
                  FROM assignments a
                  JOIN component_board b ON b.area_id = a.area_id
                 WHERE a.lifecycle = ?
                 ORDER BY CASE WHEN a.team_id = ? THEN 0 ELSE 1 END ASC,
                          a.created_at_ns ASC,
                          a.assignment_id ASC
                """,
                (AssignmentLifecycle.UNSTARTED.value, claimant_team_id or ""),
            ).fetchall()
            for row in rows:
                is_cross = row["team_id"] != claimant_team_id
                if is_cross and not allow_cross_team:
                    continue
                if str(row["role"]) not in role_set:
                    continue
                if phase_filter is not None and str(row["phase_name"]) not in phase_filter:
                    continue
                if self._is_assignment_runnable_in_tx(conn, row, is_cross_team=is_cross):
                    return True
            return False

    def claim_next_runnable_assignment(
        self,
        claimant: TeamRegistration | ExecutionToken,
        *,
        allow_cross_team: bool = True,
        phase_names: Sequence[str] | None = None,
    ) -> AssignmentLease | None:
        """Atomically claim the next runnable ``unstarted`` participant assignment.

        Own-team assignments are always claimed first; when the claimant's own team has no
        runnable assignments and ``allow_cross_team`` is True, steals a runnable assignment
        for a matching role from another still-open board area/team inside a single SQLite
        write transaction without ever duplicating execution.
        """
        phase_filter = frozenset(str(p) for p in phase_names) if phase_names is not None else None

        with self._write_tx() as conn:
            role_tokens: dict[str, ExecutionToken] = {}
            if isinstance(claimant, TeamRegistration):
                claimant_team_id: str | None = claimant.team_id
                for tok in claimant.tokens():
                    self._authenticate_token(conn, tok, require_team=True)
                    role_tokens[_role_str(tok.role)] = tok
            else:
                self._authenticate_token(conn, claimant)
                claimant_team_id = claimant.team_id
                role_tokens[_role_str(claimant.role)] = claimant

            eff_timeout = self.effective_worker_timeout()
            rem_seconds = self.remaining_seconds()
            if self.is_expired() or eff_timeout <= 0:
                return None

            rows = conn.execute(
                """
                SELECT a.*, b.state AS board_state, b.claimed_by_team AS board_claimed_by_team
                  FROM assignments a
                  JOIN component_board b ON b.area_id = a.area_id
                 WHERE a.lifecycle = ?
                 ORDER BY CASE WHEN a.team_id = ? THEN 0 ELSE 1 END ASC,
                          a.created_at_ns ASC,
                          a.assignment_id ASC
                """,
                (AssignmentLifecycle.UNSTARTED.value, claimant_team_id or ""),
            ).fetchall()

            for row in rows:
                is_cross = row["team_id"] != claimant_team_id
                if is_cross and not allow_cross_team:
                    continue
                role_str = str(row["role"])
                chosen_token = role_tokens.get(role_str)
                if chosen_token is None:
                    continue
                if phase_filter is not None and str(row["phase_name"]) not in phase_filter:
                    continue
                if not self._is_assignment_runnable_in_tx(conn, row, is_cross_team=is_cross):
                    continue

                assignment_id = str(row["assignment_id"])
                attempt_num = int(row["attempt_count"]) + 1
                seq = self._next_seq(conn)
                execution_attempt_id = self._derive_id(
                    "att",
                    24,
                    f"attempt|{assignment_id}|{attempt_num}|{seq}",
                )
                if not OPAQUE_ASSIGNMENT_RE.fullmatch(assignment_id) or not OPAQUE_ATTEMPT_RE.fullmatch(
                    execution_attempt_id
                ):
                    raise IntegrityError("generated assignment or attempt identifier violated opaque format")

                now_ns = int(self._clock_ns())
                claimed_cur = conn.execute(
                    """
                    UPDATE assignments
                       SET participant_id = ?,
                           team_id = ?,
                           lifecycle = ?,
                           failure_layer = ?,
                           attempt_count = ?,
                           latest_attempt_id = ?,
                           error_detail = NULL,
                           updated_at_ns = ?
                     WHERE assignment_id = ? AND lifecycle = ?
                    """,
                    (
                        chosen_token.participant_id,
                        chosen_token.team_id,
                        AssignmentLifecycle.DISPATCHED_NO_RESULT.value,
                        FailureLayer.NONE.value,
                        attempt_num,
                        execution_attempt_id,
                        now_ns,
                        assignment_id,
                        AssignmentLifecycle.UNSTARTED.value,
                    ),
                )
                if claimed_cur.rowcount == 0:
                    continue

                conn.execute(
                    """
                    INSERT INTO assignment_attempts (
                        execution_attempt_id,
                        assignment_id,
                        attempt_number,
                        participant_id,
                        lifecycle,
                        failure_layer,
                        effective_timeout_seconds,
                        inflight_active,
                        dispatched_at_ns
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
                    """,
                    (
                        execution_attempt_id,
                        assignment_id,
                        attempt_num,
                        chosen_token.participant_id,
                        AssignmentLifecycle.DISPATCHED_NO_RESULT.value,
                        FailureLayer.NONE.value,
                        eff_timeout,
                        now_ns,
                    ),
                )
                conn.execute(
                    """
                    UPDATE club_session
                       SET inflight_count = inflight_count + 1,
                           max_concurrent_inflight_observed = MAX(
                               max_concurrent_inflight_observed,
                               inflight_count + 1
                           )
                     WHERE session_id = 1
                    """
                )
                return AssignmentLease(
                    assignment_id=assignment_id,
                    execution_attempt_id=execution_attempt_id,
                    logical_key=str(row["logical_key"]),
                    participant_id=chosen_token.participant_id,
                    team_id=chosen_token.team_id,
                    role=chosen_token.role,
                    area_id=str(row["area_id"]),
                    phase_name=str(row["phase_name"]),
                    allowed=True,
                    lifecycle=AssignmentLifecycle.DISPATCHED_NO_RESULT,
                    effective_timeout_seconds=eff_timeout,
                    remaining_club_seconds=rem_seconds,
                    attempt_number=attempt_num,
                    deduplicated=False,
                    cached_payload=None,
                    failure_layer=FailureLayer.NONE,
                )
            return None

    def begin_assignment(
        self,
        token: ExecutionToken,
        *,
        logical_key: str,
        area_id: str,
        phase_name: str,
    ) -> AssignmentLease:
        _require_nonempty_str(logical_key, "logical_key")
        _require_nonempty_str(area_id, "area_id")
        _require_nonempty_str(phase_name, "phase_name")

        with self._write_tx() as conn:
            self._authenticate_token(conn, token)
            existing = conn.execute(
                "SELECT * FROM assignments WHERE logical_key = ?",
                (logical_key,),
            ).fetchone()
            if existing is not None and (
                existing["participant_id"] != token.participant_id
                or existing["area_id"] != area_id
                or existing["phase_name"] != phase_name
            ):
                raise IntegrityError("logical_key already bound to a different assignment target")

            eff_timeout = self.effective_worker_timeout()
            rem_seconds = self.remaining_seconds()
            now_ns = int(self._clock_ns())

            if self.is_expired() or eff_timeout <= 0:
                conn.execute(
                    """
                    UPDATE club_session
                       SET expired_post_deadline_skips = expired_post_deadline_skips + 1
                     WHERE session_id = 1
                    """
                )
                if existing is None:
                    assignment_id = self._derive_id(
                        "asg",
                        24,
                        f"assignment|{self._run_id}|{logical_key}",
                    )
                    conn.execute(
                        """
                        INSERT INTO assignments (
                            assignment_id,
                            logical_key,
                            participant_id,
                            team_id,
                            role,
                            area_id,
                            phase_name,
                            lifecycle,
                            failure_layer,
                            attempt_count,
                            latest_attempt_id,
                            created_at_ns,
                            updated_at_ns
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)
                        """,
                        (
                            assignment_id,
                            logical_key,
                            token.participant_id,
                            token.team_id,
                            _role_str(token.role),
                            area_id,
                            phase_name,
                            AssignmentLifecycle.EXPIRED_NO_DISPATCH.value,
                            FailureLayer.DEADLINE.value,
                            now_ns,
                            now_ns,
                        ),
                    )
                    attempt_num = 0
                else:
                    assignment_id = str(existing["assignment_id"])
                    attempt_num = int(existing["attempt_count"])
                    if existing["lifecycle"] not in (
                        AssignmentLifecycle.SIGNED_OFF_FINAL.value,
                        AssignmentLifecycle.NO_CLAIM.value,
                    ):
                        self._release_all_inflight_for_assignment(conn, assignment_id)
                        conn.execute(
                            """
                            UPDATE assignments
                               SET lifecycle = ?,
                                   failure_layer = ?,
                                   updated_at_ns = ?
                             WHERE assignment_id = ?
                            """,
                            (
                                AssignmentLifecycle.EXPIRED_NO_DISPATCH.value,
                                FailureLayer.DEADLINE.value,
                                now_ns,
                                assignment_id,
                            ),
                        )
                return AssignmentLease(
                    assignment_id=assignment_id,
                    execution_attempt_id=None,
                    logical_key=logical_key,
                    participant_id=token.participant_id,
                    team_id=token.team_id,
                    role=token.role,
                    area_id=area_id,
                    phase_name=phase_name,
                    allowed=False,
                    lifecycle=AssignmentLifecycle.EXPIRED_NO_DISPATCH,
                    effective_timeout_seconds=0,
                    remaining_club_seconds=0.0,
                    attempt_number=attempt_num,
                    deduplicated=False,
                    cached_payload=None,
                    failure_layer=FailureLayer.DEADLINE,
                )

            if existing is not None and existing["lifecycle"] in (
                AssignmentLifecycle.SIGNED_OFF_FINAL.value,
                AssignmentLifecycle.NO_CLAIM.value,
            ):
                conn.execute(
                    """
                    UPDATE club_session
                       SET deduplicated_resubmissions = deduplicated_resubmissions + 1
                     WHERE session_id = 1
                    """
                )
                cached = (
                    json.loads(existing["final_payload_json"])
                    if existing["final_payload_json"] is not None
                    else None
                )
                return AssignmentLease(
                    assignment_id=str(existing["assignment_id"]),
                    execution_attempt_id=existing["latest_attempt_id"],
                    logical_key=logical_key,
                    participant_id=token.participant_id,
                    team_id=token.team_id,
                    role=token.role,
                    area_id=area_id,
                    phase_name=phase_name,
                    allowed=False,
                    lifecycle=AssignmentLifecycle(existing["lifecycle"]),
                    effective_timeout_seconds=eff_timeout,
                    remaining_club_seconds=rem_seconds,
                    attempt_number=int(existing["attempt_count"]),
                    deduplicated=True,
                    cached_payload=cached,
                    failure_layer=FailureLayer.NONE,
                )

            if existing is None:
                assignment_id = self._derive_id(
                    "asg",
                    24,
                    f"assignment|{self._run_id}|{logical_key}",
                )
                attempt_num = 1
                conn.execute(
                    """
                    INSERT INTO assignments (
                        assignment_id,
                        logical_key,
                        participant_id,
                        team_id,
                        role,
                        area_id,
                        phase_name,
                        lifecycle,
                        failure_layer,
                        attempt_count,
                        latest_attempt_id,
                        created_at_ns,
                        updated_at_ns
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, NULL, ?, ?)
                    """,
                    (
                        assignment_id,
                        logical_key,
                        token.participant_id,
                        token.team_id,
                        _role_str(token.role),
                        area_id,
                        phase_name,
                        AssignmentLifecycle.DISPATCHED_NO_RESULT.value,
                        FailureLayer.NONE.value,
                        now_ns,
                        now_ns,
                    ),
                )
            else:
                assignment_id = str(existing["assignment_id"])
                self._release_all_inflight_for_assignment(conn, assignment_id)
                attempt_num = int(existing["attempt_count"]) + 1

            seq = self._next_seq(conn)
            execution_attempt_id = self._derive_id(
                "att",
                24,
                f"attempt|{assignment_id}|{attempt_num}|{seq}",
            )
            if not OPAQUE_ASSIGNMENT_RE.fullmatch(assignment_id) or not OPAQUE_ATTEMPT_RE.fullmatch(
                execution_attempt_id
            ):
                raise IntegrityError("generated assignment or attempt identifier violated opaque format")

            conn.execute(
                """
                INSERT INTO assignment_attempts (
                    execution_attempt_id,
                    assignment_id,
                    attempt_number,
                    participant_id,
                    lifecycle,
                    failure_layer,
                    effective_timeout_seconds,
                    inflight_active,
                    dispatched_at_ns
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    execution_attempt_id,
                    assignment_id,
                    attempt_num,
                    token.participant_id,
                    AssignmentLifecycle.DISPATCHED_NO_RESULT.value,
                    FailureLayer.NONE.value,
                    eff_timeout,
                    now_ns,
                ),
            )
            conn.execute(
                """
                UPDATE assignments
                   SET lifecycle = ?,
                       failure_layer = ?,
                       attempt_count = ?,
                       latest_attempt_id = ?,
                       error_detail = NULL,
                       updated_at_ns = ?
                 WHERE assignment_id = ?
                """,
                (
                    AssignmentLifecycle.DISPATCHED_NO_RESULT.value,
                    FailureLayer.NONE.value,
                    attempt_num,
                    execution_attempt_id,
                    now_ns,
                    assignment_id,
                ),
            )
            conn.execute(
                """
                UPDATE club_session
                   SET inflight_count = inflight_count + 1,
                       max_concurrent_inflight_observed = MAX(
                           max_concurrent_inflight_observed,
                           inflight_count + 1
                       )
                 WHERE session_id = 1
                """
            )
            return AssignmentLease(
                assignment_id=assignment_id,
                execution_attempt_id=execution_attempt_id,
                logical_key=logical_key,
                participant_id=token.participant_id,
                team_id=token.team_id,
                role=token.role,
                area_id=area_id,
                phase_name=phase_name,
                allowed=True,
                lifecycle=AssignmentLifecycle.DISPATCHED_NO_RESULT,
                effective_timeout_seconds=eff_timeout,
                remaining_club_seconds=rem_seconds,
                attempt_number=attempt_num,
                deduplicated=False,
                cached_payload=None,
                failure_layer=FailureLayer.NONE,
            )

    def record_assignment_return(
        self,
        token: ExecutionToken,
        assignment_id: str,
        execution_attempt_id: str | None = None,
        *,
        attempt_id: str | None = None,
        payload: Mapping[str, Any] | None = None,
        receipt_sha256: str | None = None,
    ) -> AssignmentLifecycle:
        if not isinstance(assignment_id, str) or not OPAQUE_ASSIGNMENT_RE.fullmatch(assignment_id):
            raise IntegrityError(f"invalid assignment_id: {assignment_id!r}")
        resolved_attempt_id = self._resolve_attempt_id(execution_attempt_id, attempt_id)
        if payload is not None and not isinstance(payload, Mapping):
            raise TypeError("payload must be a mapping when provided")

        with self._write_tx() as conn:
            self._authenticate_token(conn, token)
            asg = conn.execute(
                "SELECT * FROM assignments WHERE assignment_id = ?",
                (assignment_id,),
            ).fetchone()
            att = conn.execute(
                "SELECT * FROM assignment_attempts WHERE execution_attempt_id = ? AND assignment_id = ?",
                (resolved_attempt_id, assignment_id),
            ).fetchone()
            if asg is None or att is None:
                raise IntegrityError("unknown assignment_id or execution_attempt_id")
            if asg["participant_id"] != token.participant_id:
                raise IntegrityError("ExecutionToken participant does not own this assignment")

            payload_json = _canonical_json_str(dict(payload)) if payload is not None else None
            payload_sha = canonical_digest(payload) if payload is not None else None

            if att["lifecycle"] == AssignmentLifecycle.RETURNED_NOT_INCLUDED.value:
                if att["return_payload_sha256"] == payload_sha:
                    return AssignmentLifecycle.RETURNED_NOT_INCLUDED
                raise IntegrityError("conflicting return payload for already-returned attempt")
            if att["lifecycle"] != AssignmentLifecycle.DISPATCHED_NO_RESULT.value:
                raise IntegrityError(
                    f"cannot record return for attempt in lifecycle {att['lifecycle']!r}"
                )

            now_ns = int(self._clock_ns())
            self._release_attempt_inflight(conn, resolved_attempt_id)
            conn.execute(
                """
                UPDATE assignment_attempts
                   SET lifecycle = ?,
                       returned_at_ns = ?,
                       return_payload_json = ?,
                       return_payload_sha256 = ?,
                       receipt_sha256 = ?
                 WHERE execution_attempt_id = ?
                """,
                (
                    AssignmentLifecycle.RETURNED_NOT_INCLUDED.value,
                    now_ns,
                    payload_json,
                    payload_sha,
                    receipt_sha256,
                    resolved_attempt_id,
                ),
            )
            if asg["latest_attempt_id"] == resolved_attempt_id:
                conn.execute(
                    """
                    UPDATE assignments
                       SET lifecycle = ?,
                           updated_at_ns = ?
                     WHERE assignment_id = ?
                    """,
                    (AssignmentLifecycle.RETURNED_NOT_INCLUDED.value, now_ns, assignment_id),
                )
            return AssignmentLifecycle.RETURNED_NOT_INCLUDED

    def mark_included_in_dispatch(
        self,
        token: ExecutionToken,
        assignment_id: str,
        execution_attempt_id: str | None = None,
        *,
        attempt_id: str | None = None,
        consumer_attempt_id: str | None = None,
    ) -> AssignmentLifecycle:
        if not isinstance(assignment_id, str) or not OPAQUE_ASSIGNMENT_RE.fullmatch(assignment_id):
            raise IntegrityError(f"invalid assignment_id: {assignment_id!r}")
        resolved_attempt_id = self._resolve_attempt_id(execution_attempt_id, attempt_id)
        if consumer_attempt_id is not None and (
            not isinstance(consumer_attempt_id, str) or not OPAQUE_ATTEMPT_RE.fullmatch(consumer_attempt_id)
        ):
            raise IntegrityError(f"invalid consumer_attempt_id: {consumer_attempt_id!r}")

        with self._write_tx() as conn:
            self._authenticate_token(conn, token)
            asg = conn.execute(
                "SELECT * FROM assignments WHERE assignment_id = ?",
                (assignment_id,),
            ).fetchone()
            att = conn.execute(
                "SELECT * FROM assignment_attempts WHERE execution_attempt_id = ? AND assignment_id = ?",
                (resolved_attempt_id, assignment_id),
            ).fetchone()
            if asg is None or att is None:
                raise IntegrityError("unknown assignment_id or execution_attempt_id")

            board_owner_row = conn.execute(
                "SELECT claimed_by_team FROM component_board WHERE area_id = ?",
                (asg["area_id"],),
            ).fetchone()
            area_owner_team = board_owner_row["claimed_by_team"] if board_owner_row is not None else None
            authorized = (
                token.participant_id == asg["participant_id"]
                or _role_str(token.role) == CLUB_MANAGER_ROLE
                or (
                    token.role is Role.CLUB_TEAM_LEAD
                    and token.team_id in {asg["team_id"], area_owner_team}
                )
            )
            if not authorized:
                raise IntegrityError("ExecutionToken is not authorized to mark this return included")

            if att["lifecycle"] == AssignmentLifecycle.INCLUDED_IN_DISPATCHED_TURN.value:
                return AssignmentLifecycle.INCLUDED_IN_DISPATCHED_TURN
            if att["lifecycle"] != AssignmentLifecycle.RETURNED_NOT_INCLUDED.value:
                raise IntegrityError(
                    f"cannot mark attempt in lifecycle {att['lifecycle']!r} as included_in_dispatched_turn"
                )

            now_ns = int(self._clock_ns())
            conn.execute(
                """
                UPDATE assignment_attempts
                   SET lifecycle = ?,
                       included_at_ns = ?,
                       included_in_attempt_id = ?
                 WHERE execution_attempt_id = ?
                """,
                (
                    AssignmentLifecycle.INCLUDED_IN_DISPATCHED_TURN.value,
                    now_ns,
                    consumer_attempt_id,
                    resolved_attempt_id,
                ),
            )
            if asg["latest_attempt_id"] == resolved_attempt_id:
                conn.execute(
                    """
                    UPDATE assignments
                       SET lifecycle = ?,
                           updated_at_ns = ?
                     WHERE assignment_id = ?
                    """,
                    (
                        AssignmentLifecycle.INCLUDED_IN_DISPATCHED_TURN.value,
                        now_ns,
                        assignment_id,
                    ),
                )
            return AssignmentLifecycle.INCLUDED_IN_DISPATCHED_TURN

    def finalize_assignment(
        self,
        token: ExecutionToken,
        assignment_id: str,
        execution_attempt_id: str | None = None,
        *,
        attempt_id: str | None = None,
        lifecycle: AssignmentLifecycle,
        failure_layer: FailureLayer | None = None,
        payload: Mapping[str, Any] | None = None,
        error_detail: str | None = None,
    ) -> AssignmentLifecycle:
        if not isinstance(assignment_id, str) or not OPAQUE_ASSIGNMENT_RE.fullmatch(assignment_id):
            raise IntegrityError(f"invalid assignment_id: {assignment_id!r}")
        resolved_attempt_id = self._resolve_attempt_id(execution_attempt_id, attempt_id)
        target_lifecycle = AssignmentLifecycle(lifecycle)
        if target_lifecycle not in _FINALIZE_FAILURE_LAYERS:
            raise IntegrityError(f"unsupported finalize lifecycle: {target_lifecycle.value!r}")

        expected_layer = _FINALIZE_FAILURE_LAYERS[target_lifecycle]
        if failure_layer is not None and FailureLayer(failure_layer) is not expected_layer:
            raise IntegrityError(
                f"lifecycle {target_lifecycle.value!r} requires failure_layer {expected_layer.value!r}"
            )
        if payload is not None and not isinstance(payload, Mapping):
            raise TypeError("payload must be a mapping when provided")

        with self._write_tx() as conn:
            self._authenticate_token(conn, token)
            asg = conn.execute(
                "SELECT * FROM assignments WHERE assignment_id = ?",
                (assignment_id,),
            ).fetchone()
            att = conn.execute(
                "SELECT * FROM assignment_attempts WHERE execution_attempt_id = ? AND assignment_id = ?",
                (resolved_attempt_id, assignment_id),
            ).fetchone()
            if asg is None or att is None:
                raise IntegrityError("unknown assignment_id or execution_attempt_id")
            if asg["participant_id"] != token.participant_id and _role_str(token.role) != CLUB_MANAGER_ROLE:
                raise IntegrityError("ExecutionToken is not authorized to finalize this assignment")

            if att["lifecycle"] == target_lifecycle.value and att["failure_layer"] == expected_layer.value:
                return target_lifecycle
            if att["lifecycle"] not in (
                AssignmentLifecycle.DISPATCHED_NO_RESULT.value,
                AssignmentLifecycle.RETURNED_NOT_INCLUDED.value,
                AssignmentLifecycle.INCLUDED_IN_DISPATCHED_TURN.value,
            ):
                raise IntegrityError(
                    f"cannot finalize attempt from lifecycle {att['lifecycle']!r} to {target_lifecycle.value!r}"
                )

            final_json: str | None
            final_sha: str | None
            if payload is not None:
                final_json = _canonical_json_str(dict(payload))
                final_sha = canonical_digest(payload)
            elif expected_layer is FailureLayer.NONE and att["return_payload_json"] is not None:
                final_json = str(att["return_payload_json"])
                final_sha = str(att["return_payload_sha256"])
            else:
                final_json = None
                final_sha = None

            clean_error = redact_message_for_people(error_detail, bound=512) if error_detail is not None else None
            now_ns = int(self._clock_ns())
            self._release_attempt_inflight(conn, resolved_attempt_id)

            conn.execute(
                """
                UPDATE assignment_attempts
                   SET lifecycle = ?,
                       failure_layer = ?,
                       finalized_at_ns = ?,
                       final_payload_json = ?,
                       error_detail = ?
                 WHERE execution_attempt_id = ?
                """,
                (
                    target_lifecycle.value,
                    expected_layer.value,
                    now_ns,
                    final_json,
                    clean_error,
                    resolved_attempt_id,
                ),
            )
            if asg["latest_attempt_id"] == resolved_attempt_id:
                conn.execute(
                    """
                    UPDATE assignments
                       SET lifecycle = ?,
                           failure_layer = ?,
                           final_payload_json = ?,
                           final_payload_sha256 = ?,
                           error_detail = ?,
                           updated_at_ns = ?
                     WHERE assignment_id = ?
                    """,
                    (
                        target_lifecycle.value,
                        expected_layer.value,
                        final_json if expected_layer is FailureLayer.NONE else None,
                        final_sha if expected_layer is FailureLayer.NONE else None,
                        clean_error,
                        now_ns,
                        assignment_id,
                    ),
                )
            return target_lifecycle

    def get_assignment(self, assignment_id: str) -> dict[str, Any] | None:
        with self._read_tx() as conn:
            row = conn.execute(
                "SELECT * FROM assignments WHERE assignment_id = ?",
                (assignment_id,),
            ).fetchone()
            if row is None:
                return None
            out = dict(row)
            out["final_payload"] = (
                json.loads(row["final_payload_json"]) if row["final_payload_json"] is not None else None
            )
            return out

    def list_assignments(self) -> list[dict[str, Any]]:
        with self._read_tx() as conn:
            rows = conn.execute("SELECT * FROM assignments ORDER BY created_at_ns ASC, assignment_id ASC").fetchall()
            result: list[dict[str, Any]] = []
            for row in rows:
                entry = dict(row)
                entry["final_payload"] = (
                    json.loads(row["final_payload_json"]) if row["final_payload_json"] is not None else None
                )
                result.append(entry)
            return result

    def list_assignment_attempts(self, assignment_id: str | None = None) -> list[dict[str, Any]]:
        with self._read_tx() as conn:
            if assignment_id is None:
                rows = conn.execute(
                    "SELECT * FROM assignment_attempts ORDER BY dispatched_at_ns ASC, execution_attempt_id ASC"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM assignment_attempts WHERE assignment_id = ? ORDER BY attempt_number ASC",
                    (assignment_id,),
                ).fetchall()
            return [dict(row) for row in rows]

    @staticmethod
    def _row_to_sealed_observation(row: sqlite3.Row) -> SealedObservation:
        unsealed = SealedObservation(
            observation_id=str(row["observation_id"]),
            team_id=str(row["team_id"]),
            area_id=str(row["area_id"]),
            participant_id=str(row["participant_id"]),
            assignment_id=str(row["assignment_id"]),
            attempt_id=str(row["attempt_id"]),
            direction=ReadingDirection(row["direction"]),
            persona=str(row["persona"]),
            prediction=str(row["prediction"]),
            observation_summary=str(row["observation_summary"]),
            citations=tuple(json.loads(row["citations_json"])),
            strongest_counterevidence=str(row["strongest_counterevidence"]),
            counterevidence_citations=tuple(json.loads(row["counterevidence_citations_json"])),
            uncertainty_and_limits=str(row["uncertainty_and_limits"]),
            missing_fact=row["missing_fact"],
            missing_supplier=row["missing_supplier"],
            fact_origin=FactOrigin(row["fact_origin"]),
            sealed_at_ns=int(row["sealed_at_ns"]),
            seal_sha256="",
        )
        expected_sha = str(unsealed.to_dict()["seal_sha256"])
        stored_sha = str(row["seal_sha256"])
        if not stored_sha or not hmac.compare_digest(stored_sha, expected_sha):
            raise IntegrityError("persisted SealedObservation failed cryptographic seal verification")
        return replace(unsealed, seal_sha256=stored_sha)

    def seal_reviewer_observation(
        self,
        reviewer_token: ExecutionToken,
        obs: SealedObservation,
    ) -> SealedObservation:
        if not isinstance(obs, SealedObservation):
            raise TypeError("obs must be a SealedObservation")
        _require_nonempty_str(obs.area_id, "obs.area_id")
        if not OPAQUE_ASSIGNMENT_RE.fullmatch(obs.assignment_id):
            raise IntegrityError(f"invalid observation assignment_id: {obs.assignment_id!r}")
        if not OPAQUE_ATTEMPT_RE.fullmatch(obs.attempt_id):
            raise IntegrityError(f"invalid observation attempt_id: {obs.attempt_id!r}")
        if obs.fact_origin is not FactOrigin.INDEPENDENT:
            raise IntegrityError("initial sealed reviewer observation must carry FactOrigin.INDEPENDENT")

        citations = _validate_citations(obs.citations, field_name="obs.citations")
        counter_citations = _validate_citations(
            obs.counterevidence_citations,
            field_name="obs.counterevidence_citations",
        )

        with self._write_tx() as conn:
            self._authenticate_token(
                conn,
                reviewer_token,
                allowed_roles=(
                    Role.CLUB_OUTSIDE_IN_REVIEWER,
                    Role.CLUB_INSIDE_OUT_REVIEWER,
                ),
                require_team=True,
            )
            assert isinstance(reviewer_token.role, Role)
            expected_direction = _DIRECTION_FOR_REVIEWER_ROLE[reviewer_token.role]
            if obs.direction is not expected_direction:
                raise IntegrityError(
                    f"reviewer role {reviewer_token.role.value} cannot seal {obs.direction.value} observation"
                )
            if obs.participant_id != reviewer_token.participant_id:
                raise IntegrityError("SealedObservation identity disagrees with authenticated reviewer_token")
            if obs.team_id != reviewer_token.team_id:
                board_owner = conn.execute(
                    "SELECT claimed_by_team FROM component_board WHERE area_id = ?",
                    (obs.area_id,),
                ).fetchone()
                stolen_asg = conn.execute(
                    "SELECT participant_id, area_id FROM assignments WHERE assignment_id = ?",
                    (obs.assignment_id,),
                ).fetchone()
                valid_cross_team_seal = (
                    board_owner is not None
                    and board_owner["claimed_by_team"] == obs.team_id
                    and stolen_asg is not None
                    and stolen_asg["participant_id"] == reviewer_token.participant_id
                    and stolen_asg["area_id"] == obs.area_id
                )
                if not valid_cross_team_seal:
                    raise IntegrityError("SealedObservation identity disagrees with authenticated reviewer_token")

            existing_row = conn.execute(
                """
                SELECT * FROM sealed_observations
                 WHERE team_id = ? AND area_id = ? AND direction = ?
                """,
                (obs.team_id, obs.area_id, obs.direction.value),
            ).fetchone()
            if existing_row is not None:
                existing_obs = self._row_to_sealed_observation(existing_row)
                same_content = (
                    existing_obs.participant_id == obs.participant_id
                    and existing_obs.assignment_id == obs.assignment_id
                    and existing_obs.attempt_id == obs.attempt_id
                    and existing_obs.persona == obs.persona
                    and existing_obs.prediction == obs.prediction
                    and existing_obs.observation_summary == obs.observation_summary
                    and existing_obs.citations == citations
                    and existing_obs.strongest_counterevidence == obs.strongest_counterevidence
                    and existing_obs.counterevidence_citations == counter_citations
                    and existing_obs.uncertainty_and_limits == obs.uncertainty_and_limits
                    and existing_obs.missing_fact == obs.missing_fact
                    and existing_obs.missing_supplier == obs.missing_supplier
                    and (not obs.seal_sha256 or hmac.compare_digest(obs.seal_sha256, existing_obs.seal_sha256))
                )
                if same_content:
                    return existing_obs
                raise IntegrityError("sealed observation is immutable once committed")

            obs_id = (
                obs.observation_id
                if obs.observation_id
                else self._derive_id("obs", 24, f"obs|{obs.team_id}|{obs.area_id}|{obs.direction.value}")
            )
            sealed_at_ns = int(obs.sealed_at_ns) if int(obs.sealed_at_ns) > 0 else int(self._clock_ns())
            unsealed = SealedObservation(
                observation_id=obs_id,
                team_id=obs.team_id,
                area_id=obs.area_id,
                participant_id=obs.participant_id,
                assignment_id=obs.assignment_id,
                attempt_id=obs.attempt_id,
                direction=obs.direction,
                persona=obs.persona,
                prediction=obs.prediction,
                observation_summary=obs.observation_summary,
                citations=citations,
                strongest_counterevidence=obs.strongest_counterevidence,
                counterevidence_citations=counter_citations,
                uncertainty_and_limits=obs.uncertainty_and_limits,
                missing_fact=obs.missing_fact,
                missing_supplier=obs.missing_supplier,
                fact_origin=FactOrigin.INDEPENDENT,
                sealed_at_ns=sealed_at_ns,
                seal_sha256="",
            )
            computed_sha = str(unsealed.to_dict()["seal_sha256"])
            if obs.seal_sha256 and not hmac.compare_digest(obs.seal_sha256, computed_sha):
                raise IntegrityError("supplied seal_sha256 does not match canonical observation digest")
            sealed = replace(unsealed, seal_sha256=computed_sha)

            conn.execute(
                """
                INSERT INTO sealed_observations (
                    observation_id,
                    team_id,
                    area_id,
                    direction,
                    participant_id,
                    assignment_id,
                    attempt_id,
                    persona,
                    prediction,
                    observation_summary,
                    citations_json,
                    strongest_counterevidence,
                    counterevidence_citations_json,
                    uncertainty_and_limits,
                    missing_fact,
                    missing_supplier,
                    fact_origin,
                    sealed_at_ns,
                    seal_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sealed.observation_id,
                    sealed.team_id,
                    sealed.area_id,
                    sealed.direction.value,
                    sealed.participant_id,
                    sealed.assignment_id,
                    sealed.attempt_id,
                    sealed.persona,
                    sealed.prediction,
                    sealed.observation_summary,
                    _canonical_json_str(list(sealed.citations)),
                    sealed.strongest_counterevidence,
                    _canonical_json_str(list(sealed.counterevidence_citations)),
                    sealed.uncertainty_and_limits,
                    sealed.missing_fact,
                    sealed.missing_supplier,
                    FactOrigin.INDEPENDENT.value,
                    sealed.sealed_at_ns,
                    sealed.seal_sha256,
                ),
            )
            for citation_id in (*sealed.citations, *sealed.counterevidence_citations):
                conn.execute(
                    """
                    INSERT INTO observed_facts (
                        team_id,
                        area_id,
                        participant_id,
                        citation_id,
                        fact_origin,
                        source_record_id,
                        recorded_at_ns
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(team_id, area_id, participant_id, citation_id, fact_origin) DO NOTHING
                    """,
                    (
                        sealed.team_id,
                        sealed.area_id,
                        sealed.participant_id,
                        citation_id,
                        FactOrigin.INDEPENDENT.value,
                        sealed.observation_id,
                        sealed.sealed_at_ns,
                    ),
                )
            return sealed

    def are_both_observations_sealed(self, team_id: str, area_id: str) -> bool:
        with self._read_tx() as conn:
            rows = conn.execute(
                """
                SELECT direction, seal_sha256
                  FROM sealed_observations
                 WHERE team_id = ? AND area_id = ?
                """,
                (team_id, area_id),
            ).fetchall()
            directions = {
                str(row["direction"])
                for row in rows
                if isinstance(row["seal_sha256"], str) and len(row["seal_sha256"]) == 64
            }
            return {
                ReadingDirection.OUTSIDE_IN.value,
                ReadingDirection.INSIDE_OUT.value,
            } <= directions

    def read_sealed_observations_for_collaboration(
        self,
        token: ExecutionToken,
        team_id: str,
        area_id: str,
    ) -> tuple[SealedObservation, ...]:
        _require_nonempty_str(team_id, "team_id")
        _require_nonempty_str(area_id, "area_id")

        with self._read_tx() as conn:
            self._authenticate_token(conn, token)
            if token.team_id != team_id and _role_str(token.role) != CLUB_MANAGER_ROLE:
                raise IntegrityError(
                    "ExecutionToken is not permitted to read another team's sealed observations"
                )
            rows = conn.execute(
                """
                SELECT * FROM sealed_observations
                 WHERE team_id = ? AND area_id = ?
                """,
                (team_id, area_id),
            ).fetchall()
            by_direction = {
                ReadingDirection(row["direction"]): self._row_to_sealed_observation(row)
                for row in rows
            }
            if (
                ReadingDirection.OUTSIDE_IN not in by_direction
                or ReadingDirection.INSIDE_OUT not in by_direction
            ):
                raise IntegrityError(
                    "peer observation exchange refused: both outside_in and inside_out must be sealed first"
                )
            return (
                by_direction[ReadingDirection.OUTSIDE_IN],
                by_direction[ReadingDirection.INSIDE_OUT],
            )

    def list_sealed_observations(
        self,
        *,
        team_id: str | None = None,
        area_id: str | None = None,
    ) -> list[SealedObservation]:
        clauses: list[str] = []
        params: list[Any] = []
        if team_id is not None:
            clauses.append("team_id = ?")
            params.append(team_id)
        if area_id is not None:
            clauses.append("area_id = ?")
            params.append(area_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._read_tx() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM sealed_observations
                {where_sql}
                 ORDER BY team_id ASC, area_id ASC,
                          CASE direction WHEN 'outside_in' THEN 0 ELSE 1 END ASC
                """,
                tuple(params),
            ).fetchall()
            return [self._row_to_sealed_observation(row) for row in rows]

    def record_collaborative_fact(
        self,
        token: ExecutionToken,
        *,
        team_id: str,
        area_id: str,
        citation_id: str,
        learned_from_message_id: str,
    ) -> None:
        _require_nonempty_str(team_id, "team_id")
        _require_nonempty_str(area_id, "area_id")
        validated_citation = _validate_citations((citation_id,), field_name="citation_id")[0]
        if not isinstance(learned_from_message_id, str) or not OPAQUE_MESSAGE_RE.fullmatch(
            learned_from_message_id
        ):
            raise IntegrityError(f"invalid learned_from_message_id: {learned_from_message_id!r}")

        with self._write_tx() as conn:
            self._authenticate_token(conn, token)
            if token.team_id != team_id and _role_str(token.role) != CLUB_MANAGER_ROLE:
                raise IntegrityError("ExecutionToken cannot record collaborative facts for another team")
            msg_row = conn.execute(
                "SELECT message_id FROM inbox_messages WHERE message_id = ?",
                (learned_from_message_id,),
            ).fetchone()
            if msg_row is None:
                raise IntegrityError("learned_from_message_id does not reference a persisted message")
            conn.execute(
                """
                INSERT INTO observed_facts (
                    team_id,
                    area_id,
                    participant_id,
                    citation_id,
                    fact_origin,
                    source_record_id,
                    recorded_at_ns
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(team_id, area_id, participant_id, citation_id, fact_origin) DO NOTHING
                """,
                (
                    team_id,
                    area_id,
                    token.participant_id,
                    validated_citation,
                    FactOrigin.COLLABORATIVE.value,
                    learned_from_message_id,
                    int(self._clock_ns()),
                ),
            )

    def list_observed_facts(
        self,
        *,
        team_id: str | None = None,
        area_id: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if team_id is not None:
            clauses.append("team_id = ?")
            params.append(team_id)
        if area_id is not None:
            clauses.append("area_id = ?")
            params.append(area_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._read_tx() as conn:
            rows = conn.execute(
                f"SELECT * FROM observed_facts {where_sql} ORDER BY fact_id ASC",
                tuple(params),
            ).fetchall()
            return [dict(row) for row in rows]

    def enqueue_team_message(
        self,
        sender_token: ExecutionToken,
        *,
        recipient_participant_id: str,
        area_id: str,
        logical_key: str,
        subject: str,
        body: str,
        citations: Sequence[str],
    ) -> tuple[str, bool]:
        if not isinstance(recipient_participant_id, str) or not OPAQUE_PARTICIPANT_RE.fullmatch(
            recipient_participant_id
        ):
            raise IntegrityError(f"invalid recipient_participant_id: {recipient_participant_id!r}")
        _require_nonempty_str(area_id, "area_id")
        _require_nonempty_str(logical_key, "logical_key")
        if not isinstance(subject, str) or not isinstance(body, str):
            raise TypeError("subject and body must be strings")
        clean_citations = _validate_citations(citations, field_name="citations")
        safe_subject = redact_prose_for_request(subject, secret_context=False).replace("\n", " ")[
            :_MAX_MESSAGE_SUBJECT_CHARS
        ]
        safe_body = redact_prose_for_request(body, secret_context=False)[:_MAX_MESSAGE_BODY_CHARS]

        with self._write_tx() as conn:
            self._authenticate_token(conn, sender_token, require_team=True)
            assert sender_token.team_id is not None

            recipient_row = conn.execute(
                "SELECT participant_id, team_id FROM participants WHERE participant_id = ?",
                (recipient_participant_id,),
            ).fetchone()
            if recipient_row is None:
                raise IntegrityError("unknown recipient_participant_id")
            if recipient_row["team_id"] != sender_token.team_id:
                raise IntegrityError("team inbox message cannot cross team boundaries")

            existing = conn.execute(
                "SELECT * FROM inbox_messages WHERE logical_key = ?",
                (logical_key,),
            ).fetchone()
            if existing is not None:
                if (
                    existing["inbox_kind"] != InboxKind.TEAM.value
                    or existing["sender_participant_id"] != sender_token.participant_id
                    or existing["recipient_participant_id"] != recipient_participant_id
                ):
                    raise IntegrityError("logical_key already bound to a different inbox message")
                return str(existing["message_id"]), True

            message_id = self._derive_id(
                "msg",
                24,
                f"message|{self._run_id}|team|{logical_key}",
            )
            if not OPAQUE_MESSAGE_RE.fullmatch(message_id):
                raise IntegrityError("generated message_id violated opaque format")

            conn.execute(
                """
                INSERT INTO inbox_messages (
                    message_id,
                    inbox_kind,
                    logical_key,
                    sender_participant_id,
                    sender_team_id,
                    recipient_participant_id,
                    recipient_team_id,
                    area_id,
                    target_area_id,
                    subject,
                    body,
                    citations_json,
                    delivery_state,
                    queued_at_ns
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?)
                """,
                (
                    message_id,
                    InboxKind.TEAM.value,
                    logical_key,
                    sender_token.participant_id,
                    sender_token.team_id,
                    recipient_participant_id,
                    sender_token.team_id,
                    area_id,
                    safe_subject,
                    safe_body,
                    _canonical_json_str(list(clean_citations)),
                    InboxDeliveryState.QUEUED.value,
                    int(self._clock_ns()),
                ),
            )
            return message_id, False

    def enqueue_cross_team_question(
        self,
        lead_token: ExecutionToken,
        *,
        target_area_id: str,
        logical_key: str,
        boundary_question: str,
        citations: Sequence[str],
    ) -> tuple[str, bool]:
        _require_nonempty_str(target_area_id, "target_area_id")
        _require_nonempty_str(logical_key, "logical_key")
        _require_nonempty_str(boundary_question, "boundary_question")
        clean_citations = _validate_citations(citations, field_name="citations")
        safe_question = redact_prose_for_request(boundary_question, secret_context=False)[
            :_MAX_MESSAGE_BODY_CHARS
        ]
        safe_subject = f"boundary_question:{target_area_id}"[:_MAX_MESSAGE_SUBJECT_CHARS]

        with self._write_tx() as conn:
            self._authenticate_token(
                conn,
                lead_token,
                required_role=Role.CLUB_TEAM_LEAD,
                require_team=True,
            )
            assert lead_token.team_id is not None

            existing = conn.execute(
                "SELECT * FROM inbox_messages WHERE logical_key = ?",
                (logical_key,),
            ).fetchone()
            if existing is not None:
                if (
                    existing["inbox_kind"] != InboxKind.CROSS_TEAM.value
                    or existing["sender_participant_id"] != lead_token.participant_id
                    or existing["target_area_id"] != target_area_id
                ):
                    raise IntegrityError("logical_key already bound to a different cross-team question")
                return str(existing["message_id"]), True

            board_row = conn.execute(
                "SELECT claimed_by_team FROM component_board WHERE area_id = ?",
                (target_area_id,),
            ).fetchone()
            recipient_team_id: str | None = None
            recipient_participant_id: str | None = None
            if board_row is not None and board_row["claimed_by_team"] is not None:
                claimed_team = str(board_row["claimed_by_team"])
                if claimed_team == lead_token.team_id:
                    raise IntegrityError("cross-team question cannot target an area claimed by the same team")
                lead_row = conn.execute(
                    "SELECT participant_id FROM participants WHERE team_id = ? AND role = ?",
                    (claimed_team, Role.CLUB_TEAM_LEAD.value),
                ).fetchone()
                if lead_row is not None:
                    recipient_team_id = claimed_team
                    recipient_participant_id = str(lead_row["participant_id"])

            message_id = self._derive_id(
                "msg",
                24,
                f"message|{self._run_id}|cross_team|{logical_key}",
            )
            if not OPAQUE_MESSAGE_RE.fullmatch(message_id):
                raise IntegrityError("generated message_id violated opaque format")

            conn.execute(
                """
                INSERT INTO inbox_messages (
                    message_id,
                    inbox_kind,
                    logical_key,
                    sender_participant_id,
                    sender_team_id,
                    recipient_participant_id,
                    recipient_team_id,
                    area_id,
                    target_area_id,
                    subject,
                    body,
                    citations_json,
                    delivery_state,
                    queued_at_ns
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?)
                """,
                (
                    message_id,
                    InboxKind.CROSS_TEAM.value,
                    logical_key,
                    lead_token.participant_id,
                    lead_token.team_id,
                    recipient_participant_id,
                    recipient_team_id,
                    target_area_id,
                    safe_subject,
                    safe_question,
                    _canonical_json_str(list(clean_citations)),
                    InboxDeliveryState.QUEUED.value,
                    int(self._clock_ns()),
                ),
            )
            return message_id, False

    def bind_cross_team_question_target(
        self,
        lead_token: ExecutionToken,
        message_id: str,
        resolved_target_area_id: str,
    ) -> bool:
        if not isinstance(message_id, str) or not OPAQUE_MESSAGE_RE.fullmatch(message_id):
            raise IntegrityError(f"invalid message_id: {message_id!r}")
        _require_nonempty_str(resolved_target_area_id, "resolved_target_area_id")

        with self._write_tx() as conn:
            self._authenticate_token(
                conn,
                lead_token,
                required_role=Role.CLUB_TEAM_LEAD,
                require_team=True,
            )
            assert lead_token.team_id is not None
            board_row = conn.execute(
                "SELECT claimed_by_team FROM component_board WHERE area_id = ?",
                (resolved_target_area_id,),
            ).fetchone()
            if board_row is None or board_row["claimed_by_team"] != lead_token.team_id:
                return False
            cur = conn.execute(
                """
                UPDATE inbox_messages
                   SET target_area_id = ?,
                       recipient_team_id = ?,
                       recipient_participant_id = ?
                 WHERE message_id = ?
                   AND inbox_kind = 'cross_team_inbox'
                   AND delivery_state = 'queued'
                   AND (recipient_team_id IS NULL OR recipient_team_id = ?)
                """,
                (
                    resolved_target_area_id,
                    lead_token.team_id,
                    lead_token.participant_id,
                    message_id,
                    lead_token.team_id,
                ),
            )
            return cur.rowcount > 0

    def deliver_turn_boundary_messages(
        self,
        recipient_token: ExecutionToken,
        recipient_capability: CellCapability,
        *,
        target_area_id: str | None = None,
        message_ids: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        if not isinstance(recipient_capability, CellCapability):
            raise TypeError("recipient_capability must be a CellCapability")
        recipient_capability.verify()
        if target_area_id is not None:
            _require_nonempty_str(target_area_id, "target_area_id")
        msg_id_filter: frozenset[str] | None = None
        if message_ids is not None:
            msg_id_filter = frozenset(str(mid) for mid in message_ids if str(mid))
            if not msg_id_filter:
                return []

        with self._write_tx() as conn:
            self._authenticate_token(conn, recipient_token)
            if recipient_token.role is Role.CLUB_TEAM_LEAD and recipient_token.team_id is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM inbox_messages
                     WHERE delivery_state = 'queued'
                       AND (
                           recipient_participant_id = ?
                           OR (
                               inbox_kind = 'cross_team_inbox'
                               AND recipient_participant_id IS NULL
                               AND target_area_id IN (
                                   SELECT area_id FROM component_board WHERE claimed_by_team = ?
                               )
                           )
                       )
                     ORDER BY sequence ASC
                    """,
                    (
                        recipient_token.participant_id,
                        recipient_token.team_id,
                    ),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM inbox_messages
                     WHERE delivery_state = 'queued'
                       AND recipient_participant_id = ?
                     ORDER BY sequence ASC
                    """,
                    (recipient_token.participant_id,),
                ).fetchall()

            if target_area_id is not None:
                rows = [
                    row
                    for row in rows
                    if (
                        row["inbox_kind"] == InboxKind.CROSS_TEAM.value
                        and row["target_area_id"] == target_area_id
                    )
                    or (
                        row["inbox_kind"] == InboxKind.TEAM.value
                        and (row["area_id"] == target_area_id or row["area_id"] is None)
                    )
                ]
            if msg_id_filter is not None:
                rows = [row for row in rows if str(row["message_id"]) in msg_id_filter]

            delivered: list[dict[str, Any]] = []
            now_ns = int(self._clock_ns())

            for row in rows:
                citations = [str(item) for item in json.loads(row["citations_json"])]
                allowed_citations = [
                    ref for ref in citations if recipient_capability.entity_in_scope(ref)
                ]
                withheld_citations = [
                    ref for ref in citations if not recipient_capability.entity_in_scope(ref)
                ]
                all_citations_unauthorized = bool(citations) and not allowed_citations

                if withheld_citations:
                    conn.execute(
                        """
                        UPDATE club_session
                           SET recipient_access_denials = recipient_access_denials + ?
                         WHERE session_id = 1
                        """,
                        (len(withheld_citations),),
                    )
                    conn.execute(
                        """
                        INSERT INTO inbox_access_events (
                            message_id,
                            sender_participant_id,
                            recipient_participant_id,
                            event_state,
                            all_citations_unauthorized,
                            withheld_count,
                            withheld_ungranted_citations_json,
                            capability_sha256,
                            recorded_at_ns
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            row["message_id"],
                            row["sender_participant_id"],
                            recipient_token.participant_id,
                            InboxDeliveryState.DENIED_ACCESS.value,
                            1 if all_citations_unauthorized else 0,
                            len(withheld_citations),
                            _canonical_json_str(withheld_citations),
                            recipient_capability.capability_sha256,
                            now_ns,
                        ),
                    )

                safe_subject = str(row["subject"])[:_MAX_MESSAGE_SUBJECT_CHARS]
                safe_body = str(row["body"])[:_MAX_MESSAGE_BODY_CHARS]
                has_safe_text = bool(safe_subject.strip() or safe_body.strip())

                if not has_safe_text and all_citations_unauthorized:
                    conn.execute(
                        """
                        UPDATE inbox_messages
                           SET recipient_participant_id = ?,
                               recipient_team_id = ?,
                               allowed_citations_json = '[]',
                               withheld_ungranted_citations_json = ?,
                               delivery_state = ?,
                               delivered_at_ns = ?
                         WHERE message_id = ?
                        """,
                        (
                            recipient_token.participant_id,
                            recipient_token.team_id,
                            _canonical_json_str(withheld_citations),
                            InboxDeliveryState.DENIED_ACCESS.value,
                            now_ns,
                            row["message_id"],
                        ),
                    )
                    continue

                conn.execute(
                    """
                    UPDATE inbox_messages
                       SET recipient_participant_id = ?,
                           recipient_team_id = ?,
                           allowed_citations_json = ?,
                           withheld_ungranted_citations_json = ?,
                           delivery_state = ?,
                           delivered_at_ns = ?
                     WHERE message_id = ?
                    """,
                    (
                        recipient_token.participant_id,
                        recipient_token.team_id,
                        _canonical_json_str(allowed_citations),
                        _canonical_json_str(withheld_citations),
                        InboxDeliveryState.INCLUDED_IN_DISPATCHED_TURN.value,
                        now_ns,
                        row["message_id"],
                    ),
                )
                delivered.append({
                    "message_id": str(row["message_id"]),
                    "inbox_kind": str(row["inbox_kind"]),
                    "delivery_state": InboxDeliveryState.INCLUDED_IN_DISPATCHED_TURN.value,
                    "sender_participant_id": str(row["sender_participant_id"]),
                    "sender_team_id": str(row["sender_team_id"]),
                    "recipient_participant_id": recipient_token.participant_id,
                    "area_id": row["area_id"],
                    "target_area_id": row["target_area_id"],
                    "subject": safe_subject,
                    "body": safe_body,
                    "citations": allowed_citations,
                    "withheld_ungranted_citations": len(withheld_citations),
                    "access_denied": all_citations_unauthorized,
                    "access_event": (
                        InboxDeliveryState.DENIED_ACCESS.value if withheld_citations else None
                    ),
                })

            return delivered

    def record_message_answered(
        self,
        responder_token: ExecutionToken,
        message_id: str,
        answer_message_id: str | None = None,
        *,
        answer_body: str | None = None,
        answer_citations: Sequence[str] = (),
    ) -> None:
        if not isinstance(message_id, str) or not OPAQUE_MESSAGE_RE.fullmatch(message_id):
            raise IntegrityError(f"invalid message_id: {message_id!r}")
        if answer_message_id is not None and (
            not isinstance(answer_message_id, str) or not OPAQUE_MESSAGE_RE.fullmatch(answer_message_id)
        ):
            raise IntegrityError(f"invalid answer_message_id: {answer_message_id!r}")
        clean_ans_citations = _validate_citations(answer_citations, field_name="answer_citations")
        safe_ans_body: str | None = None
        if answer_body is not None:
            if not isinstance(answer_body, str):
                raise TypeError("answer_body must be a string or None")
            if TOOL_OBSERVATION_PREFIX in answer_body:
                raise IntegrityError("answer_body contains forbidden SAST tool_observation identity")
            stripped_ans = redact_prose_for_request(answer_body, secret_context=False).strip()
            safe_ans_body = stripped_ans[:_MAX_MESSAGE_BODY_CHARS] if stripped_ans else None

        with self._write_tx() as conn:
            self._authenticate_token(conn, responder_token)
            row = conn.execute(
                "SELECT * FROM inbox_messages WHERE message_id = ?",
                (message_id,),
            ).fetchone()
            if row is None:
                raise IntegrityError("unknown message_id")
            if row["recipient_participant_id"] != responder_token.participant_id:
                raise IntegrityError("responder_token is not the delivered recipient of message_id")
            if answer_message_id is not None:
                ans = conn.execute(
                    "SELECT message_id FROM inbox_messages WHERE message_id = ?",
                    (answer_message_id,),
                ).fetchone()
                if ans is None:
                    raise IntegrityError("answer_message_id does not reference a persisted message")
            if row["delivery_state"] == InboxDeliveryState.ANSWERED.value:
                if row["answer_message_id"] == answer_message_id:
                    return
                raise IntegrityError("message already answered with a different answer_message_id")
            if row["delivery_state"] != InboxDeliveryState.INCLUDED_IN_DISPATCHED_TURN.value:
                raise IntegrityError(
                    f"cannot mark message in state {row['delivery_state']!r} as answered"
                )

            conn.execute(
                """
                UPDATE inbox_messages
                   SET delivery_state = ?,
                       answer_message_id = ?,
                       answer_body = ?,
                       answer_citations_json = ?,
                       answered_at_ns = ?
                 WHERE message_id = ?
                """,
                (
                    InboxDeliveryState.ANSWERED.value,
                    answer_message_id,
                    safe_ans_body,
                    _canonical_json_str(list(clean_ans_citations)) if clean_ans_citations else None,
                    int(self._clock_ns()),
                    message_id,
                ),
            )

    @staticmethod
    def _row_to_inbox_dict(row: sqlite3.Row) -> dict[str, Any]:
        out = dict(row)
        out["citations"] = json.loads(row["citations_json"])
        out["allowed_citations"] = (
            json.loads(row["allowed_citations_json"])
            if row["allowed_citations_json"] is not None
            else None
        )
        out["withheld_ungranted_citations"] = json.loads(row["withheld_ungranted_citations_json"])
        out["answer_citations"] = (
            json.loads(out["answer_citations_json"])
            if out.get("answer_citations_json") is not None
            else []
        )
        return out

    def get_inbox_message(self, message_id: str) -> dict[str, Any] | None:
        with self._read_tx() as conn:
            row = conn.execute(
                "SELECT * FROM inbox_messages WHERE message_id = ?",
                (message_id,),
            ).fetchone()
            return None if row is None else self._row_to_inbox_dict(row)

    def list_inbox_messages(self, *, inbox_kind: InboxKind | None = None) -> list[dict[str, Any]]:
        with self._read_tx() as conn:
            if inbox_kind is None:
                rows = conn.execute("SELECT * FROM inbox_messages ORDER BY sequence ASC").fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM inbox_messages WHERE inbox_kind = ? ORDER BY sequence ASC",
                    (InboxKind(inbox_kind).value,),
                ).fetchall()
            return [self._row_to_inbox_dict(row) for row in rows]

    def list_access_denial_events(self) -> list[dict[str, Any]]:
        with self._read_tx() as conn:
            rows = conn.execute(
                "SELECT * FROM inbox_access_events ORDER BY event_id ASC"
            ).fetchall()
            events: list[dict[str, Any]] = []
            for row in rows:
                item = dict(row)
                item["all_citations_unauthorized"] = bool(row["all_citations_unauthorized"])
                item["withheld_ungranted_citations"] = json.loads(
                    row["withheld_ungranted_citations_json"]
                )
                events.append(item)
            return events

    def _build_summary(self, conn: sqlite3.Connection) -> dict[str, Any]:
        session = conn.execute("SELECT * FROM club_session WHERE session_id = 1").fetchone()
        end_ns = (
            int(session["closed_at_ns"])
            if session["closed_at_ns"] is not None
            else int(self._clock_ns())
        )
        started_ns = int(session["started_at_ns"])
        deadline_ns = (
            int(session["original_deadline_ns"])
            if session["closed_at_ns"] is not None
            else self.original_deadline_ns
        )
        elapsed_ms = max(0, (end_ns - started_ns) // 1_000_000)

        teams_count = int(conn.execute("SELECT COUNT(*) FROM teams").fetchone()[0])
        participants_count = int(conn.execute("SELECT COUNT(*) FROM participants").fetchone()[0])

        board_rows = conn.execute(
            "SELECT area_id, state, claimed_by_team, untagged_first_party FROM component_board ORDER BY rowid"
        ).fetchall()
        board_counts = {state.value: 0 for state in AreaState}
        uncovered_area_ids: list[str] = []
        claimed_count = 0
        untagged_count = 0
        for row in board_rows:
            st = str(row["state"])
            board_counts[st] = board_counts.get(st, 0) + 1
            if st == AreaState.AVAILABLE.value:
                uncovered_area_ids.append(str(row["area_id"]))
            if row["claimed_by_team"] is not None:
                claimed_count += 1
            if int(row["untagged_first_party"]) == 1:
                untagged_count += 1

        collaborations_count = int(
            conn.execute("SELECT COUNT(*) FROM cross_team_collaborations").fetchone()[0]
        )

        assignments_by_lifecycle = {state.value: 0 for state in AssignmentLifecycle}
        for row in conn.execute(
            "SELECT lifecycle, COUNT(*) AS cnt FROM assignments GROUP BY lifecycle"
        ).fetchall():
            assignments_by_lifecycle[str(row["lifecycle"])] = int(row["cnt"])

        attempts_by_lifecycle = {state.value: 0 for state in AssignmentLifecycle}
        for row in conn.execute(
            "SELECT lifecycle, COUNT(*) AS cnt FROM assignment_attempts GROUP BY lifecycle"
        ).fetchall():
            attempts_by_lifecycle[str(row["lifecycle"])] = int(row["cnt"])

        failures_by_layer = {
            layer.value: 0 for layer in FailureLayer if layer is not FailureLayer.NONE
        }
        for row in conn.execute(
            """
            SELECT failure_layer, COUNT(*) AS cnt
              FROM assignment_attempts
             WHERE failure_layer != 'none'
             GROUP BY failure_layer
            """
        ).fetchall():
            failures_by_layer[str(row["failure_layer"])] = int(row["cnt"])
        failures_by_layer[FailureLayer.DEADLINE.value] = int(session["expired_post_deadline_skips"])

        no_claim_teams_row = conn.execute(
            """
            SELECT COUNT(*) FROM teams t
             WHERE EXISTS (
                 SELECT 1 FROM assignments a
                  WHERE a.team_id = t.team_id AND a.lifecycle = 'no_claim'
             )
               AND NOT EXISTS (
                 SELECT 1 FROM assignments a
                  WHERE a.team_id = t.team_id AND a.lifecycle = 'signed_off_final'
             )
            """
        ).fetchone()
        no_claim_teams = int(no_claim_teams_row[0])

        sealed_counts = {
            ReadingDirection.OUTSIDE_IN.value: 0,
            ReadingDirection.INSIDE_OUT.value: 0,
        }
        for row in conn.execute(
            "SELECT direction, COUNT(*) AS cnt FROM sealed_observations GROUP BY direction"
        ).fetchall():
            sealed_counts[str(row["direction"])] = int(row["cnt"])

        facts_by_origin = {origin.value: 0 for origin in FactOrigin}
        for row in conn.execute(
            "SELECT fact_origin, COUNT(*) AS cnt FROM observed_facts GROUP BY fact_origin"
        ).fetchall():
            facts_by_origin[str(row["fact_origin"])] = int(row["cnt"])

        team_inbox_counts = {state.value: 0 for state in InboxDeliveryState}
        cross_team_inbox_counts = {state.value: 0 for state in InboxDeliveryState}
        for row in conn.execute(
            """
            SELECT inbox_kind, delivery_state, COUNT(*) AS cnt
              FROM inbox_messages
             GROUP BY inbox_kind, delivery_state
            """
        ).fetchall():
            target = (
                team_inbox_counts
                if row["inbox_kind"] == InboxKind.TEAM.value
                else cross_team_inbox_counts
            )
            target[str(row["delivery_state"])] = int(row["cnt"])

        access_denial_events_count = int(
            conn.execute("SELECT COUNT(*) FROM inbox_access_events").fetchone()[0]
        )

        return {
            "run_id": self._run_id,
            "attempt_id": self._attempt_id,
            "started_at_ns": started_ns,
            "original_deadline_ns": deadline_ns,
            "closed_at_ns": (
                int(session["closed_at_ns"]) if session["closed_at_ns"] is not None else None
            ),
            "club_deadline_seconds": int(session["club_deadline_seconds"]),
            "stage_stall_seconds": int(session["stage_stall_seconds"]),
            "worker_assignment_timeout_seconds": int(session["worker_assignment_timeout_seconds"]),
            "club_elapsed_ms": elapsed_ms,
            "deadline_expired": end_ns >= deadline_ns,
            "teams_registered": teams_count,
            "participants_registered": participants_count,
            "inflight_count": int(session["inflight_count"]),
            "max_concurrent_inflight_observed": int(session["max_concurrent_inflight_observed"]),
            "eligible_components_total": len(board_rows),
            "untagged_first_party_components_total": untagged_count,
            "board_counts": dict(sorted(board_counts.items())),
            "areas_available": board_counts[AreaState.AVAILABLE.value],
            "areas_claimed": claimed_count,
            "areas_assigned_open": board_counts[AreaState.ASSIGNED.value],
            "areas_closed": board_counts[AreaState.CLOSED.value],
            "areas_uncovered": board_counts[AreaState.AVAILABLE.value],
            "uncovered_area_ids": uncovered_area_ids,
            "area_claim_collisions": int(session["area_claim_collisions"]),
            "cross_team_collaborations_count": collaborations_count,
            "assignments_by_lifecycle": dict(sorted(assignments_by_lifecycle.items())),
            "attempts_by_lifecycle": dict(sorted(attempts_by_lifecycle.items())),
            "failures_by_layer": dict(sorted(failures_by_layer.items())),
            "deduplicated_resubmissions": int(session["deduplicated_resubmissions"]),
            "expired_post_deadline_skips": int(session["expired_post_deadline_skips"]),
            "no_claim_teams": no_claim_teams,
            "sealed_outside_in_count": sealed_counts[ReadingDirection.OUTSIDE_IN.value],
            "sealed_inside_out_count": sealed_counts[ReadingDirection.INSIDE_OUT.value],
            "independent_facts_count": facts_by_origin[FactOrigin.INDEPENDENT.value],
            "collaborative_facts_count": facts_by_origin[FactOrigin.COLLABORATIVE.value],
            "facts_by_origin": dict(sorted(facts_by_origin.items())),
            "team_inbox_counts": dict(sorted(team_inbox_counts.items())),
            "cross_team_inbox_counts": dict(sorted(cross_team_inbox_counts.items())),
            "recipient_access_denials": int(session["recipient_access_denials"]),
            "access_denial_events_count": access_denial_events_count,
        }

    def snapshot_summary(self) -> dict[str, Any]:
        with self._read_tx() as conn:
            return self._build_summary(conn)

    def close_session(self) -> dict[str, Any]:
        with self._write_tx() as conn:
            now_ns = int(self._clock_ns())
            conn.execute(
                """
                UPDATE inbox_messages
                   SET delivery_state = ?,
                       cutoff_at_ns = COALESCE(cutoff_at_ns, ?)
                 WHERE inbox_kind = ?
                   AND delivery_state IN (?, ?)
                """,
                (
                    InboxDeliveryState.UNANSWERED_AT_CUTOFF.value,
                    now_ns,
                    InboxKind.CROSS_TEAM.value,
                    InboxDeliveryState.QUEUED.value,
                    InboxDeliveryState.INCLUDED_IN_DISPATCHED_TURN.value,
                ),
            )
            conn.execute(
                """
                UPDATE club_session
                   SET closed_at_ns = ?, original_deadline_ns = ?
                 WHERE session_id = 1 AND closed_at_ns IS NULL
                """,
                (now_ns, self.original_deadline_ns),
            )
            return self._build_summary(conn)


__all__ = [
    "AssignmentLease",
    "CLUB_MANAGER_ROLE",
    "ClubCoordinationStore",
    "ExecutionToken",
    "TeamRegistration",
]
