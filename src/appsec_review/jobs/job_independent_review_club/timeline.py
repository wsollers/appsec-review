"""Sanitized read-only operator timeline builder for ``job_independent_review_club``.

Records safe participant/assignment identifiers, execution limits, monotonic and UTC timestamps,
bounded ``asr:...`` logical evidence identities, and receipt digests across the seven closed
``TimelinePhase`` stages without ever echoing source bodies, uploaded content, credentials,
account identifiers, filesystem paths, or raw search query strings.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import re
import threading
import time
from typing import Any

from appsec_review.retrieval.index import INDEX_NAMES
from appsec_review.review.capability import (
    CellCapability,
    FORBIDDEN_PARAMETERS,
    IDENTITY_PARAMETERS,
    LOCATOR_TOOLS,
    TOOL_OBSERVATION_PREFIX,
    TOOL_SCHEMAS,
    normalize_request,
)
from appsec_review.review.identity import sha256_hex
from appsec_review.review.independent_club import (
    CLUB_ROLES,
    LOGICAL_ID_RE,
    OPAQUE_ASSIGNMENT_RE,
    OPAQUE_ATTEMPT_RE,
    OPAQUE_PARTICIPANT_RE,
    OPAQUE_TEAM_RE,
    TIMELINE_SCHEMA,
    TimelineEvent,
    TimelinePhase,
)
from appsec_review.review.labels import LABEL, LabelTable
from appsec_review.review.models import IntegrityError, Role
from appsec_review.review.secret_redaction import redact_prose_for_request

MAX_TIMELINE_EVIDENCE_REFS = 128
_MAX_STORED_EVIDENCE_REFS = 10_000
UNAVAILABLE_HISTORY_DETAIL_CODE = "historical_record_unavailable"
CLUB_MANAGER_ROLE = "club_manager"

ALLOWED_LIMIT_KEYS: frozenset[str] = frozenset({
    "timeout_seconds",
    "max_queries",
    "max_turns",
    "remaining_club_seconds",
    "page_size",
    "max_depth",
    "max_result_bytes",
    "max_input_tokens",
    "max_output_tokens",
})

_ALLOWED_ROLES: frozenset[str] = frozenset({*(role.value for role in CLUB_ROLES), CLUB_MANAGER_ROLE})
_SAFE_AREA_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$")
_SAFE_DETAIL_CODE_RE = re.compile(r"^[a-z][a-z0-9_.:-]{0,127}$")
_SAFE_RUN_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_SLUG_VALUE_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,63}$")
_PATH_OR_URI_RE = re.compile(r"(^[/~]|^[A-Za-z]:[\\/]|\.\.|[\\/]|[\x00\r\n]|^file:|://)")
_EMAIL_OR_ACCOUNT_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_KNOWN_CREDENTIAL_RE = re.compile(
    r"(?i)(?:gh[pousr]_[A-Za-z0-9_]{6,}|github_pat_[A-Za-z0-9_]{12,}|"
    r"sk_(?:live|test)_[A-Za-z0-9_]{6,}|sk-[A-Za-z0-9_-]{8,}|"
    r"AKIA[0-9A-Z]{8,}|ASIA[0-9A-Z]{8,}|AIza[0-9A-Za-z_-]{12,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|"
    r"bearer\s+[A-Za-z0-9._~+/=-]{4,}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)"
)

_SEARCH_KEYS: frozenset[str] = frozenset({
    "query",
    "text",
    "search",
    "q",
    "term",
    "terms",
    "keywords",
    "substring",
    "symbol_query",
    "name_query",
})

_STRIPPED_CONTENT_AND_SECRET_KEYS: frozenset[str] = frozenset({
    *FORBIDDEN_PARAMETERS,
    "source",
    "source_body",
    "source_code",
    "body",
    "content",
    "uploaded_content",
    "upload",
    "uploads",
    "code",
    "excerpt",
    "snippet",
    "lines",
    "raw",
    "raw_output",
    "patch",
    "diff",
    "stdout",
    "stderr",
    "prompt",
    "response",
    "transcript",
    "statement",
    "account",
    "account_id",
    "user",
    "user_id",
    "username",
    "login",
    "email",
    "author",
    "owner",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "password",
    "passwd",
    "api_key",
    "private_key",
    "client_secret",
    "credential",
    "credentials",
    "authorization",
    "cookie",
    "bearer",
})

_NUMERIC_TOOL_PARAMS: frozenset[str] = frozenset({
    "limit",
    "depth",
    "offset",
    "line",
    "start_line",
    "end_line",
    "context_lines",
})
_ALLOWED_EXPAND_FILES: frozenset[str] = frozenset({
    "gaps.jsonl",
    "corroborating_findings.jsonl",
    "unit_context.jsonl",
})

_SAFE_METADATA_SLUG_KEYS: frozenset[str] = frozenset({
    "tool",
    "denial_code",
    "status",
    "result_state",
    "disposition",
    "stop_reason",
    "outcome",
    "direction",
    "followup_resolution",
    "blue_disposition",
    "inbox_kind",
    "delivery_state",
    "failure_layer",
    "lifecycle",
    "phase_name",
})
_SAFE_METADATA_INT_KEYS: frozenset[str] = frozenset({
    "turn",
    "request_index",
    "included_in_turn",
    "result_count",
    "lookup_rows",
    "withheld_count",
    "gap_count",
    "omitted",
    "attempt_number",
    "depth",
})
_SAFE_METADATA_BOOL_KEYS: frozenset[str] = frozenset({
    "truncated",
    "gaps_truncated",
    "deduplicated",
    "sast_blind",
    "disputed_by_blue",
})


def _default_utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_utc(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    else:
        moment = moment.astimezone(timezone.utc)
    return moment.isoformat().replace("+00:00", "Z")


def _looks_unsafe_text(value: str) -> bool:
    if not value:
        return False
    if _PATH_OR_URI_RE.search(value) or _EMAIL_OR_ACCOUNT_RE.search(value) or _KNOWN_CREDENTIAL_RE.search(value):
        return True
    redacted = redact_prose_for_request(value, secret_context=False)
    return "<redacted:" in redacted


def sanitize_search_value(value: Any) -> dict[str, Any]:
    """Replace a raw search/query/text value with length and SHA-256 metadata only."""
    if isinstance(value, str):
        return {
            "redacted": "search_metadata",
            "length": len(value),
            "sha256": sha256_hex(value),
        }
    if isinstance(value, (list, tuple)):
        joined = "\x00".join(str(item) for item in value)
        return {
            "redacted": "search_metadata",
            "item_count": len(value),
            "length": sum(len(str(item)) for item in value),
            "sha256": sha256_hex(joined),
        }
    rendered = str(value)
    return {
        "redacted": "search_metadata",
        "length": len(rendered),
        "sha256": sha256_hex(rendered),
    }


def sanitize_tool_request(
    request: Any,
    *,
    capability: CellCapability | None = None,
    labels: LabelTable | None = None,
    seen_entities: Iterable[str] = (),
) -> dict[str, Any]:
    """Project a worker retrieval request onto closed tool fields without echoing searches or paths."""
    if not isinstance(request, Mapping):
        return {"tool": "unknown", "parameters": {}, "omitted": 1}
    normalized = normalize_request(request)
    if not isinstance(normalized, Mapping):
        return {"tool": "unknown", "parameters": {}, "omitted": 1}
    raw_tool = normalized.get("tool")
    tool = raw_tool if isinstance(raw_tool, str) and raw_tool in TOOL_SCHEMAS else "unknown"
    params = normalized.get("parameters", {})
    if not isinstance(params, Mapping):
        return {"tool": tool, "parameters": {}, "omitted": 1}

    seen_set = {item for item in seen_entities if isinstance(item, str) and LOGICAL_ID_RE.fullmatch(item)}
    allowed_indexes = set(capability.indexes) if capability is not None else set(INDEX_NAMES)
    fields = TOOL_SCHEMAS.get(tool, {}).get("properties", {})
    kept: dict[str, Any] = {}
    extra_top = len(set(normalized) - {"tool", "parameters"})
    dropped_top_notes = max(0, len(request) - len(normalized)) if "parameters" in request else 0
    omitted = extra_top + dropped_top_notes

    for raw_key, value in params.items():
        if not isinstance(raw_key, str):
            omitted += 1
            continue
        key_lower = raw_key.lower()
        if key_lower in _SEARCH_KEYS or (raw_key in {"symbol", "name"} and isinstance(value, str)):
            kept[raw_key if raw_key in fields or key_lower in _SEARCH_KEYS else "query"] = sanitize_search_value(value)
            continue
        if raw_key == "locator" and tool in LOCATOR_TOOLS and isinstance(value, Mapping):
            line = value.get("line")
            if type(line) is int and 1 <= line <= 10_000_000:
                kept["locator"] = {"line": line}
                omitted += max(0, len(value) - 1)
            else:
                omitted += max(1, len(value))
            continue
        if key_lower in _STRIPPED_CONTENT_AND_SECRET_KEYS and raw_key not in IDENTITY_PARAMETERS:
            omitted += 1
            continue
        if raw_key not in fields:
            omitted += 1
            continue
        schema = fields[raw_key]
        if raw_key in _NUMERIC_TOOL_PARAMS and type(value) is int:
            low = max(0, int(schema.get("minimum", 0)))
            high = min(10_000_000, int(schema.get("maximum", 10_000_000)))
            if low <= value <= high:
                kept[raw_key] = value
            else:
                omitted += 1
        elif raw_key in IDENTITY_PARAMETERS and isinstance(value, str) and LOGICAL_ID_RE.fullmatch(value):
            if value.startswith(TOOL_OBSERVATION_PREFIX):
                omitted += 1
            elif capability is None or capability.entity_in_scope(value) or value in seen_set:
                kept[raw_key] = value
            else:
                omitted += 1
        elif raw_key == "label" and isinstance(value, str) and LABEL.fullmatch(value):
            if labels is None or labels.resolve(value) is not None:
                kept[raw_key] = value
            else:
                omitted += 1
        elif raw_key == "files" and isinstance(value, str) and value in _ALLOWED_EXPAND_FILES:
            kept[raw_key] = value
        elif isinstance(value, str) and value in schema.get("enum", ()) and not _looks_unsafe_text(value):
            kept[raw_key] = value
        elif (
            raw_key == "indexes"
            and isinstance(value, (list, tuple))
            and len(value) <= len(allowed_indexes)
            and all(isinstance(item, str) and item in allowed_indexes and item != "observations" for item in value)
        ):
            kept[raw_key] = list(value)
        else:
            omitted += 1

    return {
        "tool": tool,
        "parameters": dict(sorted(kept.items())),
        "omitted": omitted,
    }


def sanitize_timeline_metadata(
    metadata: Mapping[str, Any] | None,
    *,
    capability: CellCapability | None = None,
    labels: LabelTable | None = None,
    seen_entities: Iterable[str] = (),
) -> dict[str, Any]:
    """Sanitize auxiliary timeline metadata, stripping unsafe keys and hashing search inputs."""
    if metadata is None:
        return {}
    if not isinstance(metadata, Mapping):
        raise IntegrityError("timeline metadata must be a mapping when provided")

    clean: dict[str, Any] = {}
    omitted_fields = 0
    search_digests: dict[str, dict[str, Any]] = {}

    for raw_key, value in sorted(metadata.items(), key=lambda item: str(item[0])):
        if not isinstance(raw_key, str):
            omitted_fields += 1
            continue
        key_lower = raw_key.lower()
        if key_lower in _SEARCH_KEYS:
            search_digests[key_lower] = sanitize_search_value(value)
            continue
        if key_lower in _STRIPPED_CONTENT_AND_SECRET_KEYS:
            omitted_fields += 1
            continue
        if raw_key == "request":
            clean["request"] = sanitize_tool_request(
                value,
                capability=capability,
                labels=labels,
                seen_entities=seen_entities,
            )
            continue
        if raw_key == "parameters" and "request" not in metadata and isinstance(value, Mapping):
            synthesized = {"tool": metadata.get("tool", "unknown"), "parameters": value}
            clean["parameters"] = sanitize_tool_request(
                synthesized,
                capability=capability,
                labels=labels,
                seen_entities=seen_entities,
            )["parameters"]
            continue
        if raw_key in _SAFE_METADATA_SLUG_KEYS:
            slug = value.value if hasattr(value, "value") and isinstance(value.value, str) else value
            if isinstance(slug, str) and _SAFE_SLUG_VALUE_RE.fullmatch(slug) and not _looks_unsafe_text(slug):
                clean[raw_key] = slug
            else:
                omitted_fields += 1
            continue
        if raw_key in _SAFE_METADATA_INT_KEYS and type(value) is int and 0 <= value <= 10_000_000:
            clean[raw_key] = value
            continue
        if raw_key in _SAFE_METADATA_BOOL_KEYS and type(value) is bool:
            clean[raw_key] = value
            continue
        omitted_fields += 1

    if search_digests:
        clean["search_metadata"] = dict(sorted(search_digests.items()))
    if omitted_fields > 0:
        clean["omitted_fields"] = omitted_fields
    return dict(sorted(clean.items()))


def sanitize_evidence_refs(evidence_refs: Iterable[Any] | None) -> tuple[tuple[str, ...], int]:
    """Keep distinct non-SAST ``asr:...`` logical identities in order; strip everything else."""
    if evidence_refs is None:
        return (), 0
    if isinstance(evidence_refs, (str, bytes)):
        raise IntegrityError("evidence_refs must be a sequence of logical identities, not a bare string")
    kept: list[str] = []
    seen: set[str] = set()
    stripped = 0
    for item in evidence_refs:
        if (
            isinstance(item, str)
            and LOGICAL_ID_RE.fullmatch(item)
            and not item.startswith(TOOL_OBSERVATION_PREFIX)
        ):
            if item not in seen and len(kept) < _MAX_STORED_EVIDENCE_REFS:
                seen.add(item)
                kept.append(item)
        else:
            stripped += 1
    return tuple(kept), stripped


def sanitize_limits(limits: Mapping[str, int | float | None] | None) -> dict[str, int | None]:
    """Normalize bounded execution limits to declared integer-or-None keys."""
    if limits is None:
        return {}
    if not isinstance(limits, Mapping):
        raise IntegrityError("timeline limits must be a mapping")
    normalized: dict[str, int | None] = {}
    for key, value in sorted(limits.items()):
        if key not in ALLOWED_LIMIT_KEYS:
            continue
        if value is None:
            normalized[key] = None
        elif isinstance(value, bool):
            raise IntegrityError(f"timeline limit {key!r} cannot be a boolean")
        elif isinstance(value, (int, float)):
            normalized[key] = max(0, int(value))
        else:
            raise IntegrityError(f"timeline limit {key!r} must be numeric or None")
    return normalized


def _validate_optional_pattern(value: str | None, pattern: re.Pattern[str], field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise IntegrityError(f"invalid timeline {field_name}: {value!r}")
    return value


def _validate_role(role: Role | str | None) -> str | None:
    if role is None:
        return None
    value = role.value if isinstance(role, Role) else role
    if not isinstance(value, str) or value not in _ALLOWED_ROLES:
        raise IntegrityError(f"invalid timeline role: {role!r}")
    return value


def _validate_area_id(area_id: str | None) -> str | None:
    if area_id is None:
        return None
    if not isinstance(area_id, str) or not _SAFE_AREA_ID_RE.fullmatch(area_id) or _looks_unsafe_text(area_id):
        raise IntegrityError("invalid or unsafe timeline area_id")
    return area_id


def _validate_detail_code(detail_code: str) -> str:
    if (
        not isinstance(detail_code, str)
        or not _SAFE_DETAIL_CODE_RE.fullmatch(detail_code)
        or _looks_unsafe_text(detail_code)
    ):
        raise IntegrityError("timeline detail_code must be a closed lowercase identifier")
    return detail_code


@dataclass(frozen=True, slots=True)
class _RecordedTimelineEntry:
    event: TimelineEvent
    timestamp_utc: str
    metadata: Mapping[str, Any]

    def to_dict(self) -> dict[str, Any]:
        body = self.event.to_dict()
        body["timestamp_utc"] = self.timestamp_utc
        body["metadata"] = dict(self.metadata)
        return body


class TimelineRecorder:
    """Thread-safe builder for ``appsec-review/independent-club-timeline/1`` operator documents."""

    def __init__(
        self,
        *,
        clock_ns: Callable[[], int] = time.monotonic_ns,
        utc_clock: Callable[[], datetime] = _default_utc_now,
    ) -> None:
        self._clock_ns = clock_ns
        self._utc_clock = utc_clock
        self._lock = threading.RLock()
        self._entries: list[_RecordedTimelineEntry] = []

    @property
    def events(self) -> tuple[TimelineEvent, ...]:
        with self._lock:
            return tuple(entry.event for entry in self._entries)

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def record(
        self,
        phase: TimelinePhase,
        *,
        detail_code: str,
        team_id: str | None = None,
        participant_id: str | None = None,
        role: Role | str | None = None,
        assignment_id: str | None = None,
        attempt_id: str | None = None,
        area_id: str | None = None,
        evidence_refs: Iterable[Any] = (),
        limits: Mapping[str, int | float | None] | None = None,
        receipt_sha256: str | None = None,
        request: Any = None,
        metadata: Mapping[str, Any] | None = None,
        capability: CellCapability | None = None,
        labels: LabelTable | None = None,
        seen_entities: Iterable[str] = (),
        historical_available: bool = True,
        timestamp_ns: int | None = None,
        timestamp_utc: str | datetime | None = None,
    ) -> TimelineEvent:
        phase_enum = TimelinePhase(phase)
        if type(historical_available) is not bool:
            raise IntegrityError("historical_available must be a boolean")

        clean_team_id = _validate_optional_pattern(team_id, OPAQUE_TEAM_RE, "team_id")
        clean_participant_id = _validate_optional_pattern(participant_id, OPAQUE_PARTICIPANT_RE, "participant_id")
        clean_role = _validate_role(role)
        clean_assignment_id = _validate_optional_pattern(assignment_id, OPAQUE_ASSIGNMENT_RE, "assignment_id")
        clean_attempt_id = _validate_optional_pattern(attempt_id, OPAQUE_ATTEMPT_RE, "attempt_id")
        clean_area_id = _validate_area_id(area_id)
        clean_detail_code = _validate_detail_code(detail_code)
        clean_receipt_sha256 = _validate_optional_pattern(receipt_sha256, _SHA256_RE, "receipt_sha256")
        clean_refs, stripped_refs = sanitize_evidence_refs(evidence_refs)
        clean_limits = sanitize_limits(limits)

        merged_meta: dict[str, Any] = dict(metadata) if metadata is not None else {}
        if request is not None:
            merged_meta["request"] = request
        clean_metadata = sanitize_timeline_metadata(
            merged_meta,
            capability=capability,
            labels=labels,
            seen_entities=seen_entities,
        )
        if stripped_refs > 0:
            clean_metadata["stripped_invalid_refs"] = stripped_refs
            clean_metadata = dict(sorted(clean_metadata.items()))

        with self._lock:
            seq = len(self._entries) + 1
            mono_ns = int(self._clock_ns()) if timestamp_ns is None else int(timestamp_ns)
            if mono_ns < 0:
                raise IntegrityError("timeline timestamp_ns must be non-negative")
            if timestamp_utc is None:
                utc_str = _format_utc(self._utc_clock())
            elif isinstance(timestamp_utc, datetime):
                utc_str = _format_utc(timestamp_utc)
            elif isinstance(timestamp_utc, str) and not _looks_unsafe_text(timestamp_utc):
                utc_str = timestamp_utc
            else:
                raise IntegrityError("invalid timeline timestamp_utc")

            event = TimelineEvent(
                sequence=seq,
                phase=phase_enum,
                timestamp_ns=mono_ns,
                team_id=clean_team_id,
                participant_id=clean_participant_id,
                role=clean_role,
                assignment_id=clean_assignment_id,
                attempt_id=clean_attempt_id,
                area_id=clean_area_id,
                detail_code=clean_detail_code,
                evidence_refs=clean_refs,
                limits=clean_limits,
                receipt_sha256=clean_receipt_sha256,
                historical_available=historical_available,
            )
            self._entries.append(_RecordedTimelineEntry(event=event, timestamp_utc=utc_str, metadata=clean_metadata))
            return event

    def record_assigned(
        self,
        *,
        detail_code: str = "assignment_dispatched",
        team_id: str | None = None,
        participant_id: str | None = None,
        role: Role | str | None = None,
        assignment_id: str | None = None,
        attempt_id: str | None = None,
        area_id: str | None = None,
        limits: Mapping[str, int | float | None] | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> TimelineEvent:
        return self.record(
            TimelinePhase.ASSIGNED,
            detail_code=detail_code,
            team_id=team_id,
            participant_id=participant_id,
            role=role,
            assignment_id=assignment_id,
            attempt_id=attempt_id,
            area_id=area_id,
            limits=limits,
            metadata=metadata,
        )

    def record_evidence_shown(
        self,
        *,
        detail_code: str = "initial_package_shown",
        team_id: str | None = None,
        participant_id: str | None = None,
        role: Role | str | None = None,
        assignment_id: str | None = None,
        attempt_id: str | None = None,
        area_id: str | None = None,
        evidence_refs: Iterable[Any] = (),
        limits: Mapping[str, int | float | None] | None = None,
        receipt_sha256: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> TimelineEvent:
        return self.record(
            TimelinePhase.EVIDENCE_SHOWN,
            detail_code=detail_code,
            team_id=team_id,
            participant_id=participant_id,
            role=role,
            assignment_id=assignment_id,
            attempt_id=attempt_id,
            area_id=area_id,
            evidence_refs=evidence_refs,
            limits=limits,
            receipt_sha256=receipt_sha256,
            metadata=metadata,
        )

    def record_request_allowed(
        self,
        *,
        detail_code: str = "retrieval_request_allowed",
        team_id: str | None = None,
        participant_id: str | None = None,
        role: Role | str | None = None,
        assignment_id: str | None = None,
        attempt_id: str | None = None,
        area_id: str | None = None,
        request: Any = None,
        evidence_refs: Iterable[Any] = (),
        limits: Mapping[str, int | float | None] | None = None,
        receipt_sha256: str | None = None,
        capability: CellCapability | None = None,
        labels: LabelTable | None = None,
        seen_entities: Iterable[str] = (),
        metadata: Mapping[str, Any] | None = None,
    ) -> TimelineEvent:
        return self.record(
            TimelinePhase.REQUEST_ALLOWED,
            detail_code=detail_code,
            team_id=team_id,
            participant_id=participant_id,
            role=role,
            assignment_id=assignment_id,
            attempt_id=attempt_id,
            area_id=area_id,
            evidence_refs=evidence_refs,
            limits=limits,
            receipt_sha256=receipt_sha256,
            request=request,
            capability=capability,
            labels=labels,
            seen_entities=seen_entities,
            metadata=metadata,
        )

    def record_request_denied(
        self,
        *,
        detail_code: str = "retrieval_request_denied",
        team_id: str | None = None,
        participant_id: str | None = None,
        role: Role | str | None = None,
        assignment_id: str | None = None,
        attempt_id: str | None = None,
        area_id: str | None = None,
        request: Any = None,
        limits: Mapping[str, int | float | None] | None = None,
        receipt_sha256: str | None = None,
        capability: CellCapability | None = None,
        labels: LabelTable | None = None,
        seen_entities: Iterable[str] = (),
        metadata: Mapping[str, Any] | None = None,
    ) -> TimelineEvent:
        return self.record(
            TimelinePhase.REQUEST_DENIED,
            detail_code=detail_code,
            team_id=team_id,
            participant_id=participant_id,
            role=role,
            assignment_id=assignment_id,
            attempt_id=attempt_id,
            area_id=area_id,
            limits=limits,
            receipt_sha256=receipt_sha256,
            request=request,
            capability=capability,
            labels=labels,
            seen_entities=seen_entities,
            metadata=metadata,
        )

    def record_results_returned(
        self,
        *,
        detail_code: str = "retrieval_results_returned",
        team_id: str | None = None,
        participant_id: str | None = None,
        role: Role | str | None = None,
        assignment_id: str | None = None,
        attempt_id: str | None = None,
        area_id: str | None = None,
        evidence_refs: Iterable[Any] = (),
        limits: Mapping[str, int | float | None] | None = None,
        receipt_sha256: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> TimelineEvent:
        return self.record(
            TimelinePhase.RESULTS_RETURNED,
            detail_code=detail_code,
            team_id=team_id,
            participant_id=participant_id,
            role=role,
            assignment_id=assignment_id,
            attempt_id=attempt_id,
            area_id=area_id,
            evidence_refs=evidence_refs,
            limits=limits,
            receipt_sha256=receipt_sha256,
            metadata=metadata,
        )

    def record_included_in_next_dispatch(
        self,
        *,
        detail_code: str = "included_in_dispatched_turn",
        team_id: str | None = None,
        participant_id: str | None = None,
        role: Role | str | None = None,
        assignment_id: str | None = None,
        attempt_id: str | None = None,
        area_id: str | None = None,
        evidence_refs: Iterable[Any] = (),
        limits: Mapping[str, int | float | None] | None = None,
        receipt_sha256: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> TimelineEvent:
        return self.record(
            TimelinePhase.INCLUDED_IN_NEXT_DISPATCH,
            detail_code=detail_code,
            team_id=team_id,
            participant_id=participant_id,
            role=role,
            assignment_id=assignment_id,
            attempt_id=attempt_id,
            area_id=area_id,
            evidence_refs=evidence_refs,
            limits=limits,
            receipt_sha256=receipt_sha256,
            metadata=metadata,
        )

    def record_cited_or_finished(
        self,
        *,
        detail_code: str = "assignment_finished",
        team_id: str | None = None,
        participant_id: str | None = None,
        role: Role | str | None = None,
        assignment_id: str | None = None,
        attempt_id: str | None = None,
        area_id: str | None = None,
        evidence_refs: Iterable[Any] = (),
        limits: Mapping[str, int | float | None] | None = None,
        receipt_sha256: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> TimelineEvent:
        return self.record(
            TimelinePhase.CITED_OR_FINISHED,
            detail_code=detail_code,
            team_id=team_id,
            participant_id=participant_id,
            role=role,
            assignment_id=assignment_id,
            attempt_id=attempt_id,
            area_id=area_id,
            evidence_refs=evidence_refs,
            limits=limits,
            receipt_sha256=receipt_sha256,
            metadata=metadata,
        )

    def record_unavailable_history(
        self,
        *,
        phase: TimelinePhase = TimelinePhase.CITED_OR_FINISHED,
        detail_code: str = UNAVAILABLE_HISTORY_DETAIL_CODE,
        team_id: str | None = None,
        participant_id: str | None = None,
        role: Role | str | None = None,
        assignment_id: str | None = None,
        attempt_id: str | None = None,
        area_id: str | None = None,
        limits: Mapping[str, int | float | None] | None = None,
        receipt_sha256: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> TimelineEvent:
        """Record an explicit unavailable-history marker rather than fabricating missing records."""
        return self.record(
            phase,
            detail_code=detail_code,
            team_id=team_id,
            participant_id=participant_id,
            role=role,
            assignment_id=assignment_id,
            attempt_id=attempt_id,
            area_id=area_id,
            evidence_refs=(),
            limits=limits,
            receipt_sha256=receipt_sha256,
            metadata=metadata,
            historical_available=False,
        )

    def to_document(
        self,
        run_id: str,
        attempt_id: str,
        target_snapshot: str,
        manifest_sha256: str,
    ) -> dict[str, Any]:
        """Build deterministic JSON document for ``appsec-review/independent-club-timeline/1``."""
        if not isinstance(run_id, str) or not _SAFE_RUN_TOKEN_RE.fullmatch(run_id) or _looks_unsafe_text(run_id):
            raise IntegrityError(f"invalid timeline run_id: {run_id!r}")
        if not isinstance(attempt_id, str) or not _SAFE_RUN_TOKEN_RE.fullmatch(attempt_id) or _looks_unsafe_text(attempt_id):
            raise IntegrityError(f"invalid timeline attempt_id: {attempt_id!r}")
        if not isinstance(target_snapshot, str) or not _SHA256_RE.fullmatch(target_snapshot):
            raise IntegrityError(f"invalid timeline target_snapshot: {target_snapshot!r}")
        if not isinstance(manifest_sha256, str) or not _SHA256_RE.fullmatch(manifest_sha256):
            raise IntegrityError(f"invalid timeline manifest_sha256: {manifest_sha256!r}")

        with self._lock:
            ordered = sorted(self._entries, key=lambda entry: entry.event.sequence)
            counts = Counter(entry.event.phase.value for entry in ordered)
            phase_counts = {phase.value: int(counts.get(phase.value, 0)) for phase in TimelinePhase}
            unavailable_count = sum(1 for entry in ordered if not entry.event.historical_available)
            events = [entry.to_dict() for entry in ordered]

        return {
            "schema": TIMELINE_SCHEMA,
            "run_id": run_id,
            "attempt_id": attempt_id,
            "target_snapshot": target_snapshot,
            "manifest_sha256": manifest_sha256,
            "events_total": len(events),
            "unavailable_history_count": unavailable_count,
            "phase_counts": phase_counts,
            "events": events,
        }


__all__ = [
    "ALLOWED_LIMIT_KEYS",
    "CLUB_MANAGER_ROLE",
    "MAX_TIMELINE_EVIDENCE_REFS",
    "TIMELINE_SCHEMA",
    "TimelineRecorder",
    "UNAVAILABLE_HISTORY_DETAIL_CODE",
    "sanitize_evidence_refs",
    "sanitize_limits",
    "sanitize_search_value",
    "sanitize_timeline_metadata",
    "sanitize_tool_request",
]
