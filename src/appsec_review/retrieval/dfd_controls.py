"""Closed lookup contract for generated DFD routing metadata, not scanner findings."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
import json
import re
import sqlite3
from typing import Any

from .dfd_guidance import restore_guidance
from .model import sanitize_producer_data


QUERY = "query_dfd_controls"
LEGACY_SCHEMA = "appsec-review/dfd-control-lookup/1"
SCHEMA = "appsec-review/dfd-control-lookup/2"
SHARD = "threat-model-stride"
PRODUCER = "job_threat_model_generation"
SUBJECT = r"(?:flow|threat):[0-9a-f]{16}"
VIEWS = ("assessment", "boundary_context")
_ASSESSMENT_FIELDS = ("threat_id", "flow_ids", "state", "established", "evidence_refs", "missing_fact",
                      "supplier_role", "unmapped_reason", "public_guidance")
_CONTEXT_FIELDS = ("flow_id", "state", "control_id", "kind", "context_evidence_refs")


def validate_lookup(subject: str, view: str) -> None:
    if not isinstance(subject, str) or not re.fullmatch(SUBJECT, subject):
        raise ValueError("an exact flow or threat identity is required")
    if view not in VIEWS or (view == "boundary_context" and not subject.startswith("flow:")):
        raise ValueError("boundary context requires a flow identity")


@dataclass(frozen=True)
class ControlRow:
    record_id: str
    subjects: tuple[str, ...]
    failure_mode: str | None
    payload: Mapping[str, Any]


def write_lookup(database: sqlite3.Connection, rows: Iterable[ControlRow]) -> None:
    """This primary-key lookup has no entries in entities, FTS, relations or locations."""
    database.execute("""CREATE TABLE dfd_controls(
        subject TEXT NOT NULL, view TEXT NOT NULL, record_id TEXT NOT NULL,
        release TEXT, release_sha256 TEXT, requirement_id TEXT, failure_mode TEXT,
        metadata_json TEXT NOT NULL, PRIMARY KEY(subject, view, record_id)
    ) WITHOUT ROWID""")
    for row in rows:
        view = row.payload["view"]
        if row.failure_mode is not None and not re.fullmatch(r"FM-[A-Z0-9]+(?:-[A-Z0-9]+)*", row.failure_mode):
            raise ValueError("invalid DFD failure-mode identifier")
        expected = row.payload.get("expected") or {}
        if expected and (not re.fullmatch(r"[0-9a-f]{64}", expected["release_sha256"])
                         or not re.fullmatch(r"V[1-9][0-9]*\.[1-9][0-9]*\.[1-9][0-9]*", expected["requirement_id"])):
            raise ValueError("invalid DFD control release pin or requirement identifier")
        fields = _ASSESSMENT_FIELDS if view == "assessment" else _CONTEXT_FIELDS
        metadata = json.dumps(sanitize_producer_data({k: row.payload[k] for k in fields if k in row.payload}),
                              sort_keys=True)
        for subject in sorted(set(row.subjects)):
            validate_lookup(subject, view)
            database.execute("INSERT INTO dfd_controls VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                             (subject, view, row.record_id, sanitize_producer_data(expected.get("release")),
                              expected.get("release_sha256"), expected.get("requirement_id"), row.failure_mode, metadata))


def read_lookup(database: sqlite3.Connection, subject: str, view: str, limit: int, offset: int) -> list[dict]:
    rows = []
    for key, release, pin, requirement, mode, serialized in database.execute(
            "SELECT record_id, release, release_sha256, requirement_id, failure_mode, metadata_json FROM dfd_controls "
            "WHERE subject=? AND view=? ORDER BY record_id LIMIT ? OFFSET ?", (subject, view, limit, offset)):
        metadata = json.loads(serialized)
        fields = _ASSESSMENT_FIELDS if view == "assessment" else _CONTEXT_FIELDS
        payload = {"schema": SCHEMA, "view": view, "authority": "routing_context",
                   **{k: metadata[k] for k in fields if k in metadata}}
        if view == "assessment":
            payload["expected"] = None if requirement is None else {
                "release": release, "release_sha256": pin, "requirement_id": requirement,
                "failure_mode": mode or "<redacted>"}
            if requirement is not None and mode is None:
                payload["guidance_gaps"] = [
                    "failure_mode: exact public identifier unavailable; consult this attempt's threat-model.json"]
            restore_guidance(payload)
        rows.append({"record_id": key, "index": "observations", "shard_id": SHARD, "payload": payload})
    return rows
