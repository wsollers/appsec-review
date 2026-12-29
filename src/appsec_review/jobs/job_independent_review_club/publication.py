"""Immutable artifact publication and handoff validation for ``job_independent_review_club``."""
from __future__ import annotations

from collections.abc import Mapping
import hmac
from pathlib import Path
from typing import Any

from appsec_review.config.independent_club import IndependentClubSettings, semantic_club_settings_sha256
from appsec_review.review.capability import TOOL_OBSERVATION_PREFIX
from appsec_review.review.independent_club import (
    BOARD_SCHEMA,
    CHALLENGE_SCHEMA,
    COHORT_ACCOUNTING_SCHEMA,
    FOLLOWUP_LEDGER_SCHEMA,
    HANDOFF_SCHEMA,
    METRICS_SCHEMA,
    OBSERVATION_SCHEMA,
    PROPOSITION_HANDOFF_SCHEMA,
    RECONCILIATION_SCHEMA,
    TIMELINE_SCHEMA,
    FollowupResolution,
    canonical_digest,
)
from appsec_review.review.models import IntegrityError
from appsec_review.storage import atomic_json, file_sha256

from .manager import CLUB_SCHEMA_DIRECTORY, ClubRunResult, ClubSchemaSet

CLUB_RUN_STATE_SCHEMA = "appsec-review/independent-club-run-state/1"
PUBLISHED_REFS_SCHEMA = "appsec-review/independent-club-published-refs/1"


def artifact_ref(run_root: Path, path: Path) -> dict[str, Any]:
    resolved = Path(path).resolve()
    root = Path(run_root).resolve()
    if root not in resolved.parents or not resolved.is_file():
        raise IntegrityError(f"published club artifact escapes run or is missing: {path}")
    return {
        "path": resolved.relative_to(root).as_posix(),
        "sha256": file_sha256(resolved),
        "size_bytes": resolved.stat().st_size,
    }


def audit_published_sast_blindness(document: Any, *, label: str) -> None:
    """Fail closed if any SAST ``asr:tool_observation:`` identity reaches published club output."""

    def _walk(value: Any, where: str) -> None:
        if isinstance(value, str):
            if TOOL_OBSERVATION_PREFIX in value:
                raise IntegrityError(f"SAST tool_observation leaked into {label} at {where}")
        elif isinstance(value, Mapping):
            for k, v in value.items():
                _walk(str(k), f"{where}.{k}")
                _walk(v, f"{where}.{k}")
        elif isinstance(value, (list, tuple)):
            for idx, item in enumerate(value):
                _walk(item, f"{where}[{idx}]")

    _walk(document, "$")


def _verify_sealed_observation_dict(entry: Mapping[str, Any]) -> None:
    if entry.get("schema") != OBSERVATION_SCHEMA:
        raise IntegrityError("sealed observation record has invalid schema")
    recorded_sha = str(entry.get("seal_sha256") or "")
    body = {k: v for k, v in entry.items() if k != "seal_sha256"}
    expected_sha = canonical_digest(body)
    if not recorded_sha or not hmac.compare_digest(recorded_sha, expected_sha):
        raise IntegrityError(
            f"sealed observation {entry.get('observation_id')!r} failed seal_sha256 verification"
        )


def serialize_club_run_result(result: ClubRunResult) -> dict[str, Any]:
    observations = [obs.to_dict() for obs in result.sealed_observations]
    for obs_dict in observations:
        _verify_sealed_observation_dict(obs_dict)

    state_doc = {
        "schema": CLUB_RUN_STATE_SCHEMA,
        "run_id": result.run_id,
        "attempt_id": result.attempt_id,
        "target_snapshot": result.target_snapshot,
        "manifest_sha256": result.manifest_sha256,
        "read_view_sha256": result.read_view_sha256,
        "board_document": dict(result.board_document),
        "sealed_observations": observations,
        "reconciliations": [dict(r) for r in result.reconciliations],
        "blue_challenges": [c.to_dict() for c in result.blue_challenges],
        "followup_records": [f.to_dict() for f in result.followup_records],
        "verifier_propositions": [p.to_dict() for p in result.verifier_propositions],
        "verifier_views": [p.verifier_view() for p in result.verifier_propositions],
        "accounting": result.accounting.to_dict(),
        "metrics_document": dict(result.metrics_document),
        "timeline_document": dict(result.timeline_document),
        "producer_gaps": [dict(g) for g in result.producer_gaps],
    }
    if result.issue_decisions is not None:
        state_doc["issue_decisions"] = {found: dict(said) for found, said in result.issue_decisions.items()}
    audit_published_sast_blindness(state_doc, label="club_run_state")
    return state_doc


def publish_club_artifacts(
    *,
    run_root: Path,
    attempt_root: Path,
    state_doc: Mapping[str, Any],
) -> dict[str, Any]:
    """Write all immutable ``out/<artifact>/*.json`` outputs and return their verified hash bindings."""
    if state_doc.get("schema") != CLUB_RUN_STATE_SCHEMA:
        raise IntegrityError("unsupported club_run_state schema")
    audit_published_sast_blindness(state_doc, label="club_run_state")

    run_id = str(state_doc["run_id"])
    attempt_id = str(state_doc["attempt_id"])
    target_snapshot = str(state_doc["target_snapshot"])
    manifest_sha256 = str(state_doc["manifest_sha256"])
    read_view_sha256 = str(state_doc["read_view_sha256"])

    out_root = Path(attempt_root).resolve() / "out"
    out_root.mkdir(parents=True, exist_ok=True)

    board_doc = dict(state_doc["board_document"])
    if board_doc.get("schema") != BOARD_SCHEMA:
        raise IntegrityError("board_document schema mismatch")

    obs_list = [dict(item) for item in state_doc["sealed_observations"]]
    for item in obs_list:
        _verify_sealed_observation_dict(item)
    sealed_doc = {
        "schema": OBSERVATION_SCHEMA,
        "run_id": run_id,
        "attempt_id": attempt_id,
        "target_snapshot": target_snapshot,
        "manifest_sha256": manifest_sha256,
        "read_view_sha256": read_view_sha256,
        "count": len(obs_list),
        "observations": obs_list,
    }

    rec_list = [dict(item) for item in state_doc["reconciliations"]]
    reconciliations_doc = {
        "schema": RECONCILIATION_SCHEMA,
        "run_id": run_id,
        "attempt_id": attempt_id,
        "target_snapshot": target_snapshot,
        "manifest_sha256": manifest_sha256,
        "read_view_sha256": read_view_sha256,
        "count": len(rec_list),
        "reconciliations": rec_list,
    }

    blue_list = [dict(item) for item in state_doc["blue_challenges"]]
    challenges_doc = {
        "schema": CHALLENGE_SCHEMA,
        "run_id": run_id,
        "attempt_id": attempt_id,
        "target_snapshot": target_snapshot,
        "manifest_sha256": manifest_sha256,
        "read_view_sha256": read_view_sha256,
        "count": len(blue_list),
        "challenges": blue_list,
    }

    fup_list = [dict(item) for item in state_doc["followup_records"]]
    by_resolution = {res.value: 0 for res in FollowupResolution}
    fup_gap_ids: list[str] = []
    for fitem in fup_list:
        res_key = str(fitem["resolution"])
        by_resolution[res_key] = by_resolution.get(res_key, 0) + 1
        if fitem.get("gap_id") is not None:
            fup_gap_ids.append(str(fitem["gap_id"]))
    followup_doc = {
        "schema": FOLLOWUP_LEDGER_SCHEMA,
        "run_id": run_id,
        "attempt_id": attempt_id,
        "target_snapshot": target_snapshot,
        "manifest_sha256": manifest_sha256,
        "read_view_sha256": read_view_sha256,
        "count": len(fup_list),
        "by_resolution": dict(sorted(by_resolution.items())),
        "gap_ids": sorted(set(fup_gap_ids)),
        "followups": fup_list,
    }

    prop_list = [dict(item) for item in state_doc["verifier_propositions"]]
    view_list = [dict(item) for item in state_doc["verifier_views"]]
    verifier_doc = {
        "schema": PROPOSITION_HANDOFF_SCHEMA,
        "run_id": run_id,
        "attempt_id": attempt_id,
        "target_snapshot": target_snapshot,
        "manifest_sha256": manifest_sha256,
        "read_view_sha256": read_view_sha256,
        "count": len(prop_list),
        "propositions": prop_list,
        "verifier_views": view_list,
    }
    if "issue_decisions" in state_doc:
        # The issue gate's word on each proposition, by its id. The verifiers never see it.
        verifier_doc["issue_decisions"] = dict(state_doc["issue_decisions"])

    accounting_doc = dict(state_doc["accounting"])
    if accounting_doc.get("schema") != COHORT_ACCOUNTING_SCHEMA:
        raise IntegrityError("accounting schema mismatch")
    if accounting_doc.get("sast_blind") is not True or accounting_doc.get("leaked_sast_fields"):
        raise IntegrityError("accounting violates SAST-blind invariant")

    metrics_doc = dict(state_doc["metrics_document"])
    if metrics_doc.get("schema") != METRICS_SCHEMA:
        raise IntegrityError("metrics_document schema mismatch")

    timeline_doc = dict(state_doc["timeline_document"])
    if timeline_doc.get("schema") != TIMELINE_SCHEMA:
        raise IntegrityError("timeline_document schema mismatch")

    files_to_write = (
        ("board", "club_board_and_coverage", "board.json", board_doc),
        ("sealed_observations", "sealed_observations", "sealed-observations.json", sealed_doc),
        ("reconciliations", "sealed_observations", "reconciliations.json", reconciliations_doc),
        ("blue_challenges", "embedded_blue_challenges", "blue-challenges.json", challenges_doc),
        ("followup_ledger", "autonomous_followup_ledger", "followup-ledger.json", followup_doc),
        ("verifier_handoffs", "verifier_handoffs", "verifier-handoffs.json", verifier_doc),
        ("accounting", "club_accounting_and_metrics", "accounting.json", accounting_doc),
        ("metrics", "club_accounting_and_metrics", "metrics.json", metrics_doc),
        ("timeline", "club_operator_timeline", "timeline.json", timeline_doc),
    )

    refs: dict[str, dict[str, Any]] = {}
    for key, artifact_dir_name, filename, doc in files_to_write:
        audit_published_sast_blindness(doc, label=filename)
        artifact_dir = out_root / artifact_dir_name
        artifact_dir.mkdir(parents=True, exist_ok=True)
        target_path = artifact_dir / filename
        atomic_json(target_path, doc)
        refs[key] = artifact_ref(run_root, target_path)

    coord_db = Path(attempt_root).resolve() / "coordination" / "club_board.sqlite3"
    if coord_db.is_file():
        from contextlib import closing
        import sqlite3

        store_dir = out_root / "club_coordination_store"
        store_dir.mkdir(parents=True, exist_ok=True)
        dest_db = store_dir / "club_board.sqlite"
        if dest_db.exists():
            dest_db.unlink()
        with closing(sqlite3.connect(str(coord_db))) as src_conn:
            with closing(sqlite3.connect(str(dest_db))) as dst_conn:
                src_conn.backup(dst_conn)
                dst_conn.execute("PRAGMA journal_mode=DELETE")
                dst_conn.commit()

    return {
        "schema": PUBLISHED_REFS_SCHEMA,
        "run_id": run_id,
        "attempt_id": attempt_id,
        "target_snapshot": target_snapshot,
        "manifest_sha256": manifest_sha256,
        "read_view_sha256": read_view_sha256,
        "artifacts": refs,
        "producer_gaps": [dict(g) for g in state_doc["producer_gaps"]],
        "counts": {
            "areas_closed": int(accounting_doc["areas_closed"]),
            "sealed_observations": len(obs_list),
            "reconciliations": len(rec_list),
            "blue_challenges": len(blue_list),
            "followups": len(fup_list),
            "verifier_handoffs": len(prop_list),
        },
    }


def build_and_validate_handoff(
    *,
    repository_root: Path,
    settings: IndependentClubSettings,
    published_refs_doc: Mapping[str, Any],
) -> dict[str, Any]:
    """Assemble ``appsec-review/independent-review-club-handoff/1`` and validate against its JSON Schema."""
    if published_refs_doc.get("schema") != PUBLISHED_REFS_SCHEMA:
        raise IntegrityError("unsupported published_refs_doc schema")
    refs = published_refs_doc["artifacts"]
    gaps = published_refs_doc["producer_gaps"]
    gap_ids = sorted({str(g["gap_id"]) for g in gaps})

    handoff_doc = {
        "schema": HANDOFF_SCHEMA,
        "run_id": str(published_refs_doc["run_id"]),
        "attempt_id": str(published_refs_doc["attempt_id"]),
        "target_snapshot": str(published_refs_doc["target_snapshot"]),
        "accepted_manifest_sha256": str(published_refs_doc["manifest_sha256"]),
        "read_view_sha256": str(published_refs_doc["read_view_sha256"]),
        "semantic_settings_sha256": semantic_club_settings_sha256(settings),
        "sast_blind": True,
        "board": dict(refs["board"]),
        "sealed_observations": dict(refs["sealed_observations"]),
        "blue_challenges": dict(refs["blue_challenges"]),
        "followup_ledger": dict(refs["followup_ledger"]),
        "verifier_handoffs": dict(refs["verifier_handoffs"]),
        "accounting": dict(refs["accounting"]),
        "metrics": dict(refs["metrics"]),
        "timeline": dict(refs["timeline"]),
        "gap_ids": gap_ids,
    }
    schemas = ClubSchemaSet(Path(repository_root).resolve() / CLUB_SCHEMA_DIRECTORY)
    errors = schemas.errors("handoff", handoff_doc)
    if errors:
        raise IntegrityError(
            f"independent-review-club handoff summary failed schema validation: {'; '.join(errors[:5])}"
        )
    return handoff_doc


__all__ = [
    "CLUB_RUN_STATE_SCHEMA",
    "PUBLISHED_REFS_SCHEMA",
    "artifact_ref",
    "audit_published_sast_blindness",
    "build_and_validate_handoff",
    "publish_club_artifacts",
    "serialize_club_run_result",
]
