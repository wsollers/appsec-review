"""Operator-only read inspection of accepted Independent Review Club artifacts."""
from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.review.independent_club import (
    BOARD_SCHEMA,
    CHALLENGE_SCHEMA,
    COHORT_ACCOUNTING_SCHEMA,
    FOLLOWUP_LEDGER_SCHEMA,
    HANDOFF_SCHEMA,
    JOB_ID,
    METRICS_SCHEMA,
    OBSERVATION_SCHEMA,
    PROPOSITION_HANDOFF_SCHEMA,
    TIMELINE_SCHEMA,
    TimelinePhase,
)
from appsec_review.review.models import IntegrityError

_REVIEW_JOB = "job_inference_security_review"
DEFAULT_TIMELINE_LIMIT = 100
MAX_TIMELINE_LIMIT = 1_000
MAX_FILTER_CHARS = 256

_FORBIDDEN_KEYS = frozenset({
    "forbidden_markers",
    "raw_transcript",
    "transcript",
    "transcripts",
    "source_body",
    "source_bodies",
    "source_text",
    "raw_prompt",
    "raw_response",
    "raw_search",
    "raw_searches",
})
_NOT_RUN_STATUSES = frozenset({
    "",
    "not_run",
    "skipped",
    "unexecuted",
    "pending",
    "budget_exhausted",
    "unavailable",
})
_TIMELINE_PHASES = frozenset(item.value for item in TimelinePhase)


def _check(ok: bool, message: str) -> None:
    if not ok:
        raise IntegrityError(f"independent club: {message}")


def _validate_filter(value: str | None, name: str) -> str | None:
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or not value
        or len(value) > MAX_FILTER_CHARS
        or "\x00" in value
        or "\n" in value
        or "\r" in value
    ):
        raise ValueError(f"independent club: {name} must be a non-empty single-line string")
    return value


def _accepted_handoff_checked(root: Path, job_id: str) -> Any:
    try:
        return accepted_handoff(root, job_id)
    except (ValueError, IntegrityError) as exc:
        msg = str(exc)
        raise IntegrityError(msg if msg.startswith("independent club:") else f"independent club: {msg}") from exc


def _resolve_attempt_dir(handoff: Mapping[str, Any], job_id: str, attempt_id: str, *, prefix: str = "") -> PurePosixPath:
    resolving = handoff.get("resolving_paths")
    _check(isinstance(resolving, Mapping), f"{prefix}attempt directory mismatch")
    if isinstance(resolving.get("attempt"), str):
        cand = PurePosixPath(resolving["attempt"])
        expected_legacy = PurePosixPath("data/jobs") / job_id / "attempts" / attempt_id
        is_immutable = (
            len(cand.parts) == 4
            and cand.parts[0] == "jobs"
            and cand.parts[1] == job_id
            and cand.parts[3] == attempt_id
        )
        _check(cand == expected_legacy or is_immutable, f"{prefix}attempt directory mismatch")
        return cand
    if isinstance(resolving.get("status"), str) and resolving["status"].endswith("/status.json"):
        cand = PurePosixPath(resolving["status"]).parent
        is_immutable = (
            len(cand.parts) == 4
            and cand.parts[0] == "jobs"
            and cand.parts[1] == job_id
            and cand.parts[3] == attempt_id
        )
        _check(is_immutable, f"{prefix}attempt directory mismatch")
        return cand
    _check(False, f"{prefix}attempt directory mismatch")
    raise AssertionError("unreachable")


def _find_member_by_schema(
    root: Path,
    members: Mapping[str, Any],
    expected_schema: str,
    *,
    preferred_dir: str | None = None,
) -> Mapping[str, Any] | None:
    ordered_keys = sorted(members.keys())
    if preferred_dir is not None:
        ordered_keys = [
            *[k for k in ordered_keys if f"/out/{preferred_dir}/" in k],
            *[k for k in ordered_keys if f"/out/{preferred_dir}/" not in k],
        ]
    for path_key in ordered_keys:
        if not path_key.endswith(".json"):
            continue
        entry = members[path_key]
        ref = entry if isinstance(entry, Mapping) else {"path": path_key, "sha256": entry}
        try:
            doc = _read_bound_checked(root, ref)
        except IntegrityError:
            continue
        if isinstance(doc, Mapping) and doc.get("schema") == expected_schema:
            return ref
    return None


def _read_bound_checked(root: Path, reference: Mapping[str, Any]) -> Any:
    try:
        return read_bound_json(root, reference)
    except IntegrityError as exc:
        msg = str(exc)
        raise IntegrityError(msg if msg.startswith("independent club:") else f"independent club: {msg}") from exc


def _sanitize(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            str(k): _sanitize(v)
            for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))
            if str(k) not in _FORBIDDEN_KEYS
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize(item) for item in value]
    return value


def _extract_rows(document: Mapping[str, Any], keys: Sequence[str], label: str) -> list[dict[str, Any]]:
    for key in keys:
        if key in document:
            raw = document[key]
            _check(isinstance(raw, list), f"{label}: {key} must be a list")
            out: list[dict[str, Any]] = []
            for item in raw:
                _check(isinstance(item, Mapping), f"{label}: entry in {key} is not an object")
                out.append(_sanitize(item))
            return out
    return []


def _sanitize_timeline_event(raw: Mapping[str, Any]) -> dict[str, Any]:
    seq = raw.get("sequence")
    _check(isinstance(seq, int) and not isinstance(seq, bool) and seq >= 0, "timeline: invalid sequence")
    phase = raw.get("phase")
    _check(isinstance(phase, str) and phase in _TIMELINE_PHASES, f"timeline: invalid phase {phase!r}")
    ts = raw.get("timestamp_ns", 0)
    _check(isinstance(ts, int) and not isinstance(ts, bool) and ts >= 0, "timeline: invalid timestamp_ns")
    refs_raw = [] if raw.get("evidence_refs") is None else raw.get("evidence_refs")
    _check(isinstance(refs_raw, (list, tuple)), "timeline: evidence_refs must be a list")
    refs = [str(ref) for ref in refs_raw[:128] if isinstance(ref, str)]
    explicit_omitted = raw.get("evidence_refs_omitted")
    omitted = (
        int(explicit_omitted)
        if isinstance(explicit_omitted, int) and not isinstance(explicit_omitted, bool) and explicit_omitted >= 0
        else max(0, len(refs_raw) - len(refs))
    )
    limits_raw = raw.get("limits") if isinstance(raw.get("limits"), Mapping) else {}
    limits = {
        str(k): (int(v) if isinstance(v, int) and not isinstance(v, bool) else None)
        for k, v in sorted(limits_raw.items(), key=lambda kv: str(kv[0]))
    }
    hist = raw.get("historical_available", True)
    _check(isinstance(hist, bool), "timeline: historical_available must be a boolean")
    return {
        "sequence": seq,
        "phase": phase,
        "timestamp_ns": ts,
        "team_id": raw.get("team_id") if isinstance(raw.get("team_id"), str) else None,
        "participant_id": raw.get("participant_id") if isinstance(raw.get("participant_id"), str) else None,
        "role": raw.get("role") if isinstance(raw.get("role"), str) else None,
        "assignment_id": raw.get("assignment_id") if isinstance(raw.get("assignment_id"), str) else None,
        "attempt_id": raw.get("attempt_id") if isinstance(raw.get("attempt_id"), str) else None,
        "area_id": raw.get("area_id") if isinstance(raw.get("area_id"), str) else None,
        "detail_code": str(raw.get("detail_code") or ""),
        "evidence_refs": refs,
        "evidence_refs_omitted": omitted,
        "limits": limits,
        "receipt_sha256": raw.get("receipt_sha256") if isinstance(raw.get("receipt_sha256"), str) else None,
        "historical_available": hist,
    }


def _downstream_verifier_ran(row: Mapping[str, Any]) -> bool:
    for key in ("verifier_ran", "downstream_verifier_ran"):
        if isinstance(row.get(key), bool):
            return bool(row[key])
    status = str(row.get("verifier_status") or row.get("status") or "").strip().lower()
    if status in _NOT_RUN_STATUSES:
        return any(
            row.get(k) is not None
            for k in ("verifier_verdict", "verifier_outcome", "verifier_cell_id", "verifier_receipt_sha256")
        )
    return True


def _load_downstream_verification(
    root: Path,
    *,
    club_handoff: Mapping[str, Any],
    expected_snapshot: str,
    club_handoff_sha256: str,
    verifier_handoffs_sha256: str,
) -> dict[str, Any]:
    accepted = _accepted_handoff_checked(root, _REVIEW_JOB)
    if accepted is None or accepted.handoff is club_handoff:
        return {
            "available": False,
            "verifier_ran": False,
            "status": "downstream_review_not_published",
            "reason": "no_accepted_inference_review",
            "review_attempt_id": None,
            "verification_sha256": None,
            "by_proposition": {},
            "by_claim": {},
        }
    handoff = accepted.handoff
    _check(
        isinstance(handoff, Mapping)
        and handoff.get("run_id") == root.name
        and handoff.get("job_id") == _REVIEW_JOB,
        "foreign downstream accepted handoff",
    )
    attempt_id = handoff.get("attempt_id")
    _check(isinstance(attempt_id, str) and bool(attempt_id), "downstream handoff missing attempt_id")
    attempt_dir = _resolve_attempt_dir(handoff, _REVIEW_JOB, attempt_id, prefix="downstream ")
    is_immutable_review = attempt_dir.parts[0] == "jobs"
    raw_artifacts = handoff.get("artifacts")
    _check(isinstance(raw_artifacts, list), "downstream handoff missing artifact inventory")
    members = {
        ref["path"]: ref["sha256"]
        for ref in raw_artifacts
        if isinstance(ref, Mapping) and isinstance(ref.get("path"), str) and isinstance(ref.get("sha256"), str)
    }
    member_entries = {
        ref["path"]: ref
        for ref in raw_artifacts
        if isinstance(ref, Mapping) and isinstance(ref.get("path"), str) and isinstance(ref.get("sha256"), str)
    }
    outputs = handoff.get("outputs")
    _check(isinstance(outputs, Mapping), "downstream handoff missing outputs")
    pub_unit = outputs.get("publication.publish_handoff")
    ver_ref: Mapping[str, Any] | None = None
    if pub_unit is not None and isinstance(pub_unit, Mapping) and pub_unit.get("artifact") is not None:
        pub_ref = pub_unit["artifact"]
        _check(
            isinstance(pub_ref, Mapping)
            and isinstance(pub_ref.get("path"), str)
            and pub_ref["path"].startswith(f"{attempt_dir.as_posix()}/")
            and members.get(pub_ref["path"]) == pub_ref.get("sha256"),
            "downstream review handoff absent from accepted artifact set",
        )
        published = _read_bound_checked(root, pub_ref)
        _check(isinstance(published, dict) and published.get("run_id") == root.name, "foreign downstream review")
        if handoff.get("target_snapshot") is not None:
            _check(handoff.get("target_snapshot") == expected_snapshot, "downstream target_snapshot mismatch")
        ver_ref = published.get("independent_club_verification")
    elif is_immutable_review:
        if handoff.get("target_snapshot") is not None:
            _check(handoff.get("target_snapshot") == expected_snapshot, "downstream target_snapshot mismatch")
        direct_ver_paths = [
            k for k in sorted(member_entries) if "/out/independent_club_verification/" in k and k.endswith(".json")
        ]
        if direct_ver_paths:
            ver_ref = member_entries[direct_ver_paths[0]]
        else:
            handoff_paths = [k for k in sorted(member_entries) if "/out/review_handoff/" in k and k.endswith(".json")]
            if not handoff_paths:
                return {
                    "available": False,
                    "verifier_ran": False,
                    "status": "downstream_review_not_published",
                    "reason": "inference_review_publication_missing",
                    "review_attempt_id": attempt_id,
                    "verification_sha256": None,
                    "by_proposition": {},
                    "by_claim": {},
                }
            published = _read_bound_checked(root, member_entries[handoff_paths[0]])
            _check(isinstance(published, dict) and published.get("run_id") == root.name, "foreign downstream review")
            ver_ref = published.get("independent_club_verification")
    else:
        return {
            "available": False,
            "verifier_ran": False,
            "status": "downstream_review_not_published",
            "reason": "inference_review_publication_missing",
            "review_attempt_id": attempt_id,
            "verification_sha256": None,
            "by_proposition": {},
            "by_claim": {},
        }
    if ver_ref is None:
        return {
            "available": False,
            "verifier_ran": False,
            "status": "verification_artifact_not_published",
            "reason": "independent_club_verification_not_published",
            "review_attempt_id": attempt_id,
            "verification_sha256": None,
            "by_proposition": {},
            "by_claim": {},
        }
    _check(
        isinstance(ver_ref, Mapping)
        and isinstance(ver_ref.get("path"), str)
        and isinstance(ver_ref.get("sha256"), str)
        and ver_ref["path"].startswith(f"{attempt_dir.as_posix()}/")
        and members.get(ver_ref["path"]) == ver_ref["sha256"],
        "independent_club_verification absent from downstream accepted artifact set",
    )
    ver_doc = _read_bound_checked(root, ver_ref)
    _check(isinstance(ver_doc, dict), "independent_club_verification is not a JSON object")
    if "run_id" in ver_doc:
        _check(ver_doc["run_id"] == root.name, "independent_club_verification foreign run_id")
    if "attempt_id" in ver_doc:
        _check(ver_doc["attempt_id"] == attempt_id, "independent_club_verification attempt_id mismatch")
    if "target_snapshot" in ver_doc:
        _check(ver_doc["target_snapshot"] == expected_snapshot, "independent_club_verification snapshot mismatch")
    if "club_handoff_sha256" in ver_doc and ver_doc["club_handoff_sha256"] is not None:
        _check(
            ver_doc["club_handoff_sha256"] == club_handoff_sha256,
            "independent_club_verification club_handoff_sha256 mismatch",
        )
    if "verifier_handoffs_sha256" in ver_doc and ver_doc["verifier_handoffs_sha256"] is not None:
        _check(
            ver_doc["verifier_handoffs_sha256"] == verifier_handoffs_sha256,
            "independent_club_verification verifier_handoffs_sha256 mismatch",
        )

    raw_rows: list[Mapping[str, Any]] = []
    for key in ("propositions", "outcomes", "records", "items", "claims"):
        val = ver_doc.get(key)
        if isinstance(val, list):
            raw_rows = [item for item in val if isinstance(item, Mapping)]
            break
        if isinstance(val, Mapping):
            raw_rows = [
                {"proposition_id": str(k), **dict(v)} if "proposition_id" not in v else dict(v)
                for k, v in sorted(val.items(), key=lambda kv: str(kv[0]))
                if isinstance(v, Mapping)
            ]
            break

    by_prop: dict[str, dict[str, Any]] = {}
    by_claim: dict[str, dict[str, Any]] = {}
    any_ran = False
    for item in raw_rows:
        clean_row = _sanitize(item)
        ran = _downstream_verifier_ran(clean_row)
        any_ran = any_ran or ran
        adjudication_state = (
            clean_row.get("adjudication_state")
            or clean_row.get("final_state")
            or clean_row.get("claim_state")
            or clean_row.get("state")
        )
        verifier_outcome = (
            clean_row.get("verifier_outcome")
            or clean_row.get("verifier_verdict")
            or clean_row.get("verifier_status")
            or clean_row.get("verdict")
        )
        normalized = {
            **clean_row,
            "verifier_ran": ran,
            "verifier_outcome": verifier_outcome,
            "adjudication_state": adjudication_state,
        }
        pid = clean_row.get("proposition_id")
        cid = clean_row.get("claim_id")
        if isinstance(pid, str) and pid:
            by_prop[pid] = normalized
        if isinstance(cid, str) and cid:
            by_claim[cid] = normalized
    set_aside = ver_doc.get("not_vetted")
    for item in set_aside if isinstance(set_aside, list) else ():
        if not isinstance(item, Mapping):
            continue
        row = {**_sanitize(item), "not_vetted": True, "verifier_ran": False, "reason": item.get("label")}
        for key, index in (("proposition_id", by_prop), ("claim_id", by_claim)):
            if isinstance(row.get(key), str) and row[key]:
                index.setdefault(row[key], row)

    return {
        "available": True,
        "verifier_ran": any_ran,
        "status": "verified" if any_ran else "published_no_verifier_executions",
        "reason": None,
        "review_attempt_id": attempt_id,
        "verification_sha256": ver_ref["sha256"],
        "by_proposition": by_prop,
        "by_claim": by_claim,
    }


def _load_verified_bundle(root: Path) -> dict[str, Any] | None:
    accepted = _accepted_handoff_checked(root, JOB_ID)
    if accepted is None:
        return None
    handoff = accepted.handoff
    _check(
        isinstance(handoff, Mapping)
        and handoff.get("run_id") == root.name
        and handoff.get("job_id") == JOB_ID,
        "foreign accepted handoff",
    )
    attempt_id = handoff.get("attempt_id")
    _check(isinstance(attempt_id, str) and bool(attempt_id), "accepted handoff missing attempt_id")
    attempt_dir = _resolve_attempt_dir(handoff, JOB_ID, attempt_id)
    is_immutable_club = attempt_dir.parts[0] == "jobs"
    raw_artifacts = handoff.get("artifacts")
    _check(isinstance(raw_artifacts, list), "accepted handoff missing artifact inventory")
    members: dict[str, Mapping[str, Any]] = {}
    for entry in raw_artifacts:
        _check(
            isinstance(entry, Mapping)
            and isinstance(entry.get("path"), str)
            and isinstance(entry.get("sha256"), str),
            "malformed entry in accepted artifact inventory",
        )
        path_key = entry["path"]
        _check(path_key not in members or members[path_key].get("sha256") == entry["sha256"], "conflicting artifact pin")
        members[path_key] = entry

    outputs = handoff.get("outputs")
    _check(isinstance(outputs, Mapping), "accepted handoff missing unit outputs")
    pub_unit = outputs.get("publication.publish_handoff")
    pub_ref: Mapping[str, Any] | None = None
    if pub_unit is not None:
        _check(isinstance(pub_unit, Mapping), "malformed publication.publish_handoff output")
        cand_ref = pub_unit.get("artifact")
        if cand_ref is not None:
            _check(isinstance(cand_ref, Mapping), "malformed publication.publish_handoff artifact")
            pub_ref = cand_ref
    if pub_ref is None and is_immutable_club:
        pub_ref = _find_member_by_schema(root, members, HANDOFF_SCHEMA)
    if pub_ref is None:
        return None

    def read_member(
        reference: object,
        *,
        label: str,
        expected_schema: str,
        manifest_sha256: str | None = None,
        read_view_sha256: str | None = None,
    ) -> dict[str, Any]:
        _check(
            isinstance(reference, Mapping)
            and isinstance(reference.get("path"), str)
            and isinstance(reference.get("sha256"), str),
            f"{label}: malformed artifact reference",
        )
        rel_path = reference["path"]
        _check(rel_path.startswith(f"{attempt_dir.as_posix()}/"), f"{label}: reference outside attempt directory")
        pinned = members.get(rel_path)
        _check(
            pinned is not None and pinned.get("sha256") == reference["sha256"],
            f"{label}: record absent from accepted artifact set",
        )
        if "size_bytes" in reference and isinstance(pinned.get("size_bytes"), int):
            _check(reference["size_bytes"] == pinned["size_bytes"], f"{label}: size_bytes pin mismatch")
        document = _read_bound_checked(root, reference)
        if isinstance(reference.get("size_bytes"), int) and not isinstance(reference.get("size_bytes"), bool):
            _check((root / rel_path).stat().st_size == reference["size_bytes"], f"{label}: size_bytes mismatch on disk")
        _check(isinstance(document, dict), f"{label}: record is not a document")
        _check(document.get("schema") == expected_schema, f"{label}: unsupported schema {document.get('schema')!r}")
        _check(document.get("run_id") == root.name, f"{label}: foreign run_id")
        if "attempt_id" in document:
            _check(document["attempt_id"] == attempt_id, f"{label}: attempt_id mismatch")
        if "target_snapshot" in document:
            _check(document["target_snapshot"] == handoff.get("target_snapshot"), f"{label}: target_snapshot mismatch")
        if manifest_sha256 is not None:
            if "manifest_sha256" in document:
                _check(document["manifest_sha256"] == manifest_sha256, f"{label}: manifest_sha256 mismatch")
            if "accepted_manifest_sha256" in document:
                _check(
                    document["accepted_manifest_sha256"] == manifest_sha256,
                    f"{label}: accepted_manifest_sha256 mismatch",
                )
        if read_view_sha256 is not None and "read_view_sha256" in document:
            _check(document["read_view_sha256"] == read_view_sha256, f"{label}: read_view_sha256 mismatch")
        return document

    published = read_member(pub_ref, label="handoff", expected_schema=HANDOFF_SCHEMA)
    _check(
        published.get("attempt_id") == attempt_id
        and published.get("target_snapshot") == handoff.get("target_snapshot")
        and isinstance(published.get("accepted_manifest_sha256"), str)
        and isinstance(published.get("read_view_sha256"), str),
        "handoff: origin pin mismatch",
    )
    _check(published.get("sast_blind") is True, "handoff: sast_blind must be true")

    manifest_sha = str(published["accepted_manifest_sha256"])
    read_view_sha = str(published["read_view_sha256"])

    board_doc = read_member(
        published.get("board"),
        label="board",
        expected_schema=BOARD_SCHEMA,
        manifest_sha256=manifest_sha,
        read_view_sha256=read_view_sha,
    )
    obs_doc = read_member(
        published.get("sealed_observations"),
        label="sealed_observations",
        expected_schema=OBSERVATION_SCHEMA,
        manifest_sha256=manifest_sha,
        read_view_sha256=read_view_sha,
    )
    blue_doc = read_member(
        published.get("blue_challenges"),
        label="blue_challenges",
        expected_schema=CHALLENGE_SCHEMA,
        manifest_sha256=manifest_sha,
        read_view_sha256=read_view_sha,
    )
    followup_doc = read_member(
        published.get("followup_ledger"),
        label="followup_ledger",
        expected_schema=FOLLOWUP_LEDGER_SCHEMA,
        manifest_sha256=manifest_sha,
        read_view_sha256=read_view_sha,
    )
    vh_doc = read_member(
        published.get("verifier_handoffs"),
        label="verifier_handoffs",
        expected_schema=PROPOSITION_HANDOFF_SCHEMA,
        manifest_sha256=manifest_sha,
        read_view_sha256=read_view_sha,
    )
    acct_doc = read_member(
        published.get("accounting"),
        label="accounting",
        expected_schema=COHORT_ACCOUNTING_SCHEMA,
        manifest_sha256=manifest_sha,
        read_view_sha256=read_view_sha,
    )
    _check(
        acct_doc.get("attempt_id") == attempt_id
        and acct_doc.get("target_snapshot") == handoff.get("target_snapshot")
        and acct_doc.get("manifest_sha256") == manifest_sha
        and acct_doc.get("read_view_sha256") == read_view_sha,
        "accounting: origin pin mismatch",
    )
    metrics_doc = read_member(
        published.get("metrics"),
        label="metrics",
        expected_schema=METRICS_SCHEMA,
        manifest_sha256=manifest_sha,
        read_view_sha256=read_view_sha,
    )
    timeline_doc = read_member(
        published.get("timeline"),
        label="timeline",
        expected_schema=TIMELINE_SCHEMA,
        manifest_sha256=manifest_sha,
        read_view_sha256=read_view_sha,
    )

    downstream = _load_downstream_verification(
        root,
        club_handoff=handoff,
        expected_snapshot=str(handoff.get("target_snapshot") or ""),
        club_handoff_sha256=str(pub_ref["sha256"]),
        verifier_handoffs_sha256=str(published["verifier_handoffs"]["sha256"]),
    )

    return {
        "handoff": handoff,
        "handoff_sha256": str(pub_ref["sha256"]),
        "published": published,
        "board": board_doc,
        "sealed_observations": obs_doc,
        "blue_challenges": blue_doc,
        "followup_ledger": followup_doc,
        "verifier_handoffs": vh_doc,
        "accounting": acct_doc,
        "metrics": metrics_doc,
        "timeline": timeline_doc,
        "downstream": downstream,
    }


def _proposition_team_id(
    prop: Mapping[str, Any],
    *,
    area_teams: Mapping[str, str],
    challenge_teams: Mapping[str, str],
) -> str | None:
    if isinstance(prop.get("team_id"), str) and prop["team_id"]:
        return prop["team_id"]
    for actor in prop.get("origin_actor_records") or ():
        if isinstance(actor, Mapping) and isinstance(actor.get("team_id"), str) and actor["team_id"]:
            return actor["team_id"]
    pid = str(prop.get("proposition_id") or "")
    if pid in challenge_teams:
        return challenge_teams[pid]
    aid = str(prop.get("area_id") or "")
    return area_teams.get(aid)


def _enrich_propositions(
    propositions: Sequence[Mapping[str, Any]],
    *,
    area_teams: Mapping[str, str],
    challenge_teams: Mapping[str, str],
    downstream: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    by_prop: Mapping[str, Any] = downstream.get("by_proposition") or {}
    by_claim: Mapping[str, Any] = downstream.get("by_claim") or {}
    ds_available = bool(downstream.get("available"))
    ds_reason = downstream.get("reason")

    enriched: list[dict[str, Any]] = []
    ran_count = 0
    matched_count = 0
    not_vetted_count = 0
    adj_counts: Counter[str] = Counter()

    for raw_prop in propositions:
        prop = _sanitize(raw_prop)
        pid = str(prop.get("proposition_id") or "")
        cid = str(prop.get("claim_id") or "")
        inferred_team = _proposition_team_id(prop, area_teams=area_teams, challenge_teams=challenge_teams)
        outcome = by_prop.get(pid) or by_claim.get(cid)
        if isinstance(outcome, Mapping):
            matched_count += 1
            ver_ran = bool(outcome.get("verifier_ran"))
            not_vetted = bool(outcome.get("not_vetted"))
            if ver_ran:
                ran_count += 1
            if not_vetted:
                not_vetted_count += 1
            adj_state = outcome.get("adjudication_state")
            if isinstance(adj_state, str) and adj_state:
                adj_counts[adj_state] += 1
            ds_entry = {
                "matched": True,
                "verifier_ran": ver_ran,
                "status": "verifier_ran" if ver_ran else "not_vetted" if not_vetted else "verifier_not_run",
                "verifier_outcome": outcome.get("verifier_outcome"),
                "adjudication_state": adj_state,
                "reason": None if ver_ran else (outcome.get("reason") or "verifier_not_executed"),
            }
        else:
            ds_entry = {
                "matched": False,
                "verifier_ran": False,
                "status": "not_run",
                "verifier_outcome": None,
                "adjudication_state": None,
                "reason": ds_reason or ("proposition_not_in_downstream_verification" if ds_available else "not_published"),
            }
        enriched.append(
            {
                **prop,
                "team_id": inferred_team,
                "club_emitted": True,
                "downstream_verifier_ran": bool(ds_entry["verifier_ran"]),
                "downstream_verification": ds_entry,
            }
        )

    summary = {
        "available": ds_available,
        "status": downstream.get("status"),
        "reason": ds_reason,
        "review_attempt_id": downstream.get("review_attempt_id"),
        "verification_sha256": downstream.get("verification_sha256"),
        "club_propositions_emitted": len(enriched),
        "propositions_matched_downstream": matched_count if ds_available else None,
        "propositions_verifier_ran": ran_count if ds_available else 0,
        "propositions_not_vetted": not_vetted_count,
        "propositions_verifier_not_run": len(enriched) - ran_count - not_vetted_count,
        "by_adjudication_state": dict(sorted(adj_counts.items())),
    }
    return enriched, summary


def inspect(
    run_root: Path,
    *,
    team_id: str | None = None,
    area_id: str | None = None,
    proposition_id: str | None = None,
    include_timeline: bool = False,
    limit: int = DEFAULT_TIMELINE_LIMIT,
) -> dict[str, Any]:
    """Hash-verified, read-only operator inspection of ``job_independent_review_club``."""
    team_filter = _validate_filter(team_id, "team_id")
    area_filter = _validate_filter(area_id, "area_id")
    prop_filter = _validate_filter(proposition_id, "proposition_id")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_TIMELINE_LIMIT:
        raise ValueError(f"independent club: limit must be an integer between 1 and {MAX_TIMELINE_LIMIT}")

    root = Path(run_root).resolve()
    bundle = _load_verified_bundle(root)
    if bundle is None:
        return {"available": False, "reason": "not_published", "run_id": root.name}

    published = bundle["published"]
    acct = _sanitize(bundle["accounting"])
    metrics = _sanitize(bundle["metrics"])

    areas = _extract_rows(bundle["board"], ("items", "areas", "records"), "board")
    observations = _extract_rows(
        bundle["sealed_observations"],
        ("observations", "records", "items"),
        "sealed_observations",
    )
    challenges = _extract_rows(
        bundle["blue_challenges"],
        ("challenges", "records", "items"),
        "blue_challenges",
    )
    followups = _extract_rows(
        bundle["followup_ledger"],
        ("followups", "records", "items", "entries"),
        "followup_ledger",
    )
    raw_props = _extract_rows(
        bundle["verifier_handoffs"],
        ("propositions", "handoffs", "records", "items"),
        "verifier_handoffs",
    )

    area_teams = {
        str(item["area_id"]): str(item["claimed_by_team"])
        for item in areas
        if isinstance(item.get("area_id"), str) and isinstance(item.get("claimed_by_team"), str) and item["claimed_by_team"]
    }
    challenge_teams = {
        str(ch["proposition_id"]): str(ch["team_id"])
        for ch in challenges
        if isinstance(ch.get("proposition_id"), str) and isinstance(ch.get("team_id"), str) and ch["team_id"]
    }

    propositions, ds_summary = _enrich_propositions(
        raw_props,
        area_teams=area_teams,
        challenge_teams=challenge_teams,
        downstream=bundle["downstream"],
    )

    raw_timeline_events = bundle["timeline"].get("events")
    if raw_timeline_events is None:
        raw_timeline_events = bundle["timeline"].get("records", bundle["timeline"].get("items", []))
    _check(isinstance(raw_timeline_events, list), "timeline: events must be a list")
    all_events = [_sanitize_timeline_event(ev) for ev in raw_timeline_events if isinstance(ev, Mapping)]
    _check(len(all_events) == len(raw_timeline_events), "timeline: event entry is not an object")
    all_events.sort(key=lambda ev: (ev["sequence"], ev["timestamp_ns"]))
    doc_hist_raw = bundle["timeline"].get("historical_available")
    doc_hist = (
        doc_hist_raw
        if isinstance(doc_hist_raw, bool)
        else all(ev["historical_available"] for ev in all_events)
    )

    filtered_props = [
        p
        for p in propositions
        if (prop_filter is None or p.get("proposition_id") == prop_filter)
        and (area_filter is None or p.get("area_id") == area_filter)
        and (team_filter is None or p.get("team_id") == team_filter)
    ]
    prop_areas = {str(p["area_id"]) for p in filtered_props if isinstance(p.get("area_id"), str)}
    prop_teams = {str(p["team_id"]) for p in filtered_props if isinstance(p.get("team_id"), str)}

    def _area_matches(aid: Any, tid: Any = None) -> bool:
        if area_filter is not None and aid != area_filter:
            return False
        if team_filter is not None and tid != team_filter:
            return False
        if prop_filter is not None:
            return bool(aid in prop_areas and (not prop_teams or tid is None or tid in prop_teams))
        return True

    filtered_areas = [
        a for a in areas if _area_matches(a.get("area_id"), a.get("claimed_by_team"))
    ]
    filtered_obs = [
        o for o in observations if _area_matches(o.get("area_id"), o.get("team_id"))
    ]
    filtered_challenges = [
        c
        for c in challenges
        if (prop_filter is None or c.get("proposition_id") == prop_filter)
        and (area_filter is None or c.get("area_id") == area_filter)
        and (team_filter is None or c.get("team_id") == team_filter)
    ]
    filtered_followups = [
        f for f in followups if _area_matches(f.get("origin_area_id"), f.get("team_id"))
    ]

    matching_events = [
        ev
        for ev in all_events
        if (team_filter is None or ev.get("team_id") == team_filter)
        and (area_filter is None or ev.get("area_id") == area_filter)
        and (
            prop_filter is None
            or (
                ev.get("area_id") in prop_areas
                and (not prop_teams or ev.get("team_id") is None or ev.get("team_id") in prop_teams)
            )
        )
    ]

    response: dict[str, Any] = {
        "available": True,
        "run_id": root.name,
        "attempt_id": bundle["handoff"]["attempt_id"],
        "handoff_sha256": bundle["handoff_sha256"],
        "sast_blind": True,
        "filters": {
            "team_id": team_filter,
            "area_id": area_filter,
            "proposition_id": prop_filter,
        },
        "accounting": acct,
        "metrics": metrics,
        "areas": filtered_areas,
        "sealed_observations": filtered_obs,
        "blue_challenges": filtered_challenges,
        "autonomous_followups": filtered_followups,
        "propositions": filtered_props,
        "downstream_verification": ds_summary,
        "gap_ids": [str(g) for g in (published.get("gap_ids") or ()) if isinstance(g, str)],
        "timeline_summary": {
            "included": bool(include_timeline),
            "limit": limit,
            "total_events": len(all_events),
            "matching_events": len(matching_events),
            "returned_events": min(limit, len(matching_events)) if include_timeline else 0,
            "truncated": len(matching_events) > limit if include_timeline else False,
            "historical_available": doc_hist,
        },
    }
    if include_timeline:
        response["timeline"] = matching_events[:limit]
    return response


def inspect_board_summary(run_root: Path) -> dict[str, Any]:
    """Compact hash-verified board and cohort summary reusable by read-only operator MCP views."""
    root = Path(run_root).resolve()
    bundle = _load_verified_bundle(root)
    if bundle is None:
        return {"available": False, "reason": "not_published", "run_id": root.name}

    published = bundle["published"]
    acct = _sanitize(bundle["accounting"])
    areas = _extract_rows(bundle["board"], ("items", "areas", "records"), "board")
    challenges = _extract_rows(bundle["blue_challenges"], ("challenges", "records", "items"), "blue_challenges")
    raw_props = _extract_rows(
        bundle["verifier_handoffs"],
        ("propositions", "handoffs", "records", "items"),
        "verifier_handoffs",
    )
    area_teams = {
        str(item["area_id"]): str(item["claimed_by_team"])
        for item in areas
        if isinstance(item.get("area_id"), str) and isinstance(item.get("claimed_by_team"), str) and item["claimed_by_team"]
    }
    challenge_teams = {
        str(ch["proposition_id"]): str(ch["team_id"])
        for ch in challenges
        if isinstance(ch.get("proposition_id"), str) and isinstance(ch.get("team_id"), str) and ch["team_id"]
    }
    _enriched, ds_summary = _enrich_propositions(
        raw_props,
        area_teams=area_teams,
        challenge_teams=challenge_teams,
        downstream=bundle["downstream"],
    )

    compact_areas = [
        {
            "area_id": item.get("area_id"),
            "component_id": item.get("component_id"),
            "name": item.get("name"),
            "ownership": item.get("ownership"),
            "untagged_first_party": item.get("untagged_first_party"),
            "selection_provenance": item.get("selection_provenance"),
            "state": item.get("state"),
            "claimed_by_team": item.get("claimed_by_team"),
            "available_sources": list(item.get("available_sources") or ()),
            "missing_sources": list(item.get("missing_sources") or ()),
            "shared_boundaries": list(item.get("shared_boundaries") or ()),
        }
        for item in areas
    ]

    return {
        "available": True,
        "run_id": root.name,
        "attempt_id": bundle["handoff"]["attempt_id"],
        "handoff_sha256": bundle["handoff_sha256"],
        "sast_blind": True,
        "board_counts": {
            "eligible_components_total": acct.get("eligible_components_total"),
            "untagged_first_party_components_total": acct.get("untagged_first_party_components_total"),
            "withheld_non_blind_components": acct.get("withheld_non_blind_components"),
            "areas_available": acct.get("areas_available"),
            "areas_over_limit": acct.get("areas_over_limit"),
            "areas_repeated_over_limit": acct.get("areas_repeated_over_limit"),
            "areas_claimed": acct.get("areas_claimed"),
            "areas_closed": acct.get("areas_closed"),
            "areas_uncovered": acct.get("areas_uncovered"),
            "area_claim_collisions": acct.get("area_claim_collisions"),
        },
        "areas": compact_areas,
        "cohort_summary": {
            "cohort": acct.get("cohort"),
            "teams_configured": acct.get("teams_configured"),
            "logical_participants_total": acct.get("logical_participants_total"),
            "max_concurrent_inflight_observed": acct.get("max_concurrent_inflight_observed"),
            "club_deadline_seconds": acct.get("club_deadline_seconds"),
            "club_elapsed_ms": acct.get("club_elapsed_ms"),
            "deadline_expired": acct.get("deadline_expired"),
            "assignments_by_lifecycle": acct.get("assignments_by_lifecycle"),
            "failures_by_layer": acct.get("failures_by_layer"),
            "propositions_emitted": acct.get("propositions_emitted"),
            "propositions_withdrawn": acct.get("propositions_withdrawn"),
            "propositions_disputed_by_blue": acct.get("propositions_disputed_by_blue"),
            "blue_dispositions": acct.get("blue_dispositions"),
            "zero_proposition_blue_skips": acct.get("zero_proposition_blue_skips"),
            "autonomous_followups_by_resolution": acct.get("autonomous_followups_by_resolution"),
            "verifier_handoffs_emitted": acct.get("verifier_handoffs_emitted"),
            "verifier_handoff_places": acct.get("verifier_handoff_places"),
        },
        "downstream_verification": ds_summary,
        "gap_ids": [str(g) for g in (published.get("gap_ids") or ()) if isinstance(g, str)],
    }


__all__ = ["DEFAULT_TIMELINE_LIMIT", "MAX_TIMELINE_LIMIT", "inspect", "inspect_board_summary"]
