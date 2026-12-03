"""Passive dispatch reporting. A committed producer declaration and a verifier verdict are distinct."""
from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from itertools import islice
from os import scandir
from pathlib import Path
import re
from typing import Any
from uuid import UUID

from appsec_review.interchange import ATTEMPT_STATUS_SCHEMA, OUTCOMES_SCHEMA, GapCode, decode_handoff
from appsec_review.observability.monitor_inputs import MAX_JSON_BYTES, read_json
from appsec_review.runtime.repair import PUBLICATION_PROTOCOL
from appsec_review.storage.shared import safe_path

_JOB = re.compile(r"job_[a-z0-9_]{1,120}")
_ATTEMPT = re.compile(r"attempt_[0-9]{4,12}")
_HASH = re.compile(r"[0-9a-f]{64}")
_VERDICTS = {"PASS", "FAIL", "BLOCKED", "NOT_APPLICABLE"}
_MAX_JOBS = 200
_MAX_ATTEMPTS = 32
_MAX_OUTCOMES_BYTES = 64 * 1024 * 1024


def _matches(pattern: re.Pattern[str], value: object) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _uuid(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(UUID(value))
    except ValueError:
        return None


@dataclass(frozen=True)
class VerifierManifest:
    application: str | None
    dispatch: str | None
    sha256: str | None
    jobs: dict[tuple[str, str], dict[str, Any]]
    gaps: tuple[str, ...] = ()


def load_verifier_manifest(path: Path) -> VerifierManifest:
    """Read only the explicitly supplied manifest, never discover audits or follow report_path."""
    if not path.is_file() or path.is_symlink():
        return VerifierManifest(None, None, None, {}, ("verifier_manifest_unavailable",))
    try:
        doc, sha = read_json(path.parent, path.name, limit=2 * 1024 * 1024)
    except (OSError, ValueError):
        return VerifierManifest(None, None, None, {}, ("verifier_manifest_unreadable",))
    dispatch = _uuid(doc.get("dagster_run_id"))
    application, rows = doc.get("application_run_id"), doc.get("jobs")
    if (doc.get("schema") != "appsec-review/verifier-manifest/1" or not dispatch
            or not isinstance(application, str) or not application
            or not isinstance(rows, list) or len(rows) > _MAX_JOBS):
        return VerifierManifest(None, None, sha, {}, ("verifier_manifest_invalid_or_unsupported",))
    jobs = {}
    duplicates = set()
    gaps = set()
    for row in rows:
        if (not isinstance(row, dict) or not _matches(_JOB, row.get("job_id"))
                or not _matches(_ATTEMPT, row.get("attempt_id"))):
            gaps.add("unbound_verifier_records")
            continue
        key = (row["job_id"], row["attempt_id"])
        if key in jobs:
            duplicates.add(key)
            gaps.add("duplicate_verifier_records")
        jobs[key] = row
    for key in duplicates:
        del jobs[key]
    return VerifierManifest(application, dispatch, sha, jobs, tuple(sorted(gaps)))


def _record(root: Path, relative: str, *, expected: str | None = None,
            limit: int = MAX_JSON_BYTES) -> tuple[dict[str, Any], str]:
    path = safe_path(root, relative)
    if not path.exists():
        raise FileNotFoundError(relative)
    if not path.is_file():
        raise ValueError("publication metadata is not a regular file")
    return read_json(root, relative, expected=expected, limit=limit)


def _locate_pin(root: Path, job: str, pin: str) -> str:
    directory = f"data/jobs/{job}/attempts"
    with scandir(safe_path(root, directory)) as scan:
        entries = [entry.name for entry in islice(scan, _MAX_ATTEMPTS + 1)]
    if len(entries) > _MAX_ATTEMPTS:
        raise ValueError("pinned attempt lookup exceeded bound")
    matches = []
    for name in entries:
        if not _matches(_ATTEMPT, name):
            continue
        try:
            marker, _ = _record(root, f"{directory}/{name}/published.json", limit=4096)
        except FileNotFoundError:
            continue  # An unfinished or rejected attempt did not publish.
        if marker.get("schema") == PUBLICATION_PROTOCOL and marker.get("handoff_sha256") == pin:
            matches.append(name)
    if len(matches) != 1:
        raise ValueError("pinned publication does not identify a unique attempt")
    return matches[0]


def _publication(root: Path, job: str, attempt: str, pin: str | None) -> dict[str, Any]:
    """Read the exact committed metadata, not target files, scanner outputs or latest state."""
    if not _matches(_ATTEMPT, attempt):
        raise ValueError("invalid attempt locator")
    base = f"data/jobs/{job}/attempts/{attempt}"
    marker, _ = _record(root, f"{base}/published.json", limit=4096)
    digest, status_sha = marker.get("handoff_sha256"), marker.get("status_sha256")
    if (marker.get("schema") != PUBLICATION_PROTOCOL or not _matches(_HASH, digest)
            or not _matches(_HASH, status_sha) or (pin is not None and digest != pin)):
        raise ValueError("publication marker does not bind the selected handoff and status")
    raw, _ = _record(root, f"{base}/handoff.json", expected=digest)
    handoff = decode_handoff(raw, run_id=root.name, job_id=job)
    if handoff["attempt_id"] != attempt or handoff["resolving_paths"].get("attempt") != base:
        raise ValueError("handoff attempt mismatch")
    status, _ = _record(root, f"{base}/status.json", expected=status_sha)
    if (status.get("schema") != ATTEMPT_STATUS_SCHEMA or status.get("status") != handoff["completion_status"]
            or any(status.get(k) != handoff[k] for k in ("run_id", "job_id", "attempt_id"))):
        raise ValueError("committed attempt status mismatch")
    owner = status.get("orchestration")
    origin = _uuid(owner.get("run_id")) if isinstance(owner, Mapping) and owner.get("system") == "dagster" else None
    result = {"attempt_id": attempt, "producer_dispatch_id": origin, "handoff_sha256": digest, "status_sha256": status_sha}
    ref = handoff["outcomes"]
    try:
        if ref["path"] != f"{base}/outcomes.json" or safe_path(root, ref["path"]).stat().st_size != ref["size_bytes"]:
            raise ValueError("handoff outcomes reference mismatch")
        outcomes, sha = _record(root, ref["path"], expected=ref["sha256"], limit=_MAX_OUTCOMES_BYTES)
        if (outcomes.get("schema") != OUTCOMES_SCHEMA or outcomes.get("coverage") != handoff["coverage"]
                or not isinstance(outcomes.get("gaps"), list) or len(outcomes["gaps"]) != handoff["coverage"]["gap_count"]
                or any(outcomes.get(k) != handoff[k] for k in ("run_id", "job_id", "attempt_id", "target_snapshot"))):
            raise ValueError("committed outcomes mismatch")
        codes: Counter[str] = Counter()
        for gap in outcomes["gaps"]:
            if not isinstance(gap, dict):
                raise ValueError("malformed producer gap")
            codes[GapCode(gap.get("code")).value] += 1
    except (OSError, ValueError):
        return {**result, "outcomes_sha256": None, "producer_coverage": None, "gap": "outcomes_unavailable_or_invalid"}
    return {**result, "outcomes_sha256": sha, "producer_coverage": {**handoff["coverage"], "gaps_by_code": dict(codes)}}


def dispatch_evidence(
    root: Path, dispatch_id: str | None, tags: Mapping[str, str], observed_attempts: Mapping[tuple[str, str], str],
    verifier: VerifierManifest | None,
) -> dict[str, Any]:
    dispatch = _uuid(dispatch_id)
    gaps: list[str] = []
    pins: dict[str, str] = {}
    completion = receipt_sha = None
    audit = verifier if verifier and (verifier.application, verifier.dispatch) == (root.name, dispatch) else None
    if verifier and (audit or verifier.dispatch is None):
        gaps.extend(verifier.gaps)
    elif not audit:
        gaps.append("verifier_manifest_scope_mismatch" if verifier else "verifier_manifest_not_supplied")
    tagged = {key.split("/")[1]: value for key, value in tags.items()
              if isinstance(key, str) and re.fullmatch(r"appsec/job_[a-z0-9_]{1,120}/attempt", key)}
    if dispatch is not None:
        try:
            receipt, sha = _record(root, f"data/orchestration/dagster/{dispatch}.json")
            if (receipt.get("schema") != "appsec-review/orchestration-receipt/1"
                    or receipt.get("orchestrator") != {"system": "dagster", "run_id": dispatch}
                    or receipt.get("application_run_id") != root.name):
                raise ValueError("dispatch receipt scope mismatch")
            supplied = receipt.get("handoff_sha256")
            if supplied is not None and (not isinstance(supplied, dict) or len(supplied) > _MAX_JOBS
                                         or any(not _matches(_JOB, k) or not _matches(_HASH, v)
                                                for k, v in supplied.items())):
                raise ValueError("invalid dispatch handoff pins")
            receipt_sha = sha
            if receipt.get("completion_status") in ("SUCCEEDED", "COMPLETED_WITH_GAPS", "FAILURE", "CANCELED"):
                completion = receipt["completion_status"]
            else:
                gaps.append("dispatch_completion_unavailable")
            pins = supplied or {}
        except (OSError, ValueError):
            gaps.append("dispatch_receipt_unavailable_or_invalid")
    else:
        gaps.append("dispatch_identity_unavailable")
    # A finalizer tag identifies an attempt even before a graph receipt exists. A plan or
    # inherited "execute" decision identifies neither a fresh execution nor a semantic read.
    jobs = sorted(pins.keys() | tagged.keys()) if dispatch else []
    if len(jobs) > _MAX_JOBS:
        gaps.append("publication_row_limit_reached")
    rows = []
    for job in jobs[:_MAX_JOBS]:
        pin = pins.get(job)
        attempt = tagged.get(job) or (observed_attempts.get((job, pin)) if pin else None)
        row: dict[str, Any] = {
            "job_id": job, "attempt_id": attempt if _matches(_ATTEMPT, attempt) else None, "handoff_sha256": pin,
            "producer_dispatch_id": None, "work_origin": "unknown", "producer_coverage": None, "verifier_verdict": None,
        }
        try:
            if attempt is None:
                if pin is None:
                    raise ValueError("pinned attempt locator unavailable")
                attempt = _locate_pin(root, job, pin)
            row.update(_publication(root, job, attempt, pin))
        except (OSError, ValueError):
            row["gap"] = "committed_publication_unavailable_or_invalid"
        else:
            origin = row["producer_dispatch_id"]
            if origin:
                row["work_origin"] = "executed" if origin == dispatch else "retained_or_reused"
            else:
                row["origin_gap"] = "producer_dispatch_unavailable"
            if audit:
                record = audit.jobs.get((job, attempt))
                if (record and row["outcomes_sha256"] is not None
                        and all(record.get(k) == row[k] for k in ("handoff_sha256", "outcomes_sha256", "status_sha256"))
                        and (record.get("origin_dispatch_run_id") is None or
                             origin is not None and _uuid(record["origin_dispatch_run_id"]) == origin)
                        and (record.get("retained_parent") is not True or origin is not None and origin != dispatch)
                        and isinstance(record.get("verdict"), str) and record["verdict"] in _VERDICTS
                        and isinstance(record.get("report_path"), str) and record["report_path"].strip()):
                    row["verifier_verdict"] = record["verdict"]
                else:
                    row["verification_gap"] = "verifier_record_missing_or_mismatched"
        rows.append(row)
    if not rows:
        gaps.append("no_attributable_publications")
    verdicts = Counter(row["verifier_verdict"] for row in rows if row["verifier_verdict"] is not None)
    return {"application_completion": completion, "dispatch_receipt_sha256": receipt_sha,
            "scope": "receipt_pins_and_finalized_attempt_tags", "identified_jobs": len(jobs) if jobs else None,
            "jobs_with_bound_coverage": sum(row["producer_coverage"] is not None for row in rows) or None,
            "verifier_manifest_sha256": audit.sha256 if audit else None, "verifier_verdict_counts": dict(verdicts) or None,
            "jobs": rows, "gaps": gaps}
