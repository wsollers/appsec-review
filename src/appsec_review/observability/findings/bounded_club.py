"""Operator-only inspection of the fixed-question report anchored by an accepted review."""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any

from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.review.identity import sha256_hex
from appsec_review.review.models import IntegrityError


_JOB = "job_inference_security_review"


def _check(ok: bool, message: str) -> None:
    if not ok:
        raise IntegrityError(f"bounded club: {message}")


def _resolve_attempt_dir(handoff: Mapping[str, Any]) -> PurePosixPath:
    resolving = handoff.get("resolving_paths") or {}
    raw_attempt = resolving.get("attempt")
    if raw_attempt is None and isinstance(resolving.get("status"), str):
        raw_attempt = PurePosixPath(resolving["status"]).parent.as_posix()
    _check(isinstance(raw_attempt, str) and bool(raw_attempt), "missing attempt directory")
    attempt_dir = PurePosixPath(raw_attempt)
    legacy = PurePosixPath("data/jobs") / _JOB / "attempts" / str(handoff["attempt_id"])
    modern = (
        len(attempt_dir.parts) == 4
        and attempt_dir.parts[0] == "jobs"
        and attempt_dir.parts[1] == _JOB
        and attempt_dir.parts[2] not in ("", ".", "..")
        and attempt_dir.parts[3] in (str(handoff["attempt_id"]), "current")
    )
    _check(attempt_dir == legacy or modern, "attempt directory mismatch")
    return attempt_dir


def inspect(run_root: Path, question_id: str | None = None) -> dict[str, Any]:
    root = Path(run_root).resolve()
    accepted = accepted_handoff(root, _JOB)
    if accepted is None:
        raise IntegrityError("bounded club: no accepted inference review for this run")
    handoff = accepted.handoff
    _check(handoff["run_id"] == root.name and handoff["job_id"] == _JOB, "foreign accepted handoff")
    attempt_dir = _resolve_attempt_dir(handoff)
    pub_output = (handoff.get("outputs") or {}).get("publication.publish_handoff")
    if isinstance(pub_output, Mapping) and "artifact" in pub_output:
        published = read_bound_json(root, pub_output["artifact"])
    else:
        handoff_art = next(
            (ref for ref in handoff.get("artifacts", ())
             if isinstance(ref, Mapping) and "/out/review_handoff/" in str(ref.get("path", ""))
             and str(ref.get("path", "")).endswith(".json")),
            None,
        )
        if handoff_art is None:
            return {"available": False, "reason": "not_published", "run_id": root.name}
        published = read_bound_json(root, handoff_art)
    _check(published["run_id"] == root.name, "foreign review")
    if "bounded_club_report" not in published:
        return {"available": False, "reason": "not_published", "run_id": root.name}
    out_bc = attempt_dir / "out" / "bounded_club_report"
    directory = out_bc if (root / out_bc).is_dir() else attempt_dir / "artifacts" / "bounded-club"
    members = {ref["path"]: ref["sha256"] for ref in handoff["artifacts"]}

    def read(reference: Mapping[str, Any], filename: str) -> dict[str, Any]:
        _check(reference["path"] == (directory / filename).as_posix(), "reference outside exact report membership")
        _check(members.get(reference["path"]) == reference["sha256"], "record absent from accepted artifact set")
        document = read_bound_json(root, reference)
        _check(isinstance(document, dict), "record is not a document")
        _check(document["run_id"] == root.name and document["attempt_id"] == handoff["attempt_id"]
               and document["target_snapshot"] == handoff["target_snapshot"]
               and document["manifest_sha256"] == published["accepted_manifest_sha256"]
               and document["ledger_head_sha256"] == published["ledger_head_sha256"], "record origin mismatch")
        return document

    report = read(published["bounded_club_report"], "report.json")
    _check(report["schema"] == "appsec-review/bounded-club-report/1", "unsupported report")
    response = {"available": True, "run_id": root.name, "attempt_id": handoff["attempt_id"],
                "report_sha256": published["bounded_club_report"]["sha256"], "counts": report["counts"]}
    if question_id is None:
        return {**response, "questions": [{key: item[key] for key in ("question_id", "execution", "disposition")}
                                           for item in report["records"]]}
    matches = [(i, item) for i, item in enumerate(report["records"], 1) if item["question_id"] == question_id]
    _check(len(matches) == 1, "no unique question with this ID")
    number, row = matches[0]
    intake = read(report["intake"], "intake.json")
    card = read(row["card"], f"card-{number}.json")
    outcome = read(row["outcome"], f"outcome-{number}.json")
    _check(intake["schema"] == "appsec-review/bounded-club-intake/1"
           and card["schema"] == "appsec-review/bounded-club-card/1"
           and outcome["schema"] == "appsec-review/bounded-club-outcome/1", "unsupported record")
    _check(sha256_hex(intake["register"]) == report["register_sha256"] == intake["register_sha256"]
           == outcome["register_sha256"] == card["register_sha256"], "register pin mismatch")
    _check(row["assignment_id"] == outcome["assignment_id"] == card["assignment_id"]
           and question_id == outcome["question_id"] == card["question"]["question_id"]
           and row["card"] == outcome["card"], "outcome belongs to another assignment")
    nominations = [n for n in intake["register"]["nominations"] if n["question_id"] == question_id]
    _check([n["nomination_id"] for n in nominations] == outcome["nomination_ids"] == card["nomination_ids"],
           "nomination lineage mismatch")
    comparison = outcome["comparison"]
    if ref := comparison.get("receipt"):
        _check(members.get(ref["path"]) == ref["sha256"], "model receipt absent from accepted artifact set")
        call = read_bound_json(root, ref)
        _check(call["attempt_id"] == handoff["attempt_id"] and call["run_id"] == root.name
               and call["job_id"] == _JOB and call["step_id"] == "publication"
               and call["task_id"] == "compare_approved_questions"
               and all(call[key] == ref[key] for key in ("execution_id", "invocation_id", "request_sha256",
                                                          "response_sha256")), "comparison receipt mismatch")
    if referral := outcome["referral"]:
        _check(referral["comparison_sha256"] == sha256_hex(comparison) and referral["intake"] == report["intake"]
               and referral["card"] == row["card"] and referral["nomination_ids"] == card["nomination_ids"],
               "human referral does not reproduce the sealed comparison and origins")
    return {**response, "card": card, "nominations": nominations, "outcome": outcome}
