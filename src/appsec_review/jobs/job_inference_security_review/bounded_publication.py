"""Publish owner-approved comparisons separately from the sealed discovery and claim ledgers."""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict
import hashlib
from pathlib import Path, PurePosixPath
import re
from typing import Any

from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.review.bounded_club import ClubNomination, ClubQuestion, ClubRegister
from appsec_review.review.identity import sha256_hex
from appsec_review.review.models import IntegrityError, Lane
from appsec_review.review.packages import loaded_document
from appsec_review.review.scope import AcceptedScope
from appsec_review.review.source_windows import MAX_LINE_CHARS
from appsec_review.review.teams import TeamUnavailable
from appsec_review.storage import file_sha256
from appsec_review.storage.atomic import protected_json

from .teams import PackageWork, ReviewContext


REPORT_SCHEMA = "appsec-review/bounded-club-report/1"
_SHA = re.compile(r"[0-9a-f]{64}")
_LINES = re.compile(r"([1-9]\d*)-([1-9]\d*)")
Compare = Callable[[ReviewContext, PackageWork, ClubQuestion, Mapping[str, Mapping[str, Any]]], dict[str, Any]]


def selected_records(run_root: Path, package_set: Mapping[str, Any], partitions: set[str]) -> list[Mapping[str, Any]]:
    """Use exact manifest members, not an arbitrary path chosen by a nomination."""
    reference = package_set["package_manifest"]
    manifest = read_bound_json(run_root, reference)
    if manifest["content_sha256"] != package_set["package_manifest_content_sha256"]:
        raise IntegrityError("bounded club package set disagrees with its verified manifest")
    members = {row["package_id"]: row for row in manifest["packages"]
               if row["partition_key"] in partitions and row["lane"] == package_set["lane"]}
    selected = []
    for row in package_set["packages"]:
        member = members.pop(row["package_id"], None)
        if member is None:
            continue
        expected_path = PurePosixPath(reference["path"]).parent / "packages" / f"{row['package_id']}.json"
        if (row["sha256"] != member["sha256"] or row["path"] != str(expected_path)
                or row["lane"] != member["lane"]):
            raise IntegrityError("bounded club package is not the named manifest member")
        selected.append(row)
    if members:
        raise IntegrityError("bounded club manifest member missing from its lane set")
    return selected


def _save(run_root: Path, path: Path, value: Mapping[str, Any]) -> dict[str, Any]:
    protected_json(path, value)
    return {"path": path.relative_to(run_root).as_posix(),
            "sha256": file_sha256(path), "size_bytes": path.stat().st_size}


def _pin_comparison(scope: AcceptedScope, attempt_id: str, result: Mapping[str, Any]) -> dict[str, Any] | None:
    receipt = result.get("receipt")
    if receipt is None:
        if result["execution"] != "not_dispatched":
            raise IntegrityError("bounded club comparison lacks its call receipt")
        return None
    pin = {key: receipt[key] for key in ("path", "sha256")}
    observed = read_bound_json(scope.run_root, pin)
    if (observed["run_id"] != scope.run_id or observed["attempt_id"] != attempt_id
            or observed["job_id"] != "job_inference_security_review"
            or (observed["step_id"], observed["task_id"]) != ("publication", "compare_approved_questions")
            or any(observed[key] != receipt[key] for key in ("execution_id", "invocation_id",
                                                             "request_sha256", "response_sha256"))
            or observed["guidance_sha256"] != result["guidance_bundle_sha256"]
            or observed["dispatched"] != receipt["transport_invoked"]
            or (result["execution"] == "valid_final" and observed["response_sha256"] != sha256_hex(result["answer"]))):
        raise IntegrityError("bounded club call receipt does not match the reported comparison")
    return pin


def _locator_answer(result: Mapping[str, Any]) -> dict[str, Any]:
    """Keep line locators and the verified quote's digest, not another copy of target source."""
    if result["answer"] is None:
        return dict(result)
    answer = dict(result["answer"])
    for key in ("citations", "countercitations"):
        answer[key] = [{"evidence_id": ref["evidence_id"], "span": ref["span"], "line": ref["line"],
                        "quote_sha256": hashlib.sha256(ref["quote"].encode("utf-8")).hexdigest()}
                       for ref in answer[key]]
    return {**result, "answer": answer}


def _packet(ctx: ReviewContext, scope: AcceptedScope, work: PackageWork, question: ClubQuestion,
            nominations: Sequence[ClubNomination]) -> tuple[dict[str, Any], dict[str, Any], str | None]:
    package = loaded_document(work.document)
    if (package["run_id"] != scope.run_id or package["manifest_sha256"] != scope.manifest_sha256
            or package["target_snapshot"] != scope.target_snapshot or package["package_id"] != work.package_id):
        raise IntegrityError("bounded club package/run/manifest/snapshot pin mismatch")
    granted = set(work.entities)
    if not granted.issubset(package["retrieval"]["entity_ids"]):
        raise IntegrityError("bounded club lane record extends its package grant")
    pin = {"package_id": work.package_id, "package_sha256": work.sha256, "partition_key": question.partition_key,
           "build_unit_id": package["scope"].get("build_unit_id"), "view_sha256": None,
           "evidence": {ref: {"in_package_grant": ref in granted, "state": "not_prepared", "spans": []}
                        for ref in question.evidence_ids}}
    if question.binding != "source_only" and pin["build_unit_id"] != question.binding:
        return pin, {}, "build_binding_not_matched"
    if question.operation_id not in granted:
        return pin, {}, "operation_outside_package"
    leads = {row["observation_id"]: row for row in package["lead_menu"]}
    scanner_refs = {ref for item in nominations if item.origin == "scanner" for ref in item.basis_ids
                    if ref.startswith("asr:tool_observation:")}
    pin["admitted_scanner_sources"] = {
        ref: {"scanner": leads[ref].get("scanner"), "rule_id": leads[ref].get("rule_id")}
        for ref in sorted(scanner_refs.intersection(leads))}
    basis = {ref for item in nominations for ref in item.basis_ids}
    if scanner_refs and (work.lane != Lane.LEAD or not scanner_refs.issubset(leads)):
        return pin, {}, "scanner_nomination_not_in_lead_menu"
    if not basis.issubset(granted):
        pin["unavailable_basis_ids"] = sorted(basis - granted)
        return pin, {}, "nomination_basis_outside_package"
    missing = [ref for ref in sorted(basis | {question.operation_id}) if not ctx.resolves(ref)]
    if missing:
        pin["unavailable_basis_ids"] = missing
        return pin, {}, "nomination_or_operation_unresolved"

    view = ctx.package_view(work)
    pin["view_sha256"] = view.view_sha256
    packet: dict[str, Any] = {}
    source_ids = set(package["scope"].get("source_ids", ())) & granted
    for ref, entry in pin["evidence"].items():
        if ref not in granted:
            entry["state"] = "outside_package"
            continue
        entry["state"] = "not_in_disclosed_source_view"
        spans = []
        for row in view.document["source"]:
            if row["ref"] != ref or str(row.get("role")).startswith(("called:", "caller:")):
                continue
            if view.labels.get(row["label"]) != ref:
                raise IntegrityError("bounded club source row disagrees with its view label")
            source = scope.source_for(row["path"])
            if source is None or source.identity not in source_ids:
                entry["state"] = "source_outside_grant"
                break
            lines = _LINES.fullmatch(row["lines"])
            if not lines or int(lines[1]) > int(lines[2]) or not _SHA.fullmatch(row["file_sha256"]):
                raise IntegrityError("bounded club source row lacks a resolving file/span pin")
            if (row.get("truncated") or not row["text"] or any(
                    line.startswith("...|") or len(line.partition("| ")[2]) >= MAX_LINE_CHARS for line in row["text"])):
                entry["state"] = "source_view_incomplete"
                break
            spans.append({key: row[key] for key in ("path", "lines", "file_sha256", "text")})
        else:
            if spans:
                packet[ref] = {"spans": spans}
                entry.update(state="prepared", spans=[{"path": span["path"], "lines": span["lines"],
                             "file_sha256": span["file_sha256"], "span_sha256": sha256_hex(span)} for span in spans])
    if set(packet) != set(question.evidence_ids):
        return pin, {}, "deciding_evidence_not_disclosed"
    return pin, packet, None


def publish_club(*, scope: AcceptedScope, ctx: ReviewContext, works: Sequence[PackageWork],
                 register: ClubRegister, root: Path, ledger_head: str, claim_states: Mapping[str, str],
                 compare: Compare, ask_again: Callable[[], Mapping[str, Mapping[str, Any]]] | None = None,
                 report_dir: Path | None = None) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """A write-once intake and pre-dispatch card survive job failure; neither authorizes a retry.

    ``ask_again`` gives new results of ``compare`` by question, for those that got no answer. It is called once, after
    all questions.
    """
    if register.target_snapshot != scope.target_snapshot or ctx.core.manifest_sha256 != scope.manifest_sha256:
        raise IntegrityError("bounded club approval does not match the accepted snapshot or manifest")
    if any(q.claim_id is not None and q.claim_id not in claim_states for q in register.questions):
        raise IntegrityError("bounded club approved question names a claim absent from the sealed ledger")
    root = Path(root)
    resolved_report_dir = Path(report_dir) if report_dir is not None else root
    raw = asdict(register)
    origin = {"run_id": scope.run_id, "attempt_id": ctx.attempt_id, "target_snapshot": scope.target_snapshot,
              "manifest_sha256": scope.manifest_sha256, "ledger_head_sha256": ledger_head,
              "register_sha256": sha256_hex(raw)}
    intake = _save(scope.run_root, root / "intake.json", {"schema": "appsec-review/bounded-club-intake/1",
                   **origin, "register": raw})
    packages: dict[str, list[PackageWork]] = defaultdict(list)
    for work in works:
        packages[work.document["scope"]["partition_key"]].append(work)
    origins: dict[str, list[ClubNomination]] = defaultdict(list)
    for nomination in register.nominations:
        if nomination.question_id is not None:
            origins[nomination.question_id].append(nomination)

    execution: Counter[str] = Counter()
    answers: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    records = []
    artifacts = [intake]
    asked = []
    admitted = 0
    for number, question in enumerate(register.questions, 1):
        nominations = origins[question.question_id]
        if not nominations:
            raise IntegrityError("bounded club canonical question has no origin")
        intake_ids = [n.nomination_id for n in nominations]
        assignment_id = "card-" + sha256_hex({**origin, "question_id": question.question_id})
        matches = packages.get(question.partition_key, ())
        work = matches[0] if len(matches) == 1 else None
        binding: dict[str, Any] | None = None
        packet: dict[str, Any] = {}
        if not question.approved:
            reason = "owner_not_approved"
        elif admitted >= register.max_questions:
            reason = "owner_capacity_limit"
        elif work is None:
            reason = "partition_not_available" if not matches else "partition_ambiguous"
        else:
            binding, packet, reason = _packet(ctx, scope, work, question, nominations)

        card = _save(scope.run_root, root / f"card-{number}.json", {
            "schema": "appsec-review/bounded-club-card/1", **origin, "assignment_id": assignment_id,
            "approval_id": register.approval_id, "question": asdict(question), "nomination_ids": intake_ids,
            "package_binding": binding, "pre_dispatch_gap": reason,
            "stop_rule": "one_fixed_comparison_or_first_missing_fact_or_budget", "max_queries": 0, "max_turns": 1})
        result: Mapping[str, Any] | None = None
        if reason is None and work is not None:
            try:
                with ctx.semaphore.acquire(work.lane, wait_seconds=0):
                    if ctx.budget.reserve(work.lane):
                        admitted += 1
                        result = compare(ctx, work, question, packet)
                    else:
                        reason = "job_package_budget_exhausted"
            except TeamUnavailable:
                reason = "team_slot_unavailable"
        if result is None:
            result = {"execution": "not_dispatched", "answer": None, "reason": reason,
                      "application_dispatched": False, "dispatched_evidence_ids": [],
                      "cited_evidence_ids": None, "receipt": None}
        asked.append((question, intake_ids, assignment_id, card, reason, result))

    second = ask_again() if ask_again is not None else {}
    for number, (question, intake_ids, assignment_id, card, reason, result) in enumerate(asked, 1):
        result = second.get(question.question_id, result)
        call_pin = _pin_comparison(scope, ctx.attempt_id, result)
        if call_pin is not None:
            artifacts.append(call_pin)
        result = _locator_answer(result)
        status = result["execution"]
        answer = result["answer"]
        if status not in {"valid_final", "not_dispatched", "exhausted"} or (answer is not None) != (status == "valid_final"):
            raise IntegrityError("bounded club comparison returned an invalid execution/answer combination")
        disposition = answer["disposition"] if answer is not None else None
        if disposition is not None and disposition not in {"property_supported", "mismatch_supported", "no_conclusion", "blocked"}:
            raise IntegrityError("bounded club comparison returned an invalid answer")
        execution[status] += 1
        if disposition:
            answers[disposition] += 1
        if reason:
            reasons[reason] += 1
        claim = ({"claim_id": question.claim_id, "existing_state": claim_states[question.claim_id],
                  "ledger_head_sha256": ledger_head} if question.claim_id else None)
        referral = ({"status": "awaiting_human_review", "assignment_id": assignment_id,
                     "nomination_ids": intake_ids, "existing_claim": claim, "card": card, "intake": intake,
                     "comparison_sha256": sha256_hex(result),
                     "decision_authority": "none", "next_step": "owner_review_for_separate_verification"}
                    if disposition == "mismatch_supported" else None)
        outcome = _save(scope.run_root, root / f"outcome-{number}.json", {
            "schema": "appsec-review/bounded-club-outcome/1", **origin, "card": card,
            "assignment_id": assignment_id, "question_id": question.question_id, "nomination_ids": intake_ids,
            "comparison": dict(result), "existing_claim": claim, "referral": referral,
            "unanswered_fact": {"fact": question.deciding_fact, "supplier": question.supplier}
            if reason in {"build_binding_not_matched", "operation_outside_package", "partition_not_available",
                          "partition_ambiguous", "scanner_nomination_not_in_lead_menu",
                          "nomination_basis_outside_package", "nomination_or_operation_unresolved",
                          "deciding_evidence_not_disclosed"} else None})
        records.append({"question_id": question.question_id, "assignment_id": assignment_id,
                        "card": card, "outcome": outcome, "execution": status, "disposition": disposition})
        artifacts.extend((card, outcome))
    counts = {"nominations": len(register.nominations), "questions": len(records),
              "origins": dict(Counter(n.origin for n in register.nominations)),
              "intake_statuses": dict(Counter(n.status for n in register.nominations)),
              "execution": dict(execution), "answers": dict(answers), "pre_dispatch_reasons": dict(reasons),
              "decided": answers["property_supported"] + answers["mismatch_supported"],
              "pending_human_referrals": answers["mismatch_supported"]}
    report = {"schema": REPORT_SCHEMA, **origin, "intake": intake, "records": records, "counts": counts}
    reference = _save(scope.run_root, resolved_report_dir / "report.json", report)
    return reference, counts, [reference, *artifacts]
