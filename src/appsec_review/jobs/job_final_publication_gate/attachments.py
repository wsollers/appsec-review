"""Verify optional producers once and freeze sanitized, hash-bound publication projections."""
from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Mapping

import json

from appsec_review.applicability import ProcessingDisposition as Disposition
from appsec_review.indexing.store import accepted_handoff
from appsec_review.interchange import decode_handoff
from appsec_review.jobs.accepted_review import (
    accepted_handoff_binding,
    accepted_handoff_digests,
    read_job_outputs,
)
from appsec_review.jobs.bound_artifacts import read_bound_json, resolve_bound
from appsec_review.jobs import completion_contracts as contracts
from appsec_review.jobs.engineering_contracts import POC_GENERATION_HANDOFF_SCHEMA, POC_GENERATION_SCHEMA
from appsec_review.jobs.job_independent_review_club.manager import CLUB_SCHEMA_DIRECTORY, ClubSchemaSet
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
    INDEPENDENT_CLUB_VERIFICATION_SCHEMA,
    PromotedClubFindings,
    load_promoted_club_findings,
)
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_poc_generation.candidates import read_candidates
from appsec_review.review.independent_club import (
    BOARD_SCHEMA as CLUB_BOARD_SCHEMA,
    COHORT_ACCOUNTING_SCHEMA as CLUB_ACCOUNTING_SCHEMA,
    FOLLOWUP_LEDGER_SCHEMA as CLUB_FOLLOWUP_SCHEMA,
    HANDOFF_SCHEMA as CLUB_SUMMARY_SCHEMA,
    JOB_ID as CLUB_JOB_ID,
    JOB_SCHEMA as CLUB_JOB_SCHEMA,
)
from appsec_review.review.models import IntegrityError

PRODUCERS = {
    "poc_generation": ("job_poc_generation", POC_GENERATION_HANDOFF_SCHEMA, POC_GENERATION_SCHEMA,
                       "publish.publish_handoff"),
    "remediation_planning": (contracts.REMEDIATION_PLANNING_JOB, contracts.REMEDIATION_PLANNING_HANDOFF_SCHEMA,
                             contracts.REMEDIATION_PLANNING_SCHEMA, "acceptance.publish_handoff"),
    "remediation_validation": (contracts.REMEDIATION_VALIDATION_JOB, contracts.REMEDIATION_VALIDATION_HANDOFF_SCHEMA,
                               contracts.REMEDIATION_VALIDATION_SUMMARY_SCHEMA, "acceptance.publish_handoff"),
    "dossiers": (contracts.DOSSIER_PUBLICATION_JOB, contracts.DOSSIER_PUBLICATION_HANDOFF_SCHEMA,
                  contracts.DOSSIER_PUBLICATION_SCHEMA, "acceptance.publish_handoff"),
}
STATUSES = {
    "remediation_planning": {"proposal_generated", "manual_design_required", "insufficient_evidence",
                             "capped"},
    "remediation_validation": {item.value for item in contracts.RemediationValidationStatus},
}
GAPPED = {"compile_failed", "artifact_generated", "policy_denied", "insufficient_evidence", "unsafe_to_attempt",
          "manual_design_required", "rejected", "inconclusive", "manual_validation_required", "capped",
          "render_failed", "latex_only"}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise IntegrityError(message)


#: The attack-chain capability's ``status_counts``: candidate accounting plus a count per chain status.
CHAIN_ACCOUNTING_KEYS = ("proposed", "admitted", "assessed", "capped", "rejected", "deduplicated")
CHAIN_STATUSES = ("confirmed", "qualified_supported", "refuted", "insufficient_evidence")


def reference(value: Any) -> dict[str, str]:
    require(isinstance(value, Mapping) and set(value) >= {"path", "sha256"}, "attachment reference is malformed")
    return {"path": value["path"], "sha256": value["sha256"]}


def bind_tree(run_root: Path, value: Any, bindings: list[dict[str, str]]) -> None:
    """Rehash every reference, including nested receipts, patches and diagnostic artifacts."""
    if isinstance(value, Mapping):
        if {"path", "sha256"} <= set(value):
            ref = reference(value)
            resolve_bound(run_root, ref)
            bindings.append(ref)
        for item in value.values():
            bind_tree(run_root, item, bindings)
    elif isinstance(value, list):
        for item in value:
            bind_tree(run_root, item, bindings)


def capability(enabled: bool, *, handoff: dict[str, str] | None = None,
               summary: dict[str, str] | None = None, count: int = 0, omitted: int = 0,
               gaps: int = 0, status_counts: Mapping[str, int] | None = None) -> dict[str, Any]:
    disposition = (Disposition.SKIPPED_POLICY if not enabled else Disposition.GAP if summary is None or gaps or omitted
                   else Disposition.SKIPPED_NA if not count else Disposition.SUCCEEDED)
    reason = {
        Disposition.SKIPPED_POLICY: "Disabled by the run's frozen configuration; no discovered artifacts were admitted.",
        Disposition.GAP: "Expected work is missing, failed, capped or has explicitly recorded gaps.",
        Disposition.SKIPPED_NA: "The accepted producer accounted for an empty eligible scope; this is not clean coverage.",
        Disposition.SUCCEEDED: "Accepted outcomes and all artifact bindings were verified; no runtime proof is implied.",
    }[disposition]
    record = {"enabled": enabled, "disposition": disposition.value, "reason": reason, "handoff": handoff,
              "summary": summary, "item_count": count, "omitted_count": omitted, "gap_count": gaps,
              **contracts.nonexecution_assurance()}
    if status_counts is not None:
        # Attack chains: how many candidates were proposed and what became of each, so "none available" is explained.
        record["status_counts"] = {key: int(value) for key, value in sorted(status_counts.items())}
    return record


def _is_remediation_admitted_finding(
    run_root: Path,
    finding: Mapping[str, Any],
    *,
    promoted: PromotedClubFindings | None = None,
) -> bool:
    if finding.get("state") == "confirmed":
        return True
    if finding.get("state") != "supported":
        return False
    from appsec_review.jobs.job_remediation_planning.inputs import _admitted_supported_severity
    fid = str(finding.get("finding_package_id") or "")
    extra_fields: dict[str, Any] = {}
    raw_club = promoted.findings.get(fid) if promoted is not None and promoted.findings else None
    if isinstance(raw_club, Mapping):
        for k in ("severity", "technical_severity", "standalone_severity", "severity_floor", "composed_severity"):
            if k not in finding and isinstance(raw_club.get(k), str) and raw_club[k].strip():
                extra_fields[k] = raw_club[k]
        if "lead_severities" not in finding and isinstance(raw_club.get("lead_severities"), list):
            extra_fields["lead_severities"] = list(raw_club["lead_severities"])
    if (
        ("lead_severities" not in finding or "composed_severity" not in finding)
        and isinstance(finding.get("path"), str)
        and isinstance(finding.get("sha256"), str)
    ):
        resolved_run = Path(run_root).resolve()
        pkg_disk = resolved_run / str(finding["path"])
        if pkg_disk.is_file():
            try:
                raw_pkg_doc = read_bound_json(
                    resolved_run,
                    {"path": str(finding["path"]), "sha256": str(finding["sha256"])},
                )
            except ValueError:
                raw_pkg_doc = None
            if isinstance(raw_pkg_doc, Mapping):
                if (
                    "lead_severities" not in finding
                    and "lead_severities" not in extra_fields
                    and isinstance(raw_pkg_doc.get("lead_severities"), list)
                ):
                    extra_fields["lead_severities"] = list(raw_pkg_doc["lead_severities"])
                if (
                    "composed_severity" not in finding
                    and "composed_severity" not in extra_fields
                    and isinstance(raw_pkg_doc.get("composed_severity"), str)
                ):
                    extra_fields["composed_severity"] = raw_pkg_doc["composed_severity"]
    enriched = {**finding, **extra_fields} if extra_fields else finding
    return _admitted_supported_severity(enriched) in {"critical", "high"}


def _finding(binding: Any, findings: Mapping[str, Mapping[str, Any]], *, confirmed: bool = False,
             remediation_admitted: frozenset[str] | None = None) -> dict[str, str]:
    parsed = contracts.FindingBinding.from_mapping(binding)
    finding = findings.get(parsed.finding_package_id)
    require(finding is not None and finding["claim_id"] == parsed.claim_id and finding["sha256"] == parsed.sha256,
            "attachment belongs to a different finding or review")
    require(not confirmed or finding["state"] == "confirmed", "remediation requires a confirmed finding")
    require(remediation_admitted is None or parsed.finding_package_id in remediation_admitted,
            "remediation requires a confirmed finding")
    return parsed.as_dict()


def _merge_promoted_findings(
    run_root: Path,
    findings: Mapping[str, Mapping[str, Any]],
    bindings: list[dict[str, str]],
    *,
    promoted: PromotedClubFindings | None = None,
) -> dict[str, Mapping[str, Any]]:
    loaded = load_promoted_club_findings(run_root) if promoted is None else promoted
    if not loaded.findings:
        return dict(findings)
    merged: dict[str, Mapping[str, Any]] = dict(findings)
    existing_claim_ids = {str(row.get("claim_id") or "") for row in merged.values()}
    seen_bindings = {(str(b["path"]), str(b["sha256"])) for b in bindings}
    for f_id, f_proj in loaded.findings.items():
        if f_id not in merged and str(f_proj.get("claim_id") or "") not in existing_claim_ids:
            merged[f_id] = f_proj
            bpair = (str(f_proj["path"]), str(f_proj["sha256"]))
            if bpair not in seen_bindings:
                seen_bindings.add(bpair)
                bindings.append({"path": bpair[0], "sha256": bpair[1]})
    if loaded.manifest_ref is not None:
        mref = reference(loaded.manifest_ref)
        mpair = (str(mref["path"]), str(mref["sha256"]))
        if mpair not in seen_bindings and any(f_id in merged for f_id in loaded.findings):
            seen_bindings.add(mpair)
            bindings.append(mref)
    return merged


def _poc(run_root: Path, document: Mapping[str, Any], review: Mapping[str, Any], schemas: SchemaSet,
         bindings: list[dict[str, str]], *,
         promoted: PromotedClubFindings | None = None) -> tuple[list[dict[str, Any]], int]:
    errors = schemas.errors("poc-generation", document)
    require(not errors, "PoC summary does not satisfy its schema: " + "; ".join(errors[:3]))
    contracts.verify_nonexecution_assurance({key: document[key] for key in contracts.nonexecution_assurance()})
    require(document["upstream"]["manifest"]["sha256"] == review["review"]["accepted_manifest_sha256"],
            "PoC summary belongs to another accepted manifest")
    language_sha = document["upstream"]["language_build_handoff_sha256"]
    if language_sha is not None:
        lang_bound = accepted_handoff_binding(run_root, "job_language_build", lookup=accepted_handoff)
        require(
            lang_bound is not None
            and language_sha in accepted_handoff_digests(run_root, "job_language_build", lookup=accepted_handoff),
            "PoC language-build handoff differs from its accepted input",
        )
        bindings.append(lang_bound[1])
    source = read_bound_json(run_root, review["inputs"]["review_handoff"])
    if review.get("degraded_after_retry_fault") is True or source.get("degraded_after_retry_fault") is True:
        candidates = ()
    else:
        candidates = read_candidates(source)
        require(candidates is not None, "accepted review has no supported PoC candidate contract")
    expected = {item.claim_id: item for item in candidates}
    loaded_promoted = load_promoted_club_findings(run_root) if promoted is None else promoted
    if loaded_promoted.poc_candidates:
        added_cand = False
        for cand in loaded_promoted.poc_candidates:
            if cand.claim_id not in expected:
                expected[cand.claim_id] = cand
                added_cand = True
                if cand.package_id in loaded_promoted.package_records:
                    pkg_rec = loaded_promoted.package_records[cand.package_id]
                    bindings.append({"path": str(pkg_rec["path"]), "sha256": str(pkg_rec["sha256"])})
                if cand.finding_package_id in loaded_promoted.findings:
                    f_proj = loaded_promoted.findings[cand.finding_package_id]
                    bindings.append({"path": str(f_proj["path"]), "sha256": str(f_proj["sha256"])})
        if added_cand and loaded_promoted.manifest_ref is not None:
            bindings.append(reference(loaded_promoted.manifest_ref))
    rows = document["candidates"]
    claims = [row["claim_id"] for row in rows]
    omitted = document["omitted_claims"]
    require(len(set(claims + omitted)) == len(claims + omitted) and set(claims + omitted) == set(expected),
            "PoC candidates and explicitly omitted claims do not exactly account for the review candidates")
    counts = document["counts"]
    require(counts["candidates"] == len(rows) and counts["omitted"] == len(omitted) and
            {key: value for key, value in counts["by_status"].items() if value} == dict(Counter(row["status"] for row in rows)),
            "PoC candidate status accounting is not exact")
    projected = []
    for row in rows:
        candidate = expected[row["claim_id"]]
        require(row["finding_package"] == {"finding_package_id": candidate.finding_package_id,
                                           "sha256": candidate.finding_package_sha256} and
                row["state"] == candidate.state and row["judge_verdict"] == candidate.judge_verdict and
                row["poc_basis_sha256"] == candidate.poc_basis.sha256 and row["package_id"] == candidate.package_id,
                "PoC outcome disagrees with its accepted candidate")
        contracts.verify_nonexecution_assurance({key: row[key] for key in contracts.nonexecution_assurance()})
        if row["files"]:
            provenance = read_bound_json(run_root, row["files"]["provenance"])
            errors = schemas.errors("provenance", provenance)
            require(not errors, "PoC provenance does not satisfy its schema")
            contracts.verify_nonexecution_assurance({key: provenance[key] for key in contracts.nonexecution_assurance()})
            require(provenance["run_id"] == document["run_id"] and
                    provenance["claim_id"] == row["claim_id"] and
                    provenance["finding_package"] == row["finding_package"] and
                    provenance["upstream"] == document["upstream"] and provenance["status"] == row["status"] and
                    provenance["source_sha256"] == row["files"]["source"]["sha256"] and
                    provenance["poc_basis_sha256"] == row["poc_basis_sha256"] and
                    provenance["brief_sha256"] == (row["brief"] or {}).get("sha256") and
                    provenance["writer_receipt_sha256"] == (row["writer_receipt"] or {}).get("sha256") and
                    provenance["settings_sha256"] == document["settings_sha256"],
                    "PoC provenance disagrees with its summary")
            compile_record = read_bound_json(run_root, row["files"]["compile"])
            require(not schemas.errors("compile-record", compile_record) and
                    compile_record["status"] == row["status"] and compile_record["claim_id"] == row["claim_id"],
                    "PoC compile receipt disagrees with its outcome")
        require(row["status"] != "compile_verified" or row["files"] is not None,
                "compile_verified PoC has no compile artifacts")
        bind_tree(run_root, row, bindings)
        projected.append({
            "claim_id": row["claim_id"], "finding_package_id": candidate.finding_package_id,
            "status": row["status"], "description": f"Compile-only PoC outcome: {row['status']}. Nothing was executed.",
            "functions": ({key: row["functions"][key] for key in ("test_function", "negative_control")}
                          if row["functions"] else None),
            "files": row["files"], **contracts.nonexecution_assurance()})
    return sorted(projected, key=lambda row: row["claim_id"]), len(omitted)


def _remediation(run_root: Path, name: str, document: Mapping[str, Any], findings: Mapping[str, Mapping[str, Any]],
                 bindings: list[dict[str, str]], schemas: SchemaSet,
                 plans: list[dict[str, Any]], *,
                 promoted: PromotedClubFindings | None = None) -> list[dict[str, Any]]:
    effective_findings = _merge_promoted_findings(run_root, findings, bindings, promoted=promoted)
    key = "plan" if name == "remediation_planning" else "validation"
    admitted_ids = frozenset(
        identity
        for identity, item in effective_findings.items()
        if _is_remediation_admitted_finding(run_root, item, promoted=promoted)
    )
    expected_schema = contracts.REMEDIATION_PLAN_SCHEMA if key == "plan" else contracts.REMEDIATION_VALIDATION_SCHEMA
    result = []
    for row in document["items"]:
        finding = _finding(row["finding"], effective_findings, remediation_admitted=admitted_ids)
        require(row["status"] in STATUSES[name], f"unsupported {name} status")
        ref = row[key]
        if ref is not None:
            artifact = read_bound_json(run_root, ref)
            require(not schemas.errors(key, artifact), f"{key} artifact does not satisfy its schema")
            require(artifact.get("schema") == expected_schema and artifact.get("run_id") == document["run_id"]
                    and artifact.get("finding") == finding
                    and artifact.get("adjudication_id") == effective_findings[finding["finding_package_id"]]["adjudication_id"],
                    f"{key} artifact has mismatched identity")
            contracts.verify_nonexecution_assurance(artifact["assurance"])
            require(artifact.get("status") == row["status"] and artifact.get("upstream") == document["upstream"]
                    and artifact["reason"] == row["reason"],
                    f"{key} artifact status or upstream identity disagrees with summary")
            if key == "validation":
                plan = next((item["plan"] for item in plans if item["finding"] == finding), None)
                require(plan is not None and artifact["plan"] == plan,
                        "validation artifact consumes another finding's plan")
                accepted_plan = read_bound_json(run_root, plan)
                require(artifact["patch"] == accepted_plan["patch"], "validation patch differs from accepted plan")
                require(artifact["checks"]["runtime_regression"]["status"] == "not_performed_by_policy",
                        "validation cannot assert runtime regression execution")
            bind_tree(run_root, artifact, bindings)
        require(row["status"] not in {"proposal_generated", "build_checked", "static_checked"} or ref is not None,
                f"successful {key} has no artifact")
        bind_tree(run_root, row, bindings)
        result.append({"finding": finding, "status": row["status"], key: ref,
                       "gap_ids": list(row["gap_ids"]), **contracts.nonexecution_assurance()})
    ids = [row["finding"]["finding_package_id"] for row in result]
    require(len(ids) == len(set(ids)) and set(ids) == admitted_ids,
        f"{name} does not exactly account for the confirmed finding intake")
    return sorted(result, key=lambda row: row["finding"]["finding_package_id"])


def _dossiers(run_root: Path, document: Mapping[str, Any], findings: Mapping[str, Mapping[str, Any]],
               poc: list[dict[str, Any]], bindings: list[dict[str, str]]) -> list[dict[str, Any]]:
    from appsec_review.jobs.job_dossier_publication.job import verify_publication
    verify_publication(run_root, document)
    expected = {("confirmed_finding", row["claim_id"]) for row in findings.values() if row["state"] == "confirmed"}
    expected |= {("poc", row["claim_id"]) for row in poc}
    require(len(document["items"]) == min(len(expected), document["caps"]["max_dossiers"]),
            "dossier cap does not exactly partition admitted candidates")
    seen = set()
    ids = set()
    result = []
    for row in document["items"]:
        finding = _finding(row["finding"], findings, confirmed=row["kind"] == "confirmed_finding")
        key = (row["kind"], finding["claim_id"])
        require(key in expected and key not in seen and row["dossier_id"] not in ids, "dossier accounting is not exact")
        seen.add(key)
        ids.add(row["dossier_id"])
        files = row["files"]
        require(set(files) == {"json", "latex", "pdf", "receipt"} and
                all(files[key] is not None for key in ("json", "latex", "receipt")), "dossier files are incomplete")
        dossier = read_bound_json(run_root, files["json"])
        require(dossier.get("schema") == contracts.DOSSIER_SCHEMA and dossier.get("run_id") == document["run_id"]
                and dossier.get("finding") == finding and dossier.get("dossier_id") == row["dossier_id"],
                "dossier artifact identity disagrees with its manifest")
        receipt = read_bound_json(run_root, files["receipt"])
        # Versioned private format refs are verified above, then bound without widening the public file map.
        bind_tree(run_root, receipt, bindings)
        bind_tree(run_root, files, bindings)
        result.append({"dossier_id": row["dossier_id"], "kind": row["kind"], "finding": finding,
                       "status": row["status"], "files": files, "gap_ids": list(row["gap_ids"])})
    omitted = document["omitted"]
    for row in omitted:
        finding = _finding(row["finding"], findings, confirmed=row["kind"] == "confirmed_finding")
        key = (row["kind"], finding["claim_id"])
        require(key in expected and key not in seen and row["reason"] == "max_dossiers",
                "dossier omitted work is not exactly accounted")
        seen.add(key)
    require(seen == expected, "dossier manifest does not exactly account for confirmed findings and PoC outcomes")
    return sorted(result, key=lambda row: row["dossier_id"])


def verify_attachments(run_root: Path, review: Mapping[str, Any], *, repository_root: Path,
                       enabled: Mapping[str, bool]) -> dict[str, Any]:
    """All optional evidence accepted at gate load, never discovered during report assembly."""
    capabilities = {}
    attachments: dict[str, list[dict[str, Any]]] = {name: [] for name in (*PRODUCERS, "attack_chains")}
    bindings = list(review["bindings"])
    findings = {row["finding_package_id"]: row for row in review["packages"]}
    promoted = load_promoted_club_findings(run_root)
    remediation_findings = _merge_promoted_findings(run_root, findings, bindings, promoted=promoted)
    handoffs: dict[str, dict[str, str]] = {}
    for name, (job, handoff_schema, schema, unit) in PRODUCERS.items():
        if not enabled.get(name, False):
            capabilities[name] = capability(False)
            continue
        try:
            bound = accepted_handoff_binding(run_root, job, lookup=accepted_handoff)
        except ValueError as exc:
            raise IntegrityError(f"accepted {job} handoff cannot be verified: {exc}") from exc
        if bound is None:
            capabilities[name] = capability(True)
            continue
        accepted, handoff_ref = bound
        published = (accepted.handoff.get("outputs") or {}).get(unit)
        require(accepted.handoff.get("job_id") == job and isinstance(published, Mapping) and
                published.get("schema") == handoff_schema, f"unsupported {job} handoff")
        summary_ref = reference(published["artifact"])
        document = read_bound_json(run_root, summary_ref)
        require(document.get("schema") == schema and document.get("run_id") == review["run_id"],
                f"{job} summary schema or run identity is unsupported")
        remediation_schemas = SchemaSet(repository_root / "docs" / "schemas" / "remediation")
        if name in STATUSES:
            summary_name = "planning" if name == "remediation_planning" else "validations"
            require(not remediation_schemas.errors(summary_name, document),
                    f"{job} summary does not satisfy its schema")
        require(isinstance(document.get("gaps"), list) and isinstance(document.get("upstream"), Mapping) and
                document["upstream"].get("review_handoff") == review["inputs"]["review_handoff"],
                f"{job} summary belongs to a different accepted review")
        upstream_keys = (("poc_handoff", "poc_generation"), ("planning_handoff", "remediation_planning"),
                         ("remediation_planning_handoff", "remediation_planning"),
                         ("remediation_validation_handoff", "remediation_validation"))
        for upstream_name, capability_name in upstream_keys:
            if upstream_name in document["upstream"] and (name == "dossiers" or
                                                          document["upstream"][upstream_name] is not None):
                require(document["upstream"][upstream_name] == handoffs.get(capability_name),
                        f"{job} consumes a stale or unadmitted optional producer")
        if name == "remediation_validation":
            require(document["upstream"].get("planning_handoff") == handoffs.get("remediation_planning")
                    and handoffs.get("remediation_planning") is not None,
                    "validation summary has no accepted planning handoff")
        if name == "poc_generation":
            require(document["upstream"].get("review_job_handoff") == review["inputs"]["job_handoff"],
                    "PoC summary belongs to another accepted review job")
        bind_tree(run_root, document["upstream"], bindings)
        rows = document["candidates"] if name == "poc_generation" else document["items"]
        # A producer with an empty eligible scope (no confirmed finding to plan or validate) publishes SKIPPED_NA
        # with no items: a valid terminal, accounted below as the not-clean-coverage disposition, never a mismatch.
        accepted_terminals = {"SUCCEEDED", "COMPLETED_WITH_GAPS"} | ({"SKIPPED_NA"} if not rows else set())
        require(isinstance(rows, list) and published.get("item_count") == len(rows) and
                published.get("gaps") == document["gaps"] and
                published.get("terminal_status") in accepted_terminals,
                f"{job} summary disagrees with its accepted envelope")
        omitted = 0
        if name == "poc_generation":
            projected, omitted = _poc(run_root, document, review,
                                     SchemaSet(repository_root / "docs" / "schemas" / "poc-generation"), bindings,
                                     promoted=promoted)
        elif name == "dossiers":
            dossier_findings = (
                remediation_findings
                if any(
                    isinstance(row.get("finding"), Mapping)
                    and row["finding"].get("finding_package_id") in promoted.findings
                    for row in (*document.get("items", ()), *document.get("omitted", ()))
                )
                else findings
            )
            projected = _dossiers(run_root, document, dossier_findings, attachments["poc_generation"], bindings)
            omitted = len(document["omitted"])
        else:
            projected = _remediation(run_root, name, document, remediation_findings, bindings, remediation_schemas,
                                    attachments["remediation_planning"], promoted=promoted)
        attachments[name] = projected
        bindings.extend((handoff_ref, summary_ref))
        handoffs[name] = handoff_ref
        gap_count = max(len(document["gaps"]), sum(
            row["status"] in GAPPED or bool(row.get("gap_ids")) for row in rows),
            int(published["terminal_status"] == "COMPLETED_WITH_GAPS"))
        capabilities[name] = capability(True, handoff=handoff_ref, summary=summary_ref,
                                        count=len(rows), omitted=omitted, gaps=gap_count)
    # Chain manifests are produced and bound inside the accepted review, never discovered as a job.
    source = read_bound_json(run_root, review["inputs"]["review_handoff"])
    if review.get("degraded_after_retry_fault") is True or source.get("degraded_after_retry_fault") is True:
        capabilities["attack_chains"] = capability(enabled.get("attack_chains", False), gaps=1)
        chain_ref = None
    else:
        chain_ref = source.get("attack_chain_manifest")
        capabilities["attack_chains"] = capability(enabled.get("attack_chains", False))
    if chain_ref is not None:
        manifest = read_bound_json(run_root, chain_ref)
        chain_schemas = SchemaSet(repository_root / "docs" / "schemas" / "inference-security-review")
        require(not chain_schemas.errors("attack-chain-manifest", manifest),
                "attack chain manifest does not satisfy its schema")
        require(manifest.get("schema") == contracts.ATTACK_CHAIN_MANIFEST_SCHEMA and
                manifest.get("run_id") == review["run_id"], "attack chain manifest identity is unsupported")
        accounting = manifest["accounting"]
        rows = manifest["items"]
        require(accounting["admitted"] == len(rows) == accounting["assessed"] + accounting["capped"] and
                accounting["proposed"] == accounting["admitted"] + accounting["rejected"] + accounting["deduplicated"],
                "attack chain candidate accounting is not exact")
        require(Counter(row["disposition"] for row in rows) ==
                Counter({key: value for key, value in (("assessed", accounting["assessed"]),
                                                       ("capped", accounting["capped"])) if value}),
                "attack chain dispositions disagree with accounting")
        claim_ids = {row["claim_id"] for row in findings.values()}
        exploration = manifest["exploration"]
        require(exploration["expanded"] <= exploration["limit"] and all(
            item["from_claim_id"] in claim_ids and item["to_claim_id"] in claim_ids
            for item in exploration["frontier"]), "attack chain exploration is unbounded or belongs to another review")
        identities = set()
        projected = []
        members: dict[str, list[str]] = {}
        for package in findings.values():
            for chain_id in package["attack_chains"]:
                members.setdefault(chain_id, []).append(package["claim_id"])
        for row in rows:
            require(row["chain_id"] not in identities and set(row["component_claim_ids"]) <= claim_ids and
                    len(row["component_claim_ids"]) >= 2, "attack chain components or identity are inconsistent")
            identities.add(row["chain_id"])
            artifact = read_bound_json(run_root, row["artifact"])
            require(not chain_schemas.errors("attack-chain", artifact),
                    "attack chain artifact does not satisfy its schema")
            require(artifact.get("schema") == contracts.ATTACK_CHAIN_SCHEMA and artifact.get("run_id") == review["run_id"]
                    and artifact["proposal"]["chain_id"] == row["chain_id"] and artifact["status"] == row["status"]
                    and artifact["limitations"] == row["limitations"]
                    and [item["claim_id"] for item in artifact["proposal"]["components"]] == row["component_claim_ids"],
                    "attack chain artifact disagrees with manifest")
            bind_tree(run_root, artifact, bindings)
            require(all(claim_id in row["component_claim_ids"] for claim_id in members.get(row["chain_id"], ())),
                    "finding asserts unrelated chain membership")
            projected.append({key: row[key] for key in ("chain_id", "status", "component_claim_ids", "artifact", "disposition")}
                             | {"gap_count": len(row["limitations"])})
        bind_tree(run_root, manifest, bindings)
        bindings.append(reference(chain_ref))
        attachments["attack_chains"] = sorted(projected, key=lambda row: row["chain_id"])
        status_counts = {**{key: accounting[key] for key in CHAIN_ACCOUNTING_KEYS},
                         **{status: sum(row["status"] == status for row in rows) for status in CHAIN_STATUSES}}
        capabilities["attack_chains"] = capability(True, summary=reference(chain_ref),
                                                   count=len(rows), omitted=accounting["capped"],
                                                   gaps=max(len(manifest["gaps"]), sum(
                                                       row["status"] == "insufficient_evidence" for row in rows)),
                                                   status_counts=status_counts)
    irc_capability = _verify_independent_review_club(
        run_root,
        review,
        source,
        repository_root=repository_root,
        enabled=enabled,
        bindings=bindings,
    )
    unique = {(row["path"], row["sha256"]) for row in bindings}
    return {"capabilities": capabilities, "attachments": attachments,
            "independent_review_club": irc_capability,
            "bindings": [{"path": path, "sha256": digest} for path, digest in sorted(unique)]}


def _club_pointer_ref(run_root: Path) -> dict[str, str] | None:
    resolved_root = Path(run_root).resolve()
    pointer_path = resolved_root / "data" / "jobs" / CLUB_JOB_ID / "latest.json"
    if pointer_path.is_symlink():
        raise IntegrityError(f"accepted {CLUB_JOB_ID} pointer is a symbolic link")
    if pointer_path.is_file():
        try:
            pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise IntegrityError(f"accepted {CLUB_JOB_ID} pointer is not JSON") from exc
        require(
            isinstance(pointer, Mapping)
            and isinstance(pointer.get("handoff_path"), str)
            and isinstance(pointer.get("handoff_sha256"), str),
            f"accepted {CLUB_JOB_ID} pointer is malformed",
        )
        return {"path": str(pointer["handoff_path"]), "sha256": str(pointer["handoff_sha256"])}
    bound = accepted_handoff_binding(resolved_root, CLUB_JOB_ID, lookup=accepted_handoff)
    return None if bound is None else bound[1]


def _is_club_enabled(run_root: Path, enabled: Mapping[str, bool], verif_ref: Any) -> bool:
    if "independent_review_club" in enabled:
        return bool(enabled["independent_review_club"])
    if verif_ref is not None:
        return True
    cfg_path = Path(run_root).resolve() / "data" / "configuration" / "resolved.json"
    if cfg_path.is_file() and not cfg_path.is_symlink():
        try:
            cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
        except ValueError:
            return False
        jobs_map = cfg_doc.get("jobs") if isinstance(cfg_doc, Mapping) else None
        if isinstance(jobs_map, Mapping):
            job_entry = jobs_map.get(CLUB_JOB_ID)
            if isinstance(job_entry, Mapping):
                settings = job_entry.get("settings")
                if isinstance(settings, Mapping):
                    return bool(settings.get("enabled", False))
    return False


def _verify_club_summary_bundle(
    run_root: Path,
    review: Mapping[str, Any],
    handoff_ref: Mapping[str, str],
    *,
    repository_root: Path,
    bindings: list[dict[str, str]],
) -> tuple[dict[str, str], Mapping[str, Any], Mapping[str, Any]]:
    raw_envelope = read_bound_json(run_root, handoff_ref)
    resolved_root = Path(run_root).resolve()
    if (resolved_root / "data" / "jobs" / CLUB_JOB_ID / "latest.json").is_file() or handoff_ref["path"].startswith("data/jobs/"):
        try:
            envelope = decode_handoff(raw_envelope, run_id=str(review["run_id"]), job_id=CLUB_JOB_ID)
        except ValueError as exc:
            raise IntegrityError(f"accepted {CLUB_JOB_ID} handoff failed validation: {exc}") from exc
        outputs = envelope.get("outputs") or {}
    else:
        require(
            raw_envelope.get("run_id") in (None, str(review["run_id"]))
            and raw_envelope.get("job_id") in (None, CLUB_JOB_ID),
            f"accepted {CLUB_JOB_ID} handoff failed validation: mismatched run or job identity",
        )
        outputs = read_job_outputs(run_root, handoff_ref)
    published = outputs.get("publication.publish_handoff")
    require(
        isinstance(published, Mapping) and published.get("schema") == CLUB_JOB_SCHEMA,
        f"unsupported {CLUB_JOB_ID} publication output",
    )
    summary_ref = reference(published["artifact"])
    summary_doc = read_bound_json(run_root, summary_ref)
    club_schemas = ClubSchemaSet(Path(repository_root).resolve() / CLUB_SCHEMA_DIRECTORY)
    require(
        not club_schemas.errors("handoff", summary_doc),
        f"{CLUB_JOB_ID} summary does not satisfy its schema",
    )
    require(
        summary_doc.get("schema") == CLUB_SUMMARY_SCHEMA
        and summary_doc.get("run_id") == review["run_id"]
        and summary_doc.get("accepted_manifest_sha256") == review["review"]["accepted_manifest_sha256"]
        and summary_doc.get("sast_blind") is True,
        f"{CLUB_JOB_ID} summary disagrees with accepted review manifest or SAST-blindness",
    )
    board_doc = read_bound_json(run_root, summary_doc["board"])
    followup_doc = read_bound_json(run_root, summary_doc["followup_ledger"])
    accounting_doc = read_bound_json(run_root, summary_doc["accounting"])
    require(
        board_doc.get("schema") == CLUB_BOARD_SCHEMA
        and followup_doc.get("schema") == CLUB_FOLLOWUP_SCHEMA
        and accounting_doc.get("schema") == CLUB_ACCOUNTING_SCHEMA
        and accounting_doc.get("sast_blind") is True
        and not accounting_doc.get("leaked_sast_fields"),
        f"{CLUB_JOB_ID} bound artifacts failed schema or SAST-blind verification",
    )
    bind_tree(run_root, summary_doc, bindings)
    bindings.extend((dict(handoff_ref), summary_ref))
    return summary_ref, summary_doc, accounting_doc


def _verify_independent_review_club(
    run_root: Path,
    review: Mapping[str, Any],
    source: Mapping[str, Any],
    *,
    repository_root: Path,
    enabled: Mapping[str, bool],
    bindings: list[dict[str, str]],
) -> dict[str, Any]:
    verif_raw = source.get("independent_club_verification")
    club_enabled = _is_club_enabled(run_root, enabled, verif_raw)
    if verif_raw is not None:
        verif_ref = reference(verif_raw)
        verif_doc = read_bound_json(run_root, verif_ref)
        require(
            isinstance(verif_doc, Mapping)
            and verif_doc.get("schema") == INDEPENDENT_CLUB_VERIFICATION_SCHEMA
            and verif_doc.get("run_id") == review["run_id"]
            and verif_doc.get("accepted_manifest_sha256") == review["review"]["accepted_manifest_sha256"]
            and verif_doc.get("ledger_head_sha256") == review["review"]["ledger_head_sha256"]
            and verif_doc.get("sast_blind") is True,
            "independent_club_verification report disagrees with accepted review",
        )
        club_handoff_ref = reference(verif_doc["club_handoff"])
        ptr_ref = _club_pointer_ref(run_root)
        if ptr_ref is not None:
            require(
                ptr_ref == club_handoff_ref,
                "accepted job_independent_review_club pointer differs from review verification binding",
            )
        summary_ref, summary_doc, _accounting_doc = _verify_club_summary_bundle(
            run_root,
            review,
            club_handoff_ref,
            repository_root=repository_root,
            bindings=bindings,
        )
        require(
            reference(verif_doc["club_summary"]) == summary_ref,
            "independent_club_verification summary reference disagrees with club handoff",
        )
        bind_tree(run_root, verif_doc, bindings)
        bindings.append(verif_ref)
        gap_count = len(summary_doc.get("gap_ids", ())) + len(verif_doc.get("gaps", ()))
        prop_count = int((verif_doc.get("counts") or {}).get("propositions_total", 0))
        return capability(
            True,
            handoff=club_handoff_ref,
            summary=summary_ref,
            count=prop_count,
            gaps=gap_count,
        )

    if not club_enabled:
        return capability(False)

    if review.get("degraded_after_retry_fault") is True or source.get("degraded_after_retry_fault") is True:
        return capability(True, gaps=1)

    ptr_ref = _club_pointer_ref(run_root)
    if ptr_ref is None:
        return capability(True)

    raw_ptr_doc = read_bound_json(run_root, ptr_ref)
    if isinstance(raw_ptr_doc, Mapping) and raw_ptr_doc.get("degraded_after_retry_fault") is True:
        bindings.append(dict(ptr_ref))
        return capability(True, handoff=dict(ptr_ref), gaps=1)

    summary_ref, summary_doc, accounting_doc = _verify_club_summary_bundle(
        run_root,
        review,
        ptr_ref,
        repository_root=repository_root,
        bindings=bindings,
    )
    prop_count = int(accounting_doc.get("verifier_handoffs_emitted", 0))
    gap_count = len(summary_doc.get("gap_ids", ())) + (1 if prop_count > 0 else 0)
    return capability(
        True,
        handoff=ptr_ref,
        summary=summary_ref,
        count=prop_count,
        gaps=gap_count,
    )


def reverify_snapshot(run_root: Path, verified: Mapping[str, Any]) -> None:
    """Refuse a concurrent upstream acceptance or changed artifact before sealing the gate."""
    for ref in verified["bindings"]:
        resolve_bound(run_root, ref)
    expected = {"job_inference_security_review": verified["inputs"]["job_handoff"]}
    expected.update({PRODUCERS[name][0]: record["handoff"] for name, record in verified["capabilities"].items()
                     if name in PRODUCERS and record["enabled"]})
    for job, ref in expected.items():
        try:
            current = accepted_handoff_binding(run_root, job, lookup=accepted_handoff)
        except ValueError as exc:
            raise IntegrityError(f"accepted {job} changed during gate publication") from exc
        actual = None if current is None else current[1]
        require(actual == ref, f"accepted {job} changed during gate publication")
    irc_record = verified.get("independent_review_club")
    if isinstance(irc_record, Mapping) and irc_record.get("enabled") and irc_record.get("handoff") is not None:
        ptr_ref = _club_pointer_ref(run_root)
        if ptr_ref is not None:
            require(ptr_ref == irc_record["handoff"], f"accepted {CLUB_JOB_ID} changed during gate publication")
