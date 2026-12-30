"""``job_final_publication_gate``: deterministic publication gate over the accepted inference review.

Units: ``load.verify_review`` re-verifies the accepted ``job_inference_security_review`` handoff and
every artifact it binds from bytes (an integrity failure fails the job), ``gate.classify`` places
every finding package in exactly one of publishable, verification backlog or withheld and names the
limitations, and ``acceptance.publish_handoff`` publishes the schema-validated gate document. The job
calls no model and never reinterprets a claim state or a ship-block status.
"""
from __future__ import annotations

import time
from collections import Counter
from pathlib import Path
from typing import Any, Mapping

from appsec_review.jobs.accepted_review import (
    AUDIT_SOURCE_ARTIFACTS,
    accepted_handoff_digests,
    dedup_artifacts,
    load_accepted_review,
)
from appsec_review.jobs.artifacts import (
    ATTACK_CHAINS,
    AUTONOMOUS_FOLLOWUP_LEDGER,
    CLAIM_LEDGER,
    CLUB_ACCOUNTING_AND_METRICS,
    CLUB_BOARD_AND_COVERAGE,
    DOSSIER_PUBLICATIONS,
    INDEPENDENT_CLUB_VERIFICATION,
    INFERENCE_REVIEW_PACKAGES,
    ISSUE_GATE,
    LANGUAGE_BUILD_RECEIPTS,
    LEAD_TRIAGE,
    LEAN_FINDING_RESULTS,
    LEAN_FINDING_VERIFICATION_SUMMARY,
    LEAN_FINDING_WITNESSES,
    LEAN_FORMALIZATION_SUMMARY,
    OWASP_DOCUMENTS,
    POC_GENERATION_SUMMARY,
    POC_REPRODUCERS,
    POC_WRITER_CELLS,
    PRECOMPUTED_PRODUCTS,
    PUBLICATION_GATE_DECISIONS,
    REMEDIATION_PLANNING_SUMMARY,
    REMEDIATION_PROPOSALS,
    REMEDIATION_VALIDATION_RECEIPTS,
    REMEDIATION_VALIDATION_SUMMARY,
    REVIEW_ACCEPTED_SCOPE,
    REVIEW_AUDIT_CONTINUATIONS,
    REVIEW_AUDIT_METADATA,
    REVIEW_CELLS,
    REVIEW_DECISION_AUDIT,
    REVIEW_DECISION_BASES,
    REVIEW_DECISIONS,
    REVIEW_SCOPE,
    REVIEW_VERIFICATION_COVERAGE,
    SCORES_AND_FINDINGS,
    SOURCE_ONLY_JUDGMENT_SUMMARY,
    LIBRARY_REACHABILITY_SUMMARY,
    LIBRARY_VULNERABILITIES,
    VERIFIER_HANDOFFS,
)
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
from appsec_review.jobs.engineering_contracts import (
    FINAL_PUBLICATION_GATE_HANDOFF_SCHEMA, FINAL_PUBLICATION_GATE_SCHEMA,
)
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.library_reachability_view import published_refs as published_library_refs
from appsec_review.jobs.lost_jobs import lost_jobs
from appsec_review.jobs.review_scope_view import FILE_NAME as SCOPE_FILE, review_scope
from appsec_review.jobs.source_only_view import published_summary_ref
from appsec_review.lean.consumer import load_lean_verification_context
from appsec_review.review.models import IntegrityError
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import Artifact
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.job import claimed_upstream_handoffs
from appsec_review.storage import atomic_json

from . import classify as classifier
from .attachments import PRODUCERS, require, reverify_snapshot, verify_attachments
from .settings import FinalPublicationGateSettings

JOB_ID = "job_final_publication_gate"
SCHEMA = FINAL_PUBLICATION_GATE_HANDOFF_SCHEMA
SCHEMA_ROOT = Path("docs") / "schemas" / "final-report"
TOPOLOGY = {"load": ("verify_review",), "gate": ("classify",), "acceptance": ("publish_handoff",)}
IMPLEMENTATION = "appsec-review/final-publication-gate/1"

PRODUCES: tuple[Artifact, ...] = (PUBLICATION_GATE_DECISIONS, REVIEW_SCOPE)

CONSUMES: tuple[Artifact, ...] = dedup_artifacts(
    *AUDIT_SOURCE_ARTIFACTS,
    REVIEW_ACCEPTED_SCOPE,
    LEAD_TRIAGE,
    INFERENCE_REVIEW_PACKAGES,
    REVIEW_CELLS,
    CLAIM_LEDGER,
    ATTACK_CHAINS,
    SCORES_AND_FINDINGS,
    ISSUE_GATE,
    REVIEW_AUDIT_METADATA,
    REVIEW_DECISION_AUDIT,
    REVIEW_DECISIONS,
    REVIEW_VERIFICATION_COVERAGE,
    REVIEW_DECISION_BASES,
    REVIEW_AUDIT_CONTINUATIONS,
    INDEPENDENT_CLUB_VERIFICATION,
    CLUB_BOARD_AND_COVERAGE,
    AUTONOMOUS_FOLLOWUP_LEDGER,
    VERIFIER_HANDOFFS,
    CLUB_ACCOUNTING_AND_METRICS,
    POC_GENERATION_SUMMARY,
    POC_WRITER_CELLS,
    POC_REPRODUCERS,
    LANGUAGE_BUILD_RECEIPTS,
    REMEDIATION_PLANNING_SUMMARY,
    REMEDIATION_PROPOSALS,
    REMEDIATION_VALIDATION_SUMMARY,
    REMEDIATION_VALIDATION_RECEIPTS,
    DOSSIER_PUBLICATIONS,
    LEAN_FORMALIZATION_SUMMARY,
    LEAN_FINDING_VERIFICATION_SUMMARY,
    LEAN_FINDING_RESULTS,
    LEAN_FINDING_WITNESSES,
    SOURCE_ONLY_JUDGMENT_SUMMARY,
    LIBRARY_REACHABILITY_SUMMARY,
    LIBRARY_VULNERABILITIES,
    OWASP_DOCUMENTS,
)


def _settings(unit: UnitContext) -> FinalPublicationGateSettings:
    return FinalPublicationGateSettings.from_mapping(unit.job.config.settings)


def _artifact(unit: UnitContext, name: str, document: Any, *, artifact: Artifact | None = None) -> dict[str, Any]:
    target_dir = unit.job.output_dir(artifact) if artifact is not None else unit.unit_root
    path = target_dir / name
    atomic_json(path, document)
    return artifact_ref(unit.job.run_root, path)


def _validate(context: Any, _result: Any) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("final publication gate topology does not match configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"final publication gate task configuration mismatch: {step}")
    FinalPublicationGateSettings.from_mapping(context.config.settings)


def build_job(*, repository_root: Path | None = None) -> Job:
    """``repository_root`` is injectable for acceptance tests whose configuration lives elsewhere."""

    def repo(unit: UnitContext) -> Path:
        return Path(repository_root or unit.job.repository_root).resolve()

    def verify(unit: UnitContext) -> Mapping[str, Any]:
        started = time.monotonic()
        settings = _settings(unit)
        schemas = SchemaSet(repo(unit) / SCHEMA_DIRECTORY)
        from appsec_review.jobs.accepted_review import merge_promoted_club_into_verified_review
        verified = load_accepted_review(unit.job.run_root, schemas, max_packages=settings.max_packages,
                                        include_decision_audit=True, full_chain_check=True)
        document = merge_promoted_club_into_verified_review(
            unit.job.run_root,
            verified.document,
            max_packages=settings.max_packages,
        )
        document["_decision_audit"] = classifier.decision_audit_summary(
            verified.decision_audit, document["inputs"]["job_handoff"]["sha256"])
        from appsec_review.runtime.configuration import configuration_snapshot
        snapshot = configuration_snapshot(unit.job.run_root, unit.job.resolved_config_sha256)
        configuration_sha = snapshot.sha256
        configuration_path = snapshot.directory / "resolved.json"
        configuration = snapshot.document
        jobs = configuration["jobs"]
        enabled = {name: bool(jobs.get(job, {}).get("settings", {}).get("enabled", False))
                   for name, (job, *_rest) in PRODUCERS.items()}
        # Chain work is an unconditional bounded stage of the accepted review.
        enabled["attack_chains"] = True
        # A manual producer is admitted only by an exact upstream identity, never mere discovery.
        upstream = claimed_upstream_handoffs(unit.job)
        claimed_review = upstream.get("job_inference_security_review")
        require(
            claimed_review is None
            or claimed_review == document["inputs"]["job_handoff"]["sha256"]
            or claimed_review in accepted_handoff_digests(unit.job.run_root, "job_inference_security_review"),
            "accepted review differs from the gate attempt's upstream identity",
        )
        if "job_poc_generation" in upstream:
            enabled["poc_generation"] = True
        document.update(verify_attachments(unit.job.run_root, document, repository_root=repo(unit), enabled=enabled))
        document["jobs_lost"] = lost_jobs(unit.job.run_root)
        lost = {row["job"] for row in document["jobs_lost"]}
        document["reference_feed_gaps"] = classifier.reference_feed_gaps(
            gap for _instance, gap in unit.job.iter_upstream_gaps(PRECOMPUTED_PRODUCTS.job))
        document["unscored_claim_gaps"] = classifier.unscored_claim_gaps(
            gap for _instance, gap in unit.job.iter_upstream_gaps(SCORES_AND_FINDINGS.job))
        document["unanswered_packages"] = classifier.unanswered_packages({
            job: (gap for _instance, gap in unit.job.iter_upstream_gaps(job)) for job in classifier.ASKED_PACKAGES})
        configuration_ref = {"path": configuration_path.relative_to(unit.job.run_root).as_posix(),
                             "sha256": configuration_sha}
        bound_configuration = [ref for ref in document["bindings"] if ref["path"] == configuration_ref["path"]]
        require(all(ref["sha256"] == configuration_sha for ref in bound_configuration),
                "frozen configuration has a conflicting certified binding")
        if not bound_configuration:
            document["bindings"].append(configuration_ref)
        lean_view = load_lean_verification_context(unit.job.run_root)
        if lean_view.bindings:
            existing_by_path = {str(ref["path"]): str(ref["sha256"]) for ref in document["bindings"]}
            for lean_ref in lean_view.bindings:
                lpath, lsha = str(lean_ref["path"]), str(lean_ref["sha256"])
                if lpath in existing_by_path:
                    require(existing_by_path[lpath] == lsha, "Lean artifact has a conflicting certified binding")
                else:
                    existing_by_path[lpath] = lsha
                    document["bindings"].append({"path": lpath, "sha256": lsha})
        # Certified for display only: no decision of this gate reads the verdicts.
        source_only = published_summary_ref(unit.job.run_root)
        if source_only is not None:
            document["bindings"].append(source_only)
        # Also for display only: what was not examined further, and the OWASP control results.
        document["bindings"].append(_artifact(
            unit, SCOPE_FILE, review_scope(unit.job.run_root), artifact=REVIEW_SCOPE))
        document["bindings"] += published_library_refs(unit.job.run_root)
        poc = document["capabilities"]["poc_generation"]
        if "job_poc_generation" in upstream and "job_poc_generation" not in lost:
            require(
                poc["handoff"] is not None
                and (
                    poc["handoff"]["sha256"] == upstream["job_poc_generation"]
                    or upstream["job_poc_generation"] in accepted_handoff_digests(unit.job.run_root, "job_poc_generation")
                ),
                "manually admitted PoC handoff differs from its explicit upstream identity",
            )
        for name, (job, *_rest) in PRODUCERS.items():
            record = document["capabilities"][name]
            if record["enabled"] and job in upstream and job not in lost:
                require(
                    record["handoff"] is not None
                    and (
                        record["handoff"]["sha256"] == upstream[job]
                        or upstream[job] in accepted_handoff_digests(unit.job.run_root, job)
                    ),
                    f"accepted {job} differs from the gate attempt's upstream identity",
                )
        unit.job.events.write(
            "FINAL_PUBLICATION_GATE_CAPABILITIES_VERIFIED",
            attachment_count=sum(len(rows) for rows in document["attachments"].values()),
            gap_count=sum(row["gap_count"] for row in document["capabilities"].values()),
            omitted_count=sum(row["omitted_count"] for row in document["capabilities"].values()),
            outcomes=dict(Counter(row["disposition"] for row in document["capabilities"].values())),
            duration_ms=max(0, round((time.monotonic() - started) * 1000)),
            dispositions={name: row["disposition"] for name, row in sorted(document["capabilities"].items())},
            attachment_counts={name: len(rows) for name, rows in sorted(document["attachments"].items())},
            gap_counts={name: row["gap_count"] for name, row in sorted(document["capabilities"].items())},
            omitted_counts={name: row["omitted_count"] for name, row in sorted(document["capabilities"].items())},
            enabled={name: row["enabled"] for name, row in sorted(document["capabilities"].items())},
            explicit_poc_admission="job_poc_generation" in upstream)
        load_gaps: list[str] = []
        if verified.degraded_after_retry_fault or document.get("degraded_after_retry_fault") is True:
            deg_msg = (
                "upstream_review_degraded_after_retry_fault: "
                + str(
                    verified.degraded_reason
                    or document.get("degraded_reason")
                    or "job_inference_security_review degraded after retry fault"
                )[:220]
            )
            load_gaps.append(deg_msg)
            from appsec_review.interchange import GapCode, producer_gap

            unit.job.record_gap(
                producer_gap(
                    GapCode.PRODUCER_REPORTED_GAP,
                    deg_msg,
                    unit_id=unit.unit_id,
                    retryable=False,
                ),
                unit_id=unit.unit_id,
                code=GapCode.PRODUCER_REPORTED_GAP.value,
                retryable=False,
            )
        unit.job.events.write("FINAL_PUBLICATION_GATE_REVIEW_VERIFIED", status=document["review"]["status"],
                              package_count=len(document["packages"]), binding_count=len(document["bindings"]))
        return {"artifact": _artifact(unit, "verified-review.json", document),
                "review_status": document["review"]["status"], "package_count": len(document["packages"]),
                "binding_count": len(document["bindings"]), "gaps": load_gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if load_gaps else "SUCCEEDED"}

    def classify(unit: UnitContext) -> Mapping[str, Any]:
        verified = read_bound_json(unit.job.run_root, unit.output("load.verify_review")["artifact"])
        classification = classifier.classify(verified)
        return {"artifact": _artifact(unit, "classification.json", classification),
                "package_counts": classification["package_counts"], "status": classification["status"],
                "gaps": [], "terminal_status": "SUCCEEDED"}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        verified = read_bound_json(run_root, unit.output("load.verify_review")["artifact"])
        classification = read_bound_json(run_root, unit.output("gate.classify")["artifact"])
        if classification != classifier.classify(verified):
            raise IntegrityError("gate classification disagrees with the verified review")
        document = classifier.gate_document(FINAL_PUBLICATION_GATE_SCHEMA, verified, classification)
        reverify_snapshot(run_root, verified)
        schemas = SchemaSet(repo(unit) / SCHEMA_ROOT)
        errors = schemas.errors("final-publication-gate", document)
        if errors:
            raise IntegrityError(f"gate document does not satisfy its schema: {'; '.join(errors[:3])}")
        counts = document["package_counts"]
        if counts["total"] != len(document["packages"]) or counts["total"] != sum(
                len(ids) for ids in document["buckets"].values()):
            raise IntegrityError("gate package accounting is not exact")
        artifact = _artifact(
            unit,
            "final-publication-gate.json",
            document,
            artifact=PUBLICATION_GATE_DECISIONS,
        )
        gaps = [f"{item['limitation_id']}: {item['statement']}"[:300]
                for item in document["limitations"] if item["kind"] == "gap"]
        unit.job.events.write("FINAL_PUBLICATION_GATE_PUBLISHED", status=document["status"],
                              publishable=counts["publishable"], verification_backlog=counts["verification_backlog"],
                              withheld=counts["withheld"], limitation_count=len(document["limitations"]))
        return {"schema": FINAL_PUBLICATION_GATE_HANDOFF_SCHEMA, "artifact": artifact, "status": document["status"],
                "review_status": document["review"]["status"], "package_counts": counts,
                "limitation_ids": [item["limitation_id"] for item in document["limitations"]],
                "item_count": counts["total"], "gaps": gaps,
                "terminal_status": "SUCCEEDED" if not gaps else "COMPLETED_WITH_GAPS"}

    units = (
        Unit("load.verify_review", verify),
        Unit("gate.classify", classify, ("load.verify_review",)),
        Unit("acceptance.publish_handoff", publish, ("load.verify_review", "gate.classify")),
    )
    implementation = None
    return Job(
        JOB_ID,
        "final_publication_gate",
        UnitExecutor(units).execute,
        input_validators=(_validate,),
        schema_identity=FINAL_PUBLICATION_GATE_HANDOFF_SCHEMA,
        implementation_identity=implementation,
        validation_identity=implementation,
        units=units,
        produces=PRODUCES,
        consumes=CONSUMES,
        schedule_after=(
            "job_inference_security_review",
            "job_poc_generation",
            "job_remediation_planning",
            "job_remediation_validation",
            "job_dossier_publication",
        ),
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.ACCEPTED_EVIDENCE,
        propagate_handoff=True,
        stop_on_fault=True,
    )
