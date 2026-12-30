"""A real bounded writer creates immutable exact patches and separate safe regression specifications."""
from __future__ import annotations

from concurrent.futures import FIRST_EXCEPTION, wait
from contextlib import nullcontext, suppress
from pathlib import Path
import time
from typing import Any, Callable, Mapping

from appsec_review.config.remediation import RemediationPlanningSettings
from appsec_review.config.timeouts import retrieval_limits
from appsec_review.inference import Infer
from appsec_review.jobs.accepted_review import SOURCE_CONTEXT_ARTIFACTS, dedup_artifacts
from appsec_review.jobs.artifacts import (
    ATTACK_CHAINS,
    BUILD_ACTIONS,
    BUILD_WORKSPACES,
    CLAIM_LEDGER,
    INDEPENDENT_CLUB_VERIFICATION,
    INFERENCE_REVIEW_PACKAGES,
    ISSUE_GATE,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    LEAD_TRIAGE,
    REMEDIATION_PLANNING_SUMMARY,
    REMEDIATION_PROPOSALS,
    REVIEW_ACCEPTED_SCOPE,
    REVIEW_CELLS,
    SCORES_AND_FINDINGS,
)
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json, resolve_bound
from appsec_review.jobs.completion_contracts import (
    REMEDIATION_PLAN_SCHEMA, REMEDIATION_PLANNING_HANDOFF_SCHEMA, REMEDIATION_PLANNING_JOB,
    REMEDIATION_PLANNING_SCHEMA, nonexecution_assurance,
)
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_poc_generation.buildctx import AcceptedBuilds, MissingBuild
from appsec_review.review.models import IntegrityError
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.capacity import CapacityExecutor, model_slots
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import atomic_json
from appsec_review.storage.shared import PublicationThreadPoolExecutor
from .contracts import STATUSES, PlanAnswer, verify_patch_scope, verify_plan
from .inputs import (
    CoreFactory, SourceReader, binding, confirmed_findings, evidence_relations, load_review,
    optional_builds, retrieval_core, writer_task,
)
from .model import deadline_gap_id, emit_model_event, guidance, run_model
from .patches import PatchError
from .prioritization import build_priority_ranking_record

JOB_ID = REMEDIATION_PLANNING_JOB
PRODUCES = (
    REMEDIATION_PLANNING_SUMMARY,
    REMEDIATION_PROPOSALS,
)
CONSUMES = dedup_artifacts(
    *SOURCE_CONTEXT_ARTIFACTS,
    REVIEW_ACCEPTED_SCOPE,
    LEAD_TRIAGE,
    INFERENCE_REVIEW_PACKAGES,
    REVIEW_CELLS,
    CLAIM_LEDGER,
    ATTACK_CHAINS,
    SCORES_AND_FINDINGS,
    INDEPENDENT_CLUB_VERIFICATION,
    ISSUE_GATE,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    BUILD_ACTIONS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    BUILD_WORKSPACES,
)
TOPOLOGY = {"load": ("verify_inputs",), "assess": ("propose",), "acceptance": ("publish_handoff",)}
SCHEMA_ROOT = Path("docs") / "schemas" / "remediation"
RANKING_SCHEMA_ROOT = Path("docs") / "schemas" / "remediation-planning"


def write_json(unit: UnitContext, name: str, document: Any, *, root: Path | None = None) -> dict[str, str]:
    path = (root if root is not None else unit.unit_root) / name
    if path.exists():
        raise IntegrityError("attempt-owned remediation artifact already exists")
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_json(path, document)
    return artifact_ref(unit.job.run_root, path)


def _validate(context: Any, _result: Any) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY) or any(
            tuple(context.config.step(step).tasks) != tasks for step, tasks in TOPOLOGY.items()):
        raise ValueError("remediation planning topology does not match central configuration")
    RemediationPlanningSettings.from_mapping(context.config.settings)


def _remediation_validation_scope(root: Path):
    from appsec_review.storage.validation import validation_scope
    resolved = Path(root).resolve()
    return validation_scope(resolved) if resolved.is_dir() else nullcontext()


def build_job(*, infer: Infer | None = None, builds_factory: Callable[[Path], AcceptedBuilds] | None = None,
              core_factory: CoreFactory | None = None, repository_root: Path | None = None,
              max_workers: int | None = None) -> Job:
    """``max_workers`` fixes the number of findings planned at once; None follows the shared dispatcher."""
    if max_workers is not None and (isinstance(max_workers, bool) or not isinstance(max_workers, int)):
        raise ValueError("max_workers must be an integer")

    def repo(unit: UnitContext) -> Path:
        return Path(repository_root or unit.job.repository_root)

    def settings(unit: UnitContext) -> RemediationPlanningSettings:
        return RemediationPlanningSettings.from_mapping(unit.job.config.settings)

    def loaded(unit: UnitContext) -> Mapping[str, Any]:
        return read_bound_json(unit.job.run_root, unit.output("load.verify_inputs")["artifact"])

    def load(unit: UnitContext) -> Mapping[str, Any]:
        configured = settings(unit)
        review = load_review(unit.job.run_root, repo(unit), configured.bounds)
        candidates = confirmed_findings(unit.job.run_root, review)
        admitted = configured.bounds.admitted(len(candidates))
        priority_ranking = build_priority_ranking_record(candidates, max_candidates=admitted)
        SchemaSet(repo(unit) / RANKING_SCHEMA_ROOT).validate("priority-ranking", priority_ranking)
        priority_ref = write_json(unit, "priority-ranking.json", priority_ranking)
        gaps: list[str] = []
        if review.get("degraded_after_retry_fault") is True:
            deg_msg = (
                "upstream_review_degraded_after_retry_fault: "
                + str(review.get("degraded_reason") or "job_inference_security_review degraded after retry fault")[:220]
            )
            gaps.append(deg_msg)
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
        unit.job.events.write("REMEDIATION_PLANNING_INPUTS_VERIFIED", confirmed_count=len(candidates),
                              admitted_count=admitted, omitted_count=len(candidates) - admitted,
                              left_out_count=sum(item["state"] in ("confirmed", "supported")
                                                 for item in review["packages"]) - len(candidates))
        return {"artifact": write_json(unit, "inputs.json", {"review": review, "candidates": candidates, "priority_ranking": priority_ref}),
                "item_count": len(candidates), "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    def _assess_inner(unit: UnitContext) -> Mapping[str, Any]:
        configured, root = settings(unit), unit.job.run_root
        document = loaded(unit)
        review = document["review"]
        candidates = list(document["candidates"])
        builds = (builds_factory or optional_builds)(root)
        proposals_dir = unit.job.output_dir(REMEDIATION_PROPOSALS)
        from appsec_review.inference import infer as default_infer

        relations_by_index: dict[int, list[dict[str, Any]]] = {}
        eligible_indices: list[int] = []
        for index, finding in enumerate(candidates):
            if configured.bounds.admits(index):
                relations = evidence_relations(root, review, finding)
                relations_by_index[index] = relations
                if relations:
                    eligible_indices.append(index)

        eligible_count = len(eligible_indices)
        core = None
        owns_core = False
        text, guidance_sha = "", ""
        schemas: SchemaSet | None = None
        if eligible_count > 0:
            if isinstance(builds, AcceptedBuilds):
                with suppress(MissingBuild):
                    _ = builds.accepted
            core = (core_factory(root, review) if core_factory is not None
                    else retrieval_core(root, review, limits=retrieval_limits(unit.job)))
            owns_core = core_factory is None
            try:
                text, guidance_sha = guidance(repo(unit), root, "remediation_writer",
                                              job_id=unit.job.config.job_id)
                schemas = SchemaSet(repo(unit) / SCHEMA_ROOT)
            except BaseException:
                if owns_core and core is not None and callable(getattr(core, "close", None)):
                    core.close()
                raise

        def _propose_eligible(
            index: int,
            finding: Mapping[str, Any],
            relations: list[dict[str, Any]],
        ) -> tuple[dict[str, Any], dict[str, Any], int, int]:
            assert schemas is not None
            started = time.monotonic()
            identity = binding(finding)
            gap_ids: list[str] = []
            unavailable_gap = None
            row: dict[str, Any] = {"finding": identity, "status": "insufficient_evidence", "plan": None,
                                   "reason": "", "gap_ids": gap_ids}
            reader = SourceReader(builds, core, relations, configured.bounds)
            reader.resolve()
            gap_ids.extend(reader.gaps)
            source_context = {"finding": identity, "adjudication_id": finding["adjudication_id"],
                              "relations": relations, "files": list(reader.files.values()),
                              "gaps": reader.gaps}
            context_ref = write_json(unit, f"{index}/source-context.json", source_context, root=proposals_dir)
            task = writer_task(finding, relations, reader)
            from .contracts import canonicalize_writer_answer_patch
            if len(relations) > len(task["accepted_evidence"]) and "evidence_relation_bound_reached" not in gap_ids:
                gap_ids.append("evidence_relation_bound_reached")
            evidence_ids = {item["relation_id"] for item in task["accepted_evidence"]}

            def _parse_writer_answer(value: Any) -> PlanAnswer:
                from dataclasses import replace as _replace
                from .contracts import LIST_FIELDS, texts as _texts
                value = canonicalize_writer_answer_patch(value, reader.files, None)
                if (isinstance(value, Mapping) and isinstance(value.get("evidence_ids"), list)
                        and len(value["evidence_ids"]) > configured.bounds.max_id_items):
                    raise ValueError("evidence_ids requires a bounded nonempty list")
                widened = _replace(configured.bounds,
                                   max_list_items=max(configured.bounds.max_list_items,
                                                      configured.bounds.max_id_items))
                parsed_ans = PlanAnswer.from_mapping(value, widened, evidence_ids=evidence_ids)
                for list_key in LIST_FIELDS:
                    _texts(parsed_ans.document[list_key], configured.bounds, list_key)
                for reg_key in ("fixtures", "assertions", "positive_cases", "negative_cases"):
                    _texts(parsed_ans.document["regression_spec"][reg_key], configured.bounds,
                           f"regression_spec.{reg_key}", nonempty=True)
                return parsed_ans

            rem_attempts = (
                unit.job.config.settings.get("response_remediation_attempts")
                if isinstance(unit.job.config.settings, Mapping)
                else None
            )
            answer, receipt = run_model(
                infer=infer or default_infer, profile=configured.writer, role="remediation_writer",
                cell_id=f"remediation-writer:{finding['claim_id']}", guidance_text=text,
                guidance_sha256=guidance_sha, task=task, retrieve=reader.retrieve,
                bounds=configured.bounds, unit=unit,
                response_remediation_attempts=rem_attempts,
                validate=lambda value: _parse_writer_answer(value).document)
            receipt_ref = write_json(unit, f"{index}/writer-receipt.json", receipt, root=proposals_dir)
            if answer is None:
                row["reason"] = receipt["reason"]
                unavailable_gap = receipt.get("gap_id")
                if (gap := deadline_gap_id("remediation_planning", finding["claim_id"], receipt)):
                    gap_ids.append(gap)
            else:
                parsed = _parse_writer_answer(answer)
                patch_ref = None
                try:
                    if parsed.patch is not None:
                        verify_patch_scope(parsed.patch, reader.files, builds, configured.bounds)
                        patch_ref = write_json(unit, f"{index}/patch.json", parsed.patch.document, root=proposals_dir)
                except PatchError as exc:
                    row["reason"] = f"invalid_patch:{str(exc)[:180]}"
                else:
                    plan = {"schema": REMEDIATION_PLAN_SCHEMA, "run_id": review["run_id"],
                            "upstream": {"review_handoff": review["inputs"]["review_handoff"],
                                         "poc_handoff": None},
                            "finding": identity, "adjudication_id": finding["adjudication_id"],
                            **{key: value for key, value in answer.items() if key != "patch"},
                            "patch": patch_ref, "assurance": nonexecution_assurance(),
                            "provenance": {"settings_sha256": configured.settings_sha256(),
                                           "source_context": context_ref, "writer_receipt": receipt_ref,
                                           "guidance_bundle_sha256": guidance_sha},
                            "gaps": list(task["source_gaps"])}
                    reference = write_json(unit, f"{index}/plan.json", plan, root=proposals_dir)
                    verify_plan(root, reference, review_handoff=review["inputs"]["review_handoff"],
                                finding=identity, schemas=schemas)
                    row.update(status=answer["status"], reason=answer["reason"], plan=reference)
            if row["status"] != "proposal_generated":
                gap_ids.append(unavailable_gap or f"remediation_planning:{finding['claim_id']}:{row['status']}")
            row["gap_ids"] = list(dict.fromkeys(gap_ids))
            cand_dir = proposals_dir / str(index)
            output_bytes = (sum(path.stat().st_size for path in cand_dir.rglob("*") if path.is_file())
                            if cand_dir.is_dir() else 0)
            duration_ms = max(0, int((time.monotonic() - started) * 1000))
            return row, receipt, duration_ms, output_bytes

        eligible_outcomes: dict[int, tuple[dict[str, Any], dict[str, Any], int, int]] = {}
        try:
            if eligible_count <= 1 or (max_workers is not None and max_workers <= 1):
                for index in eligible_indices:
                    eligible_outcomes[index] = _propose_eligible(index, candidates[index], relations_by_index[index])
            else:
                with (CapacityExecutor(model_slots, thread_name_prefix="remediation-plan") if max_workers is None
                      else PublicationThreadPoolExecutor(max_workers=min(eligible_count, max_workers),
                                                         thread_name_prefix="remediation-plan")) as pool:
                    futures = {
                        index: pool.submit(_propose_eligible, index, candidates[index], relations_by_index[index])
                        for index in eligible_indices
                    }
                    pending = set(futures.values())
                    while pending:
                        done, pending = wait(pending, return_when=FIRST_EXCEPTION)
                        if any(fut.exception() is not None for fut in done):
                            for fut in pending:
                                fut.cancel()
                            break
                    for index in eligible_indices:
                        fut = futures[index]
                        if not fut.cancelled() and fut.exception() is not None:
                            fut.result()
                    for index in eligible_indices:
                        eligible_outcomes[index] = futures[index].result()
        finally:
            if owns_core and core is not None and callable(getattr(core, "close", None)):
                core.close()

        rows = []
        for index, finding in enumerate(candidates):
            if index in eligible_outcomes:
                row, receipt, duration_ms, output_bytes = eligible_outcomes[index]
                emit_model_event(unit.job.events, receipt)
            else:
                started = time.monotonic()
                identity = binding(finding)
                gap_ids: list[str] = []
                row = {"finding": identity, "status": "insufficient_evidence", "plan": None,
                       "reason": "", "gap_ids": gap_ids}
                if not configured.bounds.admits(index):
                    row.update(status="capped", reason="candidate_bound_reached")
                else:
                    row["reason"] = "confirmed_finding_has_no_resolving_evidence"
                gap_ids.append(f"remediation_planning:{finding['claim_id']}:{row['status']}")
                duration_ms = max(0, int((time.monotonic() - started) * 1000))
                output_bytes = 0
            rows.append(row)
            unit.job.events.write("REMEDIATION_PLANNING_CANDIDATE_COMPLETED", claim_id=finding["claim_id"],
                                  outcome=row["status"], gap_count=len(row["gap_ids"]),
                                  duration_ms=duration_ms, output_bytes=output_bytes)
        return {"artifact": write_json(unit, "outcomes.json", {"items": rows}, root=proposals_dir), "gaps": [],
                "terminal_status": "SUCCEEDED"}

    def assess(unit: UnitContext) -> Mapping[str, Any]:
        with _remediation_validation_scope(unit.job.run_root):
            return _assess_inner(unit)

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        configured = settings(unit)
        document = loaded(unit)
        review = document["review"]
        fresh = load_review(unit.job.run_root, repo(unit), configured.bounds)
        if fresh["inputs"]["review_handoff"] != review["inputs"]["review_handoff"]:
            raise IntegrityError("accepted review changed while remediation was planned")
        for reference in review["bindings"]:
            resolve_bound(unit.job.run_root, reference)
        rows = read_bound_json(unit.job.run_root, unit.output("assess.propose")["artifact"])["items"]
        if [row["finding"] for row in rows] != [binding(item) for item in document["candidates"]]:
            raise IntegrityError("planning outcomes do not exactly account for confirmed intake")
        schemas = SchemaSet(repo(unit) / SCHEMA_ROOT)
        for row in rows:
            if row["plan"] is not None:
                verify_plan(unit.job.run_root, row["plan"], review_handoff=review["inputs"]["review_handoff"],
                            finding=row["finding"], schemas=schemas)
        loaded_gaps = list(unit.output("load.verify_inputs").get("gaps") or ())
        gaps = sorted({*(gap for row in rows for gap in row["gap_ids"]), *loaded_gaps})
        summary = {"schema": REMEDIATION_PLANNING_SCHEMA, "run_id": review["run_id"],
                   "upstream": {"review_handoff": review["inputs"]["review_handoff"], "poc_handoff": None},
                   "items": rows, "gaps": gaps}
        schemas.validate("planning", summary)
        reference = write_json(unit, "remediation-planning.json", summary,
                               root=unit.job.output_dir(REMEDIATION_PLANNING_SUMMARY))
        unit.job.events.write("REMEDIATION_PLANNING_PUBLISHED", item_count=len(rows), gap_count=len(gaps),
                              outcome_counts={status: sum(row["status"] == status for row in rows) for status in STATUSES},
                              capped_count=sum(row["status"] == "capped" for row in rows),
                              output_bytes=(unit.job.run_root / reference["path"]).stat().st_size)
        return {"schema": REMEDIATION_PLANNING_HANDOFF_SCHEMA,
                "artifact": reference, "item_count": len(rows),
                "gaps": gaps, "terminal_status": "COMPLETED_WITH_GAPS" if gaps else
                ("SUCCEEDED" if rows else "SKIPPED_NA")}

    units = (Unit("load.verify_inputs", load), Unit("assess.propose", assess, ("load.verify_inputs",)),
             Unit("acceptance.publish_handoff", publish, ("load.verify_inputs", "assess.propose")))
    return Job(
        JOB_ID,
        "remediation_planning",
        UnitExecutor(units).execute,
        produces=PRODUCES,
        consumes=CONSUMES,
        schedule_after=("job_inference_security_review",),
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.ACCEPTED_EVIDENCE,
        input_validators=(_validate,),
        schema_identity=REMEDIATION_PLANNING_HANDOFF_SCHEMA,
        units=units,
        # job_remediation_validation needs the plans; without them it would stop the review itself.
        stop_on_fault=True,
    )
