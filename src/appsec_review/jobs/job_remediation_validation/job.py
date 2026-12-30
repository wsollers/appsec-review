"""Exact scratch application, independent semantic assessment, and selected pinned build comparison."""
from __future__ import annotations

from concurrent.futures import FIRST_EXCEPTION, wait
from contextlib import ExitStack, contextmanager
import hashlib
from pathlib import Path, PurePosixPath
import threading
import time
from typing import Any, Callable, Iterator, Mapping

from appsec_review.config.remediation import RemediationValidationSettings, exact
from appsec_review.container_runtime import BuildContainerExecutor, BuildProfile
from appsec_review.inference import Infer
from appsec_review.jobs.accepted_review import dedup_artifacts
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
    POC_GENERATION_SUMMARY,
    POC_REPRODUCERS,
    REMEDIATION_PLANNING_SUMMARY,
    REMEDIATION_PROPOSALS,
    REMEDIATION_VALIDATION_RECEIPTS,
    REMEDIATION_VALIDATION_SUMMARY,
    REVIEW_ACCEPTED_SCOPE,
    REVIEW_CELLS,
    SCORES_AND_FINDINGS,
)
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.accepted_review import accepted_handoff_binding
from appsec_review.jobs.bound_artifacts import read_bound_json, resolve_bound
from appsec_review.jobs.completion_contracts import (
    NONEXECUTION_POLICY, REMEDIATION_VALIDATION_HANDOFF_SCHEMA, REMEDIATION_VALIDATION_JOB,
    REMEDIATION_VALIDATION_SCHEMA, REMEDIATION_VALIDATION_SUMMARY_SCHEMA,
    RemediationValidationStatus as Status, nonexecution_assurance,
)
from appsec_review.jobs.engineering_contracts import POC_GENERATION_HANDOFF_SCHEMA, POC_GENERATION_SCHEMA
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_poc_generation.buildctx import AcceptedBuilds, CopyDoesNotFit
from appsec_review.jobs.job_poc_generation.copies import Lease, WorkspaceCopies
from appsec_review.jobs.job_poc_generation.poc_execution_gate import SANDBOX_REPRO_VALIDATION_SCHEMA
from appsec_review.jobs.job_poc_generation.sandbox import verify_patch_stops_repro
from appsec_review.jobs.job_poc_generation.source import WriterAnswer
from appsec_review.jobs.lost_jobs import lost_jobs
from appsec_review.jobs.job_remediation_planning.contracts import texts, text, verify_patch_scope, verify_plan
from appsec_review.jobs.job_remediation_planning.inputs import binding, confirmed_findings, evidence_relations, load_review
from appsec_review.jobs.job_remediation_planning.job import SCHEMA_ROOT, write_json
from appsec_review.jobs.job_remediation_planning.model import (
    deadline_gap_id, emit_model_event, guidance, run_model,
)
from appsec_review.jobs.job_remediation_planning.patches import (
    PatchError, apply_exact, parse_patch, patched_bytes, safe_file, unsafe_build_changes,
)
from appsec_review.review.models import IntegrityError
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.capacity import CapacityExecutor, model_slots
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import PublicationThreadPoolExecutor
from .compiler import compare_build
from .inputs import load_planning, reviewer_task
from .static_validator import validate_remediation_patch_set
from .workspace import WorkspaceLimit, admit_source_context, cleanup, file_sizes, manifest, materialize

POC_HARNESSES = POC_REPRODUCERS
JOB_ID = REMEDIATION_VALIDATION_JOB
PRODUCES = (
    REMEDIATION_VALIDATION_SUMMARY,
    REMEDIATION_VALIDATION_RECEIPTS,
)
CONSUMES = dedup_artifacts(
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
    POC_GENERATION_SUMMARY,
    POC_HARNESSES,
    REMEDIATION_PLANNING_SUMMARY,
    REMEDIATION_PROPOSALS,
)
TOPOLOGY = {"load": ("verify_inputs",), "assess": ("validate",), "acceptance": ("publish_handoff",)}
STATIC_SCHEMA_ROOT = Path("docs") / "schemas" / "remediation-validation"
POC_SCHEMA_ROOT = Path("docs") / "schemas" / "poc-generation"
ExecutorFactory = Callable[[UnitContext, BuildProfile], Any]


def _validate(context: Any, _result: Any) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY) or any(
            tuple(context.config.step(step).tasks) != tasks for step, tasks in TOPOLOGY.items()):
        raise ValueError("remediation validation topology does not match central configuration")
    RemediationValidationSettings.from_mapping(context.config.settings)


@contextmanager
def _lent(slot: threading.Semaphore) -> Iterator[None]:
    """Give a held local tool slot to another finding until the block ends."""
    slot.release()
    try:
        yield
    finally:
        slot.acquire()


def _check(status: str, reason: str, artifact: Mapping[str, str] | None = None) -> dict[str, Any]:
    return {"status": status, "reason": reason, "artifact": artifact}


def _initial_checks() -> dict[str, Any]:
    checks = {name: _check("not_performed", "not commissioned or prior checks did not permit this dimension")
              for name in ("patch_applicability", "policy", "semantic_review", "static_checks", "build",
                           "regression_compile")}
    checks["regression_compile"] = _check("not_performed", "safe regression specification is retained; "
                                         "no generated regression function was commissioned")
    checks["runtime_regression"] = _check(NONEXECUTION_POLICY, "generated tests and PoCs are never linked or run")
    return checks


def _load_accepted_poc_harnesses(
    unit: UnitContext,
    root: Path,
    repo_root: Path,
    review: Mapping[str, Any],
) -> dict[tuple[str, str, str], dict[str, Any]]:
    """Load verified PoC candidate harnesses via ``JobContext.inputs`` or accepted handoff."""
    if any(row["job"] == "job_poc_generation" for row in lost_jobs(root)):
        return {}
    poc_summary: Mapping[str, Any] | None = None
    if not unit.job.consumes or POC_GENERATION_SUMMARY in unit.job.consumes:
        summary_inputs = unit.job.inputs(POC_GENERATION_SUMMARY)
        if summary_inputs:
            if POC_HARNESSES in unit.job.consumes or not unit.job.consumes:
                unit.job.inputs(POC_HARNESSES)
            loaded_doc = summary_inputs[0].read_json()
            if isinstance(loaded_doc, Mapping):
                poc_summary = loaded_doc
    if poc_summary is None:
        try:
            bound = accepted_handoff_binding(root, "job_poc_generation", lookup=accepted_handoff)
        except ValueError as exc:
            raise IntegrityError(f"accepted PoC handoff cannot be verified: {exc}") from exc
        if bound is not None:
            accepted, _ref = bound
            pub = (accepted.handoff.get("outputs") or {}).get("publish.publish_handoff")
            if (accepted.handoff.get("job_id") != "job_poc_generation"
                    or not isinstance(pub, Mapping)
                    or pub.get("schema") != POC_GENERATION_HANDOFF_SCHEMA):
                raise IntegrityError("accepted PoC handoff schema is unsupported")
            poc_summary = read_bound_json(root, pub["artifact"])
    if poc_summary is None:
        return {}
    poc_schemas = SchemaSet(repo_root / POC_SCHEMA_ROOT)
    errors = poc_schemas.errors("poc-generation", poc_summary)
    if errors or poc_summary.get("schema") != POC_GENERATION_SCHEMA:
        raise IntegrityError("accepted PoC summary failed schema verification")
    if (poc_summary.get("run_id") != root.name
            or (poc_summary.get("upstream") or {}).get("review_handoff") != review["inputs"]["review_handoff"]):
        raise IntegrityError("accepted PoC summary belongs to another run or review")

    harnesses: dict[tuple[str, str, str], dict[str, Any]] = {}
    for row in poc_summary.get("candidates", ()):
        if not isinstance(row, Mapping):
            continue
        if row.get("status") not in {"compile_verified", "artifact_generated"}:
            continue
        files = row.get("files")
        functions = row.get("functions")
        fpkg = row.get("finding_package")
        if not isinstance(files, Mapping) or not isinstance(functions, Mapping) or not isinstance(fpkg, Mapping):
            continue
        source_path = resolve_bound(root, files["source"])
        resolve_bound(root, files["compile"])
        resolve_bound(root, files["provenance"])
        source_text = source_path.read_text(encoding="utf-8")
        compile_doc = read_bound_json(root, files["compile"])
        pre_patch_receipt: Mapping[str, Any] | None = None
        raw_sbx = compile_doc.get("sandbox_execution")
        if isinstance(raw_sbx, Mapping):
            sbx_ref = raw_sbx.get("receipt")
            if isinstance(sbx_ref, Mapping) and {"path", "sha256"} <= set(sbx_ref):
                pre_patch_receipt = read_bound_json(root, sbx_ref)
            else:
                pre_patch_receipt = raw_sbx
        answer = WriterAnswer(
            test_name=str(functions["test_function"]),
            test_source="",
            includes=(),
            control_name=str(functions["negative_control"]),
            control_source="",
            setup=(),
            expected_observation=str(functions.get("expected_observation") or ""),
            breakpoints=(),
            notes="",
        )
        key = (
            str(row["claim_id"]),
            str(fpkg["finding_package_id"]),
            str(fpkg["sha256"]),
        )
        harnesses[key] = {
            "source_ref": dict(files["source"]),
            "source_text": source_text,
            "answer": answer,
            "pre_patch_receipt": pre_patch_receipt,
            "synthesized_header": compile_doc.get("synthesized_header"),
        }
    return harnesses


def semantic_answer(value: Any, settings: RemediationValidationSettings, evidence_ids: set[str]) -> Mapping[str, Any]:
    from dataclasses import replace as _replace
    body = exact(value, {"decision", "reason", "evidence_ids", "residual_concerns"}, "semantic assessment")
    if body["decision"] not in {"supported", "contradicted", "unresolved"}:
        raise ValueError("semantic assessment decision must be supported, contradicted or unresolved")
    text(body["reason"], settings.bounds, "semantic reason")
    id_bounds = _replace(settings.bounds, max_list_items=settings.bounds.max_id_items)
    cited = texts(body["evidence_ids"], id_bounds, "semantic evidence", nonempty=True)
    if not set(cited) <= evidence_ids:
        raise ValueError("semantic assessment cites evidence outside the accepted finding")
    texts(body["residual_concerns"], settings.bounds, "semantic residual concerns")
    return body


def build_job(*, infer: Infer | None = None, executor_factory: ExecutorFactory | None = None,
              builds_factory: Callable[[Path], AcceptedBuilds] | None = None,
              repository_root: Path | None = None, max_workers: int | None = None) -> Job:
    """``max_workers`` fixes the number of findings checked at once; None follows the shared dispatcher.

    Either way ``steps.assess.workers`` bounds the findings that copy, patch, compile or run something.
    """
    if max_workers is not None and (isinstance(max_workers, bool) or not isinstance(max_workers, int)):
        raise ValueError("max_workers must be an integer")

    def repo(unit: UnitContext) -> Path:
        return Path(repository_root or unit.job.repository_root)

    def settings(unit: UnitContext) -> RemediationValidationSettings:
        return RemediationValidationSettings.from_mapping(unit.job.config.settings)

    def loaded(unit: UnitContext) -> Mapping[str, Any]:
        return read_bound_json(unit.job.run_root, unit.output("load.verify_inputs")["artifact"])

    def load(unit: UnitContext) -> Mapping[str, Any]:
        configured = settings(unit)
        review = load_review(unit.job.run_root, repo(unit), configured.bounds)
        reference, planning = load_planning(unit.job.run_root, review, SchemaSet(repo(unit) / SCHEMA_ROOT))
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
        unit.job.events.write("REMEDIATION_VALIDATION_INPUTS_VERIFIED", confirmed_count=len(planning["items"]),
                              admitted_count=configured.bounds.admitted(len(planning["items"])),
                              omitted_count=len(planning["items"])
                              - configured.bounds.admitted(len(planning["items"])),
                              proposal_count=sum(row["status"] == "proposal_generated" for row in planning["items"]))
        return {"artifact": write_json(unit, "inputs.json", {"review": review, "planning": planning,
                                                           "planning_handoff": reference}),
                "item_count": len(planning["items"]), "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    def validate_one(unit: UnitContext, index: int, item: Mapping[str, Any], document: Mapping[str, Any],
                     builds: AcceptedBuilds, configured: RemediationValidationSettings,
                     receipts_dir: Path, *, remediation_schemas: SchemaSet,
                     confirmed_list: list[Mapping[str, Any]],
                     resolve_static_schemas: Callable[[], SchemaSet],
                     resolve_reviewer_guidance: Callable[[], tuple[str, str]],
                     poc_harnesses: Mapping[tuple[str, str, str], Mapping[str, Any]],
                     deferred_events: list[tuple[str, Any]],
                     tool_slot: threading.Semaphore, workspaces: WorkspaceCopies) -> dict[str, Any]:
        root, review = unit.job.run_root, document["review"]
        row = {"finding": item["finding"], "status": Status.MANUAL_VALIDATION_REQUIRED.value,
               "validation": None, "reason": "validation_candidate_bound_reached", "gap_ids": []}
        if not configured.bounds.admits(index):
            row["gap_ids"] = [f"remediation_validation:{item['finding']['claim_id']}:candidate_bound_reached"]
            return row
        if item["plan"] is None:
            cause = item["reason"] if item["reason"] == "served_model_mismatch" else item["status"]
            row.update(reason=f"no_patch_proposal:{cause}",
                       gap_ids=[f"remediation_validation:{item['finding']['claim_id']}:proposal_unavailable"])
            return row
        plan = verify_plan(root, item["plan"], review_handoff=review["inputs"]["review_handoff"],
                           finding=item["finding"], schemas=remediation_schemas)
        finding = next(value for value in confirmed_list if binding(value) == item["finding"])
        if plan["adjudication_id"] != finding["adjudication_id"]:
            raise IntegrityError("remediation plan adjudication differs from accepted finding")
        checks = _initial_checks()
        result = {"schema": REMEDIATION_VALIDATION_SCHEMA, "run_id": root.name,
                  "upstream": {"review_handoff": review["inputs"]["review_handoff"],
                               "planning_handoff": document["planning_handoff"], "poc_handoff": None},
                  "finding": item["finding"], "adjudication_id": finding["adjudication_id"],
                  "plan": item["plan"], "patch": plan["patch"], "status": Status.MANUAL_VALIDATION_REQUIRED.value,
                  "reason": "proposal_requires_manual_design", "checks": checks,
                  "assurance": nonexecution_assurance(), "settings_sha256": configured.settings_sha256(),
                  "cleanup": None, "gaps": list(plan["gaps"])}
        scratch = unit.unit_root / str(index) / "scratch"
        with ExitStack() as disk:  # gives the room for the copies back after they are removed
            try:
                if plan["patch"] is not None:
                    _validate_patch(unit, index, plan, finding, review, builds, configured, scratch, checks, result,
                                    receipts_dir, resolve_static_schemas=resolve_static_schemas,
                                    resolve_reviewer_guidance=resolve_reviewer_guidance,
                                    poc_harnesses=poc_harnesses,
                                    deferred_events=deferred_events, tool_slot=tool_slot, disk=disk,
                                    workspaces=workspaces)
            except PatchError as exc:
                result.update(status=Status.REJECTED.value, reason=f"patch_rejected:{str(exc)[:180]}")
                checks["patch_applicability"] = _check("failed", result["reason"])
            except WorkspaceLimit as exc:
                result.update(status=Status.MANUAL_VALIDATION_REQUIRED.value, reason=str(exc))
            finally:
                receipt = cleanup(scratch, root)
                result["cleanup"] = write_json(unit, f"{index}/cleanup.json", receipt, root=receipts_dir)
                if not receipt["removed"]:
                    raise IntegrityError(f"remediation scratch cleanup failed: {receipt['error']}")
        clean_static_checked = (
            result["status"] == Status.STATIC_CHECKED.value
            and result["reason"] != "build_unavailable_static_checks_only"
        )
        if (
            result["status"] != Status.BUILD_CHECKED.value
            and not clean_static_checked
            and result["reason"] != "served_model_mismatch"
        ):
            result["gaps"].append(f"remediation_validation:{finding['claim_id']}:{result['status']}")
        remediation_schemas.validate("validation", result)
        reference = write_json(unit, f"{index}/validation.json", result, root=receipts_dir)
        row.update(status=result["status"], reason=result["reason"], validation=reference, gap_ids=result["gaps"])
        return row

    def _validate_patch(unit: UnitContext, index: int, plan: Mapping[str, Any], finding: Mapping[str, Any],
                        review: Mapping[str, Any], builds: AcceptedBuilds, configured: RemediationValidationSettings,
                        scratch: Path, checks: dict[str, Any], result: dict[str, Any],
                        receipts_dir: Path, *, resolve_static_schemas: Callable[[], SchemaSet],
                        resolve_reviewer_guidance: Callable[[], tuple[str, str]],
                        poc_harnesses: Mapping[tuple[str, str, str], Mapping[str, Any]],
                        deferred_events: list[tuple[str, Any]],
                        tool_slot: threading.Semaphore, disk: ExitStack, workspaces: WorkspaceCopies) -> None:
        root = unit.job.run_root
        patch = parse_patch(read_bound_json(root, plan["patch"]), configured.bounds)
        context = read_bound_json(root, plan["provenance"]["source_context"])
        relations = evidence_relations(root, review, finding)
        if (context.get("finding") != result["finding"] or context.get("relations") != relations
                or context.get("adjudication_id") != finding["adjudication_id"]):
            raise IntegrityError("proposal source context disagrees with accepted evidence")
        from dataclasses import replace as _replace
        validation_bounds = _replace(
            configured.bounds,
            min_requests_per_turn=configured.min_requests_per_turn,
            max_requests_per_turn=configured.max_requests_per_turn,
            max_window_lines=configured.max_window_lines,
            max_source_files=configured.max_source_files,
        )
        source_builds = admit_source_context(context["files"], builds, validation_bounds, run_root=root)
        source_files = {item["path"]: item for item in context["files"]}
        if not source_files:
            result["reason"] = "run_owned_source_unavailable"
            return
        verify_patch_scope(patch, source_files, builds, validation_bounds)
        unsafe = unsafe_build_changes(patch)
        if unsafe:
            checks["policy"] = _check("unsafe", "build configuration or tool-loading mutation requires manual validation")
            result.update(status=Status.MANUAL_VALIDATION_REQUIRED.value,
                          reason="unsafe_build_configuration_mutation")
            return
        # Select the affected compile context, not an unmodified supporting translation unit.
        first_path = patch.paths[0]
        build = source_builds.get(first_path)
        if build is None:
            build = next(value for name, value in source_builds.items()
                         if PurePosixPath(name).parent == PurePosixPath(first_path).parent)
        build_identity = {key: value for key, value in build.identity().items()
                          if key not in {"command_sha256", "source"}}
        if any({key: value for key, value in build_unit.identity().items()
                if key not in {"command_sha256", "source"}} != build_identity
               for build_unit in source_builds.values()):
            result["reason"] = "multi_build_proposal_requires_manual_validation"
            return
        checks["policy"] = _check("passed", "bounded source edits; no executable build/tool configuration changes")
        patched = patched_bytes(patch, build.workspace, build.workspace_manifest, configured.bounds)
        checks["patch_applicability"] = _check("passed", "exact baseline hashes, absence proofs and byte edits match")
        new_conflicts = []
        file_entries = []
        for name in patch.paths:
            data = patched[name]
            old = (safe_file(build.workspace, name).read_bytes()
                   if name in build.workspace_manifest else b"")
            if b"\x00" in data or any(data.count(marker) > old.count(marker) for marker in (
                    b"<<<<<<<", b"=======", b">>>>>>>")):
                new_conflicts.append(name)
            file_entries.append({
                "path": name,
                "before_text": old.decode("utf-8", "replace"),
                "after_text": data.decode("utf-8", "replace"),
            })
        static_patch_res = validate_remediation_patch_set(file_entries)
        static_failed = bool(new_conflicts) or not static_patch_res.ok
        static_record = static_patch_res.record()
        resolve_static_schemas().validate("static-patch-validation", static_record)
        static_ref = write_json(unit, f"{index}/static-checks.json", {
            "checks": [
                "utf8_source",
                "no_nul_bytes",
                "no_new_merge_markers",
                "exact_declared_edit_set",
                "lexical_structure",
                "python_ast_when_applicable",
                "function_name_retention",
                "guard_text_patterns",
            ],
            "baseline": "accepted_utf8_source",
            "patched": "failed" if static_failed else "passed",
            "diagnostics": new_conflicts,
            "static_patch_validation": static_record,
        }, root=receipts_dir)
        checks["static_checks"] = _check("failed" if static_failed else "passed",
                                         "bounded lexical checks, Python-only AST parsing, function-name and guard patterns; no semantic proof",
                                         static_ref)
        if static_failed:
            result.update(status=Status.REJECTED.value, reason="static_patch_policy_failed")
            return
        role_text, guidance_sha = resolve_reviewer_guidance()
        from appsec_review.inference import infer as default_infer

        def _retrieve_source(request: Mapping[str, Any]) -> dict[str, Any]:
            if set(request) != {"path", "start_line", "end_line"}:
                raise ValueError("retrieve requires exactly path, start_line and end_line")
            name, start, end = request["path"], request["start_line"], request["end_line"]
            if (not isinstance(name, str) or name not in source_files or type(start) is not int
                    or type(end) is not int or start < 1 or end < start
                    or end - start >= configured.max_window_lines):
                raise ValueError(
                    f"retrieve must name an admitted source file and at most {configured.max_window_lines} lines")
            row = source_files[name]
            return {"path": name, "sha256": row["sha256"], "start_line": start,
                    "lines": row["text"].splitlines()[start - 1:end]}

        task = reviewer_task(finding, plan, relations, context, patch.document, validation_bounds)
        if len(relations) > len(task["accepted_evidence"]) and "evidence_relation_bound_reached" not in result["gaps"]:
            result["gaps"].append("evidence_relation_bound_reached")
        evidence_ids = {row["relation_id"] for row in task["accepted_evidence"]}
        rem_attempts = (
            unit.job.config.settings.get("response_remediation_attempts")
            if isinstance(unit.job.config.settings, Mapping)
            else None
        )
        with _lent(tool_slot):
            answer, receipt = run_model(
                infer=infer or default_infer, profile=configured.reviewer, role="remediation_reviewer",
                cell_id=f"remediation-reviewer:{finding['claim_id']}", guidance_text=role_text,
                guidance_sha256=guidance_sha, task=task,
                retrieve=_retrieve_source if configured.reviewer.max_queries > 0 else None,
                bounds=validation_bounds, unit=unit,
                response_remediation_attempts=rem_attempts,
                validate=lambda value, ids=evidence_ids: semantic_answer(value, configured, ids))
        deadline_gap = deadline_gap_id("remediation_validation", finding["claim_id"], receipt)
        semantic_ref = write_json(unit, f"{index}/semantic-review.json",
                                  {"receipt": receipt, "assessment": answer,
                                   "basis": None if "gap_id" in receipt or deadline_gap else "analyst_assessed"},
                                  root=receipts_dir)
        deferred_events.append(("model", receipt))
        if answer is None:
            if "gap_id" in receipt:
                result["gaps"].append(receipt["gap_id"])
                checks["semantic_review"] = _check("unavailable", receipt["reason"], semantic_ref)
                result.update(status=Status.INCONCLUSIVE.value, reason=receipt["reason"])
            else:
                if deadline_gap:
                    result["gaps"].append(deadline_gap)
                checks["semantic_review"] = _check("analyst_unresolved", receipt["reason"], semantic_ref)
                result.update(status=Status.INCONCLUSIVE.value, reason="independent_semantic_review_unavailable")
            return
        checks["semantic_review"] = _check(f"analyst_{answer['decision']}", answer["reason"], semantic_ref)
        if answer["decision"] != "supported":
            result.update(status=Status.REJECTED.value if answer["decision"] == "contradicted" else
                          Status.INCONCLUSIVE.value, reason=f"analyst_assessed_{answer['decision']}")
            return
        result.update(status=Status.STATIC_CHECKED.value, reason="selected_static_checks_only")
        if not hasattr(build, "command"):
            checks["build"] = _check("not_performed", "non-native language verified via static AST/lexical and semantic checks")
            return
        if "native_syntax" not in configured.adapters:
            checks["build"] = _check("not_performed", "native_syntax adapter is not commissioned")
            return
        if set(patch.paths) != {build.command.source} or build.command.basis != "exact":
            checks["build"] = _check("unsafe", "the accepted exact translation unit does not cover every changed file")
            result.update(status=Status.MANUAL_VALIDATION_REQUIRED.value,
                          reason="patch_scope_not_covered_by_native_adapter")
            return
        try:
            profile = BuildProfile("native", build.image_tag, build.image_id, build.image_user,
                                   derived_from_image_id=build.image_derived_from)
        except ValueError:
            checks["build"] = _check("unsafe", "accepted build facts do not commission a pinned native profile")
            result.update(status=Status.MANUAL_VALIDATION_REQUIRED.value,
                          reason="accepted_build_profile_uncommissioned")
            return
        executor = (executor_factory(unit, profile) if executor_factory else BuildContainerExecutor(
            profile, timeout_seconds=configured.command_timeout_seconds, output_bytes=configured.output_bytes,
            network="none", execution_evidence_root=receipts_dir / str(index) / "compiler-execution",
            expected_exit_codes=frozenset({0, 1})))
        if isinstance(executor, BuildContainerExecutor) and executor.execution_evidence_root is None:
            executor.execution_evidence_root = receipts_dir / str(index) / "compiler-execution"
        poc_entry = poc_harnesses.get((
            str(result["finding"]["claim_id"]),
            str(result["finding"]["finding_package_id"]),
            str(result["finding"]["sha256"]),
        ))
        sandbox_copies = 0
        if configured.execute_in_sandbox and poc_entry is not None:
            sandbox_copies = 1 if "crash_reproduced" in (poc_entry["pre_patch_receipt"] or {}) else 2

        baseline_copy, patched_copy = scratch / "baseline", scratch / "patched"

        def lease(sandbox_copies: int) -> Lease:
            return disk.enter_context(workspaces.lease(
                finding["claim_id"], tree, scratch, (baseline_copy, patched_copy), user=build.image_user,
                extra=sandbox_copies))

        # The copies are as large as the target's workspace: they exist only while this finding holds a slot, and
        # room for all of them is taken at once, so that no two findings wait for each other's second copy.
        sandbox_refused = None
        # What the two copies must hold: the accepted files, and those files with the patch. The checks after the
        # compiler and after the PoC compare with this, not with hashes measured in the copies.
        accepted = dict(build.workspace_manifest)
        edited = {name: hashlib.sha256(patched[name]).hexdigest() for name in patch.paths}
        try:
            tree = builds.tree(build)
            try:
                copies = lease(sandbox_copies)
            except CopyDoesNotFit as exc:
                if not sandbox_copies:
                    raise
                sandbox_refused = str(exc)
                copies = lease(0)
            copies.fill(lambda: materialize(build, baseline_copy, configured.bounds, run_root=root, tree=tree,
                                            also=(patched_copy,)), {patched_copy: patch.paths})
            apply_exact(patch, scratch / "patched", build.workspace_manifest, configured.bounds)
            # Every other file was written from bytes that matched the accepted hash, or, in copies an earlier
            # finding gave back, had that hash after its compiler was gone and has not been touched since.
            undeclared = (
                file_sizes(scratch / "baseline", configured.bounds) != tree.sizes
                or file_sizes(scratch / "patched", configured.bounds)
                != {**tree.sizes, **{name: len(patched[name]) for name in patch.paths}}
                or any(file_sha256(scratch / "patched" / name) != digest for name, digest in edited.items())
                or any(file_sha256(scratch / "baseline" / name) != accepted[name]
                       for name in patch.paths if name in accepted))
        except (CopyDoesNotFit, WorkspaceLimit, OSError) as exc:
            # The disk can also be filled by something other than a copy while the files are written.
            checks["build"] = _check("unavailable", str(exc) if not isinstance(exc, OSError) else (
                f"the build workspace could not be copied: {type(exc).__name__}: {exc.strerror or exc}"))
            result.update(reason="build_unavailable_static_checks_only")
            return
        if undeclared:
            raise IntegrityError("scratch patch produced undeclared edits")
        adapter_started = time.monotonic()
        build_result = compare_build(build, scratch / "baseline", scratch / "patched", executor,
                                     output_bytes=configured.output_bytes, run_root=root)
        build_ref = write_json(unit, f"{index}/build-comparison.json", build_result, root=receipts_dir)
        streams = [build_result[name] for name in ("baseline", "patched") if build_result[name] is not None]
        deferred_events.append(("adapter", {
            "claim_id": finding["claim_id"],
            "adapter": "native_syntax",
            "outcome": build_result["status"],
            "duration_ms": max(0, int((time.monotonic() - adapter_started) * 1000)),
            "timeout_count": sum(row["timed_out"] for row in streams),
            "failure_count": sum(row["exit_code"] != 0 for row in streams),
            "baseline_attempted": build_result["baseline"] is not None,
            "patched_attempted": build_result["patched"] is not None,
            "output_bytes": (root / build_ref["path"]).stat().st_size,
        }))
        checks["build"] = _check(build_result["status"], build_result["reason"], build_ref)
        if (manifest(scratch / "baseline", configured.bounds) != accepted
                or manifest(scratch / "patched", configured.bounds) != {**accepted, **edited}):
            raise IntegrityError("commissioned compiler changed its read-only source workspace")
        status = build_result["status"]
        # A compiler that did not end by itself leaves copies that are deleted, although they passed.
        reusable = status != "unavailable" and not any(row["timed_out"] for row in streams)
        sandboxed = (status == "passed" and configured.execute_in_sandbox and poc_entry is not None
                     and sandbox_refused is None)
        if reusable and not sandboxed:
            copies.give_back(compared=True)
        if status == "passed":
            result.update(status=Status.BUILD_CHECKED.value,
                          reason="identical pinned native syntax checks passed before and after; no runtime proof")
        elif status == "baseline_failed":
            result.update(status=Status.INCONCLUSIVE.value, reason="baseline_build_failed")
            return
        elif status == "patched_failed":
            result.update(status=Status.REJECTED.value, reason="patched_build_failed")
            return
        elif status == "unsafe":
            result.update(status=Status.MANUAL_VALIDATION_REQUIRED.value, reason="accepted_build_replay_unsafe")
            return
        else:
            result.update(status=Status.STATIC_CHECKED.value, reason="build_unavailable_static_checks_only")
            return

        if not configured.execute_in_sandbox:
            return

        if poc_entry is None or sandbox_refused is not None:
            unavailable_doc = {
                "schema": SANDBOX_REPRO_VALIDATION_SCHEMA,
                "run_id": root.name,
                "finding": dict(result["finding"]),
                "poc_source": None,
                "status": "unavailable",
                "reason": "no_accepted_poc_harness_for_finding" if poc_entry is None else sandbox_refused,
                "patch_stops_repro": False,
                "pre_patch_crash_reproduced": False,
                "pre_patch_basis": None,
                "pre_patch": None,
                "post_patch": None,
            }
            repro_ref = write_json(unit, f"{index}/sandbox-repro-validation.json", unavailable_doc, root=receipts_dir)
            checks["regression_compile"] = _check(
                "unavailable",
                "no accepted PoC harness available for sandbox post-patch re-verification"
                if poc_entry is None else sandbox_refused,
                repro_ref,
            )
            checks["runtime_regression"] = _check(
                NONEXECUTION_POLICY,
                "isolated sandbox PoC re-verification skipped: "
                + ("no accepted PoC harness for finding" if poc_entry is None else "not enough free disk space"),
                repro_ref,
            )
            return

        sandbox_executor = (
            executor_factory(unit, profile)
            if executor_factory
            else BuildContainerExecutor(
                profile,
                timeout_seconds=configured.sandbox_timeout_seconds,
                output_bytes=configured.output_bytes,
                network="none",
                execution_evidence_root=receipts_dir / str(index) / "sandbox-execution",
            )
        )
        repro_started = time.monotonic()
        repro_doc = verify_patch_stops_repro(
            run_root=root,
            finding=result["finding"],
            poc_source_ref=poc_entry["source_ref"],
            poc_source_text=poc_entry["source_text"],
            answer=poc_entry["answer"],
            build=build,
            baseline_tree=scratch / "baseline",
            patched_tree=scratch / "patched",
            sandbox_work_root=scratch / "sandbox_work",
            evidence_root=receipts_dir / str(index) / "sandbox-execution",
            executor=sandbox_executor,
            timeout_seconds=configured.sandbox_timeout_seconds,
            output_bytes=configured.output_bytes,
            pre_patch_receipt=poc_entry["pre_patch_receipt"],
            synthesized_header=poc_entry["synthesized_header"],
            execute_in_sandbox=configured.execute_in_sandbox,
        )
        if (manifest(scratch / "baseline", configured.bounds) != accepted
                or manifest(scratch / "patched", configured.bounds) != {**accepted, **edited}):
            raise IntegrityError("sandbox PoC verification contaminated read-only source workspace")
        if reusable:
            copies.give_back(compared=True)
        repro_ref = write_json(unit, f"{index}/sandbox-repro-validation.json", repro_doc, root=receipts_dir)
        deferred_events.append(("adapter", {
            "claim_id": finding["claim_id"],
            "adapter": "sandbox_poc_repro",
            "outcome": repro_doc["status"],
            "patch_stops_repro": repro_doc["patch_stops_repro"],
            "duration_ms": max(0, int((time.monotonic() - repro_started) * 1000)),
            "output_bytes": (root / repro_ref["path"]).stat().st_size,
        }))
        checks["runtime_regression"] = _check(
            NONEXECUTION_POLICY,
            f"isolated sandbox PoC re-verification recorded (patch_stops_repro={repro_doc['patch_stops_repro']})",
            repro_ref,
        )
        if repro_doc["patch_stops_repro"]:
            checks["regression_compile"] = _check("passed", repro_doc["reason"], repro_ref)
            result.update(
                status=Status.BUILD_CHECKED.value,
                reason="pinned native syntax and isolated sandbox PoC re-verification passed; patch_stops_repro=true",
            )
        elif repro_doc["status"] in {"repro_persists", "negative_control_failed"}:
            checks["regression_compile"] = _check("failed", repro_doc["reason"], repro_ref)
            result.update(status=Status.REJECTED.value, reason=f"sandbox_{repro_doc['status']}")
        else:
            checks["regression_compile"] = _check("unavailable", repro_doc["reason"], repro_ref)

    def assess(unit: UnitContext) -> Mapping[str, Any]:
        configured, document = settings(unit), loaded(unit)
        root, review = unit.job.run_root, document["review"]
        items = list(document["planning"]["items"])
        builds = (builds_factory or AcceptedBuilds)(root)
        receipts_dir = unit.job.output_dir(REMEDIATION_VALIDATION_RECEIPTS)

        actionable_indices = [
            index for index, item in enumerate(items)
            if configured.bounds.admits(index) and item["plan"] is not None
        ]
        proposal_indices = [
            index for index in actionable_indices
            if items[index].get("status") == "proposal_generated"
        ]

        remediation_schemas: SchemaSet | None = None
        confirmed_list: list[Mapping[str, Any]] = []
        static_schemas: SchemaSet | None = None
        reviewer_guidance: tuple[str, str] | None = None
        poc_harnesses: Mapping[tuple[str, str, str], Mapping[str, Any]] = {}
        shared_lock = threading.Lock()
        tool_slot = threading.BoundedSemaphore(max(1, int(unit.job.config.step("assess").workers)))

        if actionable_indices:
            remediation_schemas = SchemaSet(repo(unit) / SCHEMA_ROOT)
            confirmed_list = confirmed_findings(root, review)
            if configured.execute_in_sandbox:
                poc_harnesses = _load_accepted_poc_harnesses(unit, root, repo(unit), review)
        if proposal_indices:
            static_schemas = SchemaSet(repo(unit) / STATIC_SCHEMA_ROOT)
            reviewer_guidance = guidance(repo(unit), root, "remediation_reviewer",
                                         job_id=unit.job.config.job_id)

        def _resolve_static_schemas() -> SchemaSet:
            nonlocal static_schemas
            if static_schemas is None:
                with shared_lock:
                    if static_schemas is None:
                        static_schemas = SchemaSet(repo(unit) / STATIC_SCHEMA_ROOT)
            return static_schemas

        def _resolve_reviewer_guidance() -> tuple[str, str]:
            nonlocal reviewer_guidance
            if reviewer_guidance is None:
                with shared_lock:
                    if reviewer_guidance is None:
                        reviewer_guidance = guidance(repo(unit), root, "remediation_reviewer",
                                                     job_id=unit.job.config.job_id)
            return reviewer_guidance

        def _run_actionable(
            index: int,
            item: Mapping[str, Any],
        ) -> tuple[dict[str, Any], list[tuple[str, Any]], int, int]:
            assert remediation_schemas is not None
            deferred_events: list[tuple[str, Any]] = []
            with tool_slot:
                started = time.monotonic()
                row = validate_one(
                    unit, index, item, document, builds, configured, receipts_dir,
                    remediation_schemas=remediation_schemas,
                    confirmed_list=confirmed_list,
                    resolve_static_schemas=_resolve_static_schemas,
                    resolve_reviewer_guidance=_resolve_reviewer_guidance,
                    poc_harnesses=poc_harnesses,
                    deferred_events=deferred_events,
                    tool_slot=tool_slot,
                    workspaces=workspaces,
                )
            cand_dir = receipts_dir / str(index)
            output_bytes = (sum(path.stat().st_size for path in cand_dir.rglob("*") if path.is_file())
                            if cand_dir.is_dir() else 0)
            duration_ms = max(0, int((time.monotonic() - started) * 1000))
            return row, deferred_events, duration_ms, output_bytes

        proposal_count = len(proposal_indices)
        actionable_outcomes: dict[int, tuple[dict[str, Any], list[tuple[str, Any]], int, int]] = {}
        with WorkspaceCopies.of(unit) as workspaces:
            if proposal_count <= 1 or (max_workers is not None and max_workers <= 1):
                for index in actionable_indices:
                    actionable_outcomes[index] = _run_actionable(index, items[index])
            else:
                with (CapacityExecutor(model_slots, thread_name_prefix="remediation-validate") if max_workers is None
                      else PublicationThreadPoolExecutor(max_workers=min(proposal_count, max_workers),
                                                         thread_name_prefix="remediation-validate")) as pool:
                    futures = {
                        index: pool.submit(_run_actionable, index, items[index])
                        for index in actionable_indices
                    }
                    pending = set(futures.values())
                    while pending:
                        done, pending = wait(pending, return_when=FIRST_EXCEPTION)
                        if any(fut.exception() is not None for fut in done):
                            for fut in pending:
                                fut.cancel()
                            break
                    for index in actionable_indices:
                        fut = futures[index]
                        if not fut.cancelled() and fut.exception() is not None:
                            fut.result()
                    for index in actionable_indices:
                        actionable_outcomes[index] = futures[index].result()

        rows = []
        for index, item in enumerate(items):
            if index in actionable_outcomes:
                row, deferred_events, duration_ms, output_bytes = actionable_outcomes[index]
                for kind, payload in deferred_events:
                    if kind == "model":
                        emit_model_event(unit.job.events, payload)
                    elif kind == "adapter":
                        unit.job.events.write("REMEDIATION_VALIDATION_ADAPTER_COMPLETED", **payload)
            else:
                started = time.monotonic()
                row = {"finding": item["finding"], "status": Status.MANUAL_VALIDATION_REQUIRED.value,
                       "validation": None, "reason": "validation_candidate_bound_reached", "gap_ids": []}
                if not configured.bounds.admits(index):
                    row["gap_ids"] = [
                        f"remediation_validation:{item['finding']['claim_id']}:candidate_bound_reached"
                    ]
                else:
                    cause = item["reason"] if item["reason"] == "served_model_mismatch" else item["status"]
                    row.update(
                        reason=f"no_patch_proposal:{cause}",
                        gap_ids=[f"remediation_validation:{item['finding']['claim_id']}:proposal_unavailable"],
                    )
                duration_ms = max(0, int((time.monotonic() - started) * 1000))
                output_bytes = 0
            rows.append(row)
            unit.job.events.write("REMEDIATION_VALIDATION_CANDIDATE_COMPLETED",
                                  claim_id=item["finding"]["claim_id"], outcome=row["status"],
                                  gap_count=len(row["gap_ids"]),
                                  duration_ms=duration_ms,
                                  output_bytes=output_bytes)
        return {"artifact": write_json(unit, "outcomes.json", {"items": rows}, root=receipts_dir), "gaps": [],
                "terminal_status": "SUCCEEDED"}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        configured, document = settings(unit), loaded(unit)
        root = unit.job.run_root
        fresh = load_review(root, repo(unit), configured.bounds)
        reference, _planning = load_planning(root, fresh, SchemaSet(repo(unit) / SCHEMA_ROOT))
        if (fresh["inputs"]["review_handoff"] != document["review"]["inputs"]["review_handoff"]
                or reference != document["planning_handoff"]):
            raise IntegrityError("accepted remediation inputs changed during validation")
        for reference in document["review"]["bindings"]:
            resolve_bound(root, reference)
        rows = read_bound_json(root, unit.output("assess.validate")["artifact"])["items"]
        if [row["finding"] for row in rows] != [row["finding"] for row in document["planning"]["items"]]:
            raise IntegrityError("validation outcomes do not exactly account for planning candidates")
        schemas = SchemaSet(repo(unit) / SCHEMA_ROOT)
        for row in rows:
            if row["validation"] is not None:
                record = read_bound_json(root, row["validation"])
                schemas.validate("validation", record)
                for check in record["checks"].values():
                    if check["artifact"] is not None:
                        resolve_bound(root, check["artifact"])
                resolve_bound(root, record["cleanup"])
        loaded_gaps = list(unit.output("load.verify_inputs").get("gaps") or ())
        gaps = sorted({*(gap for row in rows for gap in row["gap_ids"]), *loaded_gaps})
        summary = {"schema": REMEDIATION_VALIDATION_SUMMARY_SCHEMA, "run_id": root.name,
                   "upstream": {"review_handoff": fresh["inputs"]["review_handoff"],
                                "planning_handoff": document["planning_handoff"], "poc_handoff": None},
                   "items": rows, "gaps": gaps}
        schemas.validate("validations", summary)
        reference = write_json(unit, "remediation-validations.json", summary,
                               root=unit.job.output_dir(REMEDIATION_VALIDATION_SUMMARY))
        tier_counts: dict[str, int] = {}
        ast_by_lang: dict[str, int] = {}
        guard_pattern_count = 0
        function_names_preserved_count = 0
        for row in rows:
            if row["validation"] is None:
                continue
            val_rec = read_bound_json(root, row["validation"])
            sc_art = val_rec["checks"].get("static_checks", {}).get("artifact")
            if sc_art is None:
                continue
            sc_doc = read_bound_json(root, sc_art)
            spv = sc_doc.get("static_patch_validation")
            if isinstance(spv, dict):
                eff_tier = "build_checked" if row["status"] == Status.BUILD_CHECKED.value else str(spv.get("validation_tier", "static_checked"))
                tier_counts[eff_tier] = tier_counts.get(eff_tier, 0) + 1
                for file in spv.get("files", ()):
                    if file.get("parser") == "python_ast" and file.get("syntax_valid") is True:
                        ast_by_lang["python"] = ast_by_lang.get("python", 0) + 1
                if spv.get("guard_pattern_detected"):
                    guard_pattern_count += 1
                if spv.get("function_names_preserved"):
                    function_names_preserved_count += 1
        unit.job.events.write("REMEDIATION_VALIDATION_PUBLISHED", item_count=len(rows), gap_count=len(gaps),
                              outcome_counts={status.value: sum(row["status"] == status.value for row in rows)
                                              for status in Status},
                              validation_tier_counts=tier_counts,
                              ast_parsed_files_by_language=ast_by_lang,
                              guard_pattern_count=guard_pattern_count,
                              function_names_preserved_count=function_names_preserved_count,
                              output_bytes=(root / reference["path"]).stat().st_size)
        return {"schema": REMEDIATION_VALIDATION_HANDOFF_SCHEMA,
                "artifact": reference, "item_count": len(rows),
                "gaps": gaps, "terminal_status": "COMPLETED_WITH_GAPS" if gaps else
                ("SUCCEEDED" if rows else "SKIPPED_NA")}

    units = (Unit("load.verify_inputs", load), Unit("assess.validate", assess, ("load.verify_inputs",)),
             Unit("acceptance.publish_handoff", publish, ("load.verify_inputs", "assess.validate")))
    return Job(
        JOB_ID,
        "remediation_validation",
        UnitExecutor(units).execute,
        produces=PRODUCES,
        consumes=CONSUMES,
        schedule_after=("job_remediation_planning",),
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.ACCEPTED_EVIDENCE,
        input_validators=(_validate,),
        schema_identity=REMEDIATION_VALIDATION_HANDOFF_SCHEMA,
        units=units,
    )
