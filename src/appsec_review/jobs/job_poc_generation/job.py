"""``job_poc_generation``: proof-of-concept unit-test functions for findings the judge agreed are correct.

Units, in order: ``load.verify_inputs`` re-verifies the accepted review handoff directly from bytes and
reads ``poc_candidates``; ``plan.briefs`` builds the writer's brief per candidate; ``write.poc_writer``
asks the ``poc_writer`` model (no tools, in-process retrieval) for two functions; ``validate.policy``
runs the deterministic validators on the clang AST in the build image; ``compile.build_check`` compiles
the functions with the project's own flags (syntax, plain object, sanitizer object) and checks the
undefined symbols; ``package.files`` writes immutable attempt-owned files; ``publish.publish_handoff``
publishes one hash-bound handoff listing every candidate with its status.

Nothing is linked into an executable and nothing is run. The job reads no target tree: the accepted
build workspace of ``job_language_build`` supplies the source copy, the compile command and the image.
"""
from __future__ import annotations

from appsec_review.config.timeouts import retrieval_limits
from appsec_review.storage.shared import PublicationThreadPoolExecutor as ThreadPoolExecutor
import hashlib
import math
import threading
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from appsec_review.config.limits import limit_count
from appsec_review.container_runtime import BuildContainerExecutor, BuildProfile
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.accepted_review import (
    SOURCE_CONTEXT_ARTIFACTS,
    accepted_handoff_binding,
    accepted_handoff_digests,
    dedup_artifacts,
    open_source_context_core,
)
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
    LEAN_FINDING_VERIFICATION_SUMMARY,
    LEAN_FINDING_WITNESSES,
    POC_GENERATION_SUMMARY,
    POC_REPRODUCERS,
    POC_WRITER_CELLS,
    REVIEW_ACCEPTED_SCOPE,
    REVIEW_CELLS,
    SCORES_AND_FINDINGS,
)
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json, resolve_bound
from appsec_review.jobs.completion_contracts import nonexecution_assurance
from appsec_review.jobs.engineering_contracts import POC_GENERATION_HANDOFF_SCHEMA, POC_GENERATION_SCHEMA
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.lean.consumer import load_lean_verification_context
from appsec_review.review.models import IntegrityError
from appsec_review.review.packages import load_unit_context, merge_unit_context
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.capacity import CapacityExecutor, model_slots
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.job import claimed_upstream_handoffs
from appsec_review.runtime.work_accounting import account, unfinished_gap
from appsec_review.storage import atomic_json, canonical_json

from . import buildcheck, inputs as review_inputs, sandbox
from .brief import Brief, BriefTooLarge, build_brief, build_non_native_brief
from .buildctx import (
    AcceptedBuilds, BuildUnit, CopyDoesNotFit, Headers, MissingBuild, WorkspaceSourceFile, accepted_tree, declarations,
)
from .candidates import PocCandidate, parse_candidates
from .copies import WorkspaceCopies
from .package import describe, source_file_name, write_candidate
from .policy import check_ast
from .settings import PocGenerationSettings
from .source import WriterAnswer, assemble, assemble_for_language, check_answer, check_non_native_answer, decline_of, file_violations, normalize_includes
from .static_compile_check import validate_static_poc_harness
from .statuses import (
    ARTIFACT_GENERATED, COMPILE_FAILED, COMPILE_VERIFIED, GAP_CANDIDATE_BOUND,
    INSUFFICIENT_EVIDENCE, NOT_APPLICABLE, POLICY_DENIED, SOURCE_STATUSES, STATUSES,
)
from .writer import NonNativeWorkspaceReader, WorkspaceReader, load_guidance, run_writer

JOB_ID = "job_poc_generation"
PRODUCES = (
    POC_GENERATION_SUMMARY,
    POC_WRITER_CELLS,
    POC_REPRODUCERS,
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
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    BUILD_ACTIONS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    BUILD_WORKSPACES,
    INDEPENDENT_CLUB_VERIFICATION,
    ISSUE_GATE,
    LEAN_FINDING_VERIFICATION_SUMMARY,
    LEAN_FINDING_WITNESSES,
)
SCHEMA_ROOT = Path("docs") / "schemas" / "poc-generation"
TOPOLOGY = {"load": ("verify_inputs",), "plan": ("briefs",), "write": ("poc_writer",), "validate": ("policy",),
            "compile": ("build_check",), "package": ("files",), "publish": ("publish_handoff",)}
IMPLEMENTATION = "appsec-review/poc-generation/1"
GAP_STATUSES = frozenset({COMPILE_FAILED, ARTIFACT_GENERATED, POLICY_DENIED, INSUFFICIENT_EVIDENCE, "unsafe_to_attempt"})
COMPILE_CHECK_DISABLED = ("the compile check is disabled by configuration (build.compile_check = false); the "
                          "function passed the validators but was not compiled against the project")

ExecutorFactory = Callable[[UnitContext, BuildProfile], Any]


def _settings(unit: UnitContext) -> PocGenerationSettings:
    return PocGenerationSettings.from_mapping(unit.job.config.settings)


def _validate(context: Any, _result: Any) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("poc-generation topology does not match central configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"poc-generation task configuration mismatch: {step}")
    PocGenerationSettings.from_mapping(context.config.settings)


def _write_json(unit: UnitContext, name: str, document: Any, *, root: Path | None = None) -> dict[str, str]:
    path = (root if root is not None else unit.unit_root) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_json(path, document)
    return artifact_ref(unit.job.run_root, path)


def _candidate_record(candidate: PocCandidate) -> dict[str, Any]:
    return {"claim_id": candidate.claim_id, "package_id": candidate.package_id, "state": candidate.state,
            "judge_verdict": candidate.judge_verdict,
            "poc_basis": {"sha256": candidate.poc_basis.sha256, "brief": candidate.poc_basis.record()},
            "finding_package": {"finding_package_id": candidate.finding_package_id,
                                "sha256": candidate.finding_package_sha256},
            "evidence_refs": list(candidate.evidence_refs)}


def _sha(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


_STATE_RANK: Mapping[str, int] = {"confirmed": 0, "supported": 1}
_SEVERITY_RANK: Mapping[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "informational": 4,
    "unknown": 4,
}


def _clean_poc_severity(raw: Any) -> str | None:
    if isinstance(raw, str):
        norm = raw.strip().lower()
        if norm == "info":
            return "informational"
        if norm in {"critical", "high", "medium", "low", "informational"}:
            return norm
    return None


def _candidate_severity_rank(candidate: PocCandidate, finding: Mapping[str, Any] | None) -> int:
    from appsec_review.jobs.job_remediation_planning.prioritization import (
        _normalized_severity,
        _scores_technical_severity,
    )

    if isinstance(finding, Mapping):
        norm = _normalized_severity(finding)
        if norm != "unknown":
            return _SEVERITY_RANK.get(norm, 4)
        block = finding.get("ship_block")
        if isinstance(block, Mapping):
            floor_sev = _clean_poc_severity(block.get("technical_severity_floor"))
            if floor_sev is not None:
                return _SEVERITY_RANK[floor_sev]
        scored = _scores_technical_severity(finding)
        if scored is not None:
            return _SEVERITY_RANK.get(scored, 4)
        for key in ("technical_severity", "severity", "standalone_severity"):
            direct = _clean_poc_severity(finding.get(key))
            if direct is not None:
                return _SEVERITY_RANK[direct]
    for key in ("technical_severity", "severity", "standalone_severity"):
        direct = _clean_poc_severity(getattr(candidate, key, None))
        if direct is not None:
            return _SEVERITY_RANK[direct]
    return 4


def _candidate_priority_score(candidate: PocCandidate, finding: Mapping[str, Any] | None) -> float:
    from appsec_review.jobs.job_remediation_planning.prioritization import _numeric_score

    if isinstance(finding, Mapping):
        for key in ("priority_score", "remediation_priority", "risk_score", "score", "cvss_score"):
            val = finding.get(key)
            if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
                return max(0.0, min(100.0, float(val)))
        return _numeric_score(finding)
    val = getattr(candidate, "priority_score", None)
    if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
        return max(0.0, min(100.0, float(val)))
    return 0.0


def _order(
    candidates: Sequence[PocCandidate],
    findings: Mapping[str, Mapping[str, Any]] | None = None,
) -> list[PocCandidate]:
    def _sort_key(item: PocCandidate) -> tuple[int, int, float, str]:
        finding = findings.get(item.finding_package_id) if isinstance(findings, Mapping) else None
        state_rank = _STATE_RANK.get(item.state, 2)
        sev_rank = _candidate_severity_rank(item, finding)
        priority = _candidate_priority_score(item, finding)
        return (state_rank, sev_rank, -priority, item.claim_id)

    return sorted(candidates, key=_sort_key)


def _pool(settings: PocGenerationSettings, items: Sequence[Any], work: Callable[[Any], Any]) -> list[Any]:
    worker_count = max(1, settings.workers)
    if len(items) <= 1 or worker_count == 1:
        return [work(item) for item in items]
    with ThreadPoolExecutor(max_workers=min(len(items), worker_count), thread_name_prefix="poc-gen") as pool:
        return list(pool.map(work, items))


class Services:
    """The injectable edges of the job: the model, the build container, the accepted builds, retrieval."""

    def __init__(self, *, infer: Callable[..., Any] | None, executor_factory: ExecutorFactory | None,
                 builds_factory: Callable[[Path], AcceptedBuilds] | None,
                 core_factory: Callable[[Path, Mapping[str, Any]], Any] | None,
                 view_factory: Callable[..., Any] | None, sink_resolver: Callable[[Mapping[str, Any]], Any] | None,
                 repository_root: Path | None) -> None:
        self.infer = infer
        self.executor_factory = executor_factory
        self.builds_factory = builds_factory or (lambda run_root: AcceptedBuilds(run_root))
        self.core_factory = core_factory
        self.view_factory = view_factory
        self.sink_resolver = sink_resolver or review_inputs.sink_of
        self.repository_root = repository_root
        self._executor_lock = threading.Lock()

    def repo(self, unit: UnitContext) -> Path:
        return Path(self.repository_root or unit.job.repository_root).resolve()

    def executor(self, unit: UnitContext, settings: PocGenerationSettings, build: BuildUnit,
                 cache: dict[str, Any]) -> Any:
        key = build.image_id
        with self._executor_lock:
            if key not in cache:
                profile = BuildProfile("native", build.image_tag, build.image_id, build.image_user,
                                       derived_from_image_id=build.image_derived_from)
                executor = (
                    self.executor_factory(unit, profile)
                    if self.executor_factory
                    else BuildContainerExecutor(
                        profile,
                        timeout_seconds=settings.build.command_timeout_seconds,
                        output_bytes=settings.build.output_bytes,
                        network="none",
                        execution_evidence_root=unit.unit_root / "execution-evidence",
                        expected_exit_codes=frozenset({0, 1}),
                    )
                )
                executor.resolve()
                cache[key] = executor
            return cache[key]


def _terminal(status: str, reason: str, **extra: Any) -> dict[str, Any]:
    if status not in STATUSES:
        raise ValueError(f"unknown PoC status: {status}")
    return {"status": status, "reason": reason[:300], **extra}


def build_job(*, infer: Callable[..., Any] | None = None, executor_factory: ExecutorFactory | None = None,
              builds_factory: Callable[[Path], AcceptedBuilds] | None = None,
              core_factory: Callable[[Path, Mapping[str, Any]], Any] | None = None,
              view_factory: Callable[..., Any] | None = None,
              sink_resolver: Callable[[Mapping[str, Any]], Any] | None = None,
              repository_root: Path | None = None) -> Job:
    """Build the job; every edge (model, container, build lookup, retrieval) is injectable for tests."""
    services = Services(infer=infer, executor_factory=executor_factory, builds_factory=builds_factory,
                        core_factory=core_factory, view_factory=view_factory, sink_resolver=sink_resolver,
                        repository_root=repository_root)

    # -- load -------------------------------------------------------------------------------------
    def load(unit: UnitContext) -> Mapping[str, Any]:
        started = time.monotonic()
        settings = _settings(unit)
        root = services.repo(unit)
        run_root = unit.job.run_root
        verified = review_inputs.verify_inputs(
            run_root, review_schemas=SchemaSet(root / SCHEMA_DIRECTORY))
        claimed_review = claimed_upstream_handoffs(unit.job).get(review_inputs.REVIEW_JOB)
        if claimed_review is not None and claimed_review not in (
            accepted_handoff_digests(run_root, review_inputs.REVIEW_JOB, lookup=accepted_handoff)
            | {verified.review_job_handoff["sha256"]}
        ):
            raise IntegrityError("accepted review differs from the PoC attempt's upstream identity")
        gaps: list[str] = []
        if verified.degraded_after_retry_fault:
            deg_msg = (
                f"upstream_review_degraded_after_retry_fault: "
                f"{(verified.degraded_reason or 'job_inference_security_review degraded after retry fault')[:220]}"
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
        planned: list[dict[str, Any]] = []
        omitted: list[str] = []
        language_sha = None
        ordered = _order(verified.candidates, verified.findings)
        admitted = limit_count(settings.max_candidates, len(ordered))
        for candidate in ordered[:admitted]:
            finding = verified.findings[candidate.finding_package_id]
            planned.append({
                "candidate": _candidate_record(candidate),
                "finding": {key: finding.get(key) for key in (
                    "finding_package_id", "sha256", "path", "title", "label", "lane", "state",
                    "missing_predicates")},
                "package": dict(verified.package_records.get(candidate.package_id) or {}) or None})
        omitted = [item.claim_id for item in ordered[admitted:]]
        if omitted:
            gaps.append(f"{GAP_CANDIDATE_BOUND}: {len(omitted)} candidates were not attempted because "
                        f"max_candidates is {settings.max_candidates}")
        try:
            language_sha = services.builds_factory(run_root).handoff_sha256 if planned else None
        except MissingBuild as exc:
            gaps.append(f"accepted_build_unavailable: {str(exc)[:160]}")
        document = {
            "schema": "appsec-review/poc-generation-inputs/1", "run_id": verified.run_id,
            "upstream": {"review_job_handoff": verified.review_job_handoff, "review_handoff": verified.review_handoff,
                         "manifest": {"path": verified.manifest_path, "sha256": verified.manifest_sha256},
                         "language_build_handoff_sha256": language_sha},
            "review_status": verified.review_status,
            "bindings": list(verified.bindings),
            "candidates_field": "present",
            "planned": planned, "omitted": omitted}
        unit.job.events.write("POC_GENERATION_INPUTS_VERIFIED", planned=len(planned), omitted=len(omitted),
                              candidate_count=len(planned), omitted_count=len(omitted),
                              left_out_count=verified.left_out,
                              candidates_field=document["candidates_field"],
                              duration_ms=max(0, round((time.monotonic() - started) * 1000)))
        return {"artifact": _write_json(unit, "inputs.json", document), "planned": len(planned),
                "omitted": len(omitted), "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    def inputs_document(unit: UnitContext) -> Mapping[str, Any]:
        return read_bound_json(unit.job.run_root, unit.output("load.verify_inputs")["artifact"])

    # -- plan -------------------------------------------------------------------------------------
    def plan(unit: UnitContext) -> Mapping[str, Any]:
        from appsec_review.review.package_view import ViewLimits, build_view
        from contextlib import nullcontext
        from appsec_review.storage.validation import validation_scope

        settings = _settings(unit)
        run_root = unit.job.run_root
        resolved_root = Path(run_root).resolve()
        limits = ViewLimits(settings.brief.view_bytes, settings.brief.view_source_lines,
                            settings.brief.view_type_declarations)
        entries: dict[str, Any] = {}
        with (validation_scope(resolved_root) if resolved_root.is_dir() else nullcontext()):
            document = inputs_document(unit)
            builds = services.builds_factory(run_root)
            lean_view = load_lean_verification_context(run_root)
            held: list[Any] = []

            def core() -> Any:
                if not held:
                    held.append(_core(services, run_root, document, retrieval_limits(unit.job)))
                return held[0]

            try:
                for item in document["planned"]:
                    candidate = parse_candidates([item["candidate"]])[0]
                    entries[candidate.claim_id] = _plan_candidate(unit, settings, item, candidate, builds, limits, services,
                                                                  core, build_view, lean_view=lean_view)
            finally:
                if held and hasattr(held[0], "close"):
                    held[0].close()
        return {"artifact": _write_json(unit, "plan.json", {"schema": "appsec-review/poc-generation-plan/1",
                                                            "entries": entries}),
                "attempts": sum(1 for entry in entries.values() if entry["terminal"] is None),
                "gaps": [], "terminal_status": "SUCCEEDED"}

    # -- write ------------------------------------------------------------------------------------
    def write(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit)
        run_root = unit.job.run_root
        planned = read_bound_json(run_root, unit.output("plan.briefs")["artifact"])["entries"]
        pending = [claim for claim, entry in planned.items() if entry["terminal"] is None]
        if not pending:
            return {"artifact": _write_json(unit, "write.json", {"schema": "appsec-review/poc-generation-write/1",
                                                                 "entries": {}}), "gaps": [],
                    "terminal_status": "SUCCEEDED"}
        guidance = load_guidance(services.repo(unit), run_root, JOB_ID, settings.writer)
        schemas = SchemaSet(services.repo(unit) / SCHEMA_ROOT)
        infer_callable = services.infer or _default_infer()
        builds = services.builds_factory(run_root)
        writer_dir = unit.job.output_dir(POC_WRITER_CELLS)

        from appsec_review.inference.response_remediation import resolve_response_remediation_attempts
        rem_attempts = (
            resolve_response_remediation_attempts(None, settings=unit.job.config.settings, run_root=run_root)
            if settings.retry_on_invalid_output and settings.max_attempts > 1
            else 0
        )

        def one(claim: str) -> tuple[str, dict[str, Any]]:
            entry = planned[claim]
            brief_document = read_bound_json(run_root, entry["brief"])
            located = builds.locate(entry["sink"]["path"])
            if located.unit is not None:
                headers = Headers(located.unit)
                reader: Any = WorkspaceReader(
                    located.unit.workspace, located.unit.workspace_manifest, headers.search_directories(),
                    lambda name: declarations(located.unit, headers, [name], source_bytes=65536,
                                              max_files=settings.brief.max_source_files,
                                              max_lines=settings.brief.declaration_lines))
            else:
                ws_file = builds.locate_workspace_file(entry["sink"]["path"]) if hasattr(builds, "locate_workspace_file") else None
                if ws_file is None:
                    return claim, {"outcome": "failed", "reason": located.reason, "result": None, "receipt": None}
                reader = NonNativeWorkspaceReader(ws_file.workspace, ws_file.workspace_manifest)
            brief = Brief(brief_document, {}, (), ())
            outcome = run_writer(brief, guidance=guidance, settings=settings, infer=infer_callable, reader=reader,
                                 schemas=schemas, claim_id=claim, package_id=str(entry.get("package_id") or ""),
                                 response_remediation_attempts=rem_attempts, run_root=run_root)
            receipt = outcome.receipt(claim, entry["brief"]["sha256"], guidance.sha256, settings.writer)
            reference = _write_json(unit, f"receipts/{claim}.json", receipt, root=writer_dir)
            unit.job.events.write("POC_WRITER_COMPLETED", claim_id=claim, outcome=outcome.status,
                                  attempts=len(outcome.attempts))
            return claim, {"outcome": outcome.status, "reason": outcome.reason, "result": outcome.result,
                           "receipt": reference, "guidance_bundle_sha256": guidance.sha256,
                           "model": receipt["model"]}

        if len(pending) > 1 and settings.workers > 1:
            # Writers only wait for the model, so the dispatcher decides how many run; workers sizes the compile checks.
            with CapacityExecutor(model_slots, thread_name_prefix="poc-gen") as pool:
                results = dict(pool.map(one, pending))
        else:
            results = dict(_pool(settings, pending, one))
        return {"artifact": _write_json(unit, "write.json", {"schema": "appsec-review/poc-generation-write/1",
                                                             "entries": results}),
                "answered": sum(1 for item in results.values() if item["outcome"] == "answered"),
                "gaps": [], "terminal_status": "SUCCEEDED"}

    # -- validate ---------------------------------------------------------------------------------
    def validate(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit)
        run_root = unit.job.run_root
        planned = read_bound_json(run_root, unit.output("plan.briefs")["artifact"])["entries"]
        written = read_bound_json(run_root, unit.output("write.poc_writer")["artifact"])["entries"]
        inputs_doc = inputs_document(unit)
        builds = services.builds_factory(run_root)
        executors: dict[str, Any] = {}

        def one(claim: str) -> tuple[str, dict[str, Any]]:
            plan_entry, write_entry = planned[claim], written.get(claim)
            if plan_entry["terminal"] is not None:
                return claim, {"terminal": plan_entry["terminal"]}
            assert write_entry is not None
            if write_entry["outcome"] == "declined":
                status, why = decline_of(write_entry["result"]) or (INSUFFICIENT_EVIDENCE, "declined")
                return claim, {"terminal": _terminal(status, f"the writer declined: {why}")}
            if write_entry["outcome"] != "answered":
                return claim, {"terminal": _terminal(INSUFFICIENT_EVIDENCE, "the writer produced no usable answer: "
                                                     + str(write_entry["reason"])[:160])}
            candidate = parse_candidates([next(item["candidate"] for item in inputs_doc["planned"]
                                               if item["candidate"]["claim_id"] == claim)])[0]
            return claim, _validate_candidate(unit, settings, services, builds, executors, copies, candidate,
                                              plan_entry, write_entry)

        with WorkspaceCopies.of(unit) as copies:
            results = dict(_pool(settings, list(planned), one))
        return {"artifact": _write_json(unit, "validate.json", {"schema": "appsec-review/poc-generation-validate/1",
                                                                "entries": results}),
                "gaps": [], "terminal_status": "SUCCEEDED"}

    # -- compile ----------------------------------------------------------------------------------
    def compile_step(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit)
        run_root = unit.job.run_root
        planned = read_bound_json(run_root, unit.output("plan.briefs")["artifact"])["entries"]
        validated = read_bound_json(run_root, unit.output("validate.policy")["artifact"])["entries"]
        builds = services.builds_factory(run_root)
        executors: dict[str, Any] = {}

        def one(claim: str) -> tuple[str, dict[str, Any]]:
            entry = validated[claim]
            if entry.get("terminal") is not None:
                if (
                    settings.execute_in_sandbox
                    and entry.get("non_native") is True
                    and entry.get("policy_verdict") == "passed"
                ):
                    return claim, _compile_non_native_sandbox_candidate(
                        unit, settings, services, builds, copies, claim, planned[claim], entry
                    )
                return claim, {"terminal": entry["terminal"], "record": None, "sandbox": None}
            if not settings.build.compile_check and not settings.execute_in_sandbox:
                # Validation without compilation (build.compile_check = false): the validated text is published as
                # generated, with the reason recorded; nothing touches the build image here.
                return claim, {"terminal": _terminal(ARTIFACT_GENERATED, COMPILE_CHECK_DISABLED), "record": None, "sandbox": None}
            return claim, _compile_candidate(unit, settings, services, builds, executors, copies, claim,
                                             planned[claim], entry)

        with WorkspaceCopies.of(unit) as copies:
            results = dict(_pool(settings, list(validated), one))
        return {"artifact": _write_json(unit, "compile.json", {"schema": "appsec-review/poc-generation-compile/1",
                                                               "entries": results}),
                "gaps": [], "terminal_status": "SUCCEEDED"}

    # -- package ----------------------------------------------------------------------------------
    def package(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit)
        run_root = unit.job.run_root
        document = inputs_document(unit)
        planned = read_bound_json(run_root, unit.output("plan.briefs")["artifact"])["entries"]
        written = read_bound_json(run_root, unit.output("write.poc_writer")["artifact"])["entries"]
        validated = read_bound_json(run_root, unit.output("validate.policy")["artifact"])["entries"]
        compiled = read_bound_json(run_root, unit.output("compile.build_check")["artifact"])["entries"]
        reproducers_dir = unit.job.output_dir(POC_REPRODUCERS) / "candidates"
        rows: dict[str, Any] = {}
        for item in document["planned"]:
            claim = item["candidate"]["claim_id"]
            rows[claim] = _package_candidate(run_root, reproducers_dir, settings, document, item, planned[claim], written.get(claim),
                                             validated[claim], compiled[claim])
        return {"artifact": _write_json(unit, "package.json", {"schema": "appsec-review/poc-generation-package/1",
                                                               "entries": rows}),
                "gaps": [], "terminal_status": "SUCCEEDED"}

    # -- publish ----------------------------------------------------------------------------------
    def publish(unit: UnitContext) -> Mapping[str, Any]:
        started = time.monotonic()
        settings = _settings(unit)
        run_root = unit.job.run_root
        loaded = unit.output("load.verify_inputs")
        document = inputs_document(unit)
        for binding in document["bindings"]:
            resolve_bound(run_root, binding)
        bound_review = accepted_handoff_binding(run_root, review_inputs.REVIEW_JOB, lookup=accepted_handoff)
        if bound_review is None or bound_review[1] != document["upstream"]["review_job_handoff"]:
            raise IntegrityError("accepted review changed during PoC production")
        rows = read_bound_json(run_root, unit.output("package.files")["artifact"])["entries"]
        written = read_bound_json(run_root, unit.output("write.poc_writer")["artifact"])["entries"]
        candidates = [rows[item["candidate"]["claim_id"]] for item in document["planned"]]
        unwritten = {claim: "the writer produced no usable answer" for claim, entry in written.items()
                     if entry["outcome"] not in ("answered", "declined")}
        work = account("poc_candidates",
                       [*(item["candidate"]["claim_id"] for item in document["planned"]), *document["omitted"]],
                       done=[claim for claim in rows if claim not in unwritten], failed=unwritten,
                       waiting={claim: GAP_CANDIDATE_BOUND for claim in document["omitted"]})
        counts: dict[str, int] = {status: 0 for status in STATUSES}
        for row in candidates:
            counts[row["status"]] += 1
        gaps = list(loaded["gaps"])
        for row in candidates:
            if row["gaps"]:
                gaps.append(f"{row['claim_id']}: {row['status']}: {len(row['gaps'])} qualification entries "
                            f"(see candidate gaps): {row['gaps'][0]}"[:300])
            elif row["status"] in GAP_STATUSES:
                gaps.append(f"{row['claim_id']}: {row['status']}: {row['reason']}"[:300])
        unfinished = unfinished_gap(work)
        if unfinished is not None:
            gaps.append(unfinished)
        summary = {
            "schema": POC_GENERATION_SCHEMA, "run_id": document["run_id"], "upstream": document["upstream"],
            **nonexecution_assurance(),
            "execution_policy": "nothing is linked into an executable and nothing is run",
            "settings_sha256": settings.settings_sha256(),
            "counts": {"candidates": len(candidates), "omitted": len(document["omitted"]), "by_status": counts},
            "candidates": candidates, "omitted_claims": document["omitted"], "work_accounting": work, "gaps": gaps}
        errors = SchemaSet(services.repo(unit) / SCHEMA_ROOT).errors("poc-generation", summary)
        if errors:
            raise IntegrityError(f"PoC summary does not satisfy its schema: {'; '.join(errors[:3])}")
        reference = _write_json(unit, "poc-generation.json", summary, root=unit.job.output_dir(POC_GENERATION_SUMMARY))
        unit.job.events.write("POC_GENERATION_PUBLISHED", candidates=len(candidates),
                              verified=counts[COMPILE_VERIFIED], gap_count=len(gaps), status_counts=counts,
                              by_status=counts, candidate_count=len(candidates),
                              compile_verified_count=counts[COMPILE_VERIFIED],
                              policy_failure_count=counts[POLICY_DENIED], build_failure_count=counts[COMPILE_FAILED],
                              omitted_count=len(document["omitted"]), policy_denied_count=counts[POLICY_DENIED],
                              compile_failed_count=counts[COMPILE_FAILED], runtime_verified=False,
                              duration_ms=max(0, round((time.monotonic() - started) * 1000)),
                              execution="not_performed_by_policy")
        from appsec_review.reporting.live_issue_trackers import safe_refresh_run_issue_trackers

        safe_refresh_run_issue_trackers(
            unit.job.run_root,
            repository_root=services.repo(unit),
            stage_hint="poc_generation",
        )
        return {"schema": POC_GENERATION_HANDOFF_SCHEMA, "artifact": reference, "counts": summary["counts"],
                "item_count": len(candidates),
                "gaps": gaps, "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    units = (
        Unit("load.verify_inputs", load),
        Unit("plan.briefs", plan, ("load.verify_inputs",)),
        Unit("write.poc_writer", write, ("plan.briefs",)),
        Unit("validate.policy", validate, ("load.verify_inputs", "plan.briefs", "write.poc_writer")),
        Unit("compile.build_check", compile_step, ("plan.briefs", "validate.policy")),
        Unit("package.files", package, ("load.verify_inputs", "plan.briefs", "write.poc_writer", "validate.policy",
                                         "compile.build_check")),
        Unit("publish.publish_handoff", publish, ("load.verify_inputs", "write.poc_writer", "package.files")),
    )
    implementation = None
    return Job(
        JOB_ID,
        "poc_generation",
        UnitExecutor(units).execute,
        produces=PRODUCES,
        consumes=CONSUMES,
        schedule_after=("job_inference_security_review",),
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.ACCEPTED_EVIDENCE,
        input_validators=(_validate,),
        schema_identity=POC_GENERATION_HANDOFF_SCHEMA,
        implementation_identity=implementation,
        validation_identity=implementation,
        units=units,
    )


def _default_infer() -> Callable[..., Any]:
    from appsec_review.inference import infer
    return infer


def _core(services: Services, run_root: Path, document: Mapping[str, Any], limits: Any = None) -> Any:
    manifest = document["upstream"]["manifest"]
    if services.core_factory is not None:
        return services.core_factory(run_root, manifest)
    return open_source_context_core(Path(run_root), manifest, limits=limits)


def _plan_candidate(unit: UnitContext, settings: PocGenerationSettings,
                    item: Mapping[str, Any], candidate: PocCandidate, builds: AcceptedBuilds, limits: Any,
                    services: Services, core_getter: Callable[[], Any], build_view: Callable[..., Any],
                    *, lean_view: Any = None) -> dict[str, Any]:
    run_root = unit.job.run_root
    entry: dict[str, Any] = {"terminal": None, "brief": None, "sink": None, "build": None}
    if candidate.judge_verdict not in settings.accepted_judge_verdicts:
        entry["terminal"] = _terminal(NOT_APPLICABLE, f"judge verdict {candidate.judge_verdict} is not configured "
                                      "for PoC generation")
        return entry
    if not candidate.poc_basis.usable:
        entry["terminal"] = _terminal(INSUFFICIENT_EVIDENCE,
                                      "the poc_basis lacks an entry point, a call path or a trigger")
        return entry
    record = item.get("package")
    package = (read_bound_json(run_root, {"path": record["path"], "sha256": record["sha256"]})
               if record else None)
    if package is None and candidate.package_id.startswith("club_synth-"):
        package = review_inputs.synthesize_minimal_package_for_claim(candidate, item["finding"], None, core_getter())
    if package is None:
        entry["terminal"] = _terminal(INSUFFICIENT_EVIDENCE, "the review package of the claim is not in the run")
        return entry
    if record and isinstance(package.get("unit_context"), Mapping):
        # A hunt body references its unit context once (review-package/7); the view reads the merged document.
        package = merge_unit_context(package, load_unit_context(
            Path(run_root) / Path(record["path"]).parent.parent, package["unit_context"]))
    sink_diagnostics: list[str] = []
    sink = (review_inputs.sink_of(package, core=core_getter(), diagnostics=sink_diagnostics)
            if services.sink_resolver is review_inputs.sink_of else services.sink_resolver(package))
    if sink is None and services.sink_resolver is review_inputs.sink_of:
        sink = review_inputs.sink_from_evidence(candidate, None, core_getter(), diagnostics=sink_diagnostics)
    if sink is None:
        reason = (sink_diagnostics[0] if sink_diagnostics
                  else "the review package names no function that holds the sink")
        entry["terminal"] = _terminal(INSUFFICIENT_EVIDENCE, reason)
        if sink_diagnostics:
            entry["brief_gaps"] = list(sink_diagnostics)
        return entry
    entry["sink"] = sink
    located = builds.locate(sink["path"])
    ws_file = (builds.locate_workspace_file(sink["path"])
               if located.unit is None and hasattr(builds, "locate_workspace_file") else None)
    if located.unit is None and ws_file is None:
        entry["terminal"] = _terminal(NOT_APPLICABLE, located.reason)
        return entry
    entry["build"] = located.unit.identity() if located.unit is not None else ws_file.identity()
    view = (services.view_factory or build_view)(package, core_getter(), limits)
    lean_kwargs: dict[str, Any] = {}
    if lean_view is not None and hasattr(lean_view, "match_finding"):
        matched_lean = lean_view.match_finding(
            finding_package_id=candidate.finding_package_id,
            finding_package_sha256=candidate.finding_package_sha256,
            claim_id=candidate.claim_id,
        )
        if matched_lean is not None:
            lean_kwargs = {
                "lean_witness": matched_lean.witness,
                "lean_result": matched_lean.result,
            }
    try:
        if located.unit is not None:
            headers = Headers(located.unit)
            brief = build_brief(candidate, finding=item["finding"], package=package, view=view, sink=sink,
                                unit=located.unit, headers=headers, settings=settings, core=core_getter(),
                                **lean_kwargs)
        else:
            brief = build_non_native_brief(candidate, finding=item["finding"], package=package, view=view, sink=sink,
                                           ws_file=ws_file, settings=settings, core=core_getter(),
                                           **lean_kwargs)
    except BriefTooLarge as exc:
        entry["terminal"] = _terminal(INSUFFICIENT_EVIDENCE, str(exc))
        entry["brief_gaps"] = [str(exc)]
        return entry
    entry["brief_gaps"] = list(brief.gaps)
    unresolved = [gap for gap in brief.gaps if gap.startswith("poc_basis identity")]
    if unresolved and len(unresolved) >= len(candidate.poc_basis.entry) + len(candidate.poc_basis.path):
        timed_out_gaps = [gap for gap in unresolved if "timed out" in gap]
        reason = (timed_out_gaps[0] if timed_out_gaps
                  else "no poc_basis identity resolves in the package view")
        entry["terminal"] = _terminal(INSUFFICIENT_EVIDENCE, reason)
        return entry
    document_ref = _write_json(unit, f"briefs/{candidate.claim_id}.json", brief.document, root=unit.job.output_dir(POC_WRITER_CELLS))
    entry["brief"] = document_ref
    entry["brief_facts"] = brief.document["build_facts"]
    entry["expectation"] = {"sink_names": list(brief.sink_names), **dict(brief.expectation_inputs)}
    entry["synthesized_header"] = brief.synthesized_header
    entry["package_id"] = candidate.package_id
    entry["package_sha256"] = record["sha256"] if record else None
    return entry


def _validate_candidate(unit: UnitContext, settings: PocGenerationSettings, services: Services, builds: AcceptedBuilds,
                        executors: dict[str, Any], copies: WorkspaceCopies, candidate: PocCandidate,
                        plan_entry: Mapping[str, Any], write_entry: Mapping[str, Any]) -> dict[str, Any]:
    answer = WriterAnswer.from_result(write_entry["result"])
    located = builds.locate(plan_entry["sink"]["path"])
    if located.unit is None:
        ws_file = builds.locate_workspace_file(plan_entry["sink"]["path"]) if hasattr(builds, "locate_workspace_file") else None
        if ws_file is None:
            return {"terminal": _terminal(NOT_APPLICABLE, located.reason)}
        lang = ws_file.language
        text_nn = assemble_for_language(answer, settings, language=lang, claim_id=candidate.claim_id, package_id=candidate.package_id)
        source_ref = _write_json(unit, f"sources/{candidate.claim_id}.json",
                                 {"claim_id": candidate.claim_id, "language": lang,
                                  "source_name": source_file_name(answer, lang), "text": text_nn})
        viols_nn = [*check_non_native_answer(answer, settings, language=lang), *file_violations(text_nn, settings)]
        base_nn = {"terminal": None, "answer": answer.record(), "source": source_ref, "violations": [], "ast": None,
                   "policy_verdict": "not_evaluated", "source_sha256": hashlib.sha256(text_nn.encode()).hexdigest(),
                   "build": ws_file.identity(), "non_native": True}
        if viols_nn:
            recs = [v.record() for v in viols_nn]
            return {**base_nn, "terminal": _terminal(POLICY_DENIED, "validators refused the answer before parsing: "
                                                     + "; ".join(v.rule for v in viols_nn[:6])),
                    "violations": recs, "policy_verdict": "denied"}
        sc_nn = validate_static_poc_harness(text_nn, language=lang, claim_id=candidate.claim_id,
                                            target_symbols=plan_entry["expectation"]["sink_names"])
        sc_rec = sc_nn.record()
        SchemaSet(services.repo(unit) / SCHEMA_ROOT).validate("poc-compile-check", sc_rec)
        base_nn["static_check"] = sc_rec
        if not sc_nn.ok:
            recs = [{"rule": it["rule"], "message": it["detail"][:240], "line": None, "function": None} for it in sc_nn.violations]
            return {**base_nn, "terminal": _terminal(POLICY_DENIED, "bounded static checks refused the source: "
                                                     + "; ".join(it["rule"] for it in recs[:6])),
                    "violations": recs, "policy_verdict": "denied"}
        return {**base_nn, "violations": [], "policy_verdict": "passed",
                "terminal": _terminal(ARTIFACT_GENERATED, f"static {lang} AST/lexical harness checks passed; non-native target is never executed")}
    build = located.unit
    headers = Headers(build)
    answer = normalize_includes(answer, settings, headers)
    text = assemble(answer, settings, claim_id=candidate.claim_id, package_id=candidate.package_id)
    source_ref = _write_json(unit, f"sources/{candidate.claim_id}.json",
                             {"claim_id": candidate.claim_id, "language": build.command.language,
                              "source_name": source_file_name(answer, build.command.language), "text": text})
    violations = [*check_answer(answer, settings, headers), *file_violations(text, settings)]
    base = {"terminal": None, "answer": answer.record(), "source": source_ref, "violations": [], "ast": None,
            "policy_verdict": "not_evaluated", "source_sha256": hashlib.sha256(text.encode()).hexdigest()}
    if violations:
        records = [item.record() for item in violations]
        return {**base, "terminal": _terminal(POLICY_DENIED, "validators refused the answer before parsing: "
                                              + "; ".join(f"{v.rule}" for v in violations[:6])),
                "violations": records, "policy_verdict": "denied", "build": build.identity()}
    static_check = validate_static_poc_harness(
        text, language=build.command.language, claim_id=candidate.claim_id,
        target_symbols=plan_entry["expectation"]["sink_names"])
    static_record = static_check.record()
    SchemaSet(services.repo(unit) / SCHEMA_ROOT).validate("poc-compile-check", static_record)
    base["static_check"] = static_record
    if not static_check.ok:
        records = [{"rule": item["rule"], "message": item["detail"][:240], "line": None, "function": None}
                   for item in static_check.violations]
        return {**base, "terminal": _terminal(POLICY_DENIED, "bounded static checks refused the source: "
                                              + "; ".join(item["rule"] for item in records[:6])),
                "violations": records, "policy_verdict": "denied", "build": build.identity()}
    lost_context = buildcheck.lost_context_gaps(build.command.argv)
    if not_repeated := buildcheck.dropped_options(build.command.argv):
        base["dropped_compiler_options"] = not_repeated
    if lost_context:
        base["gaps"] = lost_context
    scratch_root = unit.unit_root / "scratch"
    try:
        target = scratch_root / candidate.claim_id
        with copies.lease(candidate.claim_id, builds.tree(build), target, (target,), user=build.image_user) as lease:
            scratch = buildcheck.prepare(builds, build, scratch_root, name=candidate.claim_id, poc_text=text,
                                         settings=settings, synthesized_header=plan_entry.get("synthesized_header"),
                                         copies=lease)
            executor = services.executor(unit, settings, build, executors)
            step = buildcheck.ast_step(executor, build, scratch, settings)
            reduced, why = buildcheck.reduced_ast(step)
            if step.error is None and not step.timed_out:
                lease.give_back(made=scratch.names.directory)
    except (RuntimeError, TimeoutError, OSError, ValueError) as exc:
        if isinstance(exc, IntegrityError):
            raise
        return {**base, "terminal": _terminal(ARTIFACT_GENERATED, f"the validators could not run: {exc}"[:300]),
                "gaps": [*lost_context, f"the build image or the accepted workspace was unavailable for the "
                         f"validators: {type(exc).__name__}"]}
    if reduced is None:
        return {**base, "terminal": _terminal(ARTIFACT_GENERATED, f"the validators could not run: {why}"),
                "gaps": [*lost_context, why]}
    ast_ref = _write_json(unit, f"ast/{candidate.claim_id}.json", reduced)
    base["ast"] = ast_ref
    if reduced.get("compiler_exit_code") not in (0, None):
        diagnostics = buildcheck.diagnostics(step.stderr, scratch.names)
        return {**base, "terminal": _terminal(COMPILE_FAILED, "the functions do not parse: clang exited "
                                              f"{reduced.get('compiler_exit_code')}"),
                "diagnostics": diagnostics, "build": build.identity()}
    expectation = _expectation(plan_entry, answer)
    base["unchecked_triggers"] = list(expectation.unchecked_triggers)
    found = check_ast(reduced, settings, expectation)
    records = [item.record() for item in found]
    if found:
        return {**base, "terminal": _terminal(POLICY_DENIED, "validators refused the functions: "
                                              + "; ".join(sorted({v.rule for v in found})[:8])),
                "violations": records, "policy_verdict": "denied", "build": build.identity()}
    return {**base, "violations": [], "policy_verdict": "passed", "build": build.identity()}


def _expectation(plan_entry: Mapping[str, Any], answer: WriterAnswer) -> Any:
    expected = plan_entry["expectation"]
    return Brief({}, {"triggers": expected["triggers"], "path_calls": expected["path_calls"]},
                 tuple(expected["sink_names"]), ()).expectation(answer.functions)


def _sandbox_unavailable(settings: PocGenerationSettings, claim: str, reason: str) -> dict[str, Any]:
    return {
        "schema": sandbox.SANDBOX_EXECUTION_SCHEMA,
        "claim_id": claim,
        "status": "unavailable",
        "reason": reason[:300],
        "crash_reproduced": False,
        "negative_control_passed": False,
        "sanitizer_flags": [],
        "isolation": {
            "network": "none",
            "cap_drop": ["ALL"],
            "no_new_privileges": True,
            "read_only_rootfs": True,
            "read_only_workspace": True,
            "scratch_tmpfs": "/tmp:rw,noexec,nosuid,size=256m",
            "timeout_seconds": settings.sandbox_timeout_seconds,
            "output_bytes": settings.build.output_bytes,
            "host_execution": False,
        },
        "link_step": None,
        "trigger": None,
        "negative_control": None,
    }


def _compile_non_native_sandbox_candidate(
    unit: UnitContext,
    settings: PocGenerationSettings,
    services: Services,
    builds: AcceptedBuilds,
    copies: WorkspaceCopies,
    claim: str,
    plan_entry: Mapping[str, Any],
    validated: Mapping[str, Any],
) -> dict[str, Any]:
    run_root = unit.job.run_root
    ws_file: WorkspaceSourceFile | None = (
        builds.locate_workspace_file(plan_entry["sink"]["path"])
        if hasattr(builds, "locate_workspace_file")
        else None
    )
    if ws_file is None:
        return {"terminal": validated["terminal"], "record": None, "sandbox": None}
    source = read_bound_json(run_root, validated["source"])
    answer = WriterAnswer.from_result({**validated["answer"], "claim": claim})
    sandbox_executor = None
    try:
        receipts = builds.accepted.get("receipts", ())
    except MissingBuild:
        receipts = ()
    matched_receipt = next(
        (r for r in receipts if isinstance(r, Mapping) and str(r.get("build_unit_id")) == ws_file.build_unit_id),
        None,
    )
    image = matched_receipt.get("image") if isinstance(matched_receipt, Mapping) else None
    if isinstance(image, Mapping) and image.get("image_tag") and image.get("image_id") and image.get("user"):
        from appsec_review.container_runtime.project_images import derived_base_image_id

        profile = BuildProfile(
            str(matched_receipt.get("family") or "python"),
            str(image["image_tag"]),
            str(image["image_id"]),
            str(image["user"]),
            derived_from_image_id=derived_base_image_id(image),
        )
        sandbox_executor = (
            services.executor_factory(unit, profile)
            if services.executor_factory
            else BuildContainerExecutor(
                profile,
                timeout_seconds=settings.sandbox_timeout_seconds,
                output_bytes=settings.build.output_bytes,
                network="none",
                execution_evidence_root=unit.unit_root / "sandbox-evidence" / claim,
            )
        )
    if sandbox_executor is None:
        sandbox_doc = _sandbox_unavailable(
            settings, claim, "accepted non-native build has no pinned container image for sandbox execution")
    else:
        scratch_parent = unit.unit_root / "sandbox-scratch"
        try:
            # Measured for every finding: the sandbox reports a changed file as unavailable, but a file that is
            # missing or a link must fail the unit here.
            tree = accepted_tree(ws_file.workspace, ws_file.workspace_manifest)
            with copies.lease(claim, tree, scratch_parent / f"sandbox-{claim}", (), user="", extra=1):
                sandbox_doc = sandbox.run_non_native_poc_sandbox(
                    sandbox_executor,
                    ws_file,
                    tree=tree,
                    scratch_parent=scratch_parent,
                    scratch_directory=settings.build.scratch_directory,
                    answer=answer,
                    poc_source_text=source["text"],
                    claim_id=claim,
                    evidence_root=unit.unit_root / "sandbox-evidence" / claim,
                    timeout_seconds=settings.sandbox_timeout_seconds,
                    output_bytes=settings.build.output_bytes,
                    run_root=run_root,
                    execute_in_sandbox=settings.execute_in_sandbox,
                )
        except CopyDoesNotFit as exc:
            sandbox_doc = _sandbox_unavailable(settings, claim, str(exc))
    sandbox_ref = _write_json(unit, f"sandbox/{claim}.json", sandbox_doc)
    unit.job.events.write(
        "POC_SANDBOX_EXECUTED",
        claim_id=claim,
        status=sandbox_doc["status"],
        crash_reproduced=sandbox_doc["crash_reproduced"],
        negative_control_passed=sandbox_doc["negative_control_passed"],
    )
    return {"terminal": validated["terminal"], "record": None, "sandbox": sandbox_ref}


def _compile_candidate(unit: UnitContext, settings: PocGenerationSettings, services: Services,
                       builds: AcceptedBuilds, executors: dict[str, Any], copies: WorkspaceCopies, claim: str,
                       plan_entry: Mapping[str, Any], validated: Mapping[str, Any]) -> dict[str, Any]:
    run_root = unit.job.run_root
    located = builds.locate(plan_entry["sink"]["path"])
    if located.unit is None:
        return {"terminal": _terminal(NOT_APPLICABLE, located.reason), "record": None, "sandbox": None}
    build = located.unit
    source = read_bound_json(run_root, validated["source"])
    scratch_root = unit.unit_root / "scratch"
    try:
        target = scratch_root / claim
        with copies.lease(claim, builds.tree(build), target, (target,), user=build.image_user) as lease:
            scratch = buildcheck.prepare(builds, build, scratch_root, name=claim, poc_text=source["text"],
                                         settings=settings, synthesized_header=plan_entry.get("synthesized_header"),
                                         copies=lease)
            executor = services.executor(unit, settings, build, executors)
            outcome = buildcheck.check_build(executor, builds, build, scratch, settings, claim_id=claim)
            if not outcome.interrupted:
                lease.give_back(made=scratch.names.directory)
    except (RuntimeError, TimeoutError, OSError, ValueError) as exc:
        if isinstance(exc, IntegrityError):
            raise
        record = {"schema": buildcheck.COMPILE_SCHEMA, "claim_id": claim, "status": ARTIFACT_GENERATED,
                  "reason": f"the build image or workspace was unavailable: {type(exc).__name__}",
                  "execution_policy": "nothing is linked into an executable and nothing is run",
                  "build_unit": build.identity(), "steps": [], "objects": {}, "symbol_check": None,
                  "settings_sha256": settings.settings_sha256(), "gaps": [str(exc)[:200]]}
        return {"terminal": _terminal(ARTIFACT_GENERATED, record["reason"]),
                "record": _write_json(unit, f"compile/{claim}.json", record),
                "sandbox": None}
    unit.job.events.write("POC_COMPILE_CHECKED", claim_id=claim, status=outcome.status)
    sandbox_ref = None
    if settings.execute_in_sandbox and outcome.status == COMPILE_VERIFIED:
        sandbox_ws = unit.unit_root / "sandbox-scratch" / claim
        try:
            with copies.lease(claim, builds.tree(build), sandbox_ws, (sandbox_ws,), user=build.image_user) as lease:
                lease.fill(lambda: builds.materialize(build, sandbox_ws, file_limit=settings.build.workspace_file_limit))
                executor = services.executor(unit, settings, build, executors)
                answer = WriterAnswer.from_result({**validated["answer"], "claim": claim})
                sandbox_doc = sandbox.run_native_poc_sandbox(
                    executor,
                    build,
                    workspace_root=sandbox_ws,
                    scratch_directory=settings.build.scratch_directory,
                    answer=answer,
                    poc_source_text=source["text"],
                    claim_id=claim,
                    evidence_root=unit.unit_root / "sandbox-evidence" / claim,
                    timeout_seconds=settings.sandbox_timeout_seconds,
                    output_bytes=settings.build.output_bytes,
                    sanitizer_flags=settings.build.sanitizer_flags,
                    debug_flags=settings.build.debug_flags,
                    synthesized_header=plan_entry.get("synthesized_header"),
                    run_root=run_root,
                    execute_in_sandbox=settings.execute_in_sandbox,
                )
                parts = [sandbox_doc[name] for name in ("link_step", "trigger", "negative_control")]
                if sandbox_doc["status"] != "unavailable" and not any(part and part["timed_out"] for part in parts):
                    lease.give_back(made=settings.build.scratch_directory)
        except (CopyDoesNotFit, OSError) as exc:
            sandbox_doc = _sandbox_unavailable(settings, claim, f"the workspace copy was not possible: {exc}")
        sandbox_ref = _write_json(unit, f"sandbox/{claim}.json", sandbox_doc)
        unit.job.events.write(
            "POC_SANDBOX_EXECUTED",
            claim_id=claim,
            status=sandbox_doc["status"],
            crash_reproduced=sandbox_doc["crash_reproduced"],
            negative_control_passed=sandbox_doc["negative_control_passed"],
        )
    return {"terminal": _terminal(outcome.status, outcome.reason),
            "record": _write_json(unit, f"compile/{claim}.json", outcome.record),
            "sandbox": sandbox_ref}


def _package_candidate(run_root: Path, output_root: Path, settings: PocGenerationSettings, document: Mapping[str, Any],
                       item: Mapping[str, Any], plan_entry: Mapping[str, Any], written: Mapping[str, Any] | None,
                       validated: Mapping[str, Any], compiled: Mapping[str, Any]) -> dict[str, Any]:
    candidate = parse_candidates([item["candidate"]])[0]
    terminal = compiled.get("terminal") or validated.get("terminal") or plan_entry.get("terminal")
    status, reason = terminal["status"], terminal["reason"]
    compile_record = (read_bound_json(run_root, compiled["record"]) if compiled.get("record") else {})
    qualifications = list(dict.fromkeys([
        *plan_entry.get("brief_gaps", ()), *validated.get("gaps", ()), *compile_record.get("gaps", ()),
        *(f"unchecked trigger: {value}" for value in validated.get("unchecked_triggers", ())),
    ]))
    # The published candidate schema permits ten short gaps; full detail stays in the protected records.
    public_gaps = [gap[:300] for gap in qualifications]
    if len(public_gaps) > 10:
        public_gaps = [*public_gaps[:9], f"{len(qualifications) - 9} additional qualifications retained in "
                       "the protected plan/brief/validation/compile records"]
    row: dict[str, Any] = {
        "claim_id": candidate.claim_id, "package_id": candidate.package_id, "state": candidate.state,
        **nonexecution_assurance(),
        "judge_verdict": candidate.judge_verdict,
        "finding_package": {"finding_package_id": candidate.finding_package_id,
                            "sha256": candidate.finding_package_sha256},
        "poc_basis_sha256": candidate.poc_basis.sha256, "status": status, "reason": reason[:300],
        "description": describe(status, None, reason), "functions": None, "files": None, "brief": plan_entry["brief"],
        "writer_receipt": (written or {}).get("receipt"), "gaps": public_gaps}
    if status not in SOURCE_STATUSES or "answer" not in validated:
        return row
    answer = WriterAnswer.from_result({**validated["answer"], "claim": candidate.claim_id})
    source = read_bound_json(run_root, validated["source"])
    compile_record = (compile_record if compiled.get("record") else
                      {"schema": buildcheck.COMPILE_SCHEMA, "claim_id": candidate.claim_id, "status": status,
                       "reason": reason, "steps": [], "objects": {}, "symbol_check": None,
                       "execution_policy": "nothing is linked into an executable and nothing is run",
                       "build_unit": validated.get("build"), "gaps": list(validated.get("gaps", ())),
                       "diagnostics": list(validated.get("diagnostics", ())),
                       "settings_sha256": settings.settings_sha256()})
    compile_record = {**compile_record, "status": status, "reason": reason,
                      "gaps": [gap[:300] for gap in qualifications], "qualifications": qualifications,
                      "unchecked_triggers": list(validated.get("unchecked_triggers", ()))}
    if validated.get("static_check") is not None:
        compile_record["static_check"] = validated["static_check"]
    if validated.get("dropped_compiler_options"):
        compile_record["dropped_compiler_options"] = validated["dropped_compiler_options"]
    if plan_entry.get("synthesized_header"):
        compile_record["synthesized_header"] = plan_entry["synthesized_header"]
    sandbox_doc = read_bound_json(run_root, compiled["sandbox"]) if compiled.get("sandbox") else None
    facts = _facts(plan_entry)
    provenance = {
        "claim_id": candidate.claim_id, "package_id": candidate.package_id, "run_id": document["run_id"],
        "finding_package": row["finding_package"], "state": candidate.state, "judge_verdict": candidate.judge_verdict,
        "poc_basis_sha256": candidate.poc_basis.sha256, "brief_sha256": plan_entry["brief"]["sha256"],
        "package_sha256": plan_entry.get("package_sha256"), "source_sha256": validated["source_sha256"],
        "settings_sha256": settings.settings_sha256(), "status": status,
        "guidance_bundle_sha256": (written or {}).get("guidance_bundle_sha256"),
        "writer_receipt_sha256": ((written or {}).get("receipt") or {}).get("sha256"),
        "model": dict((written or {}).get("model") or {"provider": settings.writer.provider,
                                                       "model": settings.writer.model,
                                                       "reasoning": settings.writer.reasoning}),
        "upstream": document["upstream"], "source_tree": plan_entry.get("build"),
        "image": {"image_id": (plan_entry.get("build") or {}).get("image_id")}}
    files = write_candidate(
        run_root, output_root=output_root, candidate=candidate, finding=item["finding"], answer=answer, status=status, reason=reason,
        source_text=source["text"], language=source["language"], compile_record=compile_record,
        violations=validated.get("violations", []), policy_verdict=validated.get("policy_verdict", "not_evaluated"),
        provenance=provenance, facts=facts, sandbox_execution=sandbox_doc)
    row.update(files=files, description=describe(status, answer, reason),
               functions={"test_function": answer.test_name, "negative_control": answer.control_name,
                          "expected_observation": answer.expected_observation[:240]})
    return row


def _facts(plan_entry: Mapping[str, Any]) -> Mapping[str, Any] | None:
    brief = plan_entry.get("brief_facts")
    return brief if isinstance(brief, Mapping) else None
