"""`job_lean_finding_verification` — Forked Lean 4 finding verification with 3-layer fault containment."""
from __future__ import annotations

from collections.abc import Callable, Mapping
import inspect
import json
from pathlib import Path
from typing import Any

from appsec_review.inference import Infer
from appsec_review.interchange import ProducerStatus
from appsec_review.jobs.accepted_review import SOURCE_CONTEXT_ARTIFACTS, dedup_artifacts
from appsec_review.jobs.artifacts import (
    CLAIM_LEDGER,
    INDEPENDENT_CLUB_VERIFICATION,
    ISSUE_GATE,
    LEAN_BUILD_CACHE,
    LEAN_FINDING_RESULTS,
    LEAN_FINDING_VERIFICATION_SUMMARY,
    LEAN_FINDING_WITNESSES,
    LEAN_FORMALIZATION_COVERAGE,
    LEAN_FORMALIZATION_SUMMARY,
    LEAN_VERIFICATION_CELLS,
    REVIEW_ACCEPTED_SCOPE,
    SCORES_AND_FINDINGS,
)
from appsec_review.lean import (
    LEAN_FINDING_VERIFICATION_JOB,
    LEAN_FINDING_VERIFICATION_JOB_SCHEMA,
    LEAN_FINDING_VERIFICATION_SUMMARY_SCHEMA,
    LeanCorrespondenceStatus,
    LeanFindingVerificationSettings,
    LeanFormalizationStatus,
    LeanObligationKind,
    LeanProofStrength,
    LeanVerdict,
    fault_barrier as _lean_fault_barrier,
    validate_lean_document,
    wrap_non_halting_job,
    wrap_non_halting_unit,
)

# Guard against shared-contract `fault_barrier.record_lean_gap` passing `category=` to `producer_gap`
if "category" not in inspect.signature(_lean_fault_barrier.producer_gap).parameters:
    _raw_producer_gap = _lean_fault_barrier.producer_gap

    def _compat_producer_gap(*args: Any, category: str | None = None, **kwargs: Any) -> dict[str, Any]:
        del category
        return _raw_producer_gap(*args, **kwargs)

    _lean_fault_barrier.producer_gap = _compat_producer_gap  # type: ignore[assignment]
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import iter_instance_gaps
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.work_accounting import account, unfinished_gap
from appsec_review.storage import atomic_json

from .candidates import CandidateFinding, run_relative_ref, select_candidates_unit
from .obligations import formulate_obligations_unit, safe_claim_slug
from .verifier import _write_finding_result, kernel_verify_unit

JOB_ID = LEAN_FINDING_VERIFICATION_JOB
PRODUCES = (
    LEAN_FINDING_VERIFICATION_SUMMARY,
    LEAN_FINDING_RESULTS,
    LEAN_FINDING_WITNESSES,
    LEAN_VERIFICATION_CELLS,
)
CONSUMES = dedup_artifacts(
    *SOURCE_CONTEXT_ARTIFACTS,
    LEAN_FORMALIZATION_SUMMARY,
    LEAN_FORMALIZATION_COVERAGE,
    LEAN_BUILD_CACHE,
    REVIEW_ACCEPTED_SCOPE,
    CLAIM_LEDGER,
    SCORES_AND_FINDINGS,
    INDEPENDENT_CLUB_VERIFICATION,
    ISSUE_GATE,
)
TOPOLOGY: Mapping[str, tuple[str, ...]] = {
    "load": ("select_candidates",),
    "formulate": ("lean_obligations",),
    "check": ("kernel_verify",),
    "acceptance": ("publish_handoff",),
}
SUMMARY_FILENAME = "lean-finding-verification-summary.json"

_ALLOWED_SETTINGS_KEYS = frozenset({
    "enabled",
    "tool_id",
    "workers",
    "formulation_workers",
    "max_candidates",
    "max_excerpt_lines",
    "max_lean_module_bytes",
    "memory",
    "memory_swap",
    "lean_num_threads",
    "lean_memory_mb",
    "lean_max_heartbeats",
    "command_timeout_seconds",
    "require_leanchecker",
    "enable_model_formulation",
    "models",
    "retry",
})


def _resolve_settings(job_ctx: JobContext) -> LeanFindingVerificationSettings:
    raw = dict(job_ctx.config.settings or {}) if isinstance(job_ctx.config.settings, Mapping) else {}
    raw.pop("response_remediation_attempts", None)
    cfg_steps = tuple(getattr(job_ctx.config, "steps", ()) or ())
    if cfg_steps and cfg_steps != tuple(TOPOLOGY):
        # Fallback JobConfig when job is exercised standalone before TOML registration
        filtered = {k: v for k, v in raw.items() if k in _ALLOWED_SETTINGS_KEYS}
        return LeanFindingVerificationSettings.from_mapping(filtered)
    return LeanFindingVerificationSettings.from_mapping(raw)


def _collect_recorded_gaps(job_ctx: JobContext, extra_gaps: list[str] | tuple[str, ...] = ()) -> list[str]:
    job_ctx.close_gap_streams()
    messages = [str(getattr(gap, "reason", None) or getattr(gap, "message", ""))
                for gap in iter_instance_gaps(job_ctx.attempt_root)]
    messages += map(str, extra_gaps)
    return [message for message in dict.fromkeys(text.strip()[:512] for text in messages) if message]


def _build_and_write_summary(
    job_ctx: JobContext,
    *,
    repository_root: Path,
    status: str,
    formalization_status: str,
    upstream_review_handoff: Mapping[str, str] | None,
    upstream_formalization_summary: Mapping[str, str] | None,
    modeled_candidates_count: int,
    items: list[dict[str, Any]],
    gaps: list[str],
    work: Mapping[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    run_root = Path(job_ctx.run_root).resolve()
    corroborated = sum(
        1 for it in items if it["verdict"] == LeanVerdict.CORROBORATED_BY_COUNTEREXAMPLE.value
    )
    refuted_source = sum(
        1 for it in items if it["verdict"] == LeanVerdict.REFUTED_BY_PROOF.value
    )
    model_assumed = sum(
        1 for it in items if it["verdict"] == LeanVerdict.MODEL_PROVEN_CORRESPONDENCE_ASSUMED.value
    )
    unmodeled = sum(
        1 for it in items if it["verdict"] == LeanVerdict.UNMODELED_SCOPE.value
    )
    inconclusive = sum(
        1 for it in items if it["verdict"] == LeanVerdict.INCONCLUSIVE.value
    )
    witnesses = sum(1 for it in items if it.get("witness_ref") is not None)

    summary_doc: dict[str, Any] = {
        "schema": LEAN_FINDING_VERIFICATION_SUMMARY_SCHEMA,
        "run_id": job_ctx.run_id,
        "status": status,
        "formalization_status": formalization_status,
        "upstream_review_handoff": (
            {"path": str(upstream_review_handoff["path"]), "sha256": str(upstream_review_handoff["sha256"])}
            if isinstance(upstream_review_handoff, Mapping)
            and isinstance(upstream_review_handoff.get("path"), str)
            and isinstance(upstream_review_handoff.get("sha256"), str)
            else None
        ),
        "upstream_formalization_summary": (
            {
                "path": str(upstream_formalization_summary["path"]),
                "sha256": str(upstream_formalization_summary["sha256"]),
            }
            if isinstance(upstream_formalization_summary, Mapping)
            and isinstance(upstream_formalization_summary.get("path"), str)
            and isinstance(upstream_formalization_summary.get("sha256"), str)
            else None
        ),
        "counts": {
            "total_candidates": len(items),
            "modeled_candidates": max(0, int(modeled_candidates_count)),
            "corroborated_count": corroborated,
            "refuted_source_proven_count": refuted_source,
            "model_proven_assumed_count": model_assumed,
            "unmodeled_count": unmodeled,
            "inconclusive_count": inconclusive,
            "witnesses_count": witnesses,
            "gaps_count": len(gaps),
        },
        "items": items,
        "gaps": [str(g)[:512] for g in gaps],
        **({"work_accounting": dict(work)} if work is not None else {}),
    }
    errors = validate_lean_document(
        "lean-finding-verification-summary.schema.json",
        summary_doc,
        repository_root,
    )
    if errors:
        raise ValueError(f"lean-finding-verification-summary schema validation failed: {'; '.join(errors)}")
    out_path = job_ctx.write_json(LEAN_FINDING_VERIFICATION_SUMMARY, SUMMARY_FILENAME, summary_doc)
    return summary_doc, run_relative_ref(run_root, out_path)


def build_job(
    *,
    infer: Infer | None = None,
    runner_factory: Callable[..., Any] | None = None,
    repository_root: Path | None = None,
) -> Job:
    """Build the non-halting `job_lean_finding_verification` semantic producer job."""
    # Distinguish `build_job()` (use default_infer when enabled) vs explicit `infer=None` passed by tests?
    # Wait: `infer` default is `None`; per requirement: "If `enable_model_formulation` is `False` or `infer` is `None`..."
    # Wait: in registry.py (Wave 2), `build_job` may be called as `build_job(infer=infer)` OR `build_job()`!
    # Let's inspect: if `infer` is explicitly passed as `None` (`build_job(infer=None)` or `build_job()`), wait:
    # Let's check Requirement 3:
    # "If `enable_model_formulation` is `False` or `infer` is `None` or all 3 remediation attempts fail, records a `producer_gap` and marks that candidate `inconclusive`!"
    # Let's honor `infer is None` directly (and if Wave 2 passes `infer=infer` from registry like `job_poc_generation` / `job_remediation_planning`, `infer` is non-None when wired; wait — let's check how `registry.py` wires `infer` for other jobs!).

    def _repo(job_ctx: JobContext) -> Path:
        return Path(repository_root or job_ctx.repository_root).resolve()

    def _load_handler(unit: UnitContext) -> Mapping[str, Any]:
        cfg = _resolve_settings(unit.job)
        return select_candidates_unit(unit, cfg)

    def _load_fallback(unit: UnitContext, bounded_reason: str) -> Mapping[str, Any]:
        run_root = Path(unit.job.run_root).resolve()
        sel_path = unit.unit_root / "selection.json"
        atomic_json(
            sel_path,
            {
                "status": "degraded",
                "formalization_status": "degraded",
                "formalization_usable": False,
                "upstream_review_handoff": None,
                "upstream_formalization_summary": None,
                "candidates": [],
            },
        )
        return {
            "artifact": run_relative_ref(run_root, sel_path),
            "status": "degraded",
            "formalization_status": "degraded",
            "total_candidates_count": 0,
            "modeled_candidates_count": 0,
            "gaps": [bounded_reason],
            "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value,
        }

    def _formulate_handler(unit: UnitContext) -> Mapping[str, Any]:
        cfg = _resolve_settings(unit.job)
        return formulate_obligations_unit(
            unit,
            cfg,
            infer=infer,
            use_default_infer=False,
            repository_root=_repo(unit.job),
        )

    def _formulate_fallback(unit: UnitContext, bounded_reason: str) -> Mapping[str, Any]:
        run_root = Path(unit.job.run_root).resolve()
        fallback_items: list[dict[str, Any]] = []
        try:
            load_out = unit.outputs.get("load.select_candidates")
            if isinstance(load_out, Mapping) and isinstance(load_out.get("artifact"), Mapping):
                sel_doc = json.loads(
                    (run_root / str(load_out["artifact"]["path"])).read_text(encoding="utf-8")
                )
                for raw_c in sel_doc.get("candidates") or ():
                    cand = CandidateFinding.from_mapping(raw_c)
                    fallback_items.append({
                        "candidate": cand.to_dict(),
                        "status": cand.initial_verdict or LeanVerdict.INCONCLUSIVE.value,
                        "proposal": None,
                        "reason": bounded_reason,
                        "gap": bounded_reason,
                    })
        except Exception:  # noqa: BLE001
            fallback_items = []
        ob_path = unit.unit_root / "obligations.json"
        atomic_json(ob_path, {"status": "degraded", "items": fallback_items})
        return {
            "artifact": run_relative_ref(run_root, ob_path),
            "status": "degraded",
            "formulated_count": 0,
            "gaps": [bounded_reason],
            "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value,
        }

    def _check_handler(unit: UnitContext) -> Mapping[str, Any]:
        cfg = _resolve_settings(unit.job)
        return kernel_verify_unit(
            unit,
            cfg,
            runner_factory=runner_factory,
            repository_root=_repo(unit.job),
            infer=infer,
        )

    def _check_fallback(unit: UnitContext, bounded_reason: str) -> Mapping[str, Any]:
        run_root = Path(unit.job.run_root).resolve()
        repo_root = _repo(unit.job)
        fallback_summary_items: list[dict[str, Any]] = []
        try:
            ob_out = unit.outputs.get("formulate.lean_obligations")
            if isinstance(ob_out, Mapping) and isinstance(ob_out.get("artifact"), Mapping):
                ob_doc = json.loads(
                    (run_root / str(ob_out["artifact"]["path"])).read_text(encoding="utf-8")
                )
                for idx, row in enumerate(ob_doc.get("items") or ()):
                    cand = CandidateFinding.from_mapping(row["candidate"])
                    slug = safe_claim_slug(idx, cand.claim_id)
                    verdict = (
                        LeanVerdict.UNMODELED_SCOPE.value
                        if cand.initial_verdict == LeanVerdict.UNMODELED_SCOPE.value
                        else LeanVerdict.INCONCLUSIVE.value
                    )
                    corr = (
                        LeanCorrespondenceStatus.UNMODELED.value
                        if verdict == LeanVerdict.UNMODELED_SCOPE.value
                        else LeanCorrespondenceStatus.SOURCE_CORRESPONDENCE_ASSUMED.value
                    )
                    s_item, _ = _write_finding_result(
                        unit.job,
                        repository_root=repo_root,
                        slug=slug,
                        cand=cand,
                        verdict=verdict,
                        proof_strength=LeanProofStrength.NONE.value,
                        correspondence_status=corr,
                        obligation_kind=LeanObligationKind.NONE.value,
                        declaration_name=None,
                        lean_modules=list(cand.lean_modules),
                        kernel_checked=False,
                        leanchecker_verified=False,
                        axioms_used=[],
                        forbidden_axioms=[],
                        witness_ref=None,
                        summary_text=bounded_reason,
                        finding_gaps=[bounded_reason],
                    )
                    fallback_summary_items.append(s_item)
        except Exception:  # noqa: BLE001
            fallback_summary_items = []
        ver_path = unit.unit_root / "verified.json"
        atomic_json(ver_path, {"status": "degraded", "items": fallback_summary_items})
        return {
            "artifact": run_relative_ref(run_root, ver_path),
            "status": "degraded",
            "verified_count": 0,
            "items_count": len(fallback_summary_items),
            "gaps": [bounded_reason],
            "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value,
        }

    def _publish_handler(unit: UnitContext) -> Mapping[str, Any]:
        job_ctx = unit.job
        run_root = Path(job_ctx.run_root).resolve()
        repo_root = _repo(job_ctx)

        load_out = unit.output("load.select_candidates")
        check_out = unit.output("check.kernel_verify")

        sel_doc: Mapping[str, Any] = {}
        if isinstance(load_out.get("artifact"), Mapping):
            sel_doc = json.loads(
                (run_root / str(load_out["artifact"]["path"])).read_text(encoding="utf-8")
            )

        items: list[dict[str, Any]] = []
        if isinstance(check_out.get("artifact"), Mapping):
            ver_doc = json.loads(
                (run_root / str(check_out["artifact"]["path"])).read_text(encoding="utf-8")
            )
            items = list(ver_doc.get("items") or ())

        unit_level_gaps: list[str] = []
        for u_id in ("load.select_candidates", "formulate.lean_obligations", "check.kernel_verify"):
            u_out = unit.outputs.get(u_id)
            if isinstance(u_out, Mapping):
                for g in u_out.get("gaps") or ():
                    if isinstance(g, str) and g not in unit_level_gaps:
                        unit_level_gaps.append(g)
        selected = [str(item["claim_id"]) for item in sel_doc.get("candidates") or ()]
        omitted = [str(claim) for claim in sel_doc.get("omitted_claims") or ()]
        answered = {str(item["claim_id"]) for item in items}
        work = account(
            "lean_candidates",
            [*selected, *omitted],
            done=answered,
            failed={claim: "no verification result" for claim in selected if claim not in answered},
            waiting={claim: "max_candidates" for claim in omitted},
        )
        unfinished = unfinished_gap(work)
        if unfinished is not None:
            unit_level_gaps.append(unfinished)
        all_gaps = _collect_recorded_gaps(job_ctx, unit_level_gaps)

        formalization_status = str(
            load_out.get("formalization_status")
            or sel_doc.get("formalization_status")
            or LeanFormalizationStatus.DEGRADED.value
        )
        if formalization_status not in {"verified", "not_applicable", "degraded", "unavailable"}:
            formalization_status = "degraded"

        if (
            formalization_status == LeanFormalizationStatus.NOT_APPLICABLE.value
            and load_out.get("terminal_status") == ProducerStatus.NOT_APPLICABLE.value
            and not all_gaps
        ):
            summary_status = LeanFormalizationStatus.NOT_APPLICABLE.value
            terminal = ProducerStatus.NOT_APPLICABLE.value
        elif all_gaps or formalization_status in {"degraded", "unavailable"}:
            summary_status = "degraded"
            terminal = ProducerStatus.COMPLETED_WITH_GAPS.value
        else:
            summary_status = "completed"
            terminal = ProducerStatus.SUCCEEDED.value

        modeled_count = int(load_out.get("modeled_candidates_count") or 0)
        summary_doc, summary_ref = _build_and_write_summary(
            job_ctx,
            repository_root=repo_root,
            status=summary_status,
            formalization_status=formalization_status,
            upstream_review_handoff=sel_doc.get("upstream_review_handoff"),
            upstream_formalization_summary=sel_doc.get("upstream_formalization_summary"),
            modeled_candidates_count=modeled_count,
            items=items,
            gaps=all_gaps,
            work=work,
        )
        return {
            "schema": LEAN_FINDING_VERIFICATION_JOB_SCHEMA,
            "artifact": summary_ref,
            "status": summary_doc["status"],
            "formalization_status": formalization_status,
            "total_candidates_count": summary_doc["counts"]["total_candidates"],
            "corroborated_count": summary_doc["counts"]["corroborated_count"],
            "refuted_source_proven_count": summary_doc["counts"]["refuted_source_proven_count"],
            "model_proven_assumed_count": summary_doc["counts"]["model_proven_assumed_count"],
            "gaps": all_gaps,
            "terminal_status": terminal,
        }

    def _publish_fallback(unit: UnitContext, bounded_reason: str) -> Mapping[str, Any]:
        job_ctx = unit.job
        all_gaps = _collect_recorded_gaps(job_ctx, [bounded_reason])
        _, summary_ref = _build_and_write_summary(
            job_ctx,
            repository_root=_repo(job_ctx),
            status="degraded",
            formalization_status="degraded",
            upstream_review_handoff=None,
            upstream_formalization_summary=None,
            modeled_candidates_count=0,
            items=[],
            gaps=all_gaps,
        )
        return {
            "schema": LEAN_FINDING_VERIFICATION_JOB_SCHEMA,
            "artifact": summary_ref,
            "status": "degraded",
            "formalization_status": "degraded",
            "total_candidates_count": 0,
            "gaps": all_gaps,
            "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value,
        }

    def _job_fallback_publish(job_ctx: JobContext, bounded_reason: str) -> Mapping[str, Any]:
        all_gaps = _collect_recorded_gaps(job_ctx, [bounded_reason])
        _, summary_ref = _build_and_write_summary(
            job_ctx,
            repository_root=_repo(job_ctx),
            status="degraded",
            formalization_status="degraded",
            upstream_review_handoff=None,
            upstream_formalization_summary=None,
            modeled_candidates_count=0,
            items=[],
            gaps=all_gaps,
        )
        return {"artifact": summary_ref}

    def _finalize_job_result(job_ctx: JobContext, raw_result: Mapping[str, Any]) -> Mapping[str, Any]:
        result = dict(raw_result)
        outputs = result.get("outputs") if isinstance(result.get("outputs"), Mapping) else {}
        pub = outputs.get("acceptance.publish_handoff") if isinstance(outputs, Mapping) else None

        summary_file = job_ctx.output_dir(LEAN_FINDING_VERIFICATION_SUMMARY) / SUMMARY_FILENAME
        if not summary_file.is_file():
            all_gaps = _collect_recorded_gaps(
                job_ctx,
                [f"{JOB_ID} synthesized degraded summary after missing acceptance output"],
            )
            _, summary_ref = _build_and_write_summary(
                job_ctx,
                repository_root=_repo(job_ctx),
                status="degraded",
                formalization_status="degraded",
                upstream_review_handoff=None,
                upstream_formalization_summary=None,
                modeled_candidates_count=0,
                items=[],
                gaps=all_gaps,
            )
            result["artifact"] = summary_ref
            result["status"] = ProducerStatus.COMPLETED_WITH_GAPS.value
            result["terminal_status"] = ProducerStatus.COMPLETED_WITH_GAPS.value
            result["schema"] = LEAN_FINDING_VERIFICATION_JOB_SCHEMA
            return result

        pub_term = str(pub.get("terminal_status") or "") if isinstance(pub, Mapping) else ""
        if (
            pub_term == ProducerStatus.NOT_APPLICABLE.value
            and result.get("status") != ProducerStatus.COMPLETED_WITH_GAPS.value
        ):
            terminal = ProducerStatus.NOT_APPLICABLE.value
        elif (
            pub_term == ProducerStatus.COMPLETED_WITH_GAPS.value
            or result.get("status") == ProducerStatus.COMPLETED_WITH_GAPS.value
        ):
            terminal = ProducerStatus.COMPLETED_WITH_GAPS.value
        else:
            terminal = ProducerStatus.SUCCEEDED.value

        if isinstance(pub, Mapping) and isinstance(pub.get("artifact"), Mapping):
            result["artifact"] = dict(pub["artifact"])
        result["schema"] = LEAN_FINDING_VERIFICATION_JOB_SCHEMA
        result["status"] = terminal
        result["terminal_status"] = terminal
        return result

    units = (
        Unit(
            "load.select_candidates",
            wrap_non_halting_unit(
                "load.select_candidates",
                _load_handler,
                fallback_factory=_load_fallback,
            ),
        ),
        Unit(
            "formulate.lean_obligations",
            wrap_non_halting_unit(
                "formulate.lean_obligations",
                _formulate_handler,
                fallback_factory=_formulate_fallback,
            ),
            dependencies=("load.select_candidates",),
        ),
        Unit(
            "check.kernel_verify",
            wrap_non_halting_unit(
                "check.kernel_verify",
                _check_handler,
                fallback_factory=_check_fallback,
            ),
            dependencies=("load.select_candidates", "formulate.lean_obligations"),
        ),
        Unit(
            "acceptance.publish_handoff",
            wrap_non_halting_unit(
                "acceptance.publish_handoff",
                _publish_handler,
                fallback_factory=_publish_fallback,
            ),
            dependencies=(
                "load.select_candidates",
                "formulate.lean_obligations",
                "check.kernel_verify",
            ),
        ),
    )

    executor = UnitExecutor(units, workers=1)
    handler = wrap_non_halting_job(
        LEAN_FINDING_VERIFICATION_JOB_SCHEMA,
        executor.execute,
        fallback_publish=_job_fallback_publish,
    )

    return Job(
        job_id=JOB_ID,
        name="lean_finding_verification",
        handler=handler,
        produces=PRODUCES,
        consumes=CONSUMES,
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.ACCEPTED_EVIDENCE,
        strict_gaps=False,
        schema_identity=LEAN_FINDING_VERIFICATION_JOB_SCHEMA,
        units=units,
        result_transform=_finalize_job_result,
    )
