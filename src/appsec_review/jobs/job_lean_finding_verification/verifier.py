"""Offline `tool-lean` kernel checking, `leanchecker` replay, axiom audit, and sound epistemic verdicts."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import replace
import inspect
import json
import os
from pathlib import Path
import re
import shutil
import stat
import threading
from typing import Any

from appsec_review.guidance.workers import publish_worker_guidance
from appsec_review.inference import Infer, ModelRequest
from appsec_review.inference.refusal_fallback import RefusalFallback, refusal_fallback_of, with_refusals
from appsec_review.inference.response_contract import compile_response_contract
from appsec_review.interchange import ProducerStatus
from appsec_review.jobs.artifacts import (
    LEAN_BUILD_CACHE,
    LEAN_FINDING_RESULTS,
    LEAN_FINDING_WITNESSES,
    LEAN_FORMALIZATION_COVERAGE,
    LEAN_VERIFICATION_CELLS,
)
from appsec_review.lean import (
    ALLOWED_STANDARD_AXIOMS,
    FORBIDDEN_AXIOMS,
    FORBIDDEN_SAFETY_PROOF_TACTICS,
    LEAN_COUNTEREXAMPLE_WITNESS_SCHEMA,
    LEAN_FINDING_RESULT_SCHEMA,
    LEAN_OBLIGATION_PROPOSAL_SCHEMA,
    LeanContainerRunner,
    LeanCorrespondenceStatus,
    LeanFindingVerificationSettings,
    LeanFormalizationStatus,
    LeanObligationKind,
    LeanProofStrength,
    LeanVerdict,
    parse_print_axioms,
    record_lean_gap,
    safe_item_call,
    validate_lean_document,
)
from appsec_review.lean.runner import ExecutorFactory, fleet_or_local
from appsec_review.runtime import execution_safety as safety
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.units import UnitContext
from appsec_review.storage import atomic_json
from appsec_review.storage.shared import PublicationThreadPoolExecutor

from .candidates import (
    CandidateFinding,
    classify_safety_correspondence,
    index_coverage_files,
    run_relative_ref,
)
from .obligations import (
    CELL_RECEIPT_SCHEMA,
    WORKER_ID,
    WORKER_ROLE,
    _read_source_lines_by_path,
    _select_modules_for_candidate,
    discover_lean_modules,
    find_unsafe_lean_constructs,
    fit_source_excerpts,
    locate_lake_package_root,
    measured,
    safe_claim_slug,
    slice_bounded_source_windows,
    strip_lean_comments,
    validate_obligation_proposal,
)

CHECK_FILENAME = "_AppsecFindingCheck.lean"


def _make_writable_tree(root: Path) -> None:
    """Ensure copied files from a sealed (`0o444`/`0o555`) cache directory are writable in scratch."""
    for dirpath, dirnames, filenames in os.walk(root):
        dpath = Path(dirpath)
        try:
            os.chmod(dpath, stat.S_IMODE(dpath.lstat().st_mode) | 0o700)
        except OSError:
            pass
        for dname in dirnames:
            sub = dpath / dname
            if not sub.is_symlink():
                try:
                    os.chmod(sub, stat.S_IMODE(sub.lstat().st_mode) | 0o700)
                except OSError:
                    pass
        for fname in filenames:
            fpath = dpath / fname
            if not fpath.is_symlink():
                try:
                    os.chmod(fpath, stat.S_IMODE(fpath.lstat().st_mode) | 0o600)
                except OSError:
                    pass


def _load_resolved_config_doc(run_root: Path) -> Mapping[str, Any] | None:
    for rel in (
        Path("data") / "configuration" / "resolved.json",
        Path("data") / "configuration" / "resolved-configuration.json",
    ):
        cfg_file = Path(run_root) / rel
        if cfg_file.is_file():
            try:
                loaded = json.loads(cfg_file.read_text(encoding="utf-8"))
                if isinstance(loaded, Mapping):
                    return loaded
            except (OSError, ValueError):
                continue
    return None


def build_lean_runner(
    job_ctx: JobContext,
    settings: LeanFindingVerificationSettings,
    *,
    repository_root: Path,
    runner_factory: Callable[..., Any] | None = None,
    executor_factory: ExecutorFactory = fleet_or_local,
) -> Any:
    if runner_factory is not None:
        sig = inspect.signature(runner_factory)
        params = list(sig.parameters.values())
        has_varkw = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params)
        if has_varkw or any(
            p.name in {"repository_root", "run_root", "settings", "job_ctx"}
            for p in params
            if p.kind in {inspect.Parameter.KEYWORD_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD}
        ):
            available_kw = {
                "repository_root": repository_root,
                "run_root": job_ctx.run_root,
                "settings": settings,
                "job_ctx": job_ctx,
            }
            accepted_kw = (
                available_kw
                if has_varkw
                else {k: v for k, v in available_kw.items() if k in sig.parameters}
            )
            if accepted_kw:
                return runner_factory(**accepted_kw)
        pos_params = [
            p
            for p in params
            if p.kind in {inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD}
        ]
        if len(pos_params) >= 2:
            return runner_factory(job_ctx, settings)
        if len(pos_params) == 1:
            return runner_factory(job_ctx)
        return runner_factory()

    return LeanContainerRunner(
        repository_root=repository_root,
        run_root=job_ctx.run_root,
        resolved_config=_load_resolved_config_doc(job_ctx.run_root),
        tool_id=settings.tool_id,
        memory=settings.memory,
        memory_swap=settings.memory_swap,
        lean_num_threads=settings.lean_num_threads,
        lean_memory_mb=settings.lean_memory_mb,
        lean_max_heartbeats=settings.lean_max_heartbeats,
        executor_factory=executor_factory,
    )


def render_obligation_check_module(
    *,
    lean_imports: list[str],
    lean_source: str,
    declaration_name: str,
) -> str:
    header_lines = [f"import {mod}" for mod in dict.fromkeys(lean_imports) if mod]
    parts = []
    if header_lines:
        parts.append("\n".join(header_lines))
    parts.append(lean_source.strip())
    parts.append(f"#print axioms {declaration_name}")
    return "\n\n".join(parts) + "\n"


def _resolve_declaration_axioms(
    axioms_map: Mapping[str, tuple[str, ...]],
    declaration_name: str,
) -> tuple[bool, tuple[str, ...]]:
    if declaration_name in axioms_map:
        return True, axioms_map[declaration_name]
    suffix = f".{declaration_name}"
    matches = [val for key, val in axioms_map.items() if key.endswith(suffix)]
    if len(matches) == 1:
        return True, matches[0]
    return False, ()


def _write_finding_result(
    job_ctx: JobContext,
    *,
    repository_root: Path,
    slug: str,
    cand: CandidateFinding,
    verdict: str,
    proof_strength: str,
    correspondence_status: str,
    obligation_kind: str,
    declaration_name: str | None,
    lean_modules: list[str],
    kernel_checked: bool,
    leanchecker_verified: bool,
    axioms_used: list[str],
    forbidden_axioms: list[str],
    witness_ref: dict[str, str] | None,
    summary_text: str,
    finding_gaps: list[str],
) -> tuple[dict[str, Any], dict[str, str]]:
    run_root = Path(job_ctx.run_root).resolve()
    named_gaps = [str(gap)[:512] for gap in (*finding_gaps, *cand.source_gaps)]
    if len(named_gaps) > 32:
        named_gaps = [*named_gaps[:31], f"{len(named_gaps) - 31} more gaps"]
    result_doc: dict[str, Any] = {
        "schema": LEAN_FINDING_RESULT_SCHEMA,
        "run_id": job_ctx.run_id,
        "claim_id": cand.claim_id,
        "finding_package_id": cand.finding_package_id,
        "finding_package_sha256": cand.finding_package_sha256,
        "verdict": verdict,
        "proof_strength": proof_strength,
        "correspondence_status": correspondence_status,
        "obligation_kind": obligation_kind,
        "declaration_name": declaration_name[:128] if isinstance(declaration_name, str) and declaration_name else None,
        "lean_modules": [str(m)[:128] for m in lean_modules[:32]],
        "affected_files": list(cand.affected_files),
        "kernel_checked": bool(kernel_checked),
        "leanchecker_verified": bool(leanchecker_verified),
        "axioms_used": [str(a)[:128] for a in axioms_used[:32]],
        "forbidden_axioms": [str(a)[:128] for a in forbidden_axioms[:32]],
        "witness_ref": witness_ref,
        "summary": (str(summary_text).strip() or f"Lean verification verdict: {verdict}")[:2000],
        "gaps": named_gaps,
    }
    errors = validate_lean_document("lean-finding-result.schema.json", result_doc, repository_root)
    if errors:
        raise ValueError(f"lean-finding-result schema validation failed: {'; '.join(errors)}")
    result_path = job_ctx.write_json(LEAN_FINDING_RESULTS, f"{slug}.json", result_doc)
    ref = run_relative_ref(run_root, result_path)
    summary_item = {
        "claim_id": cand.claim_id,
        "finding_package_id": cand.finding_package_id,
        "finding_package_sha256": cand.finding_package_sha256,
        "verdict": verdict,
        "proof_strength": proof_strength,
        "correspondence_status": correspondence_status,
        "result_ref": ref,
        "witness_ref": witness_ref,
    }
    return summary_item, ref


def kernel_verify_unit(
    unit: UnitContext,
    settings: LeanFindingVerificationSettings,
    *,
    runner_factory: Callable[..., Any] | None,
    repository_root: Path,
    infer: Infer | None = None,
) -> dict[str, Any]:
    """Execute ``check.kernel_verify``."""
    job_ctx = unit.job
    run_root = Path(job_ctx.run_root).resolve()
    ob_out = unit.output("formulate.lean_obligations")

    if (
        ob_out.get("terminal_status") == ProducerStatus.NOT_APPLICABLE.value
        or ob_out.get("status") == LeanFormalizationStatus.NOT_APPLICABLE.value
    ):
        ver_path = unit.unit_root / "verified.json"
        atomic_json(ver_path, {"status": "not_applicable", "items": []})
        return {
            "artifact": run_relative_ref(run_root, ver_path),
            "status": "not_applicable",
            "verified_count": 0,
            "gaps": [],
            "terminal_status": ProducerStatus.NOT_APPLICABLE.value,
        }

    ob_doc = json.loads((run_root / str(ob_out["artifact"]["path"])).read_text(encoding="utf-8"))
    raw_items = list(ob_doc.get("items") or ())

    cov_doc: Mapping[str, Any] | None = None
    cov_inputs = job_ctx.inputs(LEAN_FORMALIZATION_COVERAGE)
    if cov_inputs:
        try:
            loaded_cov = cov_inputs[0].read_json()
            if isinstance(loaded_cov, Mapping):
                cov_doc = loaded_cov
        except (OSError, ValueError):
            cov_doc = None
    coverage_by_path = index_coverage_files(cov_doc)

    cache_dirs = job_ctx.dir_inputs(LEAN_BUILD_CACHE)
    lake_root = locate_lake_package_root(cache_dirs[0].path) if cache_dirs else None

    needs_runner = any(
        isinstance(item.get("proposal"), Mapping)
        and item["proposal"].get("disposition") == "formulated"
        for item in raw_items
    )
    runner = (
        build_lean_runner(
            job_ctx,
            settings,
            repository_root=repository_root,
            runner_factory=runner_factory,
        )
        if needs_runner
        else None
    )

    unit_gaps: list[str] = []
    repair_lock = threading.Lock()
    repair_context_cache: dict[str, Any] = {}

    def _get_repair_context() -> dict[str, Any]:
        with repair_lock:
            if repair_context_cache:
                return repair_context_cache
            profile = settings.models["default"]
            g_prompt, g_sha = publish_worker_guidance(
                repository_root,
                run_root,
                WORKER_ID,
                model={
                    "provider": profile.provider,
                    "model": profile.model,
                    "reasoning": profile.reasoning,
                },
            )
            all_mods = (
                discover_lean_modules(lake_root, max_module_bytes=settings.max_lean_module_bytes)
                if lake_root is not None
                else {}
            )
            formulated_cands = [
                CandidateFinding.from_mapping(it["candidate"])
                for it in raw_items
                if isinstance(it.get("proposal"), Mapping) and it["proposal"].get("disposition") == "formulated"
            ]
            wanted_paths = sorted({p for c in formulated_cands for p in c.affected_files})
            src_lines = _read_source_lines_by_path(job_ctx, wanted_paths)
            laws_by_id = {
                str(entry.get("law_id")): dict(entry)
                for entry in ((cov_doc or {}).get("laws") or ())
                if isinstance(entry, Mapping) and isinstance(entry.get("law_id"), str)
            }
            repair_context_cache.update({
                "profile": profile,
                "guidance_prompt": g_prompt,
                "guidance_sha256": g_sha,
                "all_modules": all_mods,
                "available_modules": frozenset(all_mods.keys()),
                "source_lines_by_path": src_lines,
                "laws_by_id": laws_by_id,
            })
            return repair_context_cache

    def _verify_one(idx: int, item: Mapping[str, Any]) -> tuple[dict[str, Any], str | None]:
        cand = CandidateFinding.from_mapping(item["candidate"])
        slug = safe_claim_slug(idx, cand.claim_id)
        proposal = item.get("proposal") if isinstance(item.get("proposal"), Mapping) else None
        status_hint = str(item.get("status") or "")

        whole_eligible, computed_corr = classify_safety_correspondence(
            cand.affected_files,
            cand.line_spans,
            coverage_by_path,
        )

        # Case 1: Pre-classified unmodeled_scope or LLM-classified unmodeled_scope
        if (
            cand.initial_verdict == LeanVerdict.UNMODELED_SCOPE.value
            or status_hint == LeanVerdict.UNMODELED_SCOPE.value
            or (proposal is not None and proposal.get("disposition") == "unmodeled_scope")
        ):
            summary_msg = (
                str(proposal["rationale"])
                if proposal is not None and proposal.get("rationale")
                else (cand.initial_summary or "Finding lies outside modeled Lean formalization coverage.")
            )
            s_item, _ = _write_finding_result(
                job_ctx,
                repository_root=repository_root,
                slug=slug,
                cand=cand,
                verdict=LeanVerdict.UNMODELED_SCOPE.value,
                proof_strength=LeanProofStrength.NONE.value,
                correspondence_status=LeanCorrespondenceStatus.UNMODELED.value,
                obligation_kind=LeanObligationKind.NONE.value,
                declaration_name=None,
                lean_modules=list(cand.lean_modules),
                kernel_checked=False,
                leanchecker_verified=False,
                axioms_used=[],
                forbidden_axioms=[],
                witness_ref=None,
                summary_text=summary_msg,
                finding_gaps=[],
            )
            return s_item, None

        # Case 2: Insufficient specification or prior formulation inconclusive
        if proposal is None or proposal.get("disposition") != "formulated":
            reason_msg = (
                str(proposal["rationale"])
                if proposal is not None and proposal.get("rationale")
                else str(item.get("reason") or cand.initial_summary or "Obligation could not be formulated.")
            )
            f_gaps = (
                [str(item["gap"])]
                if isinstance(item.get("gap"), str) and item["gap"]
                else []
            )
            s_item, _ = _write_finding_result(
                job_ctx,
                repository_root=repository_root,
                slug=slug,
                cand=cand,
                verdict=LeanVerdict.INCONCLUSIVE.value,
                proof_strength=LeanProofStrength.NONE.value,
                correspondence_status=computed_corr,
                obligation_kind=LeanObligationKind.NONE.value,
                declaration_name=None,
                lean_modules=list(cand.lean_modules),
                kernel_checked=False,
                leanchecker_verified=False,
                axioms_used=[],
                forbidden_axioms=[],
                witness_ref=None,
                summary_text=reason_msg,
                finding_gaps=f_gaps,
            )
            return s_item, None

        # Case 3: Formulated Lean obligation -> pre-check + offline tool-lean kernel check
        ob_kind = str(proposal["obligation_kind"])
        decl_name = str(proposal["declaration_name"])
        lean_src = str(proposal["lean_source"])
        lean_imports = [str(m) for m in (proposal.get("lean_imports") or ())]
        effective_modules = list(dict.fromkeys([*lean_imports, *cand.lean_modules]))

        static_violations = find_unsafe_lean_constructs(lean_src, obligation_kind=ob_kind)
        cleaned_code = strip_lean_comments(lean_src)
        forbidden_tactics_hit = [
            tok.strip()
            for tok in FORBIDDEN_SAFETY_PROOF_TACTICS
            if (
                re.search(rf"\b{re.escape(tok.strip())}\b", cleaned_code)
                if tok.strip().isidentifier()
                else (tok in cleaned_code)
            )
        ]
        if static_violations or (ob_kind == LeanObligationKind.SAFETY_THEOREM.value and forbidden_tactics_hit):
            reasons = [*static_violations]
            for tac in forbidden_tactics_hit:
                msg_t = f"forbidden tactic/keyword `{tac}` in obligation"
                if msg_t not in reasons:
                    reasons.append(msg_t)
            s_item, _ = _write_finding_result(
                job_ctx,
                repository_root=repository_root,
                slug=slug,
                cand=cand,
                verdict=LeanVerdict.INCONCLUSIVE.value,
                proof_strength=LeanProofStrength.NONE.value,
                correspondence_status=computed_corr,
                obligation_kind=ob_kind,
                declaration_name=decl_name,
                lean_modules=effective_modules,
                kernel_checked=False,
                leanchecker_verified=False,
                axioms_used=[],
                forbidden_axioms=forbidden_tactics_hit,
                witness_ref=None,
                summary_text=f"Rejected unsafe or unsound Lean obligation before kernel check: {'; '.join(reasons)}",
                finding_gaps=reasons,
            )
            return s_item, None

        if lake_root is None or runner is None:
            _, gap_msg = record_lean_gap(
                job_ctx,
                f"sealed LEAN_BUILD_CACHE Lake package is missing for {cand.claim_id}",
                unit_id=unit.unit_id,
                scope_id=cand.claim_id,
                category="missing_input",
            )
            s_item, _ = _write_finding_result(
                job_ctx,
                repository_root=repository_root,
                slug=slug,
                cand=cand,
                verdict=LeanVerdict.INCONCLUSIVE.value,
                proof_strength=LeanProofStrength.NONE.value,
                correspondence_status=computed_corr,
                obligation_kind=ob_kind,
                declaration_name=decl_name,
                lean_modules=effective_modules,
                kernel_checked=False,
                leanchecker_verified=False,
                axioms_used=[],
                forbidden_axioms=[],
                witness_ref=None,
                summary_text=gap_msg,
                finding_gaps=[gap_msg],
            )
            return s_item, gap_msg

        worker_base = unit.unit_root / "scratch" / slug
        pkg_scratch = worker_base / "pkg"
        empty_target = worker_base / "empty_target"

        max_kernel_repairs = (
            min(2, max(0, settings.retry.max_attempts - 1))
            if (
                infer is not None
                and settings.enable_model_formulation
                and settings.retry.retry_on_invalid_output
                and not safety.active()
            )
            else 0
        )
        kernel_repairs_used = 0
        refusals = RefusalFallback()
        repair_by: dict[str, Any] | None = None
        repair_gaps: list[str] = []
        active_proposal: dict[str, Any] = dict(proposal)

        def _run_kernel_once(cur_imports: list[str], cur_src: str, cur_decl: str):
            if worker_base.exists():
                _make_writable_tree(worker_base)
                shutil.rmtree(worker_base, ignore_errors=True)
            empty_target.mkdir(parents=True, exist_ok=True)
            shutil.copytree(lake_root, pkg_scratch, symlinks=True)
            _make_writable_tree(pkg_scratch)

            mod_text = render_obligation_check_module(
                lean_imports=cur_imports,
                lean_source=cur_src,
                declaration_name=cur_decl,
            )
            (pkg_scratch / CHECK_FILENAME).write_text(mod_text, encoding="utf-8")
            job_ctx.write_text(
                LEAN_VERIFICATION_CELLS,
                f"cells/{slug}/{CHECK_FILENAME}",
                mod_text,
            )
            try:
                lean_argv = (
                    "/opt/lean/bin/lake",
                    "env",
                    "/opt/lean/bin/lean",
                    *runner.lean_flags(),
                    CHECK_FILENAME,
                )
                l_out = runner.execute(
                    lean_argv,
                    target_mount_dir=empty_target,
                    scratch_dir=pkg_scratch,
                    working_directory="/scratch",
                )
                checker_out = None
                if l_out.ok and settings.require_leanchecker:
                    checker_out = runner.execute(
                        ("/opt/lean/bin/lake", "env", "/opt/lean/bin/leanchecker"),
                        target_mount_dir=empty_target,
                        scratch_dir=pkg_scratch,
                        working_directory="/scratch",
                    )
                return l_out, checker_out
            finally:
                lake_copy = pkg_scratch / ".lake"
                if lake_copy.exists():
                    _make_writable_tree(lake_copy)
                    shutil.rmtree(lake_copy, ignore_errors=True)

        while True:
            lean_out, lc_out = _run_kernel_once(lean_imports, lean_src, decl_name)
            if (
                not lean_out.ok
                and lean_out.status == "nonzero_exit"
                and kernel_repairs_used < max_kernel_repairs
                and infer is not None
                and not safety.active()
            ):
                kernel_repairs_used += 1
                diag_msg = (lean_out.stderr or lean_out.stdout or lean_out.error_detail or "Lean compilation failed").strip()[:1200]
                try:
                    rctx = _get_repair_context()
                    prof = rctx["profile"]
                    src_lines = rctx["source_lines_by_path"]
                    ordered_paths = [
                        *(p for p in cand.modeled_files if p in src_lines),
                        *(p for p in cand.affected_files if p not in set(cand.modeled_files) and p in src_lines),
                    ]
                    excerpts_by_file = [
                        slice_bounded_source_windows(
                            src_lines[path],
                            path=path,
                            line_spans=cand.line_spans.get(path) or (),
                            modeled_line_ranges=(coverage_by_path.get(path) or {}).get("modeled_line_ranges") or (),
                            max_excerpt_lines=settings.max_excerpt_lines,
                        )
                        for path in ordered_paths
                    ]
                    rep_summary: dict[str, Any] = {
                        "task": "formulate_lean_obligation",
                        "framing": (
                            "Mathematical specification consistency and constructive property-negation analysis "
                            "over the supplied Lean 4 formalization modules."
                        ),
                        "guidance_bundle_sha256": rctx["guidance_sha256"],
                        "candidate_property": {
                            "claim_id": cand.claim_id,
                            "title": cand.title,
                            "statement": cand.statement,
                            "weakness_cwe": cand.weakness_cwe,
                            "property_category": cand.security_predicate,
                            "affected_files": list(cand.affected_files),
                            "line_spans": {
                                p: [[s, e] for s, e in spans]
                                for p, spans in sorted(cand.line_spans.items())
                            },
                        },
                        "available_lean_modules": sorted(rctx["available_modules"]),
                        "lean_module_sources": _select_modules_for_candidate(
                            cand,
                            rctx["all_modules"],
                            max_lean_module_bytes=settings.max_lean_module_bytes,
                        ),
                        "coverage_entries": [
                            coverage_by_path[p] for p in cand.affected_files if p in coverage_by_path
                        ],
                        "formalization_laws": [
                            rctx["laws_by_id"][lid] for lid in cand.laws if lid in rctx["laws_by_id"]
                        ],
                        "whole_value_models": list((cov_doc or {}).get("whole_value_models") or ())[:16],
                        "projections": list((cov_doc or {}).get("projections") or ())[:16],
                        "source_excerpts": [excerpt for excerpts in excerpts_by_file for excerpt in excerpts],
                        "response_contract": compile_response_contract(
                            LEAN_OBLIGATION_PROPOSAL_SCHEMA,
                            role=WORKER_ROLE,
                        ),
                    }
                    rep_req = ModelRequest(
                        schema=LEAN_OBLIGATION_PROPOSAL_SCHEMA,
                        persona="",
                        role=WORKER_ROLE,
                        guidance=rctx["guidance_prompt"],
                        summary=rep_summary,
                        allowed_scanners=(),
                        allowed_build_systems=(),
                        allowed_components=(),
                        allowed_paths=cand.affected_files,
                        allowed_build_units=(),
                        provider=prof.provider,
                        model=prof.model,
                        reasoning=prof.reasoning,
                        max_input_tokens=prof.max_input_tokens,
                        max_output_tokens=prof.max_output_tokens,
                        repair_errors=(
                            f"Lean 4.37.1 kernel check (`lean -DwarningAsError=true`) failed on `{decl_name}`:\n{diag_msg}",
                            "Repair the Lean 4 declaration/proof so it compiles cleanly without warnings or forbidden tactics; or if the Lean compiler diagnostic shows the specification cannot express this property cleanly, return disposition='insufficient_specification' with obligation_kind='none'.",
                        ),
                        prior_response=json.dumps(active_proposal, sort_keys=True),
                        remediation_attempt=kernel_repairs_used,
                    )
                    rep_req, files_gap = fit_source_excerpts(rep_req, excerpts_by_file)
                    if files_gap is not None:
                        files_gap = f"Lean repair: {files_gap}"
                        cand = replace(cand, source_gaps=tuple(dict.fromkeys((*cand.source_gaps, files_gap))))
                        record_lean_gap(
                            job_ctx,
                            f"{cand.claim_id}: {files_gap}",
                            unit_id=unit.unit_id,
                            scope_id=cand.claim_id,
                            category="capacity_cap",
                        )
                    ask_repair = measured(infer, unit)
                    rep_res = refusals.call(
                        lambda req: ask_repair(req, timeout_seconds=prof.timeout_seconds), rep_req,
                    )
                    repair_by = refusal_fallback_of(rep_res)
                    repaired = validate_obligation_proposal(
                        rep_res.proposal,
                        repository_root=repository_root,
                        available_modules=rctx["available_modules"],
                        max_lean_module_bytes=settings.max_lean_module_bytes,
                    )
                    active_proposal = repaired
                    if repaired["disposition"] == "unmodeled_scope":
                        s_item, _ = _write_finding_result(
                            job_ctx,
                            repository_root=repository_root,
                            slug=slug,
                            cand=cand,
                            verdict=LeanVerdict.UNMODELED_SCOPE.value,
                            proof_strength=LeanProofStrength.NONE.value,
                            correspondence_status=LeanCorrespondenceStatus.UNMODELED.value,
                            obligation_kind=LeanObligationKind.NONE.value,
                            declaration_name=None,
                            lean_modules=list(cand.lean_modules),
                            kernel_checked=False,
                            leanchecker_verified=False,
                            axioms_used=[],
                            forbidden_axioms=[],
                            witness_ref=None,
                            summary_text=str(repaired["rationale"]),
                            finding_gaps=[],
                        )
                        return s_item, None
                    if repaired["disposition"] != "formulated":
                        s_item, _ = _write_finding_result(
                            job_ctx,
                            repository_root=repository_root,
                            slug=slug,
                            cand=cand,
                            verdict=LeanVerdict.INCONCLUSIVE.value,
                            proof_strength=LeanProofStrength.NONE.value,
                            correspondence_status=computed_corr,
                            obligation_kind=LeanObligationKind.NONE.value,
                            declaration_name=None,
                            lean_modules=list(cand.lean_modules),
                            kernel_checked=False,
                            leanchecker_verified=False,
                            axioms_used=[],
                            forbidden_axioms=[],
                            witness_ref=None,
                            summary_text=str(repaired["rationale"]),
                            finding_gaps=[],
                        )
                        return s_item, None
                    ob_kind = str(repaired["obligation_kind"])
                    decl_name = str(repaired["declaration_name"])
                    lean_src = str(repaired["lean_source"])
                    lean_imports = [str(m) for m in (repaired.get("lean_imports") or ())]
                    effective_modules = list(dict.fromkeys([*lean_imports, *cand.lean_modules]))
                    proposal = active_proposal
                    rep_cleaned = strip_lean_comments(lean_src)
                    rep_forbidden = [
                        tok.strip()
                        for tok in FORBIDDEN_SAFETY_PROOF_TACTICS
                        if (
                            re.search(rf"\b{re.escape(tok.strip())}\b", rep_cleaned)
                            if tok.strip().isidentifier()
                            else (tok in rep_cleaned)
                        )
                    ]
                    if find_unsafe_lean_constructs(lean_src, obligation_kind=ob_kind) or (
                        ob_kind == LeanObligationKind.SAFETY_THEOREM.value and rep_forbidden
                    ):
                        break
                    continue
                except Exception as exc:  # noqa: BLE001
                    refused = refusal_fallback_of(exc)
                    if refused is not None:
                        repair_by = refused
                        repair_gaps = [with_refusals("the Lean repair got no usable answer", exc)]
                    break
            break

        kernel_receipt = {
            "schema": CELL_RECEIPT_SCHEMA,
            "claim_id": cand.claim_id,
            "declaration_name": decl_name,
            "obligation_kind": ob_kind,
            "kernel_repairs_used": kernel_repairs_used,
            **({"refusal_fallback": repair_by} if repair_by else {}),
            "lean_check": {
                "ok": lean_out.ok,
                "status": lean_out.status,
                "exit_code": lean_out.exit_code,
                "stdout": lean_out.stdout[:4096],
                "stderr": lean_out.stderr[:4096],
                "error_detail": lean_out.error_detail,
            },
            "leanchecker": (
                None
                if lc_out is None
                else {
                    "ok": lc_out.ok,
                    "status": lc_out.status,
                    "exit_code": lc_out.exit_code,
                    "stdout": lc_out.stdout[:4096],
                    "stderr": lc_out.stderr[:4096],
                    "error_detail": lc_out.error_detail,
                }
            ),
        }
        job_ctx.write_json(
            LEAN_VERIFICATION_CELLS,
            f"cells/{slug}/kernel-receipt.json",
            kernel_receipt,
        )

        if not lean_out.ok:
            infra_gap: str | None = None
            if lean_out.status in {"image_unavailable", "oom", "timeout", "execution_error"}:
                cat_map = {
                    "image_unavailable": "tool_unavailable",
                    "oom": "resource_exhaustion",
                    "timeout": "timeout",
                    "execution_error": "execution_error",
                }
                _, infra_gap = record_lean_gap(
                    job_ctx,
                    f"tool-lean {lean_out.status} while checking {cand.claim_id}: {lean_out.error_detail or lean_out.status}",
                    unit_id=unit.unit_id,
                    scope_id=cand.claim_id,
                    category=cat_map[lean_out.status],
                )
            diag_tail = (lean_out.error_detail or lean_out.stderr or lean_out.stdout or lean_out.status).strip()[:400]
            s_item, _ = _write_finding_result(
                job_ctx,
                repository_root=repository_root,
                slug=slug,
                cand=cand,
                verdict=LeanVerdict.INCONCLUSIVE.value,
                proof_strength=LeanProofStrength.NONE.value,
                correspondence_status=computed_corr,
                obligation_kind=ob_kind,
                declaration_name=decl_name,
                lean_modules=effective_modules,
                kernel_checked=False,
                leanchecker_verified=False,
                axioms_used=[],
                forbidden_axioms=[],
                witness_ref=None,
                summary_text=f"Lean kernel check did not succeed ({lean_out.status}): {diag_tail}",
                finding_gaps=[infra_gap or f"lean_{lean_out.status}: {diag_tail}"[:512], *repair_gaps],
            )
            return s_item, infra_gap

        if settings.require_leanchecker and (lc_out is None or not lc_out.ok):
            lc_status = lc_out.status if lc_out is not None else "missing"
            lc_detail = (lc_out.error_detail or lc_out.stderr or lc_status) if lc_out is not None else "not run"
            _, lc_gap = record_lean_gap(
                job_ctx,
                f"leanchecker failed ({lc_status}) for {cand.claim_id}: {str(lc_detail)[:280]}",
                unit_id=unit.unit_id,
                scope_id=cand.claim_id,
                category="tool_unavailable" if lc_status == "image_unavailable" else "execution_error",
            )
            s_item, _ = _write_finding_result(
                job_ctx,
                repository_root=repository_root,
                slug=slug,
                cand=cand,
                verdict=LeanVerdict.INCONCLUSIVE.value,
                proof_strength=LeanProofStrength.NONE.value,
                correspondence_status=computed_corr,
                obligation_kind=ob_kind,
                declaration_name=decl_name,
                lean_modules=effective_modules,
                kernel_checked=True,
                leanchecker_verified=False,
                axioms_used=[],
                forbidden_axioms=[],
                witness_ref=None,
                summary_text=f"leanchecker kernel replay failed ({lc_status}): {str(lc_detail)[:400]}",
                finding_gaps=[lc_gap],
            )
            return s_item, lc_gap

        # Axiom audit via `#print axioms <declaration_name>`
        axioms_map = parse_print_axioms(f"{lean_out.stdout}\n{lean_out.stderr}")
        found_decl, axioms_tuple = _resolve_declaration_axioms(axioms_map, decl_name)
        axioms_used = list(axioms_tuple)
        bad_axioms = sorted({
            ax
            for ax in axioms_used
            if ax in FORBIDDEN_AXIOMS or ax not in ALLOWED_STANDARD_AXIOMS
        })
        if not found_decl or bad_axioms:
            reason_ax = (
                f"Declaration `{decl_name}` missing from `#print axioms` output."
                if not found_decl
                else f"Declaration `{decl_name}` depends on forbidden/non-standard axioms: {', '.join(bad_axioms)}."
            )
            s_item, _ = _write_finding_result(
                job_ctx,
                repository_root=repository_root,
                slug=slug,
                cand=cand,
                verdict=LeanVerdict.INCONCLUSIVE.value,
                proof_strength=LeanProofStrength.NONE.value,
                correspondence_status=computed_corr,
                obligation_kind=ob_kind,
                declaration_name=decl_name,
                lean_modules=effective_modules,
                kernel_checked=True,
                leanchecker_verified=bool(not settings.require_leanchecker or (lc_out is not None and lc_out.ok)),
                axioms_used=axioms_used,
                forbidden_axioms=bad_axioms,
                witness_ref=None,
                summary_text=reason_ax,
                finding_gaps=[reason_ax[:512]],
            )
            return s_item, None

        lc_verified = bool(not settings.require_leanchecker or (lc_out is not None and lc_out.ok))

        # Sound Verdict Classification
        if ob_kind == LeanObligationKind.COUNTEREXAMPLE_WITNESS.value:
            witness_doc: dict[str, Any] = {
                "schema": LEAN_COUNTEREXAMPLE_WITNESS_SCHEMA,
                "run_id": job_ctx.run_id,
                "claim_id": cand.claim_id,
                "finding_package_id": cand.finding_package_id,
                "finding_package_sha256": cand.finding_package_sha256,
                "declaration_name": decl_name[:128],
                "lean_modules": [str(m)[:128] for m in effective_modules[:32]],
                "lean_source": lean_src[:16384],
                "axioms_used": [str(a)[:128] for a in axioms_used[:32]],
                "witness_bindings": list(proposal.get("witness_bindings") or ())[:16],
                "expected_violation": str(proposal.get("rationale") or cand.statement)[:2000],
            }
            w_errors = validate_lean_document(
                "lean-counterexample-witness.schema.json",
                witness_doc,
                repository_root,
            )
            if w_errors:
                raise ValueError(f"lean-counterexample-witness schema validation failed: {'; '.join(w_errors)}")
            w_path = job_ctx.write_json(LEAN_FINDING_WITNESSES, f"{slug}.json", witness_doc)
            witness_ref = run_relative_ref(run_root, w_path)
            s_item, _ = _write_finding_result(
                job_ctx,
                repository_root=repository_root,
                slug=slug,
                cand=cand,
                verdict=LeanVerdict.CORROBORATED_BY_COUNTEREXAMPLE.value,
                proof_strength=LeanProofStrength.COUNTEREXAMPLE_CHECKED.value,
                correspondence_status=computed_corr,
                obligation_kind=ob_kind,
                declaration_name=decl_name,
                lean_modules=effective_modules,
                kernel_checked=True,
                leanchecker_verified=lc_verified,
                axioms_used=axioms_used,
                forbidden_axioms=[],
                witness_ref=witness_ref,
                summary_text=str(proposal.get("rationale") or f"Kernel-checked counterexample `{decl_name}`."),
                finding_gaps=[],
            )
            return s_item, None

        # Safety theorem
        if whole_eligible:
            verdict = LeanVerdict.REFUTED_BY_PROOF.value
            strength = LeanProofStrength.SOURCE_PROPERTY_PROVEN.value
            corr = LeanCorrespondenceStatus.EXCERPT_SHA256_VERIFIED.value
        else:
            verdict = LeanVerdict.MODEL_PROVEN_CORRESPONDENCE_ASSUMED.value
            strength = LeanProofStrength.MODEL_PROVEN.value
            corr = computed_corr

        s_item, _ = _write_finding_result(
            job_ctx,
            repository_root=repository_root,
            slug=slug,
            cand=cand,
            verdict=verdict,
            proof_strength=strength,
            correspondence_status=corr,
            obligation_kind=ob_kind,
            declaration_name=decl_name,
            lean_modules=effective_modules,
            kernel_checked=True,
            leanchecker_verified=lc_verified,
            axioms_used=axioms_used,
            forbidden_axioms=[],
            witness_ref=None,
            summary_text=str(proposal.get("rationale") or f"Kernel-checked safety theorem `{decl_name}` ({strength})."),
            finding_gaps=[],
        )
        return s_item, None

    def _dispatch_verify(idx: int) -> tuple[dict[str, Any], str | None]:
        item = raw_items[idx]
        cand = CandidateFinding.from_mapping(item["candidate"])
        slug = safe_claim_slug(idx, cand.claim_id)

        def _on_item_fault(bounded_msg: str) -> tuple[dict[str, Any], str | None]:
            _, corr_fb = classify_safety_correspondence(
                cand.affected_files,
                cand.line_spans,
                coverage_by_path,
            )
            s_item, _ = _write_finding_result(
                job_ctx,
                repository_root=repository_root,
                slug=slug,
                cand=cand,
                verdict=LeanVerdict.INCONCLUSIVE.value,
                proof_strength=LeanProofStrength.NONE.value,
                correspondence_status=corr_fb,
                obligation_kind=LeanObligationKind.NONE.value,
                declaration_name=None,
                lean_modules=list(cand.lean_modules),
                kernel_checked=False,
                leanchecker_verified=False,
                axioms_used=[],
                forbidden_axioms=[],
                witness_ref=None,
                summary_text=bounded_msg,
                finding_gaps=[bounded_msg],
            )
            return s_item, bounded_msg

        return safe_item_call(
            _verify_one,
            idx,
            item,
            job_ctx=job_ctx,
            unit_id=unit.unit_id,
            item_id=cand.claim_id,
            on_fault=_on_item_fault,
        )

    summary_items_by_idx: dict[int, dict[str, Any]] = {}
    worker_count = max(1, min(settings.workers, max(1, len(raw_items))))
    if worker_count == 1 or len(raw_items) <= 1:
        for idx in range(len(raw_items)):
            s_item, gap_msg = _dispatch_verify(idx)
            summary_items_by_idx[idx] = s_item
            if gap_msg and gap_msg not in unit_gaps:
                unit_gaps.append(gap_msg)
    else:
        with PublicationThreadPoolExecutor(
            max_workers=worker_count,
            thread_name_prefix="lean-verify",
        ) as pool:
            futures = {idx: pool.submit(_dispatch_verify, idx) for idx in range(len(raw_items))}
            for idx in range(len(raw_items)):
                s_item, gap_msg = futures[idx].result()
                summary_items_by_idx[idx] = s_item
                if gap_msg and gap_msg not in unit_gaps:
                    unit_gaps.append(gap_msg)

    ordered_items = [summary_items_by_idx[idx] for idx in range(len(raw_items))]
    verified_count = sum(
        1
        for row in ordered_items
        if row["verdict"] in {
            LeanVerdict.CORROBORATED_BY_COUNTEREXAMPLE.value,
            LeanVerdict.REFUTED_BY_PROOF.value,
            LeanVerdict.MODEL_PROVEN_CORRESPONDENCE_ASSUMED.value,
        }
    )

    ver_path = unit.unit_root / "verified.json"
    atomic_json(ver_path, {"status": "degraded" if unit_gaps else "completed", "items": ordered_items})
    return {
        "artifact": run_relative_ref(run_root, ver_path),
        "status": "degraded" if unit_gaps else "completed",
        "verified_count": verified_count,
        "items_count": len(ordered_items),
        "gaps": unit_gaps,
        "terminal_status": (
            ProducerStatus.COMPLETED_WITH_GAPS.value if unit_gaps else ProducerStatus.SUCCEEDED.value
        ),
    }
