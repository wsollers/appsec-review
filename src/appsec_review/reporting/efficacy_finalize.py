"""Run-completion hook for target-grouped finding archival, RoR reporting, and smoke scoring."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from collections.abc import Callable
from typing import Any

from appsec_review.config.efficacy_report import EfficacyReportSettings
from appsec_review.container_runtime.executor import ContainerExecutor
from appsec_review.observability.findings.target_identity import resolve_target_identity
from appsec_review.reporting.smoke_effectiveness import REPOSITORY_ROOT
from appsec_review.reporting.model_comparison_report import (
    build_model_comparison_report,
    write_model_comparison_outputs,
)
from appsec_review.reporting.run_over_run_report import (
    archive_target_run,
    build_run_over_run_report,
    has_accepted_publication_gate,
    write_run_over_run_outputs,
)
from appsec_review.reporting.smoke_effectiveness import (
    ExecutorFactory,
    build_smoke_effectiveness,
    discover_matching_smoke_key,
    write_smoke_effectiveness_outputs,
)
from appsec_review.reporting.smoke_score import load_answer_key, render_summary, score_run, write_outputs
from appsec_review.reporting.smoke_scorecard import render_scorecard
from appsec_review.reporting.benchmark_evidence import admit
from appsec_review.reporting import benchmark_publication as benchmark
from appsec_review.reporting.benchmark_job import CATALOG_ENV, finish_benchmark

_LOG = logging.getLogger(__name__)


def _resolve_dir(raw: str, repo_root: Path) -> Path:
    candidate = Path(raw)
    if candidate.is_absolute():
        return candidate.resolve()
    return (repo_root / candidate).resolve()


def run_efficacy_finalization(
    run_root: Path,
    settings: EfficacyReportSettings,
    *,
    runs_dir: Path | None = None,
    repository_root: Path | None = None,
    executor_factory: ExecutorFactory = ContainerExecutor,
    out_dir: Path | None = None,
    render_pdf_override: bool | None = None,
    completed_handoffs: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Execute archival, Run-over-Run report generation, and optional auto smoke scoring."""
    run = Path(run_root).resolve()
    repo_root = Path(repository_root or REPOSITORY_ROOT).resolve()
    effective_runs_dir = Path(runs_dir).resolve() if runs_dir is not None else run.parent
    history_root = _resolve_dir(settings.history_dir, repo_root)
    smoke_guide_root = _resolve_dir(settings.smoke_guide_dir, repo_root)
    render_pdf = settings.render_pdf if render_pdf_override is None else render_pdf_override

    if not has_accepted_publication_gate(run):
        return {
            "status": "skipped_incomplete_run",
            "run_id": run.name,
        }

    identity = resolve_target_identity(run, repository_root=repo_root)
    matched_key: Path | None = None
    eff_payload: dict[str, Any] | None = None
    smoke_scorecard_receipt: dict[str, Any] | None = None
    smoke_eff_receipt: dict[str, Any] | None = None
    admission = None
    benchmark_reason = "auto_smoke_score_disabled"
    deployed = CATALOG_ENV in os.environ

    if settings.auto_smoke_score:
        if not deployed:
            try:
                admission = admit(run, smoke_guide_root)
            except (OSError, ValueError, KeyError, TypeError) as exc:
                benchmark_reason = str(exc)[:240]
            matched_key = admission.key_path if admission else discover_matching_smoke_key(
                smoke_guide_root,
                repository=identity.repository,
                target_id=identity.target_id,
                snapshot_commit=identity.snapshot_commit,
            )
        key_doc = load_answer_key(matched_key) if matched_key is not None else None
        score_doc = score_run(run, key_doc)
        write_outputs(run, score_doc, render_summary(score_doc))

        eff_payload = build_smoke_effectiveness(run, key_path=matched_key, score=score_doc)
        smoke_eff_receipt = write_smoke_effectiveness_outputs(
            run,
            eff_payload,
            render_tex_and_pdf=(matched_key is not None),
            render_pdf=render_pdf,
            timeout_seconds=settings.timeout_seconds,
            max_tex_bytes=settings.max_tex_bytes,
            max_pdf_bytes=settings.max_pdf_bytes,
            repository_root=repo_root,
            executor_factory=executor_factory,
        )
        if matched_key is not None:
            smoke_scorecard_receipt = render_scorecard(
                run,
                score_doc,
                repository_root=repo_root,
                executor_factory=executor_factory,
                render_pdf=render_pdf,
            )

    archive_res = archive_target_run(
        run,
        history_root=history_root,
        repository_root=repo_root,
        smoke_key_path=matched_key,
    )
    ror_payload = build_run_over_run_report(
        target_id=identity.target_id,
        history_root=history_root,
        runs_dir=effective_runs_dir,
        current_run_id=run.name,
        current_identity=identity,
        current_effectiveness=eff_payload,
    )
    ror_receipt = write_run_over_run_outputs(
        run,
        history_root=history_root,
        ror_payload=ror_payload,
        scorecard_payload=archive_res.get("scorecard"),
        render_pdf=render_pdf,
        timeout_seconds=settings.timeout_seconds,
        max_tex_bytes=settings.max_tex_bytes,
        max_pdf_bytes=settings.max_pdf_bytes,
        repository_root=repo_root,
        executor_factory=executor_factory,
        out_dir=out_dir,
    )

    mc_payload = build_model_comparison_report(
        target_id=identity.target_id,
        history_root=history_root,
        runs_dir=effective_runs_dir,
        ror_payload=ror_payload,
        current_run_id=run.name,
        current_identity=identity,
        persist_telemetry_cache=True,
    )
    mc_receipt = write_model_comparison_outputs(
        run,
        history_root=history_root,
        comparison_payload=mc_payload,
        render_pdf=(render_pdf and int(mc_payload.get("distinct_model_count") or 0) >= 1),
        timeout_seconds=settings.timeout_seconds,
        max_tex_bytes=settings.max_tex_bytes,
        max_pdf_bytes=settings.max_pdf_bytes,
        repository_root=repo_root,
        executor_factory=executor_factory,
        out_dir=out_dir,
    )

    benchmark_receipt = None
    if admission or deployed:
        benchmark_receipt, benchmark_reason = finish_benchmark(
            run, settings, repository_root=repo_root, runs_dir=effective_runs_dir, history_root=history_root,
            guide=smoke_guide_root, render_pdf=render_pdf, ror=ror_payload, admission=admission,
            scores=(score_doc, eff_payload) if admission and eff_payload is not None else None,
            completed_handoffs=completed_handoffs, executor_factory=executor_factory)
        if benchmark_receipt and out_dir is not None:
            benchmark.export_outputs(run, out_dir, benchmark_receipt)
    return {
        "status": ror_receipt["status"],
        "run_id": run.name,
        "target_id": identity.target_id,
        "archive_status": archive_res["status"],
        "cohort_size": ror_payload["cohort_size"],
        "distinct_model_count": mc_payload["distinct_model_count"],
        "matched_smoke_target": matched_key is not None,
        "receipt": ror_receipt,
        "model_comparison_receipt": mc_receipt,
        "smoke_effectiveness_receipt": smoke_eff_receipt,
        "smoke_scorecard_receipt": smoke_scorecard_receipt,
        "smoke_benchmark_receipt": benchmark_receipt,
        "smoke_benchmark_skip_reason": benchmark_reason,
        "ror_payload": ror_payload,
        "model_comparison_payload": mc_payload,
        "smoke_effectiveness": eff_payload,
    }


def finalize_efficacy_report(
    run_root: Path,
    settings: EfficacyReportSettings,
    *,
    runs_dir: Path | None = None,
    repository_root: Path | None = None,
    renderer: Callable[..., dict[str, Any]] | None = None,
    completed_handoffs: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    """Best-effort completion hook; never raises out of orchestration completion."""
    if not settings.enabled:
        return None
    run = Path(run_root)
    if not (run / "data").is_dir():
        return None
    if not has_accepted_publication_gate(run):
        return None
    try:
        result = (renderer or run_efficacy_finalization)(
            run,
            settings,
            runs_dir=runs_dir,
            repository_root=repository_root,
            completed_handoffs=completed_handoffs,
        )
        receipt = result.get("smoke_benchmark_receipt")
        if receipt is not None and receipt["status"] == "render_failed":
            _LOG.warning("benchmark for %s failed; see data/efficacy/smoke-benchmark/benchmark.receipt.json", run.name)
        return result
    except Exception as exc:
        _LOG.warning("efficacy report for run %s was not produced: %s", run.name, type(exc).__name__)
        return None


__all__ = ["finalize_efficacy_report", "run_efficacy_finalization"]
