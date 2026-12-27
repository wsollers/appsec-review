"""Rewrite a finished run's reports under a list of accepted risks, without reviewing anything again.

This is the operator's post-filter (docs/operations/risk-exceptions.md). It reads the accepted gate and
indices, applies the matcher the jobs use (``review/risk_exceptions.py``) and writes new reports outside the
run. No job, model or container is started, and nothing under the run directory is written.
"""
from __future__ import annotations

from collections.abc import Mapping
import json
import os
from pathlib import Path
import tomllib
from types import SimpleNamespace
from typing import Any

from appsec_review.config.risk_exceptions import TABLE, parse_date, parse_risk_exceptions
from appsec_review.review.models import IntegrityError
from appsec_review.review.risk_exceptions import (
    RECORD_NAME, ExceptionPolicy, ExceptionView, gate_review_record, gate_view, lead_rows, prior_rows, pruned,
    pruned_lean, shown_chains, write_record,
)
from appsec_review.storage import atomic_bytes, canonical_json, file_sha256

REVIEW_JOB = "job_inference_security_review"
REPORT_JOB = "job_final_report_publication"
DETAILED_JOB = "job_detailed_finding_report"
_LINUX_LINK_TAG = 0xA000001D


def load_list(path: Path, *, product: str | None) -> Any:
    """The ``[risk_exceptions]`` table of ``path``; the other tables of a local exclusions file are ignored."""
    document = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    if TABLE not in document:
        raise ValueError(f"{path} has no [{TABLE}] table")
    return parse_risk_exceptions(document[TABLE], product=product)


def _check_links(run_root: Path) -> None:
    """Windows can neither follow nor read the ``current`` links of a run made by Linux; say so plainly."""
    link = run_root / "jobs" / REPORT_JOB / "default" / "current"
    if os.path.lexists(link) and getattr(os.lstat(link), "st_reparse_tag", 0) == _LINUX_LINK_TAG:
        raise ValueError(f"{run_root.name} was made by Linux and Windows cannot follow its links; "
                         "use scripts\\apply-risk-exceptions.ps1 -Wsl")


def _configuration(run_root: Path, sha256: str | None) -> Mapping[str, Any]:
    from appsec_review.jobs.job_final_report_publication.job import _resolved_configuration_record
    return _resolved_configuration_record(run_root, sha256)


def _attempt_configuration(run_root: Path, job_id: str) -> str | None:
    """The configuration of the job's accepted attempt, or ``None`` when the run has no such attempt."""
    from appsec_review.jobs.accepted_review import accepted_handoff_binding

    bound = accepted_handoff_binding(run_root, job_id)
    return None if bound is None else str(bound[0].handoff["resolved_config_sha256"])


def _hidden_leads(run_root: Path, gate: Mapping[str, Any], policy: ExceptionPolicy) -> list[dict[str, Any]]:
    """The scanner results the review itself would have set aside under ``policy``.

    The scope and lead filters are those of the review attempt the gate accepted.
    """
    from appsec_review.config.inference_review import parse_frozen_inference_review_settings
    from appsec_review.review.lead_families import collect_leads
    from appsec_review.review.scope import accept_manifest

    parts = Path(str(((gate.get("inputs") or {}).get("review_handoff") or {}).get("path") or "")).parts
    if parts[:2] != ("jobs", REVIEW_JOB) or len(parts) < 4:
        raise IntegrityError("the accepted gate names no inference review attempt")
    claim = json.loads(run_root.joinpath(*parts[:4], "claim.json").read_text(encoding="utf-8"))
    settings = parse_frozen_inference_review_settings(
        _configuration(run_root, claim["resolved_config_sha256"])["jobs"][REVIEW_JOB]["settings"])
    scope = accept_manifest(run_root, manifest_path=run_root / claim["input_manifest_path"],
                            manifest_sha256=claim["input_manifest_sha256"], dispositions=settings.source_dispositions)
    return lead_rows(scope, collect_leads(scope, filters=settings.lead_filters, exceptions=policy).excluded, policy)


def _final_report(run_root: Path, repository_root: Path, accepted: Any, gate: Mapping[str, Any],
                  view: ExceptionView, config_sha256: str) -> tuple[dict[str, Any], dict[str, bytes]]:
    from appsec_review.jobs.job_final_report_publication import job as reports
    from appsec_review.jobs.job_final_report_publication.render import render_markdown
    from appsec_review.jobs.job_final_report_publication.report import build_report, report_schema_name
    from appsec_review.jobs.job_final_report_publication.sarif import chain_manifest_items, gate_sarif
    from appsec_review.jobs.job_final_report_publication.settings import FinalReportSettings
    from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
    from appsec_review.observability.funnel import run_model_costs
    from appsec_review.reporting import executive_candidates as candidates
    from appsec_review.reporting.executive_report import render_executive_html
    from appsec_review.reporting.live_issue_trackers import render_issue_tracker_artifacts
    from appsec_review.reporting.sarif_contracts import SARIF_DOCUMENT_NAME, SARIF_RESULT_NAME

    unit = SimpleNamespace(job=SimpleNamespace(run_root=run_root, resolved_config_sha256=config_sha256))
    schemas = SchemaSet(repository_root / reports.SCHEMA_ROOT)
    settings = FinalReportSettings.from_mapping(_configuration(run_root, config_sha256)["jobs"][REPORT_JOB]["settings"])
    published = accepted.handoff["outputs"]["acceptance.publish_handoff"]["artifact"]
    report = build_report(
        view.gate, gate_handoff={"path": accepted.path, "sha256": accepted.sha256},
        gate_document={"path": published["path"], "sha256": published["sha256"]},
        configuration_profile=reports._configuration_profile(run_root, config_sha256),
        chain_manifest_items=shown_chains(view, chain_manifest_items(run_root, gate)),
        run_funnel=reports._funnel_context(unit, gate, {"model_costs": run_model_costs(run_root)}))
    reports._check(schemas, report_schema_name(report), report)
    # The pages are drawn from the published bytes, as in the job: tables follow the document's key order.
    report = json.loads(canonical_json(report))
    sarif = gate_sarif(run_root, gate, report)
    reports._check(schemas, "sarif-export-result", sarif.result)

    dossiers = reports.bind_dossiers(run_root, report, gate["bindings"])
    poc, remediation = reports._bind_workbench_metadata(run_root, report, gate["bindings"])
    claims, club = reports.bind_gate_render_context(run_root, gate, report, remediation)
    club = pruned(view, club)
    source_only = pruned(view, reports._source_only_context(unit, gate))
    files = {
        reports.REPORT_JSON: canonical_json(report),
        SARIF_DOCUMENT_NAME: sarif.sarif_bytes,
        SARIF_RESULT_NAME: canonical_json(sarif.result),
        reports.REPORT_MARKDOWN: render_markdown(
            report, evidence_ids=settings.markdown_evidence_ids, gap_ids=settings.markdown_gap_ids,
            dossier_formats={row.dossier_id: row.additional_formats for row in dossiers},
            lean_context=pruned_lean(view, reports._gate_bound_lean_context(run_root, gate)),
            source_only=source_only).encode("utf-8"),
        reports.REPORT_HTML: render_executive_html(
            report, dossiers, poc_metadata=poc, remediation_metadata=remediation, claim_metadata=claims,
            independent_club_verification=club, source_only_judgment=source_only).encode("utf-8"),
    }
    for name in candidates.CANDIDATE_IDS:
        document = candidates.build_executive_candidate_document(
            name, report, dossiers=dossiers, source_date_epoch=reports.SOURCE_DATE_EPOCH, claim_metadata=claims,
            independent_club_verification=club)
        files[f"executive-report-candidate-{name}.md"] = (
            candidates.render_executive_candidate_markdown(document).encode("utf-8"))
        files[f"executive-report-candidate-{name}.html"] = (
            candidates.render_executive_candidate_html(document).encode("utf-8"))
    files.update(render_issue_tracker_artifacts(
        run_root, include_inflight=False, repository_root=repository_root,
        observed_at=reports._deterministic_tracker_observed_at(run_root), stage_hint="final_report_published",
        final_report_doc=report, risk_exceptions=view.trackers)["files"])
    return report, files


def _detailed_report(run_root: Path, repository_root: Path, view: ExceptionView,
                     config_sha256: str) -> tuple[dict[str, Any], dict[str, bytes]]:
    from appsec_review.jobs.bound_artifacts import resolve_bound
    from appsec_review.jobs.job_detailed_finding_report import job as detailed
    from appsec_review.jobs.job_detailed_finding_report.settings import DetailedFindingReportSettings
    from appsec_review.reporting.detailed_finding_report import (
        build_detailed_finding_report, collect_report_dossiers, render_detailed_html, render_detailed_markdown,
    )
    from appsec_review.storage.validation import validation_scope

    raw = _configuration(run_root, config_sha256)["jobs"][DETAILED_JOB].get("settings")
    settings = DetailedFindingReportSettings.from_mapping(raw) if raw else DetailedFindingReportSettings.defaults()
    loaded = detailed._load_verified_upstream(run_root, detailed._gate_schemas(repository_root))
    limitations = []
    if loaded.get("code_graph_gap_reason"):
        limitations.append({"code": f"code_graph_{loaded['code_graph_status'].lower()}",
                            "reason": str(loaded["code_graph_gap_reason"])})
    if loaded.get("build_binaries"):
        limitations.append({"code": "exe_viewer_graphs_not_rendered", "reason": (
            "Binary control-flow graphs need a container, so the post-filter does not draw them; "
            "see the run's own detailed report.")})
    with validation_scope(run_root):
        bound = detailed._bind_gate_dossiers(run_root, view.gate)
        report, _ = build_detailed_finding_report(
            view.gate, bound, gate_handoff=loaded["gate_handoff"], gate_document=loaded["gate_document"],
            configuration_profile=detailed._configuration_profile(run_root, config_sha256),
            code_graph_handoff=loaded["code_graph_handoff"], alternate_cpg_summary=loaded["alternate_cpg_summary"],
            code_graph_status=loaded["code_graph_status"],
            cpg_nodes_path=resolve_bound(run_root, loaded["cpg_nodes_ref"]) if loaded["cpg_nodes_ref"] else None,
            cpg_edges_path=resolve_bound(run_root, loaded["cpg_edges_ref"]) if loaded["cpg_edges_ref"] else None,
            include_backlog=settings.include_backlog, max_fanout_nodes=settings.max_fanout_nodes,
            max_cfg_nodes=settings.max_cfg_nodes, extra_limitations=limitations, run_root=run_root)
        detailed._check_detailed_schema(repository_root, "detailed-finding-report.schema.json", report)
        report = json.loads(canonical_json(report))
        dossiers = collect_report_dossiers(view.gate, bound, include_backlog=settings.include_backlog,
                                           run_root=run_root)
    return report, {
        detailed.REPORT_JSON: canonical_json(report),
        detailed.REPORT_MARKDOWN: render_detailed_markdown(report).encode("utf-8"),
        detailed.REPORT_HTML: render_detailed_html(report, dossiers_by_pkg=dossiers).encode("utf-8"),
    }


def _fresh_output(run_root: Path, output: Path) -> Path:
    output = Path(output).resolve()
    if output == run_root or run_root in output.parents:
        raise ValueError("the output directory must not be inside the run directory")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError(f"{output} already exists and is not an empty directory")
    return output


def filter_run_reports(run_root: Path, exceptions_file: Path, as_of: str, output: Path, *,
                       repository_root: Path | None = None) -> dict[str, Any]:
    """Write the run's reports as they read under ``exceptions_file`` on ``as_of``; return a short summary."""
    from appsec_review.jobs.job_final_publication_gate.verify import load_accepted_gate
    from appsec_review.jobs.job_final_report_publication.job import SCHEMA_ROOT
    from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
    from appsec_review.reporting.detailed_finding_report import write_defect_diagram_files

    run_root = Path(run_root).resolve()
    repository_root = Path(repository_root or Path(__file__).resolve().parents[3])
    output = _fresh_output(run_root, output)
    as_of = parse_date(as_of, "--as-of")
    _check_links(run_root)
    config_sha256 = _attempt_configuration(run_root, REPORT_JOB)
    if config_sha256 is None:
        raise ValueError(f"{run_root.name} has no published final report to filter")
    product = _configuration(run_root, config_sha256).get("product")
    policy = ExceptionPolicy(load_list(exceptions_file, product=product), as_of, "--as-of")
    accepted, gate = load_accepted_gate(run_root, SchemaSet(repository_root / SCHEMA_ROOT))
    prior = {**prior_rows(gate_review_record(run_root, gate), policy), "leads": _hidden_leads(run_root, gate, policy)}
    view = gate_view(run_root, gate, policy, prior=prior)
    assert view is not None

    report, files = _final_report(run_root, repository_root, accepted, gate, view, config_sha256)
    detailed_sha256, detailed = _attempt_configuration(run_root, DETAILED_JOB), None
    if detailed_sha256 is not None:
        detailed, detailed_files = _detailed_report(run_root, repository_root, view, detailed_sha256)
        files.update(detailed_files)

    output.mkdir(parents=True, exist_ok=True)
    for name, content in sorted(files.items()):
        atomic_bytes(output / name, content)
    if detailed is not None:
        write_defect_diagram_files(detailed, output)
    write_record(output, view.record)
    return {"run_id": run_root.name, "as_of": as_of, "output_dir": str(output),
            "findings_reported": len(report["findings"]) + len(report["verification_backlog"]),
            "summary": view.record["summary"],
            "files": {path.relative_to(output).as_posix(): file_sha256(path)
                      for path in sorted(output.rglob("*")) if path.is_file()},
            "record": str(output / RECORD_NAME)}


__all__ = ["filter_run_reports", "load_list"]