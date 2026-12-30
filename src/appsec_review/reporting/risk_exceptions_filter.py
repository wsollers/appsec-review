"""Make a finished run's reports again without the rules and findings the operator lists.

This is the operator's post-filter (docs/operations/risk-exceptions.md). It reads the accepted gate and
indices, applies the matcher the jobs use (``review/risk_exceptions.py``) and writes new reports outside the
run. No review job or model is started and nothing under the run directory is written; the only container is
the report renderer that turns the finished LaTeX into PDF, as in the run itself.
"""
from __future__ import annotations

from collections import ChainMap
from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
import json
import os
from pathlib import Path
import tomllib
from types import SimpleNamespace
from typing import Any

from appsec_review.config.risk_exceptions import TABLE, RiskExceptions, parse_date, parse_risk_exceptions
from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.review.models import IntegrityError
from appsec_review.review.risk_exceptions import (
    RECORD_NAME, ExceptionPolicy, ExceptionView, gate_review_record, gate_view, lead_rows, policy_for, prior_rows,
    pruned, pruned_lean, shown_chains, write_record,
)
from appsec_review.storage import atomic_bytes, canonical_json, file_sha256

REVIEW_JOB = "job_inference_security_review"
REPORT_JOB = "job_final_report_publication"
DETAILED_JOB = "job_detailed_finding_report"
_LINUX_LINK_TAG = 0xA000001D


def load_list(path: Path, *, product: str | None) -> RiskExceptions:
    """The ``[risk_exceptions]`` table of ``path``; the other tables of a local exclusions file are ignored."""
    document = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    if TABLE not in document:
        raise ValueError(f"{path} has no [{TABLE}] table")
    return parse_risk_exceptions(document[TABLE], product=product)


def _suppressed(path: Path | None, rules: Iterable[str], findings: Iterable[str], *,
                product: str | None) -> RiskExceptions:
    """The list in ``path``, if any, plus the rules and finding ids given on the command line."""
    given = {"rules": sorted(set(rules)), "findings": sorted(set(findings))}
    if path is None and not any(given.values()):
        raise ValueError("nothing to suppress: give --exceptions, --suppress-rule or --suppress-finding")
    extra = parse_risk_exceptions(given, product=product) if any(given.values()) else RiskExceptions()
    listed = load_list(path, product=product) if path is not None else RiskExceptions(product=product)
    return replace(listed, rules=tuple(sorted({*listed.rules, *extra.rules})),
                   findings=tuple(sorted({*listed.findings, *extra.findings})))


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


def _hidden_leads(run_root: Path, gate: Mapping[str, Any], policy: ExceptionPolicy) -> dict[str, list[dict[str, Any]]]:
    """The scanner results the review itself would have set aside under ``policy``, as record rows.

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
    return lead_rows(scope, collect_leads(scope, filters=settings.lead_filters, exceptions=policy), policy)


# Makes one report's PDFs in the output directory once its files are there; returns each PDF's result.
PdfStage = Callable[[Path, Any], dict[str, Mapping[str, Any]]]


def _pdf(render: Callable[[], Mapping[str, Any]]) -> Mapping[str, Any]:
    """One PDF's status and, when there is none, the reason. A missing PDF never costs the other reports."""
    try:
        result = render()
    except (IntegrityError, OSError, ValueError) as exc:
        return {"status": "render_failed", "reason": str(exc)}
    if result["pdf_sha256"] is not None:
        return {"status": result["status"], "sha256": result["pdf_sha256"]}
    return {"status": result["status"], "reason": "; ".join(result["gaps"]) or result["reason"]}


def _final_report(run_root: Path, repository_root: Path, accepted: Any, gate: Mapping[str, Any],
                  view: ExceptionView, config_sha256: str) -> tuple[dict[str, Any], dict[str, bytes], PdfStage]:
    from appsec_review.jobs.job_final_report_publication import job as reports
    from appsec_review.jobs.job_final_report_publication import pdf
    from appsec_review.jobs.job_final_report_publication.render import render_markdown
    from appsec_review.jobs.job_final_report_publication.report import build_report, report_schema_name
    from appsec_review.jobs.job_final_report_publication.sarif import chain_manifest_items, gate_sarif
    from appsec_review.jobs.job_final_report_publication.settings import FinalReportSettings
    from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
    from appsec_review.jobs.review_scope_view import certified_scope
    from appsec_review.observability.funnel import run_model_costs
    from appsec_review.reporting import executive_candidates as candidates
    from appsec_review.reporting.executive_report import render_executive_html, with_attached_records
    from appsec_review.reporting.live_issue_trackers import render_issue_tracker_artifacts
    from appsec_review.reporting.review_scope import with_review_scope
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
    libraries = reports._library_context(unit, gate)
    scoped = with_attached_records(with_review_scope(report, pruned(view, certified_scope(run_root, gate))),
                                   verifier_results=reports._verifier_results(run_root, gate, view))
    files = {
        reports.REPORT_JSON: canonical_json(report),
        SARIF_DOCUMENT_NAME: sarif.sarif_bytes,
        SARIF_RESULT_NAME: canonical_json(sarif.result),
        reports.REPORT_MARKDOWN: render_markdown(
            scoped, evidence_ids=settings.markdown_evidence_ids, gap_ids=settings.markdown_gap_ids,
            dossier_formats={row.dossier_id: row.additional_formats for row in dossiers},
            lean_context=pruned_lean(view, reports._gate_bound_lean_context(run_root, gate)),
            source_only=source_only, libraries=libraries).encode("utf-8"),
        reports.REPORT_HTML: render_executive_html(
            scoped, dossiers, poc_metadata=poc, remediation_metadata=remediation, claim_metadata=claims,
            independent_club_verification=club, source_only_judgment=source_only,
            library_vulnerabilities=libraries).encode("utf-8"),
    }
    candidate_tex = {}
    for name in candidates.CANDIDATE_IDS:
        document = candidates.build_executive_candidate_document(
            name, scoped, dossiers=dossiers, source_date_epoch=reports.SOURCE_DATE_EPOCH, claim_metadata=claims,
            independent_club_verification=club)
        files[f"executive-report-candidate-{name}.md"] = (
            candidates.render_executive_candidate_markdown(document).encode("utf-8"))
        files[f"executive-report-candidate-{name}.html"] = (
            candidates.render_executive_candidate_html(document).encode("utf-8"))
        candidate_tex[name] = candidates.render_executive_candidate_latex(
            document, template_dir=pdf.template_dir(repository_root)).encode("utf-8")
    files.update(render_issue_tracker_artifacts(
        run_root, include_inflight=False, repository_root=repository_root,
        observed_at=reports._deterministic_tracker_observed_at(run_root), stage_hint="final_report_published",
        final_report_doc=report, risk_exceptions=view.trackers)["files"])

    def render_pdfs(output: Path, executor_factory: Any) -> dict[str, Mapping[str, Any]]:
        common = {"report_ref": artifact_ref(output, output / reports.REPORT_JSON), "settings": settings,
                  "repository_root": repository_root, "executor_factory": executor_factory}
        document = (scoped if club is None or "independent_club_verification" in report
                    else ChainMap({"independent_club_verification": club}, scoped))
        attached = with_attached_records(document, source_only_judgment=source_only, library_vulnerabilities=libraries)
        made = {pdf.PDF_NAME: _pdf(lambda: pdf.render_executive_pdf(
            output, output / "pdf", attached, dossiers, **common))}
        for name, tex in candidate_tex.items():
            stem = f"executive-report-candidate-{name}"
            made[f"{stem}.pdf"] = _pdf(lambda name=name, tex=tex, stem=stem: pdf.render_executive_pdf(
                output, output / "pdf", report, dossiers, stem=stem, receipt_name=f"receipt-candidate-{name}.json",
                artifact_prefix=f"candidate-{name}-", latex_bytes=tex,
                template_identity_fn=pdf.dossier_template_identity, gap_prefix=f"executive_candidate_{name}_pdf",
                **common))
        return made

    return report, files, render_pdfs


def _detailed_report(run_root: Path, repository_root: Path, view: ExceptionView,
                     config_sha256: str) -> tuple[dict[str, Any], dict[str, bytes], PdfStage]:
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
            "Drawing the binary control-flow graphs writes into the run's own output, so the post-filter "
            "leaves them out; see the run's own detailed report.")})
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

    shown = detailed._shown(run_root, view.gate, report, view, {})

    def render_pdfs(output: Path, executor_factory: Any) -> dict[str, Mapping[str, Any]]:
        return {detailed.PDF_NAME: _pdf(lambda: detailed._render_detailed_pdf(
            output, output / "pdf" / "detailed", shown,
            report_ref=artifact_ref(output, output / detailed.REPORT_JSON),
            certified_dossier_count=len(view.gate["attachments"].get("dossiers", ())), read_dossier_count=len(bound),
            settings=settings, repository_root=repository_root, executor_factory=executor_factory))}

    return report, {
        detailed.REPORT_JSON: canonical_json(report),
        detailed.REPORT_MARKDOWN: render_detailed_markdown(shown).encode("utf-8"),
        detailed.REPORT_HTML: render_detailed_html(shown, dossiers_by_pkg=dossiers).encode("utf-8"),
    }, render_pdfs


def _fresh_output(run_root: Path, output: Path) -> Path:
    output = Path(output).resolve()
    if output == run_root or run_root in output.parents:
        raise ValueError("the output directory must not be inside the run directory")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError(f"{output} already exists and is not an empty directory")
    return output


def _filter(run_root: Path, output: Path, *, exceptions_file: Path | None, suppress_rules: Iterable[str],
            suppress_findings: Iterable[str], as_of: str | None, repository_root: Path | None,
            executor_factory: Any) -> dict[str, Any]:
    from appsec_review.container_runtime.executor import ContainerExecutor
    from appsec_review.jobs.job_final_publication_gate.verify import load_accepted_gate
    from appsec_review.jobs.job_final_report_publication.job import SCHEMA_ROOT
    from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
    from appsec_review.jobs.lean_decisions import decisions_shown_identity
    from appsec_review.reporting.detailed_finding_report import write_defect_diagram_files

    run_root = Path(run_root).resolve()
    repository_root = Path(repository_root or Path(__file__).resolve().parents[3])
    output = _fresh_output(run_root, output)
    as_of = None if as_of is None else parse_date(as_of, "--as-of")
    _check_links(run_root)
    config_sha256 = _attempt_configuration(run_root, REPORT_JOB)
    if config_sha256 is None:
        raise ValueError(f"{run_root.name} has no published final report to filter")
    product = _configuration(run_root, config_sha256).get("product")
    exceptions = _suppressed(exceptions_file, suppress_rules, suppress_findings, product=product)
    policy = (ExceptionPolicy(exceptions, as_of, "--as-of") if as_of is not None and exceptions.expires
              else policy_for(exceptions, run_root))
    accepted, gate = load_accepted_gate(run_root, SchemaSet(repository_root / SCHEMA_ROOT))
    prior = prior_rows(gate_review_record(run_root, gate), policy)
    if exceptions.review_part() is not None:
        prior = {**prior, **_hidden_leads(run_root, gate, policy)}
    view = gate_view(run_root, gate, policy, prior=prior)
    assert view is not None

    report, files, *stages = _final_report(run_root, repository_root, accepted, gate, view, config_sha256)
    detailed_sha256, detailed = _attempt_configuration(run_root, DETAILED_JOB), None
    if detailed_sha256 is not None:
        detailed, detailed_files, detailed_stage = _detailed_report(run_root, repository_root, view, detailed_sha256)
        files.update(detailed_files)
        stages.append(detailed_stage)

    output.mkdir(parents=True, exist_ok=True)
    for name, content in sorted(files.items()):
        atomic_bytes(output / name, content)
    if detailed is not None:
        write_defect_diagram_files(detailed, output)
    write_record(output, view.record)
    pdfs: dict[str, Mapping[str, Any]] = {}
    for stage in stages:
        pdfs.update(stage(output, executor_factory or ContainerExecutor))
    missing = [f"{name}: {row['reason']}" for name, row in sorted(pdfs.items()) if "reason" in row]
    if decisions_shown_identity(None, run_root, repository_root) is not None:
        missing.append("Lean decisions: only the run's own reports show them")
    if detailed is None:
        missing.append("detailed finding report: the run published none")
    else:
        missing += [f"{row['code']}: {row['reason']}" for row in detailed["limitations"]
                    if row.get("code") == "exe_viewer_graphs_not_rendered"]
    return {"run_id": run_root.name, "as_of": policy.as_of, "output_dir": str(output),
            "findings_reported": len(report["findings"]) + len(report["verification_backlog"]),
            "summary": view.record["summary"],
            "matched_nothing": [row["id"] for row in view.record["entries"] if row["unused"]],
            "not_regenerated": missing, "pdf": pdfs,
            "files": {path.relative_to(output).as_posix(): file_sha256(path)
                      for path in sorted(output.rglob("*")) if path.is_file()},
            "record": str(output / RECORD_NAME)}


def filter_run_reports(run_root: Path, output: Path, *, exceptions_file: Path | None = None,
                       suppress_rules: Iterable[str] = (), suppress_findings: Iterable[str] = (),
                       as_of: str | None = None, repository_root: Path | None = None,
                       executor_factory: Any = None) -> dict[str, Any]:
    """Write the run's reports as they read without what is listed; return a short summary.

    ``as_of`` matters only when an entry of ``exceptions_file`` expires; it defaults to the list's own
    ``evaluation_date``, else the run's date.
    """
    from appsec_review.storage.shard_receipts import read_only_run

    with read_only_run(run_root):
        return _filter(run_root, output, exceptions_file=exceptions_file, suppress_rules=suppress_rules,
                       suppress_findings=suppress_findings, as_of=as_of, repository_root=repository_root,
                       executor_factory=executor_factory)


__all__ = ["filter_run_reports", "load_list"]