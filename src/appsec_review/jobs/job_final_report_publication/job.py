"""``job_final_report_publication``: the terminal, deterministic report of the review pipeline.

Units: ``load.accepted_gate`` re-verifies the accepted ``job_final_publication_gate`` handoff, the
gate document and every artifact the gate binds, ``report.assemble`` writes the schema-validated
``final-report.json``, ``report.render`` renders ``final-report.md`` from that JSON and certified
format references, and
``final-report.html`` from that JSON plus gate-bound dossier summaries. ``report.render_pdf``
renders the executive ``final-report.pdf`` (with its ``final-report.tex``
and a receipt) from that JSON plus the gate-bound dossier documents, and ``acceptance.publish_handoff``
re-proves every file and publishes the hash-pinned handoff. The job calls no model and reads nothing
the gate does not bind.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, Mapping

from appsec_review.applicability import resolved_configuration_identity
from appsec_review.container_runtime.executor import ContainerExecutor
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.jobs.artifacts import (
    FINAL_REPORT_PUBLICATIONS,
    FINAL_REPORT_SARIF,
    FINAL_REPORT_SARIF_ACCOUNTING,
    PUBLICATION_GATE_DECISIONS,
)
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound, read_bound_json
from appsec_review.jobs.engineering_contracts import (
    FINAL_REPORT_HANDOFF_SCHEMA, FINAL_REPORT_SCHEMA,
)
from appsec_review.jobs.job_final_publication_gate.verify import (
    load_accepted_gate, verify_gate_snapshot as _verify_bindings,
)
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.reporting.dimensions import radar_telemetry
from appsec_review.reporting.executive_candidates import (
    CANDIDATE_IDS,
    CANDIDATE_LABELS,
    CANDIDATE_TITLES,
    build_executive_candidate_document,
    render_executive_candidate_html,
    render_executive_candidate_markdown,
)
from appsec_review.reporting.executive_report import render_executive_html
from appsec_review.reporting.sarif_contracts import SARIF_DOCUMENT_NAME, SARIF_RESULT_NAME
from appsec_review.review.models import IntegrityError
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import Artifact
from appsec_review.runtime.configuration import configuration_snapshot
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import atomic_bytes, atomic_json
from appsec_review.storage.shared import PublicationThreadPoolExecutor

from .contracts import FINAL_REPORT_SCHEMA_SHA256
from .pdf import (
    SOURCE_DATE_EPOCH,
    ExecutorFactory,
    bind_dossiers,
    dossier_template_identity,
    render_executive_candidate_latex_bytes,
    render_executive_latex,
    render_executive_pdf,
    template_dir,
    valid_pdf,
)
from .render import render_markdown
from .report import build_report, report_schema_name
from .sarif import chain_manifest_items, gate_sarif
from .settings import FinalReportSettings

JOB_ID = "job_final_report_publication"
SCHEMA = FINAL_REPORT_HANDOFF_SCHEMA
GATE_JOB = "job_final_publication_gate"
SCHEMA_ROOT = Path("docs") / "schemas" / "final-report"
TOPOLOGY = {"load": ("accepted_gate",), "report": ("assemble", "render", "render_pdf"),
            "acceptance": ("publish_handoff",)}
IMPLEMENTATION = "appsec-review/final-report-publication/1"
REPORT_JSON = "final-report.json"
REPORT_MARKDOWN = "final-report.md"
REPORT_HTML = "final-report.html"
PDF_RECEIPT = "final-report-pdf-receipt"

PRODUCES: tuple[Artifact, ...] = (
    FINAL_REPORT_PUBLICATIONS,
    FINAL_REPORT_SARIF,
    FINAL_REPORT_SARIF_ACCOUNTING,
)

CONSUMES: tuple[Artifact, ...] = (
    PUBLICATION_GATE_DECISIONS,
)


def _configuration_profile(run_root: Path, resolved_config_sha256: str | None = None) -> Mapping[str, Any]:
    """The runtime profile (name and layer hash) the attempt was configured with, from its verified snapshot."""
    base_sha = resolved_configuration_identity(run_root)
    if resolved_config_sha256 is not None and resolved_config_sha256 != base_sha:
        record = configuration_snapshot(run_root, resolved_config_sha256).document
    else:
        record = json.loads((run_root / "data" / "configuration" / "resolved.json").read_text(encoding="utf-8"))
    profile = record.get("configuration_profile") or {"name": "dev", "sha256": None}
    return {"name": profile["name"], "sha256": profile.get("sha256")}


def _settings(unit: UnitContext) -> FinalReportSettings:
    return FinalReportSettings.from_mapping(unit.job.config.settings)


def _validate(context: Any, _result: Any) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("final report topology does not match configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"final report task configuration mismatch: {step}")
    FinalReportSettings.from_mapping(context.config.settings)


def _check(schemas: SchemaSet, name: str, document: Any) -> None:
    errors = schemas.errors(name, document)
    if errors:
        raise IntegrityError(f"{name} does not satisfy its schema: {'; '.join(errors[:3])}")


def pdf_record(receipt: Mapping[str, Any], files: Mapping[str, Any]) -> dict[str, Any]:
    """The handoff's ``pdf`` field: the executive PDF's outcome, from its receipt."""
    return {"state": receipt["status"], "reason": receipt["reason"], "file": files["pdf"],
            "sha256": receipt["pdf_sha256"], "latex": files["latex"], "receipt": files["receipt"]}


def build_job(*, repository_root: Path | None = None,
              executor_factory: ExecutorFactory = ContainerExecutor,
              max_workers: int | None = None) -> Job:
    """``repository_root`` is injectable for acceptance tests whose configuration lives elsewhere;
    ``executor_factory`` lets unit tests stand in for the container runtime of the PDF renderer."""
    if max_workers is not None and (isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers < 1):
        raise ValueError("max_workers must be a positive integer")
    effective_pdf_workers = (
        max_workers if max_workers is not None else (4 if executor_factory is ContainerExecutor else 1)
    )

    def _root(unit: UnitContext) -> Path:
        return Path(repository_root or unit.job.repository_root).resolve()

    def _schemas(unit: UnitContext) -> SchemaSet:
        schema_dir = _root(unit) / SCHEMA_ROOT
        for filename, expected in FINAL_REPORT_SCHEMA_SHA256.items():
            path = schema_dir / filename
            try:
                actual = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError as exc:
                raise IntegrityError(f"final report schema unavailable: {filename}") from exc
            if actual != expected:
                raise IntegrityError(f"final report schema digest mismatch: {filename}")
        return SchemaSet(schema_dir)

    def load(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        accepted, gate = load_accepted_gate(
            run_root, _schemas(unit), expected_handoff_sha256=unit.job.upstream_handoffs.get(GATE_JOB))
        published = accepted.handoff["outputs"]["acceptance.publish_handoff"]
        reference = published["artifact"]
        counts = gate["package_counts"]
        gate_handoff = {"path": accepted.path, "sha256": accepted.sha256}
        return {"gate_handoff": gate_handoff,
                "gate_document": {"path": reference["path"], "sha256": reference["sha256"]},
                "gate_status": gate["status"], "review_status": gate["review"]["status"],
                "package_counts": counts, "binding_count": len(gate["bindings"]),
                "gaps": [], "terminal_status": "SUCCEEDED"}

    def assemble(unit: UnitContext) -> Mapping[str, Any]:
        started = time.monotonic()
        loaded = unit.output("load.accepted_gate")
        gate = read_bound_json(unit.job.run_root, loaded["gate_document"])
        report = build_report(gate, gate_handoff=loaded["gate_handoff"], gate_document=loaded["gate_document"],
                              configuration_profile=_configuration_profile(
                                  unit.job.run_root, unit.job.resolved_config_sha256),
                              chain_manifest_items=chain_manifest_items(unit.job.run_root, gate))
        _check(_schemas(unit), report_schema_name(report), report)
        pub_dir = unit.job.output_dir(FINAL_REPORT_PUBLICATIONS)
        path = pub_dir / REPORT_JSON
        atomic_json(path, report)
        sarif = gate_sarif(unit.job.run_root, gate, report)
        _check(_schemas(unit), "sarif-export-result", sarif.result)
        sarif_path = unit.job.output_dir(FINAL_REPORT_SARIF) / SARIF_DOCUMENT_NAME
        sarif_result_path = unit.job.output_dir(FINAL_REPORT_SARIF_ACCOUNTING) / SARIF_RESULT_NAME
        atomic_bytes(sarif_path, sarif.sarif_bytes)
        atomic_json(sarif_result_path, sarif.result)
        tracker = report.get("radar_tracker") or {}
        radar_conf = tracker.get("coverage_confidence") or {}
        r_tel = radar_telemetry(tracker)
        posture = report.get("executive_posture") or {}
        unit.job.events.write(
            "FINAL_REPORT_ASSEMBLED",
            findings=len(report["findings"]),
            publishable_count=len(report["findings"]),
            backlog_count=len(report["verification_backlog"]),
            withheld_count=len(report["withheld"]),
            attachment_count=sum(len(rows) for rows in gate["attachments"].values()),
            gap_count=sum(item["kind"] == "gap" for item in report["limitations"]),
            duration_ms=max(0, round((time.monotonic() - started) * 1000)),
            verification_backlog=len(report["verification_backlog"]),
            limitation_count=len(report["limitations"]),
            certified_outcome_counts={name: len(gate["attachments"][name])
                                       for name in sorted(gate["attachments"])},
            radar_verified_axes=int(radar_conf.get("verified_axes", 0)),
            radar_gap_axes=int(radar_conf.get("gap_axes", 0)),
            coverage_confidence_score=radar_conf.get("confidence_score"),
            coverage_confidence_gap_reasons=radar_conf.get("gap_reasons", []),
            chain_elevated_count=int(posture.get("chain_elevated_findings_count", 0)),
            reachable_supply_chain_advisories_count=posture["reachable_supply_chain_advisories_count"],
            reachable_supply_chain_gap_reasons=posture["reachable_supply_chain_gap_reasons"],
            remediation_roadmap_count=len(report.get("remediation_roadmap") or ()),
            named_gap_count=len(report.get("named_coverage_gaps") or ()),
            radar_counts_by_axis_and_series=r_tel["reporting.radar_counts_by_axis_and_series"],
            radar_gap_reasons_by_axis=r_tel["reporting.radar_gap_reasons_by_axis"],
            radar_metric_gap_reasons_by_axis=r_tel["reporting.radar_metric_gap_reasons_by_axis"],
            funnel_conversion_rates=r_tel["reporting.funnel_conversion_rates"],
            funnel_gap_reasons=r_tel["reporting.funnel_gap_reasons"],
            runtime_verified=False,
        )
        return {"artifact": artifact_ref(unit.job.run_root, path),
                "sarif": artifact_ref(unit.job.run_root, sarif_path),
                "sarif_result": artifact_ref(unit.job.run_root, sarif_result_path),
                "gaps": list(sarif.gaps), "terminal_status": sarif.result["terminal_status"]}

    def render(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit)
        root = unit.job.run_root
        pub_dir = unit.job.output_dir(FINAL_REPORT_PUBLICATIONS)
        report = read_bound_json(root, unit.output("report.assemble")["artifact"])
        gate = read_bound_json(root, unit.output("load.accepted_gate")["gate_document"])
        dossiers = bind_dossiers(root, report, gate["bindings"])
        formats = {row.dossier_id: row.additional_formats for row in dossiers}
        text = render_markdown(report, evidence_ids=settings.markdown_evidence_ids, gap_ids=settings.markdown_gap_ids,
                               dossier_formats=formats)
        if text != render_markdown(report, evidence_ids=settings.markdown_evidence_ids,
                                   gap_ids=settings.markdown_gap_ids, dossier_formats=formats):
            raise IntegrityError("report rendering is not deterministic")
        html_text = render_executive_html(report, dossiers)
        if html_text != render_executive_html(report, dossiers):
            raise IntegrityError("executive HTML rendering is not deterministic")
        path = pub_dir / REPORT_MARKDOWN
        html_path = pub_dir / REPORT_HTML
        atomic_bytes(path, text.encode("utf-8"))
        atomic_bytes(html_path, html_text.encode("utf-8"))
        candidate_refs: dict[str, dict[str, dict[str, str]]] = {}
        for cid in CANDIDATE_IDS:
            doc_one = build_executive_candidate_document(
                cid, report, dossiers=dossiers, source_date_epoch=SOURCE_DATE_EPOCH,
            )
            doc_two = build_executive_candidate_document(
                cid, report, dossiers=dossiers, source_date_epoch=SOURCE_DATE_EPOCH,
            )
            cand_md = render_executive_candidate_markdown(doc_one)
            if cand_md != render_executive_candidate_markdown(doc_two):
                raise IntegrityError(f"executive candidate {cid} Markdown rendering is not deterministic")
            cand_html = render_executive_candidate_html(doc_one)
            if cand_html != render_executive_candidate_html(doc_two):
                raise IntegrityError(f"executive candidate {cid} HTML rendering is not deterministic")
            cand_md_path = pub_dir / f"executive-report-candidate-{cid}.md"
            cand_html_path = pub_dir / f"executive-report-candidate-{cid}.html"
            atomic_bytes(cand_md_path, cand_md.encode("utf-8"))
            atomic_bytes(cand_html_path, cand_html.encode("utf-8"))
            candidate_refs[cid] = {
                "markdown": artifact_ref(root, cand_md_path),
                "html": artifact_ref(root, cand_html_path),
            }
        return {
            "artifact": artifact_ref(unit.job.run_root, path),
            "html": artifact_ref(unit.job.run_root, html_path),
            "executive_candidates": candidate_refs,
            "settings": settings.identity(),
            "gaps": [],
            "terminal_status": "SUCCEEDED",
        }

    def render_pdf(unit: UnitContext) -> Mapping[str, Any]:
        started = time.monotonic()
        settings = _settings(unit)
        run_root = unit.job.run_root
        repo_root = _root(unit)
        schemas = _schemas(unit)
        tpl_dir = template_dir(repo_root)
        pub_dir = unit.job.output_dir(FINAL_REPORT_PUBLICATIONS)
        loaded, assembled = unit.output("load.accepted_gate"), unit.output("report.assemble")
        gate = read_bound_json(run_root, loaded["gate_document"])
        report = read_bound_json(run_root, assembled["artifact"])
        dossiers = bind_dossiers(run_root, report, gate["bindings"])
        cand_tex_by_id = {
            cid: render_executive_candidate_latex_bytes(cid, report, dossiers, tpl_dir)
            for cid in CANDIDATE_IDS
        }

        def _render_primary() -> dict[str, Any]:
            return render_executive_pdf(
                run_root, pub_dir, report, dossiers, report_ref=assembled["artifact"],
                settings=settings, repository_root=repo_root, executor_factory=executor_factory,
            )

        def _render_candidate(cid: str) -> dict[str, Any]:
            return render_executive_pdf(
                run_root,
                pub_dir,
                report,
                dossiers,
                report_ref=assembled["artifact"],
                settings=settings,
                repository_root=repo_root,
                executor_factory=executor_factory,
                stem=f"executive-report-candidate-{cid}",
                receipt_name=f"receipt-candidate-{cid}.json",
                artifact_prefix=f"candidate-{cid}-",
                latex_bytes=cand_tex_by_id[cid],
                template_identity_fn=dossier_template_identity,
                gap_prefix=f"executive_candidate_{cid}_pdf",
            )

        candidate_pdfs: dict[str, dict[str, Any]] = {}
        if effective_pdf_workers <= 1 or not settings.render_pdf or not CANDIDATE_IDS:
            result = _render_primary()
            _check(schemas, PDF_RECEIPT, read_bound_json(run_root, result["files"]["receipt"]))
            unit.job.events.write("FINAL_REPORT_PDF_RENDERED", status=result["status"], findings=len(report["findings"]),
                                  dossiers_certified=len(dossiers), dossiers_read=sum(1 for row in dossiers if row.document),
                                  gap_count=len(result["gaps"]), render_pdf=settings.render_pdf,
                                  duration_ms=max(0, round((time.monotonic() - started) * 1000)))
            for cid in CANDIDATE_IDS:
                cand_res = _render_candidate(cid)
                _check(schemas, PDF_RECEIPT, read_bound_json(run_root, cand_res["files"]["receipt"]))
                candidate_pdfs[cid] = cand_res
        else:
            worker_count = min(effective_pdf_workers, 1 + len(CANDIDATE_IDS))
            with PublicationThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="final-report-pdf") as pool:
                primary_future = pool.submit(_render_primary)
                cand_futures = [(cid, pool.submit(_render_candidate, cid)) for cid in CANDIDATE_IDS]
                result = primary_future.result()
                rendered_candidates = [(cid, fut.result()) for cid, fut in cand_futures]
            _check(schemas, PDF_RECEIPT, read_bound_json(run_root, result["files"]["receipt"]))
            unit.job.events.write("FINAL_REPORT_PDF_RENDERED", status=result["status"], findings=len(report["findings"]),
                                  dossiers_certified=len(dossiers), dossiers_read=sum(1 for row in dossiers if row.document),
                                  gap_count=len(result["gaps"]), render_pdf=settings.render_pdf,
                                  duration_ms=max(0, round((time.monotonic() - started) * 1000)))
            for cid, cand_res in rendered_candidates:
                _check(schemas, PDF_RECEIPT, read_bound_json(run_root, cand_res["files"]["receipt"]))
                candidate_pdfs[cid] = cand_res
        pdf_gaps = [
            producer_gap(GapCode.PRODUCER_REPORTED_GAP, gap, scope_id="executive_pdf")
            for gap in result["gaps"]
        ]
        primary_suffixes = {gap.removeprefix("final_report_pdf_") for gap in result["gaps"]}
        for cid, cand_res in candidate_pdfs.items():
            for cgap in cand_res["gaps"]:
                suffix = cgap.removeprefix(f"executive_candidate_{cid}_pdf_")
                if cgap not in result["gaps"] and suffix not in primary_suffixes:
                    pdf_gaps.append(
                        producer_gap(GapCode.PRODUCER_REPORTED_GAP, cgap, scope_id=f"executive_candidate_{cid}_pdf")
                    )
        return {"status": result["status"], "reason": result["reason"], "files": result["files"],
                "tex_sha256": result["tex_sha256"], "pdf_sha256": result["pdf_sha256"],
                "executive_candidates": candidate_pdfs,
                "settings": settings.pdf_identity(),
                "gaps": pdf_gaps,
                "terminal_status": "SUCCEEDED" if not pdf_gaps else "COMPLETED_WITH_GAPS"}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        settings = _settings(unit)
        schemas = _schemas(unit)
        tpl_dir = template_dir(_root(unit))
        loaded, assembled, rendered, pdf = (unit.output(name) for name in (
            "load.accepted_gate", "report.assemble", "report.render", "report.render_pdf"))
        gate = read_bound_json(run_root, loaded["gate_document"])
        _verify_bindings(run_root, gate)
        report = read_bound_json(run_root, assembled["artifact"])
        _check(schemas, report_schema_name(report), report)
        if report["provenance"]["gate_handoff"] != loaded["gate_handoff"]:
            raise IntegrityError("final report is not bound to the accepted gate handoff")
        expected_report = build_report(
            gate, gate_handoff=loaded["gate_handoff"], gate_document=loaded["gate_document"],
            configuration_profile=_configuration_profile(run_root, unit.job.resolved_config_sha256),
            chain_manifest_items=chain_manifest_items(run_root, gate))
        if report != expected_report:
            raise IntegrityError("final-report.json is not the projection of the accepted gate")
        sarif = gate_sarif(run_root, gate, report)
        _check(schemas, "sarif-export-result", sarif.result)
        if (read_bound(run_root, assembled["sarif"]) != sarif.sarif_bytes
                or read_bound_json(run_root, assembled["sarif_result"]) != sarif.result):
            raise IntegrityError("SARIF does not match the accepted gate projection")
        dossiers = bind_dossiers(run_root, report, gate["bindings"])
        formats = {row.dossier_id: row.additional_formats for row in dossiers}
        expected = render_markdown(report, evidence_ids=settings.markdown_evidence_ids,
                                   gap_ids=settings.markdown_gap_ids, dossier_formats=formats).encode("utf-8")
        if read_bound(run_root, rendered["artifact"]) != expected:
            raise IntegrityError("final-report.md is not the rendering of final-report.json")
        if report["provenance"]["gate_handoff"] != loaded["gate_handoff"]:
            raise IntegrityError("final report is not bound to the accepted gate handoff")
        expected_html = render_executive_html(report, dossiers).encode("utf-8")
        if read_bound(run_root, rendered["html"]) != expected_html:
            raise IntegrityError("final-report.html is not the rendering of final-report.json")
        files = pdf["files"]
        receipt = read_bound_json(run_root, files["receipt"])
        _check(schemas, PDF_RECEIPT, receipt)
        tex = read_bound(run_root, files["latex"])
        if tex != render_executive_latex(report, dossiers, tpl_dir):
            raise IntegrityError("final-report.tex is not the rendering of final-report.json and its bound dossiers")
        if receipt["tex_sha256"] != hashlib.sha256(tex).hexdigest() or receipt["report"] != assembled["artifact"]:
            raise IntegrityError("the executive PDF receipt does not name the published report and LaTeX")
        if receipt["status"] == "rendered":
            if files["pdf"] is None or receipt["pdf_sha256"] != files["pdf"]["sha256"]:
                raise IntegrityError("the executive PDF receipt claims a rendering without the PDF it hashes")
            if not valid_pdf(read_bound(run_root, files["pdf"]), settings.max_pdf_bytes):
                raise IntegrityError("final-report.pdf is not a valid PDF")
        elif files["pdf"] is not None or receipt["pdf_sha256"] is not None:
            raise IntegrityError("a PDF is published without a rendered receipt")
        rendered_cands = rendered.get("executive_candidates")
        pdf_cands = pdf.get("executive_candidates")
        if not isinstance(rendered_cands, Mapping) or not isinstance(pdf_cands, Mapping):
            raise IntegrityError("executive candidate renderings are missing from upstream units")
        published_candidates: dict[str, dict[str, Any]] = {}
        for cid in CANDIDATE_IDS:
            if cid not in rendered_cands or cid not in pdf_cands:
                raise IntegrityError(f"missing executive candidate {cid} artifacts")
            cand_doc = build_executive_candidate_document(
                cid, report, dossiers=dossiers, source_date_epoch=SOURCE_DATE_EPOCH,
            )
            expected_cand_md = render_executive_candidate_markdown(cand_doc).encode("utf-8")
            if read_bound(run_root, rendered_cands[cid]["markdown"]) != expected_cand_md:
                raise IntegrityError(f"executive-report-candidate-{cid}.md is not the rendering of final-report.json")
            expected_cand_html = render_executive_candidate_html(cand_doc).encode("utf-8")
            if read_bound(run_root, rendered_cands[cid]["html"]) != expected_cand_html:
                raise IntegrityError(f"executive-report-candidate-{cid}.html is not the rendering of final-report.json")
            cand_files = pdf_cands[cid]["files"]
            cand_receipt = read_bound_json(run_root, cand_files["receipt"])
            _check(schemas, PDF_RECEIPT, cand_receipt)
            cand_tex = read_bound(run_root, cand_files["latex"])
            if cand_tex != render_executive_candidate_latex_bytes(cid, report, dossiers, tpl_dir):
                raise IntegrityError(f"executive-report-candidate-{cid}.tex does not match final-report.json")
            if cand_receipt["tex_sha256"] != hashlib.sha256(cand_tex).hexdigest() or cand_receipt["report"] != assembled["artifact"]:
                raise IntegrityError(f"receipt-candidate-{cid}.json does not name the published report and LaTeX")
            if cand_receipt["status"] == "rendered":
                if cand_files["pdf"] is None or cand_receipt["pdf_sha256"] != cand_files["pdf"]["sha256"]:
                    raise IntegrityError(f"receipt-candidate-{cid}.json claims a rendering without the PDF it hashes")
                if not valid_pdf(read_bound(run_root, cand_files["pdf"]), settings.max_pdf_bytes):
                    raise IntegrityError(f"executive-report-candidate-{cid}.pdf is not a valid PDF")
            elif cand_files["pdf"] is not None or cand_receipt["pdf_sha256"] is not None:
                raise IntegrityError(f"executive-report-candidate-{cid}.pdf is published without a rendered receipt")
            published_candidates[cid] = {
                "label": CANDIDATE_LABELS[cid],
                "title": CANDIDATE_TITLES[cid],
                "markdown": rendered_cands[cid]["markdown"],
                "html": rendered_cands[cid]["html"],
                "pdf": pdf_record(cand_receipt, cand_files),
            }
        # SARIF already carries every gate gap. Reuse those identities and the PDF unit's records
        # so publication and runtime outcome aggregation do not count the same gap again.
        gaps = list(pdf["gaps"]) + list(sarif.gaps)
        counts = report["summary"]["package_counts"]
        posture = report.get("executive_posture") or {}
        unit.job.events.write(
            "FINAL_REPORT_PUBLISHED",
            publication=report["status"]["publication"],
            review_complete=report["status"]["review_complete"],
            findings=counts["publishable"],
            verification_backlog=counts["verification_backlog"],
            withheld=counts["withheld"],
            release_readiness=posture.get("release_readiness", "UNKNOWN"),
            pdf=receipt["status"],
        )
        return {
            "schema": FINAL_REPORT_HANDOFF_SCHEMA,
            "report_schema": FINAL_REPORT_SCHEMA,
            "artifact": assembled["artifact"],
            "markdown": rendered["artifact"],
            "html": rendered["html"],
            "executive_candidates": published_candidates,
            "sarif": assembled["sarif"],
            "sarif_result": assembled["sarif_result"],
            "gate_handoff": loaded["gate_handoff"],
            "status": report["status"],
            "package_counts": counts,
            "item_count": counts["publishable"] + counts["verification_backlog"],
            "pdf": pdf_record(receipt, files),
            "poc_handoff": report["provenance"].get("poc_handoff"),
            "gaps": gaps,
            "terminal_status": "SUCCEEDED" if not gaps else "COMPLETED_WITH_GAPS",
        }

    units = (
        Unit("load.accepted_gate", load),
        Unit("report.assemble", assemble, ("load.accepted_gate",)),
        Unit("report.render", render, ("load.accepted_gate", "report.assemble")),
        Unit("report.render_pdf", render_pdf, ("load.accepted_gate", "report.assemble")),
        Unit("acceptance.publish_handoff", publish,
             ("load.accepted_gate", "report.assemble", "report.render", "report.render_pdf")),
    )
    implementation = None
    return Job(
        JOB_ID,
        "final_report_publication",
        UnitExecutor(units).execute,
        input_validators=(_validate,),
        schema_identity=FINAL_REPORT_HANDOFF_SCHEMA,
        implementation_identity=implementation,
        validation_identity=implementation,
        units=units,
        produces=PRODUCES,
        consumes=CONSUMES,
        schedule_after=(GATE_JOB,),
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.ACCEPTED_EVIDENCE,
        propagate_handoff=True,
    )
