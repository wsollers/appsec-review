"""``job_final_report_publication``: the terminal, deterministic report of the review pipeline.

Units: ``load.accepted_gate`` re-verifies the accepted ``job_final_publication_gate`` handoff, the
gate document and every artifact the gate binds, ``report.assemble`` writes the schema-validated
``final-report.json``, ``report.render`` renders ``final-report.md`` from that JSON and certified
format references, and
``final-report.html`` from that JSON plus gate-bound dossier summaries. ``report.render_pdf``
renders the executive ``final-report.pdf`` (with its ``final-report.tex``
and a receipt) from that JSON plus the gate-bound dossier documents, and ``acceptance.publish_handoff``
re-proves every file and publishes the hash-pinned handoff. The job calls no model, and the report
holds nothing the gate does not bind, except the rate-card cost of the model calls the run had logged when
this job loaded the gate; ``load.accepted_gate`` reads it once, so every later unit shows the same figures.

If the run has Lean decisions, they mark findings in the Markdown, HTML and PDF reports and have a page of their
own, ``lean-decisions``. They change nothing in ``final-report.json``, the SARIF export, the executive candidates
or the issue trackers. What the Lean coverage index says about the whole target goes into a separate
``lean-coverage.json``.
"""
from __future__ import annotations

from collections import ChainMap
from datetime import datetime, timezone
import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from appsec_review.applicability import resolved_configuration_identity
from appsec_review.container_runtime.executor import ContainerExecutor
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.jobs.artifacts import (
    FINAL_REPORT_LEAN_COVERAGE,
    FINAL_REPORT_PUBLICATIONS,
    FINAL_REPORT_SARIF,
    FINAL_REPORT_SARIF_ACCOUNTING,
    LEAN_COVERAGE_INDEX,
    LEAN_COVERAGE_MANIFEST,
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
from appsec_review.jobs import library_reachability_view, verifier_results_view
from appsec_review.jobs.lean_decisions import (
    INPUTS,
    check_page,
    decisions_shown_identity,
    read_decisions,
    with_decisions,
    write_page,
)
from appsec_review.jobs.review_scope_view import certified_places, certified_scope
from appsec_review.jobs.source_only_view import certified_summary
from appsec_review.lean.consumer import LeanVerificationView, load_lean_verification_context
from appsec_review.lean.coverage.report import write_run_summary
from appsec_review.observability.funnel import (
    is_non_scanner_tool_id, run_model_costs, scanner_owner_job, severity_policy_skips,
)
from appsec_review.private_index import PRIVATE_JOBS
from appsec_review.reporting.dimensions import radar_telemetry
from appsec_review.reporting.executive_candidates import (
    CANDIDATE_IDS,
    CANDIDATE_LABELS,
    CANDIDATE_TITLES,
    build_executive_candidate_document,
    render_executive_candidate_html,
    render_executive_candidate_markdown,
)
from appsec_review.reporting.executive_report import render_executive_html, with_attached_records
from appsec_review.reporting.sarif_contracts import SARIF_DOCUMENT_NAME, SARIF_RESULT_NAME
from appsec_review.review.models import IntegrityError
from appsec_review.review.risk_exceptions import pruned, pruned_lean, shown_chains, shown_gate, write_record
from appsec_review.review.shown_places import dicts_to_show
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor, host_sizing
from appsec_review.runtime.artifacts import Artifact
from appsec_review.runtime.capacity import CapacityExecutor
from appsec_review.runtime.configuration import configuration_snapshot
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.job import claimed_upstream_handoffs
from appsec_review.storage import atomic_bytes, atomic_json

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
    FINAL_REPORT_LEAN_COVERAGE,
)

CONSUMES: tuple[Artifact, ...] = (
    PUBLICATION_GATE_DECISIONS,
    *INPUTS,
    LEAN_COVERAGE_INDEX,
    LEAN_COVERAGE_MANIFEST,
)


def _resolved_configuration_record(run_root: Path, resolved_config_sha256: str | None = None) -> Mapping[str, Any]:
    base_sha = resolved_configuration_identity(run_root)
    if resolved_config_sha256 is not None and resolved_config_sha256 != base_sha:
        return configuration_snapshot(run_root, resolved_config_sha256).document
    return json.loads((run_root / "data" / "configuration" / "resolved.json").read_text(encoding="utf-8"))


def _configuration_profile(run_root: Path, resolved_config_sha256: str | None = None) -> Mapping[str, Any]:
    """The runtime profile (name and layer hash) the attempt was configured with, from its verified snapshot."""
    record = _resolved_configuration_record(run_root, resolved_config_sha256)
    profile = record.get("configuration_profile") or {"name": "dev", "sha256": None}
    return {"name": profile["name"], "sha256": profile.get("sha256")}


def _nonneg_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _bound_json_if_admitted(
    run_root: Path,
    ref: Any,
    bound_set: set[tuple[str, str]],
) -> Mapping[str, Any] | None:
    if not isinstance(ref, Mapping):
        return None
    p, s = ref.get("path"), ref.get("sha256")
    if not isinstance(p, str) or not isinstance(s, str) or (p, s) not in bound_set:
        return None
    doc = read_bound_json(run_root, {"path": p, "sha256": s})
    return doc if isinstance(doc, Mapping) else None


def _gate_bound_lean_context(run_root: Path, gate: Mapping[str, Any]) -> LeanVerificationView:
    bound_set = {
        (str(row["path"]), str(row["sha256"]))
        for row in (gate.get("bindings") or ())
        if isinstance(row, Mapping) and isinstance(row.get("path"), str) and isinstance(row.get("sha256"), str)
    }
    return load_lean_verification_context(run_root, bound_set=bound_set)


def _source_only_context(unit: UnitContext, gate: Mapping[str, Any]) -> Mapping[str, Any] | None:
    return certified_summary(unit.job.run_root, gate,
                             _resolved_configuration_record(unit.job.run_root, unit.job.resolved_config_sha256))


def _verifier_results(run_root: Path, gate: Mapping[str, Any], exceptions: Any) -> Mapping[str, Any] | None:
    return pruned(exceptions, verifier_results_view.certified(run_root, gate))


def _library_context(unit: UnitContext, gate: Mapping[str, Any]) -> Mapping[str, Any] | None:
    return library_reachability_view.certified(unit.job.run_root, gate,
                                               _resolved_configuration_record(unit.job.run_root, unit.job.resolved_config_sha256))


def _funnel_context(unit: UnitContext, gate: Mapping[str, Any], loaded: Mapping[str, Any]) -> dict[str, Any]:
    context = _gate_bound_funnel_context(unit.job.run_root, gate, unit.job.resolved_config_sha256)
    costs = loaded.get("model_costs")
    return context if costs is None else {**context, "costs": costs}


def _gate_bound_funnel_context(
    run_root: Path,
    gate: Mapping[str, Any],
    resolved_config_sha256: str | None = None,
) -> dict[str, Any]:
    """Extract deterministic funnel metadata strictly from gate-bound artifacts and resolved config."""
    bound_set = {
        (str(row["path"]), str(row["sha256"]))
        for row in (gate.get("bindings") or ())
        if isinstance(row, Mapping) and "path" in row and "sha256" in row
    }
    cfg_record = _resolved_configuration_record(run_root, resolved_config_sha256)
    jobs_cfg = cfg_record.get("jobs") if isinstance(cfg_record, Mapping) and isinstance(cfg_record.get("jobs"), Mapping) else {}

    club_enabled: bool | None = None
    irc_cfg = jobs_cfg.get("job_independent_review_club")
    if isinstance(irc_cfg, Mapping) and isinstance(irc_cfg.get("settings"), Mapping):
        raw_en = irc_cfg["settings"].get("enabled")
        if isinstance(raw_en, bool):
            club_enabled = raw_en

    judge_mode: str | None = None
    isr_cfg = jobs_cfg.get("job_inference_security_review")
    if isinstance(isr_cfg, Mapping) and isinstance(isr_cfg.get("settings"), Mapping):
        isr_settings = isr_cfg["settings"]
        roles_cfg = isr_settings.get("roles")
        if isinstance(roles_cfg, Mapping) and isinstance(roles_cfg.get("adjudication_judge"), Mapping):
            when_val = roles_cfg["adjudication_judge"].get("when")
            if isinstance(when_val, str) and when_val:
                judge_mode = when_val
        if judge_mode is None and isinstance(isr_settings.get("adjudication"), Mapping):
            jm_val = isr_settings["adjudication"].get("judge_mode")
            if isinstance(jm_val, str) and jm_val:
                judge_mode = jm_val

    stages: dict[str, int | None] = {}
    trunc: dict[str, Any] = {
        "club_enabled": club_enabled,
        "judge_mode": judge_mode,
    }
    scanner_matrix: list[dict[str, Any]] = []
    sub_metrics: dict[str, int | None] = {}

    review_ref = (gate.get("inputs") or {}).get("review_handoff") if isinstance(gate.get("inputs"), Mapping) else None
    review_doc = _bound_json_if_admitted(run_root, review_ref, bound_set)
    if review_doc is not None and review_doc.get("schema") == "appsec-review/inference-review-handoff/3":
        acc = review_doc.get("accounting") if isinstance(review_doc.get("accounting"), Mapping) else {}
        lanes = acc.get("lanes") if isinstance(acc.get("lanes"), Sequence) else ()
        if lanes:
            stages["review_packages"] = sum(
                _nonneg_int(ln.get("packages_expected")) or 0
                for ln in lanes
                if isinstance(ln, Mapping)
            )
            trunc["truncated_packages_count"] = sum(
                _nonneg_int(ln.get("gapped_packages")) or 0
                for ln in lanes
                if isinstance(ln, Mapping)
            )
        non_lead_obs = 0
        below_cutoff_units = 0
        for b_path, b_sha in sorted(bound_set):
            if b_path.endswith("package-manifest.json"):
                pm_doc = _bound_json_if_admitted(run_root, {"path": b_path, "sha256": b_sha}, bound_set)
                if isinstance(pm_doc, Mapping) and isinstance(pm_doc.get("counts"), Mapping):
                    nl = pm_doc["counts"].get("non_lead_observations")
                    if isinstance(nl, Mapping):
                        non_lead_obs = max(non_lead_obs, sum(_nonneg_int(v) or 0 for v in nl.values()))
                    elif _nonneg_int(nl) is not None:
                        non_lead_obs = max(non_lead_obs, int(nl))
                    units_map = pm_doc["counts"].get("units")
                    if isinstance(units_map, Mapping) and _nonneg_int(units_map.get("below_cutoff")) is not None:
                        below_cutoff_units = max(below_cutoff_units, int(units_map["below_cutoff"]))

        raw_sast_ref = review_doc.get("sast_alert_accounting")
        sast_doc = _bound_json_if_admitted(run_root, raw_sast_ref, bound_set)
        if (
            sast_doc is None
            and isinstance(raw_sast_ref, Mapping)
            and isinstance(raw_sast_ref.get("path"), str)
            and isinstance(raw_sast_ref.get("sha256"), str)
        ):
            sast_disk = (run_root / raw_sast_ref["path"]).resolve()
            if sast_disk.is_file():
                try:
                    verified_sast = read_bound_json(
                        run_root,
                        {"path": raw_sast_ref["path"], "sha256": raw_sast_ref["sha256"]},
                    )
                    if isinstance(verified_sast, Mapping):
                        sast_doc = verified_sast
                except (OSError, ValueError, IntegrityError):
                    sast_doc = None
        if sast_doc is not None:
            elig = _nonneg_int(sast_doc.get("eligible_total"))
            excl = _nonneg_int(sast_doc.get("excluded_out_of_scope_total"))
            if elig is not None:
                stages["in_scope_leads"] = elig
            if excl is not None:
                trunc["excluded_observations_total"] = excl
            if elig is not None and excl is not None:
                stages["raw_sast_observations"] = elig + excl + non_lead_obs
            by_sc = sast_doc.get("by_scanner")
            if isinstance(by_sc, Mapping):
                stages["triaged_admitted"] = sum(
                    _nonneg_int(entry.get("admitted")) or 0
                    for entry in by_sc.values()
                    if isinstance(entry, Mapping)
                )
                for sc_name, sc_entry in sorted(by_sc.items()):
                    if (
                        not isinstance(sc_name, str)
                        or sc_name in {"(unlinked)", "(unknown)"}
                        or is_non_scanner_tool_id(sc_name)
                        or not isinstance(sc_entry, Mapping)
                    ):
                        continue
                    owner_job = scanner_owner_job(sc_name)
                    scanner_matrix.append({
                        "scanner": sc_name,
                        "job_id": owner_job,
                        "status": "ran",
                        "raw_findings": _nonneg_int(sc_entry.get("eligible")) or 0,
                        "gap_count": 0,
                        "detail": "gate_bound_sast_accounting",
                    })
            by_sev = sast_doc.get("by_severity")
            if isinstance(by_sev, Mapping):
                med_e = by_sev.get("medium") if isinstance(by_sev.get("medium"), Mapping) else {}
                low_e = by_sev.get("low") if isinstance(by_sev.get("low"), Mapping) else {}
                trunc["skipped_medium_leads"] = max(
                    0, (_nonneg_int(med_e.get("eligible")) or 0) - (_nonneg_int(med_e.get("admitted")) or 0)
                )
                trunc["skipped_low_leads"] = max(
                    0, (_nonneg_int(low_e.get("eligible")) or 0) - (_nonneg_int(low_e.get("admitted")) or 0)
                )
            by_disp = sast_doc.get("by_disposition")
            if isinstance(by_disp, Mapping):
                trunc["skipped_severity_policy_total"] = severity_policy_skips(by_disp)
                b_def = _nonneg_int(by_disp.get("incomplete:budget_deferred"))
                if b_def is not None or below_cutoff_units > 0:
                    trunc["truncated_packages_count"] = (b_def or 0) + below_cutoff_units

    attachments = gate.get("attachments") if isinstance(gate.get("attachments"), Mapping) else {}
    sbx_executed = 0
    sbx_repro = 0
    for poc_row in attachments.get("poc_generation") or ():
        if not isinstance(poc_row, Mapping) or not isinstance(poc_row.get("files"), Mapping):
            continue
        comp_doc = _bound_json_if_admitted(run_root, poc_row["files"].get("compile"), bound_set)
        if comp_doc is not None and isinstance(comp_doc.get("sandbox_execution"), Mapping):
            sbx = comp_doc["sandbox_execution"]
            if sbx.get("status") not in {None, "not_executed", "disabled", "policy_denied"}:
                sbx_executed += 1
                if sbx.get("crash_reproduced") is True:
                    sbx_repro += 1
    if sbx_executed > 0:
        sub_metrics["poc_sandbox_reproduced"] = sbx_repro

    repro_checked = 0
    repro_stopped = 0
    for val_row in attachments.get("remediation_validation") or ():
        if not isinstance(val_row, Mapping):
            continue
        val_doc = _bound_json_if_admitted(run_root, val_row.get("validation"), bound_set)
        if val_doc is not None and isinstance(val_doc.get("checks"), Mapping):
            for chk_key in ("regression_compile", "runtime_regression"):
                chk = val_doc["checks"].get(chk_key)
                if isinstance(chk, Mapping):
                    repro_doc = _bound_json_if_admitted(run_root, chk.get("artifact"), bound_set)
                    if (
                        repro_doc is not None
                        and isinstance(repro_doc.get("patch_stops_repro"), bool)
                        and repro_doc.get("status") not in {None, "unavailable", "not_executed", "disabled"}
                    ):
                        repro_checked += 1
                        if repro_doc["patch_stops_repro"] is True:
                            repro_stopped += 1
                        break
    if repro_checked > 0:
        sub_metrics["remediation_patch_stops_repro"] = repro_stopped

    no_build_cfg = bool(
        isinstance(cfg_record, Mapping)
        and (
            cfg_record.get("no_build") is True
            or (
                isinstance(cfg_record.get("build_capture"), Mapping)
                and str(cfg_record["build_capture"].get("mode") or "").lower() == "disabled"
            )
        )
    )
    return {
        "build_mode": "disabled" if no_build_cfg else "enabled",
        "context_condition": "source_only" if no_build_cfg else "build_context",
        "stages": stages,
        "sub_metrics": sub_metrics,
        "scanner_matrix": scanner_matrix,
        "truncation_and_exclusions": trunc,
    }


def _bind_workbench_metadata(
    run_root: Path,
    report: Mapping[str, Any],
    bindings: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Read gate-bound PoC reproducer and remediation validation sidecars for the HTML workbench."""
    bound_set = {
        (str(row["path"]), str(row["sha256"]))
        for row in bindings
        if isinstance(row, Mapping) and "path" in row and "sha256" in row
    }
    poc_meta: dict[str, dict[str, Any]] = {}
    rem_meta: dict[str, dict[str, Any]] = {}

    for poc_row in ((report.get("poc_outcomes") or {}).get("items") or ()):
        if not isinstance(poc_row, Mapping):
            continue
        files = poc_row.get("files") if isinstance(poc_row.get("files"), Mapping) else {}
        comp_doc = _bound_json_if_admitted(run_root, files.get("compile"), bound_set)
        prov_doc = _bound_json_if_admitted(run_root, files.get("provenance"), bound_set)
        entry: dict[str, Any] = {"status": poc_row.get("status")}
        for doc in (comp_doc, prov_doc):
            if doc is None:
                continue
            if "slim_reproducer" not in entry and isinstance(doc.get("slim_reproducer"), Mapping):
                entry["slim_reproducer"] = dict(doc["slim_reproducer"])
            if "sandbox_execution" not in entry and isinstance(doc.get("sandbox_execution"), Mapping):
                entry["sandbox_execution"] = dict(doc["sandbox_execution"])
        for k in (poc_row.get("finding_package_id"), poc_row.get("claim_id")):
            if isinstance(k, str) and k:
                poc_meta[k] = entry

    for plan_row in ((report.get("remediation_planning") or {}).get("items") or ()):
        if not isinstance(plan_row, Mapping):
            continue
        binding = plan_row.get("finding") if isinstance(plan_row.get("finding"), Mapping) else {}
        plan_doc = _bound_json_if_admitted(run_root, plan_row.get("plan"), bound_set)
        entry: dict[str, Any] = {"planning_status": plan_row.get("status")}
        if plan_doc is not None:
            if isinstance(plan_doc.get("violated_invariant"), str):
                entry["violated_invariant"] = plan_doc["violated_invariant"]
            if isinstance(plan_doc.get("corrected_invariant"), str):
                entry["corrected_invariant"] = plan_doc["corrected_invariant"]
            plan_details: dict[str, list[str]] = {}
            for d_key in (
                "affected_interfaces",
                "compatibility_effects",
                "deployment_prerequisites",
                "validation_checks",
                "residual_risks",
                "scope_limitations",
            ):
                raw_seq = plan_doc.get(d_key)
                if isinstance(raw_seq, Sequence) and not isinstance(raw_seq, (str, bytes)):
                    cleaned_vals = [str(v) for v in raw_seq if isinstance(v, str) and v.strip()]
                    if cleaned_vals:
                        plan_details[d_key] = cleaned_vals
            if plan_details:
                entry["plan_details"] = plan_details
            patch_doc = _bound_json_if_admitted(run_root, plan_doc.get("patch"), bound_set)
            if patch_doc is not None:
                entry["exact_patch"] = patch_doc
        for k in (binding.get("finding_package_id"), binding.get("claim_id")):
            if isinstance(k, str) and k:
                rem_meta.setdefault(k, {}).update(entry)

    for val_row in ((report.get("remediation_validation") or {}).get("items") or ()):
        if not isinstance(val_row, Mapping):
            continue
        binding = val_row.get("finding") if isinstance(val_row.get("finding"), Mapping) else {}
        val_doc = _bound_json_if_admitted(run_root, val_row.get("validation"), bound_set)
        entry = {"validation_status": val_row.get("status")}
        if val_doc is not None:
            patch_doc = _bound_json_if_admitted(run_root, val_doc.get("patch"), bound_set)
            if patch_doc is not None:
                entry["exact_patch"] = patch_doc
            checks = val_doc.get("checks")
            if isinstance(checks, Mapping):
                parsed_checks: list[dict[str, Any]] = []
                for dim_name in (
                    "patch_applicability",
                    "policy",
                    "semantic_review",
                    "static_checks",
                    "build",
                    "regression_compile",
                    "runtime_regression",
                ):
                    chk = checks.get(dim_name)
                    if not isinstance(chk, Mapping):
                        continue
                    chk_reason = chk.get("reason") if isinstance(chk.get("reason"), str) else ""
                    sidecar_doc = _bound_json_if_admitted(run_root, chk.get("artifact"), bound_set)
                    details: dict[str, Any] = {}
                    if sidecar_doc is not None:
                        if dim_name == "build":
                            tool_obj = sidecar_doc.get("tool") if isinstance(sidecar_doc.get("tool"), Mapping) else {}
                            base_obj = sidecar_doc.get("baseline") if isinstance(sidecar_doc.get("baseline"), Mapping) else {}
                            pat_obj = sidecar_doc.get("patched") if isinstance(sidecar_doc.get("patched"), Mapping) else {}
                            if isinstance(tool_obj.get("compiler"), str):
                                details["compiler"] = tool_obj["compiler"]
                            if isinstance(base_obj.get("exit_code"), int):
                                details["baseline_exit_code"] = base_obj["exit_code"]
                            if isinstance(pat_obj.get("exit_code"), int):
                                details["patched_exit_code"] = pat_obj["exit_code"]
                        elif dim_name == "static_checks" and isinstance(sidecar_doc.get("static_patch_validation"), Mapping):
                            details["static_patch_validation"] = dict(sidecar_doc["static_patch_validation"])
                        elif dim_name == "semantic_review" and isinstance(sidecar_doc.get("assessment"), Mapping):
                            assess = sidecar_doc["assessment"]
                            if isinstance(assess.get("decision"), str):
                                details["decision"] = assess["decision"]
                            if isinstance(assess.get("reason"), str) and assess["reason"]:
                                details["reason"] = assess["reason"]
                                if not chk_reason:
                                    chk_reason = assess["reason"]
                    parsed_checks.append({
                        "dimension": dim_name,
                        "status": str(chk.get("status") or ""),
                        "reason": chk_reason,
                        **({"details": details} if details else {}),
                    })
                if parsed_checks:
                    entry["checks"] = parsed_checks
                for chk_key in ("regression_compile", "runtime_regression"):
                    chk = checks.get(chk_key)
                    if isinstance(chk, Mapping):
                        repro_doc = _bound_json_if_admitted(run_root, chk.get("artifact"), bound_set)
                        if repro_doc is not None:
                            if isinstance(repro_doc.get("patch_stops_repro"), bool):
                                entry["patch_stops_repro"] = repro_doc["patch_stops_repro"]
                            if isinstance(repro_doc.get("status"), str):
                                entry["repro_validation_status"] = repro_doc["status"]
                            break
        for k in (binding.get("finding_package_id"), binding.get("claim_id")):
            if isinstance(k, str) and k:
                rem_meta.setdefault(k, {}).update(entry)

    return poc_meta, rem_meta


_CLAIM_LOC_SPAN_RE = re.compile(r"^([A-Za-z0-9_./-]+):(\d+)(?:-(\d+))?(?:#.*)?$")


def _locator_to_loc_dict(raw_loc: Any) -> tuple[dict[str, Any], bool] | None:
    if not isinstance(raw_loc, str) or not raw_loc.strip():
        return None
    cleaned = raw_loc.strip()
    if ":asr:" in cleaned:
        prefix = cleaned.split(":asr:", 1)[0].strip().lstrip("./")
        if prefix:
            return ({"path": prefix}, False)
        return None
    head = cleaned.split("#", 1)[0].split("@", 1)[0].strip().lstrip("./")
    m = _CLAIM_LOC_SPAN_RE.match(head)
    if m:
        p = m.group(1)
        s_ln = int(m.group(2))
        e_ln = int(m.group(3)) if m.group(3) else s_ln
        return ({"path": p, "start_line": s_ln, "end_line": max(s_ln, e_ln)}, True)
    if "/" in head or "." in head:
        return ({"path": head}, True)
    return None


def bind_gate_render_context(
    run_root: Path,
    gate: Mapping[str, Any],
    report: Mapping[str, Any],
    rem_meta: Mapping[str, Mapping[str, Any]] | None = None,
) -> tuple[dict[str, dict[str, Any]], Mapping[str, Any] | None]:
    """Extract strictly gate-bound claim locations/metadata and Independent Club verification summary."""
    bound_set = {
        (str(row["path"]), str(row["sha256"]))
        for row in (gate.get("bindings") or ())
        if isinstance(row, Mapping) and "path" in row and "sha256" in row
    }
    claim_meta: dict[str, dict[str, Any]] = {}
    relations_by_claim: dict[str, list[Mapping[str, Any]]] = {}

    proj_ref = (gate.get("inputs") or {}).get("projection") if isinstance(gate.get("inputs"), Mapping) else None
    proj_doc = _bound_json_if_admitted(run_root, proj_ref, bound_set)
    if proj_doc is not None:
        for cl in proj_doc.get("claims") or ():
            if isinstance(cl, Mapping) and isinstance(cl.get("claim_id"), str):
                cid = cl["claim_id"]
                claim_meta[cid] = {
                    k: cl[k]
                    for k in ("weakness_cwe", "security_predicate", "statement", "preconditions")
                    if cl.get(k) is not None
                }
        raw_rels = proj_doc.get("relations")
        if isinstance(raw_rels, Mapping):
            for cid, rlist in raw_rels.items():
                if isinstance(cid, str) and isinstance(rlist, Sequence) and not isinstance(rlist, (str, bytes)):
                    relations_by_claim.setdefault(cid, []).extend(r for r in rlist if isinstance(r, Mapping))

    club_doc: Mapping[str, Any] | None = None
    for b_path, b_sha in sorted(bound_set):
        if b_path.endswith("/independent_club_verification/report.json") or b_path == "independent_club_verification/report.json":
            loaded_club = _bound_json_if_admitted(run_root, {"path": b_path, "sha256": b_sha}, bound_set)
            if loaded_club is not None:
                club_doc = loaded_club
        elif "/independent_club_verification/promoted/relations/" in b_path and b_path.endswith(".json"):
            rel_doc = _bound_json_if_admitted(run_root, {"path": b_path, "sha256": b_sha}, bound_set)
            if rel_doc is not None and isinstance(rel_doc.get("claim_id"), str):
                cid = rel_doc["claim_id"]
                rlist = rel_doc.get("relations")
                if isinstance(rlist, Sequence) and not isinstance(rlist, (str, bytes)):
                    relations_by_claim.setdefault(cid, []).extend(r for r in rlist if isinstance(r, Mapping))
        elif "/independent_club_verification/promoted/findings/" in b_path and b_path.endswith(".json"):
            pf_doc = _bound_json_if_admitted(run_root, {"path": b_path, "sha256": b_sha}, bound_set)
            if pf_doc is not None and isinstance(pf_doc.get("claim_id"), str):
                cid = pf_doc["claim_id"]
                fid = str(pf_doc.get("finding_package_id") or "")
                meta_row = claim_meta.setdefault(cid, {})
                for k in ("weakness_cwe", "cwe", "security_predicate", "statement", "preconditions"):
                    if k not in meta_row and pf_doc.get(k) is not None:
                        meta_row[k] = pf_doc[k]
                if fid:
                    claim_meta.setdefault(fid, {}).update(meta_row)

    rmeta_map = rem_meta or {}
    places = certified_places(run_root, gate)
    all_pkgs = [
        *(report.get("findings") or ()),
        *(report.get("verification_backlog") or ()),
    ]
    for pkg in all_pkgs:
        if not isinstance(pkg, Mapping):
            continue
        fid = str(pkg.get("finding_package_id") or "")
        cid = str(pkg.get("claim_id") or "")
        rels = relations_by_claim.get(cid, [])
        cited_ids = set(pkg.get("direct_evidence") or ()) | set(pkg.get("analyst_assessed_evidence") or ())
        ordered_rels = (
            [r for r in rels if r.get("relation_id") in cited_ids]
            + [r for r in rels if r.get("relation_id") not in cited_ids]
        )
        src_locs: list[dict[str, Any]] = []
        art_locs: list[dict[str, Any]] = []
        for r in ordered_rels:
            parsed = _locator_to_loc_dict(r.get("locator"))
            if parsed is None:
                continue
            loc_dict, is_src = parsed
            target_list = src_locs if is_src else art_locs
            if loc_dict not in target_list:
                target_list.append(loc_dict)
        chosen_locs = src_locs or art_locs
        if cid in places:
            chosen_locs = dicts_to_show(places[cid], chosen_locs)
        if not chosen_locs:
            rm = rmeta_map.get(fid) or rmeta_map.get(cid) or {}
            ep = rm.get("exact_patch")
            if isinstance(ep, Mapping):
                for pf in ep.get("files") or ():
                    if isinstance(pf, Mapping) and isinstance(pf.get("path"), str) and pf["path"].strip():
                        chosen_locs.append({"path": pf["path"].strip().lstrip("/")})
        merged_entry = dict(claim_meta.get(cid) or claim_meta.get(fid) or {})
        if ordered_rels:
            merged_entry["relations"] = ordered_rels
        if chosen_locs:
            # Prefer a location carrying a concrete line number as primary_location
            best_prim = next((loc for loc in chosen_locs if loc.get("start_line")), chosen_locs[0])
            merged_entry["primary_location"] = best_prim
            merged_entry["locations"] = chosen_locs
        if merged_entry:
            if cid:
                claim_meta[cid] = merged_entry
            if fid:
                claim_meta[fid] = merged_entry

    return claim_meta, club_doc


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    txt = raw.strip()
    if txt.endswith("Z"):
        txt = txt[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(txt)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _deterministic_tracker_observed_at(run_root: Path) -> str:
    """Derive a deterministic ISO-8601 timestamp from sealed upstream job statuses (fallback run.json, then epoch)."""
    best_dt: datetime | None = None
    best_str: str | None = None
    jobs_dir = Path(run_root) / "jobs"
    if jobs_dir.is_dir():
        _parallel_leaf_jobs = {
            JOB_ID,
            "job_detailed_finding_report",
            "job_threat_model_report",
            "job_openvex_export",
            *PRIVATE_JOBS,
        }
        for job_dir in sorted(jobs_dir.iterdir()):
            if not job_dir.is_dir() or job_dir.name in _parallel_leaf_jobs:
                continue
            for inst_dir in sorted(job_dir.iterdir()):
                cur = inst_dir / "current" / "status.json"
                if not cur.is_file():
                    continue
                try:
                    sdoc = json.loads(cur.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if not isinstance(sdoc, Mapping):
                    continue
                for ts_key in ("completed_at", "started_at"):
                    cand_raw = sdoc.get(ts_key)
                    dt = _parse_iso_utc(cand_raw)
                    if dt is not None and (best_dt is None or dt > best_dt):
                        best_dt = dt
                        best_str = str(cand_raw).strip()
                        break
    if best_str:
        return best_str
    run_json = Path(run_root) / "run.json"
    if run_json.is_file():
        try:
            rdoc = json.loads(run_json.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            rdoc = None
        if isinstance(rdoc, Mapping):
            for ts_key in ("created_at", "started_at"):
                cand_raw = rdoc.get(ts_key)
                if _parse_iso_utc(cand_raw) is not None:
                    return str(cand_raw).strip()
    return "1970-01-01T00:00:00+00:00"


def _settings(unit: UnitContext) -> FinalReportSettings:
    return FinalReportSettings.from_mapping(unit.job.config.settings)


def _lean_decisions(unit: UnitContext) -> dict[str, Any]:
    """Write the page about the Lean run. Returns what this report shows of it, or nothing if the Lean jobs were off."""
    root = unit.job.run_root
    found = read_decisions(unit.job, move_refuted=_settings(unit).move_refuted_findings)
    if found is None:
        return {}
    markdown, html = write_page(unit.job, found, unit.job.output_dir(FINAL_REPORT_PUBLICATIONS))
    unit.job.events.write(found.event, **found.measures)
    return {"lean": {**found.shown,
                     "page": {"markdown": artifact_ref(root, markdown), "html": artifact_ref(root, html)}}}


def _shown(report: Mapping[str, Any], assembled: Mapping[str, Any]) -> Mapping[str, Any]:
    return with_decisions(report, assembled, "claim_id", "state", ("findings", "verification_backlog"), ("withheld",))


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
            run_root, _schemas(unit), expected_handoff_sha256=claimed_upstream_handoffs(unit.job).get(GATE_JOB))
        published = accepted.handoff["outputs"]["acceptance.publish_handoff"]
        reference = published["artifact"]
        counts = gate["package_counts"]
        gate_handoff = {"path": accepted.path, "sha256": accepted.sha256}
        return {"gate_handoff": gate_handoff,
                "gate_document": {"path": reference["path"], "sha256": reference["sha256"]},
                "gate_status": gate["status"], "review_status": gate["review"]["status"],
                "package_counts": counts, "binding_count": len(gate["bindings"]),
                "model_costs": run_model_costs(run_root),
                "gaps": [], "terminal_status": "SUCCEEDED"}

    def assemble(unit: UnitContext) -> Mapping[str, Any]:
        started = time.monotonic()
        loaded = unit.output("load.accepted_gate")
        gate = read_bound_json(unit.job.run_root, loaded["gate_document"])
        shown, exceptions = shown_gate(unit, gate)
        report = build_report(
            shown,
            gate_handoff=loaded["gate_handoff"],
            gate_document=loaded["gate_document"],
            configuration_profile=_configuration_profile(unit.job.run_root, unit.job.resolved_config_sha256),
            chain_manifest_items=shown_chains(exceptions, chain_manifest_items(unit.job.run_root, gate)),
            run_funnel=_funnel_context(unit, gate, loaded),
        )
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
        record_refs = {} if exceptions is None else {"risk_exceptions": dict(zip(("artifact", "markdown"), (
            artifact_ref(unit.job.run_root, item) for item in write_record(pub_dir, exceptions.record))))}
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
            attachment_count=sum(len(rows) for rows in shown["attachments"].values()),
            gap_count=sum(item["kind"] == "gap" for item in report["limitations"]),
            duration_ms=max(0, round((time.monotonic() - started) * 1000)),
            verification_backlog=len(report["verification_backlog"]),
            limitation_count=len(report["limitations"]),
            certified_outcome_counts={name: len(shown["attachments"][name])
                                       for name in sorted(shown["attachments"])},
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
                "sarif_result": artifact_ref(unit.job.run_root, sarif_result_path), **record_refs,
                **_lean_decisions(unit),
                "gaps": list(sarif.gaps), "terminal_status": sarif.result["terminal_status"]}

    def render(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit)
        root = unit.job.run_root
        pub_dir = unit.job.output_dir(FINAL_REPORT_PUBLICATIONS)
        report = read_bound_json(root, unit.output("report.assemble")["artifact"])
        gate = read_bound_json(root, unit.output("load.accepted_gate")["gate_document"])
        _, exceptions = shown_gate(unit, gate)
        dossiers = bind_dossiers(root, report, gate["bindings"])
        poc_meta, rem_meta = _bind_workbench_metadata(root, report, gate["bindings"])
        claim_meta, club_doc = bind_gate_render_context(root, gate, report, rem_meta)
        club_doc = pruned(exceptions, club_doc)
        lean_ctx = pruned_lean(exceptions, _gate_bound_lean_context(root, gate))
        source_only = pruned(exceptions, _source_only_context(unit, gate))
        libraries = _library_context(unit, gate)
        formats = {row.dossier_id: row.additional_formats for row in dossiers}
        scope = pruned(exceptions, certified_scope(root, gate))
        scoped = _shown(with_attached_records(report, review_scope=scope,
                                              verifier_results=_verifier_results(root, gate, exceptions)),
                        unit.output("report.assemble"))
        text = render_markdown(scoped, evidence_ids=settings.markdown_evidence_ids, gap_ids=settings.markdown_gap_ids,
                               dossier_formats=formats, lean_context=lean_ctx, source_only=source_only, libraries=libraries)
        if text != render_markdown(scoped, evidence_ids=settings.markdown_evidence_ids,
                                   gap_ids=settings.markdown_gap_ids, dossier_formats=formats,
                                   lean_context=lean_ctx, source_only=source_only, libraries=libraries):
            raise IntegrityError("report rendering is not deterministic")
        html_text = render_executive_html(
            scoped,
            dossiers,
            poc_metadata=poc_meta,
            remediation_metadata=rem_meta,
            claim_metadata=claim_meta,
            independent_club_verification=club_doc,
            source_only_judgment=source_only,
            library_vulnerabilities=libraries,
        )
        if html_text != render_executive_html(
            scoped,
            dossiers,
            poc_metadata=poc_meta,
            remediation_metadata=rem_meta,
            claim_metadata=claim_meta,
            independent_club_verification=club_doc,
            source_only_judgment=source_only,
            library_vulnerabilities=libraries,
        ):
            raise IntegrityError("executive HTML rendering is not deterministic")
        path = pub_dir / REPORT_MARKDOWN
        html_path = pub_dir / REPORT_HTML
        atomic_bytes(path, text.encode("utf-8"))
        atomic_bytes(html_path, html_text.encode("utf-8"))
        candidate_refs: dict[str, dict[str, dict[str, str]]] = {}
        for cid in CANDIDATE_IDS:
            doc_one = build_executive_candidate_document(
                cid,
                scoped,
                dossiers=dossiers,
                source_date_epoch=SOURCE_DATE_EPOCH,
                claim_metadata=claim_meta,
                independent_club_verification=club_doc,
            )
            doc_two = build_executive_candidate_document(
                cid,
                scoped,
                dossiers=dossiers,
                source_date_epoch=SOURCE_DATE_EPOCH,
                claim_metadata=claim_meta,
                independent_club_verification=club_doc,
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
        from appsec_review.reporting.live_issue_trackers import (
            TRACKER_SUMMARY_NAME,
            render_issue_tracker_artifacts,
        )

        assembled_ref = unit.output("report.assemble")["artifact"]
        pinned_tracker_epoch = _deterministic_tracker_observed_at(root)
        tracker_one = render_issue_tracker_artifacts(
            root,
            include_inflight=False,
            repository_root=_root(unit),
            observed_at=pinned_tracker_epoch,
            stage_hint="final_report_published",
            final_report_doc=report,
            final_report_ref=assembled_ref,
            risk_exceptions=None if exceptions is None else exceptions.trackers,
        )
        try:
            resolved_run = Path(root).resolve()
            telemetry_trackers_dir = resolved_run / "data" / "telemetry" / "trackers"
            telemetry_trackers_dir.mkdir(parents=True, exist_ok=True)
            for t_fname, t_bytes in sorted(tracker_one["files"].items()):
                atomic_bytes(telemetry_trackers_dir / t_fname, t_bytes)
            summary_copy = dict(tracker_one["summary"])
            summary_copy["out_dir"] = str(telemetry_trackers_dir)
            atomic_json(telemetry_trackers_dir / TRACKER_SUMMARY_NAME, summary_copy)
        except OSError:
            pass
        tracker_refs: dict[str, dict[str, Any]] = {}
        for tracker_filename, tracker_bytes in sorted(tracker_one["files"].items()):
            tracker_path = pub_dir / tracker_filename
            atomic_bytes(tracker_path, tracker_bytes)
            tracker_refs[tracker_filename] = artifact_ref(root, tracker_path)
        return {
            "artifact": artifact_ref(unit.job.run_root, path),
            "html": artifact_ref(unit.job.run_root, html_path),
            "executive_candidates": candidate_refs,
            **({"issue_trackers": tracker_refs} if tracker_refs else {}),
            "tracker_observed_at": pinned_tracker_epoch,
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
        _, exceptions = shown_gate(unit, gate)
        report = read_bound_json(run_root, assembled["artifact"])
        dossiers = bind_dossiers(run_root, report, gate["bindings"])
        _, rem_meta_pdf = _bind_workbench_metadata(run_root, report, gate["bindings"])
        claim_meta_pdf, club_doc_pdf = bind_gate_render_context(run_root, gate, report, rem_meta_pdf)
        club_doc_pdf = pruned(exceptions, club_doc_pdf)
        scope = pruned(exceptions, certified_scope(run_root, gate))
        scoped = _shown(with_attached_records(report, review_scope=scope,
                                              verifier_results=_verifier_results(run_root, gate, exceptions)),
                        assembled)
        report_for_tex: Mapping[str, Any] = (
            ChainMap({"independent_club_verification": club_doc_pdf}, scoped)
            if club_doc_pdf is not None and "independent_club_verification" not in report
            else scoped
        )
        report_for_tex = with_attached_records(
            report_for_tex, source_only_judgment=pruned(exceptions, _source_only_context(unit, gate)),
            library_vulnerabilities=_library_context(unit, gate))
        from appsec_review.reporting.executive_candidates import render_executive_candidate_latex

        cand_tex_by_id: dict[str, bytes] = {}
        for cid in CANDIDATE_IDS:
            cdoc_one = build_executive_candidate_document(
                cid,
                scoped,
                dossiers=dossiers,
                source_date_epoch=SOURCE_DATE_EPOCH,
                claim_metadata=claim_meta_pdf,
                independent_club_verification=club_doc_pdf,
            )
            cdoc_two = build_executive_candidate_document(
                cid,
                scoped,
                dossiers=dossiers,
                source_date_epoch=SOURCE_DATE_EPOCH,
                claim_metadata=claim_meta_pdf,
                independent_club_verification=club_doc_pdf,
            )
            ctex_one = render_executive_candidate_latex(cdoc_one, template_dir=tpl_dir)
            ctex_two = render_executive_candidate_latex(cdoc_two, template_dir=tpl_dir)
            if ctex_one != ctex_two:
                raise IntegrityError(f"executive candidate {cid} LaTeX rendering is not deterministic")
            cand_tex_by_id[cid] = ctex_one.encode("utf-8")

        def _render_primary() -> dict[str, Any]:
            return render_executive_pdf(
                run_root, pub_dir, report_for_tex, dossiers, report_ref=assembled["artifact"],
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
            size = host_sizing.slots("report-pdf", host_sizing.TOOL_CONTAINERS, fixed=effective_pdf_workers,
                                     ceiling=effective_pdf_workers)
            with CapacityExecutor(size, thread_name_prefix="final-report-pdf") as pool:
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
        shown, exceptions = shown_gate(unit, gate)
        report = read_bound_json(run_root, assembled["artifact"])
        _check(schemas, report_schema_name(report), report)
        if report["provenance"]["gate_handoff"] != loaded["gate_handoff"]:
            raise IntegrityError("final report is not bound to the accepted gate handoff")
        expected_report = build_report(
            shown,
            gate_handoff=loaded["gate_handoff"],
            gate_document=loaded["gate_document"],
            configuration_profile=_configuration_profile(run_root, unit.job.resolved_config_sha256),
            chain_manifest_items=shown_chains(exceptions, chain_manifest_items(run_root, gate)),
            run_funnel=_funnel_context(unit, gate, loaded),
        )
        if report != expected_report:
            raise IntegrityError("final-report.json is not the projection of the accepted gate")
        record_ref = assembled.get("risk_exceptions")
        if (exceptions is None) != (record_ref is None) or (
                exceptions is not None and read_bound_json(run_root, record_ref["artifact"]) != exceptions.record):
            raise IntegrityError("the risk exceptions record does not match the exceptions applied to the report")
        sarif = gate_sarif(run_root, gate, report)
        _check(schemas, "sarif-export-result", sarif.result)
        if (read_bound(run_root, assembled["sarif"]) != sarif.sarif_bytes
                or read_bound_json(run_root, assembled["sarif_result"]) != sarif.result):
            raise IntegrityError("SARIF does not match the accepted gate projection")
        dossiers = bind_dossiers(run_root, report, gate["bindings"])
        poc_meta, rem_meta = _bind_workbench_metadata(run_root, report, gate["bindings"])
        claim_meta, club_doc = bind_gate_render_context(run_root, gate, report, rem_meta)
        club_doc = pruned(exceptions, club_doc)
        source_only = pruned(exceptions, _source_only_context(unit, gate))
        libraries = _library_context(unit, gate)
        lean_ctx = pruned_lean(exceptions, _gate_bound_lean_context(run_root, gate))
        check_page(run_root, assembled)
        scope = pruned(exceptions, certified_scope(run_root, gate))
        scoped = _shown(with_attached_records(report, review_scope=scope,
                                              verifier_results=_verifier_results(run_root, gate, exceptions)),
                        assembled)
        report_for_tex_pub: Mapping[str, Any] = (
            ChainMap({"independent_club_verification": club_doc}, scoped)
            if club_doc is not None and "independent_club_verification" not in report
            else scoped
        )
        report_for_tex_pub = with_attached_records(report_for_tex_pub, source_only_judgment=source_only,
                                                   library_vulnerabilities=libraries)
        formats = {row.dossier_id: row.additional_formats for row in dossiers}
        expected = render_markdown(scoped, evidence_ids=settings.markdown_evidence_ids,
                                   gap_ids=settings.markdown_gap_ids, dossier_formats=formats,
                                   lean_context=lean_ctx, source_only=source_only, libraries=libraries).encode("utf-8")
        if read_bound(run_root, rendered["artifact"]) != expected:
            raise IntegrityError("final-report.md is not the rendering of final-report.json")
        if report["provenance"]["gate_handoff"] != loaded["gate_handoff"]:
            raise IntegrityError("final report is not bound to the accepted gate handoff")
        expected_html = render_executive_html(
            scoped,
            dossiers,
            poc_metadata=poc_meta,
            remediation_metadata=rem_meta,
            claim_metadata=claim_meta,
            independent_club_verification=club_doc,
            source_only_judgment=source_only,
            library_vulnerabilities=libraries,
        ).encode("utf-8")
        if read_bound(run_root, rendered["html"]) != expected_html:
            raise IntegrityError("final-report.html is not the rendering of final-report.json")
        files = pdf["files"]
        receipt = read_bound_json(run_root, files["receipt"])
        _check(schemas, PDF_RECEIPT, receipt)
        tex = read_bound(run_root, files["latex"])
        if tex != render_executive_latex(report_for_tex_pub, dossiers, tpl_dir):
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
        from appsec_review.reporting.executive_candidates import render_executive_candidate_latex

        published_candidates: dict[str, dict[str, Any]] = {}
        for cid in CANDIDATE_IDS:
            if cid not in rendered_cands or cid not in pdf_cands:
                raise IntegrityError(f"missing executive candidate {cid} artifacts")
            cand_doc = build_executive_candidate_document(
                cid,
                scoped,
                dossiers=dossiers,
                source_date_epoch=SOURCE_DATE_EPOCH,
                claim_metadata=claim_meta,
                independent_club_verification=club_doc,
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
            if cand_tex != render_executive_candidate_latex(cand_doc, template_dir=tpl_dir).encode("utf-8"):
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
        from appsec_review.reporting.live_issue_trackers import render_issue_tracker_artifacts

        recorded_observed_at = rendered.get("tracker_observed_at")
        pinned_obs_at = (
            str(recorded_observed_at)
            if isinstance(recorded_observed_at, str) and recorded_observed_at.strip()
            else _deterministic_tracker_observed_at(run_root)
        )
        expected_trackers = render_issue_tracker_artifacts(
            run_root,
            include_inflight=False,
            repository_root=_root(unit),
            observed_at=pinned_obs_at,
            stage_hint="final_report_published",
            final_report_doc=report,
            final_report_ref=assembled["artifact"],
            risk_exceptions=None if exceptions is None else exceptions.trackers,
        )["files"]
        rendered_trackers = rendered.get("issue_trackers") or {}
        if not isinstance(rendered_trackers, Mapping) or set(rendered_trackers) != set(expected_trackers):
            raise IntegrityError("issue tracker artifacts are missing or unexpected in report.render output")
        for tracker_filename, expected_bytes in sorted(expected_trackers.items()):
            if read_bound(run_root, rendered_trackers[tracker_filename]) != expected_bytes:
                raise IntegrityError(f"{tracker_filename} is not the deterministic rendering of sealed run outputs")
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
        write_run_summary(unit.job, FINAL_REPORT_LEAN_COVERAGE)
        return {
            "schema": FINAL_REPORT_HANDOFF_SCHEMA,
            "report_schema": FINAL_REPORT_SCHEMA,
            "artifact": assembled["artifact"],
            "markdown": rendered["artifact"],
            "html": rendered["html"],
            "executive_candidates": published_candidates,
            **({"issue_trackers": dict(rendered_trackers)} if rendered_trackers else {}),
            "sarif": assembled["sarif"],
            "sarif_result": assembled["sarif_result"],
            **({} if record_ref is None else {"risk_exceptions": record_ref}),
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
        stop_on_fault=True,
        external_input_identity=decisions_shown_identity,
    )
