"""``job_detailed_finding_report``: terminal visual defect report with 3a, 3b, and 3c diagrams.

Units:
- ``load.accepted_inputs`` verifies the accepted ``job_final_publication_gate`` handoff and certified
  bindings plus the optional ``job_code_graph_index`` ``alternate_cpg`` handoff/artifacts via
  ``accepted_upstream`` under ``validation_scope``.
- ``report.assemble`` builds the schema-validated ``detailed-finding-report.json`` pairing every
  gate-certified defect with deterministic 3a taint/invariant, 3b call-fanout slice, and 3c
  intra-procedural CFG ``FlowDiagram`` models.
- ``report.render`` writes standalone ``.svg``, ``.mmd``, and ``.dot`` vector diagram files under
  ``diagrams/<defect_slug>/`` plus deterministic ``detailed-finding-report.md`` (relative SVG image
  embeds) and ``detailed-finding-report.html`` (self-contained inline SVGs).
- ``report.render_pdf`` renders ``detailed-finding-report.tex`` (vector TikZ diagrams) and compiles
  ``detailed-finding-report.pdf`` through ``appsec-review/tool-report-latex:1.0.0``.
- ``acceptance.publish_handoff`` re-proves all upstream bindings and output bytes and publishes the
  schema-validated handoff with ``strict_gaps=True``. What the Lean coverage index says about the reported
  findings goes into a separate ``lean-coverage.json``, never into the report.

If the run has Lean decisions, the Markdown, HTML and PDF reports show the decision of each defect. The JSON
report has none.
"""
from __future__ import annotations

import copy
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import shutil
import time
from types import MappingProxyType
from typing import Any, Callable, Mapping

from jsonschema import Draft202012Validator

from appsec_review.applicability import resolved_configuration_identity
from appsec_review.container_runtime.catalog import ContainerCatalog, load_catalog
from appsec_review.container_runtime.executor import (
    ContainerExecutor,
    ExecutionRequest,
    ImageUnavailableError,
    Mount,
)
from appsec_review.interchange import GapCode, ProducerStatus, producer_gap
from appsec_review.jobs.accepted_review import accepted_handoff_binding, dedup_artifacts
from appsec_review.jobs.artifacts import (
    ALTERNATE_CPG,
    CODE_GRAPH_SUMMARY,
    DETAILED_FINDING_REPORTS,
    DETAILED_REPORT_LEAN_COVERAGE,
    LANGUAGE_BUILD_RECEIPTS,
    LEAN_COVERAGE_INDEX,
    LEAN_COVERAGE_MANIFEST,
    PUBLICATION_GATE_DECISIONS,
)
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound, read_bound_json, resolve_bound
from appsec_review.jobs.completion_contracts import DOSSIER_SCHEMA
from appsec_review.jobs.engineering_contracts import (
    DETAILED_FINDING_REPORT_HANDOFF_SCHEMA,
    DETAILED_FINDING_REPORT_SCHEMA,
    FINAL_PUBLICATION_GATE_HANDOFF_SCHEMA,
    FINAL_PUBLICATION_GATE_SCHEMA,
)
from appsec_review.jobs.job_final_publication_gate.verify import (
    _verify_package_accounting,
    verify_gate_snapshot as _verify_bindings,
)
from appsec_review.jobs.job_final_report_publication.pdf import (
    RECEIPT_SCHEMA,
    RETAINED_LOGS,
    SOURCE_DATE_EPOCH,
    template_dir,
    valid_pdf,
)
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.lean_decisions import INPUTS, decisions_shown_identity, read_decisions, with_decisions
from appsec_review.jobs.review_scope_view import certified_scope
from appsec_review.lean.consumer import load_lean_verification_context
from appsec_review.lean.coverage.report import write_defects
from appsec_review.reporting.detailed_finding_report import (
    CpgSliceIndex,
    _extract_primary_location,
    assert_no_redaction_markers,
    build_detailed_finding_report,
    collect_report_dossiers,
    parse_exe_viewer_graph_batch,
    render_detailed_html,
    render_detailed_latex,
    render_detailed_markdown,
    stream_cpg_slice_index,
    write_defect_diagram_files,
)
from appsec_review.reporting.dossier_render import TOOL_ID
from appsec_review.reporting.executive_latex import template_identity
from appsec_review.reporting.executive_report import RENDERER as RECEIPT_RENDERER
from appsec_review.reporting.review_scope import with_review_scope
from appsec_review.review.models import IntegrityError
from appsec_review.review.risk_exceptions import ExceptionView, pruned, shown_gate
from appsec_review.review.secret_redaction import redact_message_for_people
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.runtime.configuration import configuration_snapshot
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, platform_file_sha256
from appsec_review.storage.shared import safe_path
from appsec_review.storage.validation import validation_scope

from .contracts import DETAILED_FINDING_REPORT_SCHEMA_SHA256, GATE_SCHEMA_SHA256
from .settings import DetailedFindingReportSettings

JOB_ID = "job_detailed_finding_report"
GATE_JOB = "job_final_publication_gate"
CODE_GRAPH_JOB = "job_code_graph_index"
LANGUAGE_BUILD_JOB = "job_language_build"
EXE_VIEWER_TOOL_ID = "tool-exe-viewer"
PRODUCES = (DETAILED_FINDING_REPORTS, DETAILED_REPORT_LEAN_COVERAGE)
CONSUMES = dedup_artifacts(
    PUBLICATION_GATE_DECISIONS,
    CODE_GRAPH_SUMMARY,
    ALTERNATE_CPG,
    LANGUAGE_BUILD_RECEIPTS,
    *INPUTS,
    LEAN_COVERAGE_INDEX,
    LEAN_COVERAGE_MANIFEST,
)
ALTERNATE_CPG_SCHEMA = "appsec-review/alternate-cpg/1"
_NATIVE_BIN_MAGICS = (
    b"\x7fELF",
    b"MZ",
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)
_DEBUG_SUFFIXES = (".debug", ".pdb", ".dwp")
_NON_LINKED_SUFFIXES = (
    ".o", ".obj", ".a", ".lib", ".rlib", ".bc",
    ".jar", ".war", ".ear", ".whl", ".zip", ".tar", ".gz",
)
_MAX_EXE_VIEWER_BINARIES = 8
_MAX_EXE_VIEWER_GRAPH_BYTES = 16 * 1024 * 1024
SCHEMA_ROOT = Path("docs") / "schemas" / "detailed-finding-report" / "v1"
GATE_SCHEMA_ROOT = Path("docs") / "schemas" / "final-report"
TOPOLOGY = {
    "load": ("accepted_inputs",),
    "report": ("assemble", "render", "render_pdf"),
    "acceptance": ("publish_handoff",),
}
VERIFIED_INPUTS_JSON = "verified-inputs.json"
REPORT_JSON = "detailed-finding-report.json"
REPORT_MARKDOWN = "detailed-finding-report.md"
REPORT_HTML = "detailed-finding-report.html"
TEX_NAME = "detailed-finding-report.tex"
PDF_NAME = "detailed-finding-report.pdf"
RECEIPT_NAME = "receipt.json"
PDF_RECEIPT_SCHEMA_NAME = "final-report-pdf-receipt"
ExecutorFactory = Callable[..., ContainerExecutor]

PDF_REASONS = {
    "rendered": (
        "Rendered deterministically from detailed-finding-report.json and gate-bound dossiers "
        "through the pinned tool-report-latex image (SOURCE_DATE_EPOCH 0)."
    ),
    "not_rendered": (
        "PDF rendering is disabled by policy (render_pdf = false); the LaTeX source is retained "
        "and no PDF is produced."
    ),
    "render_failed": (
        "The renderer did not produce a valid PDF; the LaTeX source and renderer logs are retained."
    ),
}

_VALIDATOR_CACHE: dict[tuple[str, str], Draft202012Validator] = {}


def _configuration_profile(run_root: Path, resolved_config_sha256: str | None = None) -> dict[str, Any]:
    resolved_file = run_root / "data" / "configuration" / "resolved.json"
    if not resolved_file.is_file():
        return {"name": "dev", "sha256": None}
    base_sha = resolved_configuration_identity(run_root)
    if resolved_config_sha256 is not None and resolved_config_sha256 != base_sha:
        record = configuration_snapshot(run_root, resolved_config_sha256).document
    else:
        record = json.loads(resolved_file.read_text(encoding="utf-8"))
    profile = record.get("configuration_profile") or {"name": "dev", "sha256": None}
    return {"name": str(profile["name"]), "sha256": profile.get("sha256")}


def _settings(unit: UnitContext) -> DetailedFindingReportSettings:
    raw = unit.job.config.settings
    if not raw:
        return DetailedFindingReportSettings.defaults()
    return DetailedFindingReportSettings.from_mapping(raw)


def _shown(run_root: Path, gate: Mapping[str, Any], report: Mapping[str, Any], exceptions: ExceptionView | None,
           assembled: Mapping[str, Any]) -> Mapping[str, Any]:
    """The report as Markdown, HTML and PDF show it: with the certified list of what was not examined further and
    the Lean decisions of the run, if it has any."""
    shown = with_decisions(report, assembled, "finding_id", "disposition", ("defects", "backlog_defects"))
    return with_review_scope(shown, pruned(exceptions, certified_scope(run_root, gate)))


def _validate(context: Any, _result: Any) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("detailed finding report topology does not match configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"detailed finding report task configuration mismatch: {step}")
    raw = context.config.settings
    if not isinstance(raw, Mapping):
        DetailedFindingReportSettings.from_mapping(raw)
    elif raw:
        parsed = DetailedFindingReportSettings.from_mapping(raw)
        if not parsed.enabled:
            raise ValueError("job_detailed_finding_report is disabled in configuration")


def _validator(repo_root: Path, filename: str) -> Draft202012Validator:
    expected = DETAILED_FINDING_REPORT_SCHEMA_SHA256[filename]
    schema_path = repo_root / SCHEMA_ROOT / filename
    try:
        raw = schema_path.read_bytes()
    except OSError as exc:
        raise IntegrityError(f"detailed finding report schema unavailable: {filename}") from exc
    actual = hashlib.sha256(raw).hexdigest()
    if actual != expected:
        raise IntegrityError(f"detailed finding report schema digest mismatch: {filename}")
    key = (str(schema_path), actual)
    cached = _VALIDATOR_CACHE.get(key)
    if cached is None:
        cached = Draft202012Validator(json.loads(raw.decode("utf-8")))
        _VALIDATOR_CACHE[key] = cached
    return cached


def _check_detailed_schema(repo_root: Path, filename: str, document: Any) -> None:
    validator = _validator(repo_root, filename)
    errors = sorted(validator.iter_errors(document), key=lambda err: list(err.absolute_path))
    if errors:
        formatted = "; ".join(
            f"{'/'.join(str(p) for p in err.absolute_path) or '<root>'}: {err.message}"
            for err in errors[:3]
        )
        raise IntegrityError(f"{filename} validation failed: {formatted}")


def _gate_schemas(repo_root: Path) -> SchemaSet:
    schema_dir = repo_root / GATE_SCHEMA_ROOT
    for filename, expected in GATE_SCHEMA_SHA256.items():
        path = schema_dir / filename
        if not path.is_file():
            raise IntegrityError(f"gate/receipt schema unavailable: {filename}")
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise IntegrityError(f"gate/receipt schema digest mismatch: {filename}")
    return SchemaSet(schema_dir)


def _check_gate_schema(schemas: SchemaSet, name: str, document: Any) -> None:
    errors = schemas.errors(name, document)
    if errors:
        raise IntegrityError(f"{name} does not satisfy its schema: {'; '.join(errors[:3])}")


def _bind_gate_dossiers(
    run_root: Path,
    gate: Mapping[str, Any],
) -> dict[str, tuple[dict[str, Any], dict[str, str]]]:
    bound = {(str(row["path"]), str(row["sha256"])) for row in gate.get("bindings", ())}
    attached = sorted(
        (row for row in gate.get("attachments", {}).get("dossiers", ()) if isinstance(row, Mapping)),
        key=lambda row: (
            0 if row.get("kind") == "confirmed_finding" else 1,
            str(row.get("dossier_id") or ""),
        ),
    )
    by_pkg: dict[str, tuple[dict[str, Any], dict[str, str]]] = {}
    for row in attached:
        files_map = row.get("files") if isinstance(row.get("files"), Mapping) else row
        json_entry = files_map["json"]
        receipt_entry = files_map["receipt"]
        json_ref = {"path": str(json_entry["path"]), "sha256": str(json_entry["sha256"])}
        receipt_ref = {"path": str(receipt_entry["path"]), "sha256": str(receipt_entry["sha256"])}
        if (json_ref["path"], json_ref["sha256"]) not in bound:
            raise IntegrityError(f"gate dossier JSON not in bindings: {json_ref['path']}")
        if (receipt_ref["path"], receipt_ref["sha256"]) not in bound:
            raise IntegrityError(f"gate dossier receipt not in bindings: {receipt_ref['path']}")
        read_bound_json(run_root, receipt_ref)
        doc = read_bound_json(run_root, json_ref)
        if not isinstance(doc, Mapping) or doc.get("schema") != DOSSIER_SCHEMA:
            raise IntegrityError(f"unexpected dossier schema: {json_ref['path']}")
        if doc.get("run_id") != gate.get("run_id") or doc.get("dossier_id") != row.get("dossier_id"):
            raise IntegrityError(f"dossier identity mismatch: {json_ref['path']}")
        if doc.get("visibility") != "protected_developer":
            raise IntegrityError(f"dossier visibility mismatch: {json_ref['path']}")
        if isinstance(row.get("finding"), Mapping) and doc.get("finding") != row.get("finding"):
            raise IntegrityError(f"dossier finding binding mismatch: {json_ref['path']}")
        pkg_id = str(
            row.get("finding_package_id")
            or (row.get("finding") or {}).get("finding_package_id")
            or (doc.get("finding") or {}).get("finding_package_id")
            or ""
        )
        if pkg_id and pkg_id not in by_pkg:
            by_pkg[pkg_id] = (dict(doc), json_ref)
    return by_pkg


def _verify_handoff_artifacts(run_root: Path, handoff: Mapping[str, Any]) -> None:
    from appsec_review.storage.validation import verified_digest

    for item in handoff.get("artifacts", ()):
        if not isinstance(item, Mapping) or not item.get("path") or not item.get("sha256"):
            continue
        artifact_path = safe_path(run_root, str(item["path"]))
        if artifact_path.is_symlink() or not artifact_path.is_file():
            raise IntegrityError(f"upstream handoff artifact missing: {item['path']}")
        try:
            verified_digest(run_root, artifact_path, str(item["sha256"]))
        except ValueError as exc:
            raise IntegrityError(f"upstream handoff artifact digest mismatch: {item['path']}") from exc


def _artifact_from_handoff(
    run_root: Path,
    handoff_artifacts: Mapping[str, dict[str, str]],
    raw: Any,
    *,
    label: str,
) -> dict[str, str] | None:
    from appsec_review.storage.validation import verified_digest

    if isinstance(raw, Mapping) and "summary" in raw and not (raw.get("path") and raw.get("sha256")):
        raw = raw.get("summary")
    if isinstance(raw, Mapping) and raw.get("path") and raw.get("sha256"):
        path = str(raw["path"])
        sha = str(raw["sha256"])
        if handoff_artifacts and path in handoff_artifacts and handoff_artifacts[path]["sha256"] != sha:
            raise IntegrityError(f"code_graph_index {label} digest disagrees with handoff artifacts: {path}")
        if handoff_artifacts and path not in handoff_artifacts:
            raise IntegrityError(f"code_graph_index {label} is not bound in handoff artifacts: {path}")
        candidate = safe_path(run_root, path)
        if candidate.is_symlink() or not candidate.is_file():
            raise IntegrityError(f"code_graph_index {label} missing or digest mismatch: {path}")
        try:
            verified_digest(run_root, candidate, sha)
        except ValueError as exc:
            raise IntegrityError(f"code_graph_index {label} missing or digest mismatch: {path}") from exc
        return {"path": path, "sha256": sha}
    if isinstance(raw, str) and raw:
        bound_ref = handoff_artifacts.get(raw)
        if bound_ref is not None:
            return dict(bound_ref)
        if not handoff_artifacts:
            candidate = safe_path(run_root, raw)
            if candidate.is_file():
                return artifact_ref(run_root, candidate)
        raise IntegrityError(f"code_graph_index {label} path is not bound in handoff artifacts: {raw}")
    return None


def _resolve_optional_code_graph(
    run_root: Path,
    *,
    gate_target_snapshot: str,
) -> dict[str, Any]:
    cg_bound = accepted_handoff_binding(run_root, CODE_GRAPH_JOB)
    if cg_bound is None:
        return {
            "code_graph_status": "UNAVAILABLE",
            "code_graph_handoff": None,
            "alternate_cpg_summary": None,
            "cpg_nodes_ref": None,
            "cpg_edges_ref": None,
            "code_graph_gap_reason": (
                "job_code_graph_index has no accepted upstream handoff; 3b call-fanout and 3c CFG "
                "diagrams used honest dossier structural fallbacks."
            ),
        }
    cg_up, cg_handoff_ref = cg_bound
    cg_handoff = cg_up.handoff
    if cg_handoff.get("run_id") != run_root.name or cg_handoff.get("job_id") != CODE_GRAPH_JOB:
        raise IntegrityError("code_graph_index handoff identity does not match this run")
    cg_snap = str(cg_handoff.get("target_snapshot") or "none")
    if gate_target_snapshot not in ("none", "") and cg_snap not in ("none", "") and cg_snap != gate_target_snapshot:
        raise IntegrityError(
            f"conflicting target snapshots between {GATE_JOB} ({gate_target_snapshot}) "
            f"and {CODE_GRAPH_JOB} ({cg_snap})"
        )
    _verify_handoff_artifacts(run_root, cg_handoff)

    handoff_artifacts = {
        str(item["path"]): {"path": str(item["path"]), "sha256": str(item["sha256"])}
        for item in cg_handoff.get("artifacts", ())
        if isinstance(item, Mapping) and item.get("path") and item.get("sha256")
    }
    outputs = cg_handoff.get("outputs") if isinstance(cg_handoff.get("outputs"), Mapping) else {}
    pub_out = outputs.get("acceptance.publish_handoff") if isinstance(outputs, Mapping) else None
    cg_status_raw = str(
        (pub_out if isinstance(pub_out, Mapping) else {}).get("terminal_status")
        or cg_handoff.get("completion_status")
        or "COMPLETED"
    )
    summary_ref: dict[str, str] | None = None
    if isinstance(pub_out, Mapping) and "alternate_cpg" in pub_out:
        summary_ref = _artifact_from_handoff(
            run_root, handoff_artifacts, pub_out.get("alternate_cpg"), label="alternate_cpg summary"
        )
    if summary_ref is None:
        summary_paths = resolve_artifact_inputs(run_root, CODE_GRAPH_SUMMARY)
        for entry in summary_paths:
            candidate = entry.path if hasattr(entry, "path") else entry
            if candidate.name == "alternate-cpg-summary.json" and candidate.is_file():
                summary_ref = artifact_ref(run_root, candidate.resolve())
                break
    if summary_ref is None:
        attempt_id = str(cg_handoff.get("attempt_id") or "")
        expected_rel = (
            f"data/jobs/{CODE_GRAPH_JOB}/attempts/{attempt_id}/steps/acceptance/"
            f"tasks/publish_handoff/alternate-cpg-summary.json"
        )
        if expected_rel in handoff_artifacts:
            summary_ref = dict(handoff_artifacts[expected_rel])
        else:
            matches = sorted(
                path for path in handoff_artifacts if path.endswith("/alternate-cpg-summary.json")
            )
            if len(matches) == 1:
                summary_ref = dict(handoff_artifacts[matches[0]])

    if summary_ref is None:
        return {
            "code_graph_status": "COMPLETED_WITH_GAPS",
            "code_graph_handoff": cg_handoff_ref,
            "alternate_cpg_summary": None,
            "cpg_nodes_ref": None,
            "cpg_edges_ref": None,
            "code_graph_gap_reason": (
                "job_code_graph_index accepted handoff did not publish alternate-cpg-summary.json; "
                "3b/3c diagrams used honest dossier structural fallbacks."
            ),
        }

    summary_doc = read_bound_json(run_root, summary_ref)
    if not isinstance(summary_doc, Mapping) or summary_doc.get("schema") != ALTERNATE_CPG_SCHEMA:
        raise IntegrityError(f"alternate-cpg-summary.json schema mismatch: {summary_ref['path']}")
    if summary_doc.get("run_id") not in (None, run_root.name):
        raise IntegrityError("alternate-cpg-summary.json run_id mismatch")

    artifacts = summary_doc.get("artifacts") if isinstance(summary_doc.get("artifacts"), Mapping) else {}
    nodes_ref = _artifact_from_handoff(run_root, handoff_artifacts, artifacts.get("nodes"), label="cpg-nodes.jsonl")
    edges_ref = _artifact_from_handoff(run_root, handoff_artifacts, artifacts.get("edges"), label="cpg-edges.jsonl")
    if nodes_ref is None or edges_ref is None:
        return {
            "code_graph_status": "COMPLETED_WITH_GAPS",
            "code_graph_handoff": cg_handoff_ref,
            "alternate_cpg_summary": summary_ref,
            "cpg_nodes_ref": None,
            "cpg_edges_ref": None,
            "code_graph_gap_reason": (
                "alternate-cpg-summary.json has no bound nodes/edges JSONL artifacts; "
                "3b/3c diagrams used honest dossier structural fallbacks."
            ),
        }

    nodes_path = resolve_bound(run_root, nodes_ref)
    edges_path = resolve_bound(run_root, edges_ref)
    if nodes_path.is_symlink() or edges_path.is_symlink():
        raise IntegrityError("alternate_cpg artifact is a symbolic link")

    summary_status = str(summary_doc.get("terminal_status") or summary_doc.get("status") or "COMPLETED")
    effective_status = (
        "COMPLETED_WITH_GAPS"
        if cg_status_raw not in ("COMPLETED", "SUCCEEDED")
        or summary_status not in ("COMPLETED", "SUCCEEDED", "OK")
        or summary_doc.get("gaps")
        else "COMPLETED"
    )
    gap_reason = (
        "job_code_graph_index or alternate-cpg-summary reported partial coverage; uncovered "
        "functions used honest dossier fallbacks."
        if effective_status == "COMPLETED_WITH_GAPS"
        else None
    )
    return {
        "code_graph_status": effective_status,
        "code_graph_handoff": cg_handoff_ref,
        "alternate_cpg_summary": summary_ref,
        "cpg_nodes_ref": nodes_ref,
        "cpg_edges_ref": edges_ref,
        "code_graph_gap_reason": gap_reason,
    }


def _is_linked_native_binary(path: Path) -> bool:
    name_low = path.name.lower()
    if name_low.endswith(_DEBUG_SUFFIXES) or name_low.endswith(_NON_LINKED_SUFFIXES):
        return False
    try:
        with path.open("rb") as handle:
            head = handle.read(4)
    except OSError:
        return False
    return any(head.startswith(magic) for magic in _NATIVE_BIN_MAGICS)


def _resolve_optional_build_binaries(
    run_root: Path,
    *,
    gate_target_snapshot: str,
) -> list[dict[str, Any]]:
    from appsec_review.storage.validation import verified_digest

    lb_bound = accepted_handoff_binding(run_root, LANGUAGE_BUILD_JOB)
    receipt_doc: Mapping[str, Any] | None = None
    handoff_artifacts: dict[str, dict[str, str]] = {}

    if lb_bound is not None:
        lb_up, _lb_ref = lb_bound
        lb_handoff = lb_up.handoff
        if lb_handoff.get("run_id") != run_root.name or lb_handoff.get("job_id") != LANGUAGE_BUILD_JOB:
            raise IntegrityError("language_build handoff identity does not match this run")
        lb_snap = str(lb_handoff.get("target_snapshot") or lb_handoff.get("source_fingerprint") or "none")
        if gate_target_snapshot not in ("none", "") and lb_snap not in ("none", "") and lb_snap != gate_target_snapshot:
            raise IntegrityError(
                f"conflicting target snapshots between {GATE_JOB} ({gate_target_snapshot}) "
                f"and {LANGUAGE_BUILD_JOB} ({lb_snap})"
            )
        _verify_handoff_artifacts(run_root, lb_handoff)
        handoff_artifacts = {
            str(item["path"]): {"path": str(item["path"]), "sha256": str(item["sha256"])}
            for item in lb_handoff.get("artifacts", ())
            if isinstance(item, Mapping) and item.get("path") and item.get("sha256")
        }
        pub_out = (lb_handoff.get("outputs") or {}).get("acceptance.publish_handoff")
        if isinstance(pub_out, Mapping) and "artifact" in pub_out:
            doc_ref = _artifact_from_handoff(
                run_root, handoff_artifacts, pub_out.get("artifact"), label="language_build_receipts"
            )
            if doc_ref is not None:
                loaded = read_bound_json(run_root, doc_ref)
                if isinstance(loaded, Mapping):
                    receipt_doc = loaded

    if receipt_doc is None:
        for entry in resolve_artifact_inputs(run_root, replace(LANGUAGE_BUILD_RECEIPTS, optional=True)):
            candidate = entry.path if hasattr(entry, "path") else entry
            if candidate.is_file() and not candidate.is_symlink():
                loaded = json.loads(candidate.read_text(encoding="utf-8"))
                if isinstance(loaded, Mapping) and isinstance(loaded.get("receipts"), list):
                    receipt_doc = loaded
                    break

    if not isinstance(receipt_doc, Mapping) or not isinstance(receipt_doc.get("receipts"), list):
        return []

    discovered: list[dict[str, Any]] = []
    seen_bin_paths: set[str] = set()
    seen_bin_identities: set[tuple[str, tuple[str, ...]]] = set()
    for receipt in receipt_doc.get("receipts", ()):
        if not isinstance(receipt, Mapping):
            continue
        if receipt.get("terminal_status") not in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}:
            continue
        receipt_bins: list[dict[str, str]] = []
        receipt_dbgs: list[dict[str, str]] = []
        for item in receipt.get("artifacts", ()):
            if not isinstance(item, Mapping) or not item.get("path") or not item.get("sha256"):
                continue
            rel_path = str(item["path"])
            sha = str(item["sha256"])
            if handoff_artifacts and rel_path in handoff_artifacts and handoff_artifacts[rel_path]["sha256"] != sha:
                raise IntegrityError(f"language_build artifact digest mismatch: {rel_path}")
            candidate = safe_path(run_root, rel_path)
            if candidate.is_symlink() or not candidate.is_file():
                continue
            try:
                verified_digest(run_root, candidate, sha)
            except ValueError as exc:
                raise IntegrityError(f"language_build artifact digest mismatch: {rel_path}") from exc
            ref = {"path": rel_path, "sha256": sha}
            if candidate.name.lower().endswith(_DEBUG_SUFFIXES):
                receipt_dbgs.append(ref)
            elif _is_linked_native_binary(candidate):
                receipt_bins.append(ref)

        receipt_dbgs.sort(key=lambda r: r["path"])
        selected_dbgs = list(receipt_dbgs[:4])
        dbg_sha_tuple = tuple(r["sha256"] for r in selected_dbgs)
        for bin_ref in sorted(receipt_bins, key=lambda r: r["path"]):
            bin_identity = (bin_ref["sha256"], dbg_sha_tuple)
            if bin_ref["path"] in seen_bin_paths or bin_identity in seen_bin_identities:
                continue
            seen_bin_paths.add(bin_ref["path"])
            seen_bin_identities.add(bin_identity)
            discovered.append({
                "binary": bin_ref,
                "debug_files": list(selected_dbgs),
            })
            if len(discovered) >= _MAX_EXE_VIEWER_BINARIES:
                break
        if len(discovered) >= _MAX_EXE_VIEWER_BINARIES:
            break
    return discovered


def _load_exe_viewer_catalog(
    repository_root: Path,
    run_root: Path,
    resolved_config_sha256: str | None = None,
) -> ContainerCatalog:
    catalog = load_catalog(repository_root)
    if EXE_VIEWER_TOOL_ID not in catalog.tools:
        return catalog
    tool = catalog.tool(EXE_VIEWER_TOOL_ID)
    resolved_file = run_root / "data" / "configuration" / "resolved.json"
    if resolved_file.is_file():
        try:
            base_sha = resolved_configuration_identity(run_root)
            if resolved_config_sha256 is not None and resolved_config_sha256 != base_sha:
                record = configuration_snapshot(run_root, resolved_config_sha256).document
            else:
                record = json.loads(resolved_file.read_text(encoding="utf-8"))
            images = ((record.get("configuration_host_pins") or {}).get("document") or {}).get("images")
            if isinstance(images, Mapping) and isinstance(images.get(tool.tag), str):
                tool = replace(tool, expected_image_id=images[tool.tag])
                catalog = replace(catalog, tools=MappingProxyType({**catalog.tools, EXE_VIEWER_TOOL_ID: tool}))
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
            pass
    return catalog


def _stage_readonly_input(src: Path, dst: Path) -> None:
    """Hard-link ``src`` to ``dst`` for read-only container staging; fall back to copy on ``OSError``."""
    dst.unlink(missing_ok=True)
    try:
        os.link(src, dst)
    except OSError:
        shutil.copyfile(src, dst)


def _harvest_exe_viewer_graphs(
    run_root: Path,
    repo_root: Path,
    unit_root: Path,
    *,
    gate: Mapping[str, Any],
    bound_dossiers: Mapping[str, tuple[Mapping[str, Any], Mapping[str, str]]],
    build_binaries: list[Mapping[str, Any]],
    cpg_nodes_path: Path | None,
    cpg_edges_path: Path | None,
    settings: DetailedFindingReportSettings,
    resolved_config_sha256: str | None,
    executor_factory: ExecutorFactory,
) -> dict[str, dict[str, Any]]:
    if not build_binaries:
        return {}

    packages_by_id = {
        str(pkg["finding_package_id"]): pkg
        for pkg in gate.get("packages", ())
        if isinstance(pkg, Mapping) and pkg.get("finding_package_id")
    }
    buckets = gate.get("buckets") or {}
    publishable_ids = [
        str(pid) for pid in (buckets.get("publishable") or [
            p["finding_package_id"] for p in gate.get("packages", ())
            if isinstance(p, Mapping) and p.get("bucket") == "publishable"
        ])
        if str(pid) in packages_by_id
    ]
    backlog_ids = [
        str(pid) for pid in (buckets.get("verification_backlog") or [
            p["finding_package_id"] for p in gate.get("packages", ())
            if isinstance(p, Mapping) and p.get("bucket") == "verification_backlog"
        ])
        if settings.include_backlog and str(pid) in packages_by_id
    ]

    all_dossiers = collect_report_dossiers(
        gate,
        bound_dossiers,
        include_backlog=settings.include_backlog,
        run_root=run_root,
    )
    cpg_queries: list[dict[str, Any]] = []
    prelim_syms: dict[str, str] = {}
    for pkg_id in (*publishable_ids, *backlog_ids):
        dossier_doc = all_dossiers.get(pkg_id)
        if dossier_doc is None:
            continue
        loc_tuple = _extract_primary_location(dossier_doc)
        prelim_syms[pkg_id] = loc_tuple[3]
        cpg_queries.append({
            "key": pkg_id,
            "path": loc_tuple[0],
            "start_line": loc_tuple[1],
            "end_line": loc_tuple[2],
            "symbol_hint": loc_tuple[3],
        })

    if not cpg_queries:
        return {}

    if cpg_nodes_path is not None and cpg_edges_path is not None:
        cpg_index = stream_cpg_slice_index(cpg_nodes_path, cpg_edges_path, cpg_queries)
    else:
        cpg_index = CpgSliceIndex()

    defect_targets: list[tuple[str, list[str], bool, bool]] = []
    symbol_set: set[str] = set()
    for pkg_id, raw_sym in prelim_syms.items():
        fn_id = cpg_index.defect_to_fn.get(pkg_id)
        has_cpg_fn = fn_id is not None and fn_id in cpg_index.functions
        has_cpg_cfg = bool(fn_id is not None and cpg_index.blocks_by_fn.get(fn_id))
        if has_cpg_fn and has_cpg_cfg:
            continue
        cpg_sym = (
            (cpg_index.functions[fn_id].qualified_name or cpg_index.functions[fn_id].name)
            if has_cpg_fn and fn_id is not None
            else ""
        )
        candidate_sym = (cpg_sym or raw_sym or "").strip()
        if not candidate_sym or candidate_sym == "<file-scope>":
            continue
        aliases: list[str] = [candidate_sym]
        no_sig = candidate_sym.split("(", 1)[0].strip()
        if no_sig and no_sig not in aliases:
            aliases.append(no_sig)
        short_sym = no_sig.split("::")[-1].strip()
        if short_sym and short_sym not in aliases:
            aliases.append(short_sym)
        symbol_set.update(aliases)
        defect_targets.append((pkg_id, aliases, not has_cpg_fn, not has_cpg_cfg))

    if not defect_targets or not symbol_set:
        return {}

    try:
        catalog = _load_exe_viewer_catalog(repo_root, run_root, resolved_config_sha256)
        tool = catalog.tool(EXE_VIEWER_TOOL_ID)
        executor = executor_factory(catalog, run_root)
        executor.resolve_image(tool)
    except (ImageUnavailableError, KeyError, OSError, RuntimeError, ValueError):
        return {}

    harvested: dict[str, dict[str, Any]] = {}
    max_nodes = max(int(settings.max_fanout_nodes), int(settings.max_cfg_nodes))
    seen_binary_keys: set[tuple[str, tuple[str, ...]]] = set()

    with validation_scope(run_root):
        for idx, entry in enumerate(build_binaries[:_MAX_EXE_VIEWER_BINARIES]):
            pending_symbols = sorted({
                alias
                for pid, aliases, wf, wc in defect_targets
                if (wf and "fanout" not in harvested.get(pid, {}))
                or (wc and "cfg" not in harvested.get(pid, {}))
                for alias in aliases
            })
            if not pending_symbols:
                break

            bin_ref = entry.get("binary")
            if not isinstance(bin_ref, Mapping):
                continue
            bin_sha = str(bin_ref["sha256"])
            bin_src = resolve_bound(run_root, {"path": str(bin_ref["path"]), "sha256": bin_sha})

            resolved_dbgs: list[tuple[Path, str]] = []
            for dbg_ref in (entry.get("debug_files") or ()):
                if not isinstance(dbg_ref, Mapping):
                    continue
                dbg_sha = str(dbg_ref["sha256"])
                dbg_src = resolve_bound(run_root, {"path": str(dbg_ref["path"]), "sha256": dbg_sha})
                resolved_dbgs.append((dbg_src, dbg_sha))

            binary_key = (bin_sha, tuple(sha for _p, sha in resolved_dbgs))
            if binary_key in seen_binary_keys:
                continue
            seen_binary_keys.add(binary_key)

            work_root = unit_root / "exe-viewer" / f"bin-{idx:04d}"
            stage_in = work_root / "input"
            scratch = work_root / "scratch"
            shutil.rmtree(work_root, ignore_errors=True)
            stage_in.mkdir(parents=True, exist_ok=True)
            scratch.mkdir(parents=True, exist_ok=True)
            try:
                bin_name = f"target_{idx:04d}_{bin_src.name}"
                _stage_readonly_input(bin_src, stage_in / bin_name)
                debug_argv: list[str] = []
                for dbg_idx, (dbg_src, _dbg_sha) in enumerate(resolved_dbgs):
                    dbg_name = f"debug_{dbg_idx:02d}_{dbg_src.name}"
                    _stage_readonly_input(dbg_src, stage_in / dbg_name)
                    debug_argv.extend(["--debug-file", f"/target/{dbg_name}"])

                symbols_txt = "\n".join(pending_symbols) + "\n"
                atomic_bytes(scratch / "symbols.txt", symbols_txt.encode("utf-8"))
                argv = (
                    tool.executable,
                    "--headless",
                    f"/target/{bin_name}",
                    *debug_argv,
                    "--graph",
                    "fanout,cfg",
                    "--symbols-file",
                    "/scratch/symbols.txt",
                    "--graph-max-nodes",
                    str(max_nodes),
                    "--graph-format",
                    "json",
                    "--output",
                    "/scratch/graphs.json",
                )
                result = executor.execute(
                    ExecutionRequest(
                        tool_id=EXE_VIEWER_TOOL_ID,
                        argv=argv,
                        target_root=stage_in,
                        scratch_root=scratch,
                        working_directory="/scratch",
                        file_size_limit_bytes=_MAX_EXE_VIEWER_GRAPH_BYTES,
                        accepted_exit_codes=frozenset({0, 1}),
                    )
                )
                out_json = scratch / "graphs.json"
                if (
                    result.exit_code == 0
                    and not result.timed_out
                    and not result.oom_killed
                    and not result.file_size_limit_reached
                    and out_json.is_file()
                    and not out_json.is_symlink()
                    and out_json.stat().st_size <= _MAX_EXE_VIEWER_GRAPH_BYTES
                ):
                    batch_doc = json.loads(out_json.read_text(encoding="utf-8"))
                    parsed_batch = parse_exe_viewer_graph_batch(batch_doc)
                    for pkg_id, aliases, want_fanout, want_cfg in defect_targets:
                        pkg_graphs = harvested.setdefault(pkg_id, {})
                        for alias in aliases:
                            sym_entry = parsed_batch.get(alias)
                            if not sym_entry:
                                continue
                            if want_fanout and "fanout" not in pkg_graphs and "fanout" in sym_entry:
                                pkg_graphs["fanout"] = copy.deepcopy(sym_entry["fanout"])
                            if want_cfg and "cfg" not in pkg_graphs and "cfg" in sym_entry:
                                pkg_graphs["cfg"] = copy.deepcopy(sym_entry["cfg"])
            except (OSError, RuntimeError, ValueError, json.JSONDecodeError):
                continue
            finally:
                shutil.rmtree(work_root, ignore_errors=True)

    return {pid: graphs for pid, graphs in harvested.items() if graphs}


def _load_verified_upstream(run_root: Path, gate_schemas: SchemaSet) -> dict[str, Any]:
    with validation_scope(run_root):
        gate_bound = accepted_handoff_binding(run_root, GATE_JOB)
        if gate_bound is None:
            raise IntegrityError("accepted gate handoff unavailable")
        gate_up, gate_handoff_ref = gate_bound
        if gate_up.handoff.get("run_id") != run_root.name or gate_up.handoff.get("job_id") != GATE_JOB:
            raise IntegrityError("accepted gate handoff identity does not match this run")
        _verify_handoff_artifacts(run_root, gate_up.handoff)

        published = (gate_up.handoff.get("outputs") or {}).get("acceptance.publish_handoff")
        if (
            not isinstance(published, Mapping)
            or published.get("schema") != FINAL_PUBLICATION_GATE_HANDOFF_SCHEMA
            or not isinstance(published.get("artifact"), Mapping)
        ):
            raise IntegrityError("accepted gate handoff does not publish a supported gate document")
        gate_doc_ref = {
            "path": str(published["artifact"]["path"]),
            "sha256": str(published["artifact"]["sha256"]),
        }
        gate = read_bound_json(run_root, gate_doc_ref)
        _check_gate_schema(gate_schemas, "final-publication-gate", gate)
        if (
            not isinstance(gate, dict)
            or gate.get("schema") != FINAL_PUBLICATION_GATE_SCHEMA
            or published.get("item_count") != gate["package_counts"]["total"]
        ):
            raise IntegrityError("gate document disagrees with its accepted handoff")
        _verify_package_accounting(gate)
        _verify_bindings(run_root, gate)
        bound_dossiers = _bind_gate_dossiers(run_root, gate)
        gate_bound_set = {
            (str(row["path"]), str(row["sha256"]))
            for row in (gate.get("bindings") or ())
            if isinstance(row, Mapping) and isinstance(row.get("path"), str) and isinstance(row.get("sha256"), str)
        }
        lean_view = load_lean_verification_context(run_root, bound_set=gate_bound_set)

        gate_snap = str(gate_up.handoff.get("target_snapshot") or "none")
        cg_info = _resolve_optional_code_graph(
            run_root,
            gate_target_snapshot=gate_snap,
        )
        build_binaries = _resolve_optional_build_binaries(
            run_root,
            gate_target_snapshot=gate_snap,
        )

    return {
        "gate_handoff": gate_handoff_ref,
        "gate_document": gate_doc_ref,
        "gate": gate,
        "bound_dossiers": bound_dossiers,
        "build_binaries": build_binaries,
        "lean_verification_status": lean_view.verification_status,
        "lean_verified_count": len(lean_view.items),
        **cg_info,
    }


def _gap_ref(run_root: Path, ref: Mapping[str, Any]) -> dict[str, Any]:
    path = safe_path(run_root, str(ref["path"]))
    return {
        "path": str(ref["path"]),
        "sha256": str(ref["sha256"]),
        "size_bytes": path.stat().st_size,
    }


def _retain_execution(root: Path, output: Path, result: Any, limit: int) -> dict[str, str] | None:
    execution_path = root / result.receipt_path
    if not execution_path.is_file():
        return None
    execution = json.loads(execution_path.read_bytes())
    for key in ("stdout_path", "stderr_path"):
        stream = root / execution[key]
        if stream.is_file() and not stream.is_symlink() and stream.stat().st_size <= limit:
            destination = output / ("container-" + key.removesuffix("_path") + ".bin")
            atomic_bytes(destination, stream.read_bytes())
            execution[key] = destination.relative_to(root).as_posix()
    retained = output / "container-execution.json"
    atomic_json(retained, execution)
    return artifact_ref(root, retained)


def _render_detailed_pdf(
    run_root: Path,
    output_dir: Path,
    report: Mapping[str, Any],
    *,
    report_ref: Mapping[str, str],
    certified_dossier_count: int,
    read_dossier_count: int,
    settings: DetailedFindingReportSettings,
    repository_root: Path,
    executor_factory: ExecutorFactory = ContainerExecutor,
) -> dict[str, Any]:
    root = Path(run_root).resolve()
    output = Path(output_dir).resolve()
    if root not in output.parents:
        raise IntegrityError("detailed finding report PDF output must be run-owned")
    output.mkdir(parents=True, exist_ok=True)
    if any((output / name).exists() for name in (TEX_NAME, PDF_NAME, RECEIPT_NAME)):
        raise IntegrityError("detailed finding report PDF output directory is not fresh")

    template = template_dir(repository_root)
    identity = template_identity(template)
    tex = render_detailed_latex(report, template_dir=template)
    if tex != render_detailed_latex(report, template_dir=template):
        raise IntegrityError("detailed finding report LaTeX rendering is not deterministic")
    assert_no_redaction_markers(tex.decode("utf-8"), artifact_name=TEX_NAME)
    atomic_bytes(output / TEX_NAME, tex)
    files: dict[str, Any] = {"latex": artifact_ref(root, output / TEX_NAME), "pdf": None}
    gaps: list[str] = []
    tool_identity: dict[str, Any] = {
        "id": TOOL_ID,
        "tag": settings.image_tag,
        "image_id": settings.image_id,
    }
    execution_ref = None
    pdf_sha256 = None

    if not settings.render_pdf:
        status = "not_rendered"
        gaps.append("detailed_finding_report_pdf_disabled_by_policy")
    elif len(tex) > settings.max_pdf_bytes:
        status = "render_failed"
        gaps.append(f"detailed_finding_report_pdf_render_failed: the LaTeX has {len(tex)} bytes, "
                    f"more than max_pdf_bytes={settings.max_pdf_bytes}; the other report formats are complete")
    else:
        status = "render_failed"
        inputs, scratch = output / "input", output / "scratch"
        inputs.mkdir()
        scratch.mkdir()
        atomic_bytes(inputs / "report.tex", tex)
        atomic_bytes(inputs / "source-date-epoch", f"{SOURCE_DATE_EPOCH}\n".encode())
        try:
            catalog = load_catalog(repository_root)
            tool = replace(
                catalog.tool(TOOL_ID),
                tag=settings.image_tag,
                expected_image_id=settings.image_id,
                timeout_seconds=settings.render_timeout_seconds,
            )
            catalog = replace(catalog, tools=MappingProxyType({**catalog.tools, TOOL_ID: tool}))
            tool_identity.update(
                version=tool.version,
                manifest_sha256=platform_file_sha256(tool.manifest_path),
                runtime_policy_sha256=platform_file_sha256(catalog.runtime_policy),
            )
            result = executor_factory(catalog, root).execute(
                ExecutionRequest(
                    tool_id=TOOL_ID,
                    argv=(tool.executable,),
                    target_root=inputs,
                    scratch_root=scratch,
                    extra_mounts=(Mount(template, "/template"), Mount(inputs, "/input")),
                    environment={"SOURCE_DATE_EPOCH": str(SOURCE_DATE_EPOCH)},
                    working_directory="/scratch",
                    file_size_limit_bytes=settings.max_pdf_bytes,
                )
            )
            execution_ref = _retain_execution(root, output, result, settings.max_pdf_bytes)
            for name in RETAINED_LOGS:
                source = scratch / name
                if source.is_file() and not source.is_symlink() and source.stat().st_size <= settings.max_pdf_bytes:
                    atomic_bytes(output / name, source.read_bytes())
            pdf_file = scratch / "report.pdf"
            data = b""
            if (
                result.exit_code == 0
                and not result.timed_out
                and not result.oom_killed
                and not result.file_size_limit_reached
                and pdf_file.is_file()
                and not pdf_file.is_symlink()
                and pdf_file.stat().st_size <= settings.max_pdf_bytes
            ):
                data = pdf_file.read_bytes()
            if valid_pdf(data, settings.max_pdf_bytes):
                atomic_bytes(output / PDF_NAME, data)
                files["pdf"] = artifact_ref(root, output / PDF_NAME)
                pdf_sha256 = files["pdf"]["sha256"]
                status = "rendered"
            else:
                gaps.append(
                    f"detailed_finding_report_pdf_render_failed: {result.terminal_status}, exit={result.exit_code}"
                )
        except ValueError as exc:
            raise IntegrityError(
                f"detailed finding report renderer configuration or image integrity failure: {exc}"
            ) from exc
        except (OSError, RuntimeError) as exc:
            gaps.append(
                "detailed_finding_report_pdf_renderer_unavailable: "
                + type(exc).__name__
                + ": "
                + (redact_message_for_people(str(exc), bound=240) or "No diagnostic supplied.").replace("<redacted:", "[redacted:")
            )
        finally:
            shutil.rmtree(inputs, ignore_errors=True)
            shutil.rmtree(scratch, ignore_errors=True)

    if template_identity(template) != identity:
        raise IntegrityError("report template changed during rendering")

    receipt = {
        "schema": RECEIPT_SCHEMA,
        "run_id": str(report["run_id"]),
        "status": status,
        "reason": PDF_REASONS[status],
        "renderer": RECEIPT_RENDERER,
        "report": {"path": str(report_ref["path"]), "sha256": str(report_ref["sha256"])},
        "files": files,
        "tex_sha256": hashlib.sha256(tex).hexdigest(),
        "pdf_sha256": pdf_sha256,
        "source_date_epoch": SOURCE_DATE_EPOCH,
        "template": identity,
        "tool": tool_identity,
        "settings_sha256": settings.settings_sha256(),
        "execution": execution_ref,
        "dossiers": {
            "certified": int(certified_dossier_count),
            "read": int(read_dossier_count),
            "unavailable": [],
        },
        "named_gaps": sorted(set(gaps)),
        "policy": {
            "network": "none",
            "shell_escape": False,
            "input_read_only": True,
            "template_read_only": True,
            "source_excerpts": "not_included",
            "generated_code_execution": "not_performed_by_policy",
        },
    }
    atomic_bytes(output / RECEIPT_NAME, canonical_json(receipt))
    return {
        "status": status,
        "reason": PDF_REASONS[status],
        "files": {**files, "receipt": artifact_ref(root, output / RECEIPT_NAME)},
        "tex_sha256": receipt["tex_sha256"],
        "pdf_sha256": pdf_sha256,
        "gaps": receipt["named_gaps"],
    }


def pdf_record(receipt: Mapping[str, Any], files: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "state": receipt["status"],
        "reason": receipt["reason"],
        "file": files["pdf"],
        "sha256": receipt["pdf_sha256"],
        "latex": files["latex"],
        "receipt": files["receipt"],
    }


def build_job(
    *,
    repository_root: Path | None = None,
    executor_factory: ExecutorFactory = ContainerExecutor,
) -> Job:
    """Construct the ``job_detailed_finding_report`` review-graph producer."""

    def _root(unit: UnitContext) -> Path:
        return Path(repository_root or unit.job.repository_root).resolve()

    def load_inputs(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        gate_schemas = _gate_schemas(_root(unit))
        verified = _load_verified_upstream(run_root, gate_schemas)
        gate = verified["gate"]

        load_gaps: list[dict[str, Any]] = []
        cg_status = verified["code_graph_status"]
        cg_reason = verified["code_graph_gap_reason"]
        if cg_status == "UNAVAILABLE":
            load_gaps.append(
                producer_gap(
                    GapCode.INPUT_UNAVAILABLE,
                    cg_reason or "job_code_graph_index accepted handoff unavailable.",
                    scope_id=CODE_GRAPH_JOB,
                    retryable=False,
                )
            )
        elif cg_status == "COMPLETED_WITH_GAPS":
            ev = [_gap_ref(run_root, verified["code_graph_handoff"])] if verified["code_graph_handoff"] else ()
            load_gaps.append(
                producer_gap(
                    GapCode.PRODUCER_REPORTED_GAP,
                    cg_reason or "job_code_graph_index completed with partial coverage.",
                    scope_id=CODE_GRAPH_JOB,
                    retryable=False,
                    evidence_refs=ev,
                )
            )

        manifest = {
            "gate_handoff": verified["gate_handoff"],
            "gate_document": verified["gate_document"],
            "gate_status": gate["status"],
            "review_status": gate["review"]["status"],
            "package_counts": gate["package_counts"],
            "binding_count": len(gate.get("bindings", ())),
            "bound_dossier_count": len(verified["bound_dossiers"]),
            "code_graph_status": cg_status,
            "code_graph_handoff": verified["code_graph_handoff"],
            "alternate_cpg_summary": verified["alternate_cpg_summary"],
            "cpg_nodes_ref": verified["cpg_nodes_ref"],
            "cpg_edges_ref": verified["cpg_edges_ref"],
            "code_graph_gap_reason": cg_reason,
            "build_binaries": verified["build_binaries"],
            "lean_verification_status": verified["lean_verification_status"],
            "lean_verified_count": verified["lean_verified_count"],
        }
        manifest_path = unit.unit_root / VERIFIED_INPUTS_JSON
        atomic_json(manifest_path, manifest)
        return {
            **manifest,
            "artifact": artifact_ref(run_root, manifest_path),
            "gaps": load_gaps,
            "terminal_status": (
                ProducerStatus.COMPLETED_WITH_GAPS.value
                if load_gaps
                else ProducerStatus.SUCCEEDED.value
            ),
        }

    def assemble(unit: UnitContext) -> Mapping[str, Any]:
        started = time.monotonic()
        run_root = unit.job.run_root
        with validation_scope(run_root):
            repo_root = _root(unit)
            settings = _settings(unit)
            loaded = unit.output("load.accepted_inputs")

            gate = read_bound_json(run_root, loaded["gate_document"])
            _verify_bindings(run_root, gate)
            gate, _ = shown_gate(unit, gate)
            bound_dossiers = _bind_gate_dossiers(run_root, gate)

            nodes_path = resolve_bound(run_root, loaded["cpg_nodes_ref"]) if loaded["cpg_nodes_ref"] else None
            edges_path = resolve_bound(run_root, loaded["cpg_edges_ref"]) if loaded["cpg_edges_ref"] else None
            exe_viewer_graphs = _harvest_exe_viewer_graphs(
                run_root,
                repo_root,
                unit.unit_root,
                gate=gate,
                bound_dossiers=bound_dossiers,
                build_binaries=list(loaded.get("build_binaries") or ()),
                cpg_nodes_path=nodes_path,
                cpg_edges_path=edges_path,
                settings=settings,
                resolved_config_sha256=unit.job.resolved_config_sha256,
                executor_factory=executor_factory,
            )

            extra_limitations: list[dict[str, str]] = []
            if loaded.get("code_graph_gap_reason"):
                extra_limitations.append({
                    "code": f"code_graph_{loaded['code_graph_status'].lower()}",
                    "reason": str(loaded["code_graph_gap_reason"]),
                })

            report, _diagrams = build_detailed_finding_report(
                gate,
                bound_dossiers,
                gate_handoff=loaded["gate_handoff"],
                gate_document=loaded["gate_document"],
                configuration_profile=_configuration_profile(run_root, unit.job.resolved_config_sha256),
                code_graph_handoff=loaded["code_graph_handoff"],
                alternate_cpg_summary=loaded["alternate_cpg_summary"],
                code_graph_status=loaded["code_graph_status"],
                cpg_nodes_path=nodes_path,
                cpg_edges_path=edges_path,
                include_backlog=settings.include_backlog,
                max_fanout_nodes=settings.max_fanout_nodes,
                max_cfg_nodes=settings.max_cfg_nodes,
                exe_viewer_graphs=exe_viewer_graphs or None,
                extra_limitations=extra_limitations,
                run_root=run_root,
            )
            _check_detailed_schema(repo_root, "detailed-finding-report.schema.json", report)
            report_bytes = canonical_json(report)
            assert_no_redaction_markers(report_bytes.decode("utf-8"), artifact_name=REPORT_JSON)

            out_dir = unit.job.output_dir(DETAILED_FINDING_REPORTS)
            out_path = out_dir / REPORT_JSON
            atomic_bytes(out_path, report_bytes)
            counts = report["summary"]
            assemble_gaps: list[dict[str, Any]] = []
            gate_ev = [_gap_ref(run_root, loaded["gate_document"])]
            for lim in report.get("limitations", ()):
                if isinstance(lim, Mapping) and lim.get("code") == "dossier_unavailable_for_publishable_defect":
                    assemble_gaps.append(
                        producer_gap(
                            GapCode.INPUT_UNAVAILABLE,
                            str(lim["reason"]),
                            scope_id="dossier_binding",
                            retryable=False,
                            evidence_refs=gate_ev,
                        )
                    )
            unit.job.events.write(
                "DETAILED_FINDING_REPORT_ASSEMBLED",
                publishable_defects=counts["publishable_defect_count"],
                backlog_defects=counts["backlog_defect_count"],
                diagrams=counts["diagram_count"],
                cpg_fanout_resolved=counts["cpg_fanout_resolved_count"],
                cpg_cfg_resolved=counts["cpg_cfg_resolved_count"],
                code_graph_status=loaded["code_graph_status"],
                lean_verification_status=loaded.get("lean_verification_status", "unavailable"),
                lean_verified_count=int(loaded.get("lean_verified_count", 0)),
                duration_ms=max(0, round((time.monotonic() - started) * 1000)),
            )
            lean = read_decisions(unit.job, move_refuted=settings.move_refuted_findings)
            return {
                "artifact": artifact_ref(run_root, out_path),
                "counts": counts,
                "settings": settings.identity(),
                **({"lean": lean.shown} if lean else {}),
                "gaps": assemble_gaps,
                "terminal_status": (
                    ProducerStatus.COMPLETED_WITH_GAPS.value
                    if assemble_gaps
                    else ProducerStatus.SUCCEEDED.value
                ),
            }

    def render(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        with validation_scope(run_root):
            settings = _settings(unit)
            loaded = unit.output("load.accepted_inputs")
            assembled = unit.output("report.assemble")
            report = read_bound_json(run_root, assembled["artifact"])
            _check_detailed_schema(_root(unit), "detailed-finding-report.schema.json", report)
            gate = read_bound_json(run_root, loaded["gate_document"])
            _verify_bindings(run_root, gate)
            gate, exceptions = shown_gate(unit, gate)
            bound_dossiers = _bind_gate_dossiers(run_root, gate)
            dossiers_by_pkg = collect_report_dossiers(
                gate,
                bound_dossiers,
                include_backlog=bool(report["status"]["include_backlog"]),
                run_root=run_root,
            )

            out_dir = unit.job.output_dir(DETAILED_FINDING_REPORTS)
            written_diagrams = write_defect_diagram_files(report, out_dir)
            diagram_refs: list[dict[str, Any]] = []
            for item in written_diagrams:
                svg_file = Path(item["svg_path"])
                mmd_file = Path(item["mermaid_path"])
                dot_file = Path(item["dot_path"])
                for diag_path in (svg_file, mmd_file, dot_file):
                    assert_no_redaction_markers(
                        diag_path.read_text(encoding="utf-8"),
                        artifact_name=diag_path.name,
                    )
                diagram_refs.append({
                    "defect_slug": str(item["defect_slug"]),
                    "diagram": str(item["diagram"]),
                    "svg": artifact_ref(run_root, svg_file),
                    "mermaid": artifact_ref(run_root, mmd_file),
                    "dot": artifact_ref(run_root, dot_file),
                })

            shown = _shown(run_root, gate, report, exceptions, assembled)
            md_text = render_detailed_markdown(shown)
            if md_text != render_detailed_markdown(shown):
                raise IntegrityError("detailed finding report Markdown rendering is not deterministic")
            assert_no_redaction_markers(md_text, artifact_name=REPORT_MARKDOWN)

            html_text = render_detailed_html(shown, dossiers_by_pkg=dossiers_by_pkg)
            if html_text != render_detailed_html(shown, dossiers_by_pkg=dossiers_by_pkg):
                raise IntegrityError("detailed finding report HTML rendering is not deterministic")
            assert_no_redaction_markers(html_text, artifact_name=REPORT_HTML)

            md_path = out_dir / REPORT_MARKDOWN
            html_path = out_dir / REPORT_HTML
            atomic_bytes(md_path, md_text.encode("utf-8"))
            atomic_bytes(html_path, html_text.encode("utf-8"))
            return {
                "artifact": artifact_ref(run_root, md_path),
                "html": artifact_ref(run_root, html_path),
                "diagram_files": diagram_refs,
                "settings": settings.identity(),
                "gaps": [],
                "terminal_status": ProducerStatus.SUCCEEDED.value,
            }

    def render_pdf(unit: UnitContext) -> Mapping[str, Any]:
        started = time.monotonic()
        run_root = unit.job.run_root
        with validation_scope(run_root):
            repo_root = _root(unit)
            settings = _settings(unit)
            gate_schemas = _gate_schemas(repo_root)
            loaded = unit.output("load.accepted_inputs")
            assembled = unit.output("report.assemble")

            gate, exceptions = shown_gate(unit, read_bound_json(run_root, loaded["gate_document"]))
            bound_dossiers = _bind_gate_dossiers(run_root, gate)
            report = read_bound_json(run_root, assembled["artifact"])

            pdf_dir = unit.job.output_dir(DETAILED_FINDING_REPORTS) / "pdf"
            pdf_dir.mkdir(parents=True, exist_ok=True)
            result = _render_detailed_pdf(
                run_root,
                pdf_dir,
                _shown(run_root, gate, report, exceptions, assembled),
                report_ref=assembled["artifact"],
                certified_dossier_count=len(gate.get("attachments", {}).get("dossiers", ())),
                read_dossier_count=len(bound_dossiers),
                settings=settings,
                repository_root=repo_root,
                executor_factory=executor_factory,
            )
            receipt_doc = read_bound_json(run_root, result["files"]["receipt"])
            _check_gate_schema(gate_schemas, PDF_RECEIPT_SCHEMA_NAME, receipt_doc)

            receipt_ev = [_gap_ref(run_root, result["files"]["receipt"])]
            pdf_gaps: list[dict[str, Any]] = []
            for gap_msg in result["gaps"]:
                is_retryable = result["status"] == "render_failed"
                code = GapCode.PRODUCER_FAILED if result["status"] == "render_failed" else GapCode.PRODUCER_REPORTED_GAP
                pdf_gaps.append(
                    producer_gap(
                        code,
                        gap_msg,
                        scope_id="detailed_pdf",
                        retryable=is_retryable,
                        evidence_refs=receipt_ev,
                    )
                )

            unit.job.events.write(
                "DETAILED_FINDING_REPORT_PDF_RENDERED",
                status=result["status"],
                defects=report["summary"]["total_defect_count"],
                gap_count=len(pdf_gaps),
                render_pdf=settings.render_pdf,
                duration_ms=max(0, round((time.monotonic() - started) * 1000)),
            )
            return {
                "status": result["status"],
                "reason": result["reason"],
                "files": result["files"],
                "tex_sha256": result["tex_sha256"],
                "pdf_sha256": result["pdf_sha256"],
                "settings": settings.pdf_identity(),
                "gaps": pdf_gaps,
                "terminal_status": (
                    ProducerStatus.COMPLETED_WITH_GAPS.value
                    if pdf_gaps
                    else ProducerStatus.SUCCEEDED.value
                ),
            }

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        with validation_scope(run_root):
            repo_root = _root(unit)
            settings = _settings(unit)
            gate_schemas = _gate_schemas(repo_root)

            loaded, assembled, rendered, pdf = (
                unit.output(name)
                for name in ("load.accepted_inputs", "report.assemble", "report.render", "report.render_pdf")
            )

            # Re-prove upstream gate + optional alternate CPG under validation_scope.
            reverified = _load_verified_upstream(run_root, gate_schemas)
            if reverified["gate_handoff"] != loaded["gate_handoff"]:
                raise IntegrityError("accepted gate handoff changed during detailed finding report execution")
            if reverified["code_graph_handoff"] != loaded["code_graph_handoff"]:
                raise IntegrityError("accepted code_graph_index handoff changed during detailed finding report execution")
            if reverified["build_binaries"] != list(loaded.get("build_binaries") or ()):
                raise IntegrityError("accepted language_build binaries changed during detailed finding report execution")

            report = read_bound_json(run_root, assembled["artifact"])
            _check_detailed_schema(repo_root, "detailed-finding-report.schema.json", report)
            if report["provenance"]["gate_handoff"] != loaded["gate_handoff"]:
                raise IntegrityError("detailed finding report is not bound to the accepted gate handoff")
            assert_no_redaction_markers(
                read_bound(run_root, assembled["artifact"]).decode("utf-8"),
                artifact_name=REPORT_JSON,
            )

            shown_decision, exceptions = shown_gate(unit, reverified["gate"])
            shown = _shown(run_root, shown_decision, report, exceptions, assembled)
            expected_md = render_detailed_markdown(shown).encode("utf-8")
            if read_bound(run_root, rendered["artifact"]) != expected_md:
                raise IntegrityError("detailed-finding-report.md does not match detailed-finding-report.json")
            assert_no_redaction_markers(expected_md.decode("utf-8"), artifact_name=REPORT_MARKDOWN)

            pub_dossiers_by_pkg = collect_report_dossiers(
                shown_decision,
                reverified["bound_dossiers"] if exceptions is None else _bind_gate_dossiers(run_root, shown_decision),
                include_backlog=bool(report["status"]["include_backlog"]),
                run_root=run_root,
            )
            expected_html = render_detailed_html(shown, dossiers_by_pkg=pub_dossiers_by_pkg).encode("utf-8")
            if read_bound(run_root, rendered["html"]) != expected_html:
                raise IntegrityError("detailed-finding-report.html does not match detailed-finding-report.json")
            assert_no_redaction_markers(expected_html.decode("utf-8"), artifact_name=REPORT_HTML)

            diagram_files = list(rendered["diagram_files"])
            if len(diagram_files) != report["summary"]["diagram_count"]:
                raise IntegrityError("standalone diagram file count disagrees with detailed-finding-report.json")
            for diag in diagram_files:
                for key in ("svg", "mermaid", "dot"):
                    raw_diag = read_bound(run_root, diag[key])
                    assert_no_redaction_markers(raw_diag.decode("utf-8"), artifact_name=diag[key]["path"])

            files = pdf["files"]
            receipt = read_bound_json(run_root, files["receipt"])
            _check_gate_schema(gate_schemas, PDF_RECEIPT_SCHEMA_NAME, receipt)
            tex = read_bound(run_root, files["latex"])
            if tex != render_detailed_latex(shown, template_dir=template_dir(repo_root)):
                raise IntegrityError("detailed-finding-report.tex does not match detailed-finding-report.json")
            assert_no_redaction_markers(tex.decode("utf-8"), artifact_name=TEX_NAME)
            if receipt["tex_sha256"] != hashlib.sha256(tex).hexdigest() or receipt["report"] != assembled["artifact"]:
                raise IntegrityError("PDF receipt does not match detailed-finding-report.json and LaTeX")
            if receipt["status"] == "rendered":
                if files["pdf"] is None or receipt["pdf_sha256"] != files["pdf"]["sha256"]:
                    raise IntegrityError("PDF receipt claims rendered without matching PDF digest")
                if not valid_pdf(read_bound(run_root, files["pdf"]), settings.max_pdf_bytes):
                    raise IntegrityError("detailed-finding-report.pdf is not a valid PDF")
            elif files["pdf"] is not None or receipt["pdf_sha256"] is not None:
                raise IntegrityError("PDF file is present without a rendered receipt")

            gaps = [*loaded["gaps"], *assembled["gaps"], *pdf["gaps"]]
            terminal_status = (
                ProducerStatus.COMPLETED_WITH_GAPS.value
                if gaps
                else ProducerStatus.SUCCEEDED.value
            )
            counts = report["summary"]
            handoff = {
                "schema": DETAILED_FINDING_REPORT_HANDOFF_SCHEMA,
                "report_schema": DETAILED_FINDING_REPORT_SCHEMA,
                "artifact": assembled["artifact"],
                "markdown": rendered["artifact"],
                "html": rendered["html"],
                "diagram_files": diagram_files,
                "gate_handoff": loaded["gate_handoff"],
                "code_graph_handoff": loaded["code_graph_handoff"],
                "status": report["status"],
                "summary": {
                    "publishable_defect_count": counts["publishable_defect_count"],
                    "backlog_defect_count": counts["backlog_defect_count"],
                    "total_defect_count": counts["total_defect_count"],
                    "diagram_count": counts["diagram_count"],
                    "cpg_fanout_resolved_count": counts["cpg_fanout_resolved_count"],
                    "cpg_cfg_resolved_count": counts["cpg_cfg_resolved_count"],
                    "fallback_fanout_count": counts["fallback_fanout_count"],
                    "fallback_cfg_count": counts["fallback_cfg_count"],
                },
                "item_count": counts["total_defect_count"],
                "pdf": pdf_record(receipt, files),
                "gaps": gaps,
                "terminal_status": terminal_status,
            }
            _check_detailed_schema(repo_root, "detailed-finding-report-handoff.schema.json", handoff)

            unit.job.events.write(
                "DETAILED_FINDING_REPORT_PUBLISHED",
                gate_status=report["status"]["gate_status"],
                code_graph_status=report["status"]["code_graph_status"],
                publishable_defects=counts["publishable_defect_count"],
                backlog_defects=counts["backlog_defect_count"],
                diagrams=counts["diagram_count"],
                pdf=receipt["status"],
                terminal_status=terminal_status,
            )
            write_defects(unit.job, DETAILED_REPORT_LEAN_COVERAGE, [*report["defects"], *report["backlog_defects"]])
            return handoff

    units = (
        Unit("load.accepted_inputs", load_inputs),
        Unit("report.assemble", assemble, ("load.accepted_inputs",)),
        Unit("report.render", render, ("load.accepted_inputs", "report.assemble")),
        Unit("report.render_pdf", render_pdf, ("load.accepted_inputs", "report.assemble")),
        Unit(
            "acceptance.publish_handoff",
            publish,
            ("load.accepted_inputs", "report.assemble", "report.render", "report.render_pdf"),
        ),
    )
    implementation = None
    return Job(
        JOB_ID,
        "detailed_finding_report",
        UnitExecutor(units).execute,
        input_validators=(_validate,),
        schema_identity=DETAILED_FINDING_REPORT_HANDOFF_SCHEMA,
        implementation_identity=implementation,
        validation_identity=implementation,
        units=units,
        produces=PRODUCES,
        consumes=CONSUMES,
        schedule_after=(GATE_JOB,),
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.ACCEPTED_EVIDENCE,
        strict_gaps=True,
        propagate_handoff=True,
        stop_on_fault=True,
        external_input_identity=decisions_shown_identity,
    )
