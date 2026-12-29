"""job_threat_model_generation: generated system and per-piece STRIDE threat models (T-107).

Design: docs/architecture/dfd-and-threat-model-generation.md. Deterministic pipeline consuming
accepted index shards and run-owned upstream artifacts exclusively through
``threat_model.index_view.IndexEvidenceView``: no target tree, no model call, no direct read of
another job's ``latest.json``.

Units hand records to later units only through attempt-owned canonical files under
``artifacts/threat-model/work/`` (read back with ``threat_model.codec`` after their digest is
checked against the reference in the producing unit's result) plus small JSON result values.

Gaps: every gap is a ``producer-gap/1`` record and is reported by the one unit that created it.
``publication.publish_handoff`` joins them into ``result.json`` and returns ``"gaps": []``.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

from appsec_review.config.loader import ThreatModelSettings, parse_threat_model_settings
from appsec_review.indexing.store import (
    accepted_handoff_outline,
    admit_handoff_outlines,
    save_handoff_outlines,
)
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.jobs.artifacts import (
    ALTERNATE_CPG_INDEX,
    ARTIFACT_CATALOG,
    ARTIFACT_RELATIONSHIPS,
    ARTIFACT_SECURITY_OBSERVATIONS,
    BINARY_FUNCTIONS,
    BUILD_ACTIONS,
    BUILD_SECURITY,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    CI_FINDINGS,
    CI_OBSERVATIONS,
    CLANG_STATIC_OBSERVATIONS,
    CLANGD_SYMBOLS,
    CODE_GRAPH_FACTS,
    CODEQL_DATABASE,
    CODEQL_OBSERVATIONS,
    CODEQL_PLAN_AND_SUMMARY,
    COMPONENTS,
    CPP_BUILD_GRAPH,
    DECLARATION_SYMBOLS,
    DEPENDENCY_CONTEXT,
    GENERATED_DFD,
    GENERATED_MODEL_EVIDENCE,
    GENERATED_MODEL_VIEWS,
    GENERATED_OTM,
    GENERATED_THREAT_MODEL,
    GENERATED_THREAT_SARIF,
    GENERATED_TM7,
    INFER_OBSERVATIONS,
    LANGUAGE_BUILD_RECEIPTS,
    NATIVE_SPDX,
    NORMALIZED_SYMBOLS,
    OWASP_CONTROL_GAPS,
    OWASP_WORKBENCH,
    PRIORITY_ITEMS,
    SOURCE_FILES,
    STATIC_TOOL_OBSERVATIONS,
    SVF_ALIAS_SETS,
    TAG_ASSIGNMENTS,
    TARGET_DOCUMENTS,
    THREAT_MODEL_DOCUMENTS,
    THREAT_MODEL_OBSERVATIONS,
    TREE_SITTER_AST,
)
from appsec_review.observability.spans import operation_span
from appsec_review.review.dispositions import SourceDispositions
from appsec_review.runtime import DispatchClass, Job, TargetAccess, Unit, UnitExecutor
from appsec_review.runtime.resources import Reservation, ResourceAdmission
from appsec_review.runtime.units import UnitContext
from appsec_review.storage import atomic_bytes
from appsec_review.storage.shared import safe_path
from appsec_review.storage.validation import validation_scope
from appsec_review.threat_model import codec
from appsec_review.threat_model.assemble import OLDER_ASSEMBLY_SCOPE, OPTIONAL_ASSEMBLY_FIELDS, Assembly, assemble
from appsec_review.threat_model.contract import (
    JOB_ID,
    RESULT_SCHEMA,
    AssumptionCategory,
    AssumptionState,
    Basis,
    Fact,
    FactKind,
    InputLedgerRow,
    InputState,
    LaneResult,
    Limits,
    MitigationState,
    Origin,
    Threat,
    canonical,
    canonical_sha256,
)
from appsec_review.threat_model.documents import Documents, build_documents, plain
from appsec_review.threat_model.index_view import DECLARED_INPUTS, DECLARATION_INPUTS, IndexEvidenceView
from appsec_review.reporting.sarif import canonical_sarif_bytes
from appsec_review.threat_model.lanes.declarations import DECLARATION_BOUND, extract_declarations
from appsec_review.threat_model.lanes.interactions import (
    INTERACTION_INPUTS, interactions as run_interactions,
)
from appsec_review.threat_model.lanes.structure import (
    CAPTURE_INPUTS, IMPORT_INPUT, INPUTS as STRUCTURE_INPUTS, PROJECT_INPUT, SYMBOL_INPUT,
    structure as run_structure,
)
from appsec_review.threat_model.otm import render_otm
from appsec_review.threat_model.pieces import assign_pieces, link_piece_threats, project_piece_bundle
from appsec_review.threat_model.reference import Reference, load_reference
from appsec_review.threat_model.render import (
    MARKDOWN_FILE, render_dot, render_markdown, render_mermaid, render_piece_markdown, render_piece_mermaid,
)
from appsec_review.threat_model.sarif import render_sarif
from appsec_review.threat_model.svg import render_svg_views
from appsec_review.threat_model.threats import bind_boundary_controls, enumerate_threats
from appsec_review.threat_model.tm7 import render_tm7
from appsec_review.threat_model.validate import resolve_citations, validate_documents
from appsec_review.threat_model.view import open_input, truncated_gap

from .observations import publish_threat_model_observations, verify_upstream_relations

PRODUCES = (
    GENERATED_DFD,
    GENERATED_THREAT_MODEL,
    GENERATED_MODEL_EVIDENCE,
    GENERATED_MODEL_VIEWS,
    GENERATED_TM7,
    GENERATED_OTM,
    GENERATED_THREAT_SARIF,
    THREAT_MODEL_DOCUMENTS,
    THREAT_MODEL_OBSERVATIONS,
)
CONSUMES = (
    BUILD_UNITS,
    COMPONENTS,
    SOURCE_FILES,
    CATALOG_DOCUMENTS,
    DECLARATION_SYMBOLS,
    TARGET_DOCUMENTS,
    ARTIFACT_CATALOG,
    ARTIFACT_RELATIONSHIPS,
    BUILD_ACTIONS,
    CPP_BUILD_GRAPH,
    INFER_OBSERVATIONS,
    CODE_GRAPH_FACTS,
    ALTERNATE_CPG_INDEX,
    TREE_SITTER_AST,
    PRIORITY_ITEMS,
    CLANGD_SYMBOLS,
    SVF_ALIAS_SETS,
    BINARY_FUNCTIONS,
    DEPENDENCY_CONTEXT,
    NATIVE_SPDX,
    TAG_ASSIGNMENTS,
    CI_OBSERVATIONS,
    CI_FINDINGS,
    STATIC_TOOL_OBSERVATIONS,
    CODEQL_OBSERVATIONS,
    CLANG_STATIC_OBSERVATIONS,
    OWASP_WORKBENCH,
    OWASP_CONTROL_GAPS,
    ARTIFACT_SECURITY_OBSERVATIONS,
    LANGUAGE_BUILD_RECEIPTS,
    CODEQL_PLAN_AND_SUMMARY,
    CODEQL_DATABASE,
    BUILD_SECURITY,
    NORMALIZED_SYMBOLS,
)
SCHEDULE_AFTER = (
    "job_dependency_intelligence",
    "job_security_tagging",
    "job_ci_configuration_analysis",
    "job_evidence_collection",
    "job_code_graph_index",
    "job_cpp_symbol_index",
    "job_svf_alias_analysis",
    "job_codeql_analysis",
    "job_clang_static_analysis",
    "job_cpp_compiled_analysis",
    "job_binary_evidence_indexing",
    "job_artifact_security_analysis",
    "job_post_build_security_assessment",
)

NAME = "threat_model_generation"
SCHEMA = RESULT_SCHEMA
LOAD = "load.accepted_inputs"
STRUCTURE, INTERACTIONS, DECLARATIONS = "facts.structure", "facts.interactions", "facts.declarations"
ASSEMBLY, PIECES = "assembly.dfd", "assembly.pieces"
THREATS, RESOLVE = "threats.enumerate", "validation.resolve_citations"
RENDER, PUBLISH = "publication.render", "publication.publish_handoff"
PRE_RENDER_UNITS = (LOAD, STRUCTURE, INTERACTIONS, DECLARATIONS, ASSEMBLY, PIECES, THREATS, RESOLVE)
TOPOLOGY: Mapping[str, tuple[str, ...]] = {
    "load": ("accepted_inputs",),
    "facts": ("structure", "interactions", "declarations"),
    "assembly": ("dfd", "pieces"),
    "threats": ("enumerate",),
    "validation": ("resolve_citations",),
    "publication": ("render", "publish_handoff"),
}
DEPLOYMENT_INPUT = ("job_deployment_inventory", "deployment_inventory")
# Counted even when zero, so that control facts from before this count existed are recognised.
JUDGED_FUNCTIONS = "judged_functions"
DEPLOYMENT_GAP = "job_deployment_inventory/deployment_inventory producer is not registered (T-108)"
RENDER_BOUND = "publication.max_render_nodes"
LANE_INPUTS = frozenset((
    *STRUCTURE_INPUTS,
    *CAPTURE_INPUTS,
    PROJECT_INPUT,
    IMPORT_INPUT,
    SYMBOL_INPUT,
    *INTERACTION_INPUTS,
    *DECLARATION_INPUTS,
))
UNREAD_INPUTS = tuple(sorted(set(DECLARED_INPUTS) - LANE_INPUTS))
# Loaded only so that the relations of other inputs resolve.
RELATION_TARGETS = (ARTIFACT_SECURITY_OBSERVATIONS.job, ARTIFACT_SECURITY_OBSERVATIONS.name)
DOCUMENT_FILES = {"dfd": "dfd.json", "threat_model": "threat-model.json", "evidence": "evidence.json"}
RESULT_FILE = "result.json"
VIEW_DIRECTORY = "views"
EXPORT_DIRECTORY = "exports"
PIECE_DIRECTORY = "pieces"
TM7_FILE = "threat-model.tm7"
OTM_FILE = "threat-model.otm.json"
SARIF_FILE = "threat-model.sarif.json"


class ThreatModelGenerationFailed(RuntimeError):
    """The job could not publish a valid generated model.

    Raised by the units: invalid or changed reference data, a working file of this attempt that is
    missing or whose bytes changed, a missing evidence target snapshot, documents that violate
    their contract, a core bundle exceeding ``max_core_bundle_kb``, or views/exports that do not
    re-render to the bytes ``publication.render`` wrote. An integrity failure of an admitted input
    keeps its own class (``UpstreamIntegrityError``).
    """


def _settings(context: Any) -> ThreatModelSettings:
    return parse_threat_model_settings(context.config.settings)


def _dispositions(context: Any) -> SourceDispositions | None:
    direct = context.config.settings.get("source_dispositions")
    if isinstance(direct, Mapping) and direct:
        try:
            return SourceDispositions.from_mapping(direct)
        except ValueError:
            pass
    try:
        resolved_path = safe_path(context.run_root, "data/configuration/resolved.json")
    except ValueError:
        return None
    if not resolved_path.is_file() or resolved_path.is_symlink():
        return None
    try:
        resolved = json.loads(resolved_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    jobs_cfg = resolved.get("jobs") if isinstance(resolved, Mapping) else None
    if not isinstance(jobs_cfg, Mapping):
        return None
    for job_name in ("job_threat_model_generation", "job_inference_security_review"):
        job_block = jobs_cfg.get(job_name)
        settings_block = job_block.get("settings") if isinstance(job_block, Mapping) else None
        raw = settings_block.get("source_dispositions") if isinstance(settings_block, Mapping) else None
        if isinstance(raw, Mapping) and raw:
            try:
                return SourceDispositions.from_mapping(raw)
            except ValueError:
                continue
    return None


def _reference(unit: UnitContext, expected: Mapping[str, str] | None = None) -> Reference:
    try:
        reference = load_reference(unit.job.repository_root)
    except (OSError, ValueError) as error:
        raise ThreatModelGenerationFailed(f"threat-model reference data is invalid: {error}") from error
    if expected is not None and dict(reference.sha256s) != dict(expected):
        raise ThreatModelGenerationFailed("threat-model reference data changed during the attempt")
    return reference


def _owasp_gap_assumption_category(text: str) -> str:
    lowered = text.lower()
    if any(tok in lowered for tok in ("crypto", "tls", "cipher", "key", "secret", "hash", "cert")):
        return AssumptionCategory.CRYPTOGRAPHY_KEY_MANAGEMENT.value
    if any(tok in lowered for tok in ("auth", "jwt", "token", "session", "oauth", "oidc", "permission", "rbac", "acl")):
        return AssumptionCategory.IDENTITY_AUTHENTICATION.value
    if any(tok in lowered for tok in ("log", "audit", "telemetry", "monitor")):
        return AssumptionCategory.OBSERVABILITY_AUDIT.value
    if any(tok in lowered for tok in ("sql", "pii", "encrypt", "storage", "database", "data")):
        return AssumptionCategory.DATA_PROTECTION.value
    return AssumptionCategory.TRUST_BOUNDARY.value


def _augment_owasp_gap_assumptions(result: LaneResult, limits: Limits, *, unit_id: str) -> LaneResult:
    """Ensure verified ``owasp_control_gaps`` facts also materialize as contradicted assumptions."""
    gap_hints = [
        fact for fact in result.facts
        if fact.kind is FactKind.MITIGATION_HINT
        and fact.attributes.get("mitigation_kind") == "owasp_control_gap"
    ]
    if not gap_hints:
        return result
    existing_identities = {
        (fact.kind.value, canonical_sha256(fact.native_identity))
        for fact in result.facts
    }
    extra: list[Fact] = []
    for fact in gap_hints:
        attrs = fact.attributes
        control_id = str(attrs.get("control_id") or fact.name)
        component_id = attrs.get("component_id")
        comp_label = str(component_id) if isinstance(component_id, str) and component_id.strip() else None
        raw_ident = fact.native_identity
        gap_id = str(raw_ident[-1]) if isinstance(raw_ident, (list, tuple)) and raw_ident else control_id
        native_id = ["owasp_control_gap_assumption", control_id, comp_label or "global", gap_id]
        key = (FactKind.ASSUMPTION_HINT.value, canonical_sha256(native_id))
        if key in existing_identities:
            continue
        existing_identities.add(key)
        summary = str(attrs.get("summary") or f"OWASP control gap {control_id}").strip()
        extra.append(
            Fact(
                kind=FactKind.ASSUMPTION_HINT,
                native_identity=native_id,
                name=f"OWASP {control_id} violated",
                basis=Basis.VERIFIED_SEMANTIC,
                evidence=fact.evidence,
                attributes={
                    "category": _owasp_gap_assumption_category(f"{control_id} {summary}"),
                    "state": AssumptionState.CONTRADICTED_BY_EVIDENCE.value,
                    "declared_state": "violated",
                    "source": "owasp_control_gaps",
                    "control_id": control_id,
                    "component_id": comp_label,
                    "path": attrs.get("path"),
                    "statement": f"Control {control_id} is expected to hold on {comp_label or 'target'}.",
                    "rationale": summary[:240],
                    "impact_if_false": f"Verified OWASP control gap in {control_id}: {summary}"[:240],
                    "validation_guidance": f"Remediate and re-verify {control_id} on {comp_label or 'target'}.",
                },
            )
        )
    if not extra:
        return result
    combined = list(result.facts) + extra
    gaps = list(result.gaps)
    if len(combined) > limits.max_declaration_records:
        if not any(g.get("scope_id") == DECLARATION_BOUND for g in gaps):
            gaps.append(truncated_gap(DECLARATION_BOUND, limits.max_declaration_records, unit_id=unit_id,
                                      dropped=len(combined) - limits.max_declaration_records))
        combined = combined[:limits.max_declaration_records]
    combined.sort(key=lambda item: (item.kind.value, canonical_sha256(item.native_identity)))
    return LaneResult(tuple(combined), tuple(gaps), result.ledger)


def _view(unit: UnitContext) -> IndexEvidenceView:
    if unit.unit_id != LOAD:
        admit_handoff_outlines(unit.job.run_root, unit.outputs.get(LOAD, {}).get("handoff_outlines"))
    pins = getattr(unit.job, "upstream_handoffs", None)
    if pins is not None and not pins:
        attempt_root = getattr(unit.job, "attempt_root", None)
        if attempt_root is None or not (Path(attempt_root) / "claim.json").is_file():
            pins = None
    return IndexEvidenceView(
        unit.job.run_root,
        pins,
        inputs=DECLARED_INPUTS,
    )


def _path_for_relative(unit: UnitContext, relative: str):
    if relative == "dfd.json" or (relative.startswith(f"{PIECE_DIRECTORY}/") and relative.endswith("/dfd.json")):
        return unit.job.output_file(GENERATED_DFD, relative)
    if relative == "threat-model.json" or (
        relative.startswith(f"{PIECE_DIRECTORY}/") and relative.endswith("/threat-model.json")
    ):
        return unit.job.output_file(GENERATED_THREAT_MODEL, relative)
    if relative == "evidence.json" or (
        relative.startswith(f"{PIECE_DIRECTORY}/") and relative.endswith("/evidence.json")
    ):
        return unit.job.output_file(GENERATED_MODEL_EVIDENCE, relative)
    if relative.startswith(f"{VIEW_DIRECTORY}/"):
        return unit.job.output_file(GENERATED_MODEL_VIEWS, relative.removeprefix(f"{VIEW_DIRECTORY}/"))
    if relative == f"{EXPORT_DIRECTORY}/{TM7_FILE}":
        return unit.job.output_file(GENERATED_TM7, TM7_FILE)
    if relative == f"{EXPORT_DIRECTORY}/{OTM_FILE}":
        return unit.job.output_file(GENERATED_OTM, OTM_FILE)
    if relative == f"{EXPORT_DIRECTORY}/{SARIF_FILE}":
        return unit.job.output_file(GENERATED_THREAT_SARIF, SARIF_FILE)
    return unit.job.output_file(THREAT_MODEL_DOCUMENTS, relative)


def _write(unit: UnitContext, relative: str, payload: bytes) -> dict[str, Any]:
    path = _path_for_relative(unit, relative)
    atomic_bytes(path, payload)
    return _identity(unit, relative, payload)


def _identity(unit: UnitContext, relative: str, payload: bytes) -> dict[str, Any]:
    path = _path_for_relative(unit, relative)
    return {"path": path.relative_to(unit.job.run_root).as_posix(), "sha256": hashlib.sha256(payload).hexdigest(),
            "size_bytes": len(payload)}


def _read_bytes(unit: UnitContext, identity: Mapping[str, Any]) -> bytes:
    """The bytes of a working file of this attempt, checked against the producing unit's reference."""
    path = safe_path(unit.job.run_root, str(identity["path"]))
    if unit.job.attempt_root.resolve() not in path.resolve().parents or not path.is_file() or path.is_symlink():
        raise ThreatModelGenerationFailed(f"working file is not owned by this attempt: {identity['path']}")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != identity["sha256"]:
        raise ThreatModelGenerationFailed(f"working file changed after it was written: {identity['path']}")
    return data


def _read(unit: UnitContext, unit_id: str) -> Any:
    try:
        return json.loads(_read_bytes(unit, unit.output(unit_id)["artifact"]))
    except ValueError as error:
        raise ThreatModelGenerationFailed(f"working file of {unit_id} is not valid JSON: {error}") from error


def _decoded(unit_id: str, read: Any, value: Any) -> Any:
    try:
        return read(value)
    except (ValueError, TypeError, KeyError) as error:
        raise ThreatModelGenerationFailed(f"working record of {unit_id} is invalid: {error}") from error


def _result(artifact: Mapping[str, Any], gaps: Sequence[Mapping[str, Any]], **payload: Any) -> dict[str, Any]:
    records = [dict(gap) for gap in gaps]
    return {"schema": SCHEMA, "artifact": dict(artifact), **payload, "gaps": records,
            "terminal_status": "COMPLETED_WITH_GAPS" if records else "SUCCEEDED"}


@contextmanager
def _reserved(unit: UnitContext, settings: ThreatModelSettings, action: str) -> Iterator[None]:
    """Hold the configured admission-ledger reservation while a lane reads index shards."""
    reservation = settings.reservation
    admission = ResourceAdmission(unit.job.metadata_root, unit.job.review_policy.resources)
    request = Reservation(reservation.cpu, reservation.memory_mb, reservation.io_slots)
    with admission.reserve(request, events=unit.job.events, action=action,
                           timeout_seconds=reservation.admission_timeout_seconds, unit_id=unit.unit_id) as lease_id, \
            operation_span(unit.job.events, action, unit_id=unit.unit_id, resource_lease_id=lease_id), \
            validation_scope(unit.job.run_root):
        yield


def _loaded(unit: UnitContext) -> tuple[Origin, tuple[InputLedgerRow, ...]]:
    value = _read(unit, LOAD)
    return (_decoded(LOAD, codec.origin_from_plain, value.get("origin")),
            tuple(_decoded(LOAD, codec.ledger_row_from_plain, row) for row in value.get("ledger", ())))


def _older_gap(unit: UnitContext, unit_id: str, absent: Sequence[str]) -> Mapping[str, Any]:
    """``--restart-from-step`` continues an attempt with the files its finished units left, also after a code change."""
    return producer_gap(
        GapCode.PRODUCER_REPORTED_GAP,
        f"the working file of {unit_id} was written by an older code version without {', '.join(absent)}: verified "
        "control failures and satisfied controls may reach no threat, and priorities may be too low; restart from "
        f"{JOB_ID} without a step to compute them again",
        unit_id=unit.unit_id, scope_id=OLDER_ASSEMBLY_SCOPE)


def _saved_assembly(unit: UnitContext, unit_id: str) -> tuple[Assembly, tuple[Mapping[str, Any], ...]]:
    """The assembly that threats are still to be made from, with a gap when older code wrote it."""
    value = _read(unit, unit_id)
    assembly = _decoded(unit_id, lambda item: codec.assembly_from_plain(item, older=True), value)
    absent = sorted(OPTIONAL_ASSEMBLY_FIELDS - value.keys())
    return assembly, (_older_gap(unit, unit_id, absent),) if absent else ()


def _judged_assembly(unit_id: str, value: Any) -> Assembly:
    """The assembly saved with its threats. Older code made those without the control results, so it is refused."""
    if isinstance(value, Mapping) and (absent := sorted(OPTIONAL_ASSEMBLY_FIELDS - value.keys())):
        raise ThreatModelGenerationFailed(
            f"the threats of {unit_id} were made by an older code version (its assembly has no {', '.join(absent)}); "
            f"restart from {JOB_ID} without a step")
    return _decoded(unit_id, codec.assembly_from_plain, value)


def _older_declarations(unit: UnitContext, lane: LaneResult) -> tuple[Mapping[str, Any], ...]:
    """A gap when older code read the control results: its facts do not name the judged functions."""
    judged = [fact.attributes for fact in lane.facts if fact.kind is FactKind.MITIGATION_HINT
              and fact.attributes.get("source") in {"owasp_workbench", "owasp_control_gaps"}]
    if (not judged or JUDGED_FUNCTIONS in unit.output(DECLARATIONS)["counts"]
            or any(item.get("failed_places") or item.get("passed_places") for item in judged)):
        return ()
    return (_older_gap(unit, DECLARATIONS, ("failed_places", "passed_places")),)


def _lane(unit: UnitContext, unit_id: str) -> Any:
    return _decoded(unit_id, codec.lane_result_from_plain, _read(unit, unit_id))


def _validated(unit: UnitContext) -> tuple[Assembly, tuple[Threat, ...]]:
    value = _read(unit, RESOLVE)
    return (_judged_assembly(RESOLVE, value.get("assembly")),
            _decoded(RESOLVE, codec.threats_from_plain, value.get("threats")))


def _joined(unit: UnitContext, unit_ids: Sequence[str]) -> list[Mapping[str, Any]]:
    """The gap records the named units reported, each once (the unit that created a gap owns it)."""
    return [gap for unit_id in unit_ids for gap in unit.output(unit_id)["gaps"]]


def _documents(unit: UnitContext, gaps: Sequence[Mapping[str, Any]],
               artifacts: Mapping[str, Mapping[str, Any]] | None = None) -> Documents:
    origin, rows = _loaded(unit)
    ledger = [
        *rows,
        *_lane(unit, STRUCTURE).ledger,
        *_lane(unit, INTERACTIONS).ledger,
        *_lane(unit, DECLARATIONS).ledger,
    ]
    assembly, threats = _validated(unit)
    return build_documents(origin, assembly, threats, ledger, gaps, artifacts=artifacts)


def _render_views_and_exports(
    documents: Documents,
    settings: ThreatModelSettings,
) -> tuple[dict[str, bytes], dict[str, bytes], list[Mapping[str, Any]]]:
    """Deterministic view bytes, industry-format export bytes, and render/export truncation gaps."""
    dfd = plain(documents.dfd)
    tm = plain(documents.threat_model)
    res = plain(documents.result)
    gaps_by_id: dict[str, Mapping[str, Any]] = {}

    diagrams, truncated = render_mermaid(dfd, settings.limits)
    views: dict[str, bytes] = {name: text.encode("utf-8") for name, text in diagrams.items()}
    if truncated:
        gap = truncated_gap(RENDER_BOUND, settings.limits.max_render_nodes, unit_id=RENDER)
        gaps_by_id[str(gap["gap_id"])] = gap
    if settings.emit_piece_models:
        views.update({
            name: text.encode("utf-8")
            for name, text in render_piece_mermaid(dfd, tm, settings.limits).items()
        })
    views.update({
        name: text.encode("utf-8")
        for name, text in render_dot(dfd, tm, settings.limits).items()
    })
    if settings.emit_svg:
        svg_views, svg_gaps = render_svg_views(dfd, tm, settings.limits, unit_id=RENDER)
        views.update({name: text.encode("utf-8") for name, text in svg_views.items()})
        for gap in svg_gaps:
            gaps_by_id[str(gap["gap_id"])] = gap
    views[MARKDOWN_FILE] = render_markdown(dfd, tm, res).encode("utf-8")
    if settings.emit_piece_models:
        views.update({
            name: text.encode("utf-8")
            for name, text in render_piece_markdown(dfd, tm, res).items()
        })

    exports: dict[str, bytes] = {}
    if settings.emit_tm7:
        tm7_xml, tm7_gaps = render_tm7(dfd, tm, res, settings.limits, unit_id=RENDER)
        exports[TM7_FILE] = tm7_xml.encode("utf-8")
        for gap in tm7_gaps:
            gaps_by_id[str(gap["gap_id"])] = gap
    if settings.emit_otm:
        otm_doc, otm_gaps = render_otm(dfd, tm, res, settings.limits, unit_id=RENDER)
        exports[OTM_FILE] = canonical(otm_doc)
        for gap in otm_gaps:
            gaps_by_id[str(gap["gap_id"])] = gap
    if settings.emit_sarif:
        ev = plain(documents.evidence)
        sarif_doc, sarif_gaps = render_sarif(dfd, tm, ev, res, settings.limits, unit_id=RENDER)
        exports[SARIF_FILE] = canonical_sarif_bytes(sarif_doc)
        for gap in sarif_gaps:
            gaps_by_id[str(gap["gap_id"])] = gap

    ordered_gaps = [gaps_by_id[gid] for gid in sorted(gaps_by_id)]
    return dict(sorted(views.items())), dict(sorted(exports.items())), ordered_gaps


def _build_piece_bundles(
    unit: UnitContext,
    documents: Documents,
    settings: ThreatModelSettings,
    rendered_views: Mapping[str, Mapping[str, Any]],
) -> dict[str, bytes]:
    """Project and validate self-contained JSON bundles under ``pieces/<slug>/``."""
    if not settings.emit_piece_models:
        return {}
    dfd_plain = plain(documents.dfd)
    tm_plain = plain(documents.threat_model)
    res_plain = plain(documents.result)
    piece_files: dict[str, bytes] = {}
    for piece in tm_plain["pieces"]:
        pid = str(piece["id"])
        slug = str(piece["slug"])
        p_dfd, p_tm, p_ev, p_res_base = project_piece_bundle(pid, dfd_plain, tm_plain, result=res_plain)
        p_core = {
            f"{PIECE_DIRECTORY}/{slug}/dfd.json": canonical(p_dfd),
            f"{PIECE_DIRECTORY}/{slug}/threat-model.json": canonical(p_tm),
            f"{PIECE_DIRECTORY}/{slug}/evidence.json": canonical(p_ev),
        }
        p_artifacts = {rel: _identity(unit, rel, data) for rel, data in p_core.items()}
        for view_name, view_id in rendered_views.items():
            if view_name.startswith(f"pieces/{slug}."):
                p_artifacts[f"{VIEW_DIRECTORY}/{view_name}"] = dict(view_id)
        p_res = {**p_res_base, "artifacts": dict(sorted(p_artifacts.items()))}
        try:
            validate_documents(p_dfd, p_tm, p_ev, p_res)
        except ValueError as error:
            raise ThreatModelGenerationFailed(f"piece bundle {slug} is invalid: {error}") from error
        piece_files.update(p_core)
        piece_files[f"{PIECE_DIRECTORY}/{slug}/result.json"] = canonical(p_res)
    return dict(sorted(piece_files.items()))


def build_job() -> Job:
    def validate_config(context, _result) -> None:
        steps = {step: tuple(context.config.step(step).tasks) for step in context.config.steps}
        if tuple(steps) != tuple(TOPOLOGY) or steps != dict(TOPOLOGY):
            raise ValueError("threat-model job topology does not match configuration")
        _settings(context)

    def load(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        reference = _reference(unit)
        if not unit.job.evidence_target_snapshot:
            raise ThreatModelGenerationFailed("the attempt has no evidence target snapshot")
        origin = Origin(
            unit.job.run_id,
            unit.job.attempt_id,
            unit.job.evidence_target_snapshot,
            reference.sha256s,
            model=None,
            settings_sha256=settings.settings_sha256,
        )
        rows: list[InputLedgerRow] = []
        gaps: list[Mapping[str, Any]] = []
        view = _view(unit)
        with validation_scope(unit.job.run_root):
            verify_upstream_relations(unit)
            for producer, output_kind in UNREAD_INPUTS:
                opened = open_input(view, producer, output_kind, unit_id=unit.unit_id)
                rows.append(opened.row)
                # Absent is no loss for the relation targets: every input relation was just resolved.
                if (producer, output_kind) != RELATION_TARGETS or opened.readable:
                    gaps.extend(opened.gaps)
        rows.append(InputLedgerRow(*DEPLOYMENT_INPUT, InputState.NOT_REGISTERED))
        if settings.require_deployment_inventory:
            gaps.append(producer_gap(GapCode.INPUT_UNAVAILABLE, DEPLOYMENT_GAP, unit_id=unit.unit_id,
                                     scope_id=DEPLOYMENT_INPUT[0]))
        artifact = _write(unit, "work/inputs.json", canonical({"origin": origin, "ledger": rows}))
        for producer in sorted({producer for producer, _kind in DECLARED_INPUTS}):
            accepted_handoff_outline(unit.job.run_root, producer)
        return _result(artifact, gaps, reference_data=dict(reference.sha256s),
                       handoff_outlines=save_handoff_outlines(unit.job.run_root, unit.job.attempt_root),
                       counts={"declared_inputs": len(DECLARED_INPUTS) + 1, "ledger_rows": len(rows)})

    def facts(unit: UnitContext, name: str, run: Any) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        with _reserved(unit, settings, f"threat_model.facts_{name}"):
            result = run(_view(unit), settings)
        artifact = _write(unit, f"work/{name}.json", canonical(result))
        kinds = [fact.kind.value for fact in result.facts]
        judged = {JUDGED_FUNCTIONS: sum(
            bool(fact.attributes.get("failed_places") or fact.attributes.get("passed_places"))
            for fact in result.facts)} if unit.unit_id == DECLARATIONS else {}
        return _result(artifact, result.gaps,
                       counts={"facts": len(kinds), **{kind: kinds.count(kind) for kind in sorted(set(kinds))}, **judged,
                               "records_read": sum(row.records_read for row in result.ledger)})

    def structure(unit: UnitContext) -> Mapping[str, Any]:
        dispositions = _dispositions(unit.job)
        return facts(unit, "structure", lambda view, settings: run_structure(
            view, settings.limits, unit_id=unit.unit_id, dispositions=dispositions))

    def interactions(unit: UnitContext) -> Mapping[str, Any]:
        reference = _reference(unit, unit.output(LOAD)["reference_data"])
        dispositions = _dispositions(unit.job)
        return facts(unit, "interactions", lambda view, settings: run_interactions(
            view, reference, settings.limits, unit_id=unit.unit_id, dispositions=dispositions))

    def declarations(unit: UnitContext) -> Mapping[str, Any]:
        reference = _reference(unit, unit.output(LOAD)["reference_data"])
        return facts(
            unit,
            "declarations",
            lambda view, settings: _augment_owasp_gap_assumptions(
                extract_declarations(
                    view,
                    reference,
                    settings.limits,
                    unit_id=unit.unit_id,
                    require_deployment_inventory=False,
                ),
                settings.limits,
                unit_id=unit.unit_id,
            ),
        )

    def assembly_dfd(unit: UnitContext) -> Mapping[str, Any]:
        reference = _reference(unit, unit.output(LOAD)["reference_data"])
        lanes = [_lane(unit, STRUCTURE), _lane(unit, INTERACTIONS), _lane(unit, DECLARATIONS)]
        assembly = assemble(lanes, reference, _settings(unit.job).limits, unit_id=unit.unit_id)
        artifact = _write(unit, "work/assembly.json", canonical(assembly))
        return _result(artifact, (*_older_declarations(unit, lanes[2]), *assembly.gaps), counts={
            "elements": len(assembly.elements),
            "flows": len(assembly.flows),
            "boundaries": len(assembly.boundaries),
            "roles": len(assembly.roles),
            "assumptions": len(assembly.assumptions),
            "assets": len(assembly.assets),
            "entry_points": len(assembly.entry_points),
            "actors": len(assembly.actors),
            "unknowns": len(assembly.unknowns),
        })

    def assembly_pieces(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        reference = _reference(unit, unit.output(LOAD)["reference_data"])
        base, older = _saved_assembly(unit, ASSEMBLY)
        pieced = assign_pieces(
            base,
            reference,
            settings.limits,
            emit_piece_models=settings.emit_piece_models,
            unit_id=unit.unit_id,
        )
        new_gaps = (*older, *pieced.gaps[len(base.gaps):])
        artifact = _write(unit, "work/pieces.json", canonical(pieced))
        return _result(artifact, new_gaps, counts={
            "pieces": len(pieced.pieces),
            "boundaries": len(pieced.boundaries),
        })

    def threats_enumerate(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        reference = _reference(unit, unit.output(LOAD)["reference_data"])
        assembly, older = _saved_assembly(unit, PIECES)
        mitigation_facts = tuple(
            fact
            for lane_id in (INTERACTIONS, DECLARATIONS)
            for fact in _lane(unit, lane_id).facts
            if fact.kind is FactKind.MITIGATION_HINT
        )
        assembly = bind_boundary_controls(assembly, mitigation_facts, settings.limits)
        raw_threats, threat_gaps = enumerate_threats(
            assembly,
            reference,
            settings.limits,
            unit_id=unit.unit_id,
            emit_element_stride_threats=settings.emit_element_stride_threats,
            mitigation_facts=mitigation_facts,
        )
        linked_assembly, linked_threats, piece_gaps = link_piece_threats(
            assembly,
            raw_threats,
            settings.limits,
            unit_id=unit.unit_id,
        )
        all_gaps = [*older, *threat_gaps, *piece_gaps]
        artifact = _write(unit, "work/threats.json", canonical({
            "assembly": linked_assembly,
            "threats": linked_threats,
        }))
        return _result(artifact, all_gaps, counts={
            "threats": len(linked_threats),
            "threats_with_verified_failure": sum(
                item.mitigation.state is MitigationState.GAP_IDENTIFIED for item in linked_threats),
            "threats_with_partial_control_support": sum(
                any(row.evidence_refs for row in item.control_assessments) for item in linked_threats),
            "pieces": len(linked_assembly.pieces),
        })

    def resolve(unit: UnitContext) -> Mapping[str, Any]:
        threats_payload = _read(unit, THREATS)
        assembly = _judged_assembly(THREATS, threats_payload.get("assembly"))
        threats = _decoded(THREATS, codec.threats_from_plain, threats_payload.get("threats"))
        all_records = (
            *assembly.elements,
            *assembly.flows,
            *assembly.boundaries,
            *assembly.pieces,
            *assembly.roles,
            *assembly.assumptions,
            *assembly.assets,
            *assembly.entry_points,
            *assembly.actors,
            *threats,
        )
        cited_refs = {item.ref for record in all_records for item in record.evidence}
        cited_refs.update(item.ref for threat in threats for item in threat.mitigation.evidence)
        cited_refs.update(item.ref for flow in assembly.flows for item in codec.boundary_evidence(flow))
        view = _view(unit)
        with validation_scope(unit.job.run_root):
            kept, remaining, gaps = resolve_citations(assembly, threats, view.resolves, unit_id=unit.unit_id)
        artifact = _write(unit, "work/validated.json", canonical({"assembly": kept, "threats": remaining}))
        return _result(artifact, gaps, counts={
            "citations": len(cited_refs),
            "demoted": len(gaps),
            "elements": len(kept.elements),
            "flows": len(kept.flows),
            "pieces": len(kept.pieces),
            "roles": len(kept.roles),
            "assumptions": len(kept.assumptions),
            "assets": len(kept.assets),
            "threats": len(remaining),
        })

    def render(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        earlier = _joined(unit, PRE_RENDER_UNITS)
        views, exports, gaps = _render_views_and_exports(_documents(unit, earlier), settings)
        if gaps:  # Markdown, TM7, and OTM reflect the final joined gap set, these included
            views, exports, _ = _render_views_and_exports(_documents(unit, [*earlier, *gaps]), settings)
        written_views = {name: _write(unit, f"{VIEW_DIRECTORY}/{name}", data) for name, data in views.items()}
        written_exports = {name: _write(unit, f"{EXPORT_DIRECTORY}/{name}", data) for name, data in exports.items()}
        return _result(
            written_views[MARKDOWN_FILE],
            gaps,
            views=written_views,
            exports=written_exports,
            counts={"views": len(written_views), "exports": len(written_exports)},
        )

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        gaps = _joined(unit, (*PRE_RENDER_UNITS, RENDER))
        render_out = unit.output(RENDER)
        rendered_views = {name: dict(identity) for name, identity in render_out["views"].items()}
        rendered_exports = {name: dict(identity) for name, identity in render_out.get("exports", {}).items()}
        first = _documents(unit, gaps)
        payloads = {"dfd": canonical(first.dfd), "threat_model": canonical(first.threat_model),
                    "evidence": canonical(first.evidence)}
        piece_payloads = _build_piece_bundles(unit, first, settings, rendered_views)

        artifacts = {DOCUMENT_FILES[name]: _identity(unit, DOCUMENT_FILES[name], data)
                     for name, data in payloads.items()}
        artifacts.update({f"{VIEW_DIRECTORY}/{name}": identity for name, identity in rendered_views.items()})
        artifacts.update({f"{EXPORT_DIRECTORY}/{name}": identity for name, identity in rendered_exports.items()})
        artifacts.update({rel: _identity(unit, rel, data) for rel, data in piece_payloads.items()})

        documents = _documents(unit, gaps, artifacts)
        try:
            validate_documents(plain(documents.dfd), plain(documents.threat_model), plain(documents.evidence),
                               plain(documents.result))
        except ValueError as error:
            raise ThreatModelGenerationFailed(str(error)) from error
        if (canonical(documents.dfd), canonical(documents.threat_model), canonical(documents.evidence)) != (
                payloads["dfd"], payloads["threat_model"], payloads["evidence"]):
            raise ThreatModelGenerationFailed("published documents are not a pure function of the working records")

        result_bytes = canonical(documents.result)
        core_bytes = len(payloads["dfd"]) + len(payloads["threat_model"]) + len(payloads["evidence"]) + len(result_bytes)
        max_core_bytes = settings.limits.max_core_bundle_kb * 1024
        if core_bytes > max_core_bytes:
            raise ThreatModelGenerationFailed(
                f"core threat-model bundle ({core_bytes} bytes) exceeds "
                f"max_core_bundle_kb={settings.limits.max_core_bundle_kb} ({max_core_bytes} bytes)"
            )

        # Views and industry exports are deterministic projections: re-render and verify exact bytes.
        fresh_views, fresh_exports, _ = _render_views_and_exports(documents, settings)
        if set(fresh_views) != set(rendered_views) or any(
            _read_bytes(unit, rendered_views[name]) != data for name, data in fresh_views.items()
        ):
            raise ThreatModelGenerationFailed("generated views differ from a fresh render of the published documents")
        if set(fresh_exports) != set(rendered_exports) or any(
            _read_bytes(unit, rendered_exports[name]) != data for name, data in fresh_exports.items()
        ):
            raise ThreatModelGenerationFailed("generated exports differ from a fresh render of the published documents")

        for name, data in payloads.items():
            _write(unit, DOCUMENT_FILES[name], data)
        for rel, data in piece_payloads.items():
            _write(unit, rel, data)
        result = _write(unit, RESULT_FILE, result_bytes)
        obs_identity, obs_shard_ref, obs_manifest_ref, obs_count = publish_threat_model_observations(
            unit, documents, gaps,
        )
        counts = {**dict(plain(documents.result)["counts"]), "observations_indexed": obs_count}
        unit.job.events.write("THREAT_MODEL_PUBLISHED", unit_id=unit.unit_id, counts=counts, gap_count=len(gaps),
                              artifact=result)
        # The joined gaps are payload of result.json; the units that created them declared them.
        return {
            "schema": SCHEMA,
            "artifact": result,
            "artifacts": {
                **artifacts,
                RESULT_FILE: result,
                "observations_shard": obs_shard_ref,
                "index_manifest": obs_manifest_ref,
            },
            "index_identity": obs_identity,
            "index_manifest": obs_manifest_ref,
            "counts": counts,
            "joined_gap_count": len(gaps),
            "gaps": [],
            "terminal_status": "SUCCEEDED",
        }

    units = (
        Unit(LOAD, load),
        Unit(STRUCTURE, structure, (LOAD,)),
        Unit(INTERACTIONS, interactions, (LOAD,)),
        Unit(DECLARATIONS, declarations, (LOAD,)),
        Unit(ASSEMBLY, assembly_dfd, (STRUCTURE, INTERACTIONS, DECLARATIONS)),
        Unit(PIECES, assembly_pieces, (ASSEMBLY,)),
        Unit(THREATS, threats_enumerate, (PIECES,)),
        Unit(RESOLVE, resolve, (THREATS,)),
        Unit(RENDER, render, (RESOLVE,)),
        Unit(PUBLISH, publish, (RENDER,)),
    )
    return Job(
        JOB_ID,
        NAME,
        UnitExecutor(units).execute,
        produces=PRODUCES,
        consumes=CONSUMES,
        schedule_after=SCHEDULE_AFTER,
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.ACCEPTED_EVIDENCE,
        always_execute=False,
        propagate_handoff=True,
        input_validators=(validate_config,),
        schema_identity=SCHEMA,
        units=units,
        strict_gaps=True,
        # Without the model there is nothing to review: do not seal placeholders as a finished job.
        stop_on_fault=True,
    )
