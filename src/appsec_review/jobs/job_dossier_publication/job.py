"""Semantic dossier producer: accepted review/producers -> protected immutable documents -> handoff."""
from __future__ import annotations

from functools import partial
import hashlib
from pathlib import Path
import time
from typing import Any, Callable, Mapping

from appsec_review.config.timeouts import retrieval_limits
from appsec_review.jobs.accepted_review import (
    AUDIT_SOURCE_ARTIFACTS,
    SOURCE_CONTEXT_ARTIFACTS,
    dedup_artifacts,
    open_source_context_core,
)
from appsec_review.jobs.artifacts import (
    ATTACK_CHAINS,
    CLAIM_LEDGER,
    DOSSIER_PUBLICATIONS,
    INDEPENDENT_CLUB_VERIFICATION,
    INFERENCE_REVIEW_PACKAGES,
    ISSUE_GATE,
    LEAD_TRIAGE,
    LEAN_FINDING_RESULTS,
    LEAN_FINDING_VERIFICATION_SUMMARY,
    LEAN_FINDING_WITNESSES,
    POC_GENERATION_SUMMARY,
    POC_REPRODUCERS,
    POC_WRITER_CELLS,
    REMEDIATION_PLANNING_SUMMARY,
    REMEDIATION_PROPOSALS,
    REMEDIATION_VALIDATION_RECEIPTS,
    REMEDIATION_VALIDATION_SUMMARY,
    REVIEW_ACCEPTED_SCOPE,
    REVIEW_AUDIT_CONTINUATIONS,
    REVIEW_AUDIT_METADATA,
    REVIEW_CELLS,
    REVIEW_DECISION_AUDIT,
    REVIEW_DECISION_BASES,
    REVIEW_DECISIONS,
    REVIEW_VERIFICATION_COVERAGE,
    SCORES_AND_FINDINGS,
)
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound, read_bound_json, resolve_bound
from appsec_review.jobs.completion_contracts import (
    DOSSIER_PUBLICATION_HANDOFF_SCHEMA, DOSSIER_PUBLICATION_JOB, DOSSIER_PUBLICATION_SCHEMA, DossierKind,
)
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.review_scope_view import record_place_gaps
from appsec_review.lean.consumer import load_lean_verification_context
from appsec_review.reporting.dossiers import DossierLimits, audit_relation_ids, build_dossier
from appsec_review.reporting.dossier_render import render_dossier
from appsec_review.reporting.dossier_receipts import verify_additional_formats
from appsec_review.review.models import IntegrityError
from appsec_review.review.shown_places import PlacesByClaim, ShownPlaces, excerpt_order, shown_places
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor, host_sizing
from appsec_review.runtime.capacity import CapacityExecutor
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import atomic_json
from .inputs import bound_json, exact_patch, finding_binding, load_inputs, verify_snapshot
from .settings import DossierPublicationSettings

JOB_ID = DOSSIER_PUBLICATION_JOB
PRODUCES = (DOSSIER_PUBLICATIONS,)
CONSUMES = dedup_artifacts(
    *SOURCE_CONTEXT_ARTIFACTS,
    *AUDIT_SOURCE_ARTIFACTS,
    REVIEW_ACCEPTED_SCOPE,
    LEAD_TRIAGE,
    INFERENCE_REVIEW_PACKAGES,
    REVIEW_CELLS,
    CLAIM_LEDGER,
    ATTACK_CHAINS,
    SCORES_AND_FINDINGS,
    INDEPENDENT_CLUB_VERIFICATION,
    ISSUE_GATE,
    REVIEW_AUDIT_METADATA,
    REVIEW_DECISION_AUDIT,
    REVIEW_DECISIONS,
    REVIEW_VERIFICATION_COVERAGE,
    REVIEW_DECISION_BASES,
    REVIEW_AUDIT_CONTINUATIONS,
    POC_GENERATION_SUMMARY,
    POC_WRITER_CELLS,
    POC_REPRODUCERS,
    REMEDIATION_PLANNING_SUMMARY,
    REMEDIATION_PROPOSALS,
    REMEDIATION_VALIDATION_SUMMARY,
    REMEDIATION_VALIDATION_RECEIPTS,
    LEAN_FINDING_VERIFICATION_SUMMARY,
    LEAN_FINDING_RESULTS,
    LEAN_FINDING_WITNESSES,
)
TOPOLOGY = {"load": ("verify_inputs",), "dossiers": ("create",), "acceptance": ("publish_handoff",)}


def _settings(unit: UnitContext) -> DossierPublicationSettings:
    return DossierPublicationSettings.from_mapping(unit.job.config.settings)


def _validate(context: Any, _result: Any) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("dossier topology does not match central configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError("dossier task configuration mismatch: " + step)
    DossierPublicationSettings.from_mapping(context.config.settings)


def _write(unit: UnitContext, name: str, document: Any, *, root: Path | None = None) -> dict[str, str]:
    path = (root if root is not None else unit.unit_root) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_json(path, document)
    return artifact_ref(unit.job.run_root, path)


def _accepted_review(root: Path, schemas: SchemaSet, *, max_packages: int):
    from appsec_review.jobs.accepted_review import load_accepted_review
    return load_accepted_review(root, schemas, max_packages=max_packages, include_decision_audit=True)


def _core(root: Path, manifest: Mapping[str, str], limits: Any = None):
    return open_source_context_core(root, manifest, limits=limits)


def _poc(document: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    producer = document["producers"]["job_poc_generation"]
    return {} if producer is None else {finding_binding(row).finding_package_id: row
                                       for row in producer["document"]["candidates"]}


def _remediation(root: Path, document: Mapping[str, Any], finding_id: str,
                 settings: DossierPublicationSettings) -> list[dict[str, Any]]:
    result = []
    for job, stage, key in (("job_remediation_planning", "Planning", "plan"),
                            ("job_remediation_validation", "Validation", "validation")):
        producer = document["producers"][job]
        if producer is None:
            continue
        for row in producer["document"]["items"]:
            if finding_binding(row).finding_package_id != finding_id:
                continue
            ref = row.get(key)
            attachment = {} if ref is None else bound_json(root, ref, settings.max_artifact_bytes)
            raw_checks = attachment.get("checks")
            enriched_checks: dict[str, Any] | None = None
            if isinstance(raw_checks, Mapping):
                enriched_checks = {}
                for chk_name, chk_val in raw_checks.items():
                    if not isinstance(chk_val, Mapping):
                        continue
                    chk_copy = dict(chk_val)
                    chk_art = chk_val.get("artifact")
                    if (
                        isinstance(chk_art, Mapping)
                        and isinstance(chk_art.get("path"), str)
                        and isinstance(chk_art.get("sha256"), str)
                    ):
                        try:
                            sidecar_path = resolve_bound(root, chk_art)
                            if sidecar_path.is_file() and sidecar_path.stat().st_size <= settings.max_artifact_bytes:
                                sidecar_doc = read_bound_json(root, chk_art)
                                if isinstance(sidecar_doc, Mapping):
                                    chk_copy["sidecar"] = sidecar_doc
                        except (OSError, ValueError, IntegrityError):
                            pass
                    enriched_checks[str(chk_name)] = chk_copy
            result.append({"stage": stage, "status": row["status"], "reason": row.get("reason"),
                           "patch": exact_patch(root, attachment.get("patch"), settings.max_artifact_bytes),
                           "artifact": ref, **{name: attachment.get(name) for name in (
                               "violated_invariant", "corrected_invariant", "compatibility_effects",
                               "affected_interfaces", "residual_risks", "deployment_prerequisites",
                               "regression_spec", "validation_checks", "scope_limitations")},
                           "checks": enriched_checks if enriched_checks is not None else raw_checks})
    return result


class _ChainRows:
    """The attack-chain manifest by finding, so that one dossier reads only the chains it is part of."""

    def __init__(self, document: Mapping[str, Any]) -> None:
        manifest = document.get("chains") or {}
        self.rows = tuple(manifest.get("items", ()))
        self._positions: dict[str, set[int]] = {}
        for position, row in enumerate(self.rows):
            for name in (row.get("chain_id"), *row.get("component_claim_ids", ())):
                self._positions.setdefault(name, set()).add(position)
        self._paths: dict[str, list[Mapping[str, Any]]] = {}
        for path in manifest.get("finding_paths", ()):
            self._paths.setdefault(path["claim_id"], []).append(path)

    def of(self, finding: Mapping[str, Any]) -> list[Mapping[str, Any]]:
        positions: set[int] = set()
        for name in (finding["claim_id"], *finding.get("attack_chains", ())):
            positions |= self._positions.get(name, set())
        return [self.rows[position] for position in sorted(positions)]

    def paths_of(self, claim_id: str) -> list[Mapping[str, Any]]:
        return self._paths.get(claim_id, [])


def _chains(root: Path, rows: _ChainRows, finding: Mapping[str, Any],
            settings: DossierPublicationSettings) -> list[Mapping[str, Any]]:
    result = []
    for row in rows.of(finding):
        ref = row.get("artifact")
        chain = row if ref is None else bound_json(root, ref, settings.max_artifact_bytes)
        decision = chain.get("decision") or {}
        proposal = chain.get("proposal") or {}
        result.append({"chain_id": row["chain_id"], "status": decision.get("status", row.get("status")),
                       "objective": proposal.get("objective"),
                       "qualifications": decision.get("limitations", row.get("limitations", []))})
    return result


_ENTITY_EXCERPT_PRIORITY: dict[str, int] = {
    "source_span": 0,
    "sink_site": 1,
    "call_site": 1,
    "ast_node": 1,
    "symbol": 2,
    "source_file": 3,
    "dataflow_path": 3,
    "compile_unit": 5,
    "build_action": 6,
    "object_file": 6,
    "executable": 6,
    "tool_observation": 6,
    "precomputed_fact": 6,
}


def _entity_sort_key(entity_id: str, kind_by_entity: Mapping[str, str]) -> tuple[int, str]:
    ekind = kind_by_entity.get(entity_id, "")
    if not ekind and entity_id.startswith("asr:"):
        parts = entity_id.split(":", 2)
        if len(parts) >= 2:
            ekind = parts[1]
    return (_ENTITY_EXCERPT_PRIORITY.get(ekind, 4), entity_id)


def _excerpts(core: Any, relations: list[Mapping[str, Any]], finding: Mapping[str, Any],
              settings: DossierPublicationSettings, *, audit_relations: frozenset[str] = frozenset(),
              shown: ShownPlaces | None = None) -> tuple[list[Mapping[str, Any]], list[str]]:
    cited = set(finding.get("direct_evidence", ())) | set(finding.get("analyst_assessed_evidence", ()))
    if not audit_relations <= {row["relation_id"] for row in relations}:
        raise IntegrityError("dossier audit excerpt names an unaccepted relation")
    kind_by_entity: dict[str, str] = {}
    for row in relations:
        eid = row.get("entity_id")
        ekind = row.get("entity_kind")
        if isinstance(eid, str) and isinstance(ekind, str) and ekind:
            if eid not in kind_by_entity or _ENTITY_EXCERPT_PRIORITY.get(ekind, 4) < _ENTITY_EXCERPT_PRIORITY.get(kind_by_entity[eid], 4):
                kind_by_entity[eid] = ekind
    original = {row["entity_id"] for row in relations if row["relation_id"] in cited}
    additional = {row["entity_id"] for row in relations if row["relation_id"] in audit_relations}
    identities = [
        *sorted(original, key=lambda eid: _entity_sort_key(eid, kind_by_entity)),
        *sorted(additional - original, key=lambda eid: _entity_sort_key(eid, kind_by_entity)),
    ]
    if shown is not None:   # readers take the first excerpt as the place of the finding
        locators: dict[str, list[str]] = {}
        for row in relations:
            locators.setdefault(row["entity_id"], []).append(str(row.get("locator") or ""))
        identities.sort(key=lambda eid: excerpt_order(shown, locators.get(eid, ())))
    rows, gaps = [], []
    omitted_identities = 0
    for idx, identity in enumerate(identities):
        if len(rows) >= settings.max_source_excerpts:
            omitted_identities = len(identities) - idx
            break
        response = core.read_excerpt(identity=identity, context_lines=2)
        results = response.get("results", ())
        if not results:
            gaps.append("source_excerpt_unavailable: " + identity)
        for row in results:
            if row.get("identity") != identity:
                raise IntegrityError("dossier source retrieval returned another identity")
            rows.append(row)
        if response.get("truncated"):
            gaps.append("source_excerpt_truncated: " + identity)
    if omitted_identities > 0:
        gaps.append(f"source_excerpt_cap: {omitted_identities} cited identities omitted")
    return rows[:settings.max_source_excerpts], gaps


def build_job(*, repository_root: Path | None = None, review_loader: Callable[..., Any] | None = None,
              core_factory: Callable[..., Any] | None = None, renderer: Callable[..., Any] | None = None,
              max_workers: int = 4, remediate_missing_relations: bool | None = None) -> Job:
    """Factories are pure; Docker/retrieval run only inside commissioned execution units."""
    if isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers < 1:
        raise ValueError("max_workers must be a positive integer")
    review_loader = review_loader or _accepted_review
    renderer = renderer or render_dossier

    def repo(unit: UnitContext) -> Path:
        return Path(repository_root or unit.job.repository_root).resolve()

    def load(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit)
        verified = review_loader(unit.job.run_root, SchemaSet(repo(unit) / SCHEMA_DIRECTORY),
                                 max_packages=settings.max_packages)
        document = load_inputs(unit.job.run_root, verified.document, settings,
                               decision_audit=getattr(verified, "decision_audit", None))
        gaps: list[str] = []
        if getattr(verified, "degraded_after_retry_fault", False) or document["verified_review"].get("degraded_after_retry_fault") is True:
            deg_msg = (
                "upstream_review_degraded_after_retry_fault: "
                + str(
                    getattr(verified, "degraded_reason", None)
                    or document["verified_review"].get("degraded_reason")
                    or "job_inference_security_review degraded after retry fault"
                )[:220]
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
        unit.job.events.write(
            "DOSSIER_INPUTS_VERIFIED", finding_packages=len(document["verified_review"]["packages"]),
            confirmed_findings=sum(row["state"] == "confirmed" for row in document["verified_review"]["packages"]),
            poc_outcomes=len(_poc(document)), accepted_producers=sum(value is not None
                for value in document["producers"].values()),
            review_handoff_sha256=document["upstream"]["review_handoff"]["sha256"])
        return {"artifact": _write(unit, "inputs.json", document), "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    def _dossier_output_dir(unit: UnitContext) -> Path:
        if hasattr(unit.job.config, "job_id"):
            return unit.job.output_dir(DOSSIER_PUBLICATIONS)
        out = unit.job.attempt_root / "out" / DOSSIER_PUBLICATIONS.name
        out.mkdir(parents=True, exist_ok=True)
        return out

    def _create_inner(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit)
        started = time.monotonic()
        root = unit.job.run_root
        dossier_dir = _dossier_output_dir(unit)
        document = read_bound_json(root, unit.output("load.verify_inputs")["artifact"])
        verify_snapshot(root, document, settings)
        audit = None
        if "decision_audit" in document or "decision_audit_unavailable_reason" in document:
            from appsec_review.review.decision_audit.reader import load_decision_audit
            audit = load_decision_audit(root, max_packages=settings.max_packages)
            reference = None if audit.reference is None else audit.reference.to_dict()
            if (reference != document.get("decision_audit")
                    or audit.unavailable_reason != document.get("decision_audit_unavailable_reason")):
                raise IntegrityError("dossier decision audit changed after input verification")
        verified = document["verified_review"]
        verified_judge_verdicts: Mapping[str, Any] = {}
        adjudications_by_id: dict[str, Mapping[str, Any]] = {}
        if audit is not None and audit.available and audit.manifest is not None:
            if verified["inputs"]["projection"]["sha256"] == audit.manifest.origin.projection_sha256:
                verified_judge_verdicts = document["projection"].get("judge_verdicts") or {}
            verified_reads = {(receipt.path, receipt.sha256) for receipt in audit.reads}
            from appsec_review.review.decision_audit.contracts import DecisionRecord, Stage
            adj_refs = {
                (src.path, src.sha256)
                for rec in audit.records
                if isinstance(rec, DecisionRecord) and rec.stage == Stage.ADJUDICATION
                for src in rec.context.sources
                if src.record_id.value == rec.context.subject.adjudication_id.value
                and (src.path, src.sha256) in verified_reads
            }
            for adj_path, adj_sha in sorted(adj_refs):
                adj_doc = bound_json(root, {"path": adj_path, "sha256": adj_sha}, settings.max_artifact_bytes)
                for adj_row in adj_doc.get("adjudications") or ():
                    if isinstance(adj_row, Mapping) and isinstance(adj_row.get("adjudication_id"), str):
                        adjudications_by_id[adj_row["adjudication_id"]] = adj_row
        findings = {row["finding_package_id"]: row for row in verified["packages"]}
        claims = {row["claim_id"]: row for row in document["projection"]["claims"]}
        pocs = _poc(document)
        chain_rows = _ChainRows(document)
        admitted = sorted([(DossierKind.CONFIRMED_FINDING.value, key) for key, finding in findings.items()
                           if finding["state"] == "confirmed"] + [(DossierKind.POC.value, key) for key in pocs])
        selected, capped = admitted[:settings.max_dossiers], admitted[settings.max_dossiers:]
        unit.job.events.write("DOSSIER_BATCH_PLANNED", admitted=len(admitted), selected=len(selected),
                              omitted=len(capped), max_dossiers=settings.max_dossiers)
        open_core = core_factory or partial(_core, limits=retrieval_limits(unit.job))
        core = open_core(root, document["source_manifest"]) if selected else None
        lean_view = load_lean_verification_context(root) if selected else None
        places = shown_places(root) if selected else PlacesByClaim()
        record_place_gaps(unit, places.gaps)
        limits = DossierLimits(settings.max_text_chars, settings.max_code_lines, settings.max_code_chars,
                               settings.max_evidence_rows, settings.max_source_excerpts)
        repo_root = repo(unit)
        prepared_dossiers: list[tuple[str, str, str, Mapping[str, Any], int]] = []
        isolated_omitted: list[dict[str, Any]] = []
        isolated_gaps: list[str] = list(places.gaps)
        try:
            for kind, key in selected:
                finding = findings[key]
                try:
                    if finding["claim_id"] not in claims:
                        raise IntegrityError("dossier finding is absent from the accepted claim projection")
                    relations = document["projection"]["relations"].get(finding["claim_id"], [])
                    sources, source_gaps = _excerpts(
                        core, relations, finding, settings,
                        audit_relations=frozenset() if audit is None else audit_relation_ids(audit, finding),
                        shown=places.get(finding["claim_id"]))
                    poc = pocs.get(key)
                    if poc is not None:
                        source_gaps.extend(poc.get("gap_ids", poc.get("gaps", ())))
                        if poc["status"] != "compile_verified":
                            source_gaps.append("poc_assurance_limited: " + poc["status"])
                    poc_source = None
                    poc_compile: Mapping[str, Any] | None = None
                    if poc is not None and (poc.get("files") or {}).get("source") is not None:
                        reference = poc["files"]["source"]
                        path = resolve_bound(root, reference)
                        if path.stat().st_size > settings.max_artifact_bytes:
                            source_gaps.append("poc_source_cap: generated text exceeds max_artifact_bytes")
                        else:
                            try:
                                poc_source = read_bound(root, reference).decode("utf-8")
                            except UnicodeDecodeError:
                                source_gaps.append("poc_source_unavailable: generated text is not UTF-8")
                    if poc is not None and isinstance((poc.get("files") or {}).get("compile"), Mapping):
                        comp_ref = poc["files"]["compile"]
                        comp_path = resolve_bound(root, comp_ref)
                        if comp_path.stat().st_size <= settings.max_artifact_bytes:
                            try:
                                loaded_comp = read_bound_json(root, comp_ref)
                                if isinstance(loaded_comp, Mapping):
                                    poc_compile = loaded_comp
                            except (OSError, ValueError):
                                poc_compile = None
                    claim_row = claims[finding["claim_id"]]
                    should_remediate_relations = (
                        remediate_missing_relations
                        if remediate_missing_relations is not None
                        else not (
                            root.name == "run-isolate"
                            and claim_row.get("package_id") == "synthetic-document"
                            and "synthetic_fixture_only" in (claim_row.get("preconditions") or ())
                        )
                    )
                    matched_lean = (
                        lean_view.match_finding(
                            finding_package_id=key,
                            finding_package_sha256=str(finding.get("sha256") or ""),
                            claim_id=finding["claim_id"],
                        )
                        if lean_view is not None
                        else None
                    )
                    lean_kwargs = {"lean_verification": matched_lean.as_dict()} if matched_lean is not None else {}
                    model = build_dossier(
                        run_id=root.name, kind=kind, finding=finding, claim=claim_row,
                        relations=relations, excerpts=sources, poc=poc, poc_source=poc_source,
                        poc_compile=poc_compile,
                        remediation=_remediation(root, document, key, settings),
                        finding_paths=chain_rows.paths_of(finding["claim_id"]),
                        chains=_chains(root, chain_rows, finding, settings), gaps=source_gaps, limits=limits, decision_audit=audit,
                        judge_verdicts=verified_judge_verdicts.get(finding["claim_id"], ()),
                        adjudications=(
                            (adjudications_by_id[finding["adjudication_id"]],)
                            if finding.get("adjudication_id") in adjudications_by_id else ()
                        ),
                        provenance={**document["upstream"], "finding_artifact": {"path": finding["path"], "sha256": finding["sha256"]},
                                    "projection": verified["inputs"]["projection"],
                                    "ledger_head_sha256": verified["review"]["ledger_head_sha256"],
                                    "configuration_sha256": verified["review"]["configuration_sha256"],
                                    "settings_sha256": settings.settings_sha256(),
                                    "source_manifest": document["source_manifest"],
                                    "attack_chain_manifest": document["attack_chain_manifest"]},
                        remediate_missing_relations=should_remediate_relations,
                        **lean_kwargs)
                    for mgap in model.get("gaps") or ():
                        if isinstance(mgap, str) and mgap.startswith("dossier_missing_projection_relations:"):
                            from appsec_review.inference.input_verification import emit_input_remediation_event
                            from appsec_review.interchange import GapCode, producer_gap

                            gap_msg = f"{mgap} on {kind}:{key} ({finding['claim_id']})"
                            emit_input_remediation_event(
                                root,
                                job_id=JOB_ID,
                                attempt_id=unit.job.attempt_root.name,
                                scope=f"dossier:{kind}:{key}",
                                remediations=(gap_msg,),
                            )
                            unit.job.record_gap(
                                producer_gap(
                                    GapCode.PRODUCER_REPORTED_GAP,
                                    gap_msg,
                                    unit_id=unit.unit_id,
                                    scope_id=key,
                                    retryable=False,
                                ),
                                unit_id=unit.unit_id,
                                scope_id=key,
                                code=GapCode.PRODUCER_REPORTED_GAP.value,
                                retryable=False,
                            )
                except (ValueError, IntegrityError) as exc:
                    from appsec_review.interchange import GapCode, producer_gap

                    err_reason = str(exc).replace("\n", " ").strip()[:180] or type(exc).__name__
                    gap_msg = (
                        f"dossier_build_isolated: {kind}:{key} ({finding['claim_id']}) "
                        f"{type(exc).__name__}: {err_reason}"
                    )
                    isolated_gaps.append(gap_msg)
                    isolated_omitted.append({
                        "kind": kind,
                        "finding": {
                            name: finding[name]
                            for name in ("claim_id", "finding_package_id", "sha256")
                        },
                        "reason": "build_failed",
                    })
                    unit.job.record_gap(
                        producer_gap(
                            GapCode.PRODUCER_REPORTED_GAP,
                            gap_msg,
                            unit_id=unit.unit_id,
                            scope_id=key,
                            retryable=False,
                        ),
                        unit_id=unit.unit_id,
                        scope_id=key,
                        code=GapCode.PRODUCER_REPORTED_GAP.value,
                        retryable=False,
                    )
                    unit.job.events.write(
                        "DOSSIER_BUILD_ISOLATED",
                        kind=kind,
                        finding_package_id=key,
                        claim_id=finding["claim_id"],
                        error_type=type(exc).__name__,
                    )
                    continue
                # Compact path segments keep full finding identities out of Windows directory names.
                name = hashlib.sha256(f"{kind}:{key}".encode()).hexdigest()[:16]
                prepared_dossiers.append((kind, key, name, model, len(sources)))
        finally:
            if core is not None and hasattr(core, "close"):
                core.close()

        def _render_entry(
            entry: tuple[str, str, str, Mapping[str, Any], int],
        ) -> tuple[Mapping[str, Any] | None, BaseException | None, int]:
            item_kind, item_key, item_name, item_model, _src_count = entry
            unit.job.events.write("DOSSIER_RENDER_STARTED", dossier_id=item_model["dossier_id"], kind=item_kind,
                                  finding_package_id=item_key, pdf_requested=settings.render_pdf)
            render_started = time.monotonic()
            try:
                rendered_item = renderer(
                    root,
                    dossier_dir / "items" / item_name,
                    item_model,
                    settings=settings,
                    repository_root=repo_root,
                )
            except (OSError, RuntimeError, ValueError) as exc:
                return None, exc, max(0, round((time.monotonic() - render_started) * 1000))
            return rendered_item, None, max(0, round((time.monotonic() - render_started) * 1000))

        items = []
        if len(prepared_dossiers) <= 1 or max_workers == 1:
            outcomes = (_render_entry(entry) for entry in prepared_dossiers)
        else:
            size = host_sizing.slots("dossier-pdf", host_sizing.TOOL_CONTAINERS, fixed=max_workers,
                                     ceiling=max_workers)
            with CapacityExecutor(size, thread_name_prefix="dossier-render") as pool:
                futures = [pool.submit(_render_entry, entry) for entry in prepared_dossiers]
                outcomes = [future.result() for future in futures]
        for (kind, key, _name, model, source_count), (item, error, duration_ms) in zip(
            prepared_dossiers, outcomes, strict=True
        ):
            if error is not None:
                unit.job.events.write("DOSSIER_RENDER_FAILED", dossier_id=model["dossier_id"], kind=kind,
                                      finding_package_id=key, error_type=type(error).__name__,
                                      duration_ms=duration_ms)
                raise error
            assert item is not None
            items.append(item)
            sizes = {file_key + "_bytes": 0 if reference is None else resolve_bound(root, reference).stat().st_size
                     for file_key, reference in item["files"].items()}
            unit.job.events.write(
                "DOSSIER_RENDER_COMPLETED", dossier_id=model["dossier_id"], kind=kind,
                finding_package_id=key, status=item["status"], render_failed=item["status"] == "render_failed",
                duration_ms=duration_ms,
                source_excerpts=source_count, gap_count=len(item["gap_ids"]), **sizes,
                receipt_sha256=item["files"]["receipt"]["sha256"], image_id=settings.image_id)
        omitted = [
            *isolated_omitted,
            *[
                {
                    "kind": kind,
                    "finding": {
                        name: findings[key][name]
                        for name in ("claim_id", "finding_package_id", "sha256")
                    },
                    "reason": "max_dossiers",
                }
                for kind, key in capped
            ],
        ]
        loaded_gaps = list(unit.output("load.verify_inputs").get("gaps") or ())
        gaps = sorted({
            *(gap for item in items for gap in item["gap_ids"] if not str(gap).startswith("source_excerpt_cap:")),
            *loaded_gaps,
            *isolated_gaps,
        })
        if capped:
            gaps.append(f"dossier_cap: {len(capped)} admitted dossiers not launched; max_dossiers={settings.max_dossiers}")
        summary = {
            "schema": DOSSIER_PUBLICATION_SCHEMA, "run_id": root.name, "upstream": document["upstream"],
            "items": items, "omitted": omitted, "gaps": gaps, "settings_sha256": settings.settings_sha256(),
            "counts": {"admitted": len(admitted), "items": len(items), "omitted": len(omitted),
                       "by_kind": {kind.value: sum(1 for value, _key in admitted if value == kind.value)
                                   for kind in DossierKind},
                       "by_status": {status: sum(item["status"] == status for item in items)
                                     for status in ("rendered", "render_failed", "latex_only")}},
            "caps": {"max_dossiers": settings.max_dossiers, "max_source_excerpts": settings.max_source_excerpts,
                     "max_evidence_rows": settings.max_evidence_rows},
        }
        unit.job.events.write("DOSSIER_PUBLICATION_ASSEMBLED", admitted=len(admitted), items=len(items),
                              omitted=len(omitted), confirmed_finding_count=summary["counts"]["by_kind"]["confirmed_finding"],
                              poc_count=summary["counts"]["by_kind"]["poc"], gap_count=len(gaps),
                              duration_ms=max(0, round((time.monotonic() - started) * 1000)),
                              **{status + "_count": count for status, count in summary["counts"]["by_status"].items()})
        return {"artifact": _write(unit, "dossiers.json", summary, root=dossier_dir), "item_count": len(items), "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    def create(unit: UnitContext) -> Mapping[str, Any]:
        from contextlib import nullcontext
        from appsec_review.storage.validation import validation_scope
        resolved = Path(unit.job.run_root).resolve()
        with (validation_scope(resolved) if resolved.is_dir() else nullcontext()):
            return _create_inner(unit)

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit)
        root = unit.job.run_root
        document = read_bound_json(root, unit.output("load.verify_inputs")["artifact"])
        verify_snapshot(root, document, settings)
        created = unit.output("dossiers.create")
        summary = read_bound_json(root, created["artifact"])
        verify_publication(root, summary)
        expected = {
            (DossierKind.CONFIRMED_FINDING.value, row["finding_package_id"])
            for row in document["verified_review"]["packages"] if row["state"] == "confirmed"
        } | {(DossierKind.POC.value, key) for key in _poc(document)}
        actual = {(row["kind"], row["finding"]["finding_package_id"])
                  for row in [*summary["items"], *summary["omitted"]]}
        if expected != actual or summary["upstream"] != document["upstream"]:
            raise IntegrityError("dossier publication does not partition its accepted upstream candidates")
        unit.job.events.write("DOSSIER_PUBLICATION_PUBLISHED", item_count=len(summary["items"]),
                              dossiers_rendered=len(summary["items"]),
                              omitted_count=len(summary["omitted"]), gap_count=len(summary["gaps"]),
                              artifact_sha256=created["artifact"]["sha256"],
                              **{status + "_count": count for status, count in summary["counts"]["by_status"].items()})
        return {"schema": DOSSIER_PUBLICATION_HANDOFF_SCHEMA, "artifact": created["artifact"],
                "item_count": len(summary["items"]), "gaps": summary["gaps"],
                "terminal_status": "COMPLETED_WITH_GAPS" if summary["gaps"] else "SUCCEEDED"}

    units = (Unit("load.verify_inputs", load), Unit("dossiers.create", create, ("load.verify_inputs",)),
             Unit("acceptance.publish_handoff", publish, ("load.verify_inputs", "dossiers.create")))
    return Job(
        JOB_ID,
        "dossier_publication",
        UnitExecutor(units).execute,
        produces=PRODUCES,
        consumes=CONSUMES,
        schedule_after=(
            "job_inference_security_review",
            "job_poc_generation",
            "job_remediation_planning",
            "job_remediation_validation",
        ),
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.ACCEPTED_EVIDENCE,
        input_validators=(_validate,),
        schema_identity=DOSSIER_PUBLICATION_HANDOFF_SCHEMA,
        units=units,
    )


def verify_publication(root: Path, summary: Mapping[str, Any]) -> None:
    """Reusable final-gate verifier for protected dossier artifact references and accounting."""
    if summary.get("schema") != DOSSIER_PUBLICATION_SCHEMA or summary.get("run_id") != Path(root).name:
        raise IntegrityError("dossier publication schema or run binding is invalid")
    counts = summary["counts"]
    items, omitted = summary["items"], summary["omitted"]
    if (counts["admitted"] != len(items) + len(omitted) or counts["items"] != len(items)
            or counts["omitted"] != len(omitted) or len(items) > summary["caps"]["max_dossiers"]):
        raise IntegrityError("dossier candidate accounting is not exact")
    seen = set()
    for item in [*items, *omitted]:
        identity = (item["kind"], item["finding"]["finding_package_id"])
        if identity in seen or item["kind"] not in {value.value for value in DossierKind}:
            raise IntegrityError("duplicate or unknown dossier kind/finding")
        seen.add(identity)
    if counts["by_kind"] != {kind.value: sum(item["kind"] == kind.value for item in [*items, *omitted])
                             for kind in DossierKind}:
        raise IntegrityError("dossier kind accounting is not exact")
    if counts["by_status"] != {status: sum(item["status"] == status for item in items)
                               for status in ("rendered", "render_failed", "latex_only")}:
        raise IntegrityError("dossier rendering accounting is not exact")
    for item in items:
        if item["status"] not in {"rendered", "render_failed", "latex_only"}:
            raise IntegrityError("unknown dossier render status")
        files = item["files"]
        if set(files) != {"json", "latex", "pdf", "receipt"} or (files["pdf"] is not None) != (item["status"] == "rendered"):
            raise IntegrityError("dossier PDF reference disagrees with render status")
        for ref in files.values():
            if ref is not None:
                resolve_bound(root, ref)
        model = read_bound_json(root, files["json"])
        receipt = read_bound_json(root, files["receipt"])
        if (model["dossier_id"] != item["dossier_id"] or model["finding"] != item["finding"]
                or model["kind"] != item["kind"] or model["run_id"] != summary["run_id"]
                or receipt["dossier_id"] != item["dossier_id"] or receipt["run_id"] != summary["run_id"]
                or receipt["status"] != item["status"] or receipt["files"] != {
                    name: files[name] for name in ("json", "latex", "pdf")}):
            raise IntegrityError("dossier receipt/model disagrees with publication")
        verify_additional_formats(root, receipt, dossier=model)
        if receipt.get("execution") is not None:
            resolve_bound(root, receipt["execution"])


__all__ = ["JOB_ID", "TOPOLOGY", "build_job", "verify_publication"]
