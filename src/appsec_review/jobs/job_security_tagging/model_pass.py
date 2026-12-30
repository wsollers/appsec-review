"""The optional collation model pass (T-5008 stage 4): one bounded, recorded call per first-party component.

Design: ``docs/architecture/collation-pass.md`` section 6. The deterministic facets never depend on this
pass. When ``settings.collation.model_pass.enabled`` is true, the pass sends each component's
deterministic facets (as tag ids and assignment ids), its first-party file list and a bounded set of
source excerpts (labelled ``path:line``) to the configured model through ``appsec_review.inference``
(the recording layer records and replays the call like every other model call), and accepts only a
proposal that validates against the closed ``unit-purpose-proposal/1`` contract: every ``role`` and
``asset`` value in the vocabulary, every claim citing a supplied line or a deterministic assignment id,
a purpose paragraph within its bound. An accepted claim becomes a ``reported`` assignment with the
cited line (hash-verified span) or the cited assignment as evidence. A rejected proposal records a
named gap. Permitted transport exceptions become gaps only outside active fail-stop admission. A failure
of the machine or our own code fails the step.
An enabled pass remains subject to global provider-failure, cancellation and integrity stops:
deterministic artifacts survive, but do not authorize continued publication. ReviewStopped is
never swallowed. Nothing here is evidence of a weakness; tags remain routing data.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import asdict, replace
import hashlib
from pathlib import Path
from typing import Any, Callable

from appsec_review.config.collation import CollationSettings
from appsec_review.graph.declared_definitions import source_lines
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.retrieval import EntityKind
from appsec_review.review.dispositions import FIRST_PARTY
from appsec_review.storage import canonical_json

from .collation import _line_location
from .producers import AcceptedIndexes, Row, Scope, _evidence
from .taxonomy import Vocabulary, assignment, merge_assignments

PROPOSAL_SCHEMA = "appsec-review/unit-purpose-proposal/1"
PURPOSES_SCHEMA = "appsec-review/unit-purposes/1"
WORKER_ID = "unit_purpose"
PRODUCER = "collation-model-pass"
PURPOSE_MAX_CHARS = 1200
MAX_CLAIMS_PER_COMPONENT = 64
MIN_CITATIONS_PER_CLAIM = 1
MAX_CITATIONS_PER_CLAIM = 16
EXCERPT_LINE_CHARS = 200
HEAD_LINES = 20
_PROPOSAL_KEYS = frozenset({"schema", "component_id", "role", "asset", "purpose", "claims", "unknown"})
_UNKNOWN = frozenset({"role", "asset", "purpose"})


def _failures() -> tuple[type[BaseException], ...]:
    # Imported lazily: guidance.compose imports this job's crosswalk, so a module-level import would cycle.
    from appsec_review.guidance.fragments import GuidanceError
    from appsec_review.inference.errors import (
        CopilotRoutingError, ExecutionContractError, ModelOutputError, ModelTimeout, ProviderError,
    )
    return (ModelOutputError, CopilotRoutingError, ProviderError, ModelTimeout, ExecutionContractError, TimeoutError,
            ValueError, GuidanceError, OSError)


class ProposalRejected(ValueError):
    """The model's proposal violates the closed contract; the deterministic tags stand."""


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _source_rows(indexes: AcceptedIndexes, limit: int) -> dict[str, tuple[Row, Mapping[str, Any]]]:
    rows: dict[str, tuple[Row, Mapping[str, Any]]] = {}
    for identity in indexes.shards("source"):
        found, _truncated = indexes.rows(identity, (EntityKind.SOURCE_FILE.value,), limit)
        for row in found:
            if row.location is not None:
                rows.setdefault(str(row.location["path"]), (row, identity))
    return rows


def _excerpts(paths: Iterable[str], cited: Mapping[str, set[int]], sources: Mapping[str, tuple[Row, Mapping[str, Any]]],
              indexes: AcceptedIndexes, settings: CollationSettings, gaps: list[str], component_id: str
              ) -> tuple[list[dict[str, Any]], dict[str, list[tuple[int, int, int, str]]]]:
    """Bounded ``path:line`` excerpts: the lines the deterministic facets cite, then each file's head."""
    budget = settings.model_pass.max_excerpt_lines
    excerpts: list[dict[str, Any]] = []
    lines_by_path: dict[str, list[tuple[int, int, int, str]]] = {}
    for path in sorted(paths):
        source = sources.get(path)
        if source is None:
            continue
        row, _identity = source
        try:
            data = indexes.source_bytes(row.location)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            raise_machine_fault(exc)
            gaps.append(f"collation:model_pass_source_unread:{component_id}:{path}: {exc}")
            continue
        if len(data) > settings.max_source_bytes_per_file:
            gaps.append(f"collation:model_pass_source_unread:{component_id}:{path}: exceeds max_source_bytes_per_file")
            continue
        try:
            lines = source_lines(data)
        except UnicodeError:
            gaps.append(f"collation:model_pass_source_unread:{component_id}:{path}: source is not decodable text")
            continue
        lines_by_path[path] = lines
        wanted = sorted({*cited.get(path, set()), *range(1, min(HEAD_LINES, len(lines)) + 1)})
        for number in wanted:
            if len(excerpts) >= budget:
                gaps.append(f"collation:model_pass_excerpt_bound:{component_id}: max_excerpt_lines {budget} reached")
                return excerpts, lines_by_path
            if 1 <= number <= len(lines):
                excerpts.append({"path": path, "line": number, "text": lines[number - 1][3][:EXCERPT_LINE_CHARS]})
    return excerpts, lines_by_path


def _validate(proposal: Any, *, component_id: str, vocabulary: Vocabulary, excerpt_keys: set[tuple[str, int]],
              assignment_ids: set[str],
              max_claims_per_component: int = MAX_CLAIMS_PER_COMPONENT,
              min_citations_per_claim: int = MIN_CITATIONS_PER_CLAIM,
              max_citations_per_claim: int = MAX_CITATIONS_PER_CLAIM,
              max_claim_chars: int = PURPOSE_MAX_CHARS) -> dict[str, Any]:
    if not isinstance(proposal, Mapping) or set(proposal) != _PROPOSAL_KEYS:
        raise ProposalRejected("proposal keys are not the closed unit-purpose-proposal/1 set")
    if proposal["schema"] != PROPOSAL_SCHEMA or proposal["component_id"] != component_id:
        raise ProposalRejected("proposal schema or component identity does not match the request")
    values: dict[str, list[str]] = {}
    for facet, bound in (("role", 11), ("asset", 5)):
        items = proposal[facet]
        if not isinstance(items, list) or len(items) > bound or any(not isinstance(item, str) for item in items):
            raise ProposalRejected(f"{facet} must be a bounded list of vocabulary values")
        terms = vocabulary.namespaces[facet].terms
        unknown = sorted(set(items) - terms)
        if unknown:
            raise ProposalRejected(f"{facet} values outside the vocabulary: {unknown}")
        values[facet] = sorted(set(items))
    purpose = proposal["purpose"]
    if not isinstance(purpose, str) or len(purpose) > max_claim_chars or purpose != purpose.strip():
        raise ProposalRejected(f"purpose must be a trimmed string of at most {max_claim_chars} characters")
    unknown_facets = proposal["unknown"]
    if (not isinstance(unknown_facets, list)
            or any(not isinstance(item, str) for item in unknown_facets)
            or not set(unknown_facets) <= _UNKNOWN):
        raise ProposalRejected("unknown must name only role, asset or purpose")
    claims = proposal["claims"]
    if not isinstance(claims, list) or len(claims) > max_claims_per_component:
        raise ProposalRejected("claims must be a bounded list")
    claimed: dict[str, list[dict[str, Any]]] = {}
    for claim in claims:
        if not isinstance(claim, Mapping) or set(claim) != {"tag", "citations"}:
            raise ProposalRejected("claim keys are not {tag, citations}")
        tag = claim["tag"]
        if not isinstance(tag, str) or tag not in {*values["role"], *values["asset"]}:
            raise ProposalRejected(f"claim names a tag the proposal does not assert: {tag!r}")
        citations = claim["citations"]
        if (not isinstance(citations, list)
                or not (min_citations_per_claim <= len(citations) <= max_citations_per_claim)):
            raise ProposalRejected(f"claim has no bounded citation list: {tag}")
        checked = []
        for citation in citations:
            if not isinstance(citation, Mapping):
                raise ProposalRejected("citation is not an object")
            if set(citation) == {"path", "line"}:
                if (not isinstance(citation["path"], str) or type(citation["line"]) is not int
                        or (citation["path"], citation["line"]) not in excerpt_keys):
                    raise ProposalRejected(f"citation names a line that was not supplied: {citation}")
            elif set(citation) == {"assignment_id"}:
                if (not isinstance(citation["assignment_id"], str)
                        or citation["assignment_id"] not in assignment_ids):
                    raise ProposalRejected("citation names an assignment the request did not carry")
            else:
                raise ProposalRejected("citation is neither a supplied line nor a deterministic assignment")
            checked.append(dict(citation))
        claimed.setdefault(tag, []).extend(checked)
    uncited = sorted(tag for tag in {*values["role"], *values["asset"]} if tag not in claimed)
    if uncited:
        raise ProposalRejected(f"asserted values without a claim: {uncited}")
    return {"role": values["role"], "asset": values["asset"], "purpose": purpose, "claims": claimed,
            "unknown": sorted(set(unknown_facets))}


def run_model_pass(*, repository_root: Path, run_root: Path, indexes: AcceptedIndexes, scope: Scope,
                   vocabulary: Vocabulary, rules_sha256: str, settings: CollationSettings,
                   collation: Mapping[str, Any], facet_records: Iterable[Mapping[str, Any]],
                   infer: Callable[..., Any] | None, limit: int, unit_id: str,
                   response_remediation_attempts: int | None = None
                   ) -> tuple[list[dict[str, Any]], list[str], dict[str, Any]]:
    """``(records, gaps, document)`` over collated components; global stops always propagate."""
    model_pass = settings.model_pass
    document: dict[str, Any] = {"schema": PURPOSES_SCHEMA, "target_snapshot": scope.target_snapshot,
                                "mode": "enabled" if model_pass.enabled else "disabled",
                                "worker": WORKER_ID, "components": []}
    if not model_pass.enabled:
        return [], [], document
    gaps: list[str] = []
    if infer is None:
        gaps.append("collation:model_pass_unavailable: no inference transport is wired; the deterministic facets stand")
        return [], gaps, document
    from appsec_review.guidance.compose import pin_bundle, render_prompt
    from appsec_review.guidance.fragments import GuidanceError
    from appsec_review.guidance.workers import worker_bundle
    from appsec_review.inference import ModelRequest
    from appsec_review.inference.errors import CopilotRoutingError, ModelOutputError, is_system_fault
    from appsec_review.inference.refusal_fallback import (
        RefusalFallback, refusal_fallback_of, resolve_refusal_fallback_models, with_refusals,
    )
    from appsec_review.inference.response_remediation import (
        _bound_previous_response,
        emit_remediation_exhausted,
        emit_remediation_started,
        emit_remediation_succeeded,
        extract_output_fault_diagnostics,
        is_remediable_output_failure,
        resolve_response_remediation_attempts,
    )
    from appsec_review.runtime import execution_safety as safety
    failures = _failures()
    fallback_models = resolve_refusal_fallback_models(run_root=run_root)
    model = dict(model_pass.model or {})
    eff_remediation = resolve_response_remediation_attempts(
        response_remediation_attempts, settings=model, run_root=run_root
    )
    document["model"] = {key: model.get(key) for key in ("provider", "model", "reasoning")}
    try:
        bundle = worker_bundle(repository_root, WORKER_ID, model=model)
    except GuidanceError as exc:
        gaps.append(f"collation:model_pass_unavailable: guidance assembly failed: {exc}")
        return [], gaps, document
    guidance_sha256 = pin_bundle(run_root, bundle)["bundle_sha256"]
    prompt = render_prompt(bundle)
    document["guidance_bundle_sha256"] = guidance_sha256
    facet_records = list(facet_records)
    sources = _source_rows(indexes, limit)
    records: list[dict[str, Any]] = []
    components = sorted(collation.get("components", ()), key=lambda item: str(item["component_id"]))
    eligible = []
    for item in components:
        cid = str(item["component_id"])
        subject = scope.component_subject(cid)
        paths = sorted({file["path"] for file in collation.get("files", ())
                        if cid in file.get("component_ids", ())
                        and settings.source_dispositions.classify(file["path"]) == FIRST_PARTY
                        and cid in scope.ownership(file["path"]).component_ids
                        and file["path"] in sources
                        and sources[file["path"]][0].location.get("target_snapshot") == scope.target_snapshot})
        if subject is None or not paths:
            document["components"].append({"component_id": cid, "status": "skipped",
                                           "reason": "no first-party file"})
            continue
        eligible.append((cid, subject, paths))
    for cid, _, _ in eligible[model_pass.max_components:]:
        gaps.append(f"collation:model_pass_bound:{cid}: max_components {model_pass.max_components} reached")
    for cid, subject, paths in eligible[:model_pass.max_components]:
        own = [record for record in facet_records
               if record["subject"].get("project_id") == scope.project["logical_id"]
               and (record["subject"].get("component_id") == cid
                    or (record["subject"].get("component_id") is None
                        and record["subject"].get("path") in paths))]
        assignment_ids = {record["assignment_id"] for record in own}
        cited: dict[str, set[int]] = {}
        for record in own:
            for evidence in record.get("evidence", ()):
                span = evidence.get("span") if isinstance(evidence, Mapping) else None
                if isinstance(span, Mapping) and isinstance(evidence.get("path"), str):
                    cited.setdefault(evidence["path"], set()).add(int(span["start_line"]))
        excerpts, lines_by_path = _excerpts(paths, cited, sources, indexes, settings, gaps, cid)
        summary = {
            "component_id": cid, "files": sorted(paths),
            "deterministic_facets": sorted({(record["tag"], record["assignment_id"]) for record in own}),
            "allowed_values": {"role": sorted(vocabulary.namespaces["role"].terms),
                               "asset": sorted(vocabulary.namespaces["asset"].terms)},
            "excerpts": excerpts, "purpose_max_chars": model_pass.max_claim_chars,
            "cited_line": "every claim cites a supplied path:line or a deterministic assignment_id",
            "guidance_bundle_sha256": guidance_sha256,
            "capability_limits": {
                "max_claims": model_pass.max_claims_per_component,
                "min_citations_per_claim": model_pass.min_citations_per_claim,
                "max_citations_per_claim": model_pass.max_citations_per_claim,
                "max_claim_chars": model_pass.max_claim_chars,
            },
        }
        summary["deterministic_facets"] = [{"tag": tag, "assignment_id": aid} for tag, aid in summary["deterministic_facets"]]
        base_request = ModelRequest(
            schema=PROPOSAL_SCHEMA, persona="", role=bundle["role_id"], guidance=prompt, summary=summary,
            allowed_scanners=(), allowed_build_systems=(), allowed_components=(cid,),
            allowed_paths=tuple(sorted(paths)), allowed_build_units=(), provider=model["provider"],
            model=model["model"], reasoning=model["reasoning"], max_input_tokens=model["max_input_tokens"],
            max_output_tokens=model["max_output_tokens"])
        request_id = _digest({"request": asdict(base_request), "unit": unit_id})
        entry: dict[str, Any] = {"component_id": cid, "request_id": request_id, "excerpt_lines": len(excerpts),
                                 "guidance_bundle_sha256": guidance_sha256}
        excerpt_key_set = {(row["path"], row["line"]) for row in excerpts}
        byte_cap = int(model["max_input_tokens"]) * 4

        def _fit_tagging_req(req: ModelRequest) -> ModelRequest:
            if req.prior_response is None or len(canonical_json(asdict(req))) <= byte_cap:
                return req
            without_prev = replace(req, prior_response=None)
            if len(canonical_json(asdict(without_prev))) > byte_cap:
                return without_prev
            raw_prev = req.prior_response
            low, high = 64, len(raw_prev)
            best = without_prev
            while low <= high:
                mid = (low + high) // 2
                cand = replace(req, prior_response=_bound_previous_response(raw_prev, max_chars=mid))
                if len(canonical_json(asdict(cand))) <= byte_cap:
                    best = cand
                    low = mid + 1
                else:
                    high = mid - 1
            return best

        asked = base_request

        def _ask(req: ModelRequest) -> Any:
            nonlocal asked
            asked = req
            return infer(req, timeout_seconds=int(model["timeout_seconds"]))

        refusals = RefusalFallback(fallback_models)
        try:
            current_req = base_request
            rem_used = 0
            last_fault_cause: str | None = None
            while True:
                raw_out: str | None = None
                parsed_prop: Any = None
                try:
                    result = refusals.call(_ask, current_req, retry=rem_used > 0)
                    raw_out = result.raw_response
                    parsed_prop = result.proposal
                    accepted = _validate(
                        result.proposal, component_id=cid, vocabulary=vocabulary,
                        excerpt_keys=excerpt_key_set,
                        assignment_ids=assignment_ids,
                        max_claims_per_component=model_pass.max_claims_per_component,
                        min_citations_per_claim=model_pass.min_citations_per_claim,
                        max_citations_per_claim=model_pass.max_citations_per_claim,
                        max_claim_chars=model_pass.max_claim_chars,
                    )
                    if rem_used > 0:
                        emit_remediation_succeeded(
                            attempt=rem_used,
                            max_attempts=eff_remediation,
                            fault_cause_resolved=last_fault_cause or "schema_validation_error",
                            schema=PROPOSAL_SCHEMA,
                            role=bundle["role_id"],
                            cell_id=cid,
                            provider=str(model["provider"]),
                            model=asked.model,
                            run_root=run_root,
                            job_id="job_security_tagging",
                        )
                    break
                except (ProposalRejected, ModelOutputError) as exc:
                    remediable = (
                        isinstance(exc, ProposalRejected)
                        or (is_remediable_output_failure(exc) and "byte bound" not in str(exc))
                    )
                    if not remediable:
                        raise
                    diag = extract_output_fault_diagnostics(
                        [str(exc)] if isinstance(exc, ProposalRejected) else exc,
                        raw_output=raw_out,
                        parsed_proposal=parsed_prop,
                        expected_schema=PROPOSAL_SCHEMA,
                    )
                    if not safety.active() and rem_used < eff_remediation:
                        rem_used += 1
                        last_fault_cause = diag.fault_cause
                        emit_remediation_started(
                            attempt=rem_used,
                            max_attempts=eff_remediation,
                            fault_cause=diag.fault_cause,
                            error_count=len(diag.fault_reasons),
                            schema=PROPOSAL_SCHEMA,
                            role=bundle["role_id"],
                            cell_id=cid,
                            provider=str(model["provider"]),
                            model=asked.model,
                            run_root=run_root,
                            job_id="job_security_tagging",
                        )
                        current_req = _fit_tagging_req(
                            replace(
                                base_request,
                                repair_errors=diag.fault_reasons,
                                prior_response=diag.previous_response,
                                remediation_attempt=rem_used,
                            )
                        )
                        continue
                    if rem_used > 0:
                        emit_remediation_exhausted(
                            attempts_tried=rem_used,
                            last_fault_cause=last_fault_cause or diag.fault_cause,
                            schema=PROPOSAL_SCHEMA,
                            role=bundle["role_id"],
                            cell_id=cid,
                            provider=str(model["provider"]),
                            model=asked.model,
                            run_root=run_root,
                            job_id="job_security_tagging",
                        )
                    raise
        except ProposalRejected as exc:
            gaps.append(f"collation:model_pass_rejected:{cid}: {exc}")
            entry.update(status="rejected", reason=str(exc))
            document["components"].append(entry)
            continue
        except failures as exc:
            if is_system_fault(exc) and not isinstance(exc, CopilotRoutingError):
                raise
            reason = with_refusals(type(exc).__name__, exc)
            gaps.append(f"collation:model_pass_failed:{cid}: {reason}")
            entry.update(status="failed", reason=reason)
            document["components"].append(entry)
            continue
        entry.update(status="accepted", proposal_sha256=_digest(result.proposal), purpose=accepted["purpose"],
                     role=accepted["role"], asset=accepted["asset"], unknown=accepted["unknown"],
                     served_model=result.served_model, served_provider=result.served_provider)
        answered = refusal_fallback_of(result)
        if answered is not None:
            entry["refusal_fallback"] = answered
        document["components"].append(entry)
        producer = {"name": PRODUCER, "rule_id": PROPOSAL_SCHEMA, "version": rules_sha256,
                    "guidance_bundle_sha256": guidance_sha256, "request_id": request_id}
        for tag, citations in sorted(accepted["claims"].items()):
            evidence = []
            for citation in citations:
                if "assignment_id" in citation:
                    evidence.append({"ref": citation["assignment_id"], "cited_assignment": True})
                    continue
                row, identity = sources[citation["path"]]
                number = int(citation["line"])
                location = _line_location(row.location, lines_by_path[citation["path"]][number - 1],
                                          "collation-model-pass")
                evidence.append({**_evidence(row, identity), "span": {"start_line": number, "end_line": number},
                                 "location": location, "cited_line": True})
            records.append(assignment(vocabulary=vocabulary, tag=tag, basis="reported", subject=subject,
                                      producer=producer, evidence=evidence, confidence="medium"))
    return merge_assignments(records), sorted(set(gaps)), document


__all__ = ["PROPOSAL_SCHEMA", "PURPOSES_SCHEMA", "PURPOSE_MAX_CHARS", "WORKER_ID", "ProposalRejected", "run_model_pass"]
