"""Bounded model assistance for unresolved native repository identities only."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, replace
import hashlib
from pathlib import Path
import subprocess
from typing import Any

from appsec_review.inference import Infer, ModelRequest
from appsec_review.inference.cyber_filter import is_json_embedded_cyber_refusal
from appsec_review.inference.errors import CopilotRoutingError, ExecutionLimit, ModelOutputError, ProviderError, failure_category
from appsec_review.inference.execution import Execution, RetryPolicy
from appsec_review.inference.refusal_fallback import refusal_fallback_of
from appsec_review.storage import canonical_json

from .resolution import allowed_evidence_refs, apply_model_resolution


PROPOSAL_SCHEMA = "appsec-review/native-dependency-resolution-proposal/1"
PERSONA_ID = "dependency_repository_investigator"
ROLE_ID = "native_dependency_resolver"
TASK_ID = "native_repository_resolution"
RUNTIME_SKILL_ID = "native-dependency-resolution"


def _guidance(repository_root: Path, run_root: Path, model: Mapping[str, Any]) -> tuple[str, str]:
    from appsec_review.guidance.workers import publish_worker_guidance
    return publish_worker_guidance(repository_root, run_root, "dependency_repository", model=model)


@dataclass
class ResolutionBudget:
    """One unit's bound on a worker that keeps failing its contract (T-5022).

    ``failure_limit`` is the typed ``inference_failure_limit`` setting: once that many candidate
    sets have ended in a model failure, the remaining unresolved candidates are gaps, not calls.
    An identical candidate set (candidate, evidence allowlist, hosts) is asked once per unit; its
    outcome, including a failure, is reused for every dependency that carries it.
    """

    failure_limit: int
    failures: int = 0
    outcomes: dict[str, tuple[str, Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if type(self.failure_limit) is not int or self.failure_limit < 1:
            raise ValueError("inference_failure_limit must be a positive integer")

    @property
    def exhausted(self) -> bool:
        return self.failures >= self.failure_limit


def _candidate_key(summary: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json({key: summary[key] for key in (
        "candidate", "allowed_evidence_refs", "supported_repository_hosts")})).hexdigest()


def _answered(dependency: Mapping[str, Any], fallback: Mapping[str, Any] | None) -> dict[str, Any]:
    """The dependency, naming the models that refused when another one answered for it."""
    return {**dependency, "resolution_refusal_fallback": dict(fallback)} if fallback else dict(dependency)


def _resolved(dependency: Mapping[str, Any], proposal: Mapping[str, Any],
              fallback: Mapping[str, Any] | None, *, supported_hosts: tuple[str, ...]) -> dict[str, Any]:
    return _answered(apply_model_resolution(dependency, proposal, supported_hosts=supported_hosts), fallback)


def _reuse(dependency: Mapping[str, Any], dependency_id: str, outcome: tuple[str, Any], *,
           supported_hosts: tuple[str, ...]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    kind, value = outcome
    if kind == "proposal":
        proposal, fallback = value
        return _resolved(dependency, proposal, fallback, supported_hosts=supported_hosts), None
    if kind == "none":
        return _answered(dependency, value), None
    if kind == "gap":
        return dict(dependency), {**value, "dependency_id": dependency_id,
                                  "detail": (value["detail"] + " (identical candidate set already asked; "
                                             "not re-asked)")[:4096]}
    return dict(dependency), None


def _fit_resolution_request_budget(request: ModelRequest) -> ModelRequest:
    from appsec_review.inference.response_remediation import _bound_previous_response

    byte_cap = int(request.max_input_tokens) * 4
    if request.prior_response is None or len(canonical_json(asdict(request))) <= byte_cap:
        return request
    without_prev = replace(request, prior_response=None)
    if len(canonical_json(asdict(without_prev))) > byte_cap:
        return without_prev
    raw_prev = request.prior_response
    low, high = 64, len(raw_prev)
    best = without_prev
    while low <= high:
        mid = (low + high) // 2
        cand = replace(request, prior_response=_bound_previous_response(raw_prev, max_chars=mid))
        if len(canonical_json(asdict(cand))) <= byte_cap:
            best = cand
            low = mid + 1
        else:
            high = mid - 1
    return best


def resolve_with_inference(dependency: Mapping[str, Any], *, repository_root: Path, run_root: Path,
                           model: Mapping[str, Any], supported_hosts: tuple[str, ...], infer: Infer | None,
                           max_candidate_bytes: int, budget: ResolutionBudget | None = None,
                           response_remediation_attempts: int | None = None
                           ) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Resolve one native candidate or return a dependency-scoped gap record."""
    dependency_id = str(dependency["dependency_id"])
    if dependency.get("repository") is not None or "native_candidate" not in dependency:
        return dict(dependency), None
    if not bool(model.get("enabled")):
        return dict(dependency), {"dependency_id": dependency_id, "kind": "model_unavailable",
                                  "detail": "native repository inference is disabled"}
    if infer is None:
        return dict(dependency), {"dependency_id": dependency_id, "kind": "model_unavailable",
                                  "detail": "native repository inference transport is unavailable"}
    candidate = dependency["native_candidate"]
    payload = canonical_json(candidate)
    if len(payload) > max_candidate_bytes:
        return dict(dependency), {"dependency_id": dependency_id, "kind": "bounds",
                                  "detail": "native candidate exceeds the inference input byte bound"}
    guidance, guidance_sha = _guidance(repository_root, run_root, model)
    summary = {"candidate": candidate,
               "allowed_evidence_refs": sorted(allowed_evidence_refs(dependency, candidate)),
               "supported_repository_hosts": list(supported_hosts),
               "guidance_bundle_sha256": guidance_sha}
    key = _candidate_key(summary)
    if budget is not None and key in budget.outcomes:
        return _reuse(dependency, dependency_id, budget.outcomes[key], supported_hosts=supported_hosts)
    if budget is not None and budget.exhausted:
        return dict(dependency), {
            "dependency_id": dependency_id, "kind": "model_failure_bound",
            "detail": (f"native repository inference stopped after {budget.failures} candidate sets "
                       f"failed the response contract (inference_failure_limit={budget.failure_limit})")}
    base_request = ModelRequest(
        schema=PROPOSAL_SCHEMA, persona=PERSONA_ID, role=ROLE_ID, guidance=guidance,
        summary=summary, allowed_scanners=(), allowed_build_systems=(), allowed_components=(),
        allowed_paths=(), allowed_build_units=(), provider=str(model["provider"]), model=str(model["model"]),
        reasoning=str(model["reasoning"]), max_input_tokens=int(model["max_input_tokens"]),
        max_output_tokens=int(model["max_output_tokens"]),
    )
    if len(canonical_json(summary)) + len(guidance.encode()) > base_request.max_input_tokens * 4:
        return dict(dependency), {"dependency_id": dependency_id, "kind": "bounds",
                                  "detail": "native inference request exceeds its token-derived byte bound"}
    from appsec_review.inference.response_remediation import (
        emit_remediation_exhausted,
        emit_remediation_started,
        emit_remediation_succeeded,
        extract_output_fault_diagnostics,
        is_remediable_output_failure,
        resolve_response_remediation_attempts,
    )
    from appsec_review.runtime import execution_safety as safety

    retries_cfg = int(model["retries"])
    timeout_sec = int(model["timeout_seconds"])
    explicit_rem = (
        response_remediation_attempts
        if response_remediation_attempts is not None
        else model.get("response_remediation_attempts")
        if "response_remediation_attempts" in model
        else None
    )
    eff_remediation = (
        resolve_response_remediation_attempts(explicit_rem, settings=model, run_root=run_root)
        if explicit_rem is not None or retries_cfg > 0
        else 0
    )
    policy = RetryPolicy(retries_cfg + 1, True, True, True)
    engine = Execution(
        timeout_seconds=max(1, policy.attempts) * timeout_sec,
        max_calls=policy.attempts,
        guidance_sha256=guidance_sha,
    )
    request = base_request
    errors: list[str] = []
    failure_class: str | None = None
    retry_reason = None
    attempt = 1
    rem_used = 0
    last_fault_cause: str | None = None
    while True:
        raw_out: str | None = None
        parsed_prop: Any = None
        validation_reasons: tuple[str, ...] = ()
        try:
            result = engine.call(infer, request, timeout_seconds=timeout_sec,
                                 retry_count=attempt - 1, retry_reason=retry_reason)
            raw_out = result.raw_response
            proposal = result.proposal
            parsed_prop = proposal
            if is_json_embedded_cyber_refusal(proposal):
                raise ProviderError(
                    "Model emitted JSON-embedded cyber policy refusal",
                    retryable=True,
                    code="content_filter_json",
                )
            if (proposal.get("schema") == PROPOSAL_SCHEMA and
                    proposal.get("candidate_id") == candidate.get("candidate_id") and
                    proposal.get("repository") is None and proposal.get("confidence") == 0):
                if rem_used > 0:
                    emit_remediation_succeeded(
                        attempt=rem_used,
                        max_attempts=eff_remediation,
                        fault_cause_resolved=last_fault_cause or "schema_validation_error",
                        schema=PROPOSAL_SCHEMA,
                        role=ROLE_ID,
                        cell_id=dependency_id,
                        provider=base_request.provider,
                        model=(engine.last_request or base_request).model,
                        context=engine.context,
                        run_root=run_root,
                        job_id="job_dependency_intelligence",
                    )
                if budget is not None:
                    budget.outcomes[key] = ("none", refusal_fallback_of(result))
                return _answered(dependency, refusal_fallback_of(result)), None
            try:
                resolved = _resolved(dependency, proposal, refusal_fallback_of(result),
                                     supported_hosts=supported_hosts)
            except ValueError as exc:
                validation_reasons = (str(exc),)
                raise ModelOutputError(str(exc), raw_response=result.raw_response) from exc
            if rem_used > 0:
                emit_remediation_succeeded(
                    attempt=rem_used,
                    max_attempts=eff_remediation,
                    fault_cause_resolved=last_fault_cause or "schema_validation_error",
                    schema=PROPOSAL_SCHEMA,
                    role=ROLE_ID,
                    cell_id=dependency_id,
                    provider=base_request.provider,
                    model=(engine.last_request or base_request).model,
                    context=engine.context,
                    run_root=run_root,
                    job_id="job_dependency_intelligence",
                )
            if budget is not None:
                budget.outcomes[key] = ("proposal", (dict(proposal), refusal_fallback_of(result)))
            return resolved, None
        except (ModelOutputError, CopilotRoutingError, ProviderError, TimeoutError, subprocess.TimeoutExpired, ExecutionLimit) as exc:
            if isinstance(exc, CopilotRoutingError) and exc.__cause__ is not None:
                raise
            failure_class = getattr(exc, "failure_class", None) or failure_category(exc).value
            errors = [f"{failure_class}: {type(exc).__name__}: {exc}"[:2048]]
            safety.retain_failure("dependency.inference", exc, dependency_id=dependency_id,
                                  failure_class=failure_class)
            if (
                isinstance(exc, ModelOutputError)
                and is_remediable_output_failure(exc)
                and "byte bound" not in str(exc)
            ):
                diag = extract_output_fault_diagnostics(
                    validation_reasons if validation_reasons else exc,
                    raw_output=raw_out,
                    parsed_proposal=parsed_prop,
                    expected_schema=PROPOSAL_SCHEMA,
                )
                lead = errors[0][:360]
                repair_reasons = (lead, *[r for r in diag.fault_reasons if r != lead])[:20]
                if not safety.active() and rem_used < eff_remediation:
                    try:
                        engine.deadline.wait(policy.delay(attempt), sleep=engine.sleep)
                    except ExecutionLimit:
                        break
                    if engine.calls >= engine.max_calls:
                        engine.extend_for_remediation(extra_calls=1, extra_timeout_seconds=timeout_sec)
                    rem_used += 1
                    last_fault_cause = diag.fault_cause
                    emit_remediation_started(
                        attempt=rem_used,
                        max_attempts=eff_remediation,
                        fault_cause=diag.fault_cause,
                        error_count=len(repair_reasons),
                        schema=PROPOSAL_SCHEMA,
                        role=ROLE_ID,
                        cell_id=dependency_id,
                        provider=base_request.provider,
                        model=(engine.last_request or base_request).model,
                        context=engine.context,
                        run_root=run_root,
                        job_id="job_dependency_intelligence",
                    )
                    retry_reason = failure_category(exc).value
                    request = _fit_resolution_request_budget(
                        replace(
                            base_request,
                            repair_errors=repair_reasons,
                            prior_response=diag.previous_response,
                            remediation_attempt=rem_used,
                        )
                    )
                    attempt += 1
                    continue
                if rem_used > 0:
                    emit_remediation_exhausted(
                        attempts_tried=rem_used,
                        last_fault_cause=last_fault_cause or diag.fault_cause,
                        schema=PROPOSAL_SCHEMA,
                        role=ROLE_ID,
                        cell_id=dependency_id,
                        provider=base_request.provider,
                        model=(engine.last_request or base_request).model,
                        context=engine.context,
                        run_root=run_root,
                        job_id="job_dependency_intelligence",
                    )
                break
            try:
                retry = engine.retry(attempt, exc, policy)
            except ExecutionLimit:
                retry = False
            if not retry:
                if rem_used > 0:
                    emit_remediation_exhausted(
                        attempts_tried=rem_used,
                        last_fault_cause=last_fault_cause or "schema_validation_error",
                        schema=PROPOSAL_SCHEMA,
                        role=ROLE_ID,
                        cell_id=dependency_id,
                        provider=base_request.provider,
                        model=(engine.last_request or base_request).model,
                        context=engine.context,
                        run_root=run_root,
                        job_id="job_dependency_intelligence",
                    )
                break
            retry_reason = failure_category(exc).value
            request = replace(base_request, repair_errors=tuple(errors), prior_response=None, remediation_attempt=0)
            attempt += 1
    safety.fail(errors[0] if errors else "native repository inference failed", action="dependency.inference")
    gap = {"dependency_id": dependency_id, "kind": "model_failure", "failure_class": failure_class,
           "detail": errors[0] if errors else "native repository inference failed"}
    if budget is not None:
        budget.failures += 1
        budget.outcomes[key] = ("gap", {key_: value for key_, value in gap.items() if key_ != "dependency_id"})
    return dict(dependency), gap


__all__ = ["PERSONA_ID", "PROPOSAL_SCHEMA", "ROLE_ID", "RUNTIME_SKILL_ID", "TASK_ID",
           "ResolutionBudget", "resolve_with_inference"]
