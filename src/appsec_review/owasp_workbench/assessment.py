"""Application-mediated OWASP worker and blinded independent assessment at the inference seam."""
from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Mapping, Sequence
from concurrent.futures import FIRST_EXCEPTION, wait
import copy
from dataclasses import asdict, fields, replace
import hashlib
import json
import math
import operator
from pathlib import Path
import re
import subprocess
import threading
import time
from typing import Any

from appsec_review.config.owasp import OwaspSettings, ReviewFlow
from appsec_review.inference import Infer, ModelResult, ReviewModelRequest
from appsec_review.inference.cyber_filter import (
    is_cyber_refusal_exception, is_json_embedded_cyber_refusal, is_refused_answer,
)
from appsec_review.inference.errors import (
    CopilotRoutingError,
    ExecutionLimit,
    ModelOutputError,
    ModelTokenCapExceeded,
    PromptLimitExceeded,
    ProviderError,
    failure_category,
    is_provider_outage,
    is_system_fault,
    shows_machine_fault,
)
from appsec_review.runtime import execution_safety as safety
from appsec_review.runtime.oom_guard import is_memory_retry, is_reduced_concurrency_enabled
from appsec_review.inference.execution import (
    CallContext,
    Execution,
    RetryPolicy,
    step_down_gemini_reasoning_on_timeout,
)
from appsec_review.inference.recording import recorded
from appsec_review.inference.refusal_fallback import (
    FALLBACK_PROVIDER, RefusalFallback, fallback_profile, resolve_refusal_fallback_models,
)
from appsec_review.inference.response_remediation import (
    emit_remediation_exhausted,
    emit_remediation_started,
    emit_remediation_succeeded,
    extract_output_fault_diagnostics,
    is_remediable_output_failure,
    resolve_response_remediation_attempts,
)
from appsec_review.inference.usage import total_reported
from appsec_review.observability import PipelineLog
from appsec_review.retrieval.core import retrieval_caller
from appsec_review.review.provider_outage import OutageGate, Reply, not_checked
from appsec_review.storage import canonical_json, file_sha256
from appsec_review.storage.shared import PublicationThreadPoolExecutor, consume_named, publish_named, safe_path
from .batching import (
    LOOKED_UP_TIER,
    REQUEST_RULE,
    Part,
    _slice_package_obligations,
    assemble,
    count_supported_obligations,
    estimate_tokens,
    halve_part,
    plan_parts,
    reading_order,
    trim,
)
from . import c_subjects, member_uses, named_code, other_flaws, own_links, queued, relied_on, switches, unmet_condition
from .call_context import REACHED, exact_link, is_indirect, known_link, possible_links, reached_link
from .containment import MAX_ERROR_CHARS, PART_FAILED, ReceiptIntegrityError, containable_failure, error_text
from .control_groups import for_cheaper_model
from . import earlier_failures, failure_check, follow_up
from .engine import AGREED_ONLY, REACH_NOT_SHOWN, untrusted_input_reach
from .evidence import EvidenceResolver, QualifiedSubject, prerequisite_binding, redact
from .first_pass import mark_set_aside, run_first_pass
from .gap_counts import asked_places, with_condensed_gaps
from .guidance import compose, pin_bundle
from .known_callers import KNOWN_CALLERS, given_callers
from .looked_up import definitions_of, lookups_of, with_gaps, with_looked_up
from .missing_source import MAX_FOLLOW_UPS, Missing, missing_definitions, missing_source, with_not_found
from .obligations import CALLER_RULES, LOCAL, VERSION, as_asked, rule_asked, subjects
from .read_budget import (
    COMPLETE, NOT_RETURNED, SHORTENED, TurnReads, UnreadSource, add_limitations, fit_turn, tokens_of,
)
from .read_focus import FocusedReads, ReadFocus
from .stages import (
    CONCLUSION_CITATION_RULE, REBINDABLE_FIELDS, STAGE_SCHEMA, Stage, StagedReview, obligation_scope,
    question_view, reference_identity, stage_contract,
)
from .observations import (
    ALSO_CITES, ASSESSOR_ONLY, EARLIER_TO_CHECK, NO_FAILURE_FOUND, NOT_APPLICABLE, NOT_APPLICABLE_RULE, dispute_of,
    besides_observations, disputed_observations, missing_reviewer_only, no_failure_found, obligation_observations,
)
from .standards import digest


TURN_SCHEMA = "appsec-review/owasp-assessment-turn/1"
OUTCOMES = {"satisfied", "not_satisfied", NOT_APPLICABLE, "cannot_verify"}
RESULT_RULE = "owasp-assessment-acceptance/5"
# What the model is told and may answer. Not a declared parser version: a restart of the same run may change it, and
# the saved answers to the earlier text are then not used again.
ANSWER_RULE = "owasp-answer-contract/3"
DEFAULT_MIN_REQUESTS_PER_TURN = 1
DEFAULT_MAX_REQUESTS_PER_TURN = 24
DEFAULT_MAX_TEXT_CHARS = 8000
DEFAULT_MAX_LIST_ITEMS = 40
DEFAULT_MAX_CITATIONS = 24
DEFAULT_MAX_HYPOTHESES = 8
GEMINI_MAX_OBLIGATIONS_PER_PART = 4
GEMINI_REVIEWER_MAX_OBLIGATIONS_PER_PART = 3
COPILOT_GEMINI_REVIEWER_MAX_OBLIGATIONS_PER_PART = 4
COPILOT_SDK_MAX_OBLIGATIONS_PER_PART = 8
DEFAULT_REVIEWER_MAX_OBLIGATIONS_PER_PART = 8
HIGH_REASONING_EFFORTS = frozenset({"high", "xhigh", "max"})
DENSE_REVIEWER_PERSONAS = frozenset({"api_web", "authentication_session"})
REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION = 5_400
REVIEWER_DENSE_OUTPUT_TOKENS_PER_OBLIGATION = 6_144
REVIEWER_SMALL_OUTPUT_TOKENS_PER_OBLIGATION = 1_500
GEMINI_HIGH_REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION = 10_000
COPILOT_GEMINI_HIGH_REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION = 8_000
MAX_NAMED_OBLIGATIONS = 8
REVIEW_NOT_DISPATCHED = "reviewer: not_dispatched"
NOT_SELECTED_FOR_REVIEW = "not selected for the independent review of cannot_verify answers"
ROUND_LIMIT = "round_limit"
REFUSED = "refused"
INCOMPLETE = "incomplete"  # A row with answers in which some questions were refused.
REFUSED_ANSWER = "refused: no configured model would answer this question, so nothing is known about it"
LAST_ROUND = ("This is the last round. Return action final with one answer for every obligation in scope; no more "
              "source can be read. Judge from the source you have, and use cannot_verify only where that source does "
              "not decide the question.")
VERDICT_REPAIR = ("No more source can be read: this was the last round. Return action final now, with one answer for "
                  "every obligation in scope, from the source you already have.")


class _NoVerdict(ValueError):
    """The last round asked for source instead of giving the verdicts."""


def _round_limit(settings: OwaspSettings, role: str) -> int:
    """How many rounds ``role`` has; the staged flow's turns are its stages."""
    if settings.review_flow is ReviewFlow.DIRECT and role == "control_assessor":
        return min(settings.max_turns, settings.max_assessor_rounds)
    return settings.max_turns
SOME_NOT_APPLICABLE = "question(s) do not apply to the code they name; the row is not counted as satisfied"
SOME_DEPEND_ON_SWITCH = ("question(s) hold only with a build option or runtime setting as shipped; the row is not counted "
                         "as satisfied")
SOME_WITHOUT_FAILURE = ("question(s) without a failure found: one answer says satisfied, the other that the question does "
                        "not apply; the row is not counted as satisfied")
CONTROL_UNRESOLVED = "material obligations remain unresolved; no safe/unsafe conclusion"
MAX_PART_WORKERS = 4
DYNAMIC_POOL_MAX_WORKERS = 10
COPILOT_MAX_PART_WORKERS = DYNAMIC_POOL_MAX_WORKERS


def _effective_part_workers(
    profile: Mapping[str, Any],
    *,
    max_part_workers: int | None = None,
) -> int:
    if is_memory_retry():
        return 1
    workers = _part_workers(profile, max_part_workers)
    return max(1, workers // 2) if is_reduced_concurrency_enabled() else workers


def _part_workers(profile: Mapping[str, Any], max_part_workers: int | None) -> int:
    if max_part_workers is not None:
        if isinstance(max_part_workers, bool) or not isinstance(max_part_workers, int) or max_part_workers < 1:
            raise ValueError("max_part_workers must be a positive integer")
        return min(DYNAMIC_POOL_MAX_WORKERS, max_part_workers)
    if str(profile.get("provider") or "").strip() == "copilot-sdk":
        return DYNAMIC_POOL_MAX_WORKERS
    return MAX_PART_WORKERS


def _step_down_reasoning_on_output_cap(reasoning: object) -> str | None:
    normalized = str(reasoning or "").strip().lower()
    if normalized in HIGH_REASONING_EFFORTS:
        return "medium"
    if normalized == "medium":
        return "low"
    return None


def _extract_token_cap_reply(
    exc: ModelTokenCapExceeded,
) -> tuple[Mapping[str, Any] | None, str | None, ModelResult | None]:
    raw_result = getattr(exc, "result", None)
    if raw_result is None:
        return None, None, None
    if isinstance(raw_result, ModelResult):
        return (
            raw_result.proposal if isinstance(raw_result.proposal, Mapping) else None,
            raw_result.raw_response if isinstance(raw_result.raw_response, str) else None,
            raw_result,
        )
    if isinstance(raw_result, Mapping):
        return raw_result, None, None
    cand_proposal = getattr(raw_result, "proposal", None)
    if isinstance(cand_proposal, Mapping):
        cand_raw = getattr(raw_result, "raw_response", None)
        return cand_proposal, cand_raw if isinstance(cand_raw, str) else None, None
    return None, None, None


def _min_requests_per_turn(settings: OwaspSettings | None = None) -> int:
    if settings is None:
        return DEFAULT_MIN_REQUESTS_PER_TURN
    return int(settings.min_requests_per_turn)


def _max_requests_per_turn(settings: OwaspSettings | None = None) -> int:
    if settings is None:
        return DEFAULT_MAX_REQUESTS_PER_TURN
    return int(settings.max_requests_per_turn)


def _clean(value: Any) -> Any:
    t = type(value)
    if t is str:
        return redact(value)[0]
    if t is dict:
        return {key: _clean(child) for key, child in value.items()}
    if t is list or t is tuple:
        return [_clean(child) for child in value]
    if t is int or t is bool or t is float or value is None:
        return value
    if isinstance(value, Mapping):
        return {key: _clean(child) for key, child in value.items()}
    if isinstance(value, (tuple, list)):
        return [_clean(child) for child in value]
    return value


def _semantic(value: Any) -> Any:
    t = type(value)
    if t is str or t is int or t is bool or t is float or value is None:
        return value
    if t is dict:
        return {key: _semantic(child) for key, child in value.items() if key not in REBINDABLE_FIELDS}
    if t is list or t is tuple:
        return [_semantic(child) for child in value]
    if isinstance(value, Mapping):
        return {key: _semantic(child) for key, child in value.items() if key not in REBINDABLE_FIELDS}
    if isinstance(value, (tuple, list)):
        return [_semantic(child) for child in value]
    return value


def _text(value: object, field: str, *, empty: bool = False, max_chars: int = DEFAULT_MAX_TEXT_CHARS) -> str:
    if not isinstance(value, str) or len(value) > max_chars or not empty and not value.strip():
        raise ValueError(f"{field} must be a bounded {'string' if empty else 'nonempty string'}")
    return redact(value)[0]


def _strings(value: object, field: str, *, max_items: int = DEFAULT_MAX_LIST_ITEMS,
             max_chars: int = DEFAULT_MAX_TEXT_CHARS) -> list[str]:
    if not isinstance(value, list) or len(value) > max_items:
        raise ValueError(f"{field} must be a bounded string array")
    return [_text(item, field, max_chars=max_chars) for item in value]


def _line_pair(span: object) -> None:
    if (not isinstance(span, list) or len(span) != 2 or any(type(n) is not int for n in span)
            or not 1 <= span[0] <= span[1]):
        raise ValueError("OWASP citation locator.lines must be an ordered integer pair")


def _is_line_range(value: object) -> bool:
    """The short read locator, only lines; the application fills in the rest from the accepted record."""
    return isinstance(value, Mapping) and set(value) == {"lines"}


def _locator(value: object, *, optional: bool = False, max_chars: int = DEFAULT_MAX_TEXT_CHARS) -> None:
    if value is None and optional:
        return
    if not isinstance(value, Mapping):
        raise ValueError("OWASP citation locator must be an object")
    kind = _text(value.get("kind"), "locator.kind", max_chars=max_chars)
    if kind == "source":
        _line_pair(value.get("lines"))
        for field in ("path", "file_sha256"):
            _text(value.get(field), f"locator.{field}", max_chars=max_chars)
        if value.get("source_custody") is not None and not isinstance(value["source_custody"], Mapping):
            raise ValueError("OWASP citation source custody must be an object or null")
    elif kind in {"artifact", "structured_fact"}:
        _text(value.get("pointer"), "locator.pointer", max_chars=max_chars)
    else:
        raise ValueError("OWASP citation locator kind is invalid")


def _validate_retrieval(proposal: Mapping[str, Any], *,
                        min_requests: int = DEFAULT_MIN_REQUESTS_PER_TURN,
                        max_requests: int = DEFAULT_MAX_REQUESTS_PER_TURN,
                        max_text_chars: int = DEFAULT_MAX_TEXT_CHARS) -> None:
    expected_keys = {"schema", "action", "requests"}
    if set(proposal) != expected_keys or proposal.get("schema") != TURN_SCHEMA or proposal.get("action") != "retrieve":
        if "retrieve" in proposal and "requests" not in proposal:
            raise ValueError(
                f'OWASP retrieve turn must place "requests" at top level '
                f'({{"schema": "{TURN_SCHEMA}", "action": "retrieve", "requests": [...]}}), '
                f'not nested under "retrieve"'
            )
        unexpected = sorted(str(key) for key in set(proposal) - expected_keys)
        missing = sorted(expected_keys - set(proposal))
        details = []
        if unexpected:
            details.append(f"unexpected keys {unexpected}")
        if missing:
            details.append(f"missing keys {missing}")
        suffix = f" ({'; '.join(details)})" if details else ""
        raise ValueError(
            'OWASP retrieve turn must have exact top-level keys {"schema", "action", "requests"}' + suffix
        )
    requests = proposal.get("requests")
    if not isinstance(requests, list):
        raise ValueError("OWASP retrieval requests must be a JSON array")
    if len(requests) < min_requests:
        raise ValueError(
            f"OWASP retrieval requests must contain {min_requests}..{max_requests} items, got {len(requests)}"
        )
    if len(requests) > max_requests:
        raise ValueError(
            f"OWASP retrieval requests length {len(requests)} exceeds per-turn limit {max_requests} "
            f"({min_requests}..{max_requests})"
        )
    for query in requests:
        if not isinstance(query, Mapping) or set(query) != {"source_identity", "locator"}:
            raise ValueError('OWASP retrieval request must have exact keys {"source_identity", "locator"}')
        _text(query["source_identity"], "source_identity", max_chars=max_text_chars)
        if _is_line_range(query["locator"]):
            _line_pair(query["locator"]["lines"])
        else:
            _locator(query["locator"], optional=True, max_chars=max_text_chars)


def validate_final(proposal: Mapping[str, Any], packages: Sequence[Mapping[str, Any]],
                   settings: OwaspSettings | None = None) -> None:
    max_text_chars = settings.max_text_chars if settings is not None else DEFAULT_MAX_TEXT_CHARS
    max_list_items = settings.max_list_items if settings is not None else DEFAULT_MAX_LIST_ITEMS
    max_citations = settings.max_citations if settings is not None else DEFAULT_MAX_CITATIONS
    max_hypotheses = settings.max_hypotheses if settings is not None else DEFAULT_MAX_HYPOTHESES
    if set(proposal) != {"schema", "action", "results"} or proposal.get("schema") != TURN_SCHEMA or proposal["action"] != "final":
        if "final" in proposal and "results" not in proposal:
            raise ValueError(
                f'OWASP final turn must place "results" at top level '
                f'({{"schema": "{TURN_SCHEMA}", "action": "final", "results": [...]}}), '
                f'not nested under "final"'
            )
        raise ValueError("OWASP final response does not match the turn contract")
    results = proposal["results"]
    expected = {package["row_id"]: {item["obligation_id"] for item in package["proof_obligations"]
                                    if item.get("supported")} for package in packages}
    if not isinstance(results, list):
        raise ValueError("OWASP proposal must account for each dispatched row exactly once")
    seen: set[str] = set()
    pending_rows: list[tuple[str, Any]] = []
    for row in results:
        if not isinstance(row, Mapping) or set(row) != {"row_id", "obligations"}:
            raise ValueError("OWASP row response has an invalid shape")
        row_id = _text(row["row_id"], "row_id", max_chars=max_text_chars)
        if row_id not in expected or row_id in seen:
            raise ValueError(f"OWASP proposal has an unknown or duplicate row ({row_id})")
        seen.add(row_id)
        pending_rows.append((row_id, row["obligations"]))
    if len(results) != len(expected):
        missing_rows = sorted(set(expected) - seen)
        detail = f" (missing rows: {', '.join(missing_rows[:6])})" if missing_rows else ""
        raise ValueError(f"OWASP proposal must account for each dispatched row exactly once{detail}")
    for row_id, obligations in pending_rows:
        if not isinstance(obligations, list):
            raise ValueError(f"OWASP proposal omitted material obligations (row {row_id}: obligations must be a list)")
        ids: set[str] = set()
        for item in obligations:
            fields = {"obligation_id", "subject_id", "outcome", "rationale", "supporting", "contradictory",
                      "assumptions", "evidence_requests", "hypotheses", "limitations"}
            if not isinstance(item, Mapping) or set(item) != fields:
                if isinstance(item, Mapping) and (missing := {"supporting", "contradictory"} - item.keys()):
                    raise ValueError(f"OWASP obligation missing citation arrays: {', '.join(sorted(missing))} "
                                     f"(row {row_id})")
                raise ValueError(f"OWASP obligation response has an invalid shape (row {row_id})")
            identity = _text(item["obligation_id"], "obligation_id", max_chars=max_text_chars)
            outcome = _text(item["outcome"], "outcome", max_chars=max_text_chars)
            _text(item["subject_id"], "subject_id", max_chars=max_text_chars)
            if identity not in expected[row_id] or identity in ids or outcome not in OUTCOMES:
                raise ValueError(
                    f"OWASP proposal has a duplicate, unknown or invalid obligation "
                    f"(row {row_id}: {identity}, outcome={outcome})"
                )
            ids.add(identity)
            _text(item["rationale"], "rationale", max_chars=max_text_chars)
            for key in ("assumptions", "evidence_requests", "limitations"):
                _strings(item[key], key, max_items=max_list_items, max_chars=max_text_chars)
            for key in ("supporting", "contradictory"):
                if not isinstance(item[key], list) or len(item[key]) > max_citations or any(
                        not isinstance(ref, Mapping) for ref in item[key]):
                    raise ValueError("OWASP citations must be bounded typed reference arrays")
                for ref in item[key]:
                    _text(ref.get("source_identity"), "citation.source_identity", max_chars=max_text_chars)
                    _locator(ref.get("locator"), max_chars=max_text_chars)
            if not isinstance(item["hypotheses"], list) or len(item["hypotheses"]) > max_hypotheses:
                raise ValueError("OWASP hypotheses exceed bound")
            for hypothesis in item["hypotheses"]:
                if not isinstance(hypothesis, Mapping) or set(hypothesis) != {"mechanism", "severity", "ship_blocking"}:
                    raise ValueError("OWASP hypothesis has an invalid shape")
                _text(hypothesis["mechanism"], "mechanism", max_chars=max_text_chars)
                if (_text(hypothesis["severity"], "severity", max_chars=max_text_chars)
                        not in {"unknown", "info", "low", "medium", "high", "critical"}
                        or type(hypothesis["ship_blocking"]) is not bool):
                    raise ValueError("OWASP hypothesis severity/ship_blocking is invalid")
        if ids != expected[row_id]:
            missing_obs = sorted(expected[row_id] - ids)
            raise ValueError(
                f"OWASP proposal omitted material obligations "
                f"(row {row_id} missing: {', '.join(missing_obs[:8])})"
            )


def _strip_unsupported_obligations(
    proposal: Mapping[str, Any], packages: Sequence[Mapping[str, Any]]
) -> Mapping[str, Any]:
    if not isinstance(proposal, Mapping) or proposal.get("action") != "final":
        return proposal
    results = proposal.get("results")
    if not isinstance(results, list):
        return proposal
    unsupported_by_row: dict[str, set[str]] = {}
    for pkg in packages:
        row_id = str(pkg["row_id"])
        supported_ids = {
            str(item["obligation_id"])
            for item in pkg.get("proof_obligations", ())
            if item.get("supported")
        }
        unsupported_ids = {
            str(item["obligation_id"])
            for item in pkg.get("proof_obligations", ())
            if not item.get("supported") and str(item.get("obligation_id", ""))
        } - supported_ids
        if unsupported_ids:
            unsupported_by_row[row_id] = unsupported_ids
    if not unsupported_by_row:
        return proposal
    changed = False
    normalized_rows: list[Any] = []
    for row in results:
        if isinstance(row, Mapping) and isinstance(row.get("obligations"), list):
            rid = str(row.get("row_id", ""))
            drop_ids = unsupported_by_row.get(rid)
            if drop_ids:
                filtered = [
                    item
                    for item in row["obligations"]
                    if not (isinstance(item, Mapping) and str(item.get("obligation_id", "")) in drop_ids)
                ]
                if len(filtered) != len(row["obligations"]):
                    changed = True
                    normalized_rows.append({**row, "obligations": filtered})
                    continue
        normalized_rows.append(row)
    if not changed:
        return proposal
    return {**proposal, "results": normalized_rows}


def _guidance(root: Path, run_root: Path, batch: Mapping[str, Any], role: str,
              flow: ReviewFlow) -> tuple[dict[str, str], str]:
    bundle = compose(root, role=role, persona=batch["assignment"]["persona"], review_flow=flow, task={
        "task_id": batch["batch_id"], "question": (
            "Independently assess the underlying named obligations and accepted evidence. "
            "No previous worker conclusion is supplied. Return the task's structured turn contract."
            if role == "independent_reviewer" else
            "Investigate the named obligations using only accepted evidence and bounded expansion. "
            "Return the task's structured turn contract; unknown is not a failure."),
        "proof_obligations": [VERSION], "prohibited_claims": [
            "component-wide safety", "compliance certification", "a confirmed vulnerability",
            "runtime state inferred from static evidence", "absence inferred from missing evidence",
        ]})
    pinned = pin_bundle(run_root, bundle)
    from appsec_review.guidance.compose import render_prompt
    return pinned, render_prompt(bundle)


def prepare_guidance(root: Path, run_root: Path, batch: Mapping[str, Any],
                     flow: ReviewFlow = ReviewFlow.STAGED) -> dict[str, dict[str, str]]:
    return {role: _guidance(root, run_root, batch, role, flow)[0]
            for role in ("control_assessor", "independent_reviewer")}


def _package_guidance(root: Path, run_root: Path, batch: Mapping[str, Any], role: str,
                      packages: Sequence[Mapping[str, Any]], flow: ReviewFlow = ReviewFlow.STAGED
                      ) -> tuple[dict[str, str], str]:
    pins = [package.get("guidance_by_role") for package in packages]
    if not any(pin is not None for pin in pins):
        return _guidance(root, run_root, batch, role, flow)
    if any(not isinstance(pin, Mapping) or role not in pin for pin in pins):
        raise ValueError("OWASP packages have incomplete per-role guidance")
    guidance = dict(pins[0][role])
    if any(pin[role] != guidance for pin in pins):
        raise ValueError("OWASP packages disagree on per-role guidance")
    from appsec_review.guidance.compose import load_pinned_prompt
    text = load_pinned_prompt(run_root, guidance["bundle_sha256"])
    expected_path = f"data/guidance/{guidance['bundle_sha256']}/bundle.json"
    if guidance.get("path") != expected_path:
        raise ValueError("OWASP guidance path differs from its pinned identity")
    bundle = json.loads((run_root / expected_path).read_text(encoding="utf-8"))
    tasks = [section for section in bundle["sections"] if section["name"] == "task"]
    if bundle["role_id"] != role or len(tasks) != 1 or tasks[0]["id"] != batch["batch_id"]:
        raise ValueError("OWASP pinned guidance belongs to another role or batch")
    if bundle["identity"].get("review_flow", ReviewFlow.DIRECT.value) != flow:
        raise ValueError("OWASP pinned guidance belongs to another review flow")
    return guidance, text


@retrieval_caller(job_id="job_owasp_control_assessment", caller_kind="owasp_assessment")
def _rebind(proposal: Mapping[str, Any], resolver: EvidenceResolver,
            packages: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    value = json.loads(json.dumps(proposal))
    components = {item["row_id"]: item["component"]["component_id"] for item in packages}
    for row in value["results"]:
        for item in row["obligations"]:
            for key in ("supporting", "contradictory"):
                rebound = []
                for ref in item[key]:
                    fresh = resolver.materialize(ref["source_identity"], component_id=components[row["row_id"]],
                                                 locator=ref["locator"])["reference"]
                    if reference_identity(fresh) != reference_identity(ref):
                        raise ValueError("cached OWASP evidence content/scope changed")
                    rebound.append(fresh)
                item[key] = rebound
    return value


_CONTRACT = {
    "schema": TURN_SCHEMA, "actions": ["retrieve", "final"],
    "top_level_rule": (
        'Return one top-level JSON object with exact keys {"schema", "action", "requests"} for retrieve '
        'or {"schema", "action", "results"} for final; never nest under "retrieve" or "final" wrapper keys.'
    ),
    "obligations_rule": (
        "For each dispatched row_id, results[*].obligations must include every obligation_id listed in "
        "contract.expected_supported_obligations[row_id] exactly once, and omit unsupported obligations "
        "(supported=false, such as <row_id>:coverage)."
    ),
    "retrieve": {
        "schema": TURN_SCHEMA,
        "action": "retrieve",
        "requests": [{"source_identity": "an allowed expansion identity", "locator": None}],
    },
    "final": {
        "schema": TURN_SCHEMA,
        "action": "final",
        "results": [{"row_id": "supplied row id", "obligations": [{
            "obligation_id": "supplied supported obligation id", "subject_id": "supplied subject id",
            "outcome": "satisfied|not_satisfied|not_applicable|cannot_verify", "rationale": "concise reasoning",
            "supporting": [], "contradictory": [], "assumptions": [], "evidence_requests": [],
            "hypotheses": [], "limitations": [],
        }]}],
    },
    "not_applicable": NOT_APPLICABLE_RULE,
    "unshown_condition": unmet_condition.RULE.format(field="assumptions"),
    "citation": "Copy a complete typed reference from accepted evidence or expansion.",
    "hypothesis": {"mechanism": "concrete potential failure mechanism",
                   "severity": "unknown|info|low|medium|high|critical", "ship_blocking": False},
}


def _resolve_rescue_profile(
    primary: Mapping[str, Any],
    fallback: Mapping[str, Any] | None,
    *,
    role: str,
) -> dict[str, Any] | None:
    if role != "control_assessor" or not isinstance(fallback, Mapping):
        return None
    if fallback.get("enabled") is False:
        return None
    p_provider = str(primary.get("provider") or "").strip()
    p_model = str(primary.get("model") or "").strip()
    f_provider = str(fallback.get("provider") or "").strip()
    f_model = str(fallback.get("model") or "").strip()
    if not f_provider or not f_model or (f_provider, f_model) == (p_provider, p_model):
        return None
    from appsec_review.inference import PROVIDERS
    if p_provider not in PROVIDERS and f_provider != p_provider:
        return None
    return {**dict(fallback), "retries": 0}


def _receipt_key(
    packages: Sequence[Mapping[str, Any]],
    part: Part,
    *,
    guidance: Mapping[str, str],
    profile: Mapping[str, Any],
    settings: OwaspSettings,
    primary_profile: Mapping[str, Any] | None = None,
) -> str:
    payload: dict[str, Any] = {
        "mode": settings.mode.value,
        "packages": _semantic(packages),
        "request": {"rule": REQUEST_RULE, "trimmed": part.view.get("trimmed")},
        "guidance": guidance["bundle_sha256"],
        "model_policy": dict(profile),
        "rules": RESULT_RULE,
        "answer_rule": ANSWER_RULE,
        "follow_up_rule": follow_up.RULE,
        # These only choose the questions and the model, which the packages and the model policy already say.
        "limits": {key: value for key, value in asdict(settings).items()
                   if key not in {"first_pass_profile", "control_groups", "only_controls", "skip_controls",
                                  "failure_verifier_profile", "handler_questions", "network_first", "max_questions",
                                  "wider_repeats"}},
    }
    if primary_profile is not None:
        payload["primary_model_policy"] = dict(primary_profile)
    return digest(payload)


def _request(view: Mapping[str, Any], *, batch: Mapping[str, Any], role: str, guidance: Mapping[str, str],
             text: str, profile: Mapping[str, Any], settings: OwaspSettings,
             transcript: Sequence[Mapping[str, Any]], queries: int, turn: int, retry: int,
             part: int | str | None, repair_errors: Sequence[str] = (), stage: Stage | None = None,
             rounds: int | None = None,
             cleaned_body: Mapping[str, Any] | None = None, rescue: bool = False,
             rejected_output: str | None = None, remediation_attempt: int = 0) -> ReviewModelRequest:
    """One worker turn over a batch part's assembled view (batching.assemble); the budget check reads it.

    ``rounds`` is set when the part got a turn more than the settings give it.
    """
    min_requests = _min_requests_per_turn(settings)
    max_requests = _max_requests_per_turn(settings)
    remaining_queries = max(0, settings.max_queries - queries)
    min_this_turn = min(min_requests, remaining_queries) if remaining_queries > 0 else 0
    max_this_turn = min(max_requests, remaining_queries)
    round_limit = rounds or _round_limit(settings, role)
    final_required = turn + 1 >= round_limit or queries >= settings.max_queries
    expected_supported = obligation_scope(view)
    if settings.review_flow is ReviewFlow.STAGED:
        stage = stage or Stage.CONSIDER
    body = cleaned_body if cleaned_body is not None else _clean(question_view(view) if stage is Stage.CONSIDER else view)
    remediation_slimmed = bool(
        isinstance(body.get("trimmed"), Mapping) and body["trimmed"].get("remediation_slimmed")
    )
    base_contract = (
        {"schema": TURN_SCHEMA, "actions": ["retrieve", "final"]}
        if remediation_slimmed
        else _CONTRACT
    )
    task = {"mode": "assessment", **{k: v for k, v in body.items() if not (remediation_slimmed and k == "reading_rule")},
            "contract": {**base_contract,
                         "expected_supported_obligations": expected_supported,
                         "min_requests_per_turn": min_requests,
                         "max_requests_per_turn": max_requests,
                         "max_text_chars": settings.max_text_chars,
                         "max_list_items": settings.max_list_items,
                         "max_citations": settings.max_citations,
                         "max_hypotheses": settings.max_hypotheses},
            "capability_limits": {"max_queries": settings.max_queries,
                                  "min_requests_per_turn": min_requests,
                                  "max_requests_per_turn": max_requests,
                                  "max_turns": round_limit,
                                  "max_source_lines": settings.max_source_lines,
                                  "max_text_chars": settings.max_text_chars,
                                  "max_list_items": settings.max_list_items,
                                  "max_citations": settings.max_citations,
                                  "max_hypotheses": settings.max_hypotheses},
            "remaining_budget": {"remaining_queries": remaining_queries,
                                 "min_requests_this_turn": min_this_turn,
                                 "max_requests_this_turn": max_this_turn,
                                 "remaining_turns": round_limit - turn,
                                 "final_required": final_required}}
    schema = TURN_SCHEMA
    if stage is not None:
        task["review_stage"] = stage.value
        if "reading_rule" in task:
            task["reading_rule"] = ("Use shared evidence, components and row procedures by their supplied IDs. "
                                    "Only the elaborate stage may plan additional reads.")
        task["remaining_budget"].update(final_required=stage is Stage.CONCLUDE,
                                       min_requests_this_turn=min_this_turn if stage is Stage.ELABORATE else 0,
                                       max_requests_this_turn=max_this_turn if stage is Stage.ELABORATE else 0)
        if stage is Stage.CONCLUDE:
            contract = task["contract"]
            contract.pop("retrieve", None)
            contract.update(actions=["final"], last_round=LAST_ROUND, citation=CONCLUSION_CITATION_RULE, top_level_rule=(
                "Return only the final object's schema, action and results keys, without a wrapper. "
                "Retain its assessed outcome or narrow to cannot_verify."))
        else:
            schema = STAGE_SCHEMA
            task["contract"] = stage_contract(stage, expected_supported, settings)
    elif final_required:
        task["contract"].pop("retrieve", None)
        task["contract"].update(actions=["final"], last_round=LAST_ROUND)
        task["remaining_budget"].update(min_requests_this_turn=0, max_requests_this_turn=0)
    caller_rules = {item["caller_dependence"] for row in body.get("packages", ())
                    for item in (row.get("procedure") or {}, *row.get("proof_obligations", ()))
                    if "caller_dependence" in item}
    if caller_rules and not remediation_slimmed:
        task["contract"]["caller_dependence"] = {kind: CALLER_RULES[kind] for kind in sorted(caller_rules)}
    return ReviewModelRequest(
        schema, role, str(batch["assignment"]["persona"] or "general"), "owasp",
        guidance["bundle_sha256"], text, task, tuple(transcript),
        str(profile["provider"]), str(profile["model"]), str(profile["reasoning"]),
        int(profile["max_input_tokens"]), int(profile["max_output_tokens"]),
        repair_errors=tuple(repair_errors),
        cell_id=(
            f"owasp:{batch.get('cell_name', batch['batch_id'])}:{role}:{turn}:{retry}"
            + (f":part{part}" if part is not None else "")
            + (":rescue" if rescue else "")
        ),
        rejected_output=rejected_output,
        remediation_attempt=remediation_attempt)


def _model_calls(attempts: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """The attempts and, before each, the calls of the same request that other models refused."""
    calls: list[Mapping[str, Any]] = []
    for attempt in attempts:
        estimate = attempt.get("estimated_input_tokens")
        for call in (attempt.get("refusal_fallback") or {}).get("earlier_calls", ()):
            measured = call["input_tokens"]
            calls.append({
                "dispatched": True, "usage_source": attempt.get("usage_source"),
                "estimated_input_tokens": estimate, "input_tokens": measured,
                "output_tokens": call["output_tokens"], "cache_tokens": call["cache_tokens"],
                "input_tokens_reported": measured, "output_tokens_reported": call["output_tokens"],
                "input_estimate_delta": estimate - measured if None not in (estimate, measured) else None})
        calls.append(attempt)
    return calls


def _calibration(attempts: Sequence[Mapping[str, Any]]) -> dict[str, int | None]:
    """Compare like-for-like dispatch totals; verified reuse and replay are not new provider work."""
    dispatched = [a for a in _model_calls(attempts) if a.get("dispatched") and a.get("usage_source") != "replay"]
    return {key: total_reported([a.get(key) for a in dispatched]) for key in
            ("estimated_input_tokens", "input_tokens", "output_tokens", "cache_tokens", "input_estimate_delta")}


def _model_name(value: object) -> str:
    return str(value or "").strip().lower()


def _answer_models(attempts: Sequence[Mapping[str, Any]]) -> dict[str, list[str]]:
    """The models that decided an accepted answer: the final turn, and in the staged flow the assessment too.

    ``asked`` holds the names the calls used and ``served`` the names the provider reported.
    """
    accepted = [item for item in attempts if item.get("outcome") == "succeeded"]
    accepted = [item for item in accepted if item.get("rescue")] or accepted
    deciding = [item for item in accepted if item.get("stage") in {Stage.ASSESS.value, Stage.CONCLUDE.value}]
    deciding = deciding or accepted[-1:]
    asked = {_model_name((item.get("refusal_fallback") or {}).get("answered_model") or item.get("requested_model"))
             for item in deciding}
    served = {_model_name(item.get("served_model")) for item in deciding}
    return {"asked": sorted(asked - {""}), "served": sorted(served) if "" not in served else []}


def _shared_models(first: Mapping[str, Sequence[str]] | None,
                   second: Mapping[str, Sequence[str]] | None) -> list[str]:
    """Models that decided both answers, by reported name when both sides have one."""
    if not first or not second:
        return []
    key = "served" if first["served"] and second["served"] else "asked"
    return sorted(set(first[key]) & set(second[key]))


def _answered_by(proposal: Mapping[str, Any], attempts: Sequence[Mapping[str, Any]],
                 kept: Mapping[str, Mapping[str, int]] | None = None,
                 callers_given: Mapping[str, Mapping[str, Sequence[str]]] | None = None) -> dict[str, dict[str, Any]]:
    """``kept`` names the turn that answered a question which a later turn did not decide.

    ``callers_given`` holds the known callers whose code each answer had, and goes with the models that gave it.
    """
    models = _answer_models(attempts)

    def answered(row_id: str, identity: str) -> dict[str, list[str]]:
        turn = (kept or {}).get(row_id, {}).get(identity)
        found = models if turn is None else _answer_models([item for item in attempts if item.get("turn") == turn])
        given = (callers_given or {}).get(row_id, {}).get(identity)
        return found if given is None else {**found, "callers_given": list(given)}

    return {str(row["row_id"]): {item["obligation_id"]: answered(row["row_id"], item["obligation_id"])
                                 for item in row["obligations"]} for row in proposal["results"]}


def _merge_answered_by(outcomes: Sequence[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for outcome in outcomes:
        for row_id, items in outcome.get("answered_by", {}).items():
            row = merged.setdefault(row_id, {})
            for obligation_id, models in items.items():
                row.setdefault(obligation_id, models)
    return merged


def _merge_status(parts: Sequence[Mapping[str, Any]]) -> str:
    statuses = [item["status"] for item in parts]
    if statuses and all(status == "reused" for status in statuses):
        return "reused"
    if statuses and all(status in {"succeeded", "reused"} for status in statuses):
        return "succeeded"
    return next(status for status in statuses if status not in {"succeeded", "reused"})


def _refusals(attempts: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """The models that refused in these attempts, and those that gave no answer with the reason."""
    found: dict[str, Any] = {"by": [], "failed": {}}
    for attempt in attempts:
        fallback = attempt.get("refusal_fallback") or {}
        found["by"].extend(map(_model_name, fallback.get("refused_models") or ()))
        found["failed"].update({_model_name(item["model"]): item["reason"]
                                for item in fallback.get("failed_models") or ()})
        if fallback.get("stopped_by"):
            found["failed"]["the other models"] = fallback["stopped_by"]
    return found


def _join_refusals(first: Mapping[str, Any], second: Mapping[str, Any]) -> dict[str, Any]:
    return {"by": list(dict.fromkeys([*first["by"], *second["by"]])), "failed": {**first["failed"], **second["failed"]}}


def _refusal_reason(refusals: Mapping[str, Any]) -> str:
    """Why a question has no answer: refused by every model, or refused by some while others failed."""
    failed = {model: reason for model, reason in refusals["failed"].items() if model not in refusals["by"]}
    if not failed:
        return REFUSED_ANSWER
    names = ", ".join(refusals["by"]) or "the asked model"
    return (f"refused: {names} would not answer this question and "
            + ", ".join(f"{model} ({reason})" for model, reason in failed.items())
            + " gave no answer, so nothing is known about it")


def _refused_in(outcome: Mapping[str, Any], row_id: str) -> dict[str, str]:
    """The questions of this row that were refused and never answered, each with its reason."""
    return {identity: _refusal_reason(models["refused"])
            for identity, models in outcome.get("answered_by", {}).get(row_id, {}).items() if models.get("refused")}


def _row_completion(outcome: Mapping[str, Any], row_id: str) -> str:
    """The row's own status; refused questions keep it from counting as done, whatever else was answered."""
    status = outcome.get("row_status", {}).get(row_id, outcome["status"])
    refused = _refused_in(outcome, row_id)
    if status not in {"succeeded", "reused", REFUSED} or not refused:
        return status
    answered = {item["obligation_id"] for row in (outcome.get("proposal") or {"results": ()})["results"]
                if row["row_id"] == row_id for item in row["obligations"]}
    return INCOMPLETE if answered - refused.keys() else REFUSED


def _refused_questions(proposal: Mapping[str, Any]) -> dict[str, set[str]]:
    """Per row, the questions of an accepted reply whose answer only says that the model did not do the work."""
    refused = {str(row["row_id"]): {item["obligation_id"] for item in row["obligations"] if is_refused_answer(item)}
               for row in proposal["results"]}
    return {row_id: items for row_id, items in refused.items() if items}


def _with_answers(proposal: Mapping[str, Any], later: Mapping[str, Any]) -> dict[str, Any]:
    """The proposal with the answers that `later` gives to some of its questions."""
    given = {(row["row_id"], item["obligation_id"]): item for row in later["results"] for item in row["obligations"]}
    return {**proposal, "results": [
        {**row, "obligations": [given.get((row["row_id"], item["obligation_id"]), item)
                                for item in row["obligations"]]} for row in proposal["results"]]}


def _effective_max_obligations_per_part(
    profile: Mapping[str, Any],
    settings: OwaspSettings,
    *,
    role: str = "control_assessor",
    persona: str | None = None,
) -> int:
    cap = int(settings.max_obligations_per_part)
    model_name = str(profile.get("model") or "").strip().lower()
    provider_name = str(profile.get("provider") or "").strip()
    reasoning = str(profile.get("reasoning") or "").strip().lower()
    high_reasoning = reasoning in HIGH_REASONING_EFFORTS
    max_output_tokens = int(profile.get("max_output_tokens") or 0)
    copilot_32k_reviewer = (
        provider_name == "copilot-sdk"
        and (max_output_tokens == 0 or max_output_tokens >= 32_768)
    )
    if model_name.startswith("gemini"):
        reviewer_gemini_cap = (
            COPILOT_GEMINI_REVIEWER_MAX_OBLIGATIONS_PER_PART
            if copilot_32k_reviewer
            else GEMINI_REVIEWER_MAX_OBLIGATIONS_PER_PART
        )
        cap = min(
            cap,
            reviewer_gemini_cap
            if role == "independent_reviewer"
            else GEMINI_MAX_OBLIGATIONS_PER_PART,
        )
    elif provider_name == "copilot-sdk":
        cap = min(cap, COPILOT_SDK_MAX_OBLIGATIONS_PER_PART)
    if role == "independent_reviewer":
        if provider_name != "copilot-sdk":
            cap = min(cap, max(1, (int(settings.max_obligations_per_part) * 2) // 3))
        else:
            cap = min(cap, DEFAULT_REVIEWER_MAX_OBLIGATIONS_PER_PART)
        if max_output_tokens > 0:
            normalized_persona = str(persona or "").strip().lower()
            if model_name.startswith("gemini") and high_reasoning:
                gemini_high_reserve = (
                    COPILOT_GEMINI_HIGH_REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION
                    if copilot_32k_reviewer
                    else GEMINI_HIGH_REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION
                )
                reserve = max(
                    gemini_high_reserve,
                    int(settings.high_reasoning_tokens_per_subject),
                )
            elif high_reasoning:
                base_reserve = (
                    REVIEWER_DENSE_OUTPUT_TOKENS_PER_OBLIGATION
                    if normalized_persona in DENSE_REVIEWER_PERSONAS
                    else REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION
                )
                reserve = max(base_reserve, int(settings.high_reasoning_tokens_per_subject))
            elif normalized_persona in DENSE_REVIEWER_PERSONAS and max_output_tokens >= 16_000:
                reserve = max(
                    REVIEWER_DENSE_OUTPUT_TOKENS_PER_OBLIGATION,
                    int(settings.standard_tokens_per_subject),
                )
            else:
                reserve = max(
                    REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION
                    if max_output_tokens >= 16_000
                    else REVIEWER_SMALL_OUTPUT_TOKENS_PER_OBLIGATION,
                    int(settings.standard_tokens_per_subject),
                )
            cap = min(cap, max(1, max_output_tokens // reserve))
    return max(1, cap)


def _plan_packed_parts(
    packages: Sequence[Mapping[str, Any]],
    *,
    estimate: Any,
    budget: int,
    max_supported_obligations: int | None = None,
) -> list[Part]:
    """Pack multi-row batches and dense multi-subject rows close to ``max_supported_obligations`` without binary-halving underfill."""
    if (
        max_supported_obligations is None
        or max_supported_obligations < 1
        or count_supported_obligations(packages) <= max_supported_obligations
    ):
        return plan_parts(
            packages,
            estimate=estimate,
            budget=budget,
            max_supported_obligations=max_supported_obligations,
        )

    planned: list[Part] = []
    group: list[Mapping[str, Any]] = []
    group_supported = 0
    headroom_budget = max(1, (budget * 4) // 5)

    def _flush_group() -> None:
        nonlocal group, group_supported
        if not group:
            return
        planned.extend(
            plan_parts(
                group,
                estimate=estimate,
                budget=budget,
                max_supported_obligations=max_supported_obligations,
            )
        )
        group = []
        group_supported = 0

    for pkg in packages:
        all_obs = list(pkg.get("proof_obligations", ()))
        supported = [item for item in all_obs if item.get("supported")]
        pkg_sup_count = len(supported)
        if pkg_sup_count <= max_supported_obligations:
            if group and group_supported + pkg_sup_count > max_supported_obligations:
                _flush_group()
            group.append(pkg)
            group_supported += pkg_sup_count
            continue

        _flush_group()
        unsupported = [item for item in all_obs if not item.get("supported")]
        num_chunks = math.ceil(pkg_sup_count / max_supported_obligations)
        base_sz, rem = divmod(pkg_sup_count, num_chunks)
        row_id = str(pkg.get("row_id", "row-0"))
        offset = 0
        for chunk_idx in range(num_chunks):
            sz = base_sz + (1 if chunk_idx < rem else 0)
            slice_sup = supported[offset : offset + sz]
            offset += sz
            slice_obs = [*slice_sup, *(unsupported if chunk_idx == 0 else ())]
            sub_pkg = _slice_package_obligations(pkg, slice_obs)
            if len(slice_sup) <= 1:
                planned.extend(
                    plan_parts(
                        (sub_pkg,),
                        estimate=estimate,
                        budget=budget,
                        max_supported_obligations=max_supported_obligations,
                    )
                )
                continue
            sub_view = assemble((sub_pkg,))
            sub_size = estimate(sub_view)
            if sub_size <= headroom_budget:
                planned.append(Part((sub_pkg,), sub_view, sub_size, True))
                continue
            sub_trimmed, sub_tiers, sub_after = trim(
                sub_view,
                estimate=estimate,
                budget=headroom_budget,
                before=sub_size,
            )
            if "trimmed" in sub_trimmed:
                sub_trimmed["trimmed"]["max_input_tokens"] = budget
            if sub_after <= headroom_budget and not {"excerpts", LOOKED_UP_TIER} & {*sub_tiers}:
                names = ", ".join(sub_tiers) if sub_tiers else "nothing trimmable"
                gap = (
                    f"input_budget: request estimate {sub_size} tokens exceeded max_input_tokens {budget}; trimmed "
                    f"{names} to {sub_after} tokens; omitted material stays reachable only through bounded "
                    "expansion by identity"
                )
                planned.append(Part((sub_pkg,), sub_trimmed, sub_after, True, {row_id: (gap,)}))
            else:
                planned.extend(
                    plan_parts(
                        (sub_pkg,),
                        estimate=estimate,
                        budget=budget,
                        max_supported_obligations=max_supported_obligations,
                    )
                )

    _flush_group()
    return planned


def _clone_part_resolver(resolver: EvidenceResolver) -> EvidenceResolver:
    if not hasattr(resolver, "__dict__") or not hasattr(resolver, "metrics"):
        return resolver
    cloned = copy.copy(resolver)
    cloned.metrics = {key: 0 for key in resolver.metrics}
    if hasattr(resolver, "_entity_cache"):
        cloned._entity_cache = dict(resolver._entity_cache)
    return cloned


def _close_part_resolver_thread_pool(resolver: Any) -> None:
    core = getattr(resolver, "core", None)
    close_thread = getattr(core, "_close_current_thread_pool", None)
    if callable(close_thread):
        close_thread()


def _part_reply(outcome: Mapping[str, Any]) -> Reply:
    if outcome.get("no_answer"):
        return Reply.MISSING
    if outcome["status"] == "reused":
        return Reply.STORED
    if outcome["status"] == PART_FAILED:
        return Reply.NO_CALL
    if not any(attempt.get("dispatched") for attempt in outcome["attempts"]):
        return Reply.NOT_ASKED
    # Everything else ended by an answer, if only by an unusable one or a refusal.
    return Reply.SPENT if outcome["status"] in {"input_budget", "execution_deadline"} else Reply.ANSWERED


def _of_both_asks(asks: Sequence[dict[str, Any]], kept: dict[str, Any], row_ids: Sequence[str]) -> dict[str, Any]:
    """``kept`` with the cost of all asks and with the answers that it lacks and another ask got."""
    if len(asks) < 2:
        return kept
    rows = {str(row["row_id"]): row for row in (kept["proposal"] or {}).get("results", ())}
    status = {row_id: kept.get("row_status", {}).get(row_id, kept["status"]) for row_id in row_ids}
    gaps, silent, used = dict(kept.get("split_gaps") or {}), set(kept.get("no_answer", ())), [kept]
    for other in reversed(asks):
        if other is kept or other["proposal"] is None:
            continue
        used.append(other)
        for row in other["proposal"]["results"]:
            row_id = str(row["row_id"])
            if row_id in rows and row_id not in silent:
                continue
            found = {item.get("obligation_id"): item for item in row.get("obligations", ())}
            found.update((item.get("obligation_id"), item) for item in rows.get(row_id, {}).get("obligations", ()))
            rows[row_id] = {**row, **rows.get(row_id, {}), "obligations": list(found.values())}
            if row_id not in other.get("no_answer", ()):
                silent.discard(row_id)
                gaps[row_id] = (other.get("split_gaps") or {}).get(row_id, [])
                status[row_id] = other.get("row_status", {}).get(row_id, other["status"])
    receipts = list(dict.fromkeys(item for ask in used for item in (
        ask.get("receipts") or ([ask["receipt"]] if ask.get("receipt") else ()))))
    merged = {**{key: ask[key] for ask in reversed(used) for key in ("stage_products", "unread_sources") if key in ask},
              **kept, "attempts": [attempt for ask in asks for attempt in ask["attempts"]],
              "retrieval_requests": sum(ask["retrieval_requests"] for ask in asks),
              "looked_up": [item for ask in asks for item in ask.get("looked_up", ())]}
    if len(used) == 1:
        return merged
    merged.pop("no_answer", None)
    errors = [f"{attempt['error_class']}: {attempt['error']}" for attempt in asks[-1]["attempts"] if attempt.get("error")]
    gaps.update((row_id, errors) for row_id in silent if not gaps.get(row_id))
    return {**merged, "proposal": {"schema": TURN_SCHEMA, "action": "final", "results": list(rows.values())},
            "row_status": status, "status": _merge_status([{"status": item} for item in status.values()]),
            "split_gaps": {key: items for key, items in gaps.items() if items},
            "answered_by": _merge_answered_by(used), "receipts": receipts,
            "receipt": receipts[0] if len(receipts) == 1 else None,
            "reuse_basis": [item for ask in used for item in ask.get("reuse_basis", ())],
            **({"no_answer": sorted(silent)} if silent else {})}


def investigate(*, repository_root: Path, run_root: Path, batch: Mapping[str, Any],
                packages: Sequence[Mapping[str, Any]], role: str, profile: Mapping[str, Any],
                settings: OwaspSettings, resolver: EvidenceResolver, infer: Infer,
                fallback_profile: Mapping[str, Any] | None = None,
                part_pool: PublicationThreadPoolExecutor | None = None,
                max_part_workers: int | None = None,
                attempt_id: str = "-", unit_id: str = "validation.assessment",
                response_remediation_attempts: int | None = None,
                avoid_models: Sequence[str] = (), outage_gate: OutageGate | None = None) -> dict[str, Any]:
    """Assess a batch in as many request-sized parts as its input budget needs (D-owasp_control_assessment-1).

    Each part is assembled once (shared evidence, component context and procedures by id), estimated
    with the real request, and split or trimmed by ``batching.plan_parts`` before any model call. Row
    statuses and gaps are reported per row so a trimmed or undispatched row names its own cause.
    After a refusal the fallback asks ``avoid_models`` last: they wrote the answers under review.
    """
    step_id, task_id = unit_id.split(".")
    log = PipelineLog(run_root)
    correlation = {"run_id": resolver.scope.run_id, "job_id": "job_owasp_control_assessment",
                   "attempt_id": attempt_id, "step_id": step_id, "task_id": task_id}
    guidance, text = _package_guidance(repository_root, run_root, batch, role, packages, settings.review_flow)
    budget = int(profile["max_input_tokens"])
    is_copilot_sdk = str(profile.get("provider") or "").strip() == "copilot-sdk"
    plan_budget = max(1, (budget * 3) // 4) if (is_copilot_sdk and budget >= 16_000) else budget

    def estimate(view: Mapping[str, Any]) -> int:
        # Size staged parts against the evidence-bearing turns; for wire-compacted transports,
        # measure the actual wire-encoded request rather than held-in-Python routing/hash metadata.
        from appsec_review.inference.wire_codec import encode_request_for_wire
        stages = (Stage.ELABORATE, Stage.CONCLUDE) if settings.review_flow is ReviewFlow.STAGED else (None,)
        cleaned = _clean(view)
        vals = []
        for stage in stages:
            req = _request(view, batch=batch, role=role, guidance=guidance, text=text,
                           profile=profile, settings=settings, transcript=(), queries=0,
                           turn=0, retry=0, part=None, stage=stage, cleaned_body=cleaned)
            if is_copilot_sdk:
                wire_req, _ = encode_request_for_wire(req)
                vals.append(estimate_tokens(wire_req))
            else:
                vals.append(estimate_tokens(req))
        return max(vals)

    rescue_profile = _resolve_rescue_profile(profile, fallback_profile, role=role)
    persona_hint = str((batch.get("assignment") or {}).get("persona") or "")
    effective_max_obligations = _effective_max_obligations_per_part(
        profile,
        settings,
        role=role,
        persona=persona_hint,
    )
    parts = _plan_packed_parts(
        packages,
        estimate=estimate,
        budget=plan_budget,
        max_supported_obligations=effective_max_obligations,
    )
    outcomes_by_index: dict[int, dict[str, Any]] = {}
    part_metrics_by_index: dict[int, Mapping[str, int]] = {}
    dispatchable_indices = [idx for idx, part in enumerate(parts) if part.dispatch]

    def _contained_part(idx: int, part_resolver: EvidenceResolver) -> dict[str, Any]:
        """One part's outcome. A part that the provider did not answer is asked once more, see ``OutageGate``."""
        if outage_gate is None:
            return _asked_part(idx, part_resolver)
        asks: list[dict[str, Any]] = []

        def ask() -> dict[str, Any]:
            asks.append(_asked_part(idx, part_resolver))
            return asks[-1]

        name = "/".join((batch["batch_id"], role, str(profile["model"]), *parts[idx].row_ids[:1], str(idx)))
        models = tuple((str(asked["provider"]), str(asked["model"]), str(asked["reasoning"]))
                       for asked in (profile, rescue_profile) if asked is not None)
        kept = outage_gate.ask(name, ask, _part_reply, models=models)
        return _of_both_asks(asks, kept, parts[idx].row_ids)

    def _asked_part(idx: int, part_resolver: EvidenceResolver) -> dict[str, Any]:
        """One part's outcome; a failure of its own leaves its rows unassessed and its siblings running."""
        spent: list[dict[str, Any]] = []
        try:
            return _investigate_part(
                parts[idx], number=idx, parts=len(parts), run_root=run_root, batch=batch, role=role,
                profile=profile, settings=settings, resolver=part_resolver, infer=infer, guidance=guidance,
                text=text, log=log, correlation=correlation, rescue_profile=rescue_profile,
                response_remediation_attempts=response_remediation_attempts, avoid_models=avoid_models, spent=spent)
        except Exception as error:
            if not containable_failure(error):
                raise
            reason, row_ids = error_text(error), list(parts[idx].row_ids)
            log.write("OWASP_PART_FAILED", **correlation, details={
                "batch_id": batch["batch_id"], "role": role, "part": idx, "row_ids": row_ids,
                "error_class": type(error).__name__, "error": reason})
            for attempt in spent:
                attempt.setdefault("outcome", PART_FAILED)
            return {"status": PART_FAILED, "proposal": None, "attempts": spent, "retrieval_requests": 0,
                    "split_gaps": {row_id: [reason] for row_id in row_ids}}

    def _run_one_part(idx: int) -> tuple[dict[str, Any], Mapping[str, int] | None]:
        part_resolver = _clone_part_resolver(resolver)
        try:
            out = _contained_part(idx, part_resolver)
            metrics_snap = (
                dict(part_resolver.metrics)
                if part_resolver is not resolver and hasattr(part_resolver, "metrics")
                else None
            )
            return out, metrics_snap
        finally:
            if part_resolver is not resolver:
                _close_part_resolver_thread_pool(part_resolver)

    if part_pool is not None:
        if dispatchable_indices:
            cancel_event = threading.Event()

            def _run_pooled_part(idx: int) -> tuple[dict[str, Any], Mapping[str, int] | None] | None:
                if cancel_event.is_set():
                    return None
                return _run_one_part(idx)

            fut_by_idx = {idx: part_pool.submit(_run_pooled_part, idx) for idx in dispatchable_indices}
            pending = set(fut_by_idx.values())
            first_exc: BaseException | None = None
            while pending:
                done, pending = wait(pending, return_when=FIRST_EXCEPTION)
                for fut in done:
                    if fut.cancelled():
                        continue
                    exc = fut.exception()
                    if exc is not None and first_exc is None:
                        first_exc = exc
                if first_exc is not None:
                    cancel_event.set()
                    for fut in pending:
                        fut.cancel()
                    if pending:
                        wait(pending)
                    break
            if first_exc is not None:
                raise first_exc
            for idx, fut in fut_by_idx.items():
                res_pair = fut.result()
                assert res_pair is not None
                out, metrics_snap = res_pair
                outcomes_by_index[idx] = out
                if metrics_snap is not None:
                    part_metrics_by_index[idx] = metrics_snap
    else:
        effective_part_workers = _effective_part_workers(profile, max_part_workers=max_part_workers)
        if len(parts) <= 1 or len(dispatchable_indices) <= 1 or effective_part_workers <= 1:
            for idx in dispatchable_indices:
                outcomes_by_index[idx] = _contained_part(idx, resolver)
        else:
            part_worker_count = min(len(parts), len(dispatchable_indices), effective_part_workers)
            part_queue: deque[int] = deque(dispatchable_indices)
            part_queue_lock = threading.Lock()
            cancel_event = threading.Event()

            def _part_worker_loop() -> tuple[dict[int, dict[str, Any]], dict[int, Mapping[str, int]]]:
                local_outcomes: dict[int, dict[str, Any]] = {}
                local_metrics: dict[int, Mapping[str, int]] = {}
                while not cancel_event.is_set():
                    with part_queue_lock:
                        if not part_queue or cancel_event.is_set():
                            return local_outcomes, local_metrics
                        idx = part_queue.popleft()
                    out, metrics_snap = _run_one_part(idx)
                    local_outcomes[idx] = out
                    if metrics_snap is not None:
                        local_metrics[idx] = metrics_snap
                return local_outcomes, local_metrics

            with PublicationThreadPoolExecutor(
                max_workers=part_worker_count,
                thread_name_prefix="owasp-part",
            ) as local_pool:
                futures = [local_pool.submit(_part_worker_loop) for _ in range(part_worker_count)]
                pending = set(futures)
                first_exc = None
                while pending:
                    done, pending = wait(pending, return_when=FIRST_EXCEPTION)
                    for fut in done:
                        if fut.cancelled():
                            continue
                        exc = fut.exception()
                        if exc is not None and first_exc is None:
                            first_exc = exc
                    if first_exc is not None:
                        cancel_event.set()
                        with part_queue_lock:
                            part_queue.clear()
                        for fut in pending:
                            fut.cancel()
                        break
                if first_exc is not None:
                    raise first_exc
                for fut in futures:
                    sub_outcomes, sub_metrics = fut.result()
                    outcomes_by_index.update(sub_outcomes)
                    part_metrics_by_index.update(sub_metrics)

    outcomes: list[dict[str, Any]] = []
    outcomes_by_row: dict[str, list[dict[str, Any]]] = {}
    row_gaps: dict[str, list[str]] = {}
    for number, part in enumerate(parts):
        for row_id, gaps in part.gaps.items():
            row_gaps.setdefault(row_id, []).extend(gaps)
        if not part.dispatch:
            outcome = {"status": "input_budget", "proposal": None, "attempts": [], "retrieval_requests": 0,
                       "estimate": part.estimate}
            log.write("OWASP_MODEL_ATTEMPT", **correlation, details={
                "batch_id": batch["batch_id"], "role": role, "outcome": "input_budget", "dispatched": False,
                "input_tokens_estimated": part.estimate, "estimated_input_tokens": part.estimate,
                "input_tokens": None, "output_tokens": None, "cache_tokens": None, "input_estimate_delta": None,
                "max_input_tokens": budget, "part": number,
                "row_ids": list(part.row_ids)})
        else:
            outcome = outcomes_by_index[number]
            if number in part_metrics_by_index and hasattr(resolver, "metrics"):
                for m_key, m_val in part_metrics_by_index[number].items():
                    resolver.metrics[m_key] = resolver.metrics.get(m_key, 0) + m_val
        outcomes.append(outcome)
        split_gaps = outcome.get("split_gaps") or {}
        for row_id, g_items in split_gaps.items():
            row_gaps.setdefault(row_id, []).extend(g_items)
        for row_id in part.row_ids:
            outcomes_by_row.setdefault(row_id, []).append(outcome)
            if outcome["proposal"] is None and not split_gaps:
                row_gaps.setdefault(row_id, []).extend(
                    f"{attempt['error_class']}: {attempt['error']}"
                    for attempt in outcome["attempts"] if attempt.get("error"))
    row_status = {row_id: _merge_status([
        {"status": item.get("row_status", {}).get(row_id, item["status"])} for item in items])
        for row_id, items in outcomes_by_row.items()}
    merged_rows: dict[str, dict[str, Any]] = {}
    for outcome in outcomes:
        if outcome["proposal"] is None:
            continue
        for row in outcome["proposal"]["results"]:
            rid = str(row["row_id"])
            if rid not in merged_rows:
                merged_rows[rid] = {**row, "obligations": list(row.get("obligations", ()))}
            else:
                seen_ids = {item.get("obligation_id") for item in merged_rows[rid]["obligations"]}
                merged_rows[rid]["obligations"].extend(
                    item for item in row.get("obligations", ()) if item.get("obligation_id") not in seen_ids
                )
    results = list(merged_rows.values())
    proposal = ({"schema": TURN_SCHEMA, "action": "final", "results": results}
                if any(outcome["proposal"] is not None for outcome in outcomes) else None)
    receipts = [
        item
        for outcome in outcomes
        for item in (outcome.get("receipts") or ([outcome["receipt"]] if outcome.get("receipt") else ()))
    ]
    value: dict[str, Any] = {
        "status": _merge_status(outcomes) if outcomes else "succeeded", "proposal": proposal,
        "review_flow": settings.review_flow.value,
        "attempts": [item for outcome in outcomes for item in outcome["attempts"]],
        "guidance": guidance, "retrieval_requests": sum(outcome["retrieval_requests"] for outcome in outcomes),
        "receipt": receipts[0] if len(receipts) == 1 else None, "receipts": receipts,
        "parts": [{"row_ids": list(part.row_ids), "input_tokens_estimated": part.estimate,
                   **({"stage_products": outcome["stage_products"]} if "stage_products" in outcome else {}),
                   **({"stage_receipt": outcome["receipt"]} if
                      settings.review_flow is ReviewFlow.STAGED and outcome.get("receipt") else {}),
                   **_calibration(outcome["attempts"]),
                   **({"unread_sources": outcome["unread_sources"]} if outcome.get("unread_sources") else {}),
                   **({"no_answer": outcome["no_answer"]} if outcome.get("no_answer") else {}),
                   "dispatch": part.dispatch, "trimmed": part.view.get("trimmed"), "status": outcome["status"]}
                  for part, outcome in zip(parts, outcomes, strict=True)],
        "row_status": row_status, "row_gaps": {key: sorted(set(item)) for key, item in row_gaps.items()},
        "answered_by": _merge_answered_by(outcomes),
        "looked_up": [item for outcome in outcomes for item in outcome.get("looked_up", ())],
    }
    if value["status"] == "reused":
        value["reuse_basis"] = [item for outcome in outcomes for item in outcome.get("reuse_basis", [])]
    return value


def _publish_receipt(run_root: Path, receipt: Path, payload: bytes, *, key: str) -> Path:
    """Save an answer; one that differs from an earlier, unusable answer is saved beside it."""
    try:
        publish_named(run_root, receipt, payload, namespace="owasp-shard", computation={"key": key})
    except ValueError as error:
        if "immutable shared artifact conflicts" not in str(error):
            raise
        receipt = receipt.with_name(f"{key}.{hashlib.sha256(payload).hexdigest()[:12]}.json")
        publish_named(run_root, receipt, payload, namespace="owasp-shard", computation={"key": key})
    return receipt


def _investigate_part(part: Part, *, number: int, parts: int, run_root: Path, batch: Mapping[str, Any],
                      role: str, profile: Mapping[str, Any], settings: OwaspSettings,
                      resolver: EvidenceResolver, infer: Infer, guidance: Mapping[str, str], text: str,
                      log: PipelineLog, correlation: Mapping[str, Any],
                      rescue_profile: Mapping[str, Any] | None = None,
                      primary_profile: Mapping[str, Any] | None = None,
                      prior_attempts: Sequence[Mapping[str, Any]] = (),
                      is_rescue: bool = False,
                      part_label: int | str | None = None,
                      response_remediation_attempts: int | None = None,
                      avoid_models: Sequence[str] = (),
                      refused_by: frozenset[str] = frozenset(),
                      ask_refused: bool = True,
                      spent: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """``spent`` receives every attempt as it is made, so that a part which ends by an exception keeps its cost."""
    spent = [] if spent is None else spent
    packages = part.packages
    key = _receipt_key(
        packages, part, guidance=guidance, profile=profile, settings=settings,
        primary_profile=primary_profile if is_rescue else None,
    )
    lookup_keys = [key]
    if not is_rescue and rescue_profile is not None:
        lookup_keys.append(
            _receipt_key(
                packages, part, guidance=guidance, profile=rescue_profile,
                settings=settings, primary_profile=profile,
            )
        )
    from appsec_review.storage.shared import current as _current_shared
    _active = _current_shared()
    _attempt = correlation.get("attempt_id")
    if not isinstance(_attempt, str) or not _attempt or _attempt == "-":
        _attempt = _active.attempt_id if _active is not None else None
    _whole_job = False
    if _active is not None:
        try:
            _whole_job = _active.claim().get("recovery_boundary") == "whole_job"
        except (ValueError, KeyError, OSError):
            _whole_job = False
    _receipt_rel = (
        f"data/indexes/owasp/receipts/{_attempt}/{key}.json"
        if _attempt else f"data/indexes/owasp/receipts/{key}.json"
    )
    receipt = safe_path(run_root, _receipt_rel)
    is_copilot_sdk = str(profile.get("provider") or "").strip() == FALLBACK_PROVIDER
    max_tokens = int(profile["max_input_tokens"])
    part_tag: int | str | None = part_label if part_label is not None else (number if parts > 1 else None)
    attempts: list[dict[str, Any]] = []
    split_budget = (
        max(1, (max_tokens * 3) // 4)
        if (is_copilot_sdk and max_tokens >= 16_000)
        else max_tokens
    )

    def _estimate_split_view(candidate_view: Mapping[str, Any]) -> int:
        from appsec_review.inference.wire_codec import encode_request_for_wire as _enc_split

        split_stages = (
            (Stage.ELABORATE, Stage.CONCLUDE)
            if settings.review_flow is ReviewFlow.STAGED
            else (None,)
        )
        cleaned_split = _clean(candidate_view)
        vals = []
        for split_stage in split_stages:
            split_req = _request(
                candidate_view,
                batch=batch,
                role=role,
                guidance=guidance,
                text=text,
                profile=profile,
                settings=settings,
                transcript=(),
                queries=0,
                turn=0,
                retry=0,
                part=None,
                stage=split_stage,
                cleaned_body=cleaned_split,
                rescue=is_rescue,
            )
            vals.append(
                estimate_tokens(_enc_split(split_req)[0])
                if is_copilot_sdk
                else estimate_tokens(split_req)
            )
        return max(vals)

    def _halves() -> list[Part] | None:
        return halve_part(part, estimate=_estimate_split_view, budget=split_budget)

    def _run_halves(sub_parts: Sequence[Part]) -> dict[str, Any]:
        merged = _run_parts([(f"{sub_idx}", sub_part) for sub_idx, sub_part in enumerate(sub_parts)])
        return {**merged, "status": "succeeded" if merged["status"] == "reused" and attempts else merged["status"],
                "attempts": [*attempts, *merged["attempts"]], "looked_up": [*looked_up, *merged["looked_up"]],
                "retrieval_requests": queries + merged["retrieval_requests"]}

    def _run_parts(labelled: Sequence[tuple[str, Part]], **changes: Any) -> dict[str, Any]:
        sub_parts = [sub_part for _, sub_part in labelled]
        sub_outcomes: list[dict[str, Any]] = []
        for label, sub_part in labelled:
            sub_label = f"{number if part_tag is None else part_tag}.{label}"
            if not sub_part.dispatch:
                log.write(
                    "OWASP_MODEL_ATTEMPT",
                    **correlation,
                    details={
                        "batch_id": batch["batch_id"],
                        "role": role,
                        "outcome": "input_budget",
                        "dispatched": False,
                        "input_tokens_estimated": sub_part.estimate,
                        "estimated_input_tokens": sub_part.estimate,
                        "input_tokens": None,
                        "output_tokens": None,
                        "cache_tokens": None,
                        "input_estimate_delta": None,
                        "max_input_tokens": max_tokens,
                        "part": number,
                        "row_ids": list(sub_part.row_ids),
                    },
                )
                sub_outcomes.append(
                    {
                        "status": "input_budget",
                        "proposal": None,
                        "attempts": [],
                        "retrieval_requests": 0,
                        "estimate": sub_part.estimate,
                    }
                )
            else:
                sub_outcomes.append(
                    _investigate_part(
                        sub_part,
                        number=number,
                        parts=max(parts, len(sub_parts)),
                        run_root=run_root,
                        batch=batch,
                        role=role,
                        settings=settings,
                        resolver=resolver,
                        infer=infer,
                        guidance=guidance,
                        text=text,
                        log=log,
                        correlation=correlation,
                        primary_profile=primary_profile,
                        is_rescue=is_rescue,
                        part_label=sub_label,
                        response_remediation_attempts=response_remediation_attempts,
                        avoid_models=avoid_models,
                        spent=spent,
                        **{"profile": profile, "rescue_profile": rescue_profile, "refused_by": refused_by,
                           "ask_refused": ask_refused, **changes},
                    )
                )
        merged_sub_rows: dict[str, dict[str, Any]] = {}
        for sub_out in sub_outcomes:
            if sub_out["proposal"] is None:
                continue
            for row in sub_out["proposal"]["results"]:
                rid = str(row["row_id"])
                if rid not in merged_sub_rows:
                    merged_sub_rows[rid] = {**row, "obligations": list(row.get("obligations", ()))}
                else:
                    seen_ids = {item.get("obligation_id") for item in merged_sub_rows[rid]["obligations"]}
                    merged_sub_rows[rid]["obligations"].extend(
                        item for item in row.get("obligations", ()) if item.get("obligation_id") not in seen_ids
                    )
        merged_sub_proposal = (
            {"schema": TURN_SCHEMA, "action": "final", "results": list(merged_sub_rows.values())}
            if any(sub_out["proposal"] is not None for sub_out in sub_outcomes)
            else None
        )
        sub_status = _merge_status(sub_outcomes)
        statuses_by_row: dict[str, list[dict[str, Any]]] = {}
        for sub_part, sub_out in zip(sub_parts, sub_outcomes, strict=True):
            for rid in sub_part.row_ids:
                statuses_by_row.setdefault(rid, []).append(
                    {"status": sub_out.get("row_status", {}).get(rid, sub_out["status"])})
        sub_receipts = [
            r
            for sub_out in sub_outcomes
            for r in (
                sub_out.get("receipts")
                or ([sub_out["receipt"]] if sub_out.get("receipt") else ())
            )
        ]
        split_gaps: dict[str, list[str]] = {}
        for sub_part, sub_out in zip(sub_parts, sub_outcomes, strict=True):
            for rid, g_items in sub_part.gaps.items():
                split_gaps.setdefault(rid, []).extend(g_items)
            for rid, g_items in (sub_out.get("split_gaps") or {}).items():
                split_gaps.setdefault(rid, []).extend(g_items)
            if sub_out["proposal"] is None and not sub_out.get("split_gaps"):
                errs = [
                    f"{att['error_class']}: {att['error']}"
                    for att in sub_out["attempts"]
                    if att.get("error")
                ]
                for rid in sub_part.row_ids:
                    split_gaps.setdefault(rid, []).extend(errs)
        return {
            "status": sub_status,
            "proposal": merged_sub_proposal,
            "attempts": [item for sub_out in sub_outcomes for item in sub_out["attempts"]],
            "receipt": sub_receipts[0] if len(sub_receipts) == 1 else None,
            "receipts": sub_receipts,
            "retrieval_requests": sum(sub_out["retrieval_requests"] for sub_out in sub_outcomes),
            "row_status": {rid: _merge_status(items) for rid, items in statuses_by_row.items()},
            "answered_by": _merge_answered_by(sub_outcomes),
            "looked_up": [item for sub_out in sub_outcomes for item in sub_out.get("looked_up", ())],
            "unread_sources": sum(sub_out.get("unread_sources", 0) for sub_out in sub_outcomes),
            **({"no_answer": sorted(silent)} if (
                silent := {row_id for sub_out in sub_outcomes for row_id in sub_out.get("no_answer", ())}) else {}),
            **({"split_gaps": split_gaps} if split_gaps else {}),
            **(
                {"reuse_basis": [item for sub_out in sub_outcomes for item in sub_out.get("reuse_basis", [])]}
                if sub_status == "reused"
                else {}
            ),
        }

    def _fallback_models() -> list[str]:
        """The refusal fallback without the models that refused these questions, the assessor's model last."""
        listed = [model for model in resolve_refusal_fallback_models(run_root=run_root)
                  if _model_name(model) not in refused_by]
        return sorted(listed, key=lambda model: _model_name(model) in avoid_models)

    def _ask_refused_again(outcome: dict[str, Any], made: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        """Keep the answers that a reply gives and ask the other models, in turn, only the questions it refused.

        A model that fails is passed over like one that refuses; what stays open keeps the reason of each.
        """
        refused = _refused_questions(outcome["proposal"])
        if not refused:
            return outcome
        first = _join_refusals({"by": _answer_models(made)["asked"], "failed": {}}, _refusals(made))
        still_open = {row_id: dict.fromkeys(items, first) for row_id, items in refused.items()}
        tried: set[str] = set()
        asked: list[Part] = []
        while still_open and ask_refused and is_copilot_sdk and not safety.active():
            for items in still_open.values():
                for known in items.values():
                    tried.update([*known["by"], *known["failed"]])
            others = [model for model in _fallback_models() if _model_name(model) not in tried]
            if not others:
                break
            tried.add(_model_name(others[0]))
            sub_parts = plan_parts([_slice_package_obligations(package, [
                item for item in package["proof_obligations"] if item["obligation_id"] in still_open[package["row_id"]]])
                for package in packages if package["row_id"] in still_open],
                estimate=_estimate_split_view, budget=split_budget)
            again = _run_parts([(f"{REFUSED}{index}", sub_part) for index, sub_part in enumerate(sub_parts, len(asked))],
                               profile=fallback_profile(profile, others[0]), rescue_profile=None, ask_refused=False,
                               refused_by=refused_by | tried - {_model_name(others[0])})
            asked.extend(sub_parts)
            given = {(str(row["row_id"]), item["obligation_id"])
                     for row in (again["proposal"] or {"results": ()})["results"] for item in row["obligations"]}
            left: dict[str, dict[str, Any]] = {}
            for row_id, items in still_open.items():
                errors = [item for item in again["attempts"] if row_id in item.get("row_ids", ()) and item.get("error")]
                reason = str(errors[-1]["error_class"] if errors else again["row_status"].get(row_id, again["status"]))
                for identity, known in items.items():
                    now = again["answered_by"].get(row_id, {}).get(identity, {}).get("refused")
                    if now is None and (row_id, identity) in given:
                        continue
                    left.setdefault(row_id, {})[identity] = _join_refusals(
                        known, now or {"by": [], "failed": {_model_name(others[0]): reason}})
            still_open = left
            failures = {f"{item['error_class']}: {item['error']}" for item in again["attempts"] if item.get("error")}
            split_gaps = {key: list(items) for key, items in outcome.get("split_gaps", {}).items()}
            for row_id, items in again.get("split_gaps", {}).items():
                # A failed call is no gap: another model answers, or the question names the failure itself.
                if kept := [item for item in items if item not in failures]:
                    split_gaps.setdefault(row_id, []).extend(kept)
            outcome = {
                **outcome,
                "status": "reused" if outcome["status"] == again["status"] == "reused" else "succeeded",
                "answered_by": {row_id: {**items, **again["answered_by"].get(row_id, {})}
                                for row_id, items in outcome["answered_by"].items()},
                "proposal": _with_answers(outcome["proposal"], again["proposal"] or {"results": ()}),
                "receipt": None,
                "receipts": [*(outcome.get("receipts") or [outcome["receipt"]]), *again["receipts"]],
                **{key: [*outcome.get(key, ()), *again.get(key, ())]
                   for key in ("attempts", "looked_up", "reuse_basis")},
                "retrieval_requests": outcome["retrieval_requests"] + again["retrieval_requests"],
                "unread_sources": outcome.get("unread_sources", 0) + again["unread_sources"],
                **({"split_gaps": split_gaps} if split_gaps else {})}
        return {**outcome, "answered_by": {
            row_id: {identity: {**models, "refused": still_open[row_id][identity]}
                     if identity in still_open.get(row_id, {}) else models for identity, models in items.items()}
            for row_id, items in outcome["answered_by"].items()}}

    _receipt_candidates: list[tuple[str, Path]] = []
    for _lkey in lookup_keys:
        _lrel = (
            f"data/indexes/owasp/receipts/{_attempt}/{_lkey}.json"
            if _attempt else f"data/indexes/owasp/receipts/{_lkey}.json"
        )
        _lpath = safe_path(run_root, _lrel)
        _receipt_candidates.append((_lkey, _lpath))
        _receipt_candidates.extend((_lkey, _other) for _other in sorted(_lpath.parent.glob(f"{_lkey}.*.json")))
        if not _whole_job:
            _receipts_root = safe_path(run_root, "data/indexes/owasp/receipts")
            if _receipts_root.is_dir():
                for _candidate in sorted([*_receipts_root.glob(f"*/{_lkey}.json"),
                                          *_receipts_root.glob(f"*/{_lkey}.*.json")], reverse=True):
                    if (_lkey, _candidate) not in _receipt_candidates:
                        _receipt_candidates.append((_lkey, _candidate))
            _legacy_receipt = safe_path(run_root, f"data/indexes/owasp/receipts/{_lkey}.json")
            if (_lkey, _legacy_receipt) not in _receipt_candidates:
                _receipt_candidates.append((_lkey, _legacy_receipt))
    for _expected_key, _candidate in _receipt_candidates:
        if not _candidate.is_file():
            continue
        consume_named(run_root, _candidate, namespace="owasp-shard")
        cached = json.loads(_candidate.read_text(encoding="utf-8"))
        if (cached.get("key") != _expected_key or cached.get("mode") != "assessment"
                or cached.get("review_flow", ReviewFlow.DIRECT.value) != settings.review_flow):
            raise ReceiptIntegrityError("OWASP reuse receipt has incompatible mode or identity")
        try:
            validate_final(cached["proposal"], packages, settings)
            proposal = _rebind(cached["proposal"], resolver, packages)
            validate_final(proposal, packages, settings)
        except (ValueError, KeyError, OSError) as exc:
            # A changed reference is a reuse denial, never permission to copy prior conclusions.
            resolver.metrics["denials"] += 1
            log.write("OWASP_REUSE_DENIED", **correlation, details={
                "batch_id": batch["batch_id"], "role": role, "error_class": type(exc).__name__,
                "error": error_text(exc), "receipt_path": _candidate.relative_to(run_root).as_posix()})
            continue
        else:
            log.write("OWASP_MODEL_REUSED", **correlation, details={
                "batch_id": batch["batch_id"], "role": role, "receipt_sha256": file_sha256(_candidate),
                "receipt_path": _candidate.relative_to(run_root).as_posix(),
                "guidance_bundle_sha256": guidance["bundle_sha256"], "new_model_calls": 0})
            return _ask_refused_again({
                "status": "reused", "proposal": proposal, "attempts": [],
                "receipt": _candidate.relative_to(run_root).as_posix(),
                "retrieval_requests": 0, "reuse_basis": cached["attempts"],
                "answered_by": _answered_by(proposal, cached["attempts"], cached.get("answered_in_turn"),
                                            cached.get("callers_given") or _callers_given_before(cached, part, resolver, settings)),
                "looked_up": cached.get("looked_up", [])}, cached["attempts"])
    staged = StagedReview(obligation_scope(part.view)) if settings.review_flow is ReviewFlow.STAGED else None
    transcript: list[Mapping[str, Any]] = []
    # Expansion stays bound to the part's own accepted evidence, including material trimmed from the request.
    allowed = {item["reference"]["source_identity"]: package["component"]["component_id"]
               for package in packages for item in package["evidence_references"]}
    for package in packages:
        for identity in reading_order(package):
            allowed.setdefault(identity, package["component"]["component_id"])
        for entries in package.get(REACHED, {}).values():
            for entry in entries:
                if entry["readable"]:
                    allowed.setdefault(entry["identity"], package["component"]["component_id"])
        for identity in _readable_callers(package, package.get(KNOWN_CALLERS, ())):
            allowed.setdefault(identity, package["component"]["component_id"])
    queries = 0
    refunded = 0  # Reads that were not returned for lack of room; they may be asked again.
    unread = UnreadSource()
    looked_up: list[dict[str, Any]] = []
    # An answer that named readable source as missing: kept while that source is read.
    answered: Mapping[str, Any] | None = None
    answered_in: dict[str, dict[str, int]] = {}  # The turn of each answer in it, by row and question.
    callers_given: dict[str, dict[str, list[str]]] = {}  # The known callers whose code each answer had.
    follow_ups = 0
    opened: dict[str, Any] = {}
    before_reading: list[Mapping[str, Any]] = []  # The staged flow's transcript with the assessment it held back.
    terminal = "turn_limit"
    unanswered = False
    policy = RetryPolicy(int(profile["retries"]) + 1, True, True, True)
    from appsec_review.inference import PROVIDERS as _INF_PROVIDERS
    if safety.active():
        eff_remediation_attempts = 0
    elif response_remediation_attempts is not None:
        eff_remediation_attempts = resolve_response_remediation_attempts(
            response_remediation_attempts, settings=settings, run_root=run_root
        )
    elif int(profile["retries"]) <= 0:
        eff_remediation_attempts = 0
    elif isinstance(profile, Mapping) and "response_remediation_attempts" in profile:
        eff_remediation_attempts = resolve_response_remediation_attempts(
            profile.get("response_remediation_attempts"), settings=settings, run_root=run_root
        )
    elif str(profile.get("provider") or "").strip() not in _INF_PROVIDERS:
        eff_remediation_attempts = int(profile["retries"])
    else:
        eff_remediation_attempts = resolve_response_remediation_attempts(
            None, settings=settings, run_root=run_root
        )
    bonus_compaction_calls = 1 if policy.attempts == 1 else 0
    initial_reasoning = str(profile.get("reasoning") or "").strip().lower()
    bonus_stepdown_calls = (
        2
        if initial_reasoning in HIGH_REASONING_EFFORTS
        else 1
        if initial_reasoning == "medium"
        else 0
    )
    engine = Execution(
        timeout_seconds=max(
            1,
            int(profile["timeout_seconds"])
            * max(1, settings.max_turns * policy.attempts + bonus_compaction_calls + bonus_stepdown_calls),
        ),
        max_calls=settings.max_turns * policy.attempts + 1 + bonus_stepdown_calls,
        context=CallContext(run_root, **correlation, batch_id=str(batch["batch_id"])),
    )
    if avoid_models or refused_by:
        listed = resolve_refusal_fallback_models(run_root=run_root)
        ordered = _fallback_models()
        if ordered != list(listed):
            engine.refusals = RefusalFallback(ordered, context=engine.context)
    current_view = part.view
    cleaned_current_view = _clean(current_view)
    cleaned_consider_view = _clean(question_view(current_view)) if staged else None
    turn_trim_budget = (max_tokens * 4) // 5 if (is_copilot_sdk and max_tokens >= 16_000) else max_tokens
    min_requests = _min_requests_per_turn(settings)
    max_requests = _max_requests_per_turn(settings)
    compaction_retries_used = 0
    output_cap_stepdowns_used = 0
    output_cap_reasoning_override: str | None = None
    refused = False
    rounds, turn = _round_limit(settings, role), -1

    def _measure_request(candidate_request: ReviewModelRequest) -> int:
        if is_copilot_sdk:
            from appsec_review.inference.wire_codec import encode_request_for_wire as _enc_wire
            return estimate_tokens(_enc_wire(candidate_request)[0])
        return estimate_tokens(candidate_request)

    def _fit_reads(asked: Mapping[str, Any], answers: Sequence[Mapping[str, Any]], *, cell_id: str,
                   can_read_again: bool, ranks: Sequence[int] | None = None) -> TurnReads:
        """Keep this turn's answers within the budget the next request is checked against."""
        reserve = 0
        if staged:
            # The conclusion also carries the assessment that is still to be written.
            statements = count_supported_obligations(packages) * (min(settings.max_text_chars, 1_200) + 300)
            reserve = min(tokens_of(statements), turn_trim_budget // 10)

        def measure(view: Mapping[str, Any], given: Sequence[Mapping[str, Any]],
                    evidence: Sequence[Mapping[str, Any]]) -> int:
            if staged:
                probe = replace(staged, products=list(staged.products), references=dict(staged.references))
                probe.gather(view, asked["requests"], given)
                added = (probe.products[-1], {"evidence": list(evidence)})
            else:
                added = ({"request": asked}, {"evidence": list(evidence)})
            cleaned = cleaned_current_view if view is current_view else _clean(view)
            return reserve + _measure_request(_request(
                view, batch=batch, role=role, guidance=guidance, text=text, profile=profile, settings=settings,
                transcript=[*transcript, *added], queries=queries, turn=min(turn + 1, rounds - 1), rounds=rounds,
                retry=0, part=part_tag, stage=Stage.CONCLUDE if staged else None, cleaned_body=cleaned,
                rescue=is_rescue))

        def narrow(answer: Mapping[str, Any], last: int) -> dict[str, Any]:
            reference = answer["reference"]
            locator = {**reference["locator"], "lines": [reference["locator"]["lines"][0], last]}
            with retrieval_caller(job_id="job_owasp_control_assessment", caller_kind="owasp_assessment",
                                  cell_id=cell_id, role=role, turn=turn):
                return _clean(resolver.materialize(reference["source_identity"], component_id=reference["component_id"],
                                                   locator=locator, max_lines=settings.max_source_lines))

        return fit_turn(answers, view=current_view, limit=turn_trim_budget, can_read_again=can_read_again,
                        wire=is_copilot_sdk, measure=measure, narrow=narrow, ranks=ranks)

    def _focus_reads(requests: Sequence[Mapping[str, Any]], answers: Sequence[Mapping[str, Any]], *, cell_id: str,
                     can_read_again: bool, cut_only: bool) -> FocusedReads | None:
        """Choose the lines of long files that this part's questions are about; None when nothing needs it."""
        def read(identity: str, locators: list[dict[str, Any]]) -> list[dict[str, Any]]:
            with retrieval_caller(job_id="job_owasp_control_assessment", caller_kind="owasp_assessment",
                                  cell_id=cell_id, role=role, turn=turn):
                return _clean(resolver.materialize_each(identity, component_id=allowed[identity], locators=locators,
                                                        max_lines=settings.max_source_lines))

        return ReadFocus.of(packages, transcript).apply(
            requests, answers, cut_only=cut_only, can_read_again=can_read_again,
            max_lines=settings.max_source_lines, open_source=resolver.source_text, read=read)

    def _open(identity: str) -> Any:
        if identity not in opened:
            opened[identity] = resolver.source_text(identity)
        return opened[identity]

    def _named_as_missing(final: Mapping[str, Any]) -> Missing:
        final = _with_callers_to_read(final, packages, callers_given)
        return Missing(missing_source(
            final, packages, current_view["evidence"].values(), transcript, allowed,
            open_source=_open, max_lines=settings.max_source_lines,
            most=min(max_requests, settings.max_queries - queries + refunded)),
            _clean(missing_definitions(final, packages, getattr(resolver, "definitions", None), listed=allowed,
                                       transcript=transcript, open_source=_open, given=callers_given,
                                       whole=getattr(resolver, "whole_source", None))))

    def _one_more_turn(needed: int) -> None:
        """Room to answer again after the reading, also when the settings leave no turn for it."""
        nonlocal rounds
        if needed > rounds:
            rounds = needed
            engine.extend_for_remediation(extra_calls=1, extra_timeout_seconds=int(profile["timeout_seconds"]))

    def _keep_first_assessment() -> bool:
        """Conclude from the assessment that was held back when there is no second one."""
        nonlocal terminal
        if not staged or not staged.rereading:
            return False
        staged.keep_held()
        transcript[:] = before_reading
        terminal = "turn_limit"
        return True

    def _with_earlier(final: Mapping[str, Any]) -> Mapping[str, Any]:
        """The final with the earlier answer to each question that the reading in between did not open again."""
        nonlocal answered_in, callers_given
        now = {row["row_id"]: {item["obligation_id"]: turn for item in row["obligations"]} for row in final["results"]}
        given = given_callers(packages, transcript, current_view)
        if answered is not None:
            by_row = {package["row_id"]: package for package in packages}

            def stands(row_id: str, item: Mapping[str, Any]) -> bool:
                asked = _slice_package_obligations(by_row[row_id], [
                    one for one in by_row[row_id]["proof_obligations"]
                    if one["obligation_id"] == item["obligation_id"]])
                accepted, = accept_obligations(asked, {"obligations": [_clean(item)]}, resolver)
                return accepted["outcome"] == item["outcome"]

            final, kept = follow_up.merged(
                answered, final, stands=stands, refused=is_refused_answer,
                max_items=settings.max_list_items, max_chars=settings.max_text_chars)
            for row_id, identity in kept:
                now[row_id][identity] = answered_in[row_id][identity]
                if identity in given.get(row_id, {}):
                    given[row_id][identity] = callers_given[row_id][identity]
        answered_in, callers_given = now, given
        return final

    def _accept(final: Mapping[str, Any]) -> dict[str, Any]:
        if staged and staged.disputed:
            final = follow_up.with_disputes(final, staged.disputed, max_items=settings.max_list_items,
                                            max_chars=settings.max_text_chars)
        last_answer = max((item for items in answered_in.values() for item in items.values()), default=0)
        kept = {row_id: turns for row_id, items in answered_in.items()
                if (turns := {identity: made for identity, made in items.items() if made < last_answer})}
        safe = _clean(with_not_found(final, packages, transcript, getattr(resolver, "whole_source", None),
                                     max_items=settings.max_list_items, max_chars=settings.max_text_chars))
        if unread:
            safe = add_limitations(safe, packages, unread, max_items=settings.max_list_items,
                                   max_chars=settings.max_text_chars)
        trace = {}
        if staged:
            staged.products.append({"schema": STAGE_SCHEMA, "action": Stage.CONCLUDE.value,
                                    "proposal_sha256": digest(safe)})
            trace = {"stage_products": staged.products}
        published = _publish_receipt(run_root, receipt, canonical_json({
            "schema": "appsec-review/owasp-model-receipt/1", "key": key, "mode": "assessment",
            "review_flow": settings.review_flow.value, **trace,
            "proposal": safe, "attempts": [*(dict(a) for a in prior_attempts), *attempts],
            "retrieval_requests": queries, "looked_up": looked_up,
            **({"answered_in_turn": kept} if kept else {}),
            **({"callers_given": callers_given} if callers_given else {}),
        }), key=key)
        return _ask_refused_again({
            "status": "succeeded", "proposal": safe, "attempts": attempts,
            "receipt": published.relative_to(run_root).as_posix(), "retrieval_requests": queries,
            "unread_sources": len(unread), "looked_up": looked_up,
            "answered_by": _answered_by(safe, [*prior_attempts, *attempts], kept, callers_given)},
            [*prior_attempts, *attempts])

    while turn + 1 < rounds:
        turn += 1
        retry_reason = None
        repair_errors: tuple[str, ...] = ()
        rejected_output: str | None = None
        schema_remediations_used = 0
        last_fault_cause = ""
        prior_retry_error: BaseException | None = None
        retry = 0
        max_turn_attempts = policy.attempts
        final_required = not staged and (turn + 1 >= rounds or queries - refunded >= settings.max_queries)
        asked_for_verdict = False
        while retry < max_turn_attempts:
            active_stage = staged.stage if staged else None

            def build_request(view: Mapping[str, Any], *, precleaned: Mapping[str, Any] | None = None) -> ReviewModelRequest:
                req = _request(view, batch=batch, role=role, guidance=guidance, text=text, profile=profile,
                               settings=settings, transcript=transcript, queries=queries - refunded, turn=turn, retry=retry,
                               rounds=rounds,
                               part=part_tag, repair_errors=repair_errors, stage=active_stage,
                               cleaned_body=precleaned, rescue=is_rescue,
                               rejected_output=rejected_output, remediation_attempt=schema_remediations_used)
                if output_cap_reasoning_override is not None:
                    req = replace(req, reasoning=output_cap_reasoning_override)
                return step_down_gemini_reasoning_on_timeout(req, retry + 1, prior_retry_error)

            def _request_sha256(sent: ReviewModelRequest) -> str:
                return digest({f.name: getattr(sent, f.name) for f in fields(sent)})

            cached_body = cleaned_consider_view if active_stage is Stage.CONSIDER else cleaned_current_view
            request = build_request(current_view, precleaned=cached_body)
            estimate, request_sha256 = _measure_request(request), _request_sha256(request)
            if estimate > turn_trim_budget and (transcript or repair_errors or rejected_output is not None or is_rescue):
                from .batching import trim as _trim_turn
                trimmed_view, _, trimmed_after = _trim_turn(
                    current_view,
                    estimate=lambda candidate: _measure_request(build_request(candidate)),
                    budget=turn_trim_budget, before=estimate)
                if trimmed_after > max_tokens and (repair_errors or rejected_output is not None):
                    slim_pkgs = []
                    for row_pkg in trimmed_view.get("packages", ()):
                        if isinstance(row_pkg, Mapping):
                            rcopy = {k: v for k, v in row_pkg.items() if k != "procedure"}
                            if isinstance(rcopy.get("control"), Mapping) and "text" in rcopy["control"]:
                                rcopy["control"] = {k: v for k, v in rcopy["control"].items() if k != "text"}
                            slim_pkgs.append(rcopy)
                        else:
                            slim_pkgs.append(row_pkg)
                    slim_meta = dict(trimmed_view.get("trimmed") or {"rule": REQUEST_RULE, "reason": "input_budget"})
                    slim_meta["remediation_slimmed"] = True
                    slim_view = {**trimmed_view, "packages": slim_pkgs, "trimmed": slim_meta}
                    if rejected_output is not None and len(rejected_output) > 256:
                        rejected_output = rejected_output[:256]
                    slim_after = _measure_request(build_request(slim_view))
                    if slim_after < trimmed_after:
                        trimmed_view, trimmed_after = slim_view, slim_after
                if trimmed_after <= max_tokens and trimmed_after < estimate:
                    current_view = trimmed_view
                    cleaned_current_view = _clean(current_view)
                    if staged:
                        cleaned_consider_view = _clean(question_view(current_view))
                    cached_body = cleaned_consider_view if active_stage is Stage.CONSIDER else cleaned_current_view
                    request = build_request(current_view, precleaned=cached_body)
                    estimate, request_sha256 = _measure_request(request), _request_sha256(request)
            if estimate > max_tokens:
                terminal = "input_budget"
                attempt = {
                    "role": role, "guidance": guidance["bundle_sha256"],
                    **({"stage": staged.stage.value} if staged else {}),
                    **({"rescue": True} if is_rescue else {}),
                    "row_ids": list(part.row_ids), "part": number, "dispatched": False,
                    "requested_provider": request.provider, "requested_model": request.model,
                    "served_provider": None, "served_model": None,
                    "input_tokens_reported": None, "output_tokens_reported": None,
                    "cache_tokens_reported": None,
                    "input_tokens_estimated": estimate, "output_tokens_estimated": None,
                    "turn": turn, "retry": retry, "request_sha256": request_sha256,
                    "outcome": "input_budget", "error_class": "input_budget",
                    "error": f"turn {turn} request estimate {estimate} tokens exceeds max_input_tokens {max_tokens} after trimming",
                    "estimated_input_tokens": estimate, "input_tokens": None,
                    "output_tokens": None, "cache_tokens": None, "input_estimate_delta": None,
                    "duration_ms": 0,
                }
                attempts.append(attempt)
                spent.append(attempt)
                log.write("OWASP_MODEL_ATTEMPT", **correlation, details={
                    **{key: value for key, value in attempt.items() if key != "error"},
                    "max_input_tokens": max_tokens,
                    "batch_id": batch["batch_id"], "cell_id": request.cell_id})
                break
            attempt = {"role": role, "guidance": guidance["bundle_sha256"],
                       **({"stage": staged.stage.value} if staged else {}),
                       **({"rescue": True} if is_rescue else {}),
                       "row_ids": list(part.row_ids), "part": number, "dispatched": False,
                       "requested_provider": request.provider, "requested_model": request.model,
                       "served_provider": None, "served_model": None,
                       "input_tokens_reported": None, "output_tokens_reported": None,
                       "cache_tokens_reported": None,
                       "input_tokens_estimated": estimate, "output_tokens_estimated": None,
                       "turn": turn, "retry": retry, "request_sha256": request_sha256}
            spent.append(attempt)
            call_started = time.monotonic()
            receipt_count = len(engine.receipts)
            retry_error = None
            result: ModelResult | None = None
            salvaged_cap_exc: ModelTokenCapExceeded | None = None
            salvaged_model_res: ModelResult | None = None

            def _validate_turn_proposal(candidate: Mapping[str, Any]) -> Mapping[str, Any]:
                if not isinstance(candidate, Mapping) or candidate.get("schema") != request.schema:
                    raise ValueError("OWASP model returned a malformed turn")
                if staged and staged.stage is not Stage.CONCLUDE:
                    staged.validate(candidate, settings)
                    if staged.stage is Stage.ELABORATE and candidate["requests"] != []:
                        remaining = min(max_requests, settings.max_queries - queries + refunded)
                        _validate_retrieval(
                            {"schema": TURN_SCHEMA, "action": "retrieve", "requests": candidate["requests"]},
                            min_requests=min(min_requests, remaining),
                            max_requests=remaining,
                            max_text_chars=settings.max_text_chars,
                        )
                    return candidate
                if candidate.get("action") == "final":
                    stripped = _strip_unsupported_obligations(candidate, packages)
                    validate_final(stripped, packages, settings)
                    if staged:
                        stripped = staged.check_conclusion(stripped)
                    return stripped
                if candidate.get("action") == "retrieve":
                    if staged or final_required:
                        raise _NoVerdict("OWASP model asked for source in its last round")
                    remaining_for_turn = max(0, settings.max_queries - queries + refunded)
                    effective_min = min(min_requests, max(1, remaining_for_turn))
                    _validate_retrieval(
                        candidate,
                        min_requests=effective_min,
                        max_requests=max_requests,
                        max_text_chars=settings.max_text_chars,
                    )
                    return candidate
                if staged:
                    raise ValueError("OWASP conclude requires the final decision contract")
                raise ValueError('OWASP model returned an unsupported action; expected "retrieve" or "final"')

            try:
                step = f"owasp:{batch.get('cell_name', batch['batch_id'])}:{role}:{turn}" + (":rescue" if is_rescue else "")
                result = engine.call(recorded(infer, cell=step, conversation=f"{step}:part{part_tag}"), request,
                    timeout_seconds=int(profile["timeout_seconds"]), retry_count=retry,
                    retry_reason=retry_reason)
                attempt.update({
                    "output_tokens_estimated": (len(canonical_json(result.proposal)) + 3) // 4,
                    "response_sha256": digest(result.proposal),
                    "raw_response_sha256": hashlib.sha256(result.raw_response.encode()).hexdigest()
                    if result.raw_response is not None else None,
                })
                proposal = result.proposal
                if is_json_embedded_cyber_refusal(proposal):
                    raise ProviderError(
                        "Model emitted JSON-embedded cyber policy refusal",
                        retryable=True,
                        code="content_filter_json",
                    )
                try:
                    proposal = _validate_turn_proposal(proposal)
                except ValueError as exc:
                    raise ModelOutputError(str(exc)) from exc
                terminal = "succeeded"
                attempt["outcome"] = terminal
            except (ModelOutputError, CopilotRoutingError, ProviderError, TimeoutError, subprocess.TimeoutExpired, ExecutionLimit) as exc:
                if isinstance(exc, CopilotRoutingError) and (safety.active() or exc.__cause__ is not None):
                    raise
                if not isinstance(exc, CopilotRoutingError) and is_system_fault(exc):
                    raise
                salvaged_proposal: Mapping[str, Any] | None = None
                if isinstance(exc, ModelTokenCapExceeded) and getattr(exc, "dimension", None) == "output":
                    cand_prop, cand_raw, cand_res = _extract_token_cap_reply(exc)
                    can_salvage = (
                        cand_prop is not None
                        and not is_json_embedded_cyber_refusal(cand_prop)
                        and (
                            not safety.active()
                            or (cand_prop.get("action") == "final" and (not staged or staged.stage is Stage.CONCLUDE))
                        )
                    )
                    if can_salvage and cand_prop is not None:
                        try:
                            salvaged_proposal = _validate_turn_proposal(cand_prop)
                        except (ValueError, TypeError, KeyError):
                            salvaged_proposal = None
                        if salvaged_proposal is not None:
                            salvaged_cap_exc = exc
                            salvaged_model_res = cand_res
                            proposal = salvaged_proposal
                            terminal = "succeeded"
                            retry_error = None
                            attempt.update({
                                "output_tokens_estimated": (len(canonical_json(salvaged_proposal)) + 3) // 4,
                                "response_sha256": digest(salvaged_proposal),
                                "raw_response_sha256": (
                                    hashlib.sha256(cand_raw.encode()).hexdigest()
                                    if cand_raw is not None
                                    else None
                                ),
                                "outcome": "succeeded",
                                "output_cap_salvaged": True,
                            })
                if salvaged_proposal is None:
                    terminal = ("timeout" if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)) else
                                exc.code if isinstance(exc, ExecutionLimit) else "invalid_or_provider_error")
                    attempt.update({"outcome": terminal, "error_class": type(exc).__name__,
                                    "error": redact(str(exc))[0][:1000]})
                    proposal = None
                    retry_error = exc
            finally:
                if len(engine.receipts) > receipt_count:
                    call = engine.receipts[-1]
                    attempt.update({"served_provider": call.served_provider, "served_model": call.served_model,
                                    "usage_source": call.usage.source,
                                    "usage_unavailable_reason": call.usage.unavailable_reason,
                                    "dispatched": call.dispatched,
                                    **{key + "_reported": value for key, value in call.usage.actual.items()}})
                    if engine.last_call_fallback is not None:
                        attempt["refusal_fallback"] = engine.last_call_fallback
                if salvaged_cap_exc is not None:
                    if (
                        attempt["input_tokens_reported"] is None
                        and salvaged_model_res is not None
                        and salvaged_model_res.input_tokens is not None
                    ):
                        attempt["input_tokens_reported"] = int(salvaged_model_res.input_tokens)
                    if attempt["output_tokens_reported"] is None:
                        if salvaged_model_res is not None and salvaged_model_res.output_tokens is not None:
                            attempt["output_tokens_reported"] = int(salvaged_model_res.output_tokens)
                        elif isinstance(getattr(salvaged_cap_exc, "tokens", None), int):
                            attempt["output_tokens_reported"] = int(salvaged_cap_exc.tokens)
                    if (
                        attempt["served_provider"] is None
                        and salvaged_model_res is not None
                        and isinstance(salvaged_model_res.served_provider, str)
                    ):
                        attempt["served_provider"] = salvaged_model_res.served_provider
                    if (
                        attempt["served_model"] is None
                        and salvaged_model_res is not None
                        and isinstance(salvaged_model_res.served_model, str)
                    ):
                        attempt["served_model"] = salvaged_model_res.served_model
                measured = attempt["input_tokens_reported"]
                attempt.update(estimated_input_tokens=estimate, input_tokens=measured,
                               output_tokens=attempt["output_tokens_reported"],
                               cache_tokens=attempt["cache_tokens_reported"],
                               input_estimate_delta=estimate - measured if measured is not None else None)
                attempt["duration_ms"] = max(0, int((time.monotonic() - call_started) * 1000))
            attempts.append(attempt)
            refused = retry_error is not None and is_cyber_refusal_exception(retry_error)
            unanswered = retry_error is not None and is_provider_outage(retry_error)
            asked_model = (engine.last_request or request).model
            log.write("OWASP_MODEL_ATTEMPT", **correlation, details={
                **{key: value for key, value in attempt.items() if key != "error"},
                "batch_id": batch["batch_id"], "cell_id": request.cell_id})
            if salvaged_cap_exc is not None:
                log.write("OWASP_OUTPUT_CAP_SALVAGED", **correlation, details={
                    "batch_id": batch["batch_id"], "role": role, "part": number,
                    "cell_id": request.cell_id,
                    "observed_output_tokens": int(salvaged_cap_exc.tokens),
                    "max_output_tokens": int(salvaged_cap_exc.cap),
                    "row_ids": list(part.row_ids)})
            if proposal is not None:
                if schema_remediations_used > 0:
                    emit_remediation_succeeded(
                        attempt=schema_remediations_used,
                        max_attempts=eff_remediation_attempts,
                        fault_cause_resolved=last_fault_cause or "schema_validation_error",
                        schema=request.schema,
                        role=role,
                        cell_id=request.cell_id,
                        provider=request.provider,
                        model=asked_model,
                        run_root=run_root,
                        context=engine.context,
                    )
                break
            if (
                isinstance(retry_error, (ModelTokenCapExceeded, PromptLimitExceeded))
                and retry_error.dimension == "input"
                and max_tokens >= 64
                and not safety.active()
            ):
                from .batching import trim as _trim_cap

                observed_tokens = max(int(retry_error.tokens), max_tokens + 1)
                calibrated_budget = max(
                    1,
                    min(
                        (max_tokens * 4) // 5,
                        (estimate * max_tokens * 9) // (observed_tokens * 10),
                    ),
                )
                trimmed_view, _, trimmed_after = _trim_cap(
                    current_view,
                    estimate=lambda candidate: _measure_request(build_request(candidate)),
                    budget=calibrated_budget,
                    before=estimate,
                )
                if trimmed_after < estimate and (
                    retry + 1 < max_turn_attempts or compaction_retries_used < 1
                ):
                    try:
                        engine.deadline.remaining()
                    except ExecutionLimit:
                        terminal = "execution_deadline"
                        break
                    if retry + 1 >= max_turn_attempts:
                        max_turn_attempts += 1
                        compaction_retries_used += 1
                    current_view = trimmed_view
                    cleaned_current_view = _clean(current_view)
                    if staged:
                        cleaned_consider_view = _clean(question_view(current_view))
                    prior_retry_error = retry_error
                    retry_reason = failure_category(retry_error).value
                    retry += 1
                    continue
                break
            if (
                isinstance(retry_error, ModelTokenCapExceeded)
                and retry_error.dimension == "output"
                and not safety.active()
            ):
                try:
                    engine.deadline.remaining()
                except ExecutionLimit:
                    terminal = "execution_deadline"
                    break

                if answered is not None or (staged and staged.rereading):
                    break
                sub_parts = _halves()
                if sub_parts is None:
                    next_reasoning = _step_down_reasoning_on_output_cap(request.reasoning)
                    if next_reasoning is not None and output_cap_stepdowns_used < 2:
                        if retry + 1 >= max_turn_attempts:
                            max_turn_attempts += 1
                        output_cap_stepdowns_used += 1
                        output_cap_reasoning_override = next_reasoning
                        prior_retry_error = retry_error
                        retry_reason = failure_category(retry_error).value
                        retry += 1
                        continue
                    break
                return _run_halves(sub_parts)
            if retry_error is not None and isinstance(retry_error.__cause__, _NoVerdict):
                terminal = ("retrieval_budget" if not staged and turn + 1 < rounds else
                            ROUND_LIMIT if role == "control_assessor" else "turn_limit")
                if asked_for_verdict or answered is not None or safety.active():
                    break
                try:
                    engine.deadline.remaining()
                except ExecutionLimit:
                    terminal = "execution_deadline"
                    break
                asked_for_verdict = True
                repair_errors = (VERDICT_REPAIR,)
                rejected_output = redact(canonical_json(_clean(result.proposal)).decode())[0]
                max_turn_attempts += 1
                if engine.calls >= engine.max_calls:
                    engine.extend_for_remediation(
                        extra_calls=1, extra_timeout_seconds=int(profile["timeout_seconds"]))
                prior_retry_error = retry_error
                retry_reason = failure_category(retry_error).value
                retry += 1
                continue
            if retry_error is not None and is_remediable_output_failure(retry_error):
                diag = extract_output_fault_diagnostics(
                    retry_error,
                    raw_output=result.raw_response if result is not None else None,
                    parsed_proposal=result.proposal if result is not None else None,
                    expected_schema=request.schema,
                )
                if schema_remediations_used < eff_remediation_attempts and not safety.active():
                    try:
                        engine.deadline.wait(policy.delay(retry + 1), sleep=engine.sleep)
                    except ExecutionLimit:
                        terminal = "execution_deadline"
                        break
                    schema_remediations_used += 1
                    last_fault_cause = diag.fault_cause
                    merged_reasons = list(repair_errors)
                    for item in diag.fault_reasons:
                        cleaned_item = redact(item)[0][:360]
                        if cleaned_item and cleaned_item not in merged_reasons:
                            merged_reasons.append(cleaned_item)
                    repair_errors = tuple(merged_reasons[-12:])
                    rejected_output = (
                        redact(diag.previous_response)[0]
                        if diag.previous_response is not None
                        else None
                    )
                    if retry + 1 >= max_turn_attempts or engine.calls >= engine.max_calls:
                        if retry + 1 >= max_turn_attempts:
                            max_turn_attempts += 1
                        engine.extend_for_remediation(
                            extra_calls=1,
                            extra_timeout_seconds=int(profile["timeout_seconds"]),
                        )
                    emit_remediation_started(
                        attempt=schema_remediations_used,
                        max_attempts=eff_remediation_attempts,
                        fault_cause=diag.fault_cause,
                        error_count=len(diag.fault_reasons),
                        schema=request.schema,
                        role=role,
                        cell_id=request.cell_id,
                        provider=request.provider,
                        model=asked_model,
                        run_root=run_root,
                        context=engine.context,
                    )
                    prior_retry_error = retry_error
                    retry_reason = failure_category(retry_error).value
                    retry += 1
                    continue
                if eff_remediation_attempts > 0 and not safety.active():
                    emit_remediation_exhausted(
                        attempts_tried=schema_remediations_used,
                        last_fault_cause=diag.fault_cause,
                        schema=request.schema,
                        role=role,
                        cell_id=request.cell_id,
                        provider=request.provider,
                        model=asked_model,
                        run_root=run_root,
                        context=engine.context,
                    )
                break
            try:
                if not engine.retry(retry + 1, retry_error, policy):
                    break
            except ExecutionLimit:
                terminal = "execution_deadline"
                break
            prior_retry_error = retry_error
            retry_reason = failure_category(retry_error).value
            retry += 1
        if terminal != "succeeded":
            if _keep_first_assessment():
                continue
            break
        named: Missing | None = None
        if proposal["action"] == "final":
            if not staged:
                proposal = _with_earlier(proposal)
            named = None if staged or follow_ups >= MAX_FOLLOW_UPS else _named_as_missing(proposal)
            if not named:
                return _accept(proposal)
            answered = proposal
            follow_ups += 1
            _one_more_turn(turn + 2)
        if staged:
            staged.advance(_clean(proposal), max_chars=settings.max_text_chars)
            product = staged.products[-1]
            if product["action"] == Stage.ASSESS:
                before, callers_given = callers_given, given_callers(packages, transcript, current_view)
                for row_id, items in callers_given.items() if staged.held is not None else ():
                    items.update((identity, before[row_id][identity]) for identity in items
                                 if staged.assessments[row_id][identity] is staged.held[row_id][identity])
            if product["action"] == Stage.ASSESS and staged.held is None:
                named = _named_as_missing(staged.assessed())
            if named:
                before_reading = [*transcript, product]
                staged.read_again()
                _one_more_turn(turn + 3)
            else:
                transcript[:] = [*(item for item in transcript if "read_first" not in item), product]
        if named:
            proposal = {"schema": TURN_SCHEMA, "action": "retrieve", "requests": named.requests}
            transcript.append(named.note())
            looked_up.extend(definitions_of(named.definitions))
        if staged:
            if staged.stage is not Stage.GATHER:
                terminal = "turn_limit"
                continue
        requests = proposal["requests"]
        responses: list[Mapping[str, Any]] = []
        reads_done: list[dict[str, Any]] = []
        skipped: dict[str, Any] | None = None
        for query in requests:
            try:
                engine.deadline.remaining()
            except ExecutionLimit:
                terminal = "execution_deadline"
                break
            queries += 1
            query_started = time.monotonic()
            retrieval = {"batch_id": batch["batch_id"], "role": role, "cell_id": request.cell_id,
                         **({"reason": "named_as_missing"} if named else {}),
                         "query_number": queries, "terminal_status": "SUCCEEDED"}
            if queries - refunded > settings.max_queries:
                terminal = "retrieval_budget"
                skipped = {**retrieval, "terminal_status": "SKIPPED", "reason": "retrieval_budget"}
                break
            if (not isinstance(query, Mapping) or set(query) != {"source_identity", "locator"}
                    or query["source_identity"] not in allowed):
                resolver.metrics["denials"] += 1
                responses.append({"denied": "identity is outside this batch's accepted component evidence"})
                reads_done.append({**retrieval, "terminal_status": "DENIED", "reason": "outside_batch_scope"})
                continue
            try:
                with retrieval_caller(job_id="job_owasp_control_assessment", caller_kind="owasp_assessment",
                                      cell_id=request.cell_id, role=role, turn=turn):
                    locator = query["locator"]
                    if _is_line_range(locator):
                        source = resolver.source_text(query["source_identity"])
                        first = locator["lines"][0]
                        locator = source.locator(first, min(
                            locator["lines"][1], len(source.lines), first + settings.max_source_lines - 1))
                    responses.append(resolver.materialize(query["source_identity"],
                        component_id=allowed[query["source_identity"]], locator=locator,
                        max_lines=settings.max_source_lines))
            except ValueError as exc:
                if shows_machine_fault(exc):
                    raise
                resolver.metrics["denials"] += 1
                responses.append({"gap": f"{type(exc).__name__}: {exc}"})
                retrieval.update(terminal_status="FAILED", error_class=type(exc).__name__,
                                 # The log blanks a field named "error".
                                 failure=error_text(exc),
                                 requested=redact(json.dumps(query, sort_keys=True))[0][:MAX_ERROR_CHARS])
            reads_done.append({
                **retrieval, "duration_ms": max(0, int((time.monotonic() - query_started) * 1000)),
                "truncated": bool(responses[-1].get("truncated"))})
        stopped = terminal in {"retrieval_budget", "execution_deadline"}
        asked_about = asked_places(packages)
        safe_responses = [with_condensed_gaps(answer, asked_about) for answer in _clean(responses)]
        evidence = safe_responses
        if not stopped and any("reference" in answer for answer in safe_responses):
            can_read_again = (not staged and turn + 2 < rounds
                              and queries - refunded < settings.max_queries + len(safe_responses))
            asked = _clean(proposal)
            reading = {"cell_id": request.cell_id, "can_read_again": can_read_again}

            def fit(chosen: FocusedReads | None) -> TurnReads:
                if chosen is None:
                    return _fit_reads(asked, safe_responses, **reading)
                return _fit_reads({**asked, "requests": chosen.requests}, chosen.answers, ranks=chosen.ranks, **reading)

            focused = _focus_reads(requests, safe_responses, cut_only=True, **reading)
            reads = fit(focused)
            if any(state != COMPLETE for state in reads.states):
                every = _focus_reads(requests, safe_responses, cut_only=False, **reading)
                if every and (focused is None or len(every.files) > len(focused.files)):
                    focused, reads = every, fit(every)
            for name, identity, spans in (focused.files.values() if focused else ()):
                if spans:
                    unread.chosen(name, identity, spans)
            unread.note(focused.answers if focused else safe_responses, reads)
            left_out = 0
            owners = focused.owners if focused else range(len(reads.states))
            given: dict[int, list[tuple[Mapping[str, Any], str]]] = {}
            for owner, answer, state in zip(owners, reads.answers, reads.states, strict=True):
                given.setdefault(owner, []).append((answer, state))
            for position, record in enumerate(reads_done):
                if focused and position in focused.files:
                    # The first entry is the note about the file; the chosen lines follow.
                    pieces = [answer["reference"]["locator"]["lines"] for answer, _ in given[position]
                              if "reference" in answer]
                    record.update(truncated=True, returned="chosen_lines", chosen_lines=pieces)
                    left_out += not pieces and len(given[position]) > 1
                    continue
                (answer, state), = given[position]
                if state == SHORTENED:
                    record.update(truncated=True, returned=state,
                                  returned_lines=answer["reference"]["locator"]["lines"])
                elif state == NOT_RETURNED:
                    record["returned"] = state
                    left_out += 1
            if can_read_again:
                refunded += left_out
            if focused:
                requests = focused.requests
            safe_responses, evidence = reads.answers, reads.evidence
        looked_up.extend(lookups_of(safe_responses, packages, allowed))
        for record in (*reads_done, *([skipped] if skipped else ())):
            log.write("OWASP_RETRIEVAL_COMPLETED", **correlation, details=record)
        if stopped:
            if _keep_first_assessment():
                continue
            break
        if staged:
            staged.gather(request.task_input, _clean(requests), safe_responses)
            transcript.extend((staged.products[-1], {"evidence": evidence}))
        else:
            transcript.extend(({"request": _clean(proposal)}, {"evidence": evidence}))
        terminal = "turn_limit"
    if answered is not None:
        return _accept(answered)
    # A deadline can end the retries after a call without an answer.
    silent_rows = list(part.row_ids) if unanswered and terminal in {
        "timeout", "invalid_or_provider_error", "execution_deadline"} else []
    outcome: dict[str, Any] = {
        "status": terminal,
        **({"no_answer": silent_rows} if silent_rows else {}),
        "proposal": None,
        "attempts": attempts,
        "retrieval_requests": queries,
        "unread_sources": len(unread),
        "looked_up": looked_up,
        **({"stage_products": staged.products} if staged else {}),
    }
    if refused and terminal == "invalid_or_provider_error":
        outcome["status"] = REFUSED
        refusals = _refusals(attempts)
        outcome["answered_by"] = {package["row_id"]: {
            item["obligation_id"]: {"asked": [], "served": [], "refused": refusals}
            for item in package["proof_obligations"] if item.get("supported")} for package in packages}
    if (
        not is_rescue
        and rescue_profile is not None
        and terminal != ROUND_LIMIT
        # A refused Copilot request has already been to every model of the refusal fallback, or the
        # fallback is switched off. The rescue is for timeouts and other errors.
        and not (refused and is_copilot_sdk)
        and (
            terminal != "execution_deadline"
            or any(item.get("dispatched") for item in attempts)
        )
    ):
        rescue_outcome = _investigate_part(
            part,
            number=number,
            parts=parts,
            run_root=run_root,
            batch=batch,
            role=role,
            profile=rescue_profile,
            settings=settings,
            resolver=resolver,
            infer=infer,
            guidance=guidance,
            text=text,
            log=log,
            correlation=correlation,
            rescue_profile=None,
            primary_profile=profile,
            prior_attempts=attempts,
            is_rescue=True,
            response_remediation_attempts=response_remediation_attempts,
            avoid_models=avoid_models,
            spent=spent,
        )
        return {
            **rescue_outcome,
            "attempts": [*attempts, *rescue_outcome["attempts"]],
            "retrieval_requests": queries + rescue_outcome["retrieval_requests"],
            "looked_up": [*looked_up, *rescue_outcome.get("looked_up", ())],
            "rescued": rescue_outcome["proposal"] is not None,
            # Without a call of its own the rescue says nothing about why there is no answer.
            **({"no_answer": silent_rows} if silent_rows and rescue_outcome["proposal"] is None and not any(
                item.get("dispatched") for item in rescue_outcome["attempts"]) else {}),
        }
    if terminal == "input_budget" and (smaller := _halves()) is not None:
        # Fewer obligations carry less evidence, so each half can fit where the whole did not.
        return _run_halves(smaller)
    return outcome


def _readable_callers(package: Mapping[str, Any], primaries: Iterable[str]) -> list[str]:
    """The files with callers of these questions that can be read as evidence of this component."""
    return [caller["identity"] for primary in primaries for known in package.get(KNOWN_CALLERS, {}).get(primary, ())
            for caller in known["callers"] if caller.get("readable")]


def _callers_asked_about(package: Mapping[str, Any], context: Mapping[str, Any], obligation: Mapping[str, Any], *,
                         bound: Iterable[str] = ()) -> relied_on.Callers:
    return relied_on.callers(
        context, {record.get("evidence_id"): record for record in package["evidence_references"]},
        obligation["evidence_ids"], bound=bound,
        reached=[entry for identity in obligation["evidence_ids"] for entry in package.get(REACHED, {}).get(identity, ())],
        known=[known for identity in obligation["evidence_ids"] for known in package.get(KNOWN_CALLERS, {}).get(identity, ())],
        local=obligation.get("caller_dependence") == LOCAL)


def _with_callers_to_read(final: Mapping[str, Any], packages: Sequence[Mapping[str, Any]],
                          given: Mapping[str, Mapping[str, Sequence[str]]]) -> Mapping[str, Any]:
    """The final for the search of missing source: an answer that rests on callers it had no code of is open there.

    Only one that nothing else is against, so that the reading can settle it.
    """
    asked = {(package["row_id"], item["obligation_id"]): (package, item)
             for package in packages if package.get(KNOWN_CALLERS) for item in package["proof_obligations"]}

    def opened(row_id: str, item: Mapping[str, Any]) -> Mapping[str, Any]:
        if item["outcome"] not in {"satisfied", NOT_APPLICABLE} or (row_id, item["obligation_id"]) not in asked \
                or item.get("assumptions") or item["evidence_requests"]:
            return item
        package, obligation = asked[row_id, item["obligation_id"]]
        gaps, _ = relied_on.all_callers(
            _callers_asked_about(package, package.get("call_context") or {}, obligation), item["rationale"], [
                (locator["path"], locator["lines"]) for reference in item.get("supporting", ())
                if (locator := reference["locator"]).get("path") and locator.get("lines")],
            given.get(row_id, {}).get(item["obligation_id"], ()))
        if not gaps or any(relied_on.NO_CODE not in gap for gap in gaps):
            return item
        # Nothing but callers is looked for: the names in the rationale are of what the answer had.
        return {**item, "outcome": "cannot_verify", "rationale": "", "limitations": [],
                "evidence_requests": ["The code of its callers is not given."]}

    if not asked:
        return final
    return {**final, "results": [{**row, "obligations": [opened(row["row_id"], item) for item in row["obligations"]]}
                                 for row in final["results"]]}


def _callers_given_before(cached: Mapping[str, Any], part: Part, resolver: EvidenceResolver,
                          settings: OwaspSettings) -> dict[str, dict[str, list[str]]]:
    """The known callers whose code an answer had that was saved before this was recorded.

    That is what the request held and what was looked up. An answer that is from before the last reading counts as not
    having had what was looked up, and so do those of the staged flow, where nothing says which these are.
    """
    before = given_callers(part.packages, (), part.view)
    if not before or cached.get("review_flow", ReviewFlow.DIRECT.value) != ReviewFlow.DIRECT.value:
        return before
    wanted = {caller["path"] for package in part.packages for entries in package.get(KNOWN_CALLERS, {}).values()
              for known in entries for caller in known["callers"] if "lines" in caller}
    beside, read = [], []
    for lookup in cached.get("looked_up", ()):
        if entry := lookup.get("context"):
            beside.append(entry)
        elif lookup["locator"].get("path") in wanted:
            try:
                read.append(resolver.materialize(lookup["source_identity"], component_id=lookup["component_id"],
                                                 locator=lookup["locator"], max_lines=settings.max_source_lines))
            except ValueError:
                continue
    after = given_callers(part.packages, [{"definitions": beside, "evidence": read}], part.view)
    kept = cached.get("answered_in_turn", {})
    return {row_id: {identity: before[row_id][identity] if identity in kept.get(row_id, {}) else places
                     for identity, places in items.items()} for row_id, items in after.items()}


def _may_call(cited: Mapping[str, Any], asked: Mapping[str, Any]) -> bool:
    """If one of two functions without a known link can call the other, as far as their text tells.

    The cited one then can be a way into the asked one, or what it runs, and the finding can wrongly rest on it.
    """
    if _names(cited, asked):
        return True
    called = cited.get("source_subject") or {}
    # What the asked function calls is written behind its name: in its body or in the initialisers of a constructor.
    return called.get("kind") == "function" and _names(
        {"excerpt": c_subjects.blank_excerpt(asked["excerpt"]).partition("(")[2]}, cited)


def _names(text: Mapping[str, Any], function: Mapping[str, Any]) -> bool:
    """If this text names the function anywhere but in a declaration such as ``void parse(int size) const;``.

    Every other use counts: its address can be called later, and a macro can call it. An operator has no name in a call.
    """
    owner, _, short = function["source_subject"]["name"].replace(".", "::").rpartition("::")
    if re.match(r"operator(?!\w)", short) or short.startswith("operator "):
        return True
    maker = short.startswith("~") or short == owner.partition("<")[0].rpartition("::")[2]  # A constructor or destructor
    name, code = re.escape(short.lstrip("~")), c_subjects.blank_excerpt(text["excerpt"])
    declared = set() if maker or (text.get("source_subject") or {}).get("kind") == "function" else {
        found.start(1) for found in re.finditer(
            rf"(?<![\w.>:])(?!(?:return|else|do|throw|not|and|or|new|delete|case|goto|emit|Q_EMIT|co_\w+)\b)[A-Za-z_]\w*\s+({name})"
            r"\s*\([^;{}()]*\)[^;{}()]*;", code)}
    return any(found.start() not in declared for found in re.finditer(rf"(?<!\w){name}(?!\w)", code))


@retrieval_caller(job_id="job_owasp_control_assessment", caller_kind="owasp_assessment")
def accept_obligations(package: Mapping[str, Any], proposal: Mapping[str, Any] | None,
                       resolver: EvidenceResolver | None, *,
                       refused: Mapping[str, str] | None = None,
                       answered_by: Mapping[str, Mapping[str, Any]] | None = None,
                       looked_up: Iterable[Mapping[str, Any]] = ()) -> list[dict[str, Any]]:
    """What each proposed answer is worth. ``answered_by`` says per question what it was answered from.

    Of what was ``looked_up`` for it, and of the context of its package, code that is only possibly meant carries no pass.
    """
    shown = named_code.shown([*(item.get("context") or {} for item in looked_up),
                              *(package.get("call_context") or {}).get("context", ())])
    from_package: Mapping[str, Sequence[str]] | None = None
    proposals = {item["obligation_id"]: item for item in proposal["obligations"]} if proposal else {}
    accepted = []
    for obligation in package["proof_obligations"]:
        item = proposals.get(obligation["obligation_id"])
        value = {"obligation": dict(obligation), "outcome": "cannot_verify", "supporting": [],
                 "contradictory": [], "citation_checks": [], "hypotheses": [], "assumptions": [],
                 "evidence_requests": [], "limitations": [], "gaps": []}
        if not obligation.get("supported") or item is None or is_refused_answer(item):
            value["gaps"] = [obligation.get("reason") or (refused or {}).get(obligation["obligation_id"]) or (
                "model did not return this obligation" if item is None else REFUSED_ANSWER)]
            value["evidence_requests"] = list(value["gaps"])
            accepted.append(value)
            continue
        if resolver is None:
            raise ValueError("supported obligation requires an accepted evidence resolver")
        value.update({key: item[key] for key in ("rationale", "assumptions", "evidence_requests", "limitations")})
        value["limitations"] = list(value["limitations"])
        language = (obligation.get("procedure") or {}).get("language")
        rule = rule_asked(package["control"], obligation, languages=[language] if language else None)
        admitted = {
            *(record["reference"]["source_identity"] for record in package.get("evidence_references", ())),
            *package.get("expansion_identities", ()),
            *(entry["identity"] for identity in obligation["evidence_ids"]
              for entry in package.get(REACHED, {}).get(identity, ()) if entry["readable"]),
            *_readable_callers(package, obligation["evidence_ids"]),
        }
        resolved_citations = []
        first_pass_failures: list[tuple[str, str, str | None, bool]] = []
        for relation in ("supporting", "contradictory"):
            for ref in item[relation]:
                check = {"reference": dict(ref), "resolution": "rejected", "subject_binding": False,
                         "predicate_support": "unestablished"}
                aux_incomplete = False
                source_identity: str | None = None
                try:
                    resolved = resolver.resolve(ref, component_id=package["component"]["component_id"])
                    check["resolution"] = "resolved"
                    source_identity = str(resolved["reference"]["source_identity"])
                    if rule is None or item["subject_id"] != obligation["subject_id"]:
                        raise ValueError("authentic evidence does not concern the obligation's named subject")
                    check["subject_binding"] = obligation["subject_id"] in subjects(rule, as_asked(package, resolved))
                    if not check["subject_binding"] and rule.language != "c-cpp":
                        raise ValueError("authentic evidence does not concern the obligation's named subject")
                    redacted_or_ambiguous = (
                        bool(resolved.get("redaction", {}).get("applied"))
                        or any("ambiguous" in gap for gap in resolved["limitations"])
                    )
                    incomplete = (
                        bool(resolved["truncated"])
                        or not bool(resolved.get("source_subject", {}).get("complete"))
                    )
                    if redacted_or_ambiguous or incomplete:
                        if not redacted_or_ambiguous and (check["subject_binding"] or rule.language == "c-cpp"):
                            aux_incomplete = True
                        raise ValueError("incomplete, redacted or ambiguous evidence cannot establish an obligation")
                    if (rule.recognizer == "python_http_operation/1"
                            and resolved["source_subject"]["kind"] != "module"):
                        raise ValueError("complete function does not resolve external authorization policy, "
                                         "middleware, consumer identity or service-guard prerequisites")
                    resolved_citations.append((relation, resolved, check))
                except ValueError as exc:
                    if shows_machine_fault(exc):
                        raise
                    check["reason"] = f"{type(exc).__name__}: {exc}"
                    first_pass_failures.append((relation, check["reason"], source_identity, aux_incomplete))
                value["citation_checks"].append(check)
        primary = [resolved for _, resolved, check in resolved_citations if check["subject_binding"]]
        primary_identities = {str(subject["reference"]["source_identity"]) for subject in primary}
        second_pass_gaps: list[str] = []
        whole, cited_records = getattr(resolver, "whole_source", None), [resolved for _, resolved, _ in resolved_citations]
        for relation, resolved, check in resolved_citations:
            try:
                if not check["subject_binding"]:
                    if resolved["reference"]["source_identity"] not in admitted:
                        raise ValueError("prerequisite citation is outside this package's admitted context")
                    bindings = []
                    reasons = []
                    untold = item["outcome"] == "not_satisfied"
                    for subject in primary:
                        if linked := (exact_link(package.get("call_context"), subject, resolved)
                                      or reached_link(package, subject, resolved)):
                            bindings.append(linked)
                            continue
                        unsure = possible_links(package.get("call_context"), subject, resolved)
                        if not unsure and (linked := own_links.binding(whole, subject, resolved, cited_records, [
                                other for other in cited_records if (
                                    exact_link(package.get("call_context"), subject, other)
                                    or reached_link(package, subject, other) or {}).get("kind") == "callee"])):
                            bindings.append(linked)
                            continue
                        if not unsure and (caller := known_link(package, subject, resolved)):
                            if caller[0]["match"] == "exact":
                                bindings.append(caller[1])
                                continue
                            unsure = [{**caller[0], "relation": "caller"}]
                        try:
                            binding = prerequisite_binding(subject, resolved)
                            link = next((link for link in unsure if link["relation"] == binding["kind"]
                                         and is_indirect(link)), None)
                        except ValueError as exc:
                            # A defect stands on the asked function's own citation, so a possible call only limits it.
                            if item["outcome"] != "not_satisfied" or not unsure:
                                reasons.append(str(exc))
                                untold = untold and isinstance(exc, QualifiedSubject) and not _may_call(resolved, subject)
                                continue
                            link = unsure[0]
                            binding = {"kind": f"possible_{link['relation']}", "basis": "possible call; not established",
                                       "primary": dict(subject["reference"]), "context": dict(resolved["reference"])}
                        if link:
                            reason = (f"the cited {'caller' if link['relation'] == 'caller' else 'called function'} "
                                      f"is only possible: {link['reason']}")
                            if item["outcome"] in {"satisfied", NOT_APPLICABLE}:
                                reasons.append(reason)
                                continue
                            if item["outcome"] == "not_satisfied" and reason not in value["limitations"]:
                                value["limitations"].append(reason)
                        bindings.append(binding)
                    if not bindings and primary and untold:
                        # The defect needs the asked function's own citation. If neither function names the other, the cited
                        # one is no part of a way through the asked one that the finding could wrongly rest on.
                        cited = resolved["reference"]["locator"]
                        value["limitations"].append(
                            f"{ALSO_CITES} {cited.get('path')} lines {'-'.join(map(str, cited.get('lines') or ()))}, but "
                            "no call between it and the asked function is known")
                        bindings.append({"kind": "unlinked", "basis": "no call between the two is known",
                                         "primary": dict(primary[0]["reference"]), "context": dict(resolved["reference"])})
                    if not bindings:
                        raise ValueError("authentic evidence does not concern the obligation's named subject "
                                         "or a source-bound caller/callee prerequisite"
                                         + (": " + "; ".join(sorted(set(reasons))) if reasons else ""))
                    check["prerequisite_binding"] = bindings[0]
                check["predicate_support"] = "analyst_assessed; not a direct extractor fact"
                value[relation].append(resolved["reference"])
            except ValueError as exc:
                check["reason"] = f"{type(exc).__name__}: {exc}"
                second_pass_gaps.append(check["reason"])
        outcome = item["outcome"]
        primary_relation = "contradictory" if outcome == "not_satisfied" else "supporting"
        has_accepted_primary = any(
            relation == primary_relation and check["subject_binding"] and check.get("reason") is None
            for relation, _, check in resolved_citations
        )
        has_structural_blocker = (
            outcome not in {"satisfied", "not_satisfied"}
            or bool(item["assumptions"] or item["evidence_requests"])
            or (outcome == "satisfied" and bool(item["contradictory"]))
            or obligation["evidence_mode"] in {"dynamic_runtime", "manual_observation"}
            or bool(second_pass_gaps)
        )
        allowed_aux_identities = admitted | primary_identities
        for relation, reason, source_identity, aux_incomplete in first_pass_failures:
            if (aux_incomplete and has_accepted_primary and not has_structural_blocker
                    and relation == primary_relation and source_identity in allowed_aux_identities):
                if reason not in value["limitations"]:
                    value["limitations"].append(reason)
            else:
                value["gaps"].append(reason)
        value["gaps"].extend(second_pass_gaps)
        if outcome != "cannot_verify" and (item["assumptions"] or item["evidence_requests"]):
            value["gaps"].append("material prerequisites remain assumed or requested, not established")
        if outcome == "satisfied" and (not value["supporting"] or value["contradictory"]):
            value["gaps"].append("satisfied proposal has unresolved material proof requirements")
        as_shipped, limitations = switches.said(item["limitations"], str(item["rationale"]))
        if outcome in {"satisfied", NOT_APPLICABLE}:
            if switches.unnamed(limitations) or as_shipped and outcome == NOT_APPLICABLE:
                value["gaps"].append(switches.UNNAMED)
            elif unseen := switches.not_given(as_shipped, shown, obligation["evidence_ids"]):
                value["gaps"].append(switches.NOT_SHOWN + ", ".join(unseen))
            if unmet := unmet_condition.gap(limitations, str(item["rationale"])):
                value["gaps"].append(unmet)
            if flaw := other_flaws.gap(package["control"]["id"], limitations):
                value["gaps"].append(flaw)
        if outcome == NOT_APPLICABLE and (not value["supporting"] or value["contradictory"]):
            value["gaps"].append("not_applicable proposal lacks uncontested evidence of what the named code does")
        if outcome == "not_satisfied" and not value["contradictory"]:
            value["gaps"].append("adverse proposal lacks resolving subject-bound contradiction evidence")
        if outcome != "cannot_verify" and not has_accepted_primary:
            value["gaps"].append("decisive proposal requires primary subject evidence, not prerequisite context alone")
        if outcome != "cannot_verify" and (package.get("call_context") or package.get(KNOWN_CALLERS)):
            callers = _callers_asked_about(package, package.get("call_context") or {}, obligation, bound=[
                str(resolved.get("evidence_id")) for _, resolved, check in resolved_citations
                if (check.get("prerequisite_binding") or {}).get("kind") == "caller"])
            if outcome != "not_satisfied":
                given = ((answered_by or {}).get(obligation["obligation_id"]) or {}).get("callers_given")
                if given is None:
                    if from_package is None:
                        from_package = given_callers([package]).get(package["row_id"], {})
                    given = from_package.get(obligation["obligation_id"], ())
                gap, limits = relied_on.all_callers(callers, str(item["rationale"]), [
                    (locator["path"], locator["lines"]) for _, resolved, check in resolved_citations
                    if (check.get("prerequisite_binding") or {}).get("kind") == "caller"
                    and (locator := resolved["reference"]["locator"]).get("lines")], given)
                value["gaps"].extend(gap)
                value["limitations"].extend(limit for limit in limits if limit not in value["limitations"])
            named = relied_on.only_possible(callers, str(item["rationale"]))
            if named and outcome == "not_satisfied":
                value["limitations"].append(relied_on.limitation(named))
            elif named:
                value["gaps"].append(relied_on.gap(named))
            elif outcome != "not_satisfied" and (word := relied_on.of_callers(callers, str(item["rationale"]))):
                value["gaps"].append(relied_on.unnamed_gap(word))
            if called := relied_on.only_possibly_called(callers, str(item["rationale"])):
                if outcome == "not_satisfied":
                    value["limitations"].append(relied_on.called_limitation(called))
                else:
                    value["gaps"].append(relied_on.called_gap(called))
        if shown and outcome in {"satisfied", NOT_APPLICABLE} and (unsure := named_code.rests_on_possible(
                named_code.only_possible(shown, obligation["evidence_ids"]), str(item["rationale"]),
                str((obligation.get("subject") or {}).get("name") or ""))):
            value["gaps"].append(named_code.POSSIBLE_GAP + ", ".join(unsure))
        elif shown and outcome in {"satisfied", NOT_APPLICABLE} and (unsure := _rests_on_what_is_open(
                package, obligation, shown, item, [resolved for _, resolved, _ in resolved_citations])):
            value["gaps"].append(named_code.POSSIBLE_GAP + ", ".join(unsure))
        if obligation["evidence_mode"] in {"dynamic_runtime", "manual_observation"}:
            value["gaps"].append("no accepted environment-bound runtime/manual evidence adapter is available")
        if as_shipped and outcome == "satisfied" and not value["gaps"]:
            value[switches.FIELD] = as_shipped
            value["gaps"].append(switches.HOLDS_AS_SHIPPED + ", ".join(as_shipped))
        value["outcome"] = outcome if not value["gaps"] else "cannot_verify"
        if value["outcome"] == "not_satisfied":
            value["hypotheses"] = list(item["hypotheses"])
        if value["outcome"] == "cannot_verify" and not value["evidence_requests"] and switches.FIELD not in value:
            value["evidence_requests"] = ["Obtain decisive subject-bound evidence for the invariant and alternate paths."]
        accepted.append(value)
    return accepted


def _rests_on_what_is_open(package: Mapping[str, Any], obligation: Mapping[str, Any], shown: Iterable[Mapping[str, Any]],
                           item: Mapping[str, Any], cited: Iterable[Mapping[str, Any]]) -> list[str]:
    """What a pass rests on that was only found as possible, or of which the list that it was given is not complete."""
    asked = set(obligation["evidence_ids"])
    given = [entry for entry in shown if asked & set(entry.get("primary_evidence_ids", ()))]
    said = [str(text) for text in (item["rationale"], *item["limitations"], *item["assumptions"])]
    own = [record for record in package.get("evidence_references", ()) if record.get("evidence_id") in asked]
    return [*queued.rests_on(given, said, cited=[record["reference"]["locator"] for record in cited],
                             asked=own or [{"source_subject": obligation.get("subject")}]),
            *member_uses.rests_on(given, said)]


def _review_plan(packages: Sequence[Mapping[str, Any]], worker: Mapping[str, Any],
                 worker_profile: Mapping[str, Any], reviewer_profile: Mapping[str, Any],
                 ) -> list[tuple[Mapping[str, Any], list[Mapping[str, Any]]]]:
    """Which profile reviews which obligations, so that no model reviews its own answer when it can be avoided.

    An answer written by the reviewer's model, as the assessor's rescue or after a refusal, goes to the assessor's
    model. Everything else goes to the reviewer, with unchanged packages.
    """
    reviewer_model, worker_model = _model_name(reviewer_profile["model"]), _model_name(worker_profile["model"])
    if reviewer_model == worker_model:
        return [(reviewer_profile, list(packages))]
    main: list[Mapping[str, Any]] = []
    swapped: list[Mapping[str, Any]] = []
    for package in packages:
        written = worker.get("answered_by", {}).get(package["row_id"], {})
        others, own = [], []
        for item in package["proof_obligations"]:
            asked = (written.get(item["obligation_id"]) or {}).get("asked", ())
            (own if reviewer_model in asked and worker_model not in asked else others).append(item)
        if not own:
            main.append(package)
        elif not any(item.get("supported") for item in others):
            swapped.append(package)
        else:
            main.append(_slice_package_obligations(package, others))
            swapped.append(_slice_package_obligations(package, own))
    return [(profile, items) for profile, items in ((reviewer_profile, main), (worker_profile, swapped)) if items]


def _selected_for_review(packages: Sequence[Mapping[str, Any]], worker: Mapping[str, Any],
                         share: float, always: Iterable[tuple[str, str]] = ()) -> tuple[list[Mapping[str, Any]], dict[str, set[str]]]:
    """What the reviewer answers too, and per row the supported obligations it does not.

    Every verdict of the assessor is reviewed, also one whose citations fail later, and every question that it once
    failed before it read more; so is each question of ``always``. Another obligation without a verdict is reviewed when the digest of its identity
    falls within the share, whatever the order or batch.
    """
    verdicts = {(row["row_id"], item["obligation_id"]) for row in worker["proposal"]["results"]
                for item in row["obligations"] if item["outcome"] != "cannot_verify"}
    verdicts |= {*follow_up.disputed_failures(worker["proposal"]), *always}
    selected: list[Mapping[str, Any]] = []
    left_out: dict[str, set[str]] = {}
    for package in packages:
        unreviewed = {
            item["obligation_id"] for item in package["proof_obligations"]
            if item.get("supported") and (key := (package["row_id"], item["obligation_id"])) not in verdicts
            and int(digest(["cannot_verify_review", *key])[:16], 16) >= share * 2 ** 64}
        if not unreviewed:
            selected.append(package)
            continue
        left_out[package["row_id"]] = unreviewed
        kept = [item for item in package["proof_obligations"] if item["obligation_id"] not in unreviewed]
        if any(item.get("supported") for item in kept):
            selected.append(_slice_package_obligations(package, kept))
    return selected, left_out


def _merge_reviews(reviews: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    if len(reviews) == 1:
        return dict(reviews[0])
    rows: dict[str, dict[str, Any]] = {}
    statuses: dict[str, list[dict[str, Any]]] = {}
    row_gaps: dict[str, set[str]] = {}
    for review in reviews:
        for row in (review["proposal"] or {"results": ()})["results"]:
            held = rows.setdefault(row["row_id"], {**row, "obligations": []})
            held["obligations"].extend(row["obligations"])
        for row_id, status in review["row_status"].items():
            statuses.setdefault(row_id, []).append({"status": status})
        for row_id, items in review["row_gaps"].items():
            row_gaps.setdefault(row_id, set()).update(items)
    status = _merge_status(reviews)
    receipts = [item for review in reviews for item in review["receipts"]]
    return {
        "status": status,
        "proposal": {"schema": TURN_SCHEMA, "action": "final", "results": list(rows.values())} if rows else None,
        "review_flow": reviews[0]["review_flow"],
        "attempts": [item for review in reviews for item in review["attempts"]],
        "guidance": reviews[0]["guidance"],
        "retrieval_requests": sum(review["retrieval_requests"] for review in reviews),
        "receipt": receipts[0] if len(receipts) == 1 else None, "receipts": receipts,
        "parts": [item for review in reviews for item in review["parts"]],
        "row_status": {row_id: _merge_status(items) for row_id, items in statuses.items()},
        "row_gaps": {row_id: sorted(items) for row_id, items in row_gaps.items()},
        "answered_by": _merge_answered_by(reviews),
        "looked_up": [item for review in reviews for item in review.get("looked_up", ())],
        **({"reuse_basis": [item for review in reviews for item in review.get("reuse_basis", ())]}
           if status == "reused" else {}),
    }


def _scope_name(package: Mapping[str, Any]) -> str:
    control = package["control"]
    return (f"component {package['component']['component_id']}, "
            f"control {control.get('id') or control.get('identity')}")


def _obligation_name(item: Mapping[str, Any]) -> str:
    subject = item.get("subject") or {}
    locator = subject.get("locator") or {}
    if not locator.get("path"):
        return str(item["obligation_id"])
    return f"{subject.get('name')} {locator['path']}:{locator['lines'][0]}"


def _readable(text: str, packages: Sequence[Mapping[str, Any]]) -> str:
    """Replace row and obligation hashes in a recorded error by what they stand for."""
    for package in packages:
        names = [(item["obligation_id"], _obligation_name(item)) for item in package["proof_obligations"]]
        for identity, name in (*names, (package["row_id"], _scope_name(package))):
            if identity in text and identity != name:
                text = re.sub(rf"(?<!\w){re.escape(identity)}(?!\w)", lambda _, name=name: name, text)
    return text


def gaps_before_review(row: Mapping[str, Any]) -> list[str]:
    """The gaps of an assessed row that stand whatever the review, which is still to run, will say."""
    waiting = {REVIEW_NOT_DISPATCHED}
    outcomes = {item.get("outcome") for item in row.get("obligations", ())}
    if len(outcomes) < 2 and outcomes <= {"satisfied", NOT_APPLICABLE}:
        waiting.add(CONTROL_UNRESOLVED)
    return [gap for gap in row.get("gaps", ()) if gap not in waiting]


def _named_obligations(items: Sequence[Mapping[str, Any]]) -> str:
    named = ", ".join(_obligation_name(item) for item in items[:MAX_NAMED_OBLIGATIONS])
    more = len(items) - MAX_NAMED_OBLIGATIONS
    return f"{named} and {more} more" if more > 0 else named


def _lost_to_budget(package: Mapping[str, Any], role: str, status: str,
                    answered: set[str], reviewed: set[str]) -> str:
    """Name what an oversized request cost this row."""
    if status != "input_budget":
        return ""
    wanted = [item for item in package["proof_obligations"]
              if item.get("supported") and (role == "worker" or item["obligation_id"] in answered)]
    lost = [item for item in wanted if item["obligation_id"] not in (answered if role == "worker" else reviewed)]
    if not lost:
        return ""
    what = ("supported obligation(s) have no answer" if role == "worker"
            else "answered obligation(s) have no independent review")
    return f" ({_scope_name(package)}): {len(lost)} of {len(wanted)} {what}: {_named_obligations(lost)}"


def asked_package(package: Mapping[str, Any]) -> Mapping[str, Any]:
    """The package without the questions that are deliberately not asked, and without their source."""
    items = package["proof_obligations"]
    kept = [item for item in items if not item.get("not_asked")]
    return package if len(kept) == len(items) else _slice_package_obligations(package, kept)


def _askable(packages: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return [asked_package(package) for package in packages
            if any(item.get("supported") for item in package["proof_obligations"])]


def _with_questions(package: Mapping[str, Any], original: Mapping[str, Any],
                    wanted: Iterable[tuple[str, str]]) -> Mapping[str, Any]:
    """The package with these questions as they were before the first pass set them aside."""
    items = [before if (package["row_id"], before["obligation_id"]) in wanted else item for item, before in zip(
        package["proof_obligations"], original["proof_obligations"], strict=True)]
    return package if all(map(operator.is_, items, package["proof_obligations"])) else {
        **package, "proof_obligations": items}


def run_batch(*, repository_root: Path, run_root: Path, batch: Mapping[str, Any],
              packages: Sequence[Mapping[str, Any]], settings: OwaspSettings,
              worker_profile: Mapping[str, Any], reviewer_profile: Mapping[str, Any],
              resolver: EvidenceResolver | None, infer: Infer, independent: bool = True,
              worker_result: Mapping[str, Any] | None = None,
              review_result: tuple[Mapping[str, Any], Mapping[str, set[str]]] | None = None,
              validation_retrieval: Mapping[str, int] | None = None,
              fallback_profile: Mapping[str, Any] | None = None,
              first_pass_profile: Mapping[str, Any] | None = None,
              group_profile: Mapping[str, Any] | None = None,
              failure_profile: Mapping[str, Any] | None = None,
              failure_result: Mapping[str, Any] | None = None,
              part_pool: PublicationThreadPoolExecutor | None = None,
              max_part_workers: int | None = None,
              attempt_id: str = "-", unit_id: str = "validation.assessment",
              response_remediation_attempts: int | None = None,
              outage_gate: OutageGate | None = None) -> dict[str, Any]:
    first_pass = worker_result.get("first_pass") if worker_result is not None else None
    if worker_result is None and first_pass_profile is not None and resolver is not None:
        step_id, _, task_id = unit_id.partition(".")
        first_pass = run_first_pass(
            repository_root=repository_root, run_root=run_root, batch=batch, packages=packages,
            profile=first_pass_profile, infer=infer, correlation={
                "run_id": resolver.scope.run_id, "job_id": "job_owasp_control_assessment",
                "attempt_id": attempt_id, "step_id": step_id, "task_id": task_id or "-"})
    unmarked, earlier = earlier_failures.taken_from(packages)
    packages = mark_set_aside(unmarked, first_pass)
    ready = _askable(packages)
    if ready and resolver is None:
        raise ValueError("dispatchable obligations require an accepted evidence resolver")
    retrieval_metrics = (resolver.metrics if resolver is not None else
                         {"attempts": 0, "denials": 0, "truncations": 0, "missing": 0})
    retrieval_before = dict(retrieval_metrics)
    ready_ids = {package["row_id"] for package in ready}
    empty = {"status": "not_dispatched", "proposal": None, "attempts": []}
    if (worker_result is not None and worker_result.get("proposal") is not None
            and worker_result.get("review_flow", ReviewFlow.DIRECT.value) != settings.review_flow):
        raise ValueError("OWASP verification cannot mix assessor and reviewer flows")
    effective_fallback = reviewer_profile if fallback_profile is None else fallback_profile
    cheaper = [package for package in ready
               if group_profile is not None and for_cheaper_model(package, settings.control_groups)]
    cheaper_ids = {package["row_id"] for package in cheaper}
    worker = dict(worker_result) if worker_result is not None else _merge_reviews([investigate(
        repository_root=repository_root, run_root=run_root, batch=batch, packages=items,
        role="control_assessor", profile=profile, fallback_profile=fallback,
        settings=settings, resolver=resolver, infer=infer, part_pool=part_pool,
        max_part_workers=max_part_workers,
        attempt_id=attempt_id, unit_id=unit_id,
        response_remediation_attempts=response_remediation_attempts, outage_gate=outage_gate)
        # The assessor's model takes over what the cheaper one cannot answer.
        for profile, fallback, items in (
            (worker_profile, effective_fallback, [item for item in ready if item["row_id"] not in cheaper_ids]),
            (group_profile, worker_profile, cheaper)) if items]) if ready else empty
    if worker_result is None and first_pass is not None:
        if not ready and first_pass["set_aside"]:
            worker = {**empty, "status": "succeeded", "row_status": {}, "parts": [],
                      "proposal": {"schema": TURN_SCHEMA, "action": "final", "results": []}}
        worker = {"guidance": first_pass.get("guidance"), **worker,
                  "first_pass": {key: value for key, value in first_pass.items() if key != "attempts"},
                  "attempts": [*first_pass["attempts"], *worker["attempts"]]}
    worker_rows = {row["row_id"]: row for row in worker["proposal"]["results"]} if worker["proposal"] else {}
    accepted = {package["row_id"]: accept_obligations(
        package, worker_rows.get(package["row_id"]), resolver,
        refused=_refused_in(result, package["row_id"]), answered_by=result.get("answered_by", {}).get(package["row_id"]),
        looked_up=result.get("looked_up", ()))
        for package in packages for result in (worker if package["row_id"] in ready_ids else empty,)}
    # A failure of an earlier attempt that this assessor does not find; one that it finds is checked without a hint.
    # The first pass or an assessor without an answer keeps no such question from the verifiers.
    unfailed = {(package["row_id"], item["obligation_id"]) for package in unmarked for item, answer in zip(
        package["proof_obligations"], accepted[package["row_id"]], strict=True)
        if item.get("supported") and answer["outcome"] != failure_check.FAILED}
    unanswered = not independent and worker["proposal"] is None and bool(unfailed & earlier.keys())
    earlier = {key: item for key, item in earlier.items() if failure_profile is not None and key in unfailed}
    to_verify = [_with_questions(package, original, earlier)
                 for package, original in zip(packages, unmarked, strict=True)]
    verifiable = _askable(to_verify)
    # A new request context with the original evidence and the source the assessor looked up, but no worker
    # answer or transcript. Only a failure that its own model later read otherwise comes with both readings, and one
    # that two models found in an earlier attempt, and this assessor does not find, with its reason.
    reviewer = empty
    left_out: Mapping[str, set[str]] = {}
    to_review: Sequence[Mapping[str, Any]] = []
    if review_result is not None:
        reviewer, left_out = review_result
        to_review = verifiable if reviewer["status"] != "not_dispatched" else []
    elif verifiable and independent and worker.get("proposal") is not None:
        to_review, left_out = _selected_for_review(verifiable, worker, settings.cannot_verify_review_share, earlier)
    elif independent and earlier:
        to_review, left_out = _selected_for_review(verifiable, {"proposal": {"results": []}}, 0, earlier)

    def review(asked: Mapping[str, Any], profile: Mapping[str, Any], items: Sequence[Mapping[str, Any]],
               *answers: Mapping[str, Any]) -> dict[str, Any]:
        avoid = {name for package in items for item in package["proof_obligations"] for outcome in answers
                 for name in (outcome.get("answered_by", {}).get(package["row_id"], {}).get(item["obligation_id"])
                              or {}).get("asked", ())}
        items = with_looked_up(items, [*earlier_failures.cited_places(items, earlier), *worker.get("looked_up", ())],
                               resolver=resolver,
                               max_lines=settings.max_source_lines,
                               max_input_tokens=int(profile["max_input_tokens"]),
                               wire=str(profile.get("provider") or "").strip() == "copilot-sdk")
        items = earlier_failures.shown(follow_up.with_readings(items, answers), earlier)
        return with_gaps(investigate(
            repository_root=repository_root, run_root=run_root, batch=asked, packages=items,
            role="independent_reviewer", profile=profile, settings=settings, resolver=resolver, infer=infer,
            part_pool=part_pool, max_part_workers=max_part_workers, attempt_id=attempt_id, unit_id=unit_id,
            response_remediation_attempts=response_remediation_attempts, avoid_models=sorted(avoid),
            outage_gate=outage_gate), items)

    if to_review and review_result is None:
        reviewer = _merge_reviews([review(batch, profile, items, worker) for profile, items in
                                   _review_plan(to_review, worker, worker_profile, reviewer_profile)])
    # What the assessor fails is asked once more, of a second verifier on another model, whatever the reviewer said.
    checker = empty if failure_result is None else failure_result
    if failure_profile is not None and failure_result is None and review_result is None:
        wanted = {*failure_check.claimed_failures(accepted), *earlier}
        if failed := failure_check.questions_of(to_review, wanted):
            checker = review(failure_check.batch_of(batch), failure_profile, failed, worker, reviewer)
    review_rows = {row["row_id"]: row for row in reviewer["proposal"]["results"]} if reviewer["proposal"] else {}
    checker_rows = {row["row_id"]: row for row in checker["proposal"]["results"]} if checker["proposal"] else {}
    to_review_ids = {package["row_id"] for package in to_review}
    results = []
    for package, verified in zip(packages, to_verify, strict=True):
        row_worker = worker if package["row_id"] in ready_ids else empty
        row_reviewer = reviewer if package["row_id"] in to_review_ids else empty
        unreviewed = left_out.get(package["row_id"], set())
        assessed = accepted[package["row_id"]]
        reviewed_obligations = accept_obligations(
            verified, review_rows.get(package["row_id"]), resolver,
            refused=_refused_in(row_reviewer, package["row_id"]),
            answered_by=row_reviewer.get("answered_by", {}).get(package["row_id"]), looked_up=row_reviewer.get("looked_up", ()))
        answered_ids = {item["obligation_id"]
                        for item in (worker_rows.get(package["row_id"]) or {}).get("obligations", ())}
        reviewed_ids = {item["obligation_id"]
                        for item in (review_rows.get(package["row_id"]) or {}).get("obligations", ())}
        states, disagreements, gaps, refs, observations = [], [], [], [], []
        written, checked = (result.get("answered_by", {}).get(package["row_id"], {})
                            for result in (row_worker, row_reviewer))
        rechecked = {item["obligation"]["obligation_id"]: item for item in accept_obligations(
            verified, checker_rows.get(package["row_id"]), resolver,
            refused=_refused_in(checker, package["row_id"]),
            answered_by=checker.get("answered_by", {}).get(package["row_id"]), looked_up=checker.get("looked_up", ()))} if failure_profile is not None else {}
        same_model: dict[str, int] = {}
        for first, second in zip(assessed, reviewed_obligations, strict=True):
            status = first["outcome"]
            review_status = second["outcome"]
            obligation_id = first["obligation"]["obligation_id"]
            if obligation_id in unreviewed:
                second.update(gaps=[NOT_SELECTED_FOR_REVIEW], evidence_requests=[])
            reviewed = obligation_id in reviewed_ids and bool(first["obligation"].get("supported"))
            shared = _shared_models(written.get(obligation_id), checked.get(obligation_id)) if reviewed else []
            for model in shared[:1]:
                same_model[model] = same_model.get(model, 0) + 1
            depends_on = switches.of_both(first, second) if reviewed and not shared else []
            disposition = (
                switches.DEPENDS_ON_SWITCH
                if depends_on
                else "independently_assessed"
                if reviewed and not shared and status == review_status and status != "cannot_verify"
                else NO_FAILURE_FOUND
                if reviewed and not shared and no_failure_found(status, review_status)
                else "dissent"
                if reviewed and status != review_status and "cannot_verify" not in {status, review_status}
                else "unresolved"
                if reviewed
                else "pending"
            )
            if (failure_profile is not None and status == failure_check.FAILED
                    and package["row_id"] in to_review_ids and obligation_id not in unreviewed):
                disposition = failure_check.settle(
                    first, second, rechecked[obligation_id], configured=str(failure_profile["model"]),
                    completion=_row_completion(checker, package["row_id"]),
                    written=[written.get(obligation_id), checked.get(obligation_id), checker.get(
                        "answered_by", {}).get(package["row_id"], {}).get(obligation_id)],
                    agrees=disposition == "independently_assessed")
            if ((finding := earlier.get((package["row_id"], obligation_id))) is not None
                    and package["row_id"] in to_review_ids and obligation_id not in unreviewed
                    and not earlier_failures.settle(first, second, rechecked[obligation_id], finding, written=[
                        checked.get(obligation_id), checker.get("answered_by", {}).get(package["row_id"], {}).get(
                            obligation_id)]) and disposition in {"independently_assessed", NO_FAILURE_FOUND, switches.DEPENDS_ON_SWITCH}):
                disposition = "unresolved"
            # A failure that the second verifier confirms against the reviewer is settled, but the dispute stays visible.
            settled = disposition == "independently_assessed" and status != review_status
            if disposition == "dissent" or settled and review_status != "cannot_verify":
                disagreements.append({"obligation_id": first["obligation"]["obligation_id"],
                                      "worker": status, "reviewer": review_status,
                                      "worker_rationale": first.get("rationale"),
                                      "reviewer_rationale": second.get("rationale"),
                                      **({"second_verifier": again["outcome"],
                                          "second_verifier_rationale": again.get("rationale")}
                                         if (again := first.get(failure_check.NAME)) else {}),
                                      **({"settled": True} if settled else {})})
            if disposition in {NO_FAILURE_FOUND, switches.DEPENDS_ON_SWITCH}:
                status = disposition
            elif status == failure_check.FAILED and not failure_check.stands(first):
                status = "cannot_verify"
            elif status in {"satisfied", NOT_APPLICABLE} and disposition != "independently_assessed":
                status = "cannot_verify"
            first.update({"disposition": disposition, "independent_assessment": second,
                          "final_outcome": status, **({switches.FIELD: depends_on} if status == switches.DEPENDS_ON_SWITCH else {})})
            if besides := other_flaws.of_answers(package["control"]["id"], first["obligation"], {
                    "assessor": first, "independent_reviewer": second}):
                first[other_flaws.FIELD] = besides
                observations.extend(besides_observations(package["row_id"], first))
            states.append(status)
            refs.extend((*first["supporting"], *first["contradictory"], *second["supporting"], *second["contradictory"]))
            again = first.get(failure_check.NAME) or (first.get(earlier_failures.RECORD) or {}).get("second_verifier") or {}
            refs.extend((*again.get("supporting", ()), *again.get("contradictory", ())))
            gaps.extend(first["gaps"])
            # A reviewer that was never asked did not leave an obligation out.
            if row_reviewer["status"] != "not_dispatched" and obligation_id not in unreviewed:
                gaps.extend(second["gaps"])
            claimed = (dispute_of(first) or {}).get("reason") == ASSESSOR_ONLY
            if not claimed:
                observations.extend(obligation_observations(package["row_id"], first, disposition))
            if claimed or disposition == "dissent":
                observations.extend(disputed_observations(package["row_id"], first))
        observations.extend(missing_reviewer_only(package["row_id"], assessed, observations))
        # A row with some questions that do not fit is neither satisfied nor not_applicable as a whole.
        status = ("not_satisfied" if "not_satisfied" in states else states[0]
                  if len(set(states)) == 1 and states[0] not in {NO_FAILURE_FOUND, switches.DEPENDS_ON_SWITCH} else "cannot_verify")
        supported_items = [item for item in assessed if item["obligation"].get("supported")]
        has_verified_violation = (
            status == "not_satisfied"
            and any(item["final_outcome"] == "not_satisfied" and item["disposition"] == "independently_assessed"
                    for item in supported_items)
        )
        verification = (
            "dissent" if any(not item.get("settled") for item in disagreements) else
            "independently_assessed" if (
                (supported_items and all(item["disposition"] == "independently_assessed" for item in supported_items))
                or has_verified_violation
            ) else
            "pending" if not reviewed_ids and not any(failure_check.NAME in item for item in supported_items)
            else "unresolved"
        )
        gaps.extend(
            f"review not independent ({_scope_name(package)}): {model} both answered and reviewed {count} obligation(s)"
            for model, count in sorted(same_model.items()))
        if status == "cannot_verify":
            if "cannot_verify" in states or not states:
                gaps.append(CONTROL_UNRESOLVED)
            else:
                gaps.extend(f"{states.count(state)} {text}" for state, text in (
                    (NOT_APPLICABLE, SOME_NOT_APPLICABLE), (NO_FAILURE_FOUND, SOME_WITHOUT_FAILURE),
                    (switches.DEPENDS_ON_SWITCH, SOME_DEPEND_ON_SWITCH)) if state in states)
        # A batch dispatched in parts (batching.plan_parts) reports each row's own status and budget gaps.
        row_completion = _row_completion(row_worker, package["row_id"])
        for role, result in (("worker", row_worker), ("reviewer", row_reviewer)):
            role_status = _row_completion(result, package["row_id"])
            if role == "reviewer" and unreviewed:
                gaps.append(f"reviewer: {len(unreviewed)} obligation(s) that the assessor could not verify were "
                            f"{NOT_SELECTED_FOR_REVIEW}")
                if package["row_id"] not in to_review_ids:
                    continue
            if role_status == ROUND_LIMIT:
                gaps.append(f"{role}: {ROUND_LIMIT}, it still asked for source after "
                            f"{_round_limit(settings, 'control_assessor')} round(s) and gave no verdict")
            elif role_status == INCOMPLETE:
                gaps.append(f"{role}: {INCOMPLETE}, {len(_refused_in(result, package['row_id']))} question(s) were refused")
            elif role_status not in {"succeeded", "reused"}:
                gaps.append(f"{role}: {role_status}"
                            + _lost_to_budget(package, role, role_status, answered_ids - unreviewed, reviewed_ids))
            gaps.extend(f"{role}: {_readable(gap, packages)}" for gap in result.get("row_gaps", {}).get(package["row_id"], ()))
        for role, result in (("worker", worker), ("reviewer", reviewer), ("second verifier", checker)):
            if any(package["row_id"] in part.get("no_answer", ()) for part in result.get("parts", ())):
                gaps.append(f"{role}: {not_checked(_scope_name(package))}")
        results.append({
            "row_id": package["row_id"], "package_id": package["package_id"],
            "status": status, "execution_completion": row_completion,
            "verification_status": verification, "coverage_completeness": NOT_APPLICABLE
            if status == NOT_APPLICABLE else "partial"
            if not states or {"cannot_verify", switches.DEPENDS_ON_SWITCH} & set(states) else "scoped",
            "assessment_mode": "assessment", "obligations": assessed,
            "observations": observations, "disagreements": disagreements,
            "worker_attempt_count": sum(attempt.get("dispatched", False)
                and package["row_id"] in attempt.get("row_ids", ()) for attempt in row_worker["attempts"]),
            "reviewer_attempt_count": sum(attempt.get("dispatched", False)
                and package["row_id"] in attempt.get("row_ids", ()) for attempt in row_reviewer["attempts"]),
            "evidence_used": list({digest(ref): ref for ref in refs}.values()),
            "gaps": sorted(set(gaps)),
            "limitations": sorted(set([*package.get("limitations", ()),
                *(text for item in assessed for text in item["limitations"]),
                *(text for item in reviewed_obligations for text in item["limitations"]),
                *(text for item in assessed for text in (item.get(failure_check.NAME) or {}).get("limitations", ())),
                *([AGREED_ONLY] if has_verified_violation and untrusted_input_reach(
                    {"control_identity": package["control"]["id"],
                     "obligations": supported_items}) == REACH_NOT_SHOWN else [])])),
            "lead_eligible": bool(observations),
            "interpretation": "analyst_assessed; underlying evidence required for every downstream security predicate",
        })
    attempts = [*worker["attempts"], *reviewer["attempts"], *checker["attempts"]]
    calls = _model_calls(attempts)
    known_input = [item["input_tokens_reported"] for item in calls if item["input_tokens_reported"] is not None]
    known_output = [item["output_tokens_reported"] for item in calls if item["output_tokens_reported"] is not None]
    asked_rows = {role: [_refused_in(result, row_id) for row_id in sorted(ready_ids)]
                  for role, result in (("worker", worker), ("reviewer", reviewer))}
    refused = {"refused_questions": sum(map(len, asked_rows["worker"])),
               "rows_with_refused_questions": sum(map(bool, asked_rows["worker"])),
               "refused_reviews": sum(map(len, asked_rows["reviewer"]))}
    rows_done = {row["execution_completion"] for row in results if row["row_id"] in ready_ids}
    completions = rows_done | {worker["status"]}
    retrieval = {key: value - retrieval_before.get(key, 0) + (validation_retrieval or {}).get(key, 0)
                 for key, value in retrieval_metrics.items()}
    return {
        "schema": "appsec-review/validator-batch-result/1", "batch_id": batch["batch_id"],
        "fingerprint": batch["fingerprint"], "terminal_state": "succeeded"
        if completions <= {"succeeded", "reused"}
        # Not failed, but some questions have no answer; the rows name them.
        else "incomplete"
        if rows_done != {REFUSED} and completions <= {"succeeded", "reused", ROUND_LIMIT, REFUSED, INCOMPLETE}
        else "failed"
        if worker["proposal"] is not None or any(item.get("dispatched") for item in worker["attempts"])
        or any(part.get("status") == PART_FAILED for part in worker.get("parts", ()))
        else "not_dispatched",
        "results": results, "worker": worker, "independent_review": reviewer,
        **({failure_check.NAME: checker} if failure_profile is not None else {}),
        **({EARLIER_TO_CHECK: True} if unanswered and settings.failure_verifier_profile else {}),
        "metrics": {**_calibration(attempts), "model_calls": sum(item.get("dispatched", True) for item in calls), "attempts": attempts,
                    "model_requested_retrievals": sum(
                        result.get("retrieval_requests", 0) for result in (worker, reviewer, checker)),
                    "retrieval": retrieval, "cost_usd": None,
                    "unreviewed_cannot_verify": sum(map(len, left_out.values())),
                    **refused,
                    "set_aside_by_first_pass": sum(map(len, (first_pass or {}).get("set_aside", {}).values())),
                    "reused_model_results": sum(item["status"] == "reused" for item in (worker, reviewer)),
                    "input_tokens_reported": sum(known_input) if calls and len(known_input) == len(calls) else None,
                    "output_tokens_reported": sum(known_output) if calls and len(known_output) == len(calls) else None,
                    "known_input_tokens_subtotal": sum(known_input) if known_input else None,
                    "known_output_tokens_subtotal": sum(known_output) if known_output else None,
                    "unknown_usage_attempts": sum(item["input_tokens_reported"] is None
                                                  or item["output_tokens_reported"] is None for item in calls)},
    }
