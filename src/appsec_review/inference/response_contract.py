"""Deterministic structured-response contracts, enum semantics, and relational invariants for all LLM requests.

Every structured LLM call receives up-front (and in full during response remediation):
1. The exact expected JSON object shape, closed property sets (`additionalProperties: false`), bounds, and skeleton(s),
2. Every enumerated field's closed allowed values together with per-value semantic definitions, and
3. Explicit cross-field and input-to-output relational invariants that must hold.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
import json
from pathlib import Path
from typing import Any

from .enum_meanings import describe_enum_values

CONTRACT_SCHEMA = "appsec-review/llm-response-contract/1"

# Core reusable enum sets for response contracts
_PREDICATES = (
    "affected_construct",
    "attacker_input_control",
    "source_to_sink_reachability",
    "missing_or_ineffective_guard",
    "configuration_enables",
    "security_impact",
)
_SECURITY_PREDICATES = (
    "memory_corruption",
    "out_of_bounds_read",
    "use_after_free",
    "integer_error",
    "injection",
    "command_injection",
    "sql_injection",
    "code_injection",
    "path_traversal",
    "ssrf",
    "deserialization",
    "authn_bypass",
    "authz_bypass",
    "info_disclosure",
    "crypto_weakness",
    "race_condition",
    "resource_exhaustion",
    "insecure_configuration",
    "supply_chain_compromise",
    "other",
)
_VERIFIER_DISPOSITIONS = (
    "confirmed",
    "supported",
    "contradicted",
    "not_reachable",
    "not_exploitable_in_observed_configuration",
    "insufficient_evidence",
    "duplicate",
    "out_of_scope",
    "coverage_gap",
)
_COMPACT_STANCES = ("supports", "contradicts", "qualifies", "unresolved")
_EVIDENCE_RELATION_KINDS = ("supports", "contradicts", "qualifies")
_JUDGE_SIDES = ("A", "B", "both", "neither", "unresolved")
_JUDGE_OUTCOMES = ("red_correct", "blue_correct", "partly", "neither", "unresolved")
_OWASP_OUTCOMES = ("satisfied", "not_satisfied", "not_applicable", "cannot_verify")
_TRIAGE_SEVERITIES = ("critical", "high", "medium", "low", "info", None)
_TRIAGE_BASES = ("code_context", "cwe_consequence", "rule_precision", "insufficient_context")
_POC_DECLINES = ("insufficient_evidence", "not_applicable", "unsafe_to_attempt")
_REM_WRITER_STATUSES = ("proposal_generated", "manual_design_required", "insufficient_evidence")
_REM_REVIEWER_DECISIONS = ("supported", "contradicted", "unresolved")
_BUILD_REPAIR_OUTCOMES = ("IMAGE_REPAIR", "NOT_IMAGE_REPAIRABLE")
_BUILD_MANAGERS = ("pip", "npm", "pnpm", "yarn", "cargo", "go", "mvn", "gradle", "dotnet", "composer")
_IMAGE_PROFILES = ("native", "rust", "go", "java", "android", "node", "dotnet", "python", "php", "wasm")


def _enum_spec(
    values: Sequence[Any],
    *,
    field_path: str,
    schema_id: str = "",
) -> dict[str, Any]:
    return {
        "allowed": list(values),
        "meanings": describe_enum_values(values, field_path=field_path, schema_id=schema_id),
    }


@lru_cache(maxsize=64)
def _load_schema_enums(rel_schema_path: str) -> dict[str, dict[str, Any]]:
    """Extract enumerated fields and per-value meanings from a checked-in `docs/schemas/` file."""
    try:
        from appsec_review.application_paths import application_asset
        path = application_asset(f"docs/schemas/{rel_schema_path}")
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}

    extracted: dict[str, dict[str, Any]] = {}

    def walk(node: Any, cur_path: str) -> None:
        if isinstance(node, Mapping):
            enum_vals = node.get("enum")
            if isinstance(enum_vals, list) and enum_vals:
                clean_path = (
                    cur_path.replace(".properties.", ".")
                    .replace(".items", "[]")
                    .replace(".$defs.", "#defs.")
                    .lstrip("$.")
                ) or "value"
                extracted[clean_path] = {
                    "allowed": list(enum_vals),
                    "meanings": describe_enum_values(
                        enum_vals,
                        field_path=clean_path,
                        schema_id=rel_schema_path,
                        schema_description=str(node.get("description") or ""),
                        x_enum_descriptions=node.get("x_enum_descriptions"),
                    ),
                }
            for k, v in node.items():
                if k == "enum":
                    continue
                walk(v, f"{cur_path}.{k}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                walk(item, f"{cur_path}[{idx}]")

    walk(doc, "$")
    return extracted


@dataclass(frozen=True, slots=True)
class ResponseContract:
    schema: str
    result_schema: str | None
    role: str
    expected_format: Mapping[str, Any]
    enumerated_fields: Mapping[str, Mapping[str, Any]]
    relational_invariants: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "contract_schema": CONTRACT_SCHEMA,
            "response_schema": self.schema,
            "closed_json_object_only": True,
            "expected_format": dict(self.expected_format),
            "enumerated_fields": {k: dict(v) for k, v in self.enumerated_fields.items()},
            "relational_invariants": list(self.relational_invariants),
        }
        if self.result_schema:
            payload["final_result_schema"] = self.result_schema
        if self.role:
            payload["role"] = self.role
        return payload


def _inner_worker_turn_contract(
    role: str,
    output_schema: str,
    task_input: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, dict[str, Any]], list[str]]:
    """Return `(final_result_shape, enumerated_fields, relational_invariants)` for `worker-turn/1` roles."""
    enums: dict[str, dict[str, Any]] = {}
    invariants: list[str] = []

    norm_out = str(output_schema or "").strip()
    norm_role = str(role or "").strip()

    if norm_role == "source_only_judge":
        from appsec_review.jobs.job_source_only_judgment.judge import MAX_PLACES, VERDICTS

        final_shape = {
            "required": ["verdict", "reason", "places", "missing"],
            "additionalProperties": False,
            "skeleton": {
                "verdict": "|".join(VERDICTS),
                "reason": "<the facts in the code that decide, in plain sentences>",
                "places": [{"path": "<path of a target file>", "start_line": 1, "end_line": 1,
                            "why": "<what these lines show>"}],
                "missing": "<for cannot_tell: what would settle the question; otherwise an empty text>",
            },
        }
        enums["result.verdict"] = _enum_spec(VERDICTS, field_path="result.verdict", schema_id=norm_out)
        invariants += [
            f"places has at most {MAX_PLACES} entries, and at least one when verdict is real or not_real",
            "every entry of places names lines that an earlier turn has shown you",
            "missing is not empty when verdict is cannot_tell",
        ]
        return final_shape, enums, invariants

    if norm_role == "poc_writer" or "poc-writer" in norm_out or "writer-answer" in norm_out:
        final_shape = {
            "oneOf": [
                {
                    "variant": "functions",
                    "additionalProperties": False,
                    "required": [
                        "test_function",
                        "negative_control",
                        "setup",
                        "expected_observation",
                        "breakpoints",
                    ],
                    "optional": ["claim", "notes"],
                    "skeleton": {
                        "test_function": {
                            "name": "poc_trigger_case",
                            "includes": ["<target_header.h>"],
                            "source": "void poc_trigger_case(void) { ... }",
                        },
                        "negative_control": {
                            "name": "poc_benign_control",
                            "source": "void poc_benign_control(void) { ... }",
                        },
                        "setup": ["<deterministic local fixture step>"],
                        "expected_observation": "<bounded observable outcome distinguishing test_function from negative_control>",
                        "breakpoints": [
                            {"function": "<target_symbol>", "line": 1, "why": "<state to inspect>"}
                        ],
                    },
                },
                {
                    "variant": "decline",
                    "additionalProperties": False,
                    "required": ["decline"],
                    "optional": ["claim"],
                    "skeleton": {
                        "decline": {
                            "status": "insufficient_evidence",
                            "why": "<specific missing fact>",
                        },
                    },
                },
            ]
        }
        enums["result.decline.status"] = _enum_spec(
            _POC_DECLINES, field_path="decline.status", schema_id="poc-writer-answer"
        )
        enums.update(
            {f"result.{k}": v for k, v in _load_schema_enums("poc-generation/writer-answer.schema.json").items()}
        )
        invariants.extend([
            "Escape all embedded C/C++/Python/Java/JS quotes (`\\\"`), backslashes (`\\\\`), and newlines (`\\n`) inside JSON strings so the outer `worker-turn/1` parses as strict RFC 8259 JSON.",
            "Inside `result`, obey `additionalProperties: false` (omit inner `schema` inside `result`): emit EITHER `{test_function, negative_control, setup, expected_observation, breakpoints, claim?, notes?}` OR `{decline: {status, why}, claim?}`, never both.",
            "`test_function` (`{name, includes, source}`) and `negative_control` (`{name, source}`) must define `poc_*` functions referencing retrieved declarations and the brief's target symbol/route, and each `breakpoints[*]` item must carry `{function, line, why}`.",
            "Never emit prohibited live-exploit/network/process primitives or decline with `decline.status == \"unsafe_to_attempt\"` on static AST/compile-only checks when benign local inputs suffice.",
        ])
        return final_shape, enums, invariants

    if norm_role == "remediation_writer":
        final_shape = {
            "required": [
                "status", "reason", "violated_invariant", "corrected_invariant", "evidence_ids",
                "patch", "compatibility_effects", "affected_interfaces", "residual_risks",
                "deployment_prerequisites", "regression_spec", "validation_checks", "scope_limitations",
            ],
            "regression_spec_required": [
                "fixtures", "assertions", "positive_cases", "negative_cases",
                "before", "after", "safety_assertion",
            ],
            "skeleton": {
                "status": "proposal_generated",
                "reason": "<concise root-cause & fix summary>",
                "violated_invariant": "<security invariant violated before patch>",
                "corrected_invariant": "<security invariant enforced after patch>",
                "evidence_ids": ["E1"],
                "patch": {
                    "schema": "appsec-review/remediation-exact-patch/1",
                    "files": [{"path": "<admitted source path>", "edits": [{"old": "<exact contiguous source lines>", "new": "<replacement lines>"}]}],
                },
                "compatibility_effects": [],
                "affected_interfaces": [],
                "residual_risks": [],
                "deployment_prerequisites": [],
                "regression_spec": {
                    "fixtures": ["<fixture>"], "assertions": ["<assertion>"],
                    "positive_cases": ["<valid input case>"], "negative_cases": ["<attack/rejected input case>"],
                    "before": "<behavior before fix>", "after": "<behavior after fix>",
                    "safety_assertion": "<invariant check>",
                },
                "validation_checks": [],
                "scope_limitations": [],
            },
        }
        enums["result.status"] = _enum_spec(_REM_WRITER_STATUSES, field_path="status", schema_id="remediation-plan")
        invariants.extend([
            "Bijection rule: `patch` MUST be a non-null `appsec-review/remediation-exact-patch/1` object if and only if `status == \"proposal_generated\"`; for `manual_design_required` or `insufficient_evidence`, `patch` MUST be `null`.",
            "`evidence_ids` must be non-empty, unique, and cite only supplied `accepted_evidence` IDs (`E1..En` or exact `evrel-...` IDs).",
            "Every `patch.files[*].path` must be an admitted `source_files` path (unless `absence_proof: true` with an allowed source suffix), and every `edits[*].old` string must match verbatim contiguous lines from `source_files` without line-number prefixes.",
            "`regression_spec.fixtures`, `assertions`, `positive_cases`, and `negative_cases` must each be non-empty string lists within configured bounds.",
        ])
        return final_shape, enums, invariants

    if norm_role == "remediation_reviewer":
        final_shape = {
            "required": ["decision", "reason", "evidence_ids", "residual_concerns"],
            "additionalProperties": False,
            "skeleton": {
                "decision": "supported",
                "reason": "<independent assessment of whether the patch enforces corrected_invariant>",
                "evidence_ids": ["E1"],
                "residual_concerns": [],
            },
        }
        enums["result.decision"] = _enum_spec(
            _REM_REVIEWER_DECISIONS, field_path="decision", schema_id="remediation-validation"
        )
        invariants.extend([
            "`result` must define ONLY the exact 4 keys `{decision, reason, evidence_ids, residual_concerns}` with no extra properties.",
            "`evidence_ids` must be a non-empty list citing only supplied `accepted_evidence` IDs (`E1..En` or exact `evrel-...` IDs).",
            "`reason` must be non-empty bounded text; `residual_concerns` must be a bounded list of non-empty strings (`[]` if none).",
        ])
        return final_shape, enums, invariants

    if norm_role == "adjudication_judge" or "judge" in norm_out:
        final_shape = {
            "compact_required": ["verdict", "per_predicate", "reason"],
            "expanded_required": ["schema", "claim_id", "verdict", "per_predicate", "citations", "reason"],
            "skeleton": {
                "schema": "appsec-review/judge-result-compact/1",
                "verdict": "A",
                "per_predicate": {
                    "affected_construct": {"verdict": "B", "cites": ["S1"], "why": "<bounded reason>"},
                },
                "reason": "<overall blind-side evaluation citing labels>",
            },
        }
        enums["result.verdict (compact blind side)"] = _enum_spec(
            _JUDGE_SIDES, field_path="judge_side", schema_id="judge-result-compact"
        )
        enums["result.per_predicate.<predicate>.verdict"] = _enum_spec(
            _JUDGE_SIDES, field_path="judge_side", schema_id="judge-result-compact"
        )
        enums["result.per_predicate.<key>"] = _enum_spec(
            _PREDICATES, field_path="predicate", schema_id="judge-result-compact"
        )
        enums["result.verdict (direct non-compact)"] = _enum_spec(
            _JUDGE_OUTCOMES, field_path="judge_outcome", schema_id="judge-result"
        )
        invariants.extend([
            "In blind-shuffled compact mode (`judge-result-compact/1`), `verdict` and every `per_predicate[*].verdict` MUST use only `A`, `B`, `both`, `neither`, or `unresolved` (never raw `red_correct`/`blue_correct`).",
            "`per_predicate` keys must be drawn only from the 6 closed obligation predicates, and every `cites` entry must be a label (`S1`, `K1`, `J1`, ...) or `asr:...` identity visible in this cell's package or retrieval transcript.",
        ])
        return final_shape, enums, invariants

    if norm_role == "independent_verifier" or "verifier" in norm_out:
        final_shape = {
            "compact_required": ["disposition", "per_predicate"],
            "direct_required": ["schema", "claim_id", "proposed_disposition", "citations", "proposed_relations", "evidence_requests", "rationale"],
            "skeleton_compact": {
                "schema": "appsec-review/verifier-compact/1",
                "disposition": "confirmed",
                "per_predicate": {
                    "affected_construct": {"stance": "supports", "cites": ["S1"], "why": "<bounded reason>"},
                },
                "why": "<concise verification rationale>",
                "evidence_requests": [],
            },
            "skeleton_direct": {
                "schema": "appsec-review/verifier-result/1",
                "claim_id": "<exact claim_id from task_input>",
                "proposed_disposition": "confirmed",
                "citations": ["asr:source_file:..."],
                "proposed_relations": [
                    {"predicate": "affected_construct", "kind": "supports", "entity_id": "asr:...", "rationale": "<why>"}
                ],
                "evidence_requests": [],
                "rationale": "<verification summary>",
            },
        }
        enums["result.disposition / proposed_disposition"] = _enum_spec(
            _VERIFIER_DISPOSITIONS, field_path="disposition", schema_id="verifier-result"
        )
        enums["result.per_predicate.<key> / proposed_relations[].predicate"] = _enum_spec(
            _PREDICATES, field_path="predicate", schema_id="verifier-result"
        )
        enums["result.per_predicate.<predicate>.stance"] = _enum_spec(
            _COMPACT_STANCES, field_path="compact_stance", schema_id="verifier-compact"
        )
        enums["result.proposed_relations[].kind"] = _enum_spec(
            _EVIDENCE_RELATION_KINDS, field_path="evidence_relation_kind", schema_id="verifier-result"
        )
        invariants.extend([
            "Use `verifier-compact/1` when the cell prompt requests compact output, or `verifier-result/1` (matching `output_schema`) with exact `claim_id` when direct verifier output is requested.",
            "`confirmed` requires positive direct citations supporting every required proof obligation with zero contradicted predicates; if any required predicate is refuted use `contradicted`/`not_reachable`/`not_exploitable_in_observed_configuration`, and if unproven use `supported` or `insufficient_evidence`.",
            "Every cited label or `asr:<kind>:<sha256>` identity MUST come from this cell's supplied package view or retrieval transcript; never invent IDs.",
        ])
        return final_shape, enums, invariants

    if norm_role == "blue_team_refuter" or "blue-result" in norm_out or "blue-compact" in norm_out:
        final_shape = {
            "compact_required": ["stance"],
            "compact_optional": ["schema", "claim", "predicate", "cites", "why", "per_predicate", "evidence_requests"],
            "skeleton": {
                "schema": "appsec-review/blue-compact/1",
                "stance": "contradicts",
                "per_predicate": {
                    "missing_or_ineffective_guard": {"stance": "contradicts", "cites": ["G1"], "why": "<dominating guard check>"}
                },
                "why": "<concise refutation or qualification>",
                "evidence_requests": [],
            },
        }
        enums["result.stance / per_predicate.*.stance"] = _enum_spec(
            _COMPACT_STANCES, field_path="compact_stance", schema_id="blue-compact"
        )
        enums["result.predicate / per_predicate.<key>"] = _enum_spec(
            _PREDICATES, field_path="predicate", schema_id="blue-compact"
        )
        invariants.extend([
            "Every `cites` label or `asr:...` identity must exist in this cell's package view or retrieval transcript.",
            "When `stance` is `contradicts` or `qualifies`, cite concrete guard, reachability, or configuration evidence.",
        ])
        return final_shape, enums, invariants

    if "chain-composer" in norm_out:
        final_shape = {
            "required": ["candidates", "gaps"],
            "additionalProperties": False,
            "skeleton": {"candidates": [], "gaps": []},
        }
        enums.update(
            {f"result.{k}": v for k, v in _load_schema_enums("inference-security-review/chain-composer-result.schema.json").items()}
        )
        invariants.extend([
            "Propose only chains whose step claim IDs and ordered pairs appear in the admitted candidate inputs, respecting `candidate_limit` and `max_links`.",
            "Every cited entity/evidence ID must belong to this cell's package or retrieval transcript.",
        ])
        return final_shape, enums, invariants

    if "chain-challenge" in norm_out:
        final_shape = {
            "required": ["chain_id", "checks", "gaps"],
            "additionalProperties": False,
            "skeleton": {"chain_id": "<input chain_id>", "checks": [], "gaps": []},
        }
        enums.update(
            {f"result.{k}": v for k, v in _load_schema_enums("inference-security-review/chain-challenge-result.schema.json").items()}
        )
        invariants.extend([
            "`chain_id` must match the exact input chain under evaluation, and every check must cite only admitted entities/labels from this cell.",
        ])
        return final_shape, enums, invariants

    if "club-lead-selection" in norm_out:
        final_shape = {
            "required": [
                "schema", "area_id", "selection_reason",
                "outside_in_question", "inside_out_question", "shared_boundaries_noted",
            ],
            "skeleton": {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": "<exact area_id from available_areas>",
                "selection_reason": "<why selected>",
                "outside_in_question": "<entry-to-sink reading question>",
                "inside_out_question": "<sink/invariant-up reading question>",
                "shared_boundaries_noted": [],
            },
        }
        invariants.append("`area_id` MUST match one of the unclaimed `available_areas[*].area_id` values in `task_input`.")
        return final_shape, enums, invariants

    if "club-reviewer-observation" in norm_out:
        final_shape = {
            "required": [
                "schema", "direction", "prediction", "observation_summary", "citations",
                "strongest_counterevidence", "counterevidence_citations",
                "uncertainty_and_limits", "missing_fact", "missing_supplier",
            ],
        }
        enums.update(
            {f"result.{k}": v for k, v in _load_schema_enums("independent-review-club/reviewer-observation.schema.json").items()}
        )
        invariants.extend([
            "`direction` must match your assigned reading direction (`outside_in` or `inside_out`).",
            "All `citations` and `counterevidence_citations` must resolve to labels/entities shown in this cell's package or retrieval transcript.",
        ])
        return final_shape, enums, invariants

    if "club-lead-reconciliation" in norm_out:
        final_shape = {
            "required": [
                "schema", "outcome", "reconciliation_summary",
                "propositions", "cross_team_questions", "followup_requests",
            ],
        }
        enums.update(
            {f"result.{k}": v for k, v in _load_schema_enums("independent-review-club/lead-reconciliation.schema.json").items()}
        )
        invariants.extend([
            "Every proposition must cite admitted construct/evidence anchors from the area or reader observations and use closed `security_predicate` and `lead_position` enums.",
        ])
        return final_shape, enums, invariants

    if "club-lead-remaining-claims" in norm_out:
        final_shape = {"required": ["schema", "summary", "propositions", "earlier_claims"]}
        enums.update(
            {f"result.{k}": v for k, v in _load_schema_enums("independent-review-club/lead-remaining-claims.schema.json").items()}
        )
        invariants.extend([
            "Every proposition must cite admitted construct/evidence anchors from the area or reader observations and use closed `security_predicate` and `lead_position` enums.",
            "`earlier_claims[].index` refers to `earlier_claims_to_settle`, and `merged_into` to `claims_already_made`.",
        ])
        return final_shape, enums, invariants

    if "club-blue-challenge" in norm_out:
        final_shape = {
            "required": ["schema", "challenges"],
            "skeleton": {"schema": "appsec-review/club-blue-challenge/1", "challenges": []},
        }
        enums.update(
            {f"result.{k}": v for k, v in _load_schema_enums("independent-review-club/blue-challenge.schema.json").items()}
        )
        invariants.extend([
            "Each challenge item must reference an exact supplied proposition ID, use a closed `disposition` (`contradicts`, `narrows`, `unresolved`), and cite only admitted labels/entities.",
        ])
        return final_shape, enums, invariants

    # Default ISR Red discovery / hypothesis hunter / exploit analyst compact & direct contracts
    final_shape = {
        "additionalProperties": False,
        "compact_required": ["claims"],
        "compact_optional": ["schema", "chain_seeds", "no_claim", "blocked"],
        "claim_required": [
            "id",
            "leads",
            "security_predicate",
            "statement",
            "support",
        ],
        "claim_optional": [
            "cwe",
            "mechanism",
            "entry",
            "trigger",
            "consequence",
            "preconditions",
            "affected",
            "counter",
            "obligations",
            "taint_paths",
            "evidence_requests",
            "missing",
            "poc_basis",
        ],
        "skeleton": {
            "schema": "appsec-review/red-compact/1",
            "claims": [
                {
                    "id": "claim-1",
                    "leads": ["L1"],
                    "cwe": "CWE-125",
                    "security_predicate": "out_of_bounds_read",
                    "statement": "<bounded claim statement>",
                    "support": {"affected_construct": ["S1"]},
                }
            ],
            "no_claim": [],
            "blocked": [],
        },
    }
    enums["result.claims[].security_predicate"] = _enum_spec(
        _SECURITY_PREDICATES, field_path="security_predicate", schema_id="red-compact"
    )
    enums["result.claims[].obligations.<predicate>"] = _enum_spec(
        _PREDICATES, field_path="predicate", schema_id="red-compact"
    )
    enums["result.claims[].obligations.<predicate>.stance"] = _enum_spec(
        _COMPACT_STANCES, field_path="compact_stance", schema_id="red-compact"
    )
    invariants.extend([
        "Every `claims[*]` object obeys `additionalProperties: false` and MUST carry `{id, leads, security_predicate, statement, support}` (`id` matching `^[a-z][a-z0-9_-]{0,63}$`).",
        "Every cited label (`L1`, `S1`, `K1`, `G1`, ...) or `asr:<kind>:<sha256>` identity in `leads`, `support`, `counter`, `affected`, `obligations`, `taint_paths`, `poc_basis`, `no_claim`, or `blocked` MUST exist in this cell's supplied package view or prior retrieval turns; never invent labels or raw file paths.",
        "`cwe` must match `^CWE-[1-9][0-9]{0,4}$` (or `null`), `security_predicate` must be one of the 20 closed `security-predicates/1` tokens, and `no_claim` / `blocked` must be JSON arrays of labels or `{lead, why?}` objects.",
        "Respect configured list ceilings (`claims <= 32`, `labels <= 32`, `poc_basis.entry <= 8`, `poc_basis.path <= 16`, `poc_basis.trigger <= 8` with non-empty `<=240`-char text fields).",
    ])
    return final_shape, enums, invariants


def _compact_contract_role(raw_role: str, schema: str) -> str:
    cleaned = str(raw_role or "").strip()
    if not cleaned:
        return ""
    if "\n" not in cleaned and len(cleaned) <= 80 and not cleaned.startswith("#"):
        return cleaned
    if schema.startswith("appsec-review/target-analysis-proposal/"):
        return "target_analysis_planner"
    first_line = cleaned.splitlines()[0].strip()
    if first_line.lower().startswith("# role:"):
        heading = first_line[7:].strip()
        for sep in ("\u2014", " - ", ":"):
            if sep in heading:
                heading = heading.split(sep, 1)[0].strip()
        slug = "".join(ch if ch.isalnum() else "_" for ch in heading.lower()).strip("_")
        while "__" in slug:
            slug = slug.replace("__", "_")
        if slug:
            return slug[:64]
    return "model_worker"


def compile_request_response_contract(request: Any) -> dict[str, Any]:
    """Compile the deterministic up-front & remediation `ResponseContract` dictionary for `request`."""
    schema = str(getattr(request, "schema", "") or "")
    role = _compact_contract_role(str(getattr(request, "role", "") or ""), schema)
    task_input = getattr(request, "task_input", None)
    summary = getattr(request, "summary", None)

    # 1. Multi-turn worker-turn/1 (ISR cells, Club, PoC writer, Remediation writer & reviewer)
    if schema == "appsec-review/worker-turn/1":
        t_in = task_input if isinstance(task_input, Mapping) else {}
        out_schema = str(t_in.get("output_schema") or "")
        protocol = t_in.get("turn_protocol") if isinstance(t_in.get("turn_protocol"), Mapping) else (
            t_in.get("protocol") if isinstance(t_in.get("protocol"), Mapping) else {}
        )
        actions = list(protocol.get("actions") or ("retrieve", "final"))
        final_shape, inner_enums, inner_invariants = _inner_worker_turn_contract(role, out_schema, t_in)
        enums: dict[str, dict[str, Any]] = {
            "action": _enum_spec(actions, field_path="action", schema_id=schema),
            **inner_enums,
        }
        retrieve_key = "request_or_requests" if role in {"remediation_writer", "remediation_reviewer"} else "requests"
        expected_format: dict[str, Any] = {
            "top_level_variants": {
                **(
                    {
                        "retrieve_turn": {
                            "required": ["schema", "action", "requests"] if retrieve_key == "requests" else ["schema", "action", "requests (or request)"],
                            "forbidden": ["result"],
                            "skeleton": {
                                "schema": schema,
                                "action": "retrieve",
                                "requests": [{"tool": "<granted tool name>", "parameters": {}}],
                            } if retrieve_key == "requests" else {
                                "schema": schema,
                                "action": "retrieve",
                                "requests": [{"path": "<admitted path>", "start_line": 1, "end_line": 40}],
                            },
                        }
                    }
                    if "retrieve" in actions
                    else {}
                ),
                "final_turn": {
                    "required": ["schema", "action", "result"],
                    "forbidden": ["requests", "request"],
                    "skeleton": {"schema": schema, "action": "final", "result": final_shape},
                },
            }
        }
        invariants = [
            f"Top-level JSON object MUST carry `\"schema\": \"{schema}\"` and `\"action\"` in `{actions}` with NO extra top-level keys.",
            "Mutual exclusion: when `action == \"retrieve\"`, include non-empty `requests` within `[min_requests_per_turn..max_requests_per_turn]` (and `<= remaining_queries`, not counting continuations of open lists) and NEVER include `result`; when `action == \"final\"`, include `result` object and NEVER include `requests`.",
            "When `final_required` is `true` (or `remaining_queries == 0` and no `open_lists` are reported), `action` MUST be `\"final\"`.",
            *inner_invariants,
        ]
        return ResponseContract(
            schema=schema,
            result_schema=out_schema or None,
            role=role,
            expected_format=expected_format,
            enumerated_fields=enums,
            relational_invariants=tuple(invariants),
        ).to_dict()

    # 2. OWASP direct & staged turns
    if schema in {"appsec-review/owasp-assessment-turn/1", "appsec-review/owasp-review-stage/1"}:
        t_in = task_input if isinstance(task_input, Mapping) else {}
        stage = str(t_in.get("review_stage") or "")
        if schema == "appsec-review/owasp-review-stage/1" and stage in {"consider", "elaborate", "assess"}:
            actions = [stage]
        elif stage == "conclude" or not stage and (t_in.get("contract") or {}).get("actions") == ["final"]:
            actions = ["final"]
        else:
            actions = ["retrieve", "final"]
        enums = {
            "action": _enum_spec(actions, field_path="action", schema_id=schema),
            "outcome": _enum_spec(_OWASP_OUTCOMES, field_path="owasp_outcome", schema_id=schema),
            "locator.kind": _enum_spec(("source", "artifact", "structured_fact"), field_path="locator.kind", schema_id=schema),
        }
        expected_format = {
            "stage": stage or "direct",
            "variants": {
                "retrieve": {"required": ["schema", "action", "requests"], "skeleton": {"schema": schema, "action": "retrieve", "requests": [{"source_identity": "X1", "locator": None}]}},
                "final": {
                    "required": ["schema", "action", "results"],
                    "skeleton": {
                        "schema": "appsec-review/owasp-assessment-turn/1",
                        "action": "final",
                        "results": [{
                            "row_id": "R1",
                            "obligations": [{
                                "obligation_id": "O1",
                                "outcome": "cannot_verify",
                                "rationale": "<bounded evidence-grounded rationale>",
                                "supporting": [],
                                "contradictory": [],
                                "assumptions": [],
                                "evidence_requests": [],
                                "hypotheses": [],
                                "limitations": [],
                            }],
                        }],
                    },
                },
            },
        }
        if actions == ["final"]:
            expected_format["variants"].pop("retrieve")
        invariants = (
            "Exact `(row_id, obligation_id)` bijection: `results` (or `assessments`/`questions`/`criteria` in staged mode) MUST cover every supported obligation in scope once and no unlisted IDs.",
            "Decisive evidence rule: `outcome == \"satisfied\"` requires non-empty `supporting` citing complete, unredacted, unambiguous (`decisive_allowed: true`) source evidence; `outcome == \"not_satisfied\"` requires non-empty `contradictory` citing `decisive_allowed: true` source evidence; `outcome == \"not_applicable\"` requires non-empty `supporting` showing what the named code does instead; otherwise use `\"cannot_verify\"`.",
            "Cite only supplied/retrieved evidence aliases (`E1..Ek`) or complete accepted typed reference objects for that row, and request expansions only from `expansion_identities` (`X1..Xp`), whose files `expansion_paths` names.",
        )
        return ResponseContract(schema, None, role, expected_format, enums, invariants).to_dict()

    # 3. Lead severity triage
    if schema == "appsec-review/lead-triage-result/1":
        enums = {
            "items[].severity": _enum_spec(_TRIAGE_SEVERITIES, field_path="severity", schema_id=schema),
            "items[].basis": _enum_spec(_TRIAGE_BASES, field_path="basis", schema_id=schema),
        }
        expected_format = {
            "required": ["schema", "items"],
            "additionalProperties": False,
            "skeleton": {
                "schema": schema,
                "items": [{
                    "lead_id": "L1",
                    "severity": "medium",
                    "basis": "code_context",
                    "tool_fact": None,
                    "reason": "<concise non-empty reason>",
                }],
            },
        }
        invariants = (
            "Exact `lead_id` bijection: `items` MUST contain one entry per supplied `lead_id` (`L1..Ln` or `lead-...`) in `findings`, with no duplicates and no missing leads.",
            "Cross-field nullability rule: `severity` MUST be `null` if and only if `basis == \"insufficient_context\"`; for any other `basis`, `severity` MUST be one of `critical`, `high`, `medium`, `low`, `info`.",
            "`tool_fact` must be `null` or an exact `id` from that specific lead's `tool_facts` array.",
        )
        return ResponseContract(schema, None, role, expected_format, enums, invariants).to_dict()

    # 3b. First check of scanner leads
    if schema in {"appsec-review/lead-first-check-result/1", "appsec-review/lead-third-look-result/1"}:
        third = schema == "appsec-review/lead-third-look-result/1"
        enums = _load_schema_enums(
            f"inference-security-review/lead-{'third-look' if third else 'first-check'}-result.schema.json")
        expected_format = {
            "required": ["schema", "items"],
            "additionalProperties": False,
            "skeleton": {
                "schema": schema,
                "items": [{
                    "lead_id": "L1",
                    "answer": "looks_real",
                    "evidence": ["O1", "S1"],
                    "lines": ["S1:41"],
                    "reason": "<one plain sentence>",
                    "severity": "medium",
                    "ceiling": None,
                    **({"missing": None, "reads": []} if third else {}),
                }],
            },
        }
        invariants = (
            "Exact `lead_id` bijection: `items` MUST contain one entry per supplied `lead_id` in `findings`, with no duplicates and no missing leads.",
            "`evidence` MUST hold at least one label, and only labels of that same finding: `O1`, the labels in its `sources`, `A1` when it has an `artifact_context`, or `R1` when it has an `evidence_record`.",
            "`looks_real` needs a plausible effect on security or stability; a true remark without one is `true_but_harmless`.",
            "An open question is `needs_more_context`, never `does_not_look_real`.",
            "`severity` says how bad the report is if it is true, whatever the answer; it is `null` only for `needs_more_context`.",
            "`lines` names shown lines of that finding's own `sources`; it is empty only for a finding without `sources` or for `needs_more_context`.",
            *(("`needs_more_context` names the missing fact in `missing` and, where the request allows lookups, asks for source in "
               "`reads`; with any other answer `missing` is null and `reads` is empty.",) if third else ()),
        )
        return ResponseContract(schema, None, role, expected_format, enums, invariants).to_dict()

    # 3c. Quick rating of candidate issues before they are vetted
    if schema == "appsec-review/pre-vetting-score-result/1":
        enums = _load_schema_enums("inference-security-review/pre-vetting-score-result.schema.json")
        expected_format = {
            "required": ["schema", "items"],
            "additionalProperties": False,
            "skeleton": {
                "schema": schema,
                "items": [{
                    "issue_id": "I1",
                    "lines": ["S1:41"],
                    "reason": "<one plain sentence: what the attacker gets>",
                    "severity": "medium",
                    "ceiling": None,
                    "depends_on": None,
                }],
            },
        }
        invariants = (
            "Exact `issue_id` bijection: `items` MUST contain one entry per supplied `issue_id` in `issues`, with no duplicates and no missing issues.",
            "`lines` names shown lines of that issue's own `sources`; it is empty only for an issue without `sources`.",
            "`severity` says how bad the issue is if it is true; a doubt about its truth never lowers it.",
            "`ceiling` and `depends_on` are both `null` for a single rating, or both set: `ceiling` above `severity`, and `depends_on` the unshown fact that decides.",
        )
        return ResponseContract(schema, None, role, expected_format, enums, invariants).to_dict()

    # 3d. Questions about unknown reachability
    if schema == "appsec-review/reach-judgment-result/1":
        enums = _load_schema_enums("inference-security-review/reach-judgment-result.schema.json")
        expected_format = {
            "required": ["schema", "items"],
            "additionalProperties": False,
            "skeleton": {
                "schema": schema,
                "items": [{
                    "lead_id": "L1",
                    "answer": "yes",
                    "through": "<what carries the input, or null>",
                    "evidence": [{"source": "S1", "line": 1}],
                    "reason": "<one plain sentence>",
                }],
            },
        }
        invariants = (
            "Exact `lead_id` bijection: `items` MUST contain one entry per supplied `lead_id` in `findings`, with no duplicates and no missing entries.",
            "`yes` and `no` MUST cite at least one line. Each citation names a label from that finding's `sources` and a line number that is shown in that source and isn't empty.",
            "An open question is `cannot_tell`, never `no`.",
        )
        return ResponseContract(schema, None, role, expected_format, enums, invariants).to_dict()

    # 3e. The quick look at areas that the club has not read
    if schema == "appsec-review/club-quick-look-result/1":
        expected_format = {
            "required": ["schema", "items"],
            "additionalProperties": False,
            "skeleton": {
                "schema": schema,
                "items": [{
                    "lead_id": "A1",
                    "concerns": [{
                        "function": "<name as the source writes it, or null>",
                        "source": "S1",
                        "first_line": 1,
                        "last_line": 2,
                        "what": "<what could go wrong>",
                        "ruled_out_by": "<what would show that it can not>",
                    }],
                    "score": 50,
                    "reason": "<one plain sentence>",
                }],
            },
        }
        invariants = (
            "Exact `lead_id` bijection: `items` MUST contain one entry per supplied `lead_id` in `findings`, with no duplicates and no missing entries.",
            "Each concern names a label from that finding's `sources`, lines that are shown there, and a function whose name is in the shown source.",
            "`concerns` is empty when no shown line looks wrong; the score still says how risky the work of the area is.",
        )
        return ResponseContract(schema, None, role, expected_format, {}, invariants).to_dict()

    # 4. Hunt campaign plan
    if schema in {"appsec-review/hunt-plan/1", "appsec-review/hunting-campaign-plan/1"}:
        enums = _load_schema_enums("inference-security-review/hunting-campaign-plan.schema.json")
        enums["areas[].weakness_classes[]"] = _enum_spec(
            _SECURITY_PREDICATES,
            field_path="security_predicate",
            schema_id="hunting-campaign-plan",
        )
        expected_format = {
            "required": ["schema", "areas", "unassigned", "gaps"],
            "area_required": [
                "area_id",
                "title",
                "mission",
                "weakness_classes",
                "priority",
                "agents",
                "files",
                "functions",
                "entry_points",
                "rationale",
            ],
            "unassigned_required": ["id", "reason"],
            "additionalProperties": False,
            "skeleton": {
                "schema": schema,
                "areas": [{
                    "area_id": "area-1",
                    "title": "<concise area title>",
                    "mission": "<bounded hunting question>",
                    "weakness_classes": ["memory_corruption"],
                    "priority": 1,
                    "agents": 1,
                    "files": ["F1"],
                    "functions": ["N1"],
                    "entry_points": ["E1"],
                    "rationale": "<why these brief IDs form one hunting area>",
                }],
                "unassigned": [{"id": "N2", "reason": "<why set aside>"}],
                "gaps": [],
            },
        }
        invariants = (
            "Every `areas[*]` object obeys `additionalProperties: false` and MUST carry `{area_id, title, mission, weakness_classes, priority, agents, files, functions, entry_points, rationale}` (`area_id` matching `^[a-z][a-z0-9_-]{0,47}$`, `weakness_classes` 1..8 unique `security_predicate` tokens).",
            "Reference `files` (`^F[1-9][0-9]{0,5}$`), `functions` (`^N[1-9][0-9]{0,5}$`), `entry_points` (`^E[1-9][0-9]{0,5}$`), and `unassigned[*].id` (`^[FNE][1-9][0-9]{0,5}$`) ONLY by the exact short IDs supplied in the brief ? NEVER emit file path strings; every brief `N*` and `E*` ID must appear in exactly one area or in `unassigned` (`{id, reason}`).",
            "Respect area count (`<=64`), priority (`1..64`), agents (`0..64`), and text length bounds (`title <= 120`, `mission <= 2000`, `rationale <= 2400`, `unassigned[*].reason <= 300`, `gaps[*] <= 500`).",
        )
        return ResponseContract(schema, None, role, expected_format, enums, invariants).to_dict()

    # 5. Bounded question comparison
    if schema in {"appsec-review/bounded-question-comparison/1", "appsec-review/bounded-comparison-answer/1"}:
        enums = _load_schema_enums("inference-security-review/bounded-comparison-answer.schema.json")
        if not enums:
            enums = {
                "disposition": _enum_spec(
                    ("mismatch_supported", "consistent_with_control", "insufficient_evidence"),
                    field_path="disposition",
                    schema_id=schema,
                )
            }
        expected_format = {
            "required": [
                "schema", "question_id", "binding", "disposition", "assessment",
                "citations", "counterassessment", "countercitations", "missing",
            ],
            "additionalProperties": False,
        }
        invariants = (
            "`question_id` and `binding` must match the exact question in `task_input`.",
            "Every entry in `citations` and `countercitations` must cite an exact supplied `evidence_id`, `span` index, `line`, and verbatim `quote` from the supplied excerpts.",
        )
        return ResponseContract(schema, None, role, expected_format, enums, invariants).to_dict()

    # 6. Target analysis plan proposal
    if schema in {"appsec-review/target-analysis-proposal/2", "appsec-review/target-analysis-proposal/3"}:
        allowed_profiles = list(getattr(request, "allowed_image_profiles", ()) or _IMAGE_PROFILES)
        enums = {
            "action": _enum_spec(("need_evidence", "final"), field_path="action", schema_id=schema),
            "build_recipes[].image_profile": _enum_spec(allowed_profiles, field_path="image_profile", schema_id="build-recipe"),
            "build_recipes[].image_repairs.dependency_restores[].manager": _enum_spec(
                _BUILD_MANAGERS, field_path="manager", schema_id="build-recipe"
            ),
        }
        expected_format = {
            "additionalProperties": False,
            "variants": {
                "need_evidence": {
                    "required": ["schema", "action", "requests"],
                    "forbidden": ["component_proposals", "build_recipes", "hints", "abstentions"],
                    "skeleton": {
                        "schema": schema,
                        "action": "need_evidence",
                        "requests": [{"path": "<path from evidence_inventory>", "sha256": "<exact 64-hex sha256>", "reason": "<why needed>"}],
                    },
                },
                "final": {
                    "required": ["schema", "action", "component_proposals", "build_recipes", "hints", "abstentions"],
                    "forbidden": ["requests"],
                    "skeleton": {
                        "schema": schema,
                        "action": "final",
                        "component_proposals": [],
                        "build_recipes": [],
                        "hints": [],
                        "abstentions": [],
                    },
                },
            },
        }
        invariants = (
            "`action` MUST be one of `{\"need_evidence\", \"final\"}` with `additionalProperties: false`.",
            "When `action == \"need_evidence\"`, include ONLY `{schema, action, requests}` where every `{path, sha256}` pair matches an entry in `evidence_inventory` and `allowed_paths`; when `action == \"final\"`, include `{schema, action, component_proposals, build_recipes, hints, abstentions}` and omit `requests`.",
            "Every `build_recipes[*].build_unit_id` must be in `allowed_build_units`, `image_profile` in `allowed_image_profiles`, and `dependency_files` in `allowed_paths`.",
        )
        return ResponseContract(schema, None, role, expected_format, enums, invariants).to_dict()

    # 7. Project build image repair
    if schema.startswith("appsec-review/build-image-repair/"):
        enums = {
            "outcome": _enum_spec(_BUILD_REPAIR_OUTCOMES, field_path="outcome", schema_id="build-image-repair"),
            "package_manager": _enum_spec(("apt", "apk", "dnf", "yum", None), field_path="package_manager", schema_id="build-image-repair"),
            "dependency_restores[].manager": _enum_spec(_BUILD_MANAGERS, field_path="manager", schema_id="build-image-repair"),
        }
        expected_format = {
            "required": ["schema", "outcome", "reason"],
            "optional": ["system_packages", "environment", "package_manager", "dependency_restores"],
            "additionalProperties": False,
            "skeleton": {
                "schema": schema,
                "outcome": "IMAGE_REPAIR",
                "system_packages": [],
                "environment": {},
                "dependency_restores": [],
                "reason": "<diagnosis grounded in probe failure output>",
            },
        }
        invariants = (
            "When `outcome == \"IMAGE_REPAIR\"`, propose at least one allowed change (`system_packages`, `environment`, or `dependency_restores`) permitted by `repair_options`.",
            "When `outcome == \"NOT_IMAGE_REPAIRABLE\"`, propose no disallowed image mutations and explain the non-image failure cause in `reason`.",
        )
        return ResponseContract(schema, None, role, expected_format, enums, invariants).to_dict()

    # 8. Post-build security assessment
    if schema == "appsec-review/build-security-inference-proposal/1":
        expected_format = {
            "required": ["schema", "observations"],
            "optional": ["summary", "limitations"],
            "additionalProperties": False,
            "skeleton": {
                "schema": schema,
                "observations": [{
                    "claim": "<bounded security observation>",
                    "check_id": "<supplied deterministic check_id>",
                    "evidence_ids": ["<supplied build_action_id / compile_unit_id / artifact_id / alias>"],
                    "scope": "<supplied scope ID or alias>",
                    "rationale": "<why>",
                    "controls": [],
                }],
                "summary": "<concise summary>",
                "limitations": [],
            },
        }
        invariants = (
            "Top-level keys are closed to `{schema, observations, summary, limitations}`; each observation is closed to `{claim, check_id, evidence_ids, scope, rationale, controls}`.",
            "Every `check_id` must match a supplied check in `deterministic_results`, and `evidence_ids` must be non-empty and cite only supplied action/unit/artifact IDs (or wire aliases).",
        )
        return ResponseContract(schema, None, role, expected_format, {}, invariants).to_dict()

    # 9. Dependency intelligence — repository resolution
    if schema == "appsec-review/native-dependency-resolution-proposal/1":
        sum_map = summary if isinstance(summary, Mapping) else {}
        hosts = list(sum_map.get("supported_repository_hosts") or ("github.com", "gitlab.com"))
        enums = {
            "repository.host": _enum_spec(hosts, field_path="host", schema_id=schema),
        }
        expected_format = {
            "required": ["schema", "candidate_id", "repository", "confidence", "evidence_refs", "rationale"],
            "additionalProperties": False,
            "skeleton": {
                "schema": schema,
                "candidate_id": "<exact candidate.candidate_id>",
                "repository": {"host": "github.com", "owner": "<org>", "name": "<repo>", "url": "https://github.com/<org>/<repo>"},
                "confidence": 0.85,
                "evidence_refs": ["<exact string from allowed_evidence_refs>"],
                "rationale": "<concise provenance basis>",
            },
        }
        invariants = (
            "`candidate_id` must equal `summary.candidate.candidate_id`.",
            "When unresolved, set `repository: null` and `confidence: 0`; when resolved, `repository.host` must be in `supported_repository_hosts`, `confidence` must be a number in `(0, 0.95]`, and `evidence_refs` must be a non-empty subset of `allowed_evidence_refs`.",
        )
        return ResponseContract(schema, None, role, expected_format, enums, invariants).to_dict()

    # 10. Dependency intelligence — native SBOM curation / plan / metadata
    if schema == "appsec-review/native-component-curation/1":
        enums = {
            "libraries[].kind": _enum_spec(("library", "sdk-component"), field_path="kind", schema_id=schema),
        }
        expected_format = {
            "required": ["schema", "input_records", "libraries", "sdk_groups", "rejected_candidate_ids", "uncertain_candidate_ids"],
            "additionalProperties": False,
        }
        invariants = (
            "`input_records` must equal the exact number of input `candidates`.",
            "Every input `candidate_id` must be accounted for as selected in `libraries[*].candidate_ids`, `rejected_candidate_ids`, or `uncertain_candidate_ids`.",
            "`libraries` and `sdk_groups` must be sorted by `name`; all ID/path lists must be sorted and unique, and `supporting_paths` must be drawn only from cited candidates' `context_paths`.",
        )
        return ResponseContract(schema, None, role, expected_format, enums, invariants).to_dict()

    if schema == "appsec-review/native-metadata-plan/1":
        expected_format = {
            "required": ["schema", "candidate_id", "files", "version_patterns"],
            "additionalProperties": False,
            "skeleton": {
                "schema": schema,
                "candidate_id": "<exact payload.candidate_id>",
                "files": ["<exact path from available_files>"],
                "version_patterns": [],
            },
        }
        invariants = (
            "Top-level keys are closed to `{schema, candidate_id, files, version_patterns}`; `candidate_id` must match `payload.candidate_id`.",
            "Every path in `files` must appear in `payload.available_files`, and `version_patterns` must contain only bounded literal strings.",
        )
        return ResponseContract(schema, None, role, expected_format, {}, invariants).to_dict()

    if schema == "appsec-review/native-metadata-proposal/1":
        enums = {
            "claims[].field": _enum_spec(
                ("version", "purl", "supplier", "download_location", "license_declared", "upstream"),
                field_path="metadata_claim_field",
                schema_id=schema,
            ),
        }
        expected_format = {
            "required": ["schema", "candidate_id", "claims"],
            "additionalProperties": False,
            "skeleton": {
                "schema": schema,
                "candidate_id": "<exact payload.candidate_id>",
                "claims": [{
                    "field": "version",
                    "value": "<exact literal metadata value>",
                    "citations": [{"path": "<shown path>", "start_line": 1, "end_line": 1, "quote": "<exact verbatim line text>"}],
                }],
            },
        }
        invariants = (
            "Top-level keys are closed to `{schema, candidate_id, claims}` with `candidate_id` equal to `payload.candidate_id`.",
            "Every entry in `claims` must have closed keys `{field, value, citations}` where `citations` (`[{path, start_line, end_line, quote}]`) quotes exact shown lines from `payload.files`.",
        )
        return ResponseContract(schema, None, role, expected_format, enums, invariants).to_dict()

    # 11. Security tagging model pass
    if schema == "appsec-review/unit-purpose-proposal/1":
        sum_map = summary if isinstance(summary, Mapping) else {}
        allowed_vals = sum_map.get("allowed_values") if isinstance(sum_map.get("allowed_values"), Mapping) else {}
        role_terms = list(allowed_vals.get("role") or ())
        asset_terms = list(allowed_vals.get("asset") or ())
        enums = {
            "unknown[]": _enum_spec(("role", "asset", "purpose"), field_path="unknown", schema_id=schema),
        }
        if role_terms:
            enums["role[]"] = _enum_spec(role_terms, field_path="role", schema_id=schema)
        if asset_terms:
            enums["asset[]"] = _enum_spec(asset_terms, field_path="asset", schema_id=schema)
        expected_format = {
            "required": ["schema", "component_id", "role", "asset", "purpose", "claims", "unknown"],
            "additionalProperties": False,
            "skeleton": {
                "schema": schema,
                "component_id": "<exact component_id>",
                "role": [],
                "asset": [],
                "purpose": "<trimmed summary within max_claim_chars>",
                "claims": [{"tag": "<value in role or asset>", "citations": [{"path": "<excerpt path>", "line": 1}]}],
                "unknown": [],
            },
        }
        invariants = (
            "Exact closed top-level keys `{schema, component_id, role, asset, purpose, claims, unknown}`; `component_id` must equal `summary.component_id`.",
            "`purpose` must have no leading/trailing whitespace and respect `max_claim_chars`.",
            "Every `claims[*].tag` MUST be listed in `role` or `asset`, and every tag asserted in `role` or `asset` must have a matching claim citing supplied `{path, line}` excerpts or `{assignment_id}` deterministic facets.",
        )
        return ResponseContract(schema, None, role, expected_format, enums, invariants).to_dict()

    # 12. Lean 4 mathematical specification obligation proposal
    if schema == "appsec-review/lean-obligation-proposal/1":
        enums = _load_schema_enums("lean/lean-obligation-proposal.schema.json")
        if "disposition" not in enums:
            enums["disposition"] = _enum_spec(
                ("formulated", "unmodeled_scope", "insufficient_specification"),
                field_path="disposition",
                schema_id="lean-obligation-proposal",
            )
        if "obligation_kind" not in enums:
            enums["obligation_kind"] = _enum_spec(
                ("counterexample_witness", "safety_theorem", "none"),
                field_path="obligation_kind",
                schema_id="lean-obligation-proposal",
            )
        expected_format = {
            "required": [
                "schema",
                "disposition",
                "obligation_kind",
                "lean_imports",
                "declaration_name",
                "lean_source",
                "modeled_symbols",
                "witness_bindings",
                "rationale",
            ],
            "additionalProperties": False,
            "variants": {
                "formulated_counterexample": {
                    "skeleton": {
                        "schema": schema,
                        "disposition": "formulated",
                        "obligation_kind": "counterexample_witness",
                        "lean_imports": ["<ModeledModule>"],
                        "declaration_name": "appsec_witness_example",
                        "lean_source": "theorem appsec_witness_example : ∃ x, Admitted x ∧ ¬Meets x (f x) := by\n  decide",
                        "modeled_symbols": ["<ModeledNamespace.f>"],
                        "witness_bindings": [
                            {
                                "parameter": "x",
                                "lean_value": "<concrete Lean term>",
                                "concrete_summary": "<admitted input value violating specification predicate>",
                            }
                        ],
                        "rationale": "<concise mathematical specification consistency explanation>",
                    },
                },
                "formulated_safety_theorem": {
                    "skeleton": {
                        "schema": schema,
                        "disposition": "formulated",
                        "obligation_kind": "safety_theorem",
                        "lean_imports": ["<ModeledModule>"],
                        "declaration_name": "appsec_safety_example",
                        "lean_source": "theorem appsec_safety_example : ∀ x, Admitted x → Meets x (f x) := by\n  intro x hx\n  exact ...",
                        "modeled_symbols": ["<ModeledNamespace.f>"],
                        "witness_bindings": [],
                        "rationale": "<concise mathematical specification invariant explanation>",
                    },
                },
                "non_formulated": {
                    "skeleton": {
                        "schema": schema,
                        "disposition": "insufficient_specification",
                        "obligation_kind": "none",
                        "lean_imports": [],
                        "declaration_name": None,
                        "lean_source": None,
                        "modeled_symbols": [],
                        "witness_bindings": [],
                        "rationale": "<why available Lean definitions do not express the property>",
                    },
                },
            },
        }
        invariants = (
            "Top-level JSON object obeys `additionalProperties: false` and MUST carry exact keys `{schema, disposition, obligation_kind, lean_imports, declaration_name, lean_source, modeled_symbols, witness_bindings, rationale}` with `\"schema\": \"appsec-review/lean-obligation-proposal/1\"`.",
            "When `disposition == \"formulated\"`: `obligation_kind` MUST be `\"counterexample_witness\"` or `\"safety_theorem\"`, `declaration_name` MUST be a non-null Lean identifier (`^[A-Za-z_][A-Za-z0-9_.]*$`) declared in `lean_source`, `lean_source` MUST be non-null Lean 4 declaration text (`<= 16384` chars) without `import` lines (list imports in `lean_imports`), and `lean_imports` MUST reference only available formalization modules.",
            "When `disposition != \"formulated\"` (`\"unmodeled_scope\"` or `\"insufficient_specification\"`): `obligation_kind` MUST be `\"none\"`, `declaration_name` MUST be `null`, `lean_source` MUST be `null`, and `witness_bindings` MUST be `[]`.",
            "Soundness & metaprogramming ban: `lean_source` MUST NEVER contain `sorry`, `admit`, `axiom`, `native_decide`, `bv_decide`, `#eval`, `System.FilePath`, or `IO.`; when `obligation_kind == \"counterexample_witness\"`, populate `witness_bindings` (`[{parameter, lean_value, concrete_summary}]`) when concrete inputs exist.",
        )
        return ResponseContract(schema, None, role, expected_format, enums, invariants).to_dict()

    # 13. Independent check of one Lean statement, harness or assumption
    if schema == "appsec-review/statement-check-answer/1":
        enums = _load_schema_enums("lean/statement-check-answer.schema.json")
        expected_format = {
            "required": ["schema", "reason", "answer"],
            "optional": ["passes_on"],
            "additionalProperties": False,
            "skeleton": {
                "schema": schema,
                "reason": "<what was compared and what was found, with path:line references>",
                "passes_on": "yes | no | cannot_tell",
                "answer": "yes | no | cannot_tell",
            },
        }
        invariants = (
            "Exact closed top-level keys `{schema, reason, answer}`, and `passes_on` exactly when `check.caller_question` is present. `reason` is a non-empty string of at most 20000 characters.",
            "`passes_on` answers `check.caller_question`, and `reason` names the direct caller and the line that decide it. Leave the key out when that question is absent.",
            "`answer` is about `check.question` only. When it is `\"cannot_tell\"`, `reason` names the missing material.",
        )
        return ResponseContract(schema, None, role, expected_format, enums, invariants).to_dict()

    # The kinds of failure that the text of one finding reports
    if schema == "appsec-review/failure-classes-answer/1":
        expected_format = {
            "required": ["schema", "reason", "failure_classes"],
            "additionalProperties": False,
            "skeleton": {
                "schema": schema,
                "reason": "<what goes wrong according to the text, and which class each of those is>",
                "failure_classes": ["<failure_class>"],
            },
        }
        invariants = (
            "Exact closed top-level keys `{schema, reason, failure_classes}`, with `reason` a non-empty string of at most 4000 characters.",
            "`failure_classes` holds only names from `choose_from`, each at most once. It is an empty list if the text reports no failure at all.",
        )
        return ResponseContract(schema, None, role, expected_format, {}, invariants).to_dict()

    # 14. The statement that answers one finding; application code renders the Lean text
    if schema == "appsec-review/lean-statement-choice/1":
        enums = _load_schema_enums("lean/lean-statement-choice.schema.json")
        expected_format = {
            "additionalProperties": False,
            "variants": {
                "property": {
                    "skeleton": {
                        "schema": schema,
                        "answer": "property",
                        "function_id": "<one of functions[].function_id>",
                        "property": {
                            "template": "postcondition",
                            "ensures": "<expression, or null when the template does not use it>",
                            "effect": None,
                            "guard": None,
                            "measure": None,
                            "bound": None,
                            "may_throw": False,
                            "may_abort": False,
                        },
                        "claimed_failure": None,
                        "error_kinds": [],
                        "assumptions": [{
                            "assumption_id": "<each ID in answer_for of the chosen function>",
                            "excludes_finding": False,
                        }],
                        "rationale": "<why the claimed failure would make this statement false>",
                    },
                },
                "no_property": {
                    "skeleton": {
                        "schema": schema,
                        "answer": "no_property",
                        "rationale": "<why no supplied template can answer the finding>",
                    },
                },
            },
        }
        invariants = (
            "Return exactly one of the two variants with exactly its keys, and never add Lean source.",
            "`property` carries all eight keys. `no_undefined_behavior` uses no expression, `postcondition` uses `ensures`, `guarded_effect` uses `effect` and `guard`, and `bounded_output` uses `measure` and `bound`. Every other expression MUST be `null`.",
            "`template` MUST be one of the supplied `templates` and `function_id` one of the supplied `functions`.",
            "`claimed_failure` MUST be text when `claimed_failure_needed` is true and `fixed` does not already give it, and `null` when `claimed_failure_needed` is false.",
            "`error_kinds` MUST be empty when the supplied `error_kinds` are `fixed_by_the_rule`, and for every template except `no_undefined_behavior`.",
            "When the task has `failure_classes`, both variants MUST also have the key `failure_classes`: a list with every `failure_class` that the finding reports, or an empty list if its text reports no failure at all. Those in `fixed` stay, and others may be added. When the task does not have it, leave the key out.",
            "`assumptions` MUST answer every ID in `answer_for` of the chosen function exactly once. Beyond those it only names supplied assumptions whose `excludes_finding` is true.",
            "Values listed in `fixed` MUST NOT change.",
        )
        return ResponseContract(schema, None, role, expected_format, enums, invariants).to_dict()

    # 15. Part of a proof of one fixed Lean statement; the proof checkers decide whether the whole holds
    if schema == "appsec-review/lean-proof-answer/2":
        enums = _load_schema_enums("lean/lean-proof-answer.schema.json")
        blank = {"schema": schema, "definitions": None, "lemmas": [], "more": False, "needs": [], "missing": None}
        expected_format = {
            "required": ["schema", "answer", "definitions", "lemmas", "more", "needs", "missing", "rationale"],
            "additionalProperties": False,
            "variants": {
                "lemmas": {
                    "skeleton": {
                        **blank,
                        "answer": "lemmas",
                        "definitions": "<Lean commands that come before the lemmas, or null>",
                        "lemmas": [{
                            "name": "<a new name>",
                            "statement": "<binders, colon and type, or null for the supplied theorem>",
                            "proof": "<the proof, usually starting with by>",
                            "offered": True,
                        }],
                        "rationale": "<how the proof works>",
                    },
                },
                "needs": {
                    "skeleton": {
                        **blank,
                        "answer": "needs",
                        "needs": [{"function": "<a module listed in called>",
                                   "lemma": "<what has to hold for every call, in Lean or in words>"}],
                        "rationale": "<what these lemmas are needed for>",
                    },
                },
                "gave_up": {
                    "skeleton": {
                        **blank,
                        "answer": "gave_up",
                        "missing": "<the input that breaks the statement, or the fact that is not stated>",
                        "rationale": "<why no proof can work without it>",
                    },
                },
            },
        }
        invariants = (
            "Return exactly one of the three variants with all eight keys.",
            "`lemmas` have different names. A proof may only use lemmas that stand before it.",
            "The lemma with the supplied `theorem` as its name MUST have a null `statement` and be the last one. Every other `statement` MUST be text. Without a supplied `theorem`, no lemma has that name.",
            "No text contains `import`, `sorry`, `axiom`, `native_decide` or `bv_decide`.",
            "`more` is only true when the wanted lemmas are not yet proved by this answer, and never together with the supplied `theorem`.",
            "`needs` only names modules listed in `called`.",
            "`missing` MUST name a concrete input or fact when `answer` is `\"gave_up\"`.",
        )
        return ResponseContract(schema, None, role, expected_format, enums, invariants).to_dict()

    # Fallback generic structured JSON contract for synthetic test schemas
    return ResponseContract(
        schema=schema or "json-object",
        result_schema=None,
        role=role,
        expected_format={
            "type": "object",
            "required": ["schema"] if schema else [],
            "skeleton": {"schema": schema} if schema else {},
        },
        enumerated_fields={},
        relational_invariants=(
            f"Return exactly one finite JSON object{f' with `\"schema\": \"{schema}\"`' if schema else ''} and no extra wrapper prose.",
        ),
    ).to_dict()


@dataclass(frozen=True, slots=True)
class _ContractSchemaProbe:
    schema: str
    role: str = ""
    summary: Mapping[str, Any] | None = None
    task_input: Mapping[str, Any] | None = None


def compile_response_contract(
    request_or_schema: Any,
    *,
    role: str = "",
    summary: Mapping[str, Any] | None = None,
    task_input: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compile a deterministic `ResponseContract` dict from either a request object or a schema ID string."""
    if isinstance(request_or_schema, str):
        probe = _ContractSchemaProbe(
            schema=request_or_schema,
            role=role,
            summary=summary,
            task_input=task_input,
        )
        return compile_request_response_contract(probe)
    return compile_request_response_contract(request_or_schema)
