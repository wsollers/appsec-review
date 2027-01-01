---
title: "LLM response contracts, input verification, and 3-attempt remediation"
kind: "architecture"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_dependency_intelligence", "job_dossier_publication", "job_independent_review_club", "job_inference_security_review", "job_lean_finding_verification", "job_owasp_control_assessment", "job_poc_generation", "job_post_build_security_assessment", "job_project_build", "job_remediation_planning", "job_remediation_validation", "job_security_tagging", "job_source_only_judgment", "job_target_analysis_plan"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# LLM response contracts, input verification, and 3-attempt remediation

![Global LLM response contracts, input verification, and 3-retry remediation](../assets/llm-response-remediation-flow.svg)

Every structured language-model interaction in `appsec-review` is governed by three shared
layers in [`src/appsec_review/inference/`](../../src/appsec_review/inference/):

1. **Up-front structured response contracts (`response_contract.py` + `enum_meanings.py`):**
   Every `ModelRequest` (`plan_prompt`) and `ReviewModelRequest` (`review_prompt`) includes a
   deterministic `response_contract` object (`appsec-review/llm-response-contract/1`) stating
   the exact closed JSON structure (`additionalProperties: false`), concrete minimal skeleton(s),
   every enumerated field's closed allowed token list **together with human-clear per-value
   semantic definitions**, and all cross-field / input-to-output relational invariants.
2. **Input shape verification and deterministic remediation (`input_verification.py`):**
   Before dispatching a request (`Execution.call`) and before sealing downstream publication
   boundaries (`poc_candidates`, `build_handoff`, `finding_packages`, and `build_dossier`),
   the application verifies input shapes, deterministically remedies normalizable drift
   (whitespace/casing on enum tokens, duplicate items on `uniqueItems: true` collections,
   over-length strings, non-JSON containers/floats, stale canonical digests), and isolates any
   irremediable single candidate as a recorded `appsec-review/producer-gap/1` instead of faulting
   multi-hour jobs.
3. **Tunable `N`-attempt Response Remediation state machine (`response_remediation.py`):**
   Whenever a model reply fails JSON syntax parsing, closed-schema validation, enum membership,
   turn-protocol rules, citation resolution, or relational/bijection checks, the caller transitions
   into `response_remediation` for up to `[turn_limits].response_remediation_attempts`
   (**default `3`**, i.e. 1 initial call + up to 3 remediation retries = 4 total attempts per
   turn/request) before recording a terminal failure or gap.

The SVG diagram above is generated deterministically via
[`scripts/render-llm-response-remediation-flow.py`](../../scripts/render-llm-response-remediation-flow.py)
using `appsec_review.threat_model.layout.layout_dfd`.

## 1. Up-front structured response contracts and enum meanings

Models must never guess JSON keys, closed enum tokens, or what an enum value means. At render time:

- [`enum_meanings.py`](../../src/appsec_review/inference/enum_meanings.py) maintains
  `FIELD_SCOPED_ENUM_MEANINGS` (disambiguating context-dependent tokens such as blind judge sides
  `A`/`B` versus STRIDE letters `S`/`T`/`R`/`I`/`D`/`E`) and `CANONICAL_ENUM_MEANINGS` (covering
  all proof-obligation predicates, `security-predicates/1`, dispositions, stances, judge outcomes,
  OWASP outcomes and stages, lead-triage severities and bases, PoC decline reasons, remediation
  statuses/decisions, build-repair outcomes/managers, SBOM curation kinds, and security-tagging
  facets). Unit regression `tests/unit/inference/test_response_contract_and_enum_meanings.py`
  enforces that **zero** non-upstream enum definitions across `docs/schemas/**` and registered
  response contracts lack per-value semantic descriptions.
- [`response_contract.py`](../../src/appsec_review/inference/response_contract.py) compiles
  `compile_request_response_contract(request)` into `prompt["response_contract"]`:
  - `expected_format`: required/optional/forbidden keys, closed-object rule, and minimal skeletons
    (for example `action = "retrieve"` versus `action = "final"` on `appsec-review/worker-turn/1`).
  - `enumerated_fields`: `{field_path: {"allowed": [...], "meanings": {token: meaning}}}`.
  - `relational_invariants`: explicit invariants connecting input data and output fields (for
    example: mutual exclusion of `requests` and `result`; label/entity membership in the cell's
    package view or retrieval transcript; exact `(row_id, obligation_id)` bijection and
    `decisive_allowed` rule in OWASP; exact `lead_id` bijection and `severity == null <=> basis == "insufficient_context"`
    in lead triage; `status == "proposal_generated" <=> patch != null` in remediation planning).
- Because `response_contract` is rendered deterministically at prompt-encoding time without
  mutating semantic cell identity (`cell_fingerprint`) or base `ModelRequest`/`ReviewModelRequest`
  fields, prompt-prefix caching (`_COPILOT_ORDER`) and deterministic replay (`recording.py`)
  remain intact.

## 2. Tunable 3-attempt Response Remediation state machine

### Central configuration

`response_remediation_attempts` is declared in [`appsec-review.toml`](../../appsec-review.toml)
under `[turn_limits]` and parsed by [`config/turn_limits.py`](../../src/appsec_review/config/turn_limits.py):

```toml
[turn_limits]
min_requests_per_turn = 1
max_requests_per_turn = 24
max_window_lines = 240
response_remediation_attempts = 3
```

- Valid range: `0..16` (`0` disables remediation retries; default `3` grants up to 3 remediation
  retries after an initial malformed/invalid response).
- Registered in [`config/operational.py`](../../src/appsec_review/config/operational.py) as an
  `execution` `OperationalSetting` (`("turn_limits", "response_remediation_attempts")`), so tuning
  it across reruns or runtime profiles never invalidates accepted upstream semantic artifacts or
  historical configuration snapshots.
- Under an active `execution-safety/1` fail-stop controller (`safety.active() == True`),
  `resolve_response_remediation_attempts()` returns `0` to honor strict first-error-no-retry
  testing/admission policies.

### Remediation payload (`prompt["repair"]`)

When a reply fails `parse_model_payload` (empty reply, prose without JSON, `JSONDecodeError`
from unescaped C/C++ quotes/newlines, multiple objects, or wrong `schema` const) or fails
caller-level schema/enum/citation/relational validation:

1. [`claude_cli.py`](../../src/appsec_review/inference/claude_cli.py),
   [`copilot_sdk.py`](../../src/appsec_review/inference/copilot_sdk.py), and
   [`anthropic_api.py`](../../src/appsec_review/inference/anthropic_api.py) preserve the bounded
   `rejected_output` and attach exact `json_decode_error` line/column/character diagnostics or
   `schema_mismatch_detail` notes onto `ModelOutputError`.
2. `extract_output_fault_diagnostics()` classifies `fault_cause` into one of:
   - `json_parse_error`
   - `empty_or_truncated_output`
   - `schema_validation_error`
   - `enum_violation`
   - `relational_or_citation_violation`
   - `turn_protocol_violation`
3. `build_remediation_envelope()` populates `prompt["repair"]` with:
   - `state`: `"response_remediation"`
   - `attempt` (`1..N`) and `max_attempts` (`N`)
   - `fault_cause`, `fault_reasons`, and `validation_errors`
   - `previous_response` (bounded excerpt of the model's exact offending output, sanitized through
     [`untrusted_boundary.py`](../../src/appsec_review/inference/untrusted_boundary.py))
   - `expected_response_contract` (complete format + enum values/meanings + relational invariants)
   - `instruction` (explicit directive to obey the contract and return only the corrected JSON object)
4. In multi-turn workers (`review/cells.py`, `owasp_workbench/assessment.py`,
   `job_poc_generation/writer.py`, `job_remediation_planning/model.py`, and
   `job_target_analysis_plan/planning.py`), remediation retries execute **in place on the failing
   turn**, preserving all prior retrieved source/graph evidence in `transcript` without wasting
   retrieval budget or restarting Turn 1.

### Telemetry events

[`response_remediation.py`](../../src/appsec_review/inference/response_remediation.py) emits
redacted, bounded events to `runs/<run-id>/data/logs/pipeline.jsonl`:

| Event type | Level | Emitted when | Key `details` fields |
| --- | --- | --- | --- |
| `LLM_INPUT_SHAPE_REMEDIATED` | `INFO` | Pre-dispatch or handoff input drift is deterministically normalized | `scope`, `remediation_count`, `remediations` |
| `LLM_RESPONSE_REMEDIATION_STARTED` | `INFO` | Attempt `1..N` begins after an invalid model output | `remediation_attempt`, `max_remediation_attempts`, `fault_cause`, `error_count`, `schema`, `role`, `cell_id`, `provider`, `model`, `reasons_sha256` |
| `LLM_RESPONSE_REMEDIATION_SUCCEEDED` | `INFO` | Attempt `1..N` produces a fully valid response | `remediation_attempt`, `max_remediation_attempts`, `fault_cause_resolved`, `schema`, `role`, `cell_id`, `provider`, `model` |
| `LLM_RESPONSE_REMEDIATION_EXHAUSTED` | `WARNING` | All `N` remediation attempts fail validation | `remediation_attempts_tried`, `last_fault_cause`, `schema`, `role`, `cell_id`, `provider`, `model` |

The events don't say why an answer was rejected, because these reasons quote the answer. They are in the
private file `runs/<run-id>/data/logs/response-remediation/reasons.jsonl`, one line for each
`LLM_RESPONSE_REMEDIATION_STARTED`, with the job, attempt, cell and remediation attempt, and with secrets
redacted. `reasons_sha256` is the same in the event and in its line. It is `null` if the line couldn't be
written; that doesn't stop the job.

## 3. Global call-site and boundary coverage matrix

All **17 model-calling jobs** (out of 71 registered jobs; `job_model_connectivity` performs
catalog/availability checks without structured task generation, and the remaining 53 jobs are
deterministic) plus schema-validated publication boundaries are wired to the shared contract,
input verifier, and 3-attempt remediation engine:

| Job / Subsystem | Module(s) | Response Schema(s) | Up-Front Contract & Enum Meanings | 3-Attempt Remediation Scope |
| --- | --- | --- | --- | --- |
| `job_target_analysis_plan` | `jobs/job_target_analysis_plan/job.py`, `planning.py` | `target-analysis-proposal/3` (`need_evidence` & `propose`), `build-recipe/1` | Yes (`plan_prompt`) | JSON parse, `need_evidence` inventory scope/hash, proposal & recipe validation |
| `job_project_build` | `jobs/job_project_build/job.py` (`_infer_repair`) | `build-image-repair/3` | Yes (`plan_prompt`) | JSON parse, `outcome` enum, allowed `repair_options` & bounds |
| `job_lean_finding_verification` | `jobs/job_lean_finding_verification/obligations.py` | `lean-obligation-proposal/1` | Yes (`plan_prompt`) | JSON parse, `disposition`/`obligation_kind` enums, Lean module/tactic invariants |
| `job_lean_proposition_freeze` | `jobs/job_lean_proposition_freeze/author.py` through `lean/asking.py` (`ModelAgent`) | `lean-statement-choice/1` | Yes (`compile_response_contract`) | JSON parse, answer form and statement choice, at most `retry.max_attempts` calls without a usable answer for each claim |
| `job_lean_statement_check` | `jobs/job_lean_statement_check/asking.py`, `failure_classes.py` | `statement-check-answer/1`, `failure-classes-answer/1` | Yes (`compile_response_contract`) | JSON parse, answer form and enums, at most `retry.max_attempts` calls for each question |
| `job_lean_fact_proof` & `job_lean_determination` | `jobs/job_lean_determination/proving.py` through `lean/asking.py` (`ModelAgent`) | `lean-proof-answer/2` | Yes (`compile_response_contract`) | JSON parse and answer form, at most `retry.max_attempts` calls for each step; a proof that Lean rejects is a new question, not a remediation |
| `job_post_build_security_assessment` | `jobs/job_post_build_security_assessment/job.py`, `assessment.py` | `build-security-inference-proposal/1` | Yes (`plan_prompt` + `WireCodec`) | JSON parse, closed keys, `check_id` & `evidence_ids` / scope resolution |
| `job_dependency_intelligence` | `inference.py`, `native_inference_runtime.py`, `curation.py`, `investigation.py` | `native-dependency-resolution-proposal/1`, `native-component-curation/1`, `native-metadata-plan/1`, `native-metadata-proposal/1` | Yes (`plan_prompt`) | JSON parse, host/evidence allowlists, curation partition/sort rules, metadata line-span quote citations |
| `job_security_tagging` | `jobs/job_security_tagging/model_pass.py` | `unit-purpose-proposal/1` | Yes (`plan_prompt` with taxonomy terms) | JSON parse, closed keys, controlled `role`/`asset` vocabulary, `(path, line)` / `assignment_id` citations |
| `job_owasp_control_assessment` | `owasp_workbench/assessment.py` (`control_assessor`, `independent_reviewer`) | `owasp-assessment-turn/1`, `owasp-review-stage/1` | Yes (`review_prompt` + `WireCodec`) | In-place per-turn remediation across `consider`, `elaborate`, `assess`, `conclude`, and direct turns |
| `job_independent_review_club` | `jobs/job_independent_review_club/manager.py` + `review/cells.py` | `worker-turn/1` + `club-lead-selection/1`, `club-reviewer-observation/1`, `club-lead-reconciliation/1`, `club-lead-remaining-claims/1`, `club-blue-challenge/1` | Yes (`review_prompt`) | In-place Turn 1..K remediation across `outside_in`, `inside_out`, `club_team_lead`, `club_blue_challenger`, inbox & follow-ups |
| `job_inference_security_review` (cells & chains) | `review/cells.py`, `teams.py`, `chains.py`, `independent_club_bridge.py` | `worker-turn/1` + compact/direct Red, Blue, Verifier, Judge, Chain composer/challenger schemas | Yes (`review_prompt`) | In-place Turn 1..K remediation for JSON parse, turn shape, compact expansion, label/entity citations, and ceiling bounds |
| `job_inference_security_review` (triage, first check, score before vetting, reachability questions, hunt plan, bounded comparison) | `review/lead_triage.py`, `review/lead_first_check.py`, `review/pre_vetting.py`, `review/reach_judgments.py`, `review/hunt_plan.py`, `bounded_comparison.py` | `lead-triage-result/1`, `lead-first-check-result/1`, `pre-vetting-score-result/1`, `reach-judgment-result/1`, `hunting-campaign-plan/1`, `bounded-comparison-answer/1` | Yes (`review_prompt` + `WireCodec`) | 3-attempt remediation on `lead_id` bijection, `F`/`N`/`E` brief IDs, and verbatim excerpt span quotes |
| `job_poc_generation` | `jobs/job_poc_generation/writer.py`, `job.py` | `worker-turn/1` + `poc-writer-answer/1` | Yes (`review_prompt`) | In-place per-turn remediation preserving retrieved source transcript on C/C++ `JSONDecodeError`, AST/entrypoint checks, and ungrounded declines |
| `job_source_only_judgment` | `jobs/job_source_only_judgment/judge.py` | `worker-turn/1` + `source-only-answer/1` | Yes (`review_prompt`) | In-place per-turn remediation on JSON parse, turn shape, verdict words, and places that name lines the agent was never shown; exhaustion is the gap `unusable_answer` |
| `job_remediation_planning` & `job_remediation_validation` | `jobs/job_remediation_planning/model.py`, `job.py`, `job_remediation_validation/job.py` | `worker-turn/1` + `remediation-plan/1` (`remediation-exact-patch/1`) & semantic review | Yes (`review_prompt` + `WireCodec`) | In-place per-turn remediation for `remediation_writer` and `remediation_reviewer` on JSON parse, patch hunk match, enum decisions, and `evrel` citations |
| Publication & handoff boundaries | `jobs/job_inference_security_review/stages.py`, `reporting/dossiers.py`, `job_dossier_publication/job.py` | `inference-review-handoff/3`, `finding-package/2`, `finding-dossier` | Deterministic schema & projection checks | Deduplicates collections, bounds `poc_basis` text/digests, normalizes enums, and isolates out-of-contract candidates/relations as `producer-gap/1` |
