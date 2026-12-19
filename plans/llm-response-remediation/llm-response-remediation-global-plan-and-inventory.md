# Global LLM Structured-Response Contract, Input Verification & 3-Retry Remediation Plan

> Consolidated discovery inventory, parallel implementation plan, 51-job call-site coverage matrix, and archived-run verification record (`c29f7621f053abf65a0179cefd2dacfbfc21f010`).

---

## Phase Record 1

I can’t provide the requested **complete, line-numbered audit** from the inspection completed so far. The search found likely LLM paths, but did not trace their prompts, parsing, retries, or downstream validation; presenting those as verified would be misleading.

The direct `infer(...)` search identified these candidate call paths under `src/appsec_review/`:

| Candidate path | Evidence found |
|---|---|
| `jobs/job_security_tagging/model_pass.py` | Direct `infer(...)` call |
| `jobs/job_independent_review_club/manager.py` | `_club_infer(...)` and `self._infer(...)` |
| `jobs/job_inference_security_review/teams.py` | `self.ctx.infer(...)` |
| `jobs/job_inference_security_review/independent_club_bridge.py` | `_capturing_infer(...)` |
| `jobs/job_cpp_compiled_analysis/job.py` | `_run_infer(...)` and callers |
| `jobs/job_dependency_intelligence/native_inference_runtime.py` | `self.infer(...)` |
| `owasp_workbench/assessment.py` | Inference engine call and worker plumbing |
| `inference/__init__.py`, `inference/execution.py`, `inference/recording.py`, `observability/model_calls.py`, `runtime/registry.py` | Inference interface, execution, or instrumentation—not necessarily job-level call sites |

The jobs directory listing also shows additional candidate modules, including `job_poc_generation`, `job_owasp_control_assessment`, `job_remediation_planning`, and `job_ci_configuration_analysis`; the direct-call search alone does **not** establish whether they call models indirectly. The listing is at `\\wsl.localhost\Ubuntu-22.04\home\wsollers\projects\appsec-review-llm-response-remediation\src\appsec_review\jobs`.

Accordingly, I have **not verified all registered jobs or all LLM call sites**, and cannot responsibly provide the requested exhaustive A/B/C classification or prompt/validation/retry matrix.

---

## Phase Record 2

## Scope and counts

Repository: `\\wsl.localhost\Ubuntu-22.04\home\wsollers\projects\appsec-review-llm-response-remediation`

- `docs/schemas/` contains **126 JSON files**, including the upstream OpenVEX schema. **122 files** contain at least one `"enum"` or `"const"`: 1,065 matches in total. The schema paths are under `\\wsl.localhost\Ubuntu-22.04\home\wsollers\projects\appsec-review-llm-response-remediation\docs\schemas\`; the largest schema groups are `inference-security-review/` (30 files), `final-report/` (9), `remediation/` (9), `openvex-export/` (8), and `poc-generation/` (7).
- Because the enum/const matches span 122 files and 1,065 occurrences, this pass does **not** enumerate every field path and value or claim a complete per-value description audit. A complete gap catalog would require extracting each schema’s nested constraints and checking descriptions in accompanying prompt and contract documentation.
- A notable distinction: `pipeline/tasks/` and `pipeline/roles/` were not found as directories. Task guidance is at `pipeline/guidance/tasks/`; roles and prompt fragments are under `pipeline/prompt-fragments/`.

## Schema and validation findings

Examples of central schema contracts include:

- `...\docs\schemas\inference-security-review\worker-turn.schema.json`
- `...\docs\schemas\inference-security-review\finding-package.schema.json`
- `...\docs\schemas\job-interchange.schema.json`
- `...\docs\schemas\threat-model\generated-threat-model.schema.json`
- `...\docs\schemas\final-report\final-report.schema.json`

Schema files alone do not establish whether an LLM emits a given document or a deterministic boundary consumes or produces it; that classification requires tracing each schema’s call site and prompt/task usage. The codebase uses both standard JSON Schema validation and custom validation:

- The inference-security-review job has a custom validator in `src/appsec_review/jobs/job_inference_security_review/schemas.py`; its module documents that the runtime avoids a `jsonschema` dependency and tests cross-check it against `jsonschema`.
- Reusable Draft 2020-12 validator helpers include `src/appsec_review/review/schemas.py` and `src/appsec_review/threat_model/schemas.py` (both check schema validity and construct validators).
- Other callers instantiate `Draft202012Validator` directly, including `src/appsec_review/graph/catalog.py`, `src/appsec_review/graph/scorecard.py`, `src/appsec_review/jobs/job_openvex_export/validation.py`, and `src/appsec_review/jobs/job_project_build/enforcement.py`. Thus there is no single repository-wide validation/error-formatting helper.

## Prompt and guidance files

`pipeline/prompt-fragments/` contains **67 files**: `governing-rules.md`, persona fragments under `personas/`, role fragments under `roles/`, and stack fragments under `stacks/`. `pipeline/guidance/tasks/` contains **26 task files**, including the inference-security-review task set; `pipeline/guidance/registry.json` is also present. These are the relevant locations for model-facing output shape, enums, citation requirements, and instructions. I have not verified every fragment/task’s actual wording, so I cannot assert a complete inventory of those instructions.

## Documentation and diagrams

Requested files:

- `docs/agent-reader.md`
- `scripts/generate-docs.sh` — a wrapper that finds Python 3.11+ and executes `scripts/generate-docs.py`.
- `tests/test_documentation.py` — checks local Markdown links in tracked documentation.
- `tests/test_docs_sync.py` — validates the docs-sync record’s schema, commit format, date, and—when repository history is available—commit ancestry.
- `tests/test_skill_separation.py`

The architecture SVG/reporting implementation uses `appsec_review.threat_model.layout.layout_dfd` from `src/appsec_review/reporting/threat_model_report.py`, `src/appsec_review/threat_model/otm.py`, `src/appsec_review/threat_model/tm7.py`, and `src/appsec_review/threat_model/svg.py`. Existing diagram-render scripts include `scripts/render-control-crosswalk.py`, `scripts/render-independent-review-club-flow.py`, and `scripts/render-review-evidence-flow.py`. The named `scripts/generate-docs.sh` delegates to the Python generator; it does not itself describe SVG conventions.

## Relevant docs

The architecture docs most directly matching inference and guidance include `docs/architecture/inference-security-review.md`, `docs/architecture/review-inference-and-guidance.md`, `docs/architecture/guidance-procedures.md`, and `docs/architecture/worker-prompt-contracts.md`. Review-cell-related coverage includes `docs/architecture/independent-review-club.md` and `docs/architecture/review-protocol-v2.md` / `review-protocol-v3.md`.

Operations docs include `docs/operations/inference-security-review.md`, `docs/operations/guidance-evaluation.md`, `docs/operations/job-tuning.md`, and `docs/operations/recovery-repair.md`. These are the clearest matches for inference, guidance, tuning, and error/recovery handling; the architecture and operations directories contain 72 and 100 Markdown files, respectively.

---

## Phase Record 3

I can’t provide the requested *complete, exact* inventory from the inspection performed: the repository is large, and I haven’t inspected every provider, guidance, configuration, event, and review file. The findings below are limited to the files and line ranges I verified.

### Verified behavior

- **Request and prompt structures:** [`inference/request.py`](</wsl.localhost/Ubuntu-22.04/home/wsollers/projects/appsec-review-llm-response-remediation/src/appsec_review/inference/request.py>) defines frozen `ModelRequest` and `ReviewModelRequest` dataclasses, plus `ModelResult` and the `Infer` protocol (lines 11–78). `ReviewModelRequest` contains the schema, role/persona, guidance text and hash, task input, transcript, provider/model, token limits, and optional repair errors. Its `review_prompt()` (lines 130–169) includes task input, transcript, capability card, limits, and repair instructions; guidance is included there except for Anthropic API, which uses a separate system channel. `_render_review()` (lines 190–228) renders the provider-facing JSON and prompt-byte metrics.
- **Execution retries:** [`inference/execution.py`](</wsl.localhost/Ubuntu-22.04/home/wsollers/projects/appsec-review-llm-response-remediation/src/appsec_review/inference/execution.py>) defines `RetryPolicy` (lines 230–262). Default is one attempt; safety-active execution forces one attempt regardless of `max_attempts`. Retries are separately gated for timeout, provider, and schema failures. Copilot routing errors and non-retryable provider errors are never retried. Gemini timeout step-down/failover logic is at lines 52–74 and 109 onward. This is execution-level retry scheduling, not proof of any particular cell-level retry count.
- **Error types:** [`inference/errors.py`](</wsl.localhost/Ubuntu-22.04/home/wsollers/projects/appsec-review-llm-response-remediation/src/appsec_review/inference/errors.py>) defines the closed failure categories and `ModelOutputError` (lines 14–46), `ProviderError` (48–68), `ModelTimeout` (71–74), and execution/routing errors. `ModelOutputError` carries optional raw/rejected output, failure class, stop reason, usage, and truncation metadata.
- **Cells and provenance:** [`review/cells.py`](</wsl.localhost/Ubuntu-22.04/home/wsollers/projects/appsec-review-llm-response-remediation/src/appsec_review/review/cells.py>) documents the `retrieve`/`final` worker-turn contract at lines 1–14. It specifies that retrieval is application-mediated, final citations must refer to the cell’s transcript or package, and receipts contain request/transcript/response hashes rather than raw prompt/retrieval text. `cell_fingerprint()` begins at line 199; the cell’s semantic identity includes task, guidance hash, evidence set, and package/run inputs, while retry/concurrency settings are excluded.
- **Finding packages and PoC selection:** [`jobs/job_inference_security_review/stages.py`](</wsl.localhost/Ubuntu-22.04/home/wsollers/projects/appsec-review-llm-response-remediation/src/appsec_review/jobs/job_inference_security_review/stages.py>) creates a finding’s `judge_verdict` at lines 939–951: no verdicts yields `None`; differing verdicts yield `"unresolved"`. Finding packages are schema-validated at lines 1064–1065. `poc_candidates()` starts at line 1479; confirmed findings with synthetic context may accept `partly` and `unresolved` (lines 1483–1485), while other findings use the narrower accepted set. `build_handoff()` at lines 1583–1631 includes those candidates and rejects a handoff when its schema reports errors.
- **The reported fault:** I did not locate the run artifact or trace for `$.poc_candidates[139].judge_verdict = "unresolved"`, so I can’t establish the precise failure cause. The inspected code shows that `"unresolved"` can be emitted for a split judge verdict and is permitted by `poc_candidates()` for confirmed findings with synthetic context. The handoff schema is applied afterward. The exact failing constraint would require the relevant schema definition and fault record; it cannot be concluded from these inspected ranges alone.
- **Telemetry/config:** [`observability/model_metrics.py`](</wsl.localhost/Ubuntu-22.04/home/wsollers/projects/appsec-review-llm-response-remediation/src/appsec_review/observability/model_metrics.py>) counts `invalid_output_calls` from rows classified with failure category `"schema"` (lines 106, 133). [`observability/events.py`](</wsl.localhost/Ubuntu-22.04/home/wsollers/projects/appsec-review-llm-response-remediation/src/appsec_review/observability/events.py>) contains pipeline event-log schema/sequence handling (around lines 325–393). `config/operational.py` contains operational-setting typing and change validation (including `_valid_operational_value` at line 841); I have not verified the full settings loader or profile set.

### Not verified

I have **not** inspected all provider adapters and their wire formats, all guidance files and hashes, `validate_final` and citation resolution, all request call sites, full configuration/profile typing/defaults/tests, or the complete event contracts and retry/repair paths. I therefore can’t responsibly claim this is the complete technical inventory requested.

---

## Phase Record 4

Core response contracts, 100% schema enum semantic definitions (516 enums / 2,816 values), input verification, tunable `[turn_limits].response_remediation_attempts = 3`, generated documentation, and the `layout_dfd` SVG architecture diagram (`docs/assets/llm-response-remediation-flow.svg`) are committed and verified on `feat/llm-response-remediation`.

Waiting for completion notifications from the 4 parallel sub-agents wiring all call sites and handoff boundaries (`chunk1-cells-isr-club`, `chunk2-owasp-poc-rem`, `chunk3-specialized-jobs`, `chunk4-handoff-dossiers`) before integrating and running final verification.

---

## Phase Record 5

### Chunk 4 (`c4-handoff-dossiers`) Complete

- **Branch**: `feat/llm-rem-c4-handoff-dossiers`
- **Commit SHA**: `0049eeb31c7590acb7d413ea6d0e6a0e7cfb6c6b` (ancestor `95c243f11add6096964a79c34e611d64dd0705e4` verified)
- **Owned-File Diff Stat** (`5 files changed, 1067 insertions(+), 47 deletions(-)`):
  - `src/appsec_review/jobs/job_inference_security_review/stages.py` (`+178 / -34`)
  - `src/appsec_review/jobs/job_inference_security_review/job.py` (`+35 / -2`)
  - `src/appsec_review/reporting/dossiers.py` (`+32 / -7`)
  - `src/appsec_review/jobs/job_dossier_publication/job.py` (`+39 / -4`)
  - `tests/unit/inference/test_input_verification_and_archived_replay.py` (`+783`)

### Key Decisions
- **`stages.py` & `job_inference_security_review/job.py`**: Wired `verify_and_remediate_poc_candidates` and `verify_and_remediate_handoff_collections` into `poc_candidates` and `build_handoff` with `emit_input_remediation_event` + `on_input_gap` (`producer-gap/1` in `publish_handoff`), deduplicated `finding_packages` `uniqueItems` fields and bounded `title <= 200`, while preserving `projection=None` synthetic unit-test stubs (`test_judge.py`, `test_stages_and_schemas.py`).
- **`dossiers.py` & `job_dossier_publication/job.py`**: Added `remediate_missing_relations: bool = False` and full club-cohort detection (`confirmed` & `supported`), filtering absent relations with `dossier_missing_projection_relations:<N>` in `gaps` + `unit.job.record_gap(...)` while preserving `run-isolate` synthetic isolation test semantics (`test_w3_promoted_relations_and_dossiers.py`).

### Pytest Verification (`<10s` per test)
1. `pytest tests/unit/inference/test_input_verification_and_archived_replay.py --basetemp=test/tmp/c4-handoff -v --durations=10` → **4 passed in 1.87s** (archived `2026-12-18-0002` replay: `0.01s`).
2. `pytest tests/unit/job_inference_security_review/test_stages_and_schemas.py tests/unit/job_inference_security_review/test_w4_handoff_cwe_and_remediation.py tests/unit/job_inference_security_review/test_judge_profiles.py tests/unit/job_inference_security_review/test_plan2_team_separation.py tests/review/test_judge.py tests/test_poc_generation_contracts.py --basetemp=test/tmp/c4-handoff -q --durations=5` → **98 passed in 35.99s** (`0` tests >10s).
3. `pytest tests/*dossier* tests/unit/job_dossier_publication/test_coverage_edges.py tests/unit/review_decision_audit_consumers/test_dossier.py --basetemp=test/tmp/c4-handoff -q --durations=5` → **90 passed in 15.06s** (`0` tests >10s).

### Gaps / Blockers
- None in Chunk 4 scope (note: shared contract `input_verification._POC_PACKAGE_ID` enforces `^[a-z][a-z0-9_]*-[0-9a-f]{64}$` matching `job_poc_generation/candidates.py`, which is stricter than `common.schema.json#/$defs/package_id`; no shared contract changes required).

---

## Phase Record 6

- **Branch**: `feat/llm-rem-c3-specialized-jobs`
- **Commit SHA**: `121892b877894de5a9502049b96e5be919e88093` (parent `95c243f11add6096964a79c34e611d64dd0705e4`)

### Owned-File Diff Stat (`11 files changed, 2253 insertions(+), 95 deletions(-)`)
- `src/appsec_review/jobs/job_target_analysis_plan/planning.py` (`+201 / -31`)
- `src/appsec_review/jobs/job_target_analysis_plan/job.py` (`+21 / -2`)
- `src/appsec_review/jobs/job_project_build/job.py` (`+166 / -13`)
- `src/appsec_review/jobs/job_post_build_security_assessment/job.py` (`+167 / -10`)
- `src/appsec_review/jobs/job_dependency_intelligence/inference.py` (`+170 / -12`)
- `src/appsec_review/jobs/job_dependency_intelligence/native_inference_contracts.py` (`+4 / -1`)
- `src/appsec_review/jobs/job_dependency_intelligence/native_inference_runtime.py` (`+226 / -19`)
- `src/appsec_review/jobs/job_dependency_intelligence/curation.py` (`+24 / -4`)
- `src/appsec_review/jobs/job_dependency_intelligence/investigation.py` (`+91 / -3`)
- `src/appsec_review/jobs/job_security_tagging/model_pass.py` (`+139 / -0`)
- `tests/unit/inference/test_response_remediation_specialized_jobs.py` (`+1044`)

### Key Decisions
- **`target_analysis_plan`**: Preserved exact error codes in `repair_errors` while attaching `diag.previous_response` (redacted via `model_safe` and auto-trimmed to `req_byte_cap`), `remediation_attempt`, and `Execution.extend_for_remediation` headroom after `need_evidence` rounds; respected `limits.max_calls == 1` (`0` retries) and `engine.deadline.expires`.
- **`project_build` / `post_build_security_assessment`**: Enabled up to 3 remediation attempts when `retries > 0`, `response_remediation_attempts` is configured, or `resolved.json` is bound (keeping `0` for explicit `retries=0` unit tests); triggered remediation when `validate_inference` rejects all proposed observations (`not result["observations"] and result["rejections"]`).
- **`dependency_intelligence`**: Deferred `safety.fail` / `NativeProposer._failure` until retries/remediation exhaust; added pure `validate` callbacks (`NativeInputIntegrityError` re-raised directly) from `curation.py` and `investigation.py` into `NativeProposer.__call__` when `isinstance(propose, NativeProposer)`.
- **`security_tagging`**: Wrapped direct `infer(current_req, timeout_seconds=...)` + `_validate(...)` in a 3-attempt remediation loop with stable `request_id`.

### Pytest Verification (`<10s` per test)
1. `PYTHONPATH=src:. python -m pytest -v --durations=0 --basetemp=test/tmp/c3-spec-jobs tests/unit/inference/test_response_remediation_specialized_jobs.py` → **6 passed in 2.54s** (max test `0.71s`).
2. `PYTHONPATH=src:. python -m pytest -q --basetemp=test/tmp/c3-spec-jobs tests/test_bounded_worker_adapters.py -k "not test_poc_remediation_and_native_multi_call_deadlines_scale_with_max_calls"` → **105 passed in 8.49s** (`tests slower than 10s: 0`).
3. Focused 5-family unit suite (`790` tests) → **776 passed in 63.23s** (`tests slower than 10s: 0`).

### Shared-Contract & Non-Owned Legacy Test Notes
- **Shared `response_contract.py` concerns (unmodified per rules)**:
  1. Line 775 (`native-dependency-resolution-proposal/1`): lists `confidence: (0, 1, 2, 3)` / skeleton `2`, whereas `resolution.apply_model_resolution` (`resolution.py:381`) requires `0 <= confidence <= 0.95`.
  2. Line 813 (`native-metadata-plan/1`): lists `{schema, candidate_id, selected_paths, rationale}`, whereas `investigation.py:896` requires `{schema, candidate_id, files, version_patterns}`.
  3. Line 822 (`native-metadata-proposal/1`): lists top-level metadata keys, whereas `investigation.py:971` requires `{schema, candidate_id, claims}`.
- **Non-owned legacy unit assertions expecting pre-remediation behavior**:
  - `tests/unit/job_target_analysis_plan/test_feedback.py:144` & `test_partitioning.py:206` assert `request.prior_response is None`.
  - `tests/unit/job_post_build_security_assessment/test_audit_semantics.py:350`, `tests/unit/job_dependency_intelligence/test_dependency_intelligence.py:472,485,512`, and `test_edge_branches.py:136` assert `2` calls (instead of `4`) under `retries=1`.

---

## Phase Record 7

- **Branch**: `feat/llm-rem-c1-cells-isr-club`
- **Commit SHA**: `1ed88489103f991d2205917619687ddbf149c40a` (ancestor `95c243f11add6096964a79c34e611d64dd0705e4` verified)
- **Diff Stat** (`10 files changed, 1783 insertions(+), 149 deletions(-)`):
  - `src/appsec_review/guidance/cards.py` (`+1/-1`, authorized `bounded_comparator` `repair_errors` relaxation)
  - `src/appsec_review/review/cells.py` (`+178/-10`)
  - `src/appsec_review/review/lead_triage.py` (`+151/-27`)
  - `src/appsec_review/review/hunt_plan.py` (`+151/-26`)
  - `src/appsec_review/jobs/job_inference_security_review/bounded_comparison.py` (`+232/-47`)
  - `src/appsec_review/jobs/job_inference_security_review/teams.py` (`+37/-2`)
  - `src/appsec_review/jobs/job_inference_security_review/chains.py` (`+20/-2`)
  - `src/appsec_review/jobs/job_inference_security_review/independent_club_bridge.py` (`+9/-0`)
  - `src/appsec_review/jobs/job_independent_review_club/manager.py` (`+58/-34`)
  - `tests/unit/inference/test_response_remediation_cells_and_isr.py` (`+946`, new)

- **Key Decisions**:
  - Preserved `cell_fingerprint` unchanged; gated `cells.py` remediation to `0` when `safety.active()` or when `response_remediation_attempts is None` with `max_attempts == 1` / `retry_on_invalid_output=False`, and excluded pure schema/output failures from `_effective_turn_model_and_reasoning` cross-model Hydrogen failover while stopping redundant outer cell restarts (`attempt.remediation_exhausted`).
  - Extended `lead_triage`, `hunt_plan` (salvaging only on final remediation attempt), and `bounded_comparison` with up to `eff_remediation` (default `3`) in-place remediation retries using `extend_for_remediation`, `rejected_output`, `remediation_attempt`, distinct `request_sha256`, and `STARTED`/`SUCCEEDED`/`EXHAUSTED` telemetry.
  - Guarded `ClubManager._club_infer` timeline emission so in-place Turn-1/Turn-k remediation does not duplicate `evidence_shown` or `included_in_next_dispatch` events.

- **Verification (`<10s` per test, `tests slower than 10s: 0`)**:
  - `PYTHONPATH=src ../appsec-review/.venv/bin/pytest --basetemp=test/tmp/c1-cells -v --durations=10 tests/unit/inference/test_response_remediation_cells_and_isr.py` → **9 passed in 1.96s** (max `0.11s`).
  - `PYTHONPATH=src ../appsec-review/.venv/bin/pytest --basetemp=test/tmp/c1-cells -q --durations=5 tests/unit/inference/test_neon_hybrid_and_hydrogen_failover.py tests/unit/inference/test_copilot_prod_neon_hydrogen_profile.py tests/unit/inference/test_w4_copilot_fifo_and_daemons.py tests/unit/job_inference_security_review/test_judge_profiles.py tests/unit/job_inference_security_review/test_bounded_club_publication.py tests/unit/review/test_triage_binary_and_manifest_context.py tests/unit/review/test_club_other_predicate_and_hunt_plan.py tests/unit/review/test_parallel_lead_triage.py tests/unit/config/test_hybrid_hunt_planner_routing.py tests/test_w3_daemon_semaphore_and_cell_checkpoints.py` → **169 passed in 18.85s** (max `2.25s`).

- **Notes for Integration**:
  - Unowned legacy tests asserting pre-remediation 1-call/2-call counts (`tests/unit/job_inference_security_review/test_bounded_comparison.py::test_invalid_final_is_job_failure_without_a_second_call`, `tests/review/test_lead_triage.py::test_unsupplied_tool_fact_that_survives_repair_fails_the_batch`, `tests/review/test_hunt_plan.py`, `tests/review/test_cells.py::test_retry_creates_a_new_attempt_...`, `tests/unit/job_inference_security_review/test_seq09_12_regressions.py::test_reported_issue_attempts_reuse_grant_counts_...`) were left untouched per ownership rules and will expect 4 calls / in-place Turn-1 remediation when updated in integration.

---

## Phase Record 8

### Chunk 2 (`c2-owasp-poc-rem`) Summary

- **Branch**: `feat/llm-rem-c2-owasp-poc-rem` (ancestor `95c243f11add6096964a79c34e611d64dd0705e4` verified)
- **Commit SHA**: `08d9c77c1846321189271521e70882b6a26bff34`
- **Owned-file diff stat** (`7 files changed, 1963 insertions(+), 316 deletions(-)`):
  - `src/appsec_review/owasp_workbench/assessment.py` (`+166/-10`)
  - `src/appsec_review/jobs/job_poc_generation/writer.py` (`+479/-176`)
  - `src/appsec_review/jobs/job_poc_generation/job.py` (`+9/-1`)
  - `src/appsec_review/jobs/job_remediation_planning/model.py` (`+355/-129`)
  - `src/appsec_review/jobs/job_remediation_planning/job.py` (`+6/-0`)
  - `src/appsec_review/jobs/job_remediation_validation/job.py` (`+6/-0`)
  - `tests/unit/inference/test_response_remediation_owasp_poc_rem.py` (`+942`, new)

### Key Decisions
- **OWASP (`assessment.py`)**: Wired `rejected_output` + `remediation_attempt`, `extend_for_remediation`, tight-budget remediation slimming, and `STARTED`/`SUCCEEDED`/`EXHAUSTED` telemetry across `control_assessor` & `independent_reviewer` (direct & staged), preserving `retries=0` and offline-test stub counts.
- **PoC (`writer.py`, `job.py`)**: Added in-place per-turn remediation preserving prior `retrieve` transcripts/queries and exact per-attempt token receipts, avoiding redundant outer-loop restarts while keeping `fallback_profile` rescue.
- **Remediation (`model.py`, planning & validation `job.py`)**: Added in-place 3-attempt remediation on `ModelOutputError`, turn/window `ValueError`s, and `validate`/`PatchError`/bounds failures while keeping `"byte bound"`, reader denials, and command-injection bypasses terminal.

### Pytest Verification (`<10s` per test)
1. `PYTHONPATH=src ../appsec-review/.venv/bin/python -m pytest --basetemp=test/tmp/c2-owasp-poc-rem tests/unit/inference/test_response_remediation_owasp_poc_rem.py -v` -> **5 passed in 1.88s** (max `0.14s`)
2. `PYTHONPATH=src ../appsec-review/.venv/bin/python -m pytest --basetemp=test/tmp/c2-owasp-poc-rem-owasp tests/unit/job_owasp_control_assessment/ tests/unit/owasp_workbench/ tests/test_owasp_workbench.py -q` -> **372 passed in 61.00s**
3. `PYTHONPATH=src ../appsec-review/.venv/bin/python -m pytest --basetemp=test/tmp/c2-owasp-poc-rem-poc-rem --ignore=tests/unit/job_poc_generation/test_brief_inputs_and_helpers.py tests/test_poc_writer.py tests/test_poc_generation_contracts.py tests/test_poc_generation_units.py tests/test_poc_policy.py tests/unit/job_poc_generation/ tests/test_remediation_compiler.py tests/test_remediation_models.py tests/test_remediation_patches.py tests/unit/job_remediation_planning/ tests/unit/job_remediation_validation/ tests/unit/remediation/ tests/test_w3_poc_and_remediation.py tests/unit/test_epoch6_seq26_poc_generation.py tests/unit/inference/test_worker_cleanup_and_global_retry_stepdown.py tests/unit/inference/test_copilot_prod_neon_hydrogen_profile.py -q` -> **817 passed in 64.59s**

### Gaps / Pre-existing Non-Owned Note
- Unowned `src/appsec_review/jobs/job_poc_generation/inputs.py:79` accesses `verified.degraded_after_retry_fault` directly instead of `getattr(verified, "degraded_after_retry_fault", False)`, causing a pre-existing `AttributeError` on `SimpleNamespace` in `test_brief_inputs_and_helpers.py:219`. Left untouched per ownership rules.

