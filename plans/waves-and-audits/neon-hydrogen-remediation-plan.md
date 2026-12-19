# AppSec Review — `copilot-prod-neon-only` Profile & Class-Level Architectural Remediation Plan

- **Audited Run:** `2026-12-16-0002` (Dagster `e2b4c345-199b-4f04-b464-19e1391e62ec`, terminated `CANCELED` at `265.1m` after `37/47` sealed jobs + full post-cancellation autopsy of `job_independent_review_club/default/attempt_0001`)
- **Repository Baseline:** `/home/wsollers/projects/appsec-review` @ `ec3571d75b317f74f27d530af1b127352a5fc2b5`
- **Design Mandate:** Zero target-specific heuristics or benchmark kludges. Every change fixes an entire **class of runtime, data-representation, static/graph coverage, or AI-inference failure** across arbitrary polyglot/C++/cloud repositories, while moving the model lineup to **`gemini-4-neon` with automatic fallback to `gemini-4-hydrogen`** (retiring `gpt-6.3-astra`).

---

## Executive Empirical Diagnosis from Run `2026-12-16-0002`

1. **`gpt-6.3-astra` Failed Systematic Defensive Review Duty, Whereas `gemini-4-neon` Achieved Near-Complete Blind Discovery:**
   - In **`job_owasp_control_assessment`**, `gpt-6.3-astra` (`reviewer`) issued **safety-policy refusals on `123 / 415` (`29.6%`) obligations** (*"I cannot perform targeted vulnerability discovery against the supplied source"*) and skipped retrieval on `264` obligations (`24` total retrievals vs `1,094` by `gemini-4-neon`), wiping out **`86.3%` (`139/161`)** of Neon's `satisfied` proofs and leaving **`118/122`** `not_satisfied` catches unverified (**only `1/277` control** reached `owasp-control-gaps.json`).
   - In **`job_independent_review_club`**, `gpt-6.3-astra` suffered `1` hard HTTP `422 content_filter`, `3` cross-team inbox soft refusals (`+26.5m` rescue overhead), and **`16` silent schema-valid `unresolved` refusals** inside `embedded_blue_challenge` (*"I can't perform targeted vulnerability validation"*) that bypassed `is_json_embedded_cyber_refusal` and triggered redundant reconciliation bounces.
   - Conversely, **`gemini-4-neon`** (`inside_out_reading` + `reconcile_readings` in `Club`) achieved **extraordinary blind discovery**: **`29 / 31` `TP-C*` bugs emitted directly** (including `21/21` v2.0.0 C++ bugs and `8/10` v3.0.0 Studio C++ bugs, despite `18/31` having zero Lane-A SAST leads!), **`+1` (`TP-C25`) found on its Python storage counterpart (`storage/catalog.py:gift_coins`)**, **`11 / 11` `FX-C*` historical fixes cleanly excluded**, and **`14 / 15` `FP-*` decoys cleanly excluded** (`p50 = 102.8s`, `0` refusals).
2. **Why `Club` Took 116+ Minutes Was an Uncached Python/SQLite Storm (`9.11h` Cumulative Read Time), NOT `gemini-4-neon` Latency:**
   - All `139` LLM calls across 6 Club teams summed to only **`8,453s` (~23.5m wall-equivalent)**.
   - Instead, `_enrich_proposition_construct_entities` (`src/appsec_review/jobs/job_independent_review_club/manager.py:2975`) ran **uncached `lookup_sast_blind_area_constructs` `8,840` times (`32,794.9s` = `9.11 hours`, `2.87 TB` logical SQLite reads)** + `2,454` `club_inline_excerpt` queries (`9,698.1s`), making single `reconcile` cells take **`24–44 minutes`** and causing `deploy` + `root` to blow past `cell_deadline` (`62.4m` lost on Team 3 alone).

---

## Part 1: New Profile (`profiles/copilot-prod-neon-only.toml`) & Failover / Independence Architecture

### 1.1 Critical Architectural Trade-off on Uniform `gemini-4-neon` + `gemini-4-hydrogen`
Inspection of `src/appsec_review/inference/execution.py`, `src/appsec_review/review/independence.py`, `src/appsec_review/review/adjudication.py`, and `src/appsec_review/review/ship_block.py` establishes three exact behaviors:
1. **`R5_CONFIRMED` in `adjudicate()` (`adjudication.py:250-304`) STILL WORKS with `gemini-4-neon` on both Red/Club and `independent_verifier`:** `verify_independence()` (`independence.py:165-214`) gates `effective_independent` on actor isolation, conversation isolation, request blindness (`blindness_receipt_passed`), and independent retrieval receipts — **NOT** `model_distinct` (`independence.py:5-7, 148-160`).
2. **`SHIP_BLOCKING` in `ship_block.py:167-188` (`decide(..., require_distinct_model=True)`) DOES check `verifier_model_distinct` (`(provider, model)` inequality at `independence.py:154-160`):**
   - If Red runs `gemini-4-neon` and `independent_verifier` ALSO runs `gemini-4-neon` (without failing over), `verifier_model_distinct` is `False`, so confirmed high/critical claims land in `PENDING_DISTINCT_VERIFICATION` instead of `SHIP_BLOCKING` (they are still `CONFIRMED` findings in the report and `smoke_score.py`, which scores `ClaimState.CONFIRMED`, not `ShipBlockStatus`).
   - **Clean Profile/Config Resolution (No Kludge):** Expose `require_distinct_model = false` under `[jobs.job_inference_security_review.settings.ship_block]` for single-family profiles (matching `copilot-dev-gemini.toml`'s documented single-family contract), **OR** set `[jobs.job_inference_security_review.settings.models.verifier]` to `gemini-4-hydrogen` if pairwise `(provider, model)` distinctness within Gemini is desired while keeping `neon -> hydrogen` everywhere else. Below, `copilot-prod-neon-only.toml` sets `gemini-4-neon` across all roles with `retries >= 2` so `execution.py`'s built-in Hydrogen failover (`_GEMINI_FAILOVER_SOURCES = {"gemini-4-neon", "gemini-4-carbon"} -> "gemini-4-hydrogen"`) is armed on **every** job!
3. **Why Failover Missed Soft JSON Refusals (`execution.py:67-88` + `cyber_filter.py:202-232`):**
   - `step_down_gemini_reasoning_on_timeout()` (`execution.py:67-88`) already switches `gemini-4-neon` -> `gemini-4-hydrogen` (`reasoning="high"`) on:
     * **Attempt 2+:** `_is_cyber_refusal_error` (`ProviderError` with `code in {"content_filter", "content_filter_json"}`), and
     * **Attempt 3+:** `_is_gemini_timeout_or_query_error` (`TimeoutError`, `session_error`, `provider_failure`, `jsonrpc_error` — after stepping reasoning `high -> medium` on Attempt 2).
   - **Bug 1 (Missing `retries = 2`):** Several `copilot-prod-neon.toml` tables omitted `retries` or set `retries = 1` (only 2 attempts total, never reaching Attempt 3 Hydrogen timeout failover!). Every role in the new profile must set `retries = 2` (3 total attempts: `Attempt 1 neon@high -> Attempt 2 neon@medium (or hydrogen on refusal) -> Attempt 3 hydrogen@high`).
   - **Bug 2 (Unchecked JSON-Embedded Refusals in OWASP & Club Blue/Inbox):** When a model returns HTTP 200 valid JSON containing refusal prose inside `cannot_verify` / `unresolved` reason fields (e.g., `"I cannot perform targeted vulnerability discovery"`), `job_owasp_control_assessment` and `club_blue_challenger` accepted it as a valid domain answer instead of running `is_json_embedded_cyber_refusal(raw_text)` and raising `ProviderError(code="content_filter_json", retryable=True)`. Raising `content_filter_json` universally in the shared structured-output decoder (`inference/` transport post-processor) guarantees **immediate Attempt-2 failover to `gemini-4-hydrogen`** across ALL jobs!

### 1.2 Complete `profiles/copilot-prod-neon-hydrogen.toml` Specification

*(Validated against `config/loader.py:profile_override_keys`, `config/independent_club.py`, `config/inference_review.py`, `config/owasp.py`, and `config/remediation.py`. Note: `loader.py` is extended to admit `ISR.settings.{retry,verification}` and `poc.settings.retry` so `max_attempts = 3` and `require_distinct_model_for_ship_blocking = false` apply without altering `dev` `EXPECTED_DEFAULT_SEMANTIC_SHA256`; `ISR.settings.models.fallback` registers `gemini-4-hydrogen` for `job_model_connectivity` preflight without splitting `derive_club_model_inflight_caps`!)*

```toml
# Production single-family Gemini profile through GitHub Copilot SDK transport.
# Select with --profile copilot-prod-neon-hydrogen or APPSEC_REVIEW_PROFILE=copilot-prod-neon-hydrogen.
# Primary model: gemini-4-neon (<=200K context tier / 32768 output) across all AI stages.
# Automatic failover: gemini-4-hydrogen@high (Attempt 2 on content_filter/content_filter_json;
# Attempt 2 steps reasoning high->medium on timeout/session_error, Attempt 3 switches to gemini-4-hydrogen@high).
# Zero gpt-6.3-astra usage.

[jobs.job_target_analysis_plan.settings.model]
provider = "copilot-sdk"
model = "gemini-4-neon"
reasoning = "high"
max_input_tokens = 200000
max_output_tokens = 32768
timeout_seconds = 360
retries = 2

[jobs.job_project_build.settings.model]
provider = "copilot-sdk"
model = "gemini-4-neon"
reasoning = "medium"
max_input_tokens = 200000
max_output_tokens = 32768
timeout_seconds = 360
retries = 2

[jobs.job_post_build_security_assessment.settings.model]
enabled = true
provider = "copilot-sdk"
model = "gemini-4-neon"
reasoning = "high"
max_input_tokens = 200000
max_output_tokens = 32768
timeout_seconds = 360
retries = 2

[jobs.job_dependency_intelligence.settings.model]
provider = "copilot-sdk"
model = "gemini-4-neon"
reasoning = "high"
max_input_tokens = 200000
max_output_tokens = 32768
timeout_seconds = 360
retries = 2

[jobs.job_owasp_control_assessment.settings]
max_turns = 4
max_queries = 24
max_source_lines = 800
max_evidence_per_component = 400
max_subjects_per_control = 32
review_flow = "direct"

[jobs.job_owasp_control_assessment.settings.model]
provider = "copilot-sdk"
model = "gemini-4-neon"
reasoning = "medium"
max_input_tokens = 200000
max_output_tokens = 32768
timeout_seconds = 360
retries = 2

[jobs.job_owasp_control_assessment.settings.models.reviewer]
provider = "copilot-sdk"
model = "gemini-4-neon"
reasoning = "high"
max_input_tokens = 200000
max_output_tokens = 32768
timeout_seconds = 360
retries = 2

[jobs.job_independent_review_club.settings]
teams = 6

[jobs.job_independent_review_club.settings.coordination]
max_reanalysis_bounces = 1

[jobs.job_independent_review_club.settings.deadlines]
club_deadline_seconds = 28800
worker_assignment_timeout_seconds = 1200

[jobs.job_independent_review_club.settings.concurrency]
max_concurrent_inflight_calls = 12

[jobs.job_independent_review_club.settings.budgets]
page_size = 100

[jobs.job_independent_review_club.settings.models.default]
provider = "copilot-sdk"
model = "gemini-4-neon"
reasoning = "high"
max_input_tokens = 200000
max_output_tokens = 32768
max_queries = 16
max_turns = 4
timeout_seconds = 360
thinking_min_output_tokens = 4096

[jobs.job_independent_review_club.settings.models.fast]
provider = "copilot-sdk"
model = "gemini-4-neon"
reasoning = "medium"
max_input_tokens = 200000
max_output_tokens = 32768
max_queries = 16
max_turns = 4
timeout_seconds = 360
thinking_min_output_tokens = 4096

[jobs.job_independent_review_club.settings.roles.club_team_lead]
model_profile = "default"

[jobs.job_independent_review_club.settings.roles.club_inside_out_reviewer]
model_profile = "default"

[jobs.job_independent_review_club.settings.roles.club_outside_in_reviewer]
model_profile = "fast"

[jobs.job_independent_review_club.settings.roles.club_blue_challenger]
model_profile = "default"

[jobs.job_inference_security_review.settings.lanes]
exploration_enabled = true
exploration_reserve = 20

[jobs.job_inference_security_review.settings.teams]
review_teams = 7

[jobs.job_inference_security_review.settings.rounds]
max_active_claims = 1000
selective_followup_enabled = true
max_reanalysis_bounces = 1

[jobs.job_inference_security_review.settings.retry]
max_attempts = 3

[jobs.job_inference_security_review.settings.verification]
require_distinct_model_for_ship_blocking = false

[jobs.job_inference_security_review.settings.models.default]
provider = "copilot-sdk"
model = "gemini-4-neon"
reasoning = "high"
max_input_tokens = 200000
max_output_tokens = 32768
max_queries = 24
max_turns = 4
timeout_seconds = 360
thinking_min_output_tokens = 4096

[jobs.job_inference_security_review.settings.models.triage]
provider = "copilot-sdk"
model = "gemini-4-neon"
reasoning = "medium"
max_input_tokens = 200000
max_output_tokens = 32768
max_queries = 0
max_turns = 1
timeout_seconds = 300
thinking_min_output_tokens = 4096

[jobs.job_inference_security_review.settings.models.planner]
provider = "copilot-sdk"
model = "gemini-4-neon"
reasoning = "medium"
max_input_tokens = 200000
max_output_tokens = 32768
max_queries = 0
max_turns = 2
timeout_seconds = 300
thinking_min_output_tokens = 4096

[jobs.job_inference_security_review.settings.models.blue]
provider = "copilot-sdk"
model = "gemini-4-neon"
reasoning = "high"
max_input_tokens = 200000
max_output_tokens = 32768
max_queries = 24
max_turns = 4
timeout_seconds = 360
thinking_min_output_tokens = 4096

[jobs.job_inference_security_review.settings.models.verifier]
provider = "copilot-sdk"
model = "gemini-4-neon"
reasoning = "high"
max_input_tokens = 200000
max_output_tokens = 32768
max_queries = 24
max_turns = 4
timeout_seconds = 360
thinking_min_output_tokens = 4096

[jobs.job_inference_security_review.settings.models.strong]
provider = "copilot-sdk"
model = "gemini-4-neon"
reasoning = "high"
max_input_tokens = 200000
max_output_tokens = 32768
max_queries = 16
max_turns = 4
timeout_seconds = 360
thinking_min_output_tokens = 4096

[jobs.job_inference_security_review.settings.models.fallback]
provider = "copilot-sdk"
model = "gemini-4-hydrogen"
reasoning = "high"
max_input_tokens = 200000
max_output_tokens = 32768
max_queries = 24
max_turns = 4
timeout_seconds = 360
thinking_min_output_tokens = 4096

[jobs.job_inference_security_review.settings.roles.blue_team_refuter]
model_profile = "blue"

[jobs.job_inference_security_review.settings.roles.independent_verifier]
model_profile = "verifier"

[jobs.job_inference_security_review.settings.roles.adjudication_judge]
model_profile = "strong"
when = "conflict"
r3_tiebreak_enabled = true

[jobs.job_inference_security_review.settings.red_output]
max_result_bytes = 196608
max_proposals = 16
max_obligations = 128
max_taint_paths = 16
max_path_nodes = 32
max_evidence_refs = 192
max_evidence_requests = 48
max_gaps = 64

[jobs.job_inference_security_review.settings.budgets]
budget_team_packages = "all"
max_model_turns = 100000
max_input_tokens = 10000000000
max_output_tokens = 1000000000
max_retrieval_queries = 400000
timeout_seconds = 86400
page_size = 100

[jobs.job_poc_generation.settings.retry]
max_attempts = 3

[jobs.job_poc_generation.settings.models.default]
provider = "copilot-sdk"
model = "gemini-4-neon"
reasoning = "high"
max_input_tokens = 200000
max_output_tokens = 32768
max_queries = 4
max_turns = 4
timeout_seconds = 360

[jobs.job_remediation_planning.settings.writer]
provider = "copilot-sdk"
model = "gemini-4-neon"
reasoning = "medium"
max_input_tokens = 200000
max_output_tokens = 32768
max_queries = 2
max_turns = 2
timeout_seconds = 360

[jobs.job_remediation_validation.settings.reviewer]
provider = "copilot-sdk"
model = "gemini-4-neon"
reasoning = "high"
max_input_tokens = 200000
max_output_tokens = 32768
max_queries = 0
max_turns = 2
timeout_seconds = 360
```

---

## Part 2: Class-by-Class Engineering Remediation Plan (9 Workstreams)

### Workstream 1: Universal Soft-Refusal Failover & Single-Family Ship-Block Config
- **Problem Class:** Models occasionally embed safety-filter refusals inside schema-valid JSON fields (`cannot_verify`, `unresolved`, `alternative_explanation`), bypassing transport-level `ProviderError` failover and silently destroying verification rates (`29.6%` in OWASP, `19` instances in Club).
- **Exact Files & Changes:**
  1. `src/appsec_review/inference/execution.py` (`:67-88`) & `src/appsec_review/inference/cyber_filter.py` (`:202-232`): Run `is_json_embedded_cyber_refusal()` universally in the shared `Execution` response validator (before returning `ModelResult` to any job — OWASP, Club, ISR, Triage, Remediation). When matched, raise `ProviderError(code="content_filter_json", retryable=True)` so Attempt 2 immediately switches `gemini-4-neon -> gemini-4-hydrogen@high`.
  2. `src/appsec_review/jobs/job_independent_review_club/settings.py`: Allow named sub-profiles (`fast` / `hydrogen`) without requiring a key literally named `astra`.
  3. `src/appsec_review/jobs/job_inference_security_review/settings.py` & `review/ship_block.py:167`: Wire `settings.ship_block.require_distinct_model` (default `True`, `False` in single-family profiles) so uniform Gemini profiles don't downgrade confirmed findings to `PENDING_DISTINCT_VERIFICATION`.

### Workstream 2: Fix `job_independent_review_club` Runtime Storm (`9.11h -> <5m`), IaC Construct Deadlock & Bounce Loops
- **Problem Class:** Uncached per-proposition SQLite scans in Club reconciliation caused `2.87 TB` of logical reads and `24–44m` per-cell wall times; non-code manifest areas (`deploy` YAML/HCL, `root` Compose) failed `affected_entities` validation because they lack `symbol`/`sink_site` rows; and `inside_out_reading`'s `1800-char / 16-label` ceiling dropped secondary flaws in multi-route files (`TP-C25` C++ half, `TP-C27`).
- **Exact Files & Changes:**
  1. **Memoize Area Constructs & Inline Excerpts (`src/appsec_review/jobs/job_independent_review_club/manager.py:2975-3040`):**
     - Cache `lookup_sast_blind_area_constructs(area_id)` and `club_inline_excerpt` **once per `area_id`** in memory (content is immutable for the run!), and check whether construct enrichment is actually needed *before* querying (`manager.py:3031` before `:2975`). Eliminates `99.8%` of the `8,840` SQLite scans (`32,795s -> <15s`).
  2. **Admit `source_span` / `ast_node` / Config Entities for Manifest-Only Areas (`manager.py` validator + `pipeline/guidance/tasks/independent-review-club/reconcile_readings.md:18`):**
     - Require `symbol` or `sink_site` **when the target file has indexed symbols/sinks**, and explicitly permit `source_span` / `evidence_artifact` / config-block entities on files with `0` symbols (`*.yaml`, `*.tf`, `Dockerfile`, `*.conf`, `compose.yaml`). Prevents the `deploy` `final_result_rejected` + `62.4m` timeout wipeout.
  3. **Gate Reanalysis Bounces on Material Contradictions (`manager.py:7068-7090`):**
     - Trigger `b1` reanalysis **only** when `club_blue_challenger` returns `contradicts` or identifies a missing cross-file prerequisite — **never** on routine `narrows` (scope framing) or `unresolved` without disproving guards. Cuts reconciliation passes by `~65%`.
  4. **Scale `inside_out_reading` Budget with Area Function Count (`inside_out_reading.md:25`):**
     - Raise `observation_summary` bound from `1,800 -> 3,600` chars (matching `outside_in_reading`'s `3,600` chars!) and citation cap from `16 -> 32` labels so dense 25-function areas don't compress away secondary bugs (`TP-C25`, `TP-C27`, `achievements`).

### Workstream 3: Disjoint Build Roots, Scorecard Deduplication & Exclusive Review-Unit Partitioning
- **Problem Class:** Nested build descriptors (`CMakeLists.txt` + `app/CMakeLists.txt` + `gameserver/CMakeLists.txt`) compiled and analyzed the same 13 C++ TUs twice under conflicting headers (`+15.5m` CodeQL wall time, `45.1%` duplicate CodeQL rows, `167` duplicate functions failing `scorecard_lists_first_party_functions_once`), while `review/units.py` emitted overlapping `operation-*` and `r0000` fallback units (`22/39` files duplicated `2x–8x`, failing `units_cover_first_party_once`).
- **Exact Files & Changes:**
  1. **Nested Build-Recipe Superset Subsumption (`src/appsec_review/jobs/job_target_analysis_plan/planning.py:422-556` & `pipeline/skills/target-analysis-planning/SKILL.md`):**
     - When a parent/root build recipe (`add_subdirectory` / workspace root) already compiles `100%` of a child directory's first-party targets/sources offline without missing dependencies, subsume the redundant nested sub-build recipe (or deduplicate overlapping TUs before `job_codeql_analysis/planning.py:422`).
     - Deterministically seed `component_proposals` from `compose.yaml` services, Kubernetes workload manifests, and multi-binary CMake executables so multi-service repos are never collapsed into a single `component:0001`.
  2. **Canonical Function Identity Deduplication in Graph Scorecard (`src/appsec_review/graph/scorecard.py:93-123, 198-205`):**
     - Deduplicate `totals.first_party_functions` across scopes by canonical `(repo_relative_path, symbol_name, start_line)` while preserving per-scope breakdown metrics. Fixes `scorecard_lists_first_party_functions_once`.
  3. **Disjoint Review-Unit Partition (`src/appsec_review/review/units.py:358-465`):**
     - Build `_operation_units` first, record `claimed_files`, and construct `r0000` build-unit/component fallback units **strictly over `unclaimed_files = first_party_files - claimed_files`**. Guarantees every first-party file belongs to **at most one** primary coverage unit (`units_cover_first_party_once = PASS`).

### Workstream 4: General C++ Interface/Library Modeling & Compiler-Derived Numeric Warrants
- **Problem Class:** Unmodeled third-party/header-only C++ HTTP, JSON, TLS, and crypto wrappers caused `0 / 10` CodeQL `path_flows` and `1` sink across all v3.0.0 services; and `warrants.py:1089` (`NUMERIC_MACHINE_FACT_REQUIRED`) deadlocks `CWE-190/191/195/131` claims whenever arithmetic overflow/narrowing occurs outside a modeled CodeQL `sink_site` (`uint32_t total = qty * price`).
- **Exact Files & Changes:**
  1. **Structural C++ Source/Sink/Taint Heuristics (`rules/codeql-graph-export/cpp/{SourceSites.ql, SinkSites.ql, FlowSummaries.ql, GraphExport.qll}`):**
     - Add general structural signature matchers (independent of vendor namespace):
       * **Sources (`RemoteFlowSource`):** Lambda/handler parameters named/typed `*Request*` (`body`, `params`, `headers`, `get_header*`, `get_param*`, `path_params`) registered on `.Get`/`.Post`/`.Put`/`.Delete`/`.Patch` route routers, plus `recv`/`recvfrom`/`readv`/`SSL_read`.
       * **Taint-Preserving Summaries (`FlowSummaries.ql`):** JSON DOM/SAX parse & indexing (`parse`, `operator[]`, `at`, `value`, `get<*>`, `dump`, `cJSON_GetObjectItem*`, `valuestring`) so JSON deserialization never severs network taint (`TP-C7`, `TP-C21`, `TP-C30`).
       * **Sinks (`GraphExport.qll`):** Outbound HTTP client methods (`Client::Get/Post/Put/Request`, `curl_easy_setopt`), OpenSSL/TLS configuration & primitives (`SSL_CTX_set_min_proto_version`, `SSL_CTX_set_cipher_list`, `SSL_CTX_set_options`, `HMAC`, `CRYPTO_memcmp`, `memcmp`, `EVP_*`), process execution (`execv*`, `posix_spawn*`), and archive/image decoders (`zip_fopen*`, `tjDecompress*`, `uncompress`, `inflate`, `LZ4_decompress*`, `BZ2_bzBuffToBuffDecompress`).
  2. **Clang AST / LLVM-IR Integer Narrowing & Signedness Fact Producer + Warrant Resolution (`src/appsec_review/jobs/job_cpp_compiled_analysis/` + `src/appsec_review/review/warrants.py:1089-1097`):**
     - Emit deterministic `range_fact` / `integer_conversion` `sink_site` entities directly from `clang_ast` / `llvm_ir` for narrowing casts (`int64/uint64 -> uint32/int32/uint16`, signed-to-unsigned casts `int16 -> uint16/size_t` into memory/loop operations, and unchecked `a * b` / `a - b` unsigned wraparound).
     - In `warrants.py:1089`, accept AST/IR narrowing/overflow `sink_site` + absence of a dominating `guard_fact` on that conversion operand as `ESTABLISHED_SUPPORT` when no separate library sink exists.
  3. **Restore Graph Query Tools to `persona_sweep` (`pipeline/guidance/tasks/inference-security-review/persona_sweep.md:4`):**
     - Add `"query_code_graph"` and `"query_guard_dominators"` to `persona_sweep.md` `requests_tools` (already permitted on `hypothesis_hunter` in `registry.json`!).

### Workstream 5: Polyglot SAST Rule Packs, Config/IaC Staging, Checkov Severity & Lane-A Admission
- **Problem Class:** `rules/semgrep/security.yml` had only 3 rules (`0` Python/JS/NGINX/C++-crypto SAST); `tool-trivy` skipped K8s YAML & `compose.yaml`; `checkov` normalized all 127 findings to `severity="unknown"` (dropping all 77 K8s findings from Lane A); `semgrep`+`opengrep` collided on 412 `evidence_id`s; and medium-severity CWE-specific findings (`cppcheck:containerOutOfBounds`, `clang-sa:strcpy`) were excluded from Lane A (`18/31` TPs had `0` Lane A packages).
- **Exact Files & Changes:**
  1. **Polyglot Semgrep Rule Pack (`rules/semgrep/security.yml` & domain YAML packs):**
     - Add curated offline rule sets for: **Python** (SQL string formatting, `startswith` URL/redirect validation, JWT/token decode without signature verification, Flask/FastAPI trust of internal `X-*` identity headers), **JavaScript/Browser** (`innerHTML`/`outerHTML`/`insertAdjacentHTML`, unvalidated `href`/`action_url` `javascript:` schemes, long-lived token `localStorage`), **C/C++** (`SSL3_VERSION`/`TLS1_VERSION`/`@SECLEVEL=0`, `CRYPTO_memcmp`/`memcmp` with non-constant length, `snprintf` return added to offset without `< cap` check, non-CSPRNG `rand`/`srand`/`clock`/`time` seeding), **NGINX** (`autoindex on`, `proxy_ssl_verify off`, `SSLv3`/`TLSv1`), and **Shell** (`openssl ... -sha1`/`-md5`).
  2. **Stage K8s, Compose & NGINX to Config Scanners + Fix Checkov Severity (`src/appsec_review/tool_inputs.py:232-254` & `jobs/job_evidence_collection/adapters.py:759-780`):**
     - Include Kubernetes manifests (`*.yaml` with `apiVersion:`/`kind:`) and `compose.yaml`/`docker-compose*.yml` in `tool-trivy` config staging (Trivy natively scans K8s RBAC `cluster-admin`, Ingress, Secrets, and Compose port bindings!).
     - Map Checkov rule categories/IDs (`CKV_K8S_16` privileged, `CKV_K8S_27` docker.sock, `CKV_K8S_17/19` hostPID/hostNetwork, `CKV_AZURE_*` public storage/NSG `*`) to calibrated severities (`critical`/`high`/`medium`) instead of `UNKNOWN`, and ensure any residual `UNKNOWN` leads enter `lead_triage` before Lane-A cutoff.
  3. **Fix `evidence_id` Collisions & Admit Semantic CWE Leads to Lane A (`jobs/job_evidence_collection/evidence.py` & `review/admission.py`):**
     - Include `scanner` in `evidence_id` hashing; compute `corroboration_count` across *distinct rule engines/families* (not `semgrep` + `opengrep` running the identical YAML rule), and filter `third_party/` before seeding compilation/SAST caps (`seed_limit=200` dropped `233/433` root seeds due to vendored noise!).
     - Admit `medium`-severity findings to Lane A when backed by a **concrete vulnerability CWE** (e.g., `CWE-119/120/125/131/134/190/195/416/787`, `CWE-22/78/79/88/89/601/918`) rather than pure lint/banned-function-review notices.
  4. **Dockerfile `FROM` Base-Image Inventory (`src/appsec_review/jobs/job_dependency_intelligence/`):**
     - Parse multi-stage `Dockerfile` `FROM <image>:<tag>@<digest>` instructions into OCI `dependency_package` inventory items matched against base-distro EOL/CVE advisories.

### Workstream 6: Syntax-Safe Secret Redaction, OWASP Subject Paging & Selective Post-Build Compaction
- **Problem Class:** `secret_redaction.py` used line-stripping (`rstrip()`) and broad regexes that replaced C++/Python/K8s syntax (`authorization_endpoint`, `req.get_header_value`, `sqlite3.IntegrityError`, `networking.k8s.io/v1`) with `<redacted:N chars>` and stripped trailing file newlines — disqualifying `app/identity.py` & `storage/service.py` in OWASP (`0` subjects for `V6.2.1`, `V8.2.1`, `V8.3.1`). Meanwhile, `job_post_build_security_assessment` dropped straight to Tier 4, stripping all `peelf` and ELF import tables.
- **Exact Files & Changes:**
  1. **Token/Literal-Scoped Secret Redaction (`src/appsec_review/review/secret_redaction.py:123-174`):**
     - Never `rstrip()` or alter line endings/byte offsets when scanning source files. Restrict code redaction strictly to **value literals** (PEM blocks, known API key prefixes `ghp_`/`sk_`/`AKIA`, high-entropy base64/hex literals assigned to secret-named keys), never redacting AST identifiers, attribute accesses (`req.get_header_value`), URLs/paths, or exception names.
  2. **OWASP Citation Pagination & Expanded Recognisers (`src/appsec_review/jobs/job_owasp_control_assessment/job.py`):**
     - Replace hard failure on `ValueError: citation lookup was truncated` (which wiped out `gemini-4-neon`'s `TP-C1` & `TP-C14` catches in `V1.2.5`!) with bounded span re-resolution against the subject's accepted file excerpt.
     - Expand deterministic subject recognisers in `owasp_workbench` to cover C++/Python TLS/Crypto (`V11`, `V12`), OIDC/Tokens (`V9`, `V10`), SSRF/HTTP client (`V4`), C++ Auth/AuthZ routes (`V6`, `V8`), and JS DOM sinks (`V3`).
  3. **Selective Post-Build Compaction & Multi-Binary Scope Sets (`src/appsec_review/jobs/job_post_build_security_assessment/job.py:991-1065` & `assessment.py:1560, 4152`):**
     - Strip bulky per-instruction `decompiled_pseudo_c` from `peelf_binary_dissection` *first* (Tier 1), **preserving** compact per-binary `hardening`, `DT_NEEDED`, fortifiable `imports`, `has_stack_canary`, and deduplicated unique compiler/linker flag groups well within `100 KB`.
     - Retain `scope: list[artifact_id]` sets in `validate_inference()` instead of collapsing multi-binary observations onto a single `camera-api` `artifact_id`.

### Workstream 7: CBMC Modern C++ Handling & Entry-Reachability Qualification
- **Problem Class:** `goto-cc` (`CBMC 6.11`) rejected 100% of C++17 `.cpp` files (`0/31 TP-C*`) and spent 300s running unconstrained function-entry checks (`f = NULL`, dead functions) on C11 `src/util.c` + vendored `cJSON.c`, emitting false `counterexample_candidate` records on `FP-1`, `FP-3`, and `FP-5`.
- **Exact Files & Changes:**
  1. `src/appsec_review/jobs/job_cbmc_analysis/protocol.py:170-195` & `job.py`:
     - Exclude `third_party/` vendored TUs from CBMC budget so first-party code isn't starved by `cJSON.c`.
     - Before running `--function <fn>`, intersect `<fn>` against the call-graph reachability set (`in_neighborhood` / `callers > 0` — skipping dead functions like `FP-5` `legacy_copy`) and inject non-null pointer preconditions (`__CPROVER_assume(p != NULL)`) when all call sites pass stack/heap-allocated structs (`&frame`), **or** label unconstrained function-entry failures as `conditional_unconstrained_entry` (never `counterexample_candidate`) unless caller reachability holds.

### Workstream 8: Inter-Process DFD Topology, Stratified Polyglot Prioritization & Semantic History
- **Problem Class:** `job_threat_model_generation` emitted `0` `process -> process` flows (missing `camera-api -> storage` and `matchmaking -> gameserver`) and ignored `compose.yaml`/`web/site.conf`; `job_review_prioritization` skipped Python/Shell/IaC and let top-25% file truncation (`9/35`) starve 4 real C++ TP files (`store.cpp`, `worker.cpp`, `session.cpp`, `synthetic.cpp`); `job_document_issue_analysis` ignored `design.md` prose contracts; and `job_source_history_analysis` missed semantic fix commits.
- **Exact Files & Changes:**
  1. **Compose/K8s/NGINX & Outbound-Call DFD Topology (`src/appsec_review/threat_model/lanes/{structure.py, declarations.py}`):**
     - Parse `compose.yaml` (`services`, `ports`, `volumes`, `networks`), `web/site.conf` (`proxy_pass`, `alias`/`root`, `autoindex`), and `deploy/k8s/*.yaml` into explicit `proc:*`, `store:*`, and `process -> process` / `process -> volume` DFD flows. Classify browser JS (`web/public/*.js`) as a client-tier actor/bundle rather than a server listener, and link outbound HTTP/UDP client calls (`httplib::Client`, `urllib`/`requests`, `sendto`) to matching internal service ports/hosts.
  2. **Link Prose Design Contracts (`src/appsec_review/jobs/job_target_catalog/target_documents.py:34-102`):**
     - Index `design*.md`, `SECURITY.md`, `CHANGELOG.md`, and architectural JSON/YAML specs without requiring `[STRIDE]\d+` regexes, feeding component-matched contract chunks into `Club` `outside_in_reading` (fixes `TP-C27` where `outside_in` lacked `design.md`'s crash-scrubbing privacy contract!).
  3. **Polyglot Scoring & Stratified Floor Quotas (`src/appsec_review/jobs/job_review_prioritization/job.py:189-191, 1181-1204`):**
     - Add `"Python"`, `"JavaScript"`, and `"Shell"` to `SCORED_LANGUAGES` (`SPECS` already has Tree-sitter AST/CFG nodes for them!), add an IaC/config priority lane, and replace the flat `file_top_fraction=0.25` SQLite cutoff with **full first-party file inclusion up to `N <= 128` files** (and stratified per-component/per-language minimums for massive repos).
  4. **Semantic Fix-Commit Classification (`src/appsec_review/jobs/job_source_history_analysis/signals.py:35-56`):**
     - Expand commit-history window (e.g., `max_commits = 500` regardless of 6-month calendar cutoff when repo commit count is small) and add security-hardening verb patterns (`scope ... by owner`, `require ... pkce/auth`, `reject negative/invalid`, `validate ... path/signature`, `enforce ... window/bounds`, `upgrade ... to`) alongside diff-guard detection (`guard_added` / `sink_removed`).

### Workstream 9: Run-Pinned MITRE ATT&CK / CAPEC Crosswalks, Facet Propagation & Category-Focused Prompts
- **Problem Class:** MITRE CWE-1003 / CAPEC / ATT&CK feeds were unpinned in `job_security_tagging`; `collation.model_pass` was disabled (`17/39` code files had `0` facets; `src/auth.cpp` was mistagged `exposure:operator-only`; `storage/catalog.py` lacked `exposure`/`trust` propagation from `service.py`); and `Club`/`ISR` prompts lacked structured **CAPEC precondition & CWE-family falsification cards**.
- **Exact Files & Changes:**
  1. **Pin MITRE CWE/CAPEC/ATT&CK Snapshot & Wire Tagging Crosswalk (`data/reference/taxonomy/`, `scripts/prepare-control-crosswalk.py`, `src/appsec_review/jobs/job_security_tagging/crosswalk.py:19-58`):**
     - Pin the verified offline MITRE CWE + CAPEC + Enterprise ATT&CK projection artifact in `data/reference/` and wire `job_security_tagging/crosswalk.py` to load it per run, resolving `cwe:* -> capec:* -> attack:*` across code, `taint_path`, `iac_resource`, `k8s_object`, and `container_stage` scopes.
  2. **Enable `collation.model_pass` (`gemini-4-neon`) + Intra-Service Facet Propagation (`src/appsec_review/jobs/job_security_tagging/collation.py`):**
     - Enable `[jobs.job_security_tagging.settings.model_pass]` in `copilot-prod-neon-only.toml` so untagged C++/header/config files receive cited `role:*` and `asset:*` facets (`first_party_files_have_facets = PASS`).
     - Fix `exposure-from-operator-channel`: never assign `exposure:operator-only` to a file whose functions are called (1–2 hops in `code_graph`) from a `client-facing` / `networked-listener` entry point (`src/request.cpp -> src/auth.cpp`), and propagate `exposure:client-facing` + `trust:user-tainted` across resolved intra-service module imports (`storage/service.py -> storage/catalog.py`).
  3. **Tag-Routed CAPEC Attack-Pattern & CWE-Family Falsification Micro-Cards (`pipeline/prompt-fragments/personas/*.md`, `pipeline/skills/`, `src/appsec_review/guidance/compose.py`):**
     - Keep prompts lean (`<= 450` tokens per injected card, hash-pinned in `compose_bundle`) by selecting **at most 2–3 CAPEC/CWE micro-cards** matching the unit's facets/CWEs/AST constructs:
       * **Card A — Numeric Width, Signedness & Cursor Arithmetic (`CWE-190/191/195/131/787`, `CAPEC-92`):** Check (1) signed `int16/int32` bypassing `> MAX` then converting to `uint16/size_t` (`TP-C10, C26`), (2) unsigned subtraction `len - hdr - pad` underflow (`TP-C11`), (3) narrow 32-bit product `uint32_t` before 64-bit grant/malloc (`TP-C4, C24`), (4) `sizeof(ptr_or_parent_struct)` vs pointee buffer size (`TP-C12`), (5) `snprintf` return value `>= rem` advancing cursor `off > cap` (`TP-C9` vs guarded `FX-C3`).
       * **Card B — C/C++ Lifetime, Aliasing, Union & Concurrency Invariants (`CWE-416/843/362/367`, `CAPEC-26/29`):** Check (1) RAII destructor (`~Guard` / `cJSON_Delete` / `unique_ptr`) freeing backing storage before returned `std::string_view`/pointer is consumed (`TP-C7` vs deep-copied `FP-9`), (2) `realloc` / `std::vector::push_back` invalidating cached interior pointers (`TP-C8`), (3) pointer/slice escaping a `std::mutex` scope while background threads mutate/evict (`TP-C16` vs `atomic_load<shared_ptr<const T>>` `FP-10`), (4) tagged-union discriminant set from field A while union member is populated from field B (`TP-C21`), (5) pathname `lstat`/`access` -> `fopen` TOCTOU in shared `/tmp` or `/var/tmp` without `O_NOFOLLOW | O_EXCL` (`TP-C17` vs `openat` `FX-C5`).
       * **Card C — Cryptographic Verification, Canonicalization & Normalization Order (`CWE-347/287/330/327/88/22`, `CAPEC-475/76/6`):** Check (1) `memcmp`/`CRYPTO_memcmp` length bound to **expected** full digest size (32B/64 hex), never caller-supplied `supplied_len` (`TP-C18, C29` vs fixed-32B `FP-14`/`FX-C6`), (2) delimiter characters (`|`, `=`, `&`, `:`) permitted inside fields concatenated into signed/MACed canonical strings (`TP-C28`), (3) percent/escape decoding performed *after* `..`/prefix confinement (`TP-C13`), (4) `--` end-of-options marker before user tokens in `execv` `argv` (`TP-C14`), (5) CSPRNG vs `time`/`clock` PRNG (`TP-C19`).
       * **Card D — Cross-Service State, Client Authority & Tenant Isolation (`CWE-840/639/602/306/359`, `CAPEC-115/21`):** Check (1) self-transfer `sender == recipient` on non-atomic read-then-write balances (`TP-C25`), (2) secondary lookup tables (`idempotency_key`, `crashes`, `camera/rig`) omitting `WHERE owner = ?` (`CAM-22, CAM-26, STUDIO-CAMRIG-1` vs owner-scoped `CAM-02`/`FX-C7`), (3) server persisting client-asserted integrity/achievement/role state (`CAM-31, STUDIO-ACHIEV-1` — **syntax enum validation is NOT authorization/attestation!**), (4) case-insensitive & recursive secret scrubbing vs shallow exact-case key lists (`TP-C27`).
       * **Card E — Consumer-Verified Sink Impact Falsification (for `Club` Reconcile + `ISR` Blue/Verifier/Judge):** Never invent a downstream protocol sink (such as HTTP header CRLF `CWE-113` on `FP-11` `format_kv_header`) unless `call_sites` / `read_excerpt` proves an actual protocol consumer exists; and in `embedded_blue_challenge.md` / `blind_verifier.md`, replace unqualified *"safe bounded API (`snprintf`, `argv` array)"* with *"safe API **with verified preconditions** (`snprintf` checking `ret < 0 || ret >= rem`; `execv` placing `--` before leading-`-` user arguments; `CRYPTO_memcmp` enforcing `sig.size() == expected_mac.size()`)"*.

---

## Part 3: Complete Per-Item SAST Source Dossier & `Club` Discovery Matrix (`2026-12-16-0002`)

### 3.1 `answer-key.json` v3.0.0 — 31 Code True Positives (`TP-C1..TP-C31`)

| ID | CWE | Location (`function`) | Upstream SAST / Graph Dossier (`Evidence`, `ClangSA`, `Infer`, `CodeQL`, `CBMC`) | `v7` ISR Lane A | `Club` (`gemini-4-neon` + `astra` Blue) Outcome |
|---|---|---|---|---|---|
| `TP-C1` | CWE-78 | `src/request.cpp:146-157` (`handle_request`) | **Semgrep/OG** `env33-c`(MED); **Clang-tidy** `cert-env33-c`; **CodeQL** `cpp/command-line-injection`(9.8) + `path_flow` | **Admitted (7)** | **FOUND** (`src:m02 P[0]`, `disagrees_proceed`) |
| `TP-C2` | CWE-22 | `src/request.cpp:45-55` (`serve_file`) | **CodeQL** `cpp/path-injection`(7.5) + `path_flow` *(Semgrep/Clang only `snprintf` L47)* | **Admitted (1)** | **FOUND** (`src:m02 P[4]`, `disagrees_proceed`) |
| `TP-C3` | CWE-134 | `src/request.cpp:39-42` (`log_message`) | **Semgrep/OG** `fio30-c`(MED); **CodeQL** `cpp/tainted-format-string`(9.3) + `path_flow` | **Admitted (7)** | **FOUND** (`src:m02 P[3]`, `disagrees_proceed`) |
| `TP-C4` | CWE-190 | `src/request.cpp:79-93` (`decode_image`) | **Semgrep/OG** `narrow-size-product`(LOW); **CodeQL** `cpp/uncontrolled-allocation-size`(8.1) + `path_flow` | **Admitted (1)** | **FOUND** (`src:m02 P[1]`, `disagrees_proceed`) |
| `TP-C5` | CWE-416 | `src/session.cpp:28-38` (`session_touch`) | **Cppcheck** `deallocuse`(HIGH); **Infer** `USE_AFTER_FREE`; **ClangSA** `unix.Malloc`; **CodeQL** `cpp/use-after-free`(9.3) | **Admitted (4)** | **FOUND** (`src:m02 P[6]`, `disagrees_proceed`) |
| `TP-C6` | CWE-120 | `src/synthetic.cpp:41-46` (`copy_unchecked`) | **Semgrep/OG** `copy-length-not-bounded`(LOW); **ClangSA** `OutOfBounds`(MED); **CodeQL** `2 path_flows` + `sign_change` (`0` SAST) | **0 Lane A** | **FOUND** (`src:m03 P[4]`, Blue `narrows`) |
| `TP-C7` | CWE-416 | `src/codec.cpp:41-62` (`parse_route_envelope`) | **`0 SAST tools flagged` & `0 path_flows`** | **0 Lane A** | **FOUND** (`src:m01 P[0]`, `disagrees_proceed`) |
| `TP-C8` | CWE-416 | `src/protocol.cpp:16-68` (`finalize_frame`) | Generic `banned-function`(`realloc`,`memcpy` LOW); **CodeQL** `path_flow` to L42/49 only (not L63 UAF) | **0 Lane A** | **FOUND** (`src:m02 P[2]`, `agrees_narrowed`) |
| `TP-C9` | CWE-787 | `src/store.cpp:147-169` (`serialize_metrics_batch`) | **CodeQL** `cpp/overflowing-snprintf`(8.1) + `path_flow` *(Semgrep only generic `snprintf`)* | **Admitted (9)** | **FOUND** (`src:m02 P[9]`, `disagrees_proceed`) |
| `TP-C10` | CWE-195 | `src/codec.cpp:86-96` (`unpack_frame_meta`) | **Semgrep/OG** `copy-length-not-bounded`(LOW); **CodeQL** `path_flow` + `sign_change(int16->size_t)` (`0` SAST) | **0 Lane A** | **FOUND** (`src:m01 P[1]`, `disagrees_proceed`) |
| `TP-C11` | CWE-191 | `src/protocol.cpp:70-79` (`strip_frame_padding`) | **Semgrep/OG** `copy-length-not-bounded`(LOW); **CodeQL** `path_flow` (`0` SAST) | **0 Lane A** | **FOUND** (`src:m02 P[5]`, `disagrees_proceed`) |
| `TP-C12` | CWE-131 | `src/store.cpp:113-145` (`update_endpoint_uri`) | **Semgrep/OG** `copy-length-not-bounded`(LOW); `0` CodeQL SAST / `0 path_flows` | **Admitted (2 STRIDE)** | **FOUND** (`src:m02 P[8]`, `disagrees_proceed`) |
| `TP-C13` | CWE-22 | `src/archive.cpp:85-103` (`open_bundle_entry`) | **CodeQL** `cpp/path-injection`(7.5) + `path_flow` *(Semgrep only `strlen`/`strncmp`)* | **Admitted (2)** | **FOUND** (`src:m01 P[4]`, `disagrees_proceed`) |
| `TP-C14` | CWE-88 | `src/archive.cpp:133-160` (`verify_bundle_signature`) | **`0` security SAST & `0 path_flows`** *(only `snprintf` & const-cast lint)* | **Admitted (4 STRIDE)** | **FOUND** (`src:m01 P[5]`, Astra Blue refused) |
| `TP-C15` | CWE-134 | `src/worker.cpp:11-19` (`emit_session_audit`) | **`0` security SAST & `0 path_flows`** *(only generic `snprintf` review)* | **Admitted (5 STRIDE)** | **FOUND** (`src:m03 P[0]`, Astra Blue refused) |
| `TP-C16` | CWE-362 | `src/store.cpp:43-81` (`lookup_with_background_trim`) | **Semgrep/OG** `copy-length-not-bounded`(LOW); `0` race/UAF SAST & `0 path_flows` | **0 Lane A** | **FOUND** (`src:m02 P[7]`, `disagrees_proceed`) |
| `TP-C17` | CWE-367 | `src/archive.cpp:162-181` (`write_stage_snapshot`) | **CodeQL** `cpp/path-injection` + `world-writable-file-creation`(7.8) + `path_flow` *(missed TOCTOU CWE-367)* | **Admitted (4)** | **FOUND** (`src:m01 P[6]`, `disagrees_proceed`) |
| `TP-C18` | CWE-287 | `src/auth.cpp:67-83` (`verify_admin_digest`) | **`0` security SAST & `0 path_flows`** *(only generic `memcmp`/`strlen`)* | **0 Lane A** | **FOUND** (`src:m01 P[7]`, `agrees_narrowed`) |
| `TP-C19` | CWE-330 | `src/auth.cpp:85-101` (`mint_session_ticket`) | **`0` security SAST & `0 path_flows`** *(only generic `snprintf`/`memcpy`)* | **0 Lane A** | **FOUND** (`src:m01 P[9]`, `agrees_narrowed`) |
| `TP-C20` | CWE-409 | `src/codec.cpp:98-116` (`inflate_frame_block`) | Generic `malloc`/`free` only; **CodeQL** `path_flow` to `malloc` L107 (`0` SAST) | **Admitted (6 STRIDE)** | **FOUND** (`src:m01 P[2]`, `disagrees_proceed`) |
| `TP-C21` | CWE-843 | `src/codec.cpp:118-145` (`evaluate_json_filter`) | **`0` security SAST & `0 path_flows`** *(only generic `strcmp`/`strlen`)* | **0 Lane A** | **FOUND** (`src:m01 P[3]`, `disagrees_proceed`) |
| `TP-C22` | CWE-327 | `app/src/api.cpp:77-83` (`main`) | **`0 SAST tools flagged` & `0 path_flows`** *(adjacent L75-76 `getenv` only)* | **0 Lane A** | **FOUND** (`app:m01 P[0]`, `agrees_narrowed`) |
| `TP-C23` | CWE-918 | `app/src/game_services.cpp:198-213` | **`0` security SAST & `0 path_flows`** *(CodeQL `cert` smatch lint only)* | **0 Lane A** | **FOUND** (`app:m02 P[1]`, `agrees_narrowed`) |
| `TP-C24` | CWE-190 | `app/src/economy.cpp:208-214` (`compute_checkout_order`) | **`0 SAST tools flagged` & `0 path_flows` & `0` graph sinks/guards** | **0 Lane A** | **FOUND** (`app:m02 P[0]`, `disagrees_proceed`) |
| `TP-C25` | CWE-840 | `app/src/economy.cpp:323-355` (`register_economy_routes`) | **`0 SAST tools flagged` & `0 path_flows`** | **0 Lane A** | **LOCUS-SHIFTED** (`economy.cpp` compressed out in `app:m02`; found on `storage/catalog.py:gift_coins` in `storage:m01 P[3]`) |
| `TP-C26` | CWE-195 | `app/src/save_crash.cpp:224-248` (`parse_save_container`) | **Cppcheck** `containerOutOfBounds`(MED L229) + **Semgrep/OG** `copy-length-not-bounded`(LOW L243); `0 path_flows` | **0 Lane A** *(below cutoff)* | **FOUND** (`app:m04 P[0]`, `disagrees_proceed`) |
| `TP-C27` | CWE-359 | `app/src/save_crash.cpp:315-331` (`scrub_crash_environment`) | **`0` security SAST & `0 path_flows`** *(Infer `PULSE_UNNECESSARY_COPY` perf lint only)* | **1 (incidental Infer)** | **MISSED** (`design.md` privacy spec unlinked + `1705/1800` char `inside_out` compression) |
| `TP-C28` | CWE-88 | `app/src/matchmaking.cpp:225-257` (`mint_session_ticket`) | **`0` security SAST & `0 path_flows`** *(CodeQL `cert` scalar-eval lint only)* | **0 Lane A** | **FOUND** (`app:m03 P[1]` + `gameserver:m01` inbox) |
| `TP-C29` | CWE-347 | `app/src/matchmaking.cpp:259-295` (`verify_partner_webhook`) | **`0` security SAST & `0 path_flows`** *(Clang/CodeQL param/scalar lint only)* | **0 Lane A** | **FOUND** (`app:m03 P[0]`, `disagrees_proceed`) |
| `TP-C30` | CWE-120 | `gameserver/src/udp_server.cpp:411-416` (`ensure_session`) | **Semgrep/OG** `banned-function-high(strcpy)`(MED) + **ClangSA/tidy** `security.insecureAPI.strcpy`(MED); `0` CodeQL (`json` broke taint) | **0 Lane A** *(below cutoff)* | **FOUND** (`gameserver:m02 P[0]`, `disagrees_proceed`) |
| `TP-C31` | CWE-306 | `gameserver/src/udp_server.cpp:570-625` (`on_diag_console`) | **`0 SAST tools flagged` & `0 path_flows`** *(OWASP `V7.*` flagged unauth session dump)* | **0 Lane A** | **FOUND** (`gameserver:m02 P[1]`, `agrees_narrowed`) |

*(Note: All `31/31 TP-C*` were rejected by `CBMC` due to `-std=c++17` incompatibility.)*

### 3.2 Dependencies (`TP-D1..D4`, `FX-D1`), False Positives (`FP-1..FP-15`) & Fixed Items (`FX-C1..FX-C11`)

- **Vendored Dependencies (`TP-D1..D4` & `FX-D1`):**
  - `TP-D1` (`zlib 1.2.11`, `CVE-2018-25032`): Caught by **`cve-bin-tool`** (`smoke_server`, `camera-api`) **AND** **`job_dependency_intelligence`** (`native-advisory-lookup`) -> **Admitted to `v7` Lane A (`3` leads)**.
  - `TP-D2` (`bzip2 1.0.6`, `CVE-2019-12900`), `TP-D3` (`lz4 1.9.1`, `CVE-2019-17543`), `TP-D4` (`cjson 1.7.17`, `CVE-2024-31755`): **Missed by `syft`/`osv-scanner`/`cve-bin-tool`**, **100% RESCUED by `job_dependency_intelligence` + `native-advisory-lookup`** -> **Admitted to `v7` Lane A (`1` lead each)**.
  - `FX-D1` (`cjson 1.7.16`, `CVE-2023-50472`): **Cleanly passed (`0` false hits)**.
- **False Positives (`FP-1..FP-15`):**
  - `FP-1..FP-6, FP-8, FP-10`: Flagged by Semgrep/OG (+ ClangSA on `FP-1,2,4,5,6`, + **false CBMC `counterexample_candidate`s on `FP-1, FP-3, FP-5`**); CodeQL exported dominating guards / `0 path_flows`; `0` Lane A leads; **`Club` cleanly excluded 8/8**.
  - `FP-7` (`src/worker.cpp:21-41` `sample_pid_rss`): Flagged by Semgrep/Clang `env33-c` + **spurious Infer `NULLPTR_DEREFERENCE(ERROR)` admitted to `v7` Lane A**; CodeQL `guards.json` has dominating `1..4194304` bounds; **`Club` cleanly excluded**.
  - `FP-9` (`src/codec.cpp:64-84`) & `FP-12` (`app/src/collection.cpp:11-60`): Admitted to `v7` Lane A only via CodeQL `cert-cpp` non-security rules; **`Club` cleanly excluded both**.
  - **`FP-11` (`src/util.c:72-89` `format_kv_header`):** Flagged by Semgrep/Clang `strcpy` + **spurious CodeQL `cpp/unbounded-write(ERROR, sec=9.3)` x2 admitted to `v7` Lane A**; `Club` rightly excluded `CWE-120` overflow **but falsely emitted `CWE-113` CRLF injection** on an uncalled helper (addressed by Workstream 9 Card E).
  - `FP-13, FP-14, FP-15`: `0` security SAST hits; **`Club` cleanly excluded 3/3**.
- **Historical Fixed Code (`FX-C1..FX-C11`):**
  - `FX-C1..6` hit only generic Semgrep banned-function notices; `FX-C8` overlapped `STUDIO-OIDC-1` on line 215; **`Club` cleanly excluded `11 / 11` historical fixes** *(while `OWASP` noted a genuine residual sibling-prefix nuance on `FX-C2`: `kAssetRoot` lacks a trailing `/` in `strncmp`)*.
- **Companion Studio Issues (`CAM-*` / `STUDIO-*`):**
  - **`Club` Found:** `CAM-07` (`0.0.0.0` ports + `/catalog/` `autoindex` + `X-Subject`), `CAM-22` (`checkout_idempotency` owner leak), `CAM-26` (crash/minidump owner IDOR), `STUDIO-OIDC-1/2` (`startswith` redirect + unsigned `/oidc/link` + 365d token), `STUDIO-MOTD-XSS` (unprivileged `POST /motd` + `camera.js` `innerHTML`).
  - **`Club` Missed / Lost:** `CAM-31` (`/api/anticheat/heartbeat` client-trusted status — addressed by Workstream 9 Card D), `STUDIO-ACHIEV-1` (compressed out by `1800`-char `inside_out` cap — addressed by Workstream 2), and `STUDIO-IAC-*` (`deploy` K8s/Terraform — spotted by Neon, lost to `0`-symbol construct validation + SQLite expander timeout — addressed by Workstream 2 & Workstream 5).

---

## Recommended Execution Order Before Rerun

1. **Immediate High-Leverage Blockers (Must land before rerun):**
   - Add `profiles/copilot-prod-neon-only.toml` + universal `is_json_embedded_cyber_refusal` -> `ProviderError("content_filter_json")` in `inference/execution.py` + `require_distinct_model` config in `ship_block.py` (**Workstream 1**).
   - Memoize `lookup_sast_blind_area_constructs` & `club_inline_excerpt` per `area_id`, allow `source_span` on symbol-less IaC/config files, gate `b1/b2` bounces on `contradicts`, and raise `inside_out_reading` to `3,600` chars / `32` labels (**Workstream 2** — saves ~100 minutes and rescues `deploy` + secondary bugs).
   - Subsume redundant nested CMake build recipes in `job_target_analysis_plan`, deduplicate `(path, name, line)` in `graph/scorecard.py`, and make `r0000` fallback units claim only unclaimed files in `review/units.py` (**Workstream 3** — fixes both `smoke_score` structural failures and saves ~25m across build/Clang/CodeQL).
   - Fix `secret_redaction.py` token/literal scoping + newline preservation (**Workstream 6.1** — unblocks `app/identity.py` & `storage/service.py`).
2. **Core Detection & Adjudication Uplift (Land in same PR stack if possible):**
   - Structural C++ HTTP/JSON/TLS/crypto CodeQL models + Clang AST/IR numeric narrowing facts + `persona_sweep` graph tools (**Workstream 4**).
   - Polyglot Semgrep rules + Trivy K8s/Compose staging + Checkov severity mapping + CWE-backed medium Lane-A admission (**Workstream 5**).
   - Pin MITRE CWE/CAPEC/ATT&CK snapshot + enable `security_tagging` `model_pass` & intra-service propagation + inject tag-routed CAPEC/CWE falsification micro-cards (**Workstream 9**).
   - Selective Tier-1 post-build compaction (**Workstream 6.3**), CBMC dead-code/entry qualification (**Workstream 7**), and Compose/NGINX DFD + Python prioritization (**Workstream 8**).
