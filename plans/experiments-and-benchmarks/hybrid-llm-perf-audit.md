Agent is idle (waiting for messages). agent_id: 17442390-e8c1-4477-b76c-8ae8bc65c646, agent_type: general-purpose, status: idle, description: Audit LLM bottlenecks in hybrid run, elapsed: 1404s, total_turns: 1

[Turn 0]
# Read-Only LLM Performance & Bottleneck Audit — Run `2026-12-14-0002` (`copilot-prod-hybrid`)

**Audit Snapshot**: `2026-12-14T21:52:42Z` (`16:52:42 EST`) on `wsl-ubuntu` (`/home/wsollers/projects/appsec-review` @ `9dcb9187d`). Zero files or containers were modified.

---

## 1. Run & Critical-Path Timeline + Live Host/Container State

### Run Status (`./scripts/review-status.sh` & `runs/2026-12-14-0002/data/configuration/`)
* **Active Run**: `2026-12-14-0002` (Dagster `cc987ab0-e956-409b-b777-cbb692d3da21`, graph `wave1_review`) — **no newer run exists**.
* **Configuration**: `profile = "copilot-prod-hybrid"`, `compiler_target = "clang"`, `overlay = null`, `target_root = "/opt/app/targets/appsec-review-smoke-cpp"` (`target_sha = 316c4c7c...`), `[review_policy.resources] cpu = 8, memory_mb = 10240`, Dagster `multiprocess` executor (`max_concurrent = 8`).
* **Progress at `21:52:42Z`**: **208.0 min (`3.47h`) elapsed** since `18:24:43Z` (`13:24:30 EST`). **32 / 47 jobs started, 31 finished** (`9 SUCCEEDED`, `22 COMPLETED_WITH_GAPS`), **1 active** (`job_owasp_control_assessment`, running `56.1m` in `owasp_control_assessment__validation__cell_01..04`).
* **Major Downstream LLM Jobs Still Unstarted (0% complete)**: `job_owasp_control_assessment` (`verification.independent_review`), `job_independent_review_club`, `job_inference_security_review`, `job_poc_generation`, `job_remediation_planning`, `job_remediation_validation`. (For downstream scale reference on the identical `target_sha`, prior run `2026-12-13-0002` spent `31.6m` in `job_independent_review_club`, `1,555.5m` across attempts in `job_inference_security_review` over ~8,000 LLM calls, `14.7m` in `job_poc_generation`, `42.6m` in `job_remediation_planning`, and `20.6m` in `job_remediation_validation`.)

### Critical-Path Wall-Clock Breakdown (`18:24:43Z` → `21:52:42Z` = `208.0m`)

| Phase / Critical-Path Segment | UTC Window | Wall Time | LLM Model-Sum | Notes |
|---|---|---:|---:|---|
| Gate & Intake (`model_connectivity` → `target_catalog`) | `18:24:43–18:31:26` | `6.7m` | `0.0m` | `verify_models` catalog check took `1.8s`; rest is Dagster op spawn |
| Pre-Plan (`ci_configuration`, `source_history_analysis`) | `18:31:39–18:40:18` | `8.7m` | `0.0m` | `source_history_analysis` (`8.0m`) gated `target_analysis_plan` |
| **`job_target_analysis_plan`** (LLM: `gpt-6.3-astra`) | `18:40:34–18:42:38` | **`2.1m`** | **`0.34m`** | 1 LLM call (`20.4s`); `103.7s` (83.6%) = 9 sequential Dagster op spawns |
| Build (`job_project_build` → `job_language_build`) | `18:42:51–18:55:42` | `12.9m` | `0.0m` | `native.probe` (`3.9m`), zero build-repair LLM calls needed |
| Parallel Binary/AST/Coverage Wave (`debug_symbol_indexing` tail) | `18:55:56–19:38:59` | `43.1m` | `5.43m` | Critical path: `debug_symbol_indexing` (`41.1m`) & `artifact_security` (`38.1m`); **off-critical-path LLM jobs ran here**: `dependency_intelligence` (`7.5m`, 28 calls = `4.07m`) & `post_build_security_assessment` (`4.3m`, 3 calls = `1.36m`) |
| Static Graph Wave (`codeql` → `cbmc` → `code_graph` → `security_tagging`) | `19:39:40–20:55:58` | `76.3m` | `0.0m` | `job_codeql_analysis` (`56.5m`) + sequential `code_graph` (`5.1m`) + `security_tagging` (`7.3m`) |
| **`job_owasp_control_assessment`** (LLM: `gemini-4-carbon`, **ACTIVE**) | `20:56:38–ACTIVE` | **`56.1m+`** | **`211.4m+`** | `3.9m` prep/load, **`52.1m+` stuck in `validation.cell_01..04` timeout/retry loop** |

### Live Host & Container State
* **Active Dagster LLM Subprocesses**: Inside `appsec-review-dagster-wsl-code-location-1`, **4** `multiprocessing.spawn` step workers (`PIDs 70200, 70201, 70220, 70221`, one per `owasp_control_assessment__validation__cell_01..04`) each own **exactly 1** `/opt/copilot-runtime/.../copilot-runtime --headless --stdio` process (**4 concurrent Dagster LLM calls in flight**).
* **Container Memory & CPU**: `code-location-1` is at **`6.985 GiB / 8 GiB (87.31%)`** (`6.63%` CPU, `201` PIDs) — cgroup breakdown shows `2.13 GiB` anon RSS (`~292 MiB` × 4 step workers + `~162 MiB` × 4 `copilot-runtime` + `code-server`/`grpc`) and `4.93 GiB` reclaimable page cache (`11.1 GB` block reads). `webserver-1` (`50%` CPU) and `daemon-1` (`51%` CPU) are polling normally. Host has `26 GiB` available RAM and **`0%` disk I/O wait**.
* **External Host Contention**:
  1. `PID 7808` (`poc_fix_bench.py --exp-id pf-e1-carbon-hybrid --profile copilot-prod-hybrid --workers 4`, `74%` CPU, `492 MiB` RSS) is simultaneously driving **4 additional `copilot-runtime` processes** on the host against the same Copilot subscription.
  2. `PID 55352` (`.venv/bin/python -` from Dec 13) is an orphaned stdin process pegging **1 full CPU core (`98%`) for `34+ hours`**.

---

## 2. Quantitative Telemetry (`2026-12-14-0002` at `21:52:42Z`)

**Reconciliation**: `pipeline.jsonl` has **`53`** `MODEL_CALL_STARTED` and **`49`** `MODEL_CALL_COMPLETED`, matching **`49`** receipts in `data/inference-executions/` (`0` missing receipts, **`4` in-flight**).

### Table 2A — Per-`(job_id, role/task, model)` Call, Latency & Token Distributions

| `job_id` | `role / task (stage)` | `model` | Calls (`ok` / `inf` / `ret` / `fail` / `to`) | Latency `min / p50 / p90 / p99 / max` (s) | Model Sum (h) vs Wall (m) → **Eff. Conc.** | `input_tokens` `p50 / p90 / max` | `output_tokens` `p50 / p90 / max` | Eff. Out `tok/s` |
|---|---|---|---|---|---|---|---|---|
| `job_target_analysis_plan` | `analysis_planner` (`resolve_ambiguity`) | `gpt-6.3-astra` | `1` (`1/0/0/0/0`) | `20.4 / 20.4 / 20.4 / 20.4 / 20.4` | `0.006h` vs `2.07m` (`0.33m` span) → **`0.16x`** (`1.00x` span) | `38,370 / 38,370 / 38,370` | `1,383 / 1,383 / 1,383` | `67.9` |
| `job_dependency_intelligence` | `native_sbom_investigator` (`curate_components`) | `gpt-6.3-astra` | `4` (`4/0/0/0/0`) | `15.3 / 17.6 / 22.1 / 22.1 / 22.1` | `0.020h` vs `1.20m` unit → **`1.01x`** | `7,383 / 7,536 / 7,536` | `1,062 / 1,425 / 1,425` | `64.3` |
| `job_dependency_intelligence` | `native_sbom_investigator` (`investigate_components`) | `gpt-6.3-astra` | `8` (`8/0/0/0/0`) | `4.5 / 6.4 / 10.1 / 10.1 / 10.1` | `0.015h` vs `0.92m` unit → **`0.98x`** | `6,200 / 42,169 / 42,169` | `167 / 561 / 561` | `32.9` |
| `job_dependency_intelligence` | `native_dependency_resolver` (`infer_repositories`) | `gpt-6.3-astra` | `16` (`16/0/0/0/0`) | `5.7 / 7.3 / 9.0 / 9.2 / 9.2` | `0.033h` vs `1.95m` unit → **`1.00x`** | `7,369 / 10,101 / 11,606` | `317 / 449 / 519` | `47.6` |
| *(Job Subtotal)* | *`job_dependency_intelligence` (all 28 calls)* | *`gpt-6.3-astra`* | *`28` (`28/0/0/0/0`)* | *`4.5 / 7.4 / 18.0 / 22.1 / 22.1`* | *`0.068h` vs `7.48m` job (`4.91m` span) → **`0.54x`** (`0.83x`)* | *`7,383 / 22,465 / 42,169`* | *`317 / 1,062 / 1,425`* | *`49.3`* |
| `job_post_build_security_assessment` | `build_security_assessor` (`inference.native_units`) | `gpt-6.3-astra` | `3` (`3/0/0/0/0`) | `26.0 / 27.2 / 28.3 / 28.3 / 28.3` | `0.023h` vs `4.27m` job (`1.35m` unit) → **`0.32x`** (`1.01x` unit) | `39,442 / 87,523 / 87,523` | `1,983 / 2,242 / 2,242` | `74.5` |
| `job_owasp_control_assessment` | `control_assessor` / `stage:consider` | `gemini-4-carbon` | `6` (`5/1/0/0/0`) | `48.8 / 99.6 / 137.2 / 137.2 / 137.2` | *(shares 4 cell workers)* | `8,371 / 8,602 / 8,602` | `2,399 / 3,851 / 3,851` | `28.0` |
| `job_owasp_control_assessment` | `control_assessor` / `stage:elaborate` | `gemini-4-carbon` | `8` (`3/1/3/1/3`) | `308.9 / 580.3 / 1200.1 / 1200.1 / 1200.1` | *(shares 4 cell workers)* | `157,446 / 350,753 / 350,753` | `23,226 / 37,054 / 37,054` | `61.8` |
| `job_owasp_control_assessment` | `control_assessor` / `stage:assess` | `gemini-4-carbon` | `5` (`1/1/2/1/2`) | `432.2 / 1177.2 / 1200.1 / 1200.1 / 1200.1` | *(shares 4 cell workers)* | `179,288 / 412,228 / 412,228` | `28,019 / 76,458 / 76,458` | `64.9` |
| `job_owasp_control_assessment` | `control_assessor` / `stage:conclude` | `gemini-4-carbon` | `2` (`0/1/1/0/1`) | `1200.1 / 1200.1 / 1200.1 / 1200.1 / 1200.1` | *(shares 4 cell workers)* | `n/a` *(timed out)* | `n/a` *(timed out)* | `n/a` |
| *(Job Subtotal)* | *`job_owasp_control_assessment` (21 started)* | *`gemini-4-carbon`* | *`21` (`9/4/6/2/6`)* | *`48.8 / 432.2 / 1200.1 / 1200.1 / 1200.1`* | *`3.523h` (`3.036h` comp + `0.487h` inf) vs `56.05m` job → **`3.77x`** (`4.06x` span)* | *`152,883 / 350,753 / 412,228`* | *`3,851 / 37,054 / 76,458`* | *`59.0`* |

*(Model totals: **`gpt-6.3-astra`**: `32/32` succeeded, `p50=7.6s`, `max=28.3s`, `0.096` model-hours, `467,790` in / `19,511` out tokens, `56.3 tok/s`, `cache_read=0`, `cache_write=377,326`. **`gemini-4-carbon`**: `17` completed (`9` ok, `2` failed, `6` timed out at `1,200.1s`) + `4` in-flight (`3` of which are timeout retries!), `p50=432.2s`, `p90=1,200.1s`, `3.523` model-hours burned in `56.1m` with **zero completed batches yet**!)*

### Diagnostic Failure, Continuation & Retrieval Counters (`2026-12-14-0002`)
* **`gemini-4-carbon` calls hitting `>= 32,768` output tokens / multi-call continuation**: **`2` confirmed completed receipts + `6` `1,200.1s` `ModelTimeout`s** (8 of 12 non-`consider` calls = **66.7% failure/timeout rate!**):
  1. Call `[42]` (`cell_01`, `stage:assess`, `part0`): `output_tokens = 76,458` (`>= 32,768` × 2 continuations), `input_tokens = 412,228` (`cache_read = 194,452`), `1,177.2s` (`19.6m`) → **discarded by false-positive `ModelTokenCapExceeded` (`execution.py:371`)** because `copilot_sdk.py:536` summed `input_tokens` across Copilot CLI's 3 internal API calls (`~200K` + continuations) and compared the sum (`412,228`) against single-turn `max_input_tokens = 200,000`!
  2. Call `[50]` (`cell_02`, `stage:elaborate`, `retry=2` after two `1,200.1s` timeouts `[39]` & `[45]`): `output_tokens = 37,054`, `input_tokens = 350,753` (`cache_read = 158,175`), `580.3s` → **failed with `ModelOutputError`**, permanently failing `part0` after **`49.7m` (`2,980.5s`) of wasted compute**.
  3. Calls `[39], [41], [44], [45], [46], [48]`: all hit `ModelTimeout` at **`1,200.1s`** on `153K–180K`-token `elaborate`/`assess`/`conclude` turns (`usage = null` on timeout).
* **`> 200,000` `input_tokens` / `long_context` routing**: `copilot-prod-hybrid.toml` caps Carbon `max_input_tokens <= 200000`, so `_context_tier_for_request` (`copilot_sdk.py:182`) **never** requested `long_context`. Both `>200K` receipts (`412,228` and `350,753`) are multi-call continuation sums inside `session.send_and_wait()`.
* **HTTP 429 / HTTP 422 / `served_model_mismatch`**: **`0` HTTP 429**, **`0` HTTP 422 cyber-filter refusals**, **`0` `served_model_mismatch`** in `2026-12-14-0002`.
* **Multi-turn retrieval**: `27` `OWASP_RETRIEVAL_COMPLETED` queries across 3 `elaborate` turns (`12`, `6`, `9` reads; `0` denials; `940ms` total) and `86` `RETRIEVAL_QUERY` events (`179ms` total) so far.

---

## 3. Bottleneck Root-Cause Classification

### A. Concurrency, Serialization & Straggler-Barrier Bottlenecks
1. **100% Serial LLM Loops (`workers=1`) in 5 Jobs**:
   * `job_dependency_intelligence` (`job.py:559`, `native_inference_runtime.py`): all `28` calls across `curate_components` (`4`), `investigate_components` (`8`), and `infer_repositories` (`16`) ran in single-threaded `for` loops (`1.00x` concurrency, `244.4s` serial).
   * `job_post_build_security_assessment` (`job.py:100`, `PROJECT_TASKS = ("native_units",)`): all `3` `build-unit-*` LLM calls ran sequentially inside one task (`81.5s` serial, `1.01x` concurrency).
   * `job_owasp_control_assessment` `verification.independent_review` (`job.py:631–654`): `verify_results(batches, reviewer=review)` runs **single-threaded (`workers=1`)** across all batches, even though Dagster allocates `owasp_verification = 2`!
   * `job_poc_generation` (`appsec-review.toml:3818` `workers = 1`, `job.py:124`) and `job_remediation_planning` (`job.py:112` `for index, finding in enumerate(...)`) & `job_remediation_validation` (`job.py:120`): all 3 post-review Carbon/Astra jobs execute candidates **strictly sequentially (`workers=1`)** (`77.9m` combined wall time on `smoke-cpp` in `2026-12-13-0002`).
2. **Coarse Semaphore & GIL Contention in Club / Inference Review**:
   * In `job_independent_review_club` (`manager.py:1487, 1791`, `appsec-review.toml:3140`), `max_concurrent_inflight_calls = 4` caps 4 teams × 2 parallel directional reviewers (`8` cells) at `4`, AND `with self._inflight_semaphore:` wraps the **entire `_execute_assignment` function** (SQLite metadata lookups, excerpt building, multi-turn retries) rather than `self._infer()`.
   * In `job_inference_security_review` (`teams.py:1503–1551`), per-package barriers (`Red` → `Blue + Verifier` → `Judge`) plus `adjudication_judge.when = "all"` (`appsec-review.toml:3442`, convening a `gemini-4-carbon` judge even when Blue agrees with Red — `1,090` judge calls on `smoke-cpp`!) plus GIL contention across 2 lane processes (`pools.inference_teams = 2`) capped actual LLM concurrency to **`2.00x`** across `8,000+` calls in `2026-12-13-0002` despite `review_teams = 7`.
   * **Policy Misconfiguration Trap**: `copilot-prod-hybrid.toml:79,134,148` assigns `gemini-4-carbon` to BOTH Red (`default`) and `independent_verifier` (`strong`) while `require_distinct_model_for_ship_blocking = true` (`config/inference_review.py:555`), downgrading every ship-blocking finding to `ship_blocking_pending_distinct_verification`!

### B. Output/Thinking Token, Prompt Bloat & Staged Multi-Turn Bottlenecks (**#1 Live Blocker**)
1. **82.3% OWASP Prompt Bloat + Token Estimator Under-Count (`owasp_workbench/batching.py:39–114`)**:
   * In `batch-2bef2386aeb864f76fa0` `row 0`, the assembled view is **`319,398 bytes`**: actual `evidence` is only `18,531 B` (`5.8%`) and `packages` is `32,871 B` (`10.3%`), while **`components` is `262,977 B` (`82.3%`)** — dominated by `routing_context` (`211,384 B`, 83 tag/context records), `limitations` (`27,472 B`, 181 strings), and `graph_context` (`23,085 B`).
   * `estimate_tokens()` (`batching.py:39`, `2.8 B/tok × 1.15`) estimates `319 KB` at `137,371` tokens (`< 200,000`), so **`TRIM_TIERS` (`graph_context`, `routing_context`, `limitations`) never fires**! Actual tokenization is ~`2.0 B/tok` (`157K–179K` input tokens).
2. **`review_flow = "staged"` × `reasoning = "high"` × `retries = 2` on `gemini-4-carbon` (`assessment.py:349, 495`)**:
   * `staged` forces **4 sequential LLM calls per part** (`consider`, `elaborate`, `assess`, `conclude`). `assessment.py:349` sends the full `319 KB` view + growing `54–86 KB` transcript on **all 3 of `elaborate`, `assess`, and `conclude`** (even though `assess` and `conclude` forbid `retrieve`!).
   * With `reasoning = "high"` and `max_output_tokens = 128000` (`copilot-prod-hybrid.toml:46`), `gemini-4-carbon` generates `17K–28K+` tokens per stage at `~60 tok/s` (`309s–432s` when lucky) and frequently crosses Copilot CLI's **`32,768`-token per-response cap**, triggering 2–3 internal CLI continuation calls (`580s–1,200s+`) that either **time out at `1,200s`** (retried **3×** = **`60m` per stuck stage!**), **break JSON across continuation (`ModelOutputError`)**, or **trip `ModelTokenCapExceeded` (`execution.py:371`)** on summed input tokens!

### C. Non-LLM CPU / SQLite / Dagster Op-Spawn Overhead
1. **SQLite Full-Shard & JSON Scans Inside `job_inference_security_review` (`55.7 thread-hours` on `smoke-cpp`)**:
   * `guidance/cards.py:338` (`review_admission`) runs `core.resolve_identities(seeds[:64], indexes=capability.indexes)` across **all 17 indexes** on **every single cell launch** (`3,176` calls = `15,939s`, up to `11.5s/call`), opening/stat-checking up to `170` shards instead of routing each `asr:<kind>:` seed to its authoritative index (`evidence.py:72`).
   * Unscoped `core.find(identity=..., limit=1)` without `indexes=...` in `stages.py:121`, `teams.py:1098`, and `club/manager.py:1730,1744`, plus `identity_resolution` (`11,403` calls = `29,699s`) and unindexed `json_extract(e.payload_json, ...)` scans in `query_cfg_function` (`retrieval/core.py:557`, `3.1–3.7s/query`), consumed **`200,473s` (`55.7h`)** of GIL-holding SQLite time inside `job_inference_security_review` on this exact target.
2. **Dagster Multiprocess Op-Spawn + `sitecustomize` Verification Overhead (`~12–14s` per Unit Op)**:
   * Every `Unit` in `UnitExecutor` is mapped to a separate Dagster `multiprocess` op (`orchestration/dagster/adapter.py:216`). In `job_target_analysis_plan`, `103.7s` of `124.1s` (`83.6%`) was 9 sequential subprocess spawns; in `job_owasp_control_assessment`, `characterization.load_inputs` took `106s` + `~80s` op-spawn gaps before `cell_01..04` started; in `job_post_build_security_assessment`, `176.0s` of `256.2s` (`68.7%`) was non-LLM steps + op spawns.

### D. Upstream Provider / `copilot-sdk` Transport Bottlenecks
1. **0% Client Reuse (`reused = False` on `49 / 49` Completed Calls!)**:
   * `_copilot_worker.py:466–470`: `_run()` defaults to `one_shot=True` whenever `worker_scope()` is not active on the current thread, spawning and killing a fresh `copilot-runtime` process (`client.start()` + `get_auth_status()` + `list_models()`, `277ms–3,107ms` cold start, `40.0s` cumulative across 49 calls) on **every single turn** in `job_owasp_control_assessment`, `job_dependency_intelligence`, `job_post_build_security_assessment`, and `job_target_analysis_plan`. Even inside `@worker_scope()` (`review/cells.py:232`), scope is per-cell rather than per-thread-pool-worker, and `_CATALOG_TTL_SECONDS = 300` (`_copilot_worker.py:19, 396`) forcibly tears down and restarts the client every 5 minutes!
2. **Zero Prompt Cache Reuse Across Turns (`0%` on Astra, `<2%` on Carbon)**:
   * `copilot_sdk.py:466–483` creates a brand-new `session` (`client.create_session(..., working_directory=working, config_directory=working)`) for **every turn** of a multi-turn cell/batch instead of reusing the SDK session or stable prefix; `gpt-6.3-astra` logged `cache_write = 377,326` and **`cache_read = 0`** across all 32 calls, and `gemini-4-carbon` re-prefilled `153K–180K` uncached tokens per turn (`cache_read = 2.5K–3.5K`, `<2%`).

---

## 4. Prioritized, Evidence-Backed Action Plan

| Rank | Target File(s) & Lines | Concrete Change | Est. Wall-Clock Saved / Run |
|---:|---|---|---:|
| **P0** | `src/appsec_review/inference/copilot_sdk.py:479–480, 536–540` & `src/appsec_review/inference/execution.py:371–379` | **(1)** Cap `ModelLimitsOverride.max_output_tokens` for `copilot-sdk` at **`32768`** (or `min(request.max_output_tokens, 32768)`) in `copilot-prod-hybrid.toml` (`L46, 84, 106, 128, 139, 167, 177, 206`) so `copilot-runtime` never enters 2–3× internal continuation loops (`600–1,200s+`) or corrupts JSON across continuation seams (`[50]`). **(2)** In `copilot_sdk.py:536` / `execution.py:371`, check `max(row["input_tokens"])` (per-turn peak prompt tokens) against `request.max_input_tokens` rather than the multi-event sum (`[42]`), while retaining the sum for billing telemetry. | **`60–180+ min`** (eliminates `20m × 3` timeout loops & false `ModelTokenCapExceeded` drops) |
| **P1** | `src/appsec_review/owasp_workbench/batching.py:39–48, 76–114`, `assessment.py:349, 494`, `profiles/copilot-prod-hybrid.toml:39–60` | **(1)** Omit `routing_context`, `graph_context`, `limitations`, and `retrieval_manifest` (`267 KB` = `83.7%` of prompt!) from `Stage.ASSESS` and `Stage.CONCLUDE` views (and cap `routing_context` to classifying records by default in `assemble()`), shrinking OWASP prompts from `~165K` tokens to **`~15K` tokens (`10×` smaller)**. **(2)** Fix `estimate_tokens()` (`batching.py:39`) from `2.8` to `2.0 bytes/token` for JSON-heavy views. **(3)** Set OWASP `review_flow = "direct"` (or `reasoning = "medium"` on `consider`/`conclude`), `retry_on_timeout = False` (or `retries = 1`, `timeout_seconds = 480`), and parallelize `verification.independent_review` (`job_owasp_control_assessment/job.py:631`) with `ThreadPoolExecutor(max_workers=4)`. | **`55–90 min`** in `job_owasp_control_assessment` alone |
| **P2** | `src/appsec_review/guidance/cards.py:335–342` & `src/appsec_review/retrieval/core.py:557, 1399` & `stages.py:121`, `teams.py:1098` | **(1)** Memoize `seed_receipts` by `eid` on `ReviewContext` (shared across all cells of a run/manifest) and route `resolve_identities` by `asr:<kind>:` → `_AUTHORITATIVE_INDEX` instead of scanning all 17 indexes (`170` shards) on every cell start (`15,939s` → `<10s`). **(2)** Add SQLite expression indexes on `entities(kind, json_extract(payload_json, '$.cfg.schema'))` in `job_tree_sitter_ast` shard creation and scope `core.find()` calls with explicit `indexes=...` (`152,767s` + `29,699s` SQLite GIL lockup eliminated, unlocking true `7×` team concurrency in `job_inference_security_review`). | **`180–400+ min`** on `job_inference_security_review` |
| **P3** | `profiles/copilot-prod-hybrid.toml:79–153` & `appsec-review.toml:283–294, 3442` | **(1)** Set `adjudication_judge.when = "disagreement"` (instead of `"all"`, cutting `~60–75%` of `1,090` slow `gemini-4-carbon` judge calls when Blue agrees with Red) and `reasoning = "medium"` on structured/non-discovery Carbon roles (`planner`, `verifier` or `conclude`). **(2)** Fix R6 `ship_blocking` distinctness (`config/inference_review.py:555`) by routing either Red (`lead_red_*`) or `independent_verifier` to a distinct model (`gpt-6.3-astra` or `claude-opus-5.5`) so confirmed findings are not demoted to `ship_blocking_pending_distinct_verification`. **(3)** Raise Dagster `pools.inference_teams` from `2` to `4` (or shard lanes) so Python's GIL is not shared by 21 threads in 2 processes. | **`90–240 min`** + restores valid `ship_blocking` verdicts |
| **P4** | `src/appsec_review/inference/_copilot_worker.py:19, 396, 450–471` | Maintain a **thread-local persistent `_Worker` pool** across the lifetime of each step/thread-pool worker (enter `worker_scope()` at thread-pool worker init in `PublicationThreadPoolExecutor` and in `job_owasp_control_assessment/job.py:592`, `job_dependency_intelligence/job.py:559`, `job_post_build_security_assessment/job.py`), and refresh `self.catalog = ... list_models()` in-place on TTL expiry (`_copilot_worker.py:396`) instead of calling `self.close()` every `300s`. | **`15–35 min`** across `~8,000` calls (`0.4–3.1s` cold start/call eliminated) |
| **P5** | `appsec-review.toml:3140, 3818`, `job_independent_review_club/manager.py:1791`, `job_dependency_intelligence/job.py:559`, `job_post_build_security_assessment/job.py:100`, `job_remediation_planning/job.py:112`, `job_remediation_validation/job.py:120` | **(1)** Move `self._inflight_semaphore` inside `_club_infer` around `self._infer()` (`manager.py:1994`) and raise `max_concurrent_inflight_calls` from `4` to `8` (`4 teams × 2 directional readers`). **(2)** Raise `job_poc_generation` `workers` from `1` to `4` and parallelize candidate loops in `job_remediation_planning`, `job_remediation_validation`, `job_dependency_intelligence`, and `job_post_build_security_assessment` with `ThreadPoolExecutor(max_workers=4)` + `reasoning = "medium"` on `native_dependency_resolver` (`16` trivial URL lookups). | **`45–75 min`** (`~15m` Club + `~45m` PoC/Remediation + `~5m` Dep/PostBuild) |
