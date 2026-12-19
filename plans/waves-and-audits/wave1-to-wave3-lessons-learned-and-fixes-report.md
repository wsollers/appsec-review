# Wave-1 → Wave-2 → Wave-3 Engineering Report: Lessons Learned and How They Fixed the Upcoming Run

**Scope:** Read-only post-mortem and fix verification across **Wave-1** (`2026-12-17-0002`, Dagster `141111f8`, `main@2581391f7`), **Wave-2** (`2026-12-18-0001`, Dagster `9b3a6213`, `main@246d15a11`), and the active **Wave-3** release (`main@8a1bd30a83d57d7e1fe27a06ff9326d4aa3e6984`, run `2026-12-18-0002`, profile `copilot-prod-neon-hydrogen`). All metrics and `file:line` citations below were verified read-only against `runs/2026-12-17-0002`, `runs/2026-12-18-0001`, `appsec-review-audits/*/trackers/tracker-summary.json`, and the 8 Wave-3 commits on `main`.

---

## 1. Executive Trajectory (`Wave-1` → `Wave-2` → `Wave-3 Target`)

| Dimension | Wave-1 (`2026-12-17-0002`, `2581391f7`) | Wave-2 (`2026-12-18-0001`, `246d15a11`) | Wave-3 Target (`2026-12-18-0002`, `8a1bd30a8`) |
|---|---|---|---|
| **Jobs Completed** | **36 / 46** (crashed at `#39/#40` PoC/Remediation `IntegrityError` after degraded ISR handoff) | **41 / 46** (unblocked PoC, Remediation Planning & Validation; crashed at `#42` `job_dossier_publication`) | **46 / 46** (end-to-end through dossiers, reports & OpenVEX export) |
| **Total Wall-Clock** | `749.8m` (halted before PoC/Remediation) | `711.3m` (`-38.5m` faster while running `140.4m` of newly unblocked post-ISR jobs) | **~440–480m projected** (`-230..270m` savings across ISR, OWASP, CodeQL, Validation) |
| **OOM Kills / Daemon Crashes** | **2 kernel `SIGKILL` OOMs** in `hunt_review` (`28` `threading.local()` daemons; `25.27 MB` max prompt; `55` `ExecutionLimit` crashes) | **0 OOMs / 0 crashes / 0 orphan daemons** (`_CopilotWorkerPool(<=6)`, `423.7 KiB` max prompt, `0` `ExecutionLimit`); peaked at `16` daemons across 3 steps (`92.18%` of `8 GiB` live slice) | **0 OOMs**, hard global cap `<=10` daemons (`4`/proc) via POSIX `flock` (~`-1.15 GiB` peak RSS) + `session_error` eviction |
| **62-Item Ground Truth: Code Recall (`TP-C1..31`)** | Partial / degraded (`19/50` hunt packages unreviewed) | **31 / 31 (`100.0%`)** (`28` ISR + `3` Club-promoted, incl. `TP-C24` citing decompiled `cmp rbx, 0x4c4b41`) | **31 / 31 (`100.0%`)** maintained |
| **62-Item Ground Truth: Dependency Recall (`TP-D1..4`)** | `0 / 4` | **0 / 4 (`0%`)** (SCA `red_hunter` required vulnerable C symbol call; `3` unassigned lenses) | **4 / 4 (`100%`)** via deterministic two-tier SCA (`r5_confirmed` / `r6_supported`) |
| **62-Item Ground Truth: FP Squelch & FX Non-Pub** | Partial | **15 / 15 (`100.0%`) `FP-1..15` squelched** (incl. `FP-6` while keeping `TP-C9`); **12 / 12 (`100.0%`) `FX-C1..11` + `FX-D1` non-published** | **15 / 15 FP** & **12 / 12 FX** preserved (`version_fixed` / `ecosystem_mismatch` explicitly refuted) |
| **Hunt Club (`job_independent_review_club`)** | `92.44m`, `80` real / `2` refuted (`97.6%` prec), `442` calls (`5.53` calls/issue; `1.35` club-only) | **`31.05m` (`2.98x` faster, `-61.4m`)**, `79` real (`62` scanner-blind, `32` unique) / `4` refuted (**`95.2%` prec**), `604` calls (`7.65` calls/issue; `1.30` club-only) | `~31m`, `99/99` verified (`hydrogen→neon` last-resort fallback closes the `1/99` drop) |
| **ISR Blind Hunt (`hunt_review.teams`)** | `473.37m` ISR total; `24` real / `2` refuted (`92.3%`), `67` undetermined (`19` unreviewed), `601` calls (`25.04` calls/issue) | **`337.27m` ISR total (`1.40x` faster, `-136.1m`)**; `85` real (`38` blind, `5` net-new) / `4` refuted (**`95.5%` prec**), `0` unreviewed, `1,966` calls (`23.13` calls/issue; `393.4`/net-new blind) | **~210–225m ISR total** (`-110..130m` from `StreamingAdjudication` elastic borrowing + Turn-`k` checkpoints) |
| **SAST Lead Review (`lead_review`)** | `31` real / `16` refuted (`66.0%`), `20` undetermined, `642` calls (`20.71` calls/issue) | `37` real (`17/17` IaC, `20/40` 1P SAST, `0/8` SCA) / `28` refuted (**`56.9%` prec**), `3` undetermined, `1,877` calls (`50.73` calls/issue) | Higher SCA recall (`+4` `TP-D1..4`), cleaner 1P signal (no `third_party/` C++ noise, no twin Semgrep/OpenGrep double-counting) |
| **OWASP Assessment (`job_owasp_control_assessment`)** | `107.69m` (with `96.9 MB` uncompacted payload evicting `417` controls downstream) | `153.39m` (`118.7m` single-step `verification.independent_review`; `unit-context` compacted to `1.11 MiB`) | **~65m projected** (`-88m` via 4-cell pipelined `verification.cell_01..04` + `<24k` output-token caps) |
| **CodeQL (`job_codeql_analysis`)** | `21.18m` (`7` gaps) | `34.27m` (`10` gaps; Python `[9/9] Guards.ql` `84.9 GB` disk thrash + `1800s` timeout lost `8/9` `.bqrs`) | **~9–12m projected** (`-25.6m`, `6144 MB`/6-thread export + `65%` inner timeout `.bqrs` salvage) |
| **Post-ISR PoC & Remediation** | Blocked (`0` published) | PoC `43.17m` (`64` PoCs, `1/113` ISR candidates), Plan `41.83m` (`177` items / `171` patches), Val `55.41m` (`177` items / `124` validated, `155` gaps) | PoC `<=96` severity-first (`105/113` ISR synthesized), Plan includes High/Crit `supported`, Val **~18m** (`workers=10`, `-37m`, clean `static_checked`) |

---

## 2. What Wave-2 (`246d15a11`) Proved Worked Live in `2026-12-18-0001`

Wave-1 (`2026-12-17-0002`) exposed five structural failure classes: unbounded per-thread `copilot-runtime` daemons + `25.27 MB` `coverage_gaps` prompt bloat causing two `SIGKILL` OOMs; `degraded_predecessors` aborting ISR handoff publication; `51.3%` (`3,039 / 5,928`) specialist retrieval calls skipped by premature `transcript_budget_reached`; `1,563` unrouted SQLite shard timeouts + an `89m` `warrants.py` tail; and stranded producer artifacts (`96.9 MB` OWASP context evicting `417` controls, `'source/'` prefix dropping `100%` of `peelf_dissection`, unwired `blint` canaries).

Wave-2 (`246d15a11`, 7 parallel streams + 3 progressive HTML trackers) was validated end-to-end through job `41/46` in `2026-12-18-0001`:

1. **Zero OOMs & Bounded Prompts:** `_CopilotWorkerPool(<=6)` (`4706ef21c`) scaled cleanly `17 -> 0` with zero `SIGKILL`s, zero `ChildProcessCrashException`s, and zero orphaned daemons. Bounded R2 evidence (`fb03d23ae`) shrunk max ISR prompts **`58x`** (`25.3 MB -> 423.7 KiB`) and drove `ExecutionLimit` crashes from **`55 -> 0`**.
2. **Data-Source Consultation Recovery:** Fixing `cells.py` transcript budgeting (`c483c5074`) cut specialist retrieval skips from **`51.3%` to `1.99%`**. Shard routing + LRU caching + warrant memoization (`e5b649f40`) slashed `RETRIEVAL_QUERY` timeouts **`-99.62%`** (`1,563 -> 6`) and accelerated the `warrants.py` tail **`106.5x`** (`89m -> 50.13s`). Context compaction & producer wiring (`84cb2546d`, `8ab18e361`) compressed OWASP `unit-context` from **`96.9 MB -> 1.11 MiB`**, raised `peelf_dissection` consumption from **`0% -> 49.6%`** of cells, and surfaced `blint` `canary=false` in **`80/138`** packages.
3. **Step-Change Throughput:**
   - `job_independent_review_club`: **`92.44m -> 31.05m` (`2.98x` faster, `-61.4m`)**, `client_reused` `23.1% -> 73.8%`, `103/103` `SUCCEEDED`, `99` verified propositions.
   - `job_inference_security_review`: **`473.37m -> 337.27m` (`1.40x` faster, `-136.1m`)** while executing **`2.72x`** more succeeded calls and clearing all `34/34` hunt packages (`0` unreviewed vs `19` unreviewed in Wave-1).
   - Newly unblocked downstream pipeline executed `job_poc_generation` (`43.17m`, `64` PoCs), `job_remediation_planning` (`41.83m`, `177` items / `171` patches), and `job_remediation_validation` (`55.41m`, `177` items / `124` validated).
4. **3-Lane Efficiency Scorecard (Verified from `2026-12-18-0001/trackers/tracker-summary.json`):**
   - **Independent Hunt Club (`club -> club_verification`):** `79` real (`62` scanner-blind, **`32` unique**), `4` refuted (**`95.2%` precision**), `604` total calls (`103` club + `501` verifier) = **`7.65` calls/real issue** (**`1.30` club-only calls/issue**), yielding `36` PoCs (`18` `compile_verified`). Highest ROI lane by `3x–6.6x`.
   - **ISR Blind Hunt (`hunt_review.teams`):** `85` real (`38` scanner-blind, `33/38` overlapping Club, **`5` net-new blind**), `4` refuted (**`95.5%` precision**), `1,966` calls = **`23.13` calls/issue** (`393.4` calls per net-new blind issue).
   - **SAST Lead Review (`lead_review`):** `37` real (`17/17` IaC `100%`, `20/40` 1P SAST `50%`, `0/8` SCA `0%`), `28` refuted (**`56.9%` precision**), `1,877` calls = **`50.73` calls/issue**.

---

## 3. Wave-2 Defects & Bottlenecks → Exact Wave-3 Fixes (`main@8a1bd30a8`)

Every defect and runtime bottleneck observed in `2026-12-18-0001` was mapped to one of six parallel Wave-3 implementation streams (`8` commits merged cleanly into `8a1bd30a8`).

### Stream W3-1 — Terminal Dossier/OpenVEX Crash, Verifier Fallback & Tracker PoC Joins
* **Commit:** `0d2d52333bea93c1be82e8b63cbd3cf6f0a3ce72` (merged `da255e922`)
* **Observed Wave-2 Defect (`DU-19` / `BUG-W3-01`):**
  1. Job `42/46` (`job_dossier_publication`) terminated in `86.5s` with `IntegrityError: dossier finding cites relations absent from the accepted projection` (`fault_context_id=6cd83456699341e7a2863b195c207da6`), halting jobs `43..46`. Root cause: `independent_club_bridge.py` previously serialized only `counted_relations` (`direct_evidence`) into `promoted/relations/<claim_id>.json`, omitting `11` `analyst_assessed_evidence` relation IDs cited by `7/64` confirmed Club findings (and omitting `14` `supported` Club findings). Both `reporting/dossiers.py:631` and latent `job_openvex_export/inputs.py:1113-1120` (`#46/46`) validate every cited relation ID against the accepted projection.
  2. `1/99` Club verifier proposition (`prp_bfc5367750383f43b10a8cc6`) dropped when upfront `model_distinct` routing promoted directly to `verifier_fallback` (`hydrogen`) and exhausted attempts with no reverse `hydrogen -> neon` fallback.
  3. Merged ISR/SAST rows in `_critical_sast_tracker.py` and `_hunt_blind_tracker.py` lacked PoC badge joins when PoCs were keyed by merged `source_claim_ids` or alternate anchors.
* **Exact Wave-3 Fixes:**
  - `src/appsec_review/jobs/job_inference_security_review/independent_club_bridge.py:1119,1447,1623-1637`: `synthesize_promoted_club_finding` now serializes the full `direct_evidence | analyst_assessed_evidence` union into `promoted/relations/<claim_id>.json` for both `confirmed` and `supported` promoted Club findings.
  - `src/appsec_review/jobs/job_inference_security_review/independent_club_bridge.py:1700,1855-1906`: `load_promoted_club_findings` backfills any missing cited relations from hash-verified `report.json` `resolved_relations`.
  - `src/appsec_review/jobs/job_dossier_publication/inputs.py:139,181-188`, `src/appsec_review/jobs/job_openvex_export/inputs.py:1092,1116-1120`, and `src/appsec_review/reporting/dossiers.py:597,618-634`: Union-merge projection relations by `relation_id` across ISR and promoted Club projections.
  - `src/appsec_review/jobs/job_dossier_publication/job.py:164-235,357,469-501`: Isolates per-finding `ValueError`/`IntegrityError` during `dossiers.create` into structured `producer_gap` records (`COMPLETED_WITH_GAPS`) instead of aborting publication for all remaining findings.
  - `src/appsec_review/jobs/job_inference_security_review/independent_club_bridge.py:1941-2059,2102,2677`: Adds single last-resort reverse fallback (`verifier_fallback -> primary verifier_profile`, recording `v_model_distinct=False`).
  - `src/appsec_review/reporting/_critical_sast_tracker.py:640-674,953-1068` and `src/appsec_review/reporting/_hunt_blind_tracker.py:19-20,857,1412`: Unified `PocOutcomeJoiner` joining PoCs across `claim_id`, `finding_id`, `source_claim_ids`, and CWE-compatible normalized `(path, line)` anchors.
* **Verified Offline Proof & Expected Impact:** Replayed all **`241 / 241`** `2026-12-18-0001` dossiers with **`0` `IntegrityError`s**; focused regressions in `tests/test_w3_promoted_relations_and_dossiers.py` (`1,496` lines). Unblocks end-to-end **`46 / 46`** run completion.

### Stream W3-2 — Elastic ISR Worker Borrowing, Two-Tier SCA Contract (`TP-D1..4`) & ISR PoC Synthesis
* **Commit:** `42aeb54ac6bc908f7c34b4db3d9eefbe29460a3c` (merged `3eee89d1d`)
* **Observed Wave-2 Defects (`BN-W3-03`, `W2-07`, `DU-16`):**
  1. Static ISR `analysis` (`8`) vs `judging` (`16`) worker split starved `lead_review` (`25–72` queued items on `8` analysis workers for `210m` while `10–16` judging workers idled) and later queued `36–41` items on `16` judging workers in `hunt_review` for `76m` while analysis workers idled.
  2. `TP-D1..4` (`zlib`, `bzip2`, `lz4`, `cjson`) scored **`0 / 4` recall** because `red_hunter` required a call to the CVE-affected C symbol (`deflate`, `BZ2_decompress`) when target code only linked/called safe or init symbols (`uncompress`, `BZ2_bzlibVersion`), and `3` `src/auth.cpp:9` SCA leads had unassigned lenses.
  3. Only **`1 / 113`** confirmed ISR code findings entered `poc_candidates` because models omitted structured `poc_basis` briefs.
* **Exact Wave-3 Fixes:**
  - `src/appsec_review/jobs/job_inference_security_review/teams.py:5239-5520` (`StreamingAdjudication`, `_elastic_caps_unlocked` at `:5320`): Dynamically borrows idle worker slots across `analysis` and `judging` within `total_budget = analysis_workers + judging_workers` (`24`), keeping `min_reserved >= 2` per active/pending stage (`analysis` up to `22/24`, `judging` up to `24/24`) with priority-0 reanalysis preemption and cross-lane boost coordination (`CrossLaneTeamSemaphore`).
  - `src/appsec_review/jobs/job_inference_security_review/teams.py:2135-2177` (`_apply_sca_lead_routing` at `:2145`), `src/appsec_review/review/packages.py:973-988`, `teams.py:6522` (`_synthesize_sca_tier_claims_under_lock`), and `src/appsec_review/jobs/job_inference_security_review/stages.py:292-443` (`claim_sca_tiers`, `apply_policy`): Deterministically assigns `supply_chain_dependencies` (`0` unassigned lenses), pre-classifies SCA advisories (`symbol_reachable_unpatched_version` → `r5_confirmed`, `library_linked_unpatched_version` → `r6_supported` rescuing `TP-D1..4`, `version_fixed` / `ecosystem_mismatch` / `unbuilt_optional_module` → refuted / `0` claims).
  - `src/appsec_review/jobs/job_inference_security_review/stages.py:961-1380` (`_synthesize_poc_brief_from_projection` at `:1097`, `poc_candidates` at `:1308`): Deterministically synthesizes valid `poc_basis` candidates for confirmed 1P code findings while excluding IaC/Dockerfile/config-only and SCA-version-only findings.
* **Verified Offline Proof & Expected Impact:** Focused regressions in `tests/test_w3_elastic_teams_and_sca.py` (`743` lines). Admits **`105 / 113`** confirmed ISR code findings into PoC generation, rescues **`TP-D1..4`** (`0/4 -> 4/4` projected), and targets **`-110..130m`** ISR wall-clock reduction.

### Stream W3-3 — Cross-Process Daemon Cap, `session_error` Eviction & Turn-`k` Cell Checkpoints
* **Commit:** `5883d3a9ab4307adf13d0ddd856bf1005bee136e` (merged `79a82f54f`)
* **Observed Wave-2 Defects:**
  1. Three concurrent ISR step subprocesses spawned `{6, 6, 4} = 16` `copilot-runtime` daemons, peaking at **`7.37 / 8.00 GiB` (`92.18%`)** of the unapplied live host `services.slice`.
  2. `session_error` / network disconnects reused wedged daemons on subsequent calls.
  3. On any Turn-`k` (`k >= 2`) timeout or `content_filter` (`193` ISR timeouts in Wave-2), `review/cells.py` discarded completed Turn `1..(k-1)` tool transcripts and restarted from Turn 1.
* **Exact Wave-3 Fixes:**
  - `src/appsec_review/inference/_copilot_worker.py:39-47,309-480,1040` and `deploy/dagster/compose.yaml:31-32`: Lowered `DEFAULT_MAX_COPILOT_DAEMONS = 4` and added POSIX `fcntl.flock` cross-process slot leases (`APPSEC_REVIEW_GLOBAL_MAX_COPILOT_DAEMONS=10` in `/tmp/appsec-review-copilot-slots/slot-*.lock`) with `O_CLOEXEC` kernel-released leases and contention-aware idle trimming (`<=2` kept idle).
  - `src/appsec_review/inference/_copilot_worker.py:790,1388` (`taint_current_worker`) and `src/appsec_review/inference/copilot_sdk.py:39,497-513,578-683`: Taints and evicts wedged daemons on `session_error` / disconnects without poisoning the caller's `worker_scope`.
  - `src/appsec_review/review/cells.py:372-558,1068-1659` (`_TurnCheckpoint`, `_capture_turn_checkpoint`, `_restore_turn_checkpoint`, `_effective_turn_model_and_reasoning`): Checkpoints completed Turn `1..(k-1)` transcripts and retries Turn `k` in-place on `ModelTimeout`, retryable `ProviderError` (`content_filter` / `session_error`), and `ModelOutputError`, stepping down reasoning `high -> medium` and sticky-failing-over to `fallback_model` on `content_filter` or 2nd consecutive Turn-`k` failure (falling back to Turn-1 restart only if in-place retries exhaust with budget remaining).
* **Verified Offline Proof & Expected Impact:** Focused regressions in `tests/test_w3_daemon_semaphore_and_cell_checkpoints.py` (`984` lines). Trims ~**`1.15 GiB`** peak daemon RSS and eliminates wasted Turn `1..(k-1)` re-execution across ISR timeouts.

### Stream W3-4 — 4-Cell Pipelined OWASP Verification & Tighter Reviewer Output-Token Caps
* **Commits:** `17b791a842e330711f858d3adc2e812f9562758a` (merged `eb4e4d973`) + `14819cad743077cf0fa7c0ee75a113ac480c4f09`
* **Observed Wave-2 Defect (`BN-W3-02`):** `job_owasp_control_assessment` took **`153.39m`**, with **`118.7m`** spent inside a single monolithic `verification.independent_review` step (`548` calls) waiting for all four `validation.cell_01..04` steps to finish; `5` calls hit the `32,768` output-token ceiling on Attempt 1 (`360s` stragglers).
* **Exact Wave-3 Fixes:**
  - `src/appsec_review/jobs/job_owasp_control_assessment/job.py:221,291-297,1567-1908,2137`, `appsec-review.toml:291,3034-3039`, and `test/acceptance/WSOLLERS1-capacity-overlay.toml:32`: Sharded verification into 4 pipelined cells (`verification.cell_01..04 -> verification.independent_review` merge), each depending only on its matching `validation.cell_0k` with `DEFAULT_VERIFY_CELL_MAX_WORKERS = 4`, `owasp_verification = 4`, and atomic PID-locked `verification-spool` work stealing (`:1593`).
  - `src/appsec_review/owasp_workbench/assessment.py:65,559-610` (`_effective_max_obligations_per_part`, `DEFAULT_REVIEWER_MAX_OBLIGATIONS_PER_PART = 8`): Tightened `independent_reviewer` per-part obligation caps by ~`33%` and raised output-token reserves (`1.5x` so 32k-cap calls stay `<24k` tokens on Attempt 1, including `2 -> 1` on Gemini high-reasoning 32k profiles) while keeping `halve_part` fallback intact.
* **Verified Offline Proof & Expected Impact:** Focused regressions in `tests/test_w3_owasp_parallel_verify.py` (`1,014` lines) + regenerated contract docs (`14819cad7`). Projected **`-88m`** OWASP wall-clock reduction (`153.4m -> ~65m`).

### Stream W3-5 — CodeQL Export RAM/Timeout `.bqrs` Salvage, 3P C++ Exclusions & Semgrep-Family Dedup
* **Commits:** `d61d1fb4d98638c5872ccac59e48b02923453c6c` + `58df7e0b3520e1f144b6985b291c4a3fa542a72a` (merged `4b896c0c2`)
* **Observed Wave-2 Defects (`BN-W3-01` / `DU-09`, `DU-02`/`DU-06`, `DU-01`):**
  1. `job_codeql_analysis` jumped from `21.18m` to **`34.27m`**: `EXPORT_MAX_RAM_MB=2560` starved CodeQL's Python tuple cache on `[9/9] Guards.ql` (`84.9 GB` disk thrash), and the outer `1800s` timeout killed `_batch_export_runner` before salvaging `8/9` completed `.bqrs` files.
  2. `cppcheck` (`62.2%` of alerts) and `infer` (`75.0%` of alerts) scanned `third_party/` C/C++ translation units and headers.
  3. `semgrep` + `opengrep` (twin rule engines) were counted as `2` independent corroborating tools, inflating `corroborated_clusters` and lead priority.
* **Exact Wave-3 Fixes:**
  - `src/appsec_review/jobs/job_codeql_analysis/job.py:1036-1080,2004`: Raised `EXPORT_MAX_RAM_MB = 6144` and `EXPORT_MAX_THREADS = 6` (clamped safely against `ResourceBudget` and container/slice limits).
  - `src/appsec_review/codeql/runtime.py:70-81,880,953` and `src/appsec_review/jobs/job_codeql_analysis/batch_export.py:35,149-204,522-905`: Wired inner `--batch-timeout-seconds` (`EXPORT_BATCH_TIMEOUT_FRACTION = 0.65`) that reaps the CodeQL JVM process group (`_terminate_process_group`), salvages all non-empty completed `.bqrs` files, and runs bounded per-query fallback only on incomplete queries.
  - `src/appsec_review/jobs/job_cpp_compiled_analysis/job.py:1455-1618,1807,3260` (`is_third_party_cpp_path`, `filter_first_party_compile_commands`, `--skip-analysis-in-path` for Infer, aligned 1P capture counts) and `src/appsec_review/jobs/job_evidence_collection/adapters.py:526-638,1869-1878` (`_CPPCHECK_VENDOR_SEGMENTS`, `_cppcheck_vendor_ignore_args`, XML post-filter): Excludes `third_party/vendor/external/deps/node_modules` across compiled SAST and source-mode `tool-cppcheck` while keeping `100%` of 1P findings.
  - `src/appsec_review/jobs/job_review_prioritization/job.py:201-495` and `src/appsec_review/jobs/job_evidence_collection/evidence.py:26-50`: Normalizes `semgrep` and `opengrep` into a single `semgrep_family` corroboration bucket while preserving raw tool names, rule IDs, and taint traces.
* **Verified Offline Proof & Expected Impact:** Focused regressions in `tests/test_w3_codeql_salvage_and_3p_filters.py` (`949` lines across both commits). Projected **`-25.6m`** CodeQL speedup and major 3P C++ / twin-engine SAST noise reduction.

### Stream W3-6 — Remediation Validation Parallelism, Severity-First PoC Ranking, C++ JSON Failover & Supported Remediations
* **Commit:** `2a9d5510b3eb557b2cff7d9ab6a2c537cc462406` (merged `629a03ddf`)
* **Observed Wave-2 Defects (`BN-W3-04`, `DU-15`, `DU-17`, `DU-18`, `W3-POC-JSON-FALLBACK`):**
  1. `job_remediation_validation` ran at `max_workers=4` (`appsec-review.toml` step `workers=1`), taking **`55.41m`** and emitting spurious `static_checked` gaps (`155` total gaps).
  2. `job_poc_generation` truncated `poc_candidates` at `max_candidates=64` in hash/ID order rather than severity order, dropping Critical/High confirmed findings.
  3. C/C++/shell PoC generation hit `ModelOutputError` JSON-escaping failures with no structured snippet hint or model failover.
  4. `job_remediation_planning` excluded High/Critical `supported` (`r6_supported`) findings (including `14` promoted Club `supported` findings and the newly rescued `TP-D1..4` SCA findings).
* **Exact Wave-3 Fixes:**
  - `src/appsec_review/jobs/job_remediation_validation/job.py:93,223,321-327,722,833` and `appsec-review.toml:4066`: Scaled `DEFAULT_MAX_WORKERS = 10` (`steps.assess.workers = 10`) and treated clean non-native `static_checked` checks as validated without spurious gap records.
  - `src/appsec_review/jobs/job_poc_generation/job.py:163,214,326-337` and `appsec-review.toml:3824`: Ranked `poc_candidates` deterministically by `(state_rank, severity_rank, -priority_score, claim_id)` and raised `max_candidates` `64 -> 96`.
  - `src/appsec_review/jobs/job_poc_generation/writer.py:69,185-236,482`: Added `JSONDecodeError` offset + sanitized `<=160`-char snippet + C/C++/shell JSON escaping guidance on repair retry, failing over to fallback / `gemini-4-hydrogen` when primary attempts exhaust on `ModelOutputError`.
  - `src/appsec_review/jobs/job_remediation_planning/inputs.py:162,214-216`: Admitted Critical and High `supported` findings alongside `confirmed`, hydrating promoted Club `supported` relations from hash-bound verification reports.
* **Verified Offline Proof & Expected Impact:** Focused regressions in `tests/test_w3_poc_and_remediation.py` (`905` lines); **`37 / 37`** High/Critical `supported` remediations verified offline; projected **`-37m`** remediation validation speedup (`55.4m -> ~18m`).

---

## 4. Remaining Watch Items for the Active Wave-3 Live Run (`2026-12-18-0002`)

1. **Live `46 / 46` Publication Boundary (`#42`–`#46`):** Confirm `job_dossier_publication`, final report generation, and `job_openvex_export` complete cleanly with `0` `IntegrityError`s under the hydrated `direct_evidence | analyst_assessed_evidence` projection and newly admitted `supported` Club/SCA findings (`TP-D1..4`).
2. **Sanitizer / Runtime PoC Policy (`execute_in_sandbox=false`):** In `src/appsec_review/jobs/job_poc_generation/job.py:490-505`, `execute_in_sandbox` remains disabled in `appsec-review.toml` (only `compile_check` runs); native PoCs verify compilation (`compile_verified`) rather than live runtime crash reproduction in Wave-3. Monitor whether the `64 -> 96` severity-first pool + `105/113` ISR synthesized briefs stay within PoC wall-clock budget and whether `gemini-4-hydrogen` JSON failover eliminates C++ `ModelOutputError` drops.
3. **Cross-Package Follow-Up Evidence Requests (`DU-14`):** Multi-file/cross-package dataflows that require follow-up retrieval outside the current package boundary remain deferred beyond Wave-3; watch ISR `coverage_gaps` to see whether any remaining `undetermined` claims cluster on cross-package calls.
4. **Live Elastic Borrowing & Global `flock` Contention:** Verify during `job_inference_security_review` and `job_owasp_control_assessment` that `APPSEC_REVIEW_GLOBAL_MAX_COPILOT_DAEMONS=10` holds host RSS comfortably below the `8 GiB` / `20G` slice ceiling without inducing excessive `flock` wait latency, and that `StreamingAdjudication` actually drains `lead_review` analysis queues at `>8` workers and `hunt_review` judging queues at `>16` workers.
5. **CodeQL Python `Guards.ql` Export Behavior:** Verify whether `6144 MB` / `6` threads eliminates the `84.9 GB` tuple-cache spill altogether, or whether the `65%` inner timeout cleanly salvages `8/9` `.bqrs` files and isolates `Guards.ql` without aborting the Python export.
