# Final 46-Job Performance Gains & Next Parallelization Wins Presentation
**Run:** `2026-12-17-0002` | **Dagster Run:** `141111f8-066c-4351-8204-1a5902b6cb26` | **Graph:** `7453863d70a080ae95574ee9da7817d2ea42bda790fc998fc6d3b9c0e4690fa0.json` (`46` enabled jobs, `job_cbmc_analysis` disabled)
**Profile:** `copilot-prod-neon-hydrogen` | **Config SHA-256:** `a3c5d6e7bdaaf19ae546907cd0d69f4a7b164d2f814685ffd695f856fc2090a0` | **Source SHA-256:** `307f4c39f573de88984a60c32d80e5859640201302fa7fe28093d93a3ede24ad` (`main` @ `2581391f7cc1f89d45f9d6d08c2ae3bd09783f8d`)
**Terminal Status (Positively Confirmed in `monitor --save` & `ops.py review-status`):** **`FAILURE`** (`2026-12-17T10:11:02Z -> 2026-12-17T22:41:24Z`, **`45,022.0s` = `750.4m` = `12.51h`**; Dagster run duration `749.8m`)
**Job Accounting (`46` enabled):** `40` attempted (`8 SUCCEEDED`, `29 COMPLETED_WITH_GAPS`, `1 NOT_APPLICABLE`, `2 FAILED`), `6 NOT_RUN` (`remediation_validation`, `dossier_publication`, `final_publication_gate`, `detailed_finding_report`, `final_report_publication`, `openvex_export`).

---

## 1. Executive Summary & Terminal Failure Root Cause (`BN-15` -> `BN-20`)

1. **Wave-1 (`2581391f7`) Pre-Review & Indexing Wins Validated Live:**
   - **Pre-OWASP SAST / Build / CodeQL / Graph Pipeline (`28` jobs):** Finished in **`3,960.4s` (`66.0m`)** end-to-end (`sum_job_wall = 6,657.6s`, **`overlap_ratio = 1.681x`**), **`1.82x` faster than `2026-12-08-0002` (`120.2m`)** and **`2.18x` faster than `2026-12-13-0002` (`144.2m`)**.
   - **Sailed Past `2026-12-16-0002`'s `117.2m` RDI OOM:** `job_review_data_indexing` streamed `11.06 GB` across `143` SQLite shards in **`274.6 MiB` VmRSS** and finished in **`291.1s`** (`1.89x` vs `12-08`, `2.27x` vs `12-13`), with all 5 new Hunt Club + ISR SQLite covering indexes verified via read-only `?mode=ro`.
   - **Zero CFS CPU Starvation:** Raising `compose.yaml` `cpus: 12.0` cut container CFS throttling across `12.5h` to **`1 / 452,832` periods (`0.00022%`, `289.9 ms` total)**.
   - **ISR (`job_inference_security_review`):** Completed in **`28,402.0s` (`473.4m` = `7.89h`)** — **`2.80x` faster than `2026-12-13-0002` (`79,656.1s` = `22.13h`)** and within `15.4%` of `2026-12-08-0002` (`24,604.6s` on fast `11.4s p50` `gpt-6.2-astra` vs `58.5s p50` `gemini-4-neon`).

2. **Exact Two-Step Root Cause of the Minute-`749.8` `FAILURE` (`BN-15` + `BN-20`):**
   - **Trigger (`BN-15` — Hidden `8.00 GiB` Parent Systemd Slice Cap):** While `code-location-1` was configured with `mem_limit: 14g` and `/appsecreview.slice` had `20.0 GiB` on a `31 GiB` WSL host, intermediate **`/sys/fs/cgroup/appsecreview.slice/appsecreview-services.slice/memory.max` was capped at `8.00 GiB` (`8,589,934,592` B)**. With sibling containers using `~0.73 GiB`, `code-location-1` hit slice memcg OOM at **`7.27 GiB`** (`24–27` role-isolated `copilot-runtime` daemons), SIGKILLing `hunt_review.teams` `.oom_guard` child twice (`16:04:22Z` `pid=52406` & `17:16:06Z` `pid=69185`, `oom_score_adj=500`).
   - **Fatal Cascade (`BN-20` — `degraded_after_retry_fault` Discarded `5.35h` of Valid Work & Broke Handoff Contract):**
     1. At `17:16:08Z`, `oom_guard.py:1258` marked `hunt_review.teams` `degraded_after_retry_fault: True` (`33/50` hunt packages processed, `92` `settled_done` claims on disk).
     2. `lead_review.teams` then ran for **`5h 20m 39s` (`17:02:43Z -> 22:36:47Z`)**, completing all `98/98` packages (`323` cells, `62` proposed claims, `59` judged), alongside `club_verification`'s `87/87` (`100%`) verified Hunt Club propositions (`17:02:29Z`).
     3. At `22:37:04Z`, `runner.py:1052` saw `hunt_review.teams`'s `degraded_after_retry_fault: True` and **unconditionally short-circuited all 10 downstream ISR units** (`merge.claims` through `publication.publish_handoff`, ~`16ms` each + `143.6s` Dagster spawn overhead) into `build_degraded_unit_output()`, **discarding all `62` `lead_review` claims + `87` verified Club propositions + `92` spooled `hunt_review` claims** and writing `publish_handoff/publication/result.json` **without an `"artifact"` reference**.
     4. At `22:39:50Z–22:40:30Z`, `job_poc_generation` (`21.35s`, `fault_context_id=31b06bdd5c2041698abae157a109a2aa`) and `job_remediation_planning` (`19.99s`, `fault_context_id=f1e6341a227044148f8c5be3fb83dcbd`) both failed in `load.verify_inputs` at `jobs/accepted_review.py:354` with **`IntegrityError: accepted review handoff lacks a review handoff reference`**, halting the final 6 jobs.

3. **Biggest Newly Discovered Performance Bottlenecks (`BN-11`, `BN-18`, `BN-19`):**
   - **Cumulative Run Kernel Read I/O (`reaped in PID 285`):** **`1.714 TERABYTES` (`1,714.30 GB` `rchar`) and `681,451,197` (`681.45M`) `read()` syscalls** from unpruned `143`-shard `RetrievalCore` SQLite fan-out (`BN-11`).
   - **89.2 Minutes (`1.49 Hours`) of Single-Threaded Post-LLM SQLite Churn in `lead_review.teams` (`BN-18` + `BN-19`):** After 100% of `lead_review` LLM calls finished (`~21:08Z`), `pid=78688` spent **`58.25m` (`+307.42 GB` `rchar`, `+21,725` queries)** in `_finalize_streaming_package` (`teams.py:7557 -> 7244`) while holding `19` idle `copilot-runtime` daemons (`2.14 GiB` RSS), and then **immediately spent another `30.92m` (`+189.1 GB` `rchar`, `+12,300` queries)** in `_seal()` (`teams.py:3996 -> 4160`) re-running `_reconcile_team(..., terminal=True)` across all `98` packages a 3rd time!

---

## 2. Post-Run Orphan Subprocess Audit (`code-location-1`)

Inspected `/proc` inside `appsec-review-dagster-wsl-code-location-1` after both `141111f8-066c-4351-8204-1a5902b6cb26` and `09f3702a` (`wave1_error_state`) reached terminal state (strictly read-only; nothing killed):
- `PID=1` (`PPID=0`, `CPU=1.56s`, `VmRSS=384 kB`, `FDs=3`): `/sbin/docker-init -- python -m appsec_review.signing.container_self_check ...` (normal container init)
- `PID=7` (`PPID=1`, `CPU=1,563.03s`, `VmRSS=151,392 kB`, `FDs=8`): `dagster code-server start --host 0.0.0.0 --port 4000` (normal code-server)
- `PID=285` (`PPID=7`, `CPU=1,750.78s`, `VmRSS=307,484 kB`, `FDs=13`): `python -m dagster api grpc --lazy-load-user-code` (normal gRPC server)
- **`PID=2703` (`PPID=285`, `CPU=0.99s`, `VmRSS=25,564 kB` [`25.0 MiB`], `FDs=4`, `0%` live CPU):** `python -B -c from multiprocessing.resource_tracker import main;main(11)` — **1 benign idle Python `multiprocessing.resource_tracker` helper survived under `PID=285`**.
- **`0` orphan `execute_step` workers and `0` orphan `copilot-runtime` CLI daemons survived** (`pids.current = 138 / 3,072`, `max_proc_fds = 19 / 65,536`, `sum_fds = 90`, container `anon = 2.57 GiB`).

---

## 3. Quantified Wave-1 (`2581391f7`) Runtime & Artifact Gains

| Wave-1 Optimization | Baseline (`12-08` / `12-13` / `12-16`) | Live `2026-12-17-0002` (`141111f8`) | Measured Win |
|---|---|---|---|
| **CMake `3 -> 1` Subsumption (`project_build` / `sanitizer_build`)** | `3` build units, `16` ELFs; `project_build` `487.1s` / `516.2s` / `872.0s`; `sanitizer_build` `775.4s` / `861.3s` / `385.3s` | `1` build unit (`build-unit-b9c931fa551e02bd12b2`), **`9` ELF `export.bin` readers**; `project_build` **`352.8s`**, `sanitizer_build` **`211.9s`** | **`2.47x`** vs `12-16` (`project_build`); **`1.82x–4.06x`** (`sanitizer_build`); `-43.8%` ELFs |
| **1st-Party DWARF Slimming (`cpp_compiled_analysis` + `debug_symbol_indexing`)** | `515,490` records, `4,509.7 MiB` (`4.40 GiB`); `cpp_compiled` `1,540.3s` / `1,832.8s` / `777.9s`; `debug_sym` `1,553.5s` / `2,309.8s` / `428.9s` | **`10,626` records (`-97.94%`)**, `symbol_table` **`~10 MB` (`387.3 MiB` total dir incl `297.7 MiB` raw `export.bin`, `-91.4%`)**; **`417.9s`** & **`238.2s`** | **`1.86x–4.39x`** (`cpp_compiled`) & **`1.80x–9.70x`** (`debug_symbol_indexing`) |
| **3P Tree-Sitter AST Slimming (`job_tree_sitter_ast`)** | `1,977.6 MiB` (`1.93 GiB`); `786.5s` / `873.0s` / `419.6s` | **`630.8 MiB` (`-1,346.8 MiB` = `-1.32 GiB` / `-68.1%`)**; **`214.2s`** | **`1.96x–4.08x`** faster + `-1.32 GiB` downstream RDI input |
| **Zero-Input Fast-Skips (`binary_evidence`, `ci_config`, `profile_data`, `test_coverage`)** | `77.4s / 269.3s / 763.8s / 763.6s` (`12-08`); `60.0s / 342.6s / 792.5s / 812.5s` (`12-13`) | **`58.5s`** (`0.45s` work, `NOT_APPLICABLE`), **`293.6s`** (`<8s` work), **`166.5s`** (`2.92s` work), **`181.7s`** (`2.73s` work) | **`4.59x–4.76x`** on `profile_data` & `test_coverage` (residual wall is `BN-01` Dagster op spawn) |
| **`compose.yaml` `cpus: 12.0` (`CFS` Throttle Elimination)** | Heavy multi-job CFS throttling on `codeql` + `clang` + `dep_intel` | **`nr_throttled = 1 / 452,832` (`0.00022%`, `289.9ms`)**; `codeql_analysis` **`1,270.8s`** (`1.88x–2.92x` faster) | **99.9998% throttle-free** across `12.51h` |
| **Streaming RDI (`job_review_data_indexing`) + SQLite Covering Indexes** | `12-16` (`1db8c72d`) **OOM-crashed at `117.2m`**; `550.3s` (`12-08`) / `662.3s` (`12-13`) | **`291.1s`** streaming `11.06 GB` in **`274.6 MiB` peak VmRSS**; all **5 Hunt Club + ISR SQLite covering indexes** verified via `?mode=ro` | **`1.89x–2.27x` faster** + **eliminated RDI OOM** |
| **Right-Sized `<=8` OWASP + `8`-Slot `CrossLaneTeamSemaphore`** | Unbounded daemon fan-out / lower reuse | OWASP `validation` (`<=8` daemons, **`81.6%` reuse**) + `verification` (`6` daemons, **`71.6%` reuse**) = **`76.5%` job reuse** | Stable `<=1.78 GiB` RSS in OWASP (`0` OOMs) |

---

## 4. Stage-by-Stage 46-Job Wall-Clock & Critical-Path Matrix

- **Run-Level Overlap Ratios (`sum_job_wall / end_to_end_wall`):**
  - **`2026-12-17-0002` (`141111f8`):** `48,598.5s / 45,022.0s` = **`1.079x`** overall (**`1.681x`** in pre-OWASP jobs `1..28` [`6,657.6s / 3,960.4s`], dropping to **`1.007x`** across `OWASP -> RDI -> Hunt Club -> ISR` [`41,940.9s / 41,061.6s`]). Critical path = **`44,515.5s` (`98.87%` of wall)**.
  - **`2026-12-08-0002` (`76740fb5`):** `54,874.2s / 44,748.3s` = **`1.226x`** (`47` jobs, `gpt-6.2-astra`).
  - **`2026-12-13-0002` (`4eb6b97a`):** `113,096.5s / 118,812.7s` = **`0.952x`** (`42` jobs, `claude-opus-5.5`).
  - **`2026-12-16-0002` (`e2b4c345`+`443d9c8d`+`1db8c72d`):** `15,310.0s / 28,151.0s` = **`0.544x`** (`34` jobs, RDI OOM).

| # | Job ID | `12-17` Status | CP | `12-17` (s) | `12-08` (s) | `12-13` (s) | `12-16` `1db8` (s) | Speedup vs `12-08` / `12-13` / `12-16` | Gaps |
|---:|---|---|:---:|---:|---:|---:|---:|---|---:|
| 1 | `job_model_connectivity` | `SUCCEEDED` | Y | `57.2` | `47.2` | `57.3` | `53.1` | `0.82x` / `1.00x` / `0.93x` | 0 |
| 2 | `job_image_pin_verification` | `SUCCEEDED` | Y | `57.3` | `48.7` | `64.1` | `52.9` | `0.85x` / `1.12x` / `0.92x` | 0 |
| 3 | `job_target_acquisition` | `SUCCEEDED` | Y | `54.1` | `44.6` | `76.0` | `51.5` | `0.82x` / `1.41x` / `0.95x` | 0 |
| 4 | `job_review_intake` | `SUCCEEDED` | Y | `71.4` | `59.1` | `89.3` | `68.8` | `0.83x` / `1.25x` / `0.96x` | 0 |
| 5 | `job_target_catalog` | `COMPLETED_WITH_GAPS` | Y | `115.3` | `100.9` | `129.3` | `113.3` | `0.87x` / `1.12x` / `0.98x` | 10 |
| 6 | `job_binary_evidence_indexing` | `NOT_APPLICABLE` | N | `58.5` | `77.4` | `60.0` | `56.7` | `1.32x` / `1.02x` / `0.97x` | 0 |
| 7 | `job_build_environment_analysis` | `SUCCEEDED` | N | `71.3` | `37.9` | `81.0` | `73.4` | `0.53x` / `1.14x` / `1.03x` | 0 |
| 8 | `job_ci_configuration_analysis` | `SUCCEEDED` | N | `293.6` | `269.3` | `342.6` | `338.1` | `0.92x` / `1.17x` / `1.15x` | 0 |
| 9 | `job_source_history_analysis` | `COMPLETED_WITH_GAPS` | Y | `328.1` | `417.0` | `498.6` | `371.0` | **`1.27x` / `1.52x` / `1.13x`** | 3 |
| 10 | `job_target_analysis_plan` | `COMPLETED_WITH_GAPS` | Y | `164.1` | `111.1` | `138.8` | `197.2` | `0.68x` / `0.85x` / **`1.20x`** | 18 |
| 11 | `job_evidence_collection` | `COMPLETED_WITH_GAPS` | N | `388.5` | `399.5` | `522.7` | `748.2` | **`1.03x` / `1.35x` / `1.93x`** | 443 |
| 12 | `job_project_build` | `SUCCEEDED` | Y | `352.8` | `487.1` | `516.2` | `872.0` | **`1.38x` / `1.46x` / `2.47x`** | 0 |
| 13 | `job_language_build` | `COMPLETED_WITH_GAPS` | Y | `117.5` | `121.7` | `149.4` | `133.9` | **`1.04x` / `1.27x` / `1.14x`** | 14 |
| 14 | `job_artifact_indexing` | `COMPLETED_WITH_GAPS` | N | `65.2` | `62.9` | `76.3` | `68.6` | `0.96x` / `1.17x` / `1.05x` | 30 |
| 15 | `job_cpp_compiled_analysis` | `COMPLETED_WITH_GAPS` | Y | `417.9` | `1,540.3` | `1,832.8` | `777.9` | **`3.69x` / `4.39x` / `1.86x`** | 114 |
| 16 | `job_sanitizer_build` | `SUCCEEDED` | N | `211.9` | `775.4` | `861.3` | `385.3` | **`3.66x` / `4.06x` / `1.82x`** | 0 |
| 17 | `job_tree_sitter_ast` | `COMPLETED_WITH_GAPS` | N | `214.2` | `786.5` | `873.0` | `419.6` | **`3.67x` / `4.08x` / `1.96x`** | 202 |
| 18 | `job_artifact_security_analysis` | `COMPLETED_WITH_GAPS` | N | `226.9` | `1,976.6` | `1,872.2` | `398.5` | **`8.71x` / `8.25x` / `1.76x`** | 250 |
| 19 | `job_debug_symbol_indexing` | `COMPLETED_WITH_GAPS` | N | `238.2` | `1,553.5` | `2,309.8` | `428.9` | **`6.52x` / `9.70x` / `1.80x`** | 158 |
| 20 | `job_profile_data` | `COMPLETED_WITH_GAPS` | N | `166.5` | `763.8` | `792.5` | `320.2` | **`4.59x` / `4.76x` / `1.92x`** | 3 |
| 21 | `job_test_coverage` | `COMPLETED_WITH_GAPS` | N | `181.7` | `763.6` | `812.5` | `348.1` | **`4.20x` / `4.47x` / `1.92x`** | 3 |
| 22 | `job_change_context_analysis` | `COMPLETED_WITH_GAPS` | N | `130.4` | `1,218.2` | `1,041.4` | `163.2` | **`9.34x` / `7.99x` / `1.25x`** | 12 |
| 23 | `job_clang_static_analysis` | `COMPLETED_WITH_GAPS` | N | `166.4` | `473.9` | `474.2` | `250.5` | **`2.85x` / `2.85x` / `1.51x`** | 2 |
| 24 | `job_cpp_symbol_index` | `COMPLETED_WITH_GAPS` | Y | `109.1` | `349.8` | `359.6` | `191.5` | **`3.21x` / `3.30x` / `1.76x`** | 2 |
| 25 | `job_dependency_intelligence` | `COMPLETED_WITH_GAPS` | N | `858.7` | `476.2` | `510.6` | `962.1` | `0.55x` / `0.59x` / **`1.12x`** | 410 |
| 26 | `job_post_build_security_assessment` | `COMPLETED_WITH_GAPS` | N | `392.4` | `275.7` | `697.2` | `529.7` | `0.70x` / **`1.78x` / `1.35x`** | 32 |
| 27 | `job_codeql_analysis` | `COMPLETED_WITH_GAPS` | Y | `1,270.8` | `3,163.8` | `3,708.4` | `2,386.6` | **`2.49x` / `2.92x` / `1.88x`** | 7 |
| 28 | `job_review_prioritization` | `COMPLETED_WITH_GAPS` | Y | `134.1` | `250.5` | `307.8` | `166.9` | **`1.87x` / `2.30x` / `1.24x`** | 39 |
| 29 | `job_code_graph_index` | `COMPLETED_WITH_GAPS` | Y | `196.9` | `277.4` | `375.1` | `273.5` | **`1.41x` / `1.90x` / `1.39x`** | 6,922 |
| 30 | `job_security_tagging` | `COMPLETED_WITH_GAPS` | Y | `204.5` | `409.6` | `500.7` | `438.9` | **`2.00x` / `2.45x` / `2.15x`** | 69 |
| 31 | `job_owasp_control_assessment` | `COMPLETED_WITH_GAPS` | Y | `6,461.7` | `3,464.6` | `4,778.3` | `2,634.0` | `0.54x` / `0.74x` / `0.41x` (`neon` `58s p50` + `verify=6`) | 99 |
| 32 | `job_threat_model_generation` | `COMPLETED_WITH_GAPS` | N | `257.2` | `558.2` | `577.2` | `507.3` | **`2.17x` / `2.24x` / `1.97x`** | 108 |
| 33 | `job_threat_model_report` | `COMPLETED_WITH_GAPS` | N | `141.2` | `117.3` | `120.4` | `157.6` | `0.83x` / `0.85x` / **`1.12x`** | 1 |
| 34 | `job_review_data_indexing` | `COMPLETED_WITH_GAPS` | Y | `291.1` | `550.3` | `662.3` | `OOM` | **`1.89x` / `2.27x` / `FIXED OOM`** | 336 |
| 35 | `job_review_package_assembly` | `COMPLETED_WITH_GAPS` | Y | `74.2` | `152.8` | `92.7` | — | **`2.06x` / `1.25x`** | 222 |
| 36 | `job_document_issue_analysis` | `COMPLETED_WITH_GAPS` | Y | `67.8` | `126.4` | `99.1` | — | **`1.86x` / `1.46x`** | 8 |
| 37 | `job_independent_review_club` | `COMPLETED_WITH_GAPS` | Y | `5,546.2` | `1,082.0` | `1,893.4` | — | `0.20x` / `0.34x` (`14` areas + `186.6 GB` `BN-11`/`12`) | 2 |
| 38 | `job_inference_security_review` | `COMPLETED_WITH_GAPS` | Y | `28,402.0` | `24,604.6` | `79,656.1` | — | `0.87x` / **`2.80x`** (`degraded_after_retry_fault`) | 469 |
| 39 | `job_poc_generation` | **`FAILED`** | Y | `21.4` | `307.5` | `880.6` | — | `FAILED` (`IntegrityError` `BN-20`) | 0 |
| 40 | `job_remediation_planning` | **`FAILED`** | N | `20.0` | `3,418.7` | `2,555.9` | — | `FAILED` (`IntegrityError` `BN-20`) | 0 |
| 41 | `job_remediation_validation` | `NOT_RUN` | N | — | `682.2` | `1,236.9` | — | Blocked by `BN-20` | — |
| 42 | `job_dossier_publication` | `NOT_RUN` | N | — | `820.3` | — | — | Blocked by `BN-20` | — |
| 43 | `job_final_publication_gate` | `NOT_RUN` | N | — | `137.9` | — | — | Blocked by `BN-20` | — |
| 44 | `job_detailed_finding_report` | `NOT_RUN` | N | — | `196.9` | — | — | Blocked by `BN-20` | — |
| 45 | `job_final_report_publication` | `NOT_RUN` | N | — | `273.1` | — | — | Blocked by `BN-20` | — |
| 46 | `job_openvex_export` | `NOT_RUN` | N | — | `660.6` | — | — | Blocked by `BN-20` | — |

---

## 5. Model, Failover & Warm `CopilotClient` Reuse Scorecard

### 5.1 Model & Failover Totals
- **Dispatched Fresh / Reused / Retry Calls:** **`2,159` started (`2,143` completed + `16` orphaned `MODEL_CALL_STARTED` in SIGKILL'd `hunt_review` workers) / `0` memo-reused / `77` retries** (`independent_verifier=33`, `blue_team_refuter=21`, `hypothesis_hunter=16`, other=`7`).
- **`copilot-sdk/gemini-4-neon`:**
  - `2,141` completed calls (`2,082` with served-model receipt + `59` error/timeout receipts): **`2,078 SUCCEEDED` (`97.06%`)**, **`62 FAILED` (`2.90%` — `ModelTokenCapExceeded` + `3` soft cyber refusals + OOM-aborted calls)**, **`1 TIMED_OUT` (`0.05%`, `360,085 ms` in `club_verification`)**.
  - **Latency & Throughput:** `p50 = 58,507 ms` (`59,306 ms` served), `p95 = 193,904 ms`, `max = 360,085 ms`, queue `p95 = 133 ms`; **`138,576,035` input / `14,375,160` output / `5,941,728` cache tokens**; **`86.25` output tok/s** (`$479.05` rate-card est).
- **`copilot-sdk/gemini-4-hydrogen` (Failover Rescue):**
  - **`2 / 2` (`100.0%`) `SUCCEEDED`** (`68,263 ms` & `81,906 ms`, **`128.81` output tok/s**, `86,622` in / `19,344` out tokens, `$0.05` est), rescuing Hunt Club area `deploy` after `gemini-4-neon` hit `cell_budget_exceeded:cell_deadline`.
- **Cyber-Filter Refusals:** **`0` hard HTTP-422s**; **`3` soft HTTP-200 non-JSON refusals (`MODEL_CYBER_FILTER_REJECTED`, `failure_code=no_json_object`)** all in `job_inference_security_review` / `hunt_review` / `hypothesis_hunter` (`15:10:11Z`, `15:16:21Z`, `15:58:54Z`).
- **Run Rate-Card Estimate:** **`$479.10`** (`ISR = $391.17`, `OWASP = $64.27`, `Hunt Club = $21.67`, `DepIntel = $1.57`, `PostBuild = $0.29`, `TargetPlan = $0.12`).

### 5.2 Warm `CopilotClient` Reuse (`client_reused`) by Job, Step & Role
**Run-Wide Warm `CopilotClient` Reuse:** **`1,338 / 2,143 = 62.44%`** (`775` cold starts = `37.56%`, `0` nulls).

| Job | Step | Completed Calls | Terminal Statuses | `client_reused` | Reuse % | Key Role Breakdown |
|---|---|---:|---|---:|---:|---|
| `job_target_analysis_plan` | `inference` | 1 | `1 SUCCEEDED` | `0 / 1` | `0.0%` | single-shot (`0/1`) |
| `job_post_build_security_assessment` | `inference` | 1 | `1 SUCCEEDED` | `0 / 1` | `0.0%` | `build_security_assessor` (`0/1`) |
| `job_dependency_intelligence` | `(unit)` | 19 | `19 SUCCEEDED` | `13 / 19` | **`68.4%`** | `resolver` `5/6` (`83.3%`), `sbom` `8/13` (`61.5%`) |
| `job_owasp_control_assessment` | `validation` | 207 | `207 SUCCEEDED` | `169 / 207` | **`81.6%`** | `control_assessor` `169/207` (`38` cold across 4 cell subprocs) |
| `job_owasp_control_assessment` | `verification` | 222 | `218 OK, 4 FAIL` | `159 / 222` | **`71.6%`** | `independent_reviewer` `159/222` (`63` cold across batch restarts) |
| `job_independent_review_club` | `club` | 108 | `108 SUCCEEDED` | `25 / 108` | **`23.1%`** | `inside_out` `0/14` (`0%`), `challenger` `1/20` (`5%`), `lead` `14/60` (`23.3%`), `outside_in` `10/14` (`71.4%`) |
| `job_inference_security_review` | `(triage/plan)` | 8 | `8 SUCCEEDED` | `3 / 8` | `37.5%` | `lead_triager` `3/7` (`42.9%`), `hunt_planner` `0/1` |
| `job_inference_security_review` | `club_verification` | 334 | `333 OK, 1 T/O` | `251 / 334` | **`75.1%`** | `independent_verifier` + `blue_team_refuter` (`87/87` props verified) |
| `job_inference_security_review` | `hunt_review` | 601 | `583 OK, 18 FAIL` | `383 / 601` | **`63.7%`** | `hunter` `44/98` (`44.9%`), `blue` + `verifier` + `judge` (OOM restart reset pool) |
| `job_inference_security_review` | `lead_review` | 642 | `602 OK, 40 FAIL` | `335 / 642` | **`52.2%`** | `red_team_analyst` `124/242` (`51.2%`), `judge` `16/28` (`57.1%`) |

---

## 6. Prioritized Wave-2 Parallelization, I/O & Reliability Roadmap (`BN-01` .. `BN-20`)

### P0 — Unblock End-to-End Completion & Eliminate Multi-Hour Critical-Path Waste (`~4.5–5.5h` Wall Savings)
1. **`BN-15` (Fix `/appsecreview.slice/appsecreview-services.slice/memory.max = 8.00 GiB` -> `>=16–18 GiB`):**
   - **Impact:** Directly caused both memcg OOM kills of `hunt_review.teams` (`7.27 GiB` container RSS + `0.73 GiB` siblings = `8.00 GiB`) despite `code-location-1` `mem_limit: 14g` and `20.0 GiB` `/appsecreview.slice` on a `31 GiB` host.
2. **`BN-20` (Fix `runner.py:1052` `degraded_after_retry_fault` Cascade & `accepted_review.py:354` Handoff Contract):**
   - **Impact:** Discarded `5.35h` of valid `lead_review` (`62` claims) + `club_verification` (`87` verified propositions) + `92` spooled `hunt_review` claims and crashed `poc_generation` & `remediation_planning` (`IntegrityError: accepted review handoff lacks a review handoff reference`).
   - **Fix:** Route lane OOM/subprocess faults in `hunt_review`/`lead_review` into `job.py:1079` `lane_failure()` (recovering spooled `settled_done` claims) so `merge.claims` merges surviving lanes and emits a valid `inference-review-handoff.json`; ensure `build_degraded_unit_output()` satisfies downstream `ArtifactRef` contracts when `JOB_DEGRADED_PROCEED_WITH_GAPS` fires.
3. **`BN-11` + `BN-18` + `BN-19` (Eliminate `1.714 TB` `rchar` / `681.45M` `syscr` & `89.2m` Single-Threaded Post-LLM Finalization/Sealing):**
   - **Impact:** `RetrievalCore` opened all `143` SQLite shards per `find`/`trace` (`route_cache_hit=null/false`), driving **`1,714.30 GB` `rchar`**. After 100% of `lead_review` LLM calls ended at `~21:08Z`, `_finalize_streaming_package` (`teams.py:7557 -> 7244`) burned **`58.25m` (`+307.4 GB` `rchar`, `+21,725` queries)** while holding `19` idle `copilot` daemons (`2.14 GiB` RSS), and `_seal()` (`teams.py:3996 -> 4160`) immediately burned **another `30.92m` (`+189.1 GB` `rchar`, `+12,300` queries)** re-running `_reconcile_team` from scratch!
   - **Fix:** (a) Reuse `team.obligations` in `_seal()` instead of calling `_reconcile_team` a 3rd time (`-30.9m` immediately); (b) memoize `RetrievalCore` entity/trace lookups across rounds & packages and build an in-memory `(index_kind, identity_prefix/file_path) -> shard_ids` router + leading `entities(identity)` index (`58.3m -> <15s`, cutting `1.71 TB` `rchar` by `>95%`); (c) exit `_lane_worker_pools` *before* `_finalize_streaming_package` (`-2.14 GiB` RSS).
4. **`BN-14` + `BN-16` + `BN-17` (Decouple `club_verification` from the 2-Op `inference_teams` Pool & Bound Role Daemons):**
   - **Impact:** `club_verification` held 1 of 2 `inference_teams` Dagster op slots for **`135.8m` (`8,147.5s`)** without using `CrossLaneTeamSemaphore`, blocking `lead_review.teams` from starting for `2.26 hours` while `team-00..03` sat idle! Meanwhile each worker spawned ~5 role-isolated CLI daemons (`27` daemons), and `degraded_after_retry_fault` omitted `lane_hunt_completed.json`, leaving solo `lead_review` unboosted at `4/8` slots.
   - **Fix:** Raise `inference_teams` op pool `2 -> 3` (or give `club_verification` its own pool), write `lane_<lane>_completed.json` in `finally:` on degraded exit so surviving lanes boost `4 -> 8`, and pool `CopilotClient` daemons by `(model, tool_policy)` across roles (`27 -> <=10` daemons).

### P1 — Unlock Major DAG & Intra-Job Parallelism (`~2.0–2.8h` Additional Critical-Path Savings)
5. **`BN-04` (Decouple SAST-Blind `job_independent_review_club` from OWASP & Split ISR Entry Barriers):**
   - **Impact:** Hunt Club (`92.4m`) is SAST/OWASP-blind by charter yet waited `107.7m` on `job_owasp_control_assessment` via RDI/DocIssue; then ISR `lead_review`/`hunt_review` waited `92.4m` on Hunt Club even though only `club_verification` consumes `verifier_handoffs`. Running Hunt Club on a lightweight source/code-graph RDI manifest in parallel with OWASP + starting `lead_review`/`hunt_review` parallel to `club_verification` removes **`~92.4m`** directly from the critical path.
6. **`BN-10` + `BN-07` + `BN-08` (Scale OWASP `verification` `6 -> 10–12` Workers, Share Read-Only Resolver, Dynamic Work-Queue `validation`):**
   - **Impact:** OWASP took `6,461.7s` (`107.7m`, `14.5%` of CP): `verification` spent `4,380s` (`67.8%`) at hardcoded `verify_workers=6` using only `1.78 / 14 GiB` RSS (`12.7%`); `validation` lost `336.5s` to static `cell_01` skew; `_warm_resolver` loaded `3.15 GB` 5 times (`15.88 GB`). Scaling `verify_workers` + work-stealing cuts OWASP by **`~40–50m`**.
7. **`BN-09` + `BN-12` (Worker-Slot Persistent `CopilotClient` Pool in Hunt Club + Memoize `area_id` Queries + Pipeline `reconcile_reanalysis_b1`):**
   - **Impact:** Hunt Club `client_reused` was only **`23.1%` (`25/108`)** because `club_inside_out_reviewer` (`0/14`) and `club_blue_challenger` (`1/20`) tore down clients per area/cell, while `reconcile_reanalysis_b1` starved `CrossLaneTeamSemaphore(8)` to `1–2` active LLM slots for `35+m`.

### P2 — SAST, Build, CodeQL & Dagster Spawn Polish (`~15–22m` Pre-Review Savings)
8. **`BN-01` (Coalesce Micro-Unit Dagster Subprocesses / Forkserver):** `~14.5s` cold-spawn per unit turned `<10s` fast-skips (`ci_configuration`, `profile_data`, `test_coverage`, `binary_evidence`) into `58–294s`, added `87.9%` overhead to critical-path `source_history_analysis` (`39.7s` work -> `328.1s`), and burned `143.6s` on 10 `16ms` degraded ISR steps.
9. **`BN-06` (Subsumed Python CodeQL DB + Batched `codeql database run-queries`):** `job_codeql_analysis` (`1,270.8s`) spent `613.1s` in Python `guards.ql` (`252` rows) + `5 × 48.6s = 243.1s` cold JVM `DataFlow` startups across 3 duplicate Python scopes (`root`, `camera-firmware`, `web`).
10. **`BN-02` + `BN-03` + `BN-05` + `BN-13`:** Drop `image_pin_verification` `schedule_after=("job_model_connectivity",)` (`-57.3s` CP); parallelize `review_prioritization` & `code_graph_index` (`-134.1s` CP); parallelize `assemble_lead_packages` with `plan_hunt_campaign` (`-225.7s` ISR CP); keep raw `297.7 MiB` DWARF `export.bin` + duplicate `152 MiB` AST JSONL in scratch `work/` instead of sealed `out/`.
