# Wave-2 (`2026-12-18-0001` @ `246d15a11`) Final 46-Job Performance Gains & Wave-3 Parallelization Presentation

## 1. Executive Run & Terminal Summary
- **Application / Dagster Run:** `2026-12-18-0001` / `9b3a6213-5f28-4128-b9bc-3840f8c95f95` (`copilot-prod-neon-hydrogen`, git `246d15a11`, config SHA `a3be0bbcaa3c44bd83bf0521880e376e84f5e4b3a76e3db700cd3ebc64402dec`, source SHA `4a46e1113399128a3ba471be5f691900a48889bd03b66f289eb20ef60fa6c310`)
- **Terminal State:** `FAILURE` at **`711.3m` (`42,678s`, critical path `42,186.9s`)** (`2026-12-18T02:30:11Z -> 14:21:30Z`), followed by `wave1_error_state` (`56cc1d58`, `SUCCESS` in `1.8m`, `no active run`).
- **Job Completion (`42/46` attempted, `41` succeeded/completed vs `36` in `2026-12-17-0002`):** `8 SUCCEEDED`, `32 COMPLETED_WITH_GAPS`, `1 NOT_APPLICABLE`, `1 FAILED` (`job_dossier_publication` @ `86.45s`), `4 NOT_RUN` (`job_detailed_finding_report`, `job_openvex_export`, `job_final_publication_gate`, `job_final_report_publication` halted by `fail_fast.py`).
- **Net Wall-Clock Win:** Completed **all 3 heavy post-ISR LLM/compile jobs** (`job_poc_generation` `43.2m`, `job_remediation_planning` `41.8m`, `job_remediation_validation` `55.4m` — `2.34h` of work that crashed/never ran in `12-17`) and **still finished `38.5m` faster overall (`711.3m` vs `749.8m`)**, and **`139.5m` (`2.33h`) ahead of `12-17` at `ISR` exit (`610.3m` vs `749.8m`)**.
- **Model & Concurrency Totals (`caught_up @ seq 214173`):** `5,775` fresh calls (`706` retries) -> **`5,540 SUCCEEDED`** (`4,938` `gemini-4-neon` + `602` `gemini-4-hydrogen`), `203 TIMED_OUT` (`3.5%`), `32 FAILED` (`0.55%`); `438.86M+` in / `32.69M+` out / `14.52M+` cache tokens; `692,681.5s` (`192.4h`) summed call latency compressed into `36,450.9s` (`10.13h`) dispatch wall (**`19.0x` run-wide LLM concurrency**); rate-card est `$1,179.68` (`$10.44` / confirmed finding).
- **Published Effectiveness Funnel:** `raw_sast=1,422 -> in_scope=1,237 (87.0% vs 67.9%) -> triaged=322 -> packages=138 -> analyzed_claims=173 -> verified_claims=136 -> confirmed_findings=113 -> poc_published=64 -> remediation_generated=171 -> remediation_validated=124` (vs `12-17` stalling at `review_packages=148` with `degraded-scores-and-findings.json`).
- **Post-Run Orphan Verification (100% Clean):** `code-location-1`: **`0` `copilot-runtime` daemons**, `4` baseline PIDs (`28` FDs, `463.9 MB` RSS); Docker: only `5` healthy core services (`0` leftover `codeql`/`build` containers); WSL host: **`0` orphan processes**.

---

## 2. Verification Scorecard: All 6 Wave-2 (`246d15a11`) Wins vs `2026-12-17-0002`

| Wave-2 Change | `2026-12-17-0002` (`141111f8`) | `2026-12-18-0001` (`246d15a11`) | Verified Delta / Verdict |
| --- | --- | --- | --- |
| **1. CodeQL `3->1` Python + `--precompiled` (`BN-06`)** | `cpp` export `255.42s`, `js` `154.60s`, `5` scopes; job `1,270.79s` (`7` gaps) | `cpp` **`115.19s` (`2.22x`)**, `js` **`66.25s` (`2.33x`)**, `3` scopes, `151/151` obs; job `2,056.05s` (`10` gaps) | **Export batching `2.2–2.3x` faster**; exposed **`BN-W3-01`**: `[9/9] Guards.ql` on merged Python DB thrashed `84.91 GB` disk R/W on `ram_mb=2560` -> `1800s` timeout |
| **2. Semgrep/OpenGrep `third_party/` Exclusion** | `opengrep` `28.41s` (`473`), `semgrep` `20.80s` (`412`); gaps `443`; `1,231` RDI pkgs; `67.9%` in-scope | `opengrep` **`16.38s` (`1.73x`, `242`)**, `semgrep` **`16.38s` (`1.27x`, `242`)**; gaps **`121` (`-72.7%`)**; **`830` pkgs (`-32.6%`)**; **`87.0%` in-scope (`+19.1 pp`)** | **Verified clean SAST noise cut** across evidence collection, RDI, and ISR triage |
| **3. OWASP `verify_workers=10` + `N->N/2` Split-Retry (`BN-10`)** | `5.79x` verifier concurrency; `4` `ANOM-004` cap failures; verify gaps `44` (`99` total); `6,461.70s` (`222` calls) | **`9.28x` concurrency (`+60.3%`)**; **`5/5` `ModelTokenCapExceeded` split-retried (`0` failed)**; verify gaps **`29` (`-34.1%`, `87` total)**; `79.5%` reused; `9,203.18s` (`548` calls) | **Throughput `+60.3%` & `0` cap losses**; wall clock grew only from `2.66x` verifier work in `1` monolithic step (**`BN-W3-02`**) |
| **4. Bounded `_CopilotWorkerPool(<=6)` + Hydrogen Failover** | Hunt Club `5,546.24s`, `23.1%` reused, `28` daemons, `87` props; `ISR` `61.3%` reused | Hunt Club **`1,863.05s` (`2.98x`, `-61.4m`)**, **`73.8%` reused (`+50.7 pp`)**, **`7` peak daemons**, **`99` props**; `ISR` **`82.05%` reused**; `7` `content_filter` rescued on Hydrogen (`602` ok); daemons `17 -> 0` | **Massive `2.98x` Hunt Club win & zero daemon leaks** |
| **5. `RetrievalCore` Router + `entities(identity)` + `warrants.py` Memo (`BN-05`)** | `0/46` indexed CPG shards (`6,922` gaps); `1,563` query timeouts (`1.18%`); `1.714 TB` `rchar` (`~1,081 MB/call`); **`89m` (`5,340s`)** `lead_review` tail; `55` `ExecutionLimit` | **`28/28` indexed shards (`97` gaps, `-98.6%`)**; **`6` timeouts (`0.0053%`, `-99.62%` / `222x`)**; **`~1.00 TB` ISR `rchar` (`~242 MB/call`, `4.46x` less/call)**; **`50.13s` `lead_review` tail (`106.5x`, `-88.2m`)**; **`0` `ExecutionLimit`** | **`106.5x` post-LLM tail speedup & `-99.62%` timeout collapse** |
| **6. 3-Slot `inference_teams` + `5e023b32b` Config Inheritance** | `lead_review` starved `120.4m` (`8,208s` lag); `ISR` `28,401.98s`; `poc_gen` (`21.35s`) & `rem_plan` (`19.99s`) **`FAILED`** | `lead_review` started in **`560s` (`14.7x`)**; `club_verif` **`1.36x`**; `ISR` **`20,236.36s` (`1.40x`, `-136.1m`; `3.94x` vs `12-13`)**; `poc_gen` (`64`), `rem_plan` (`171`, `1.36x` vs `12-08`), `rem_val` (`124`) **all completed** | **`-136.1m` on `ISR` & unblocked entire post-ISR pipeline up to `job_dossier_publication`** |

---

## 3. Exact Terminal Failure Root Cause (`BUG-W3-01`: `job_dossier_publication`)
- **Step / Exception:** `dossier_publication__dossiers__create` (`86.45s`, `241` dossiers planned, `fault_context_id: 6cd83456699341e7a2863b195c207da6`):
  `appsec_review.review.models.IntegrityError: dossier finding cites relations absent from the accepted projection`
- **Exact Defect (`src/appsec_review/reporting/dossiers.py:619-624`):**
  ```python
  cited = set(finding.get("direct_evidence", ())) | set(finding.get("analyst_assessed_evidence", ()))
  by_id = {row["relation_id"]: row for row in relations}
  if not relations and kind == DossierKind.POC and finding.get("state") == "supported" and claim.get("cohort") == "independent_review_club":
      cited = set()
  if not cited <= set(by_id):
      raise IntegrityError("dossier finding cites relations absent from the accepted projection")
  ```
- **Why It Triggered Now:** `12-17` died at `job_poc_generation`/`job_remediation_planning`, so `job_dossier_publication` never ran on Wave-1/Wave-2's `independent_review_club` (`99` propositions) + `113` confirmed findings (`241` dossiers). Line `621` only exempts `not relations and kind == DossierKind.POC and finding["state"] == "supported" and cohort == "independent_review_club"`. Whenever a `CONFIRMED_FINDING` / `REMEDIATION` dossier, a `confirmed` Hunt Club finding, or a finding with non-empty `relations` cites an `analyst_assessed_evidence` / `direct_evidence` ID omitted from the accepted `relations` slice, `cited <= set(by_id)` raises `IntegrityError`, causing `fail_fast.py` to abort the final 4 independent/downstream jobs (`job_detailed_finding_report`, `job_openvex_export`, `job_final_publication_gate`, `job_final_report_publication`).
- **Fix:** Either ensure the dossier loader projects all `direct_evidence | analyst_assessed_evidence` relation rows for every accepted finding/cohort, or intersect `cited & set(by_id)` while recording an explicit dossier gap/absence reason instead of raising a fatal `IntegrityError` that kills unrelated exports (`job_openvex_export`, `job_detailed_finding_report`).

---

## 4. Ranked Wave-3 Parallelization & Reliability Roadmap (Projected **`711m -> ~390–420m` = `~6.5–7.0h` Full 46/46**)

1. **`P0 — BUG-W3-01` (`dossiers.py:619-624` Projection Integrity Fix + Decouple `fail_fast` Across Sibling Exports):**
   - Unblocks `46/46` completion (`job_dossier_publication`, `job_detailed_finding_report`, `job_openvex_export`, `job_final_publication_gate`, `job_final_report_publication`, ~`15m` tail).
2. **`P1 — BN-W3-03` (Elastic `analysis` <-> `judging` Worker Reallocation in `ISR` `StreamingAdjudication`):**
   - In `lead_review`, `25–72` items queued behind `8` `analysis` workers for `210m` while `10–16` of `16` `judging` slots sat idle (`judging_inbox=0`); in `hunt_review`, `analysis` sat 100% idle for the final `76m` while `36–41` items queued behind `16` `judging` workers. Sharing one elastic concurrency budget per lane projects **`~35–42%` (`-110 to -130m`) off `ISR` (`337m -> ~210m`)**.
3. **`P1 — BN-W3-02` (Shard `OWASP` `verification/independent_review` into `4` Pipelined Cells `verify_cell_01..04`):**
   - `independent_review` ran `548` calls (`18.36h` latency) inside `1` monolithic step (`118.7m`). Sharding into `4` step cells pipelined directly off `validation/cell_01..04` (`4 x 6` daemons) projects **`118.7m -> ~30m` (`-88m` critical-path savings)**.
4. **`P1 — BN-W3-04` (Raise `job_remediation_validation` Concurrency `max_workers: 4 -> 12` / `2` Cells + Unblock `job_openvex_export` Early):**
   - `job_remediation_validation` ran single-step at `max_workers=4` (`4` daemons, `~2.7` calls/min -> `55.4m`) while the host was 95% idle and gated all 5 publication jobs. Sharding into `2` cells (`12` workers) cuts `55.4m -> ~18m` (**`-37m` saved**).
5. **`P2 — BN-W3-01` (Dynamic RAM/Threads for Merged Python CodeQL Export: `ram_mb: 2560 -> 8192`, `threads: 3 -> 8`):**
   - Eliminates `84.91 GB` disk spill thrashing on `[9/9] Guards.ql` and `1800s` timeout, cutting `job_codeql_analysis` **`2,056s -> ~520s` (`-25.6m` saved, `3.95x` speedup)** and recovering full Python guard export coverage (`gaps: 10 -> 0–7`).
6. **`P3 — BN-W3-05` (`job_poc_generation` Output Schema Tightening):**
   - `12` of the run's `13` `ModelOutputError` retries occurred in `job_poc_generation/write/poc_writer`; tightening structured-output schema constraints eliminates ~`20m` of retry latency.

---

## 5. Complete 46-Job Wall-Clock & Status Ledger (`12-08`, `12-13`, `12-16`, `12-17` vs `12-18`)

| # | Job ID | `12-08` (s) | `12-13` (s) | `12-16` (s) | `12-17` (s / status) | `12-18` (s / status) | Speedup vs `12-17` | Key Wave-2 Observation |
| --- | --- | ---: | ---: | ---: | --- | --- | ---: | --- |
| 1 | `job_model_connectivity` | 47.17 | 57.28 | 53.06 | 57.18 (`SUCCEEDED`) | 56.36 (`SUCCEEDED`) | `1.01x` | Neon + Hydrogen verified |
| 2 | `job_image_pin_verification` | 48.69 | 64.06 | 52.87 | 57.29 (`SUCCEEDED`) | 57.35 (`SUCCEEDED`) | `1.00x` | Image pins verified |
| 3 | `job_target_acquisition` | 44.55 | 75.97 | 51.48 | 54.08 (`SUCCEEDED`) | 56.04 (`SUCCEEDED`) | `0.97x` | Target snapshot acquired |
| 4 | `job_review_intake` | 59.10 | 89.31 | 68.75 | 71.41 (`SUCCEEDED`) | 73.10 (`SUCCEEDED`) | `0.98x` | Intake manifest accepted |
| 5 | `job_target_catalog` | 100.85 | 129.27 | 113.32 | 115.33 (`CWG`) | 117.96 (`CWG`) | `0.98x` | `10` gaps |
| 6 | `job_binary_evidence_indexing` | 77.37 | 59.95 | 56.73 | 58.52 (`N/A`) | 59.72 (`N/A`) | `0.98x` | `NOT_APPLICABLE` |
| 7 | `job_build_environment_analysis` | 37.88 | 80.96 | 73.38 | 71.32 (`SUCCEEDED`) | 71.03 (`SUCCEEDED`) | `1.00x` | Clean |
| 8 | `job_ci_configuration_analysis` | 269.27 | 342.56 | 338.12 | 293.62 (`SUCCEEDED`) | 302.43 (`SUCCEEDED`) | `0.97x` | Clean |
| 9 | `job_source_history_analysis` | 417.04 | 498.57 | 371.02 | 328.08 (`CWG`) | 337.99 (`CWG`) | `0.97x` | Stable |
| 10 | `job_target_analysis_plan` | 111.10 | 138.76 | 197.18 | 164.14 (`CWG`) | 168.69 (`CWG`) | `0.97x` | `1` Neon call `SUCCEEDED` |
| 11 | `job_project_build` | 487.12 | 516.22 | 872.03 | 352.78 (`SUCCEEDED`) | 352.16 (`SUCCEEDED`) | `1.00x` | `2.48x` vs `12-16` |
| 12 | `job_evidence_collection` | 399.50 | 522.69 | 748.15 | 388.51 (`CWG`) | 389.57 (`CWG`) | `1.00x` | `opengrep` **`1.73x`**, `semgrep` **`1.27x`**, gaps **`443->121` (`-72.7%`)** |
| 13 | `job_language_build` | 121.66 | 149.43 | 133.85 | 117.48 (`CWG`) | 122.33 (`CWG`) | `0.96x` | `14` gaps |
| 14 | `job_artifact_indexing` | 62.88 | 76.27 | 68.61 | 65.23 (`CWG`) | 65.00 (`CWG`) | `1.00x` | `30` gaps |
| 15 | `job_cpp_compiled_analysis` | 1,540.33 | 1,832.78 | 777.90 | 417.87 (`CWG`) | 425.15 (`CWG`) | `0.98x` | `3.62x` vs `12-08` |
| 16 | `job_sanitizer_build` | 775.38 | 861.25 | 385.33 | 211.92 (`SUCCEEDED`) | 218.12 (`SUCCEEDED`) | `0.97x` | `0` gaps |
| 17 | `job_tree_sitter_ast` | 786.46 | 873.02 | 419.62 | 214.22 (`CWG`) | 221.99 (`CWG`) | `0.96x` | `202` gaps |
| 18 | `job_artifact_security_analysis` | 1,976.59 | 1,872.17 | 398.51 | 226.95 (`CWG`) | 235.59 (`CWG`) | `0.96x` | `peelf`/`blint` clean |
| 19 | `job_debug_symbol_indexing` | 1,553.53 | 2,309.80 | 428.91 | 238.24 (`CWG`) | 245.51 (`CWG`) | `0.97x` | DWARF gaps `158->154` |
| 20 | `job_profile_data` | 763.78 | 792.52 | 320.22 | 166.54 (`CWG`) | 170.20 (`CWG`) | `0.98x` | `3` gaps |
| 21 | `job_test_coverage` | 763.63 | 812.51 | 348.05 | 181.69 (`CWG`) | 185.59 (`CWG`) | `0.98x` | `3` gaps |
| 22 | `job_change_context_analysis` | 1,218.23 | 1,041.43 | 163.16 | 130.38 (`CWG`) | 131.60 (`CWG`) | `0.99x` | `9.26x` vs `12-08` |
| 23 | `job_clang_static_analysis` | 473.90 | 474.15 | 250.46 | 166.38 (`CWG`) | 166.37 (`CWG`) | `1.00x` | `2` gaps |
| 24 | `job_cpp_symbol_index` | 349.76 | 359.64 | 191.53 | 109.09 (`CWG`) | 106.99 (`CWG`) | `1.02x` | `2` gaps |
| 25 | `job_dependency_intelligence` | 476.21 | 510.57 | 962.14 | 858.71 (`CWG`) | **774.28** (`CWG`) | **`1.11x`** | `-84.4s`; `20/20` Neon calls `SUCCEEDED`, `0` retries |
| 26 | `job_post_build_security_assessment` | 275.68 | 697.23 | 529.68 | 392.40 (`CWG`) | 416.62 (`CWG`) | `0.94x` | `1` Neon call `SUCCEEDED` |
| 27 | `job_codeql_analysis` | 3,163.76 | 3,708.37 | 2,386.58 | 1,270.79 (`CWG`) | 2,056.05 (`CWG`) | `0.62x` | `cpp`/`js` export **`2.22x`/`2.33x`**; **`BN-W3-01`** `Guards.ql` RAM spill @ `2560MB` |
| 28 | `job_review_prioritization` | 250.54 | 307.84 | 166.85 | 134.13 (`CWG`) | 134.71 (`CWG`) | `1.00x` | Gaps **`39->23` (`-41.0%`)**, `397` items |
| 29 | `job_code_graph_index` | 277.44 | 375.05 | 273.52 | 196.89 (`CWG`) | **195.16** (`CWG`) | **`1.01x`** | Gaps **`6,922->97` (`-98.6%`)**; `28/28` shards indexed |
| 30 | `job_security_tagging` | 409.55 | 500.74 | 438.92 | 204.48 (`CWG`) | **200.18** (`CWG`) | **`1.02x`** | Gaps **`69->51` (`-26.1%`)** |
| 31 | `job_owasp_control_assessment` | 3,464.57 | 4,778.34 | 2,633.98 | 6,461.70 (`CWG`) | 9,203.18 (`CWG`) | `0.70x` | `9.28x` concurrency (`+60.3%`), `5/5` split-retried, verify gaps **`44->29`** (**`BN-W3-02`**) |
| 32 | `job_threat_model_generation` | 558.18 | 577.19 | 507.27 | 257.19 (`CWG`) | **249.28** (`CWG`) | **`1.03x`** | Gaps `108->102` |
| 33 | `job_threat_model_report` | 117.34 | 120.43 | 157.55 | 141.23 (`CWG`) | **130.26** (`CWG`) | **`1.08x`** | `1` gap |
| 34 | `job_review_data_indexing` | 550.26 | 662.30 | — | 291.13 (`CWG`) | 292.49 (`CWG`) | `1.00x` | Gaps **`336->282`**, shards **`125->105`**, corr **`1,615->1,044`** |
| 35 | `job_review_package_assembly` | 152.79 | 92.67 | — | 74.22 (`CWG`) | **65.25** (`CWG`) | **`1.14x`** | Packages **`1,231->830` (`-32.6%`)** |
| 36 | `job_document_issue_analysis` | 126.44 | 99.14 | — | 67.84 (`CWG`) | **65.07** (`CWG`) | **`1.04x`** | `8` gaps |
| 37 | `job_independent_review_club` | 1,081.96 | 1,893.36 | — | 5,546.24 (`CWG`) | **1,863.05** (`CWG`) | **`2.98x`** | `run_teams` **`3.08x` (`-61.4m`)**, reused **`23.1%->73.8%`**, daemons **`28->7`**, **`99` props** |
| 38 | `job_inference_security_review` | 24,604.62 | 79,656.11 | — | 28,401.98 (`CWG`) | **20,236.36** (`CWG`) | **`1.40x`** | **`-136.1m`** (`3.94x` vs `12-13`), `warrants` tail **`89m->50.1s` (`106.5x`)**, **`113` confirmed findings** |
| 39 | `job_poc_generation` | 307.50 | 880.57 | — | 21.35 (**`FAILED`**) | **2,590.09** (`CWG`) | **Unblocked** | **`64` PoCs published**, `75.7%` reused, `1` Hydrogen failover |
| 40 | `job_remediation_planning` | 3,418.65 | 2,555.93 | — | 19.99 (**`FAILED`**) | **2,509.82** (`CWG`) | **Unblocked** | **`1.36x` vs `12-08`**, **`171` remediations**, `78.3%` reused, `0` failed calls |
| 41 | `job_remediation_validation` | 682.18 | 1,236.88 | — | `NOT_RUN` | **3,324.76** (`CWG`) | **Unblocked** | **`124` validated**, `74.0%` reused, `0` timeouts (**`BN-W3-04`**: `max_workers=4`) |
| 42 | `job_dossier_publication` | 820.30 | — | — | `NOT_RUN` | **86.45** (**`FAILED`**) | — | **`BUG-W3-01`**: `dossiers.py:624` `IntegrityError` (`241` dossiers planned) |
| 43 | `job_detailed_finding_report` | 196.88 | — | — | `NOT_RUN` | `NOT_RUN` | — | Halted by `fail_fast` after `job_dossier_publication` |
| 44 | `job_openvex_export` | 660.63 | — | — | `NOT_RUN` | `NOT_RUN` | — | Halted by `fail_fast` after `job_dossier_publication` |
| 45 | `job_final_publication_gate` | 137.90 | — | — | `NOT_RUN` | `NOT_RUN` | — | Halted by `fail_fast` after `job_dossier_publication` |
| 46 | `job_final_report_publication` | 273.08 | — | — | `NOT_RUN` | `NOT_RUN` | — | Halted by `fail_fast` after `job_dossier_publication` |
