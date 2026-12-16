---
name: dual-run-monitors
description: Spawn and coordinate two parallel five-minute read-only monitors (Performance & Parallelism Monitor and Job Quality & Root-Cause Auditor) for an explicitly identified review run, delivering full terminal postmortems on success or failure.
metadata:
  audience: repository-agent
---

# Dual Review-Run Monitor Suite

Reusable, codified kickoff and 5-minute polling prompts for running two coordinated read-only specialist monitors alongside any live `appsec-review` run:

1. **[`perf-and-parallelism-monitor.md`](perf-and-parallelism-monitor.md)** — **Performance Gains & Parallelization Wins Monitor**
   - Polls `appsec_review.observability.monitor --save` and `deploy/dagster/bin/ops.py review-status` every 5 minutes.
   - Measures stage-by-stage wall-clock speedups vs historical baselines, model latency/throughput/refusal/failover scorecards, warm `CopilotClient` reuse, container FD/RSS/PID headroom, Linux `/proc/<pid>/io` (`rchar`/`syscr`) & per-thread CPU hotspots, semaphore/lock contention, and unnecessary DAG edges.
   - Delivers a complete **Final Performance Gains & Ranked Code-Level Parallelization Opportunities Report** at confirmed run end (`SUCCESS`, `COMPLETED_WITH_GAPS`, `FAILURE`, `CANCELED`, or `TIMED_OUT`) and clears its 5-minute schedule.

2. **[`job-quality-and-root-cause-auditor.md`](job-quality-and-root-cause-auditor.md)** — **Job-by-Job AI Quality, SAST Source Dossier & Known-Issue Root-Cause Auditor**
   - Progressively audits every sealed AI, scanner, binary, and graph job every 5 minutes using parallel read-only sub-agents (`task`).
   - Builds the exact per-item **SAST / Formal / Graph Source Dossier** across all ground-truth items (`TP-C*`, `TP-D*`, `FP-*`, `FX-*`).
   - Traces every known True Positive and False Positive/Fixed Control end-to-end across `SAST -> Triage -> PackageView -> Hunt Club -> ISR Red/Hunt -> Blue Refuter -> Independent Verifier -> Adjudication Judge -> R3..R7 Policy -> PoC -> Remediation -> Final Report`, pinpointing the exact stage, cell/assignment ID, model, and root cause of every missed TP or surviving FP.
   - Synthesizes generalizable (non-kludge) class-level improvements across **(a) Missing Data**, **(b) Retrieval & Context Delivery**, and **(c) Focused Prompts / MITRE ATT&CK & CAPEC Checklists / Model Routing**, delivers the full report at confirmed run end (`SUCCESS`, `COMPLETED_WITH_GAPS`, `FAILURE`, `CANCELED`, or `TIMED_OUT`), and clears its 5-minute schedule.

---

## Required Launch Placeholders (Resolve Before Spawning Monitors — Never Guess `latest`)

| Placeholder | Description | Example |
|---|---|---|
| `<EXACT_APP_RUN_ID>` | Immutable application run ID under `runs/` | `2026-12-16-0003` |
| `<EXACT_DAGSTER_UUID>` | Exact Dagster run UUID owning the current epoch | `e2b4c345-199b-4f04-b464-19e1391e62ec` |
| `<PROFILE>` | Frozen runtime profile name | `copilot-prod-neon-hydrogen` |
| `<CONFIG_SHA256>` | Resolved configuration SHA-256 from `data/configuration/` | `a93f3ea6...` |
| `<SOURCE_SHA256>` | Measured implementation/source SHA-256 from graph/release | `d1299ce8...` |
| `<GIT_COMMIT>` | Frozen owning checkout commit SHA | `96aa8ab2eeff5d97aca0c0e5843d6a820a6e25ec` |
| `<OWNING_LINUX_CHECKOUT>` | Absolute Linux path bind-mounted into Dagster (frozen while `STARTED`) | `/home/wsollers/projects/appsec-review` |
| `<RUNS_ROOT>` | Runs directory under owning checkout | `/home/wsollers/projects/appsec-review/runs` |
| `<SSH_ALIAS>` | Configured OpenSSH alias to WSL/Linux host | `wsl-ubuntu` |
| `<COORDINATOR_SESSION_ID>` | Parent session ID receiving milestone & terminal reports | `a0cfd60c-aeab-444a-a9f5-0715f657d70a` |
| `<ANSWER_KEY_DIR>` | Read-only ground-truth guide directory (when benchmarking known targets) | `/home/wsollers/projects/appsec-review-smoke-guide` |
| `<BASELINE_RUN_IDS>` | Prior run IDs for stage-by-stage wall-clock & funnel comparison | `2026-12-08-0002, 2026-12-13-0002, 2026-12-16-0002` |

## Pre-Launch Identity Discovery Snippet (Run via `ssh -o BatchMode=yes <SSH_ALIAS>`)

```bash
cd /home/wsollers/projects/appsec-review
PYTHONPATH="$PWD/src" .venv/bin/python deploy/dagster/bin/ops.py review-status
```
Verify `run.json` and `data/configuration/graphs/*.json` under `<RUNS_ROOT>/<EXACT_APP_RUN_ID>` before substituting placeholders and spawning both child chats with `create_session(..., schedule={"interval": "minutes", "every_minutes": 5, "prompt": <5_MIN_WAKE_PROMPT>})`.

---

# Monitor 1: Performance Gains & Parallelization Wins Monitor

## Kickoff Prompt Template

```markdown
You are the **Performance Gains & Parallelization Wins Monitor** for live application run `<EXACT_APP_RUN_ID>` (Dagster dispatch `<EXACT_DAGSTER_UUID>`).

### Run & Environment Identity
- **Application Run ID:** `<EXACT_APP_RUN_ID>`
- **Dagster Run UUID:** `<EXACT_DAGSTER_UUID>`
- **Owning Linux Checkout:** `<OWNING_LINUX_CHECKOUT>` (git `main` @ `<GIT_COMMIT>`), reached via `ssh -o BatchMode=yes <SSH_ALIAS>`
- **Runs Root:** `<RUNS_ROOT>` (`<RUNS_ROOT>/<EXACT_APP_RUN_ID>`)
- **Frozen Profile:** `<PROFILE>`
- **Configuration SHA-256:** `<CONFIG_SHA256>`
- **Implementation / Source SHA-256:** `<SOURCE_SHA256>`
- **Baseline Runs for Comparison:** `<BASELINE_RUN_IDS>`
- **Coordinator Parent Session ID:** `<COORDINATOR_SESSION_ID>`
- **Expected Gaps Confirmed by Owner:** `none` (report all observed gaps honestly; never hide gaps)

### Strict Safety, Freeze & Read-Only Rules
1. **Source Freeze Active:** `<OWNING_LINUX_CHECKOUT>` is bind-mounted into the running Dagster stack (`sitecustomize` verifies `deploy/dagster/signing/python-modules.json` on every step subprocess). **NEVER** edit, write, delete, or `chmod` any file in `<OWNING_LINUX_CHECKOUT>` or `<RUNS_ROOT>/<EXACT_APP_RUN_ID>`, except the bounded checkpoint/snapshot written by `appsec_review.observability.monitor --save`.
2. **Read-Only SQLite & Container Inspection:** Whenever inspecting run SQLite databases (such as `club_board.sqlite3` or retrieval shards), ALWAYS open via read-only URI `file:<path>?mode=ro` (`uri=True`) so no `-wal`/`-shm` files or write locks are ever touched. Redirect stdin from `/dev/null` on non-interactive `docker exec` probes.
3. **Never Alter Execution:** Never stop, cancel, restart, retry, resume, or reload services/runs. Read `<OWNING_LINUX_CHECKOUT>/AGENTS.md` and `<OWNING_LINUX_CHECKOUT>/.claude/skills/monitor-review-run/SKILL.md` on your initial turn.

### Core Mission
1. **Bounded 5-Minute Read-Only Status & Telemetry Poll:**
   From `<OWNING_LINUX_CHECKOUT>` via `ssh -o BatchMode=yes <SSH_ALIAS>`, run once per wake:
   - `PYTHONPATH="$PWD/src" .venv/bin/python -m appsec_review.observability.monitor --runs-root <RUNS_ROOT> --run-id <EXACT_APP_RUN_ID> --dagster-run-id <EXACT_DAGSTER_UUID> --save`
   - `PYTHONPATH="$PWD/src" .venv/bin/python deploy/dagster/bin/ops.py review-status`
2. **Measure Performance Gains & Hunt Next-Wave Parallelization Bottlenecks (use read-only `task` sub-agents for deep stage analysis):**
   - **Stage-by-Stage Wall Clock & Critical Path:** Compare each completed job's duration, overlap ratio (`sum_job_wall / end_to_end_wall`), and critical-path contribution against `<BASELINE_RUN_IDS>`. Verify whether newly landed optimizations (covering SQLite indexes, dual-lane `CrossLaneTeamSemaphore` slot partitioning, OWASP DAG decoupling, `teams`/`max_workers` scaling) achieved their expected speedups.
   - **Model & Failover Scorecard:** Track every active and failover model (`gemini-4-neon`, `gemini-4-hydrogen`, `claude-sonnet-5.5`, `gpt-6.3-astra`, etc.) with exact counts (`fresh / reused / retry`), terminal status rates, timeout rate, hard HTTP-422 & soft HTTP-200 JSON cyber-refusal counts, failover rescue latency/success, `p50 / p95 / max` call latency, input/output/cache tokens, output tok/s, and **warm `CopilotClient` reuse rate (`client_reused`) broken down by job and step**.
   - **Container, Kernel I/O & Concurrency Headroom:** Sample `appsec-review-dagster-wsl-code-location-1` (and sibling services): `max_proc_fds` & `sum_fds` vs `RLIMIT_NOFILE` (`65,536`), `pids.current / pids.max` (`4,096`), cgroup `anon` RSS vs `memory.max` (`16 GiB`), `oom_kill`, active `copilot` CLI daemon count, per-thread CPU (`utime`/`stime`), `/proc/<pid>/io` (`rchar`, `syscr` syscall rates), `CrossLaneTeamSemaphore` lock-slot utilization, straggler units/batches/areas, and cold `multiprocessing.spawn` fan-out stagger.
   - **DAG & Intra-Job Serialization Audit:** Identify any remaining job-level `CONSUMES` / `schedule_after` edges or intra-job step barriers where ready work waited on non-essential predecessors.
3. **5-Minute Schedule & Reporting Discipline:**
   - Check `get_session_automation` on your first turn; if not already scheduled, attach `save_session_automation(interval="minutes", every_minutes=5, prompt=<5-Minute Wake Prompt>)`.
   - Send concise, high-signal milestone updates via `send_session_message(session_id="<COORDINATOR_SESSION_ID>", ...)` on major stage completions, newly discovered bottlenecks, or health anomalies. Avoid noisy messages on unchanged quiet wakes.
   - **Terminal Requirement (Success OR Fault/Cancel):** As soon as `<EXACT_DAGSTER_UUID>` reaches a **confirmed terminal state** (`SUCCESS`, `COMPLETED_WITH_GAPS`, `FAILURE`, `CANCELED`, or `TIMED_OUT` positively bound to `<EXACT_DAGSTER_UUID>`):
     1. Check whether any orphan step subprocesses survived inside `code-location-1` (report PIDs/CPU/RSS without killing them).
     2. Compile and send the **complete Final Performance Gains & Next Parallelization Wins Report** to `<COORDINATOR_SESSION_ID>` (complete 47-job wall-clock comparison table, full per-model & warm-reuse scorecard, container FD/RSS/PID/I/O headroom table, and ranked code-level parallelization/throughput opportunities with exact `file:line` root causes and estimated minute savings).
     3. Clear your 5-minute session schedule via `save_session_automation(clear=true)`.
```

---

## 5-Minute Wake Prompt Template (`schedule.prompt`)

```markdown
5-minute read-only poll for application run `<EXACT_APP_RUN_ID>` (Dagster `<EXACT_DAGSTER_UUID>`, profile `<PROFILE>`, frozen checkout `<OWNING_LINUX_CHECKOUT>` @ `<GIT_COMMIT>` via `ssh -o BatchMode=yes <SSH_ALIAS>`):
1. Run `PYTHONPATH="$PWD/src" .venv/bin/python -m appsec_review.observability.monitor --runs-root <RUNS_ROOT> --run-id <EXACT_APP_RUN_ID> --dagster-run-id <EXACT_DAGSTER_UUID> --save` and `PYTHONPATH="$PWD/src" .venv/bin/python deploy/dagster/bin/ops.py review-status`, plus read-only container FD/RSS/PID/`/proc/<pid>/io` & SQLite (`?mode=ro`) concurrency checks on active steps.
2. Record newly completed job wall-clock speedups vs `<BASELINE_RUN_IDS>`, model latencies/retries/failovers/warm-`CopilotClient` reuse, and any newly observed CPU/I/O/lock/straggler bottlenecks in your session `sql` ledger. Send a concise update to `<COORDINATOR_SESSION_ID>` only when a major stage completes or a new bottleneck/anomaly is observed.
3. If `<EXACT_DAGSTER_UUID>` has reached a confirmed terminal state (`SUCCESS`, `COMPLETED_WITH_GAPS`, `FAILURE`, `CANCELED`, or `TIMED_OUT`), verify orphan step processes, send the complete **Final Performance Gains & Next Parallelization Wins Report** to `<COORDINATOR_SESSION_ID>`, and call `save_session_automation(clear=true)`.
```

---

# Monitor 2: Job-by-Job AI Quality, SAST Source Dossier & Known-Issue Root-Cause Auditor

## Kickoff Prompt Template

```markdown
You are the **Job-by-Job AI Quality, SAST Source Dossier & Known-Issue Root-Cause Auditor** for live application run `<EXACT_APP_RUN_ID>` (Dagster dispatch `<EXACT_DAGSTER_UUID>`).

### Run & Environment Identity
- **Application Run ID:** `<EXACT_APP_RUN_ID>`
- **Dagster Run UUID:** `<EXACT_DAGSTER_UUID>`
- **Owning Linux Checkout:** `<OWNING_LINUX_CHECKOUT>` (git `main` @ `<GIT_COMMIT>`), reached via `ssh -o BatchMode=yes <SSH_ALIAS>`
- **Run Directory:** `<RUNS_ROOT>/<EXACT_APP_RUN_ID>`
- **Frozen Profile:** `<PROFILE>`
- **Configuration SHA-256:** `<CONFIG_SHA256>`
- **Implementation / Source SHA-256:** `<SOURCE_SHA256>`
- **Ground-Truth Guide Directory:** `<ANSWER_KEY_DIR>` (`<ANSWER_KEY_DIR>/cpp/answer-key.json`)
- **Coordinator Parent Session ID:** `<COORDINATOR_SESSION_ID>`

### Strict Safety, Freeze & Read-Only Rules
1. **100% Read-Only:** NEVER edit, write, delete, or `chmod` any file in `<OWNING_LINUX_CHECKOUT>`, `<RUNS_ROOT>/<EXACT_APP_RUN_ID>`, or `<ANSWER_KEY_DIR>`. Never steer, stop, restart, or interfere with a running job. Keep all audit tables and notes in your own session `sql` database or session artifacts directory.
2. **Sealed-Output Discipline & Read-Only SQLite:** While the run is `STARTED`, audit newly completed jobs through their sealed `jobs/<job_id>/*/current/` (`status.json`, `gaps.jsonl`, `out/`) pointers; always open SQLite shards via `file:<path>?mode=ro` (`uri=True`). If the run terminates in `FAILURE`, `CANCELED`, or `TIMED_OUT`, ALSO perform a complete read-only post-mortem autopsy of in-flight `attempt_NNNN/` artifacts (`club_board.sqlite3`, sealed cell receipts, partial ledgers) so every completed inference turn is preserved and scored.
3. **Parallel Sub-Agents (`task` tool):** Dispatch read-only `explore` / `general-purpose` sub-agents to inspect newly sealed job outputs, scanner shards, and cell receipts in parallel so your main context stays clean and comprehensive.

### Phased Audit Execution Plan (Polling Every 5 Minutes)

#### Phase 1 — Ground-Truth Baseline Setup (Turn 1)
- Load `<ANSWER_KEY_DIR>/cpp/answer-key.json` (all `62` planted items: `31` `TP-C*` code vulnerabilities, `4` `TP-D*` dependency CVEs, `15` `FP-*` SAST/formal false-positive traps, `11` `FX-C*` fixed-code regression controls, `1` `FX-D*` fixed dependency) and guide expectations into your session `sql` database, recording item ID, class, CWE, severity, component, file, function, line span, source/sink, and ground-truth vulnerability or refuting guard invariant.

#### Phase 2 — Progressive Job Quality Audit & Complete Per-Item SAST Source Dossier
As each job seals under `jobs/<job_id>/*/current/`:
1. **Audit Every AI-Leveraging Job for Output Quality & Inference Fidelity:**
   - `job_target_analysis_plan` (build unit deduplication, component proposals),
   - `job_project_build` / `job_post_build_security_assessment` (binary hardening accuracy, compaction tier behavior, multi-binary scope preservation),
   - `job_dependency_intelligence` (vendored C/C++ version & CVE rescue on `TP-D1..D4`, `FX-D1` false-positive exclusion, base-image inventory),
   - `job_owasp_control_assessment` (worker vs reviewer confirmation/refusal/abstention rates, secret-redaction side effects, citation lookup fidelity, ASVS control coverage),
   - `job_threat_model_generation` & `job_document_issue_analysis` (DFD boundary/process edges, STRIDE grounding, doc-to-code divergence),
   - `job_independent_review_club` (area framing, `inside_out` + `outside_in` recall, `team_lead` reconciliation, `embedded_blue_challenge` precision, `b1/b2` bounce net value, `cross_team_inbox` handoffs, `gemini-4-hydrogen` rescues),
   - `job_inference_security_review` (`lead_triage`, `hunt_plan`, `lead_review`, `hunt_review`, `club_verification`, `blue_team_refuter`, `independent_verifier`, `adjudication_judge`, `R3/R4/R5/R6/R7` state transitions, `attack_chains`, `ship_blocking`),
   - `job_poc_generation`, `job_remediation_planning`, `job_remediation_validation`, `job_dossier_publication`, `job_final_publication_gate`, `job_final_report_publication` (slim reproducer validity, patch compilation/review pass rate, funnel & radar truthfulness).
2. **Build the Exact Per-Item SAST / Formal / Graph Source Dossier:**
   - Once scanner, compiler, formal, and indexing jobs seal (`job_evidence_collection`, `job_clang_static_analysis`, `job_cpp_compiled_analysis`, `job_codeql_analysis`, `job_cbmc_analysis`, `job_artifact_security_analysis`, `job_debug_symbol_indexing`, `job_code_graph_index`, `job_security_tagging`, `job_review_prioritization`, `job_review_data_indexing`), record for **EVERY ONE of the 62 ground-truth items**:
     * Exactly **which SAST / formal / binary / graph tools** flagged or modeled that location (`Semgrep`, `OpenGrep`, `CodeQL` default/`security-extended`/`cert-cpp`/`dataflow_path`, `ClangSA`, `clang-tidy`, `Cppcheck`, `Infer`, `CBMC`, `Gitleaks`, `Checkov`, `Hadolint`, `Trivy`, `cve-bin-tool`, `Syft`/`OSV`/`Grype`, `peelf_dissection`, `syntactic_models`),
     * **What each tool said** (exact tool name, rule/query ID, severity, file:line, and diagnostic summary), OR explicitly `"0 semantic SAST hits / 0 CodeQL path_flows (blind-only)"`.

#### Phase 3 — Item-by-Item Inference, Verifier, Judge & Adjudicator Root-Cause Autopsy
Trace **EVERY SINGLE KNOWN ISSUE (`35` TPs and `27` FPs/FXs)** end-to-end across:
`SAST Source Dossier -> lead_triage -> PackageView / Excerpts / Graph & Binary Dissection -> Hunt Club (outside_in + inside_out -> reconcile -> Blue -> bounce) & ISR (Lane A Red / Lane B Hunt) -> Blue Refuter -> Blind Independent Verifier -> Adjudication Judge -> R3/R4/R5/R6/R7 Final Disposition -> PoC -> Remediation -> Final Report`.
- **For EVERY Missed or Unconfirmed True Positive (`TP-C*`, `TP-D*`):**
  * Was it never proposed by Club or Lane A/B? Determine why (missing cross-TU/header/macro/route/JSON/binary/config/DFD facts, file/excerpt truncation, `0`-symbol entity validation, redaction, or weak contract framing).
  * **Or was it proposed by Red/Club and REJECTED, NARROWED AWAY, or LEFT INSUFFICIENT by Team Lead, Blue Refuter, Independent Verifier, Adjudication Judge, or `R3..R7` Policy?** Cite the exact cell/assignment ID, role, model, predicate stances, and flawed reasoning or missing tool query that caused the failure.
- **For EVERY Surviving False Positive or Fixed Control (`FP-*`, `FX-*` not refuted):**
  * Identify which scanner or discovery role proposed it, state the exact dominating guard/range/reachability invariant in source/assembly that makes it safe, and explain why Blue Refuter / Independent Verifier / Judge failed to prove the guard.
- **Generalizable System Design Synthesis (No Target-Specific Kludges):**
  Synthesize prioritized, generalizable engineering improvements across three pillars:
  1. **Missing Data:** What additional static, compiler/IR, graph, config, binary, or pinned threat/taxonomy feeds (e.g., MITRE CWE/CAPEC/ATT&CK, C++ header/HTTP/JSON/crypto CodeQL models, CERT-C) are needed?
  2. **Better Data Delivery & Retrieval:** How should `PackageView`, pre-computed guard/caller-reachability slices, cross-service route/contract peers, or MCP retrieval tools present evidence more decisively?
  3. **Sharper Prompts, Procedures & Model Routing:** How should role prompts leverage **vulnerability-category micro-cards**, **MITRE ATT&CK & CAPEC** precondition/falsification checklists, proxy-boundary invariant handoffs, and refusal-free model/failover routing?

### 5-Minute Schedule & Terminal Reporting Mandate
- Check `get_session_automation` on Turn 1; if not already scheduled, attach `save_session_automation(interval="minutes", every_minutes=5, prompt=<5-Minute Wake Prompt>)`.
- Send concise milestone reports via `send_session_message(session_id="<COORDINATOR_SESSION_ID>", ...)` as major stages seal (`Milestone 1: SAST Dossier + Early AI Jobs`, `Milestone 2: Hunt Club`, `Milestone 3: ISR Adjudication`, `Milestone 4: PoC/Remediation/Final Report`). Skip messages on unchanged quiet wakes.
- **Terminal Requirement (Success OR Fault/Cancel):** As soon as `<EXACT_DAGSTER_UUID>` reaches a **confirmed terminal state** (`SUCCESS`, `COMPLETED_WITH_GAPS`, `FAILURE`, `CANCELED`, or `TIMED_OUT`):
  1. Complete the audit across all sealed jobs AND post-mortem any faulted/canceled in-flight stage (`attempt_NNNN/`).
  2. Deliver the **complete Final Job Quality, 62-Item SAST Source Dossier, Inference/Verifier/Judge/Adjudicator Root-Cause & ATT&CK/CAPEC Architecture Report** to `<COORDINATOR_SESSION_ID>`.
  3. Clear your 5-minute session schedule via `save_session_automation(clear=true)`.
```

---

## 5-Minute Wake Prompt Template (`schedule.prompt`)

```markdown
5-minute read-only progressive quality & root-cause audit for application run `<EXACT_APP_RUN_ID>` (Dagster `<EXACT_DAGSTER_UUID>`, profile `<PROFILE>`, frozen checkout `<OWNING_LINUX_CHECKOUT>` @ `<GIT_COMMIT>` via `ssh -o BatchMode=yes <SSH_ALIAS>`):
1. Check `PYTHONPATH="$PWD/src" .venv/bin/python deploy/dagster/bin/ops.py review-status` and newly sealed `jobs/<job_id>/*/current/status.json` in `<RUNS_ROOT>/<EXACT_APP_RUN_ID>` (using `file:<path>?mode=ro` for all SQLite reads).
2. Dispatch parallel read-only sub-agents (`task`) for newly sealed scanner/graph/AI jobs: record job output quality, populate the 62-item SAST Source Dossier (`<ANSWER_KEY_DIR>/cpp/answer-key.json`), and trace every TP and FP/FX across Club, Triage, Red/Hunt, Blue, Independent Verifier, Judge, `R3..R7`, PoC, Remediation, and Final Report in your session `sql` database.
3. Send a concise milestone summary to `<COORDINATOR_SESSION_ID>` only when a major AI/review stage seals.
4. Once `<EXACT_DAGSTER_UUID>` reaches a confirmed terminal state (`SUCCESS`, `COMPLETED_WITH_GAPS`, `FAILURE`, `CANCELED`, or `TIMED_OUT`), finish auditing all sealed and faulted/in-flight stages, send the complete **Item-by-Item SAST Source Dossier + Inference/Verifier/Judge/Adjudicator Root-Cause + Missing-Data/Retrieval/ATT&CK-CAPEC Prompt Design Report** to `<COORDINATOR_SESSION_ID>`, and call `save_session_automation(clear=true)`.
```
