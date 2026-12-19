# Master Control & 4-Monitor Autonomous Review Loop Suite

Codified, reusable prompt suite defining how the **Master Control Chat** orchestrates the continuous `Run -> 4-Monitor Watch (Perf, Quality/Data-Usage, Fault/Resilience, + Live Verifier & Critical SAST HTML Issue Tracker) -> Crash/Completion Presentations -> Parallel Worktree Fixes -> Merge & Dual-Remote Push -> Independent Sibling Clean Re-Sign & Rerun -> 15-Minute Wait -> Re-Attach Monitors` lifecycle:

- **[`master-control-playbook.md`](master-control-playbook.md)** — **Master Control Chat Architecture & System Prompt**
  - Governs source-freeze discipline while a run is `STARTED`, coordinates the 3 core 5-minute monitors plus the artifact-attached **Live Issue & Critical SAST Tracker** thread, dispatches parallel isolated WSL worktree fix agents upon crash/completion, serially merges to local `main` and pushes to **both** remotes (`origin` + `xbox`), spawns the independent sibling launcher chat, waits **15 minutes**, and attaches monitors to the newly started run.

### The Coordinated 5-Minute Read-Only Monitors & Live HTML Issue Tracker
1. **[`perf-and-parallelism-monitor.md`](perf-and-parallelism-monitor.md)** — **Monitor 1: Performance & Parallelism Monitor**
   - Polls `appsec_review.observability.monitor --save` and `deploy/dagster/bin/ops.py review-status` every 5 minutes.
   - Measures stage-by-stage wall-clock speedups vs historical baselines, model latency/throughput/warm-`CopilotClient` reuse, CPU/I/O hotspots, and DAG/pool serialization bottlenecks; presents ranked code-level parallelization fixes on crash or completion.
2. **[`job-quality-and-data-usage-auditor.md`](job-quality-and-data-usage-auditor.md)** — **Monitor 2: Job Quality, Data-Usage & Root-Cause Auditor**
   - **(1) Verify Output Creation & Inference Accuracy:** Confirms every job's outputs, schemas, physical invariants, and AI inferences are created accurately, builds the 62-item SAST/Formal/Graph Source Dossier, and traces every known TP (`35`) and FP/FX (`27`) end-to-end across discovery, Blue, Verifier, Judge, `R3..R7`, PoC, Remediation, and Final Report.
   - **(2) Root Cause of Unused or Misused Data ("Earn Its Position / Stranded Gold"):** Audits actual downstream usage/citations for every job and pinpoints exact `file:line` root causes whenever high-quality data is unused, stripped, bloated, or used incorrectly; presents prioritized fixes on crash or completion. *(Legacy split files `job-quality-and-root-cause-auditor.md` and `job-roi-and-value-auditor.md` are retained alongside for reference.)*
3. **[`fault-and-crash-monitor.md`](fault-and-crash-monitor.md)** — **Monitor 3: Fault, OOM/Crash & Resilience Monitor**
   - Watches `pipeline.jsonl` fault/quiesce/retry/degraded-gaps events, Dagster `stepStats` / `ChildProcessCrashException` (`SIGKILL`), Linux `dmesg` cgroup OOM events (`appsecreview.slice` / `appsecreview-services.slice`), container FD/PID/RSS ceilings, CFS CPU throttling, and dead-worker state across host/container restarts; presents exact fault root-cause and resilience fixes on crash or completion.
4. **[`live-issue-and-sast-tracker.md`](live-issue-and-sast-tracker.md)** — **Monitor 4: Live SAST, Hunt Club & Blind Vulns Efficiency Tracker Thread (3 HTML Artifacts Attached)**
   - Started with **`critical-sast-tracker.html`** (actionable High/Critical 1P SAST/IaC/SCA leads, excluding noise/3P/lint), **`hunt-and-blind-vulns-tracker.html`** (Hunt Club vulns + ISR Blind Hunt vulns + `🎯 Blind-Only` zero-SAST lift + 3-lane efficiency scorecard), and **`verifier-leads-tracker.html`** attached directly in `kickoff.attachments` once created, and updates all three retained HTML report artifacts every 5 minutes with **`✅ Real issue`**, **`❌ Not an issue`**, and **`❓ Unclear / undetermined`** badges via `publish_chat_update`.

### Independent Clean Re-Sign & Fresh Rerun Sibling Chat
- **[`clean-resign-and-rerun-launcher.md`](clean-resign-and-rerun-launcher.md)** — **Independent Sibling Clean Re-Sign & Rerun Prompt**
  - Spawned after local `main` is merged and pushed to both `origin` (`wsollers/appsec-review`) and `xbox` (`Gaming-Security/appsec-review`): verifies clean `main` SHA & WSL slice limits, cleans/preserves prior run state per policy, runs `deploy/dagster/bin/lifecycle.py reload` (re-signing `python-modules.json` and verifying all containers `Healthy`), launches the fresh review run, and writes `/home/wsollers/appsec-review-audits/latest-launch-receipt.json` for Master Control's 15-minute wake.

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
