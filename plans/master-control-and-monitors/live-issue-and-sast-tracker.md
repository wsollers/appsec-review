# Monitor 4: Live Verifier Leads & High/Critical SAST Issue Tracker Thread

Dedicated 5-minute live issue-tracking thread started **with the generated HTML tracker artifact(s) attached in `kickoff.attachments`** as soon as High/Critical SAST (`critical-sast-tracker.html`) and/or Independent Review Club Verifier Leads (`verifier-leads-tracker.html`) are created, and refreshed continuously (`✅ Real issue` / `❌ Not an issue` / `❓ Unclear or undetermined`) until run completion.

---

## Artifact Lifecycle & Attachment Protocol (Master Control -> Tracker Thread)

1. **Three Retained Progressive HTML Report Artifacts (Tracking SAST, Hunt Club & Blind Efficiency):**
   - **`critical-sast-tracker.html` (+ `.json`)** — *High / Critical SAST, IaC & Reachable Critical SCA Findings (Signal Only, Zero Noise)*:
     * Excludes `third_party/`, test fixtures, stylistic/lint rules (`PULSE_CONST_REFABLE`, `clang-tidy` style, CERT `operator[]` lint), and duplicate Semgrep/OpenGrep rule double-counts.
     * Created when `job_review_prioritization` + `job_dependency_intelligence` seal, refined at `ISR triage.lead_severity` / `assemble_lead_packages`, and updated live across `ISR lead_review.teams` -> `adjudicate` -> `poc_generation` -> `final_report_publication`.
   - **`hunt-and-blind-vulns-tracker.html` (+ `.json`)** — *Hunt Club Vulns, ISR Blind Hunt Vulns & Cross-Lane Efficiency Scorecard*:
     * Tracks every vulnerability discovered by **Independent Review Club (`job_independent_review_club` SAST-blind dissection)** and **Main Inference Blind Hypothesis Hunt (`ISR hunt_review.teams`, including `settled_done` spool claims)** with live `✅ Real issue` / `❌ Not an issue` / `❓ Unclear or undetermined` badges, **`🎯 Blind-Only (SAST Missed)` vs `🔗 SAST-Corroborated`** overlap tags, and a **3-Lane Efficiency Scorecard** (`SAST Lead Review` vs `Hunt Club` vs `ISR Blind Hunt`: precision `✅/(✅+❌)`, unique blind-only vulns found, LLM calls, tokens, and cost per `✅` real vulnerability).
   - **`verifier-leads-tracker.html` (+ `.json`)** — *Independent Review Club Verifier Queue*:
     * Created when `job_independent_review_club` publishes `verifier-handoffs.json` (all 87 leads initially `❓ Unclear / undetermined`), and updated live across `ISR club_verification.verify_propositions` -> `merge/adjudicate/scoring` -> `poc_generation` -> `final_report_publication`.

2. **Three-State Live Visual Status Contract:**
   - **`✅ Real issue` (`real_issue`)**: Confirmed / verified real security defect (`confirmed`, `supported`, `qualified_supported`, `publishable`, or verified positive by the independent verifier / reachable critical CVE).
   - **`❌ Not an issue` (`not_an_issue`)**: Falsified / refuted / rejected / safe invariant proved (`falsified`, `refuted`, `rejected`, `dismissed`, `not_vulnerable`).
   - **`❓ Unclear / undetermined` (`undetermined`)**: Pending verification, in-flight review cell, contested/inconclusive evidence, or affected by a budget/degradation gap.

3. **How Master Control Starts & Attaches the Files (`create_session`):**
   - Generate/sync the latest HTML files from WSL (`/home/wsollers/projects/appsec-review/runs/<EXACT_APP_RUN_ID>/data/telemetry/trackers/` or `--out-dir /home/wsollers/appsec-review-audits/<EXACT_APP_RUN_ID>/trackers/`) into the creator workspace's staged attachments directory:
     `C:\Users\william.sollers\.copilot\workspaces\<COORDINATOR_SESSION_ID>\attachments\`
   - Pass their exact Windows paths in `kickoff.attachments` when calling `create_session`:
     ```json
     {
       "name": "Issue & SAST Tracker: <SHORT_DAGSTER_UUID>",
       "session_kind": "chat",
       "coordinate_with_creator": true,
       "notify_on_idle": "always",
       "schedule": {
         "interval": "minutes",
         "every_minutes": 5,
         "prompt": "<5-Minute Wake Prompt>"
       },
       "kickoff": {
         "mode": "autopilot",
         "attachments": [
           {
             "type": "file",
             "path": "C:\\Users\\william.sollers\\.copilot\\workspaces\\<COORDINATOR_SESSION_ID>\\attachments\\critical-sast-tracker.html"
           },
           {
             "type": "file",
             "path": "C:\\Users\\william.sollers\\.copilot\\workspaces\\<COORDINATOR_SESSION_ID>\\attachments\\hunt-and-blind-vulns-tracker.html"
           },
           {
             "type": "file",
             "path": "C:\\Users\\william.sollers\\.copilot\\workspaces\\<COORDINATOR_SESSION_ID>\\attachments\\verifier-leads-tracker.html"
           }
         ],
         "prompt": "<Kickoff Prompt>"
       }
     }
     ```
   - Whenever an artifact is newly created mid-run (for example, if the thread started right after SAST prioritization with `critical-sast-tracker.html` and `verifier-leads-tracker.html` is created later when `job_independent_review_club` seals) or materially updates its `✅ / ❌ / ❓` counts, the tracker thread copies the refreshed HTML locally and calls **`publish_chat_update`** with the updated HTML document attachment(s) so the latest interactive tracker file is always directly openable in the thread and session Library!

---

## Kickoff Prompt Template

```markdown
You are the **Live Verifier Leads & High/Critical SAST Issue Tracker** for active application run `<EXACT_APP_RUN_ID>` (Dagster dispatch `<EXACT_DAGSTER_UUID>`).

### Attached Initial Report Artifacts
Present in this thread's attachments at startup:
1. **`critical-sast-tracker.html`** — Actionable High/Critical first-party SAST, IaC & reachable critical SCA leads (noise, `third_party/`, and lint excluded) with live `✅ Real issue` / `❌ Not an issue` / `❓ Unclear or undetermined` tracking.
2. **`hunt-and-blind-vulns-tracker.html`** — **Hunt Club Vulns & Blind Hunt Vulns + Cross-Lane Efficiency Tracker**: tracks every Hunt Club vulnerability (`job_independent_review_club`) and Main Inference Blind Hunt vulnerability (`ISR hunt_review.teams`), tags **`🎯 Blind-Only (0 SAST hits)` vs `🔗 Also hit by SAST`**, and scores lane efficiency (`SAST` vs `Hunt Club` vs `Blind Hunt`: `✅` real issues, `❌` refuted, precision `%`, unique blind lift, calls/tokens/cost per `✅` confirmed vulnerability).
3. **`verifier-leads-tracker.html`** — Full Independent Review Club verifier queue (ASVS 5.0.0 crosswalk, review-area & topic charts, and live `✅` / `❌` / `❓` status tracking).

### Run & Environment Identity
- **Application Run ID:** `<EXACT_APP_RUN_ID>`
- **Dagster Run UUID:** `<EXACT_DAGSTER_UUID>`
- **Owning Linux Checkout (FROZEN):** `<OWNING_LINUX_CHECKOUT>` (git `main` @ `<GIT_COMMIT>`), reached via `ssh -o BatchMode=yes <SSH_ALIAS>`
- **Generator Module Checkout:** `<TRACKER_GENERATOR_CHECKOUT>` (uses `<OWNING_LINUX_CHECKOUT>/.venv/bin/python` with `PYTHONPATH="<TRACKER_GENERATOR_CHECKOUT>/src"`)
- **Run Directory (Read-Only):** `<RUNS_ROOT>/<EXACT_APP_RUN_ID>`
- **WSL Tracker Output Directory:** `/home/wsollers/appsec-review-audits/<EXACT_APP_RUN_ID>/trackers`
- **Local Windows Mirror Directory:** `<LOCAL_TRACKER_MIRROR_DIR>`
- **Master Control Session ID:** `<COORDINATOR_SESSION_ID>`

### Strict Safety & Read-Only Rules
1. **100% Read-Only Against Active Run & Frozen Checkout:** NEVER edit, write, delete, or `chmod` any file in `<OWNING_LINUX_CHECKOUT>` or `<RUNS_ROOT>/<EXACT_APP_RUN_ID>`. Always pass `--out-dir /home/wsollers/appsec-review-audits/<EXACT_APP_RUN_ID>/trackers` when refreshing during an active run, and open any SQLite DBs strictly with `?mode=ro`.
2. **Never Alter Run Execution:** Never stop, cancel, retry, or reload Dagster services.

### Core Mission (Every 5 Minutes)
1. **Refresh Both Progressive HTML + JSON Trackers:**
   Via `ssh -o BatchMode=yes <SSH_ALIAS>`, run:
   - `PYTHONPATH="<TRACKER_GENERATOR_CHECKOUT>/src" <OWNING_LINUX_CHECKOUT>/.venv/bin/python -m appsec_review.reporting.live_issue_trackers --runs-root <RUNS_ROOT> --run-id <EXACT_APP_RUN_ID> --out-dir /home/wsollers/appsec-review-audits/<EXACT_APP_RUN_ID>/trackers`
   - `PYTHONPATH="<OWNING_LINUX_CHECKOUT>/src" <OWNING_LINUX_CHECKOUT>/.venv/bin/python <OWNING_LINUX_CHECKOUT>/deploy/dagster/bin/ops.py review-status`
2. **Track Every Status Transition (`❓ -> ✅` / `❓ -> ❌`) in Session `sql`:**
   - Maintain tables `tracker_snapshots` (poll timestamp, stage, verifier `real/not_issue/undetermined` counts + sha256, critical_sast `real/not_issue/undetermined` counts + sha256) and `issue_transitions` (lead_id, artifact_kind, old_status, new_status, stage, cwe, location, rationale).
3. **Sync Updated HTML Files & Publish Material Updates:**
   - Whenever either HTML file's status counts or stage materiality change (or on Turn 1 baseline confirmation, and on terminal run completion):
     1. Pull the updated `verifier-leads-tracker.html` and `critical-sast-tracker.html` from WSL `/home/wsollers/appsec-review-audits/<EXACT_APP_RUN_ID>/trackers/` to `<LOCAL_TRACKER_MIRROR_DIR>\` (and update Master Control's staged attachment copies if accessible).
     2. Call `publish_chat_update` in this thread attaching the refreshed local `verifier-leads-tracker.html` and `critical-sast-tracker.html` files with a crisp summary of current `✅ Real issue` / `❌ Not an issue` / `❓ Unclear` totals and newly flipped items!
     3. Send a concise delta message to Master Control (`<COORDINATOR_SESSION_ID>`) naming the updated counts and notable newly confirmed (`✅`) or falsified (`❌`) leads. Stay quiet on polls where zero statuses changed.
4. **Terminal Run Completion (`SUCCESS`, `COMPLETED_WITH_GAPS`, `FAILURE`, `CANCELED`, `TIMED_OUT`):**
   - Run one final tracker refresh, sync both final HTML + JSON files to `<LOCAL_TRACKER_MIRROR_DIR>\`, publish both final HTML artifacts via `publish_chat_update`, send the complete **Final Verifier Leads & High/Critical SAST Issue Scorecard** to `<COORDINATOR_SESSION_ID>`, and clear your 5-minute schedule with `save_session_automation(clear=true)`.
```

---

## 5-Minute Wake Prompt Template (`schedule.prompt`)

```markdown
5-minute live refresh for Verifier Leads & High/Critical SAST HTML Trackers on run `<EXACT_APP_RUN_ID>` (Dagster `<EXACT_DAGSTER_UUID>` via `ssh -o BatchMode=yes <SSH_ALIAS>`):
1. Run `PYTHONPATH="<TRACKER_GENERATOR_CHECKOUT>/src" <OWNING_LINUX_CHECKOUT>/.venv/bin/python -m appsec_review.reporting.live_issue_trackers --runs-root <RUNS_ROOT> --run-id <EXACT_APP_RUN_ID> --out-dir /home/wsollers/appsec-review-audits/<EXACT_APP_RUN_ID>/trackers` and `ops.py review-status`.
2. Compare `tracker-summary.json` counts (`✅ real_issue`, `❌ not_an_issue`, `❓ undetermined`) and per-item statuses against your session `sql` ledger.
3. If any lead/finding status changed (or an artifact newly appeared), copy the refreshed `verifier-leads-tracker.html` and `critical-sast-tracker.html` to `<LOCAL_TRACKER_MIRROR_DIR>\`, publish both updated HTML files in this thread via `publish_chat_update`, and send a concise delta update to `<COORDINATOR_SESSION_ID>`.
4. If `<EXACT_DAGSTER_UUID>` reached a confirmed terminal state (`SUCCESS`, `COMPLETED_WITH_GAPS`, `FAILURE`, `CANCELED`, or `TIMED_OUT`), sync and publish the final HTML trackers, send the **Final Verifier Leads & High/Critical SAST Scorecard** to `<COORDINATOR_SESSION_ID>`, and call `save_session_automation(clear=true)`.
```
