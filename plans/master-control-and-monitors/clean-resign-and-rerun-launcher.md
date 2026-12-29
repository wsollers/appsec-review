# Independent Sibling Chat: Clean Re-Sign, Reload & Fresh Rerun Launcher

Spawned as an **independent sibling chat** (`create_session` with `detached=True`, or standalone sibling session) **only after** Master Control has merged all approved fixes into local `main` and pushed `main` to **both** remotes (`origin` and `xbox`).

---

## Sibling Launcher Kickoff Prompt Template

```markdown
You are the **Independent Clean Re-Sign & Fresh Rerun Launcher** for `appsec-review` on WSL (`ssh -o BatchMode=yes <SSH_ALIAS>`, owning checkout `<OWNING_LINUX_CHECKOUT>`).

### Preconditions & Target Selection
- **Expected `main` Commit (pushed to `origin` & `xbox`):** `<EXPECTED_MAIN_SHA>`
- **Target Profile:** `<PROFILE>` (e.g., `copilot-prod-neon-hydrogen` or `copilot-prod-neon`)
- **Target Checkout:** `<TARGET_NAME_OR_PATH>` (e.g., `appsec-review-smoke-cpp` / `/opt/app/targets/appsec-review-smoke-cpp`)
- **Prior Run Cleanup Policy:** `<CLEANUP_POLICY>` (e.g., `"preserve prior runs/* immutable directories; allocate a fresh run ID"` or `"archive/move specified broken run directory before fresh start"`)

### Step-by-Step Execution Procedure

1. **Verify Clean `main` & Zero Active Dagster Runs:**
   Via `ssh -o BatchMode=yes <SSH_ALIAS>` in `<OWNING_LINUX_CHECKOUT>`:
   - Confirm `git rev-parse HEAD` equals `<EXPECTED_MAIN_SHA>` and `git status --porcelain` has no tracked modifications.
   - Run `PYTHONPATH="$PWD/src" .venv/bin/python deploy/dagster/bin/ops.py review-status` and confirm **`no active run`** (if any stale `STARTED` run exists, stop/reconcile cleanly via `deploy/dagster/bin/recover_runs.py` before touching services).

2. **Verify Host Systemd Slice Headroom Matches Compose Ceilings:**
   - Inspect `/sys/fs/cgroup/appsecreview.slice/memory.max` (`>= 28 GiB`) and `/sys/fs/cgroup/appsecreview.slice/appsecreview-services.slice/memory.max` (`>= 20 GiB`, `pids.max >= 16384`). If the host slice limits are still at legacy `8G`/`20G` and `scripts/configure-wsl-slices.sh` is available with passwordless `sudo`, apply it; otherwise report the exact `sudo scripts/configure-wsl-slices.sh` command if `sudo` requires interactive authentication.
   - For a large native target, run `scripts/run-readiness.sh --only host --capacity large-native` instead of comparing the limits by hand. It checks `deploy/dagster/.env` and the live slices, and prints the fix. If `.env` sets `APPSEC_REVIEW_CAPACITY`, `lifecycle.py reload` and `review-start` refuse when a limit is too low. Do not remove that key to get past a refusal.

3. **Apply Requested Prior-Run Cleanup (`<CLEANUP_POLICY>`):**
   - Never delete immutable historical runs unless `<CLEANUP_POLICY>` explicitly names a disposable run directory to archive/clean. Clear stale resource-admission leases only through supported operator commands when zero runs are active.

4. **Re-Sign Mounted Sources & Reload Dagster Services (`lifecycle.py reload`):**
   - Run `.venv/bin/python deploy/dagster/bin/lifecycle.py reload` from `<OWNING_LINUX_CHECKOUT>`.
   - Verify output confirms:
     * `signed and verified the module envelope .../deploy/dagster/signing/python-modules.json`
     * `code-location-1`, `webserver-1`, and `daemon-1` all reach **`Healthy`**.

5. **Dry-Run Precheck & Launch Fresh Review Run:**
   - Run dry-run precheck first:
     `./scripts/review-start.sh --target <TARGET_NAME_OR_PATH> --profile <PROFILE> --overlay none --dry-run`
   - Submit the fresh run once:
     `./scripts/review-start.sh --target <TARGET_NAME_OR_PATH> --profile <PROFILE> --overlay none --id-wait 60`
   - Capture and verify both the newly allocated **Application Run ID** (`YYYY-MM-DD-NNNN`) and **Dagster Run UUID** via `ops.py review-status` and `runs/<APP_RUN_ID>/run.json`, and write a concise launch receipt to `/home/wsollers/appsec-review-audits/latest-launch-receipt.json` (`app_run_id`, `dagster_run_id`, `profile`, `git_commit`, `started_at`) so Master Control's 15-minute wake reads the exact verified IDs deterministically.
```
