---
title: "Operator scripts"
kind: "operations"
subsystem: "testing and operations"
status: "current"
jobs: ["job_model_connectivity"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Operator scripts

Small, guarded scripts in `scripts/` start and stop the local Dagster stack, start and end reviews,
clean disposable test state and run the tests. The paired operator entrypoints have corresponding options: a
bash script (`scripts/<name>.sh`, Linux and WSL) and a PowerShell twin (`scripts/<name>.ps1`). The
logic lives in `deploy/dagster/bin/ops.py`, `ops_clean.py` and `ops_tests.py` (typed, unit-tested in
`tests/test_operator_scripts.py`); the scripts only locate the repository and a Python 3.11+
interpreter and pass their arguments on. The scripts add no pipeline behavior: the stack is still
built and started by `deploy/dagster/bin/lifecycle.py` and a review is still the `wave1_review`
Dagster job described in [`wave1-review.md`](wave1-review.md) and
[`../../deploy/dagster/README.md`](../../deploy/dagster/README.md).

Every script in `scripts/`, including `render-report`, `apply-risk-exceptions`, `library-reachability` and `compile-codeql-queries` which are not
`ops.py` commands, is listed in [`../../scripts/README.md`](../../scripts/README.md).

For a first launch, see [review startup: features and flags](review-startup.md), which separates
required inputs, per-run options, stack settings and TOML-only feature gates.

## Conventions

For bounded offline event following, joined application/Dagster status, provenance-aware
costs, revision-bound quality trends and conservative sealed-store retention, see
[Operational quality and retention](quality-and-retention.md). These standalone reporting
entrypoints do not change the existing review status/watch or recovery commands.

- Run any script from any directory; the repository is found from the script's own path, and paths
  with spaces work.
- `--help` (`-Help`) lists the options. `--dry-run` (`-DryRun`) is offered wherever a script changes
  something: it prints what would happen, including the exact command lines, and changes nothing.
  A dry run still reports a refusal and exits 3 when the real run would be refused.
- Scripts print the selected operations before executing them. Displayed tool output
  (for example a failed model probe) has recognized token-like strings replaced by `[redacted]`;
  this is a bounded redaction filter, not a proof about every possible external diagnostic.
  Seven deployment settings are selected for carry-forward/reporting from the container environment
  (`APPSEC_REVIEW_TARGET`, `APPSEC_REVIEW_PRODUCT`, `APPSEC_REVIEW_CONFIG_OVERLAY`,
  `APPSEC_REVIEW_EXCLUSIONS_FILE`, `APPSEC_REVIEW_MODEL_RECORDING`, `APPSEC_REVIEW_PROFILE`,
  `APPSEC_REVIEW_CBMC`).
- Exit codes: `0` success, `1` the operation failed (or the final run status is not successful, or
  the stack is not healthy), `2` usage error, `3` refused by a safety rule, `4` nothing matched the
  id, target or file you named.
- Environment: `APPSEC_PYTHON` picks the interpreter (default: the checkout's `.venv`, then the main
  checkout's `.venv` when this is a git worktree, then `python3`/`python`). Automatic candidates
  are checked for Python >=3.11; the explicit override is used directly. Repository tests still
  require their own checkout's environment, and [T-160](../TODO.md) records the separate
  advertised-minimum renderer gap. `APPSEC_DAGSTER_URL` or `--url`
  sets the GraphQL endpoint (default `http://127.0.0.1:<port>/graphql`, where the port is
  `APPSEC_DAGSTER_WEB_PORT` from the environment or `deploy/dagster/.env`, default `3000`).
- PowerShell: options are `-PascalCase` (`--no-probe` is `-NoProbe`). Every twin also takes `-Wsl`
  and `-Distro` (default `Ubuntu-24.04`): with `-Wsl` the twin re-runs the bash script inside that
  WSL distribution, translating the repository path and any Windows path option. Use it when the
  stack runs in WSL, which is this host's normal deployment; a native Windows stack is run without
  `-Wsl`. (`-Wsl` is a switch with a separate `-Distro` value, not `-Wsl <distro>`.)

```powershell
.\scripts\stack-status.ps1 -Wsl
.\scripts\review-stop-id.ps1 -Wsl 2026-10-21-0007 -DryRun
```

- **PowerShell picks the checkout from where you start it.** The twins do not assume a location such as
  `F:\repos\appsec-review`. They look for the checkout in this order and print the choice on the first
  line (`[stack-status] repository: <path> (from current directory)`):
  1. `$env:APPSEC_REPO_ROOT`, if set (it must be a checkout: it needs `appsec-review.toml` and
     `deploy/dagster/bin/ops.py`, otherwise the script stops);
  2. the checkout that contains the current directory, found by walking up the parents like git does, so
     starting in any subdirectory of a checkout, or in one on a WSL path such as
     `\\wsl.localhost\Ubuntu-24.04\home\you\appsec-review`, acts on that checkout;
  3. the checkout the script file itself lives in, when the current directory is outside every checkout.
  With `-Wsl` the chosen checkout is translated to its WSL path and its own bash twin runs, and the
  distribution is taken from a `\\wsl.localhost\<distro>\` path unless `-Distro` is given. The stack's
  ownership rule (see Safety rules) is unchanged: start in the checkout that owns the stack.

```powershell
cd \\wsl.localhost\Ubuntu-24.04\home\you\appsec-review      # the checkout that owns the WSL stack
.\scripts\stack-status.ps1 -Wsl                               # repository: ... (from current directory)
$env:APPSEC_REPO_ROOT = 'D:\work\appsec-review'               # or name the checkout explicitly
```

## Safety rules

These enforce [`multi-session-coordination`](../../.claude/skills/multi-session-coordination/SKILL.md):
several sessions share one Docker daemon and one Dagster stack.

1. **Active-run guard.** A script that stops, restarts, rebuilds or recreates the stack, or that
   starts another review, first lists the Dagster runs. A run in any non-terminal state (`QUEUED`,
   `NOT_STARTED`, `MANAGED`, `STARTING`, `STARTED`, `CANCELING`) makes the script refuse with exit 3
   and name the runs. `--force` overrides it and prints a warning. If the stack is up but Dagster
   cannot be queried, the script refuses too (it cannot prove nothing is running); with the stack
   down this check cannot query its runs; that does not independently prove descendant cleanup.
   `stack-start` on a running stack is not guarded unless it
   would recreate containers (`--build`, or a changed `--target`, `--overlay`, `--recording`, `--profile`,
   `--cbmc` or `--no-cbmc`).
2. **Own stack only.** The stack scripts and `review-start` refuse (exit 3) when the running
   containers were created from another checkout's compose files, because `lifecycle.py` would
   recreate them from this checkout's mounts. Run the scripts from the checkout that owns the stack.
3. **Lifecycle only.** Stack changes call `deploy/dagster/bin/lifecycle.py`, which adds the provider
   overlay (`compose.copilot.yaml` for every `copilot-*` profile; otherwise `compose.claude.yaml` on WSL and
   Linux or `compose.windows.yaml` on Windows) and `compose.msvc.yaml` when `APPSEC_MSVC_CONTEXTS_DIR` is set. The scripts
   never run `docker compose` on `compose.yaml` alone. The only direct docker calls that change
   state are `docker exec ... dagster job launch` and, for `--purge-volumes`, removal of this
   project's own containers and volumes.
4. **Signed image only.** `lifecycle.py build` builds the tooling image, signs and verifies its ID,
   then records that selection in `.env`. `lifecycle.py start`/`reload` verify the explicit shell ID
   or recorded ID and sign the mounted Python package before launching exactly that image. Only an
   unpinned first launch uses the build tag; the operator wrapper can build that first image when
   no pin exists and its build tag is absent. Once an ID is selected, a missing pinned image does
   not fall back to another tag or implicit build. Verification failure exits 3 before Compose. See
   [Signed image](../../deploy/dagster/README.md#signed-image).
5. **No silent reverts.** Compose lets the shell override `.env`. `stack-restart`/`rebuild`/`start`
   carry the seven deployment settings of the running code-location forward and say so,
   so a recreate never changes what a stack reviews. A setting that is explicitly empty stays empty. Change them only with the options below.
6. **Evidence.** `review-stop` and `review-stop-id` end runs with `recover_runs.py`, which writes
   `runs/metadata/dagster-recovery/<timestamp>.json`.
   They then remove the tool containers of processes that no longer exist and release their resource
   leases, waiting up to a minute for the canceled steps to exit.
7. **Model login before a launch.** `review-start` and `review_run.py submit` run the same bounded
   model probe as `stack-start`, for the run's selected profile, after every other guard and before
   the submission intent is written or Dagster is called. An unanswered probe refuses the launch
   (exit 3) with the failure class and the remedy below, and leaves nothing behind: no intent, no
   Dagster run, no application run. `--no-probe` (`-NoProbe`) skips it; `--dry-run` never calls the
   model. The probe runs the provider's own client inside the code-location container; the scripts
   read, store and print no credential, and shown output passes the same `[redacted]` filter.

## Stack

| Script | Purpose |
| --- | --- |
| `stack-start [--build] [--no-probe] [--dry-run] [--force] [--target T] [--overlay F] [--recording M] [--profile NAME]` | Build if asked (or if no image is pinned and the first image is missing), `lifecycle.py start`, then check health, the overlay and the model. Profile names are listed below. |
| `stack-stop [--force] [--purge-volumes --yes] [--dry-run]` | `lifecycle.py stop`: containers stopped, volumes kept. |
| `stack-restart [--code-location-only] [--no-probe] [--force] [--dry-run] [--target T] ...` | Stop then start; `--code-location-only` uses `lifecycle.py reload`, which verifies the image and recreates `code-location`, `webserver` and `daemon` without restarting PostgreSQL. |
| `stack-rebuild [--no-probe] [--force] [--dry-run] [--target T] ...` | `lifecycle.py build` (build, sign, verify and select the tooling image) then `start` with that new ID, signing mounted modules and recreating containers whose image changed. |
| `stack-status` | One screen: containers and health, compose files, image tag and age, deployment settings, active runs, last application run, Dagster URL, free disk of `runs/` and `test/tmp`. Exit 1 when a service is missing or unhealthy. |
| `stack-logs [service] [--tail N] [--follow]` | `docker logs` for one service, or every service without `--follow`. |

A profile change does not discard an existing image pin. When switching tooling families (for
example, to Copilot), use an explicit rebuild or select the appropriate verified image ID through
the lifecycle environment; a plain restart keeps the selected image.

After starting, `stack-start`, `stack-restart` and `stack-rebuild` report:

- the state and health of `postgres`, `code-location`, `daemon` and `webserver`, plus the optional
  `result-cache`, which is reported but never fails the check (reviews run uncached without it);
- whether the code-location's `com.docker.compose.project.config_files` label lists the overlay file
  (a stack created without it cannot reach the model);
- whether Dagster's error sensors (`wave1_canceled_state`, `wave1_failure_state`,
  `wave1_step_failure_state`) are running; a stopped one is started. If that fails, the command exits 1.
  `stack-restart --code-location-only` does this too, but does not probe the model;
- a one-word `claude -p` probe inside the code-location container (`--no-probe` skips it). If the probe
  reports an expired or missing OAuth token the script says how to refresh it: on WSL and Linux, run
  `claude -p "ok"` on the host, which refreshes the shared `~/.claude` token that the stack mounts
  read-only; on a native Windows stack, sign in again inside the container with
  `claude auth login` as in the deployment README.

For every `copilot-*` profile, the probe instead checks the dedicated Copilot login and configured model catalog,
without inference. It does not call Claude or borrow the GitHub CLI account. Follow the
[separate-account setup](model-profiles.md#copilot-with-a-separate-github-identity) to sign in.

`--target` takes a name under `targets/` or a container path (`/opt/app/targets/...`); `--overlay`
takes a capacity overlay file under `test/acceptance` (or `none`); `--recording` is `reuse` (a restarted job
uses the answers already paid for in the same run), `renew` (it asks everything again), `record`, `replay` or
`off`, see [Reusing paid answers](recovery-repair.md#reusing-paid-answers-after-a-restart); `--profile` is one of the
18 names in [`model-profiles.md`](model-profiles.md): `dev` (default), `prod`, `fast-triage`, `wsollers1-dev`, `copilot-dev`,
`copilot-dev-astra-6.2`, `copilot-dev-gemini`, `copilot-dev-opus-5.5`, `copilot-fast-triage`, `copilot-prod`,
`copilot-carbon-prod`, `copilot-prod-astra-6.2`, `copilot-prod-opus-5.5`, `copilot-prod-opus-5.6`, `copilot-prod-hybrid`,
`copilot-prod-neon`, `copilot-prod-neon-hydrogen` or `copilot-prod-neon-no-build`. `--cbmc` and `--no-cbmc` (`-Cbmc` / `-NoCbmc`) set `APPSEC_REVIEW_CBMC=true|false` so the
code-location includes or omits `job_cbmc_analysis` when compiling `wave1_review` (disabled by
default). `--esbmc` and `--no-esbmc` (`-Esbmc` / `-NoEsbmc`) do the same for `job_esbmc_analysis` through
`APPSEC_REVIEW_ESBMC` (also disabled by default). Together they set `APPSEC_REVIEW_TARGET`,
`APPSEC_REVIEW_CONFIG_OVERLAY`, `APPSEC_REVIEW_MODEL_RECORDING`, `APPSEC_REVIEW_PROFILE`,
`APPSEC_REVIEW_CBMC` and `APPSEC_REVIEW_ESBMC` for the recreate (see
[`../processes/local-dagster-parity.md`](../processes/local-dagster-parity.md)). `replay` additionally
needs `APPSEC_REVIEW_MODEL_REPLAY_DIR`, which the compose file does not pass; the parity walk replays
locally instead.

The selected base/profile TOML owns model, reasoning and budget values; see
[`model-profiles.md`](model-profiles.md). The stack scripts set the container's default profile:
they print the selected profile (with a notice for every profile except `dev` and `wsollers1-dev`),
carry the running value over on a plain
restart, and `stack-status` shows it. `review-start --profile X` and `--overlay F` choose the profile
and capacity overlay for that one run (see below).
PowerShell accepts the same names with `-Profile` on the same scripts. The notice is a short
text, not the model list: the one for `prod` still names Sonnet and Opus although `prod` now selects Fable.
The Copilot catalog guard refuses any model that is not a Copilot model. See the profile guide for
the exact models and budgets of each profile.

### Restart at a failed job

The Linux launcher accepts `--parent-run-id DAGSTER_UUID --restart-from-job JOB` together with
`--run-id APPLICATION_RUN`. This uses native parent re-execution, selecting the entire named job
and dependent steps while retaining successful upstream outputs. Plain `--run-id` is still a
whole-graph submission, not a restart cursor.

`--restart-from-job` can be given several times. `--restart-from-step STEP`, also repeatable, starts at
one Dagster step instead of a whole job; it needs `--parent-run-id` and `--restart-from-job` as well.
The earlier steps keep the files they wrote, also after a code change; to apply new code to the whole
job, restart it without a step.

Preview with `--dry-run` first and inspect the selected/retained step counts. Use the terminal
parent that actually produced the required outputs, not a guessed latest run or an unrelated
canceled rerun. Missing outputs, changed graph/I/O, changed frozen selection or uncertain workers
refuse the operation without a whole-graph fallback. The selection, parent output hashes and
executor source digest participate in the existing durable submission identity. See
[targeted parent re-execution](recovery-repair.md#targeted-parent-re-execution) for the checks and
the distinction between retaining input evidence and rerunning its producer.

### Per-run profile and overlay

`review-start --profile X --overlay F` (`-Profile X -Overlay F`) applies to that run only; the stack
is not restarted. Each value defaults first to what a resumed run (`--run-id`) recorded, then to the
container's `APPSEC_REVIEW_PROFILE` / `APPSEC_REVIEW_CONFIG_OVERLAY`. `review-start` prints each choice with
its source (`requested`, `recorded by run …` or `container default`) and launches with the Dagster tags
`appsec/profile=<name>` and `appsec/overlay=<container path>|none`. The code location resolves the run's
configuration from those tags with the same validation as the environment: a known profile, an overlay
under `test/acceptance`, and the same profile and overlay allowlists. The resolved choice is recorded
under `selection` (`profile`, `overlay`, `source`) in `runs/<run-id>/data/configuration/manifest.json`,
and a resumed run refuses a different selection from the one it was bound to. Runs launched without
the tags use the container environment, as before.

`review-start --compiler-target clang|msvc` (`-CompilerTarget clang|msvc`) also selects
the debug-symbol lane for that run, using the `appsec/compiler_target` tag. The default is
`clang`; a resumed run restores its frozen `selection.compiler_target` and refuses a
different explicit choice before submission. The compiler target participates in the
submission identity and resolved configuration hash. It is not a capacity-overlay key,
does not change the target checkout, and does not provision an MSVC build host.
See [build-bound debug symbols](../architecture/debug-symbol-indexing.md).

`review-start --cbmc|--no-cbmc` (`-Cbmc` / `-NoCbmc`) controls `job_cbmc_analysis` per run via
`appsec/cbmc=true|false` (cannot combine `--cbmc` with `--no-build`). Because `job_cbmc_analysis`
is disabled by default in `appsec-review.toml`, `review-start --cbmc` refuses (exit 3) when the
running `code-location` compiled `wave1_review` without `job_cbmc_analysis` and directs you to
`scripts/stack-restart.sh --cbmc` (`.\scripts\stack-restart.ps1 -Wsl -Cbmc`). Conversely, on a
CBMC-enabled stack, `review-start --no-cbmc` runs per review without restarting the stack
(`job_cbmc_analysis` short-circuits with `SKIPPED_POLICY`).

`review-start --no-build` (`-NoBuild`) runs a source-only review: the target is not built, and the jobs that
need a build are skipped by policy. The choice is recorded with the run (tag `appsec/no_build`), and a
resumed run cannot be changed to it. The profile `copilot-prod-neon-no-build` always works this way.

Some values stay fixed per container and are refused instead of silently ignored:

- The provider family. Copilot profiles need the `-copilot` image and compose overlay, so switching between
  `dev`/`prod` and any `copilot-*` profile is refused (exit 3) with the `scripts/stack-restart --profile X`
  command. Within a family the switch is per run.
- `--target` and `--recording`. They must match the container, as before.
- Native execution. Its operator contract pins one configuration and resource budget, so any
  differing selection is refused.
- The `tree_sitter_ast` job. It builds its executor from the container configuration and refuses
  tags that select another.

`orchestration.dagster.pools.*` from an overlay applies to the selected run. The pools are tag
concurrency limits of the run's own multiprocess executor (the instance has no pool configuration),
so the run's executor is rebuilt with its values. Each run enforces its own limits; they are not
shared across concurrent runs.

**Resource budget guard.** Every run on the host shares `runs/metadata/resource-admission/leases.json`,
which admits against the smallest limits recorded by any lease. A run whose `review_policy.resources`
differ would silently clamp every concurrent run. When a run is active or the ledger holds leases,
`review-start` resolves the new run's budget and compares it with each active run's budget (from that
run's tags, defaulting to the container's selection) and with every recorded lease. It refuses
(exit 3) on any difference and names the conflicts. `--force` does not override this: wait for the
other runs or choose a matching selection. Capacity overlays can set `review_policy.resources.*`;
the guard also covers leases from other launchers. Before this check, `review-start` releases the leases
of processes that no longer exist and removes their Linux and Windows containers. A lease whose owner is still
running, or whose container cannot be confirmed gone, stays. `--dry-run` only reports what it would release.

**Host capacity guard.** An overlay named `<name>-capacity-overlay.toml` can have a matching file
`deploy/dagster/capacity/<name>.toml` with the least memory the host must have. `review-start` then refuses
(exit 3) when a `deploy/dagster/.env` value, a live slice or the running code-location container is below it, or
when the actions slice is smaller than the run's memory budget. This also applies to `--dry-run` and restarts, and
`--force` does not override it. `APPSEC_REVIEW_CAPACITY=<name>` in `.env` requires that capacity for every run, and
also for `lifecycle.py start`, `reload` and `status`. Without a required capacity, `review-start` only warns when
the actions slice is smaller than the budget. It also warns when the Windows system drive has less than 10 GiB free.
See [host capacity files](../../deploy/dagster/README.md#host-capacity-files).

**Windows CodeQL guard.** When the host runs CodeQL in Windows containers, `review-start` checks the Windows Docker
engine, image ID, network, memory and free disk, and refuses (exit 3) with the reason if one is wrong. See
[Windows analysis container](codeql-analysis.md#windows-analysis-container).

`--purge-volumes` is separate and explicit. It prints the project's containers and volumes (the
PostgreSQL database and the Dagster storage, with every run's history), refuses without `--yes`, and
then removes only those. Nothing else is removed.

```bash
scripts/stack-start.sh --build
scripts/stack-restart.sh --target cpp-multivuln-v1 --overlay cpp-multivuln-v1/capacity-overlay.toml --recording record
scripts/stack-stop.sh --purge-volumes --yes --dry-run
scripts/stack-logs.sh code-location --tail 50 --follow
```

```powershell
.\scripts\stack-start.ps1 -Wsl -Build
.\scripts\stack-logs.ps1 -Wsl code-location -Tail 50
```

## Reviews

### Launch route

`review-start` uses the route the deployment README documents and `stepwise.py` and `review_run.py`
share: `dagster job launch -w /opt/dagster/home/workspace.yaml -l appsec_review -j wave1_review
--run-id <uuid>` executed in the webserver container, with a submission-identity tag and an additional
application-run tag when resuming. It is the
supported route because the Dagster daemon and run storage stay the single owner of the run, the
Dagster UUID is known before the run exists, and the application run id is read back from the run's
`appsec/application_run_id` tag. `review_run.py submit` enters the same guarded implementation,
including the image-pin preflight, the CodeQL preinstalled-runtime preflight
(`verify_codeql_runtimes`: when `job_codeql_analysis` is enabled without `[review_policy.image_builder]`,
refuses exit 3 if the pinned CodeQL inventory image lacks a `preinstalled_runtimes` declaration for
the effective runtime user or its runtime image is absent locally, and warns for undeclared
compiled profiles `native`, `java`, `go`, `dotnet`), and the model login probe (`--no-probe` skips the probe on
either); its `--run-id` supplies a Dagster UUID, whereas
`review-start --run-id` selects an existing application run to resume.

For **collection without a review**, use `scripts/review-start.sh --collection-only`
(`-CollectionOnly` in PowerShell) with an existing target checkout. `--dry-run` prints the
selected jobs and `-j wave1_collection` without submitting. The direct CLI equivalent is
`appsec-review start --target PATH --collection-only`. Without the switch the review graph
is unchanged. Collection runs the normal profile's exact ancestors of `job_review_data_indexing`,
then the publisher itself. Build inputs, scanner settings, model preflight and history settings
are unchanged. No downstream review, hunt or PoC job runs. Collection is a fresh run, not a
cancellation or a resumable prefix of a review.

An incompatible prefix is refused, not trimmed. In particular, a profile that includes
`job_cbmc_analysis` (scanner-seeded counterexample traces) or dynamically authorized OWASP
assessment is not admitted for collection. Upstream jobs that `SUPPORTED_PRODUCERS` in
`src/appsec_review/config/collection.py` does not list, native execution, system
acquisition, external binary publications and development input overrides are also refused.
The deployment and selected profile must agree on the publication prefix.

With the shipped base recipe (`[jobs.job_cbmc_analysis.settings] enabled = false`), preview
the collection directly with `scripts/review-start.sh --profile dev --collection-only --dry-run`:
that configuration has 34 jobs through publication, versus 51 in the default review. When CBMC
is enabled (`--cbmc`, `APPSEC_REVIEW_CBMC=true`, or `enabled = true` in TOML), the 52-job
review includes `job_cbmc_analysis` and `--collection-only` refuses `job_cbmc_analysis`.
`--collection-only` never silently disables CBMC; choose the intended CBMC setting explicitly.

ESBMC is also off by default. If the profile or the stack turns it on, a collection run leaves
`job_esbmc_analysis` out, and the dry run's job list shows that. Asking for both
(`--collection-only --esbmc`) is refused.

The last job is `job_review_data_indexing`. Its accepted, read-only inventory records
producer identities, input shard hashes, counts and references to named gap streams. The terminal
receipt pins the catalog and inventory by attempt path and SHA-256 and says **review not performed**. Gaps do
not imply a clean target; a failed required job or publication fails the run. Job timing,
metrics and final telemetry use the usual reporting paths. Start a fresh run for a review;
do not resume a collection as a review.

The last check before anything is recorded is the model login (safety rule 7). A mounted Claude
login that has expired answers `401` in seconds; without the check that surfaced only as a failed
`job_model_connectivity`, after a run, a submission intent and a failed attempt existed. The
refusal names the class (for example `the Claude OAuth token looks expired or missing`) and the
remedy `stack-start` prints: on WSL and Linux run `claude -p "ok"` on the host, which refreshes the
shared `~/.claude` token the stack mounts read-only; on a native Windows stack sign in again inside
the container; for a Copilot profile sign in the
[dedicated account](model-profiles.md#copilot-with-a-separate-github-identity). Then start the
review again. The probe is a login check, not a guarantee: a login can still expire during a run.

Both entrypoints serialize launch admission with a bounded kernel file lock under
`runs/metadata/dagster-submission/`. After preflight, `active.json` durably records the Dagster UUID,
source and target Git commits, configuration layer hashes (base, selected profile and overlay),
recording mode, Compose project, GraphQL endpoint, application resume ID and running code-location
image ID. Source tracked files must be unchanged and the target must be clean, including untracked
files. The target must map beneath this checkout's `targets/` mount. These are operator-input
identities, not proof that the image contains the checkout's implementation: installed-package
provenance and resolved runtime configuration still require the deployment preflight.

The intent is `UNCERTAIN` **before** invoking Dagster and becomes `SUBMITTED` only after the launch
command returns successfully. Failure, timeout, interruption or lost response retains the intent.
Another invocation, even with `--force`, cannot launch until explicit reconciliation. A changed
source, target, configuration or image reports an identity mismatch rather than replacing the
intent. A dry run writes nothing and still refuses an occupied intent. The lock coordinates these
two entrypoints in this checkout; it cannot prevent an operator from bypassing them with a raw
Dagster command or another deployment.

Inspect the exact recorded UUID in Dagster before explicitly acknowledging a terminal run:

```bash
python deploy/dagster/bin/review_run.py reconcile --run-id DAGSTER_UUID --url http://127.0.0.1:3000/graphql
```

Reconciliation requires the original endpoint, exact UUID, terminal `wave1_review` state and
matching `appsec/submission_identity` tag. Unknown runs, unavailable responses and identity
mismatches retain the reservation; do not delete the intent or invent a new UUID to work around
them. Reconciliation itself never submits a run. A subsequent separately authorized launch archives
the acknowledged intent as `<uuid>.json` before recording a new one; old UUIDs cannot be reused.
This acknowledgement does **not** certify descendant/container cleanup, release resource leases,
enable automatic retries, or establish first-error safety. First-error safety is a separate,
explicit launch policy described below; cleanup still requires independent confirmation.

### Opt-in first-error policy

After deployment and resource preflight, `review-start --stop-on-first-error` (PowerShell:
`-StopOnFirstError`) or `review_run.py submit --stop-on-first-error` freezes an execution-safety
envelope in the Dagster run configuration. It binds the Dagster UUID and the submission's
source, target and configuration identities. Its correlation hash and `dagster/max_retries=0`
are run tags. The deployed executor validates the envelope against the loaded configuration,
disables step retries, and starts one admission controller inside the existing run worker.
It does not start another scheduler or change profile files, models, budgets, or assurance.

The controller serializes cross-process admission through a private, same-UID Unix socket.
Its journal and ordered events are retained at
`runs/metadata/dagster-safety/<dagster-uuid>.json` and `.jsonl`. An admitted action is recorded
before its grant is returned. The first unexpected failure closes admission permanently;
queued threads, new model requests, retries, build repairs and further tool actions cannot
obtain another grant. Lost controller contact, failed journal writes and uncertain grant
responses fail closed. An existing journal is never adopted or restarted automatically.
Without the opt-in envelope, existing retry and gap behavior is unchanged.

Producer failures are intercepted before normal failure-to-gap conversion. Declared findings
exit codes, OSV's documented unsupported-input result, missing history, and cell authority or
budget dispositions retain their existing meaning. A producer exceeding a configured output
bound stops with `expected_policy_stop` recorded rather than being represented as a clean
completed result. Partial tool output, failed durations, cell attempts and exception evidence
remain in the run; failed outputs are not successful reusable checkpoints.

The controller requests termination of that exact Dagster run once. A termination request is
not proof that work died. Cleanup removes only tracked containers and requires explicit
absence, not just `Running=false`; dependent volumes are retained if container removal is
uncertain. Local CLI process groups are generation-checked before signaling. Unknown
descendants, incomplete SDK teardown, uncertain cancellation and quarantined resource leases
remain unresolved rather than being released or reported as cleaned up. Inspect the
controller journal, resource leases, Dagster state and actual descendants before recovery.
Partial execution receipts marked `cleanup: PENDING` deliberately do not certify cleanup.

This mode requires the matching installed implementation and Linux peer-authenticated Unix
sockets. Native-broker cancellation is not commissioned for this mode and is refused, never
replaced with ambient Docker execution. This software policy does not supply an aggregate
service/tool cgroup budget, commission an image builder, install dependencies, activate new
images, or make compilation ready. Those are separate deployment prerequisites.

After the cause is fixed, `review-restart --run-id <application run> --parent-run-id <Dagster run>`
continues the same application run, as it does for a run without this policy. The restart keeps the
run's first-error mode; the flag itself is only for a fresh review. The new Dagster run gets its own
policy, journal and controller. The old controller is never reopened: its journal stays under
`runs/metadata/dagster-safety/`, and its policy moves to
`data/configuration/execution-safety/<old dagster-uuid>.json`. The restart is refused while a local
process that the old controller recorded still runs. A plain `review-start --run-id` of such a run is
refused. Do not delete a stopped policy journal or submission intent to obtain a retry; nothing
restarts by itself.

The target and recording mode are environment variables of the running containers, fixed when they
were created. `review-start` checks the requested `--target` and `--recording` against the
code-location container and refuses (exit 3) with the `stack-restart` command that would change
them; it never changes a running stack. Profile and capacity overlay can instead be selected
[per run](#per-run-profile-and-overlay), subject to the provider and resource-budget guards.

| Script | Purpose |
| --- | --- |
| `review-start [--target T] [--profile P] [--overlay F] [--recording M] [--compiler-target clang\|msvc] [--collection-only] [--no-build] [--cbmc\|--no-cbmc] [--run-id ID] [--parent-run-id UUID --restart-from-job JOB... [--restart-from-step STEP...]] [--stop-on-first-error] [--no-probe] [--id-wait S] [--dry-run] [--force]` | Launch `wave1_review` and return at once. Prints the Dagster run id, the application run id (read back from `runs/<run_id>/run.json` (`appsec-review/run-metadata/1`) for up to `--id-wait` seconds, default 60, else "pending") and the URL. `--profile`/`--overlay` select this run's profile and capacity overlay ([per run](#per-run-profile-and-overlay)); `--target`/`--recording` must match the container. `--run-id` resumes an existing application run (`runs/<run_id>/run.json` must exist) and cannot be combined with `--stop-on-first-error` (a restart keeps the mode the run was started with); pairing `--parent-run-id` and `--restart-from-job` prepares a topological directory restart from `JOB` forward ([recovery](recovery-repair.md)). Refuses when the stack is down, an image pin has moved, CodeQL is enabled without an image builder and the inventory image lacks a matching `preinstalled_runtimes` entry, a run is active (unless `--force`), the selected resource budget differs from an active run's or lease's (even with `--force`), the host is below a required [host capacity](#per-run-profile-and-overlay) (even with `--force`), or, last and before anything is recorded, the selected profile's model login does not answer the probe (even with `--force`; `--no-probe` skips the probe, `--dry-run` does not run it). |
| `review-watch [--run ID] [--once] [--interval S]` | Poll the GraphQL API. Prints one line when each job starts (`[ 12.3 min] started codeql_analysis (14/33 jobs)`), one line per failed step, and a final line. Works for any run, whoever started it; `--run` takes a Dagster uuid or an application run id; without it the active run (else the latest). Exit 0 for `SUCCESS`, 1 for `FAILURE`/`CANCELED`. `--once` prints a snapshot and exits. |
| `review-status [--limit N]` | Recent runs with status, application run id, start and duration, and for each active run its started and finished jobs and current steps. |
| `review-stop [--now] [--yes] [--reason TEXT] [--dry-run]` | End the current review: lists every non-terminal run, then terminates them through `recover_runs.py`. Default policy `SAFE_TERMINATE`; `--now` uses `MARK_AS_CANCELED_IMMEDIATELY`, which marks runs canceled without waiting (their tool containers may keep running). Needs `--yes` when more than one run is affected. Nothing active is a no-op, exit 0. |
| `review-stop-id <id> [--now] [--yes] [--reason TEXT] [--dry-run]` | End one review. `<id>` is a Dagster run id (uuid) or an application run id such as `2026-10-21-0007`, resolved through the runs' tags. Refuses (3) a terminal run, answers 4 when nothing matches; needs `--yes` if several active Dagster runs share the application run. A queued run has no application tag yet, so use its Dagster id. |
| `review-recover <run-id> [--yes] [--no-probe] [--id-wait S] [--dry-run] [--force]` | Recover one failed application run: the existing recovery steps, in their documented order, stopping at the first refusal ([below](#recovering-a-failed-run)). Asks once before admission and resume; `--yes` pre-confirms. Exit 3 on any refusal or a declined confirmation, 4 when the run or its Dagster dispatches are not found, 0 after the resume was submitted or when nothing was accepted and a fresh review is offered instead. |
| `review-restart --run-id <run-id> [--rerun-job JOB]... [--keep-degraded] [--allow-rebuild] [--update] [--parent-run-id UUID] [--profile P] [--overlay F] [--target T] [--compiler-target C] [--reason TEXT] [--no-probe] [--wait S] [--interval S] [--dry-run]` | Restart one application run after a fix and keep its finished jobs, in one command ([below](#restarting-the-same-run-after-a-fix)). Stops the run if it is active, works out which jobs must run again, reloads the stack, launches a re-execution of the parent Dagster run and waits until it is started. Exit 0 when the new run is started or nothing needs to run again, 1 when a step failed, 2 for wrong arguments, 3 on a refusal, 4 when the run or its Dagster dispatch is not found. |

```bash
scripts/review-start.sh --dry-run
scripts/review-start.sh
scripts/review-watch.sh --interval 30
scripts/review-status.sh --limit 5
scripts/review-stop-id.sh 2026-10-21-0007 --dry-run
scripts/review-recover.sh 2026-11-11-0001 --dry-run
scripts/review-recover.sh 2026-11-11-0001
scripts/review-restart.sh --run-id 2026-11-11-0001 --dry-run
scripts/review-restart.sh --run-id 2026-11-11-0001 --update
```

```powershell
.\scripts\review-start.ps1 -Wsl
.\scripts\review-watch.ps1 -Wsl -Run 2026-10-21-0007 -Once
.\scripts\review-recover.ps1 -Wsl 2026-11-11-0001 -DryRun
.\scripts\review-restart.ps1 -Wsl -RunId 2026-11-11-0001 -DryRun
```

### Recovering a failed run

Topological directory recovery ([recovery and restart](recovery-repair.md)) operates directly on
each job instance's `current` symlink under `runs/<run-id>/jobs/<job_id>/<instance>/`:

```bash
scripts/review-start.sh --run-id 2026-11-11-0001 \
  --parent-run-id <dagster_uuid> --restart-from-job <job_id>
```

For direct CLI execution without Dagster, run
`appsec-review resume --run-id <run-id> --restart-from-job <job_id> --target <path>`. Upstream of
`<job_id>`, existing `jobs/<upstream>/*/current` symlinks are kept intact (`REUSE`) when
`current/status.json` (`appsec-review/instance-status/1`) has a reusable terminal status
(`SUCCEEDED`, `COMPLETED_WITH_GAPS`, or `NOT_APPLICABLE`). At `<job_id>` and its transitive DAG
descendants (derived from `Job.consumes` and `schedule_after`), `current` symlinks are unlinked
(`RUN`) while leaving historical `attempt_0001`, `attempt_0002`, ... directories intact on disk for
forensics, preventing downstream jobs from reading stale outputs.

Read-only monitoring and reporting entrypoints (`python -m appsec_review.observability.monitor`,
`scripts/smoke-score.py`, `scripts/cell-outcomes.py`, and `scripts/live-run-report.py`) inspect `runs/<run-id>/run.json`
(`appsec-review/run-metadata/1`) and
`runs/<run-id>/jobs/<job_id>/<instance>/current/{status.json,gaps.jsonl,out/<artifact_name>/}`
(`appsec-review/instance-status/1`) directly.

**`review-recover` cannot resume a run made by the current code; use `review-restart`.** It looks for
finished jobs in `data/jobs/<job>/latest.json`, which jobs no longer write, so it reports that nothing
is reusable and prints the command for a fresh review. Its later steps would fail as well: the stop probe
does not load and the CLI has no `admit-repair` command ([T-5305](../TODO.md)).
The rest of this section describes what the script was built to do.

`review-recover <run-id>` is the wrapper around stop verification and whole-run resume. It adds no
authority: each step is the existing check, it refuses for the existing reasons, and the first
refusal ends the sequence with that step's own message (exit 3). Nothing is retried, skipped or
forced past a refusal, and no step is implied by an earlier one succeeding.

| Step | What runs | Refuses when |
| --- | --- | --- |
| 1 | Lists the run's recorded Dagster dispatches (runs tagged with the application run, plus any recorded attempt dispatches), then the active-run guard. | A dispatch of this run is not terminal (never overridden by `--force`), a recorded dispatch is unknown to Dagster, Dagster cannot be queried, or another review is active (`--force` overrides only that last case, as on `review-start`). |
| 2 | `review_run.py reconcile` logic for this run's `SUBMITTED` submission intent. | The intent is `UNCERTAIN`, belongs to a dispatch that is not this run's, or reconciliation itself refuses (not terminal, identity mismatch, endpoint). The intent is retained; an unreconciled submission still blocks every launch. |
| 3 | The stop-verification probe inside the code-location container, for every dispatch, under the run's resume lock. | Any dispatch is absent, foreign, non-terminal or has a live or unknown worker; a registered worker or retained lease remains; the probe fails or does not cover a dispatch. A failed step is not proof that a worker stopped. |
| 4 | `plan-repair` in the code-location container under the run's recorded profile and overlay. It summarizes reusable completed `jobs/<job_id>/*/current` instances (`REUSE`), jobs scheduled to execute (`RUN`), and any refusal reasons, and writes the plan to `repair-plan-<sha>.json`. | Recovery planning refuses or finds an inadmissible configuration change. |
| 5 | One confirmation, then `admit-repair` with exactly that plan, then `review-start --run-id <run-id>` with all of its guards (submission identity, image pins, resource budget, model login). | The confirmation is declined or absent, the plan no longer matches, or `review-start` refuses. |

- `--yes` (`-Yes`) pre-confirms step 5. `--force` never confirms anything.
- `--dry-run` performs the read-only part of steps 1 and 2 (it can refuse), prints the ordered
  commands of steps 2 to 5 and executes none of them: no reconcile, no container command, no
  launch.
- `--no-probe` and `--id-wait` are passed to the resume (`review-start`).
- When no job of the run has a reusable completed `current/status.json` instance, resuming would
  reuse nothing. After steps 1 and 2 the script says so, prints the `review-start` command for a
  fresh review and exits 0 without launching it.
- A stepwise walk (`runs/metadata/stepwise/<run-id>/state.json`) is refused: recover it serially
  with `stepwise.py recover`, because a whole-graph resume would bypass its job-by-job acceptance.
  `stepwise.py` does not start at present ([T-5305](../TODO.md)).
- A refusal after step 2 leaves the submission reconciled and after step 3 leaves the stop receipts;
  running the script again repeats every check.

### Restarting the same run after a fix

Use `review-restart` when a job of a run failed (or produced something you want again), the fix is
in the code, and the finished jobs are still good:

```bash
scripts/review-restart.sh --run-id 2026-11-11-0001 --dry-run   # what is kept, what runs again
scripts/review-restart.sh --run-id 2026-11-11-0001 --update    # do it, on the latest origin/main
```

| Situation | Command |
| --- | --- |
| A fix is ready and the same run must continue, whether it is still active or has ended | `review-restart` |
| The run has ended, the stack already runs the code you want, and you want to resume the whole graph with the finished jobs reused | `review-start --run-id ID` |
| You want to choose the parent run and the restart jobs yourself | `review-start --parent-run-id UUID --restart-from-job JOB` |
| The configuration (profile, overlay, compiler target) or the target must change | a fresh `review-start` |

`review-recover` never stops a run, never reloads the stack and does not link the new Dagster run to
the old one. `review-restart` does all three. It uses the existing stop, reload, reconcile and
launch code with their guards, and never uses `--force`.

| Step | What happens |
| --- | --- |
| before | Prints the plan and makes every check that can be made in advance, including whether the steps and configuration of the version to run fit the parent run. With `--update`, this is checked on a scratch copy of the fetched `origin/main`. A refusal here changes nothing, and an active run keeps running. |
| 1 | Stops the run at once (as `review-stop-id --now`) and waits until Dagster reports it ended. Skipped when it has ended. |
| 2 | Waits for the `wave1_error_state` run that Dagster starts about a minute after a stop or failure, and for its end. A reload during that run would orphan it, and the orphan would block the launch. |
| 3 | With `--update`: `git merge --ff-only` of the `origin/main` commit that was checked. Without it, the checkout is used as it is. When the checkout moved, the command continues in a new process so that it uses the updated code. |
| 4 | Works out the plan and checks it again, because jobs may have finished before the stop. A refusal here comes before the reload; the run is already stopped. |
| 5 | Reloads the stack (as `stack-restart --code-location-only`), which signs the current sources. |
| 6 | Reconciles the old run's submission record, if there is one. |
| 7 | Runs the launch as a dry run. |
| 8 | Launches, and waits up to 60 s for the application run id. |
| 9 | Waits until the new Dagster run is `STARTED` and prints the old and new ids. |

**Which jobs run again.** A job runs again when it has no finished output, when one of its steps
failed in the parent run, when it finished with placeholder output only, when you name it with
`--rerun-job`, or when it depends on such a job. Everything else is kept. The command starts from the
fewest jobs that reach all of them, and prints the kept jobs, the restart jobs, every job that runs
again with the reason, and the finished jobs among them.

- **Placeholder output.** An optional job whose worker was killed twice (for example, out of memory) can
  end as `COMPLETED_WITH_GAPS` with only generated placeholders. In a run from an older version, any job can. (Now a
  job that the review needs [fails](recovery-repair.md#a-step-that-fails-twice) instead.) A job that
  holds only placeholders runs again unless you pass `--keep-degraded`. A job with
  some real output is kept and listed as degraded; add `--rerun-job` to run it again.
- **Gaps from an unexpected internal error.** An optional job in which our own code failed twice still finishes,
  with a gap, and is kept: a fix alone does not repeat it. The plan lists each such kept job with the gap and the
  `--rerun-job` option that repeats it. The fault type in `data/logs/pipeline.jsonl` decides (`unit_exception`, or a
  review lane that failed in an older version), so memory faults, killed workers and ordinary tool gaps are not
  listed. A degraded job whose cause the log does not hold is named separately. Errors that a job catches itself (for example
  `SOURCE_LANE_FAILED` or `OWASP_BATCH_FAILED`) are not listed, because their records do not tell an internal error
  from an external one. At most the last 1 GiB of the log is read; the plan says when that was not all of it.
- **Jobs that are new since the run started.** A new job runs when a job that runs again reads its
  output (required or optional), when you name it with `--rerun-job`, or when only the last step of the
  graph waits for it. The plan shows it as `new in this version, runs for the first time`. Every job
  that depends on it runs again too, including finished ones. The run gets the new job's settings as a
  configuration revision; finished jobs stay valid under the frozen configuration. Other new jobs are
  listed as `left out` and do not run.
- **Disabled jobs.** A job that the configuration turns off cannot be restarted. These jobs are listed.

**What it refuses, before it stops anything:** repeating a finished `job_project_build` or
`job_language_build` (accept the cost with `--allow-rebuild`); uncommitted changes to tracked files;
another active run on the same stack; an option that differs from what the parent run recorded; a
stack set up for another target or model provider; a submission record that is not this run's; a
stepwise walk; a step of a kept job that the version to run changed; a configuration that this run
cannot adopt; a finished job that is not valid under it; a kept job whose result Dagster does not
have; and a Dagster web server that does not answer or does not know the parent run's steps.

**A fix that is already in the checkout.** From the moment the mounted sources change until the next
reload, no new Python process starts in the containers: each start compares the sources with the signed
ones and ends with exit code 78. The checks therefore start nothing there. They read the parent run's
steps from Dagster's stored records through its web server, which was started before the change and keeps
answering, and they read the version to run with the host's Python. So the preview and the restart work
with `--update` and also after a `git pull`. Docker's health checks do start Python, so the containers show
as `unhealthy` until the reload; this alone stops nothing.

**Defaults.** The parent is the run's latest Dagster dispatch. Profile, overlay, compiler target and
target come from its Dagster tags, the run folder and the submission record. The application run id
is always required. `--wait` (default 600 s) limits each wait; step 2 may take 180 s longer.
`APPSEC_REVIEW_PRODUCT` selects `runs/<product>/` as in the other scripts.

**After a failure**, the message names the step. Fix the cause and run the same command again: every
step reads the current state, so finished steps are not repeated in a harmful way. If the launch went
out but its start was not seen, the command waits for that run and does not launch a second one. Once
the new run is started, running the command again is a new restart and stops it.

The receipt is `runs/metadata/review-restart/<run-id>/<time>-<id>.json`
(`appsec-review/review-restart/1`): old and new Dagster ids, checkout commit, kept jobs, restart
jobs, the reason for each repeated job, the new jobs that run (`new`) or are left out (`left_out`), and
the launch state.

## clean-temp

`clean-temp` removes the disposable tree that `AGENTS.md` designates: entries of `test/tmp/` (pytest
base temp, the pytest cache at `test/tmp/.pytest_cache`, session scratch directories and the logs of
`run-tests`). It is a dry run unless `--yes` is given: it lists each entry with its size, then a
summary, and deletes nothing.

- `--older-than AGE` (default `2h`; `30m`, `1d`, or `0` for everything) keeps entries modified within
  that time, measured by the newest file inside the entry, so a concurrent session's fresh state
  survives.
- It deletes only direct children of the repository's real `test/tmp`. It refuses (exit 3) when
  `test/tmp` is a symlink or resolves outside the repository, skips any entry containing a symlink that
  points outside `test/tmp` and any top-level symlink (never followed or removed), skips entries that
  contain git-tracked files, and never touches `runs/`, `data/`, `targets/`, `old/`,
  `test/acceptance/` or anything outside `test/tmp`.
- `--docker` also lists, and never removes, containers named `appsec-review-build-*` (the build
  executor's disposable containers) and volumes named `appsec-codeql-*` (CodeQL's disposable database
  volumes). The Dagster project's own containers and volumes are never listed.

```bash
scripts/clean-temp.sh                       # dry run
scripts/clean-temp.sh --older-than 30m --yes
scripts/clean-temp.sh --docker
```

## run-tests

### Explicit acceptance profiles

`--acceptance <profile>` (`-Acceptance <profile>`) selects the separate bounded acceptance
driver, not one of the legacy suites below. For example:

```bash
scripts/run-tests.sh --acceptance quick --workers 1 --dry-run
scripts/run-tests.sh --acceptance graphs --workers 1
```

```powershell
.\scripts\run-tests.ps1 -Acceptance quick -Workers 1 -DryRun
.\scripts\run-tests.ps1 -Acceptance graphs -Workers 1
```

Acceptance requires the checkout's own virtual environment, always treats missing/skipped/failed
required coverage as failure, and writes its result/logs/fixture runs only under a unique
`test/tmp/acceptance/` root. `--workers` (`-Workers`) defaults to 1 and permits at most 2.
Staged review selects dependency-ready producer phases, frozen-input checkpoints and supervisor
seals before fresh private consumers. Failed producers leave descendants explicitly blocked,
not executed or successfully skipped. At frozen `856300ca`, the approved series passed
`review-report-integrity` 12/12, `review-outcomes` 10/10 and unchanged `review` 13/13 in that
sequential order, with fresh invocations and two workers each. The 35 executions / 31 unique
cases took 1138.249 seconds wrapper wall time; all 600-second profile and individual
60/120-second caps passed, with collection/case cleanup zero and no production services
touched. Exact results/hashes are in the [series receipt](bounded-acceptance.md#qualified-series-at-856300ca).

Strict producer detachment/checkpoints/seals/private copies remain; new integrity consumers
retain ordinary 60-second caps. Monolithic `review-exhaustive` has 31 cases, still capped at
600 seconds and **not qualified**, not an umbrella alias for the series. Earlier monolithic
and `086ded0a` failures remain recorded. Historical `a4ce5459` three quick warm passes and
one-worker portable process pass are not new-source or serial-quick proof. Tagged workers
use their existing 120-second exception internally; other lifecycle helper cases retain 60.
No global cap increase or platform/provider-wide clearance is implied.
`--deadline` / `-Deadline` and `--case-deadline` / `-CaseDeadline` only lower profile caps.
Legacy suites, arbitrary pytest arguments, `--parallel` and `--background` cannot be combined
with acceptance; the known-failure exemption below does not apply.

See [bounded integration acceptance](bounded-acceptance.md) for profile selections, prerequisites,
strict collection and cleanup, output schemas, budgets, unimplemented optional profiles and the
shared-host caveat. The driver does not use a production Dagster endpoint or restart the stack.

### Focused pytest and explicit suites

`run-tests` wraps pytest. It uses the checkout's `.venv` (`.venv/bin/python` or
`.venv\Scripts\python.exe`) or explicit `APPSEC_PYTHON`; the Python runner never borrows the
main checkout's environment. Prepare this checkout's own environment and verify its editable
import provenance before testing. Each run gets a unique timestamp/PID base under `test/tmp/`
and collection/execution logs under `test/tmp/logs/`.

Focused arguments after `--` must include exact existing `.py` files under `tests/` or node IDs
in those files. Root/dot/directory selectors, file glob tokens, symlink/parent traversal, duplicates,
missing files and accidental prose punctuation are refused **before starting pytest**. Options
with operands (`-k`, `-m`, `--maxfail`, `--tb`, `--durations`, `--durations-min`, `--capture`,
`--color`, `--shuffle-seed`) consume that operand, not another selector. Ordinary verbosity,
capture and strict-marker flags are supported. Unsupported/scope-changing options, ambient
`PYTEST_ADDOPTS`, and overrides of the wrapper's config, root, workers or report are refused.
There is no default broad run: name a suite explicitly or select exact files/nodes.
Shell-expanded filenames are indistinguishable from an explicit file list once received;
do not use shell globs. Review the printed selectors and pin their expected collection count.

All pytest invocations have visible, validated bounds: **200 tests**, **30 seconds collection**,
and **300 seconds total**, including collection, execution and owned cleanup. This total gives
runner-driven unit files headroom without weakening exact scope or per-test limits. `--max-tests`,
`--collection-seconds`, and `--timeout-seconds` explicitly override those limits; finite positive
values are required. `--expect-tests N` additionally requires exactly the inspected count
(`1 <= N <= max-tests`). A bounded collection preflight records and prints the actual count and
every node before execution. Empty, partly empty, duplicate, out-of-scope and over-limit
collections fail. Every execution worker must prove the same final node collection before its
first test; collection drift is a refusal, never a baseline success.

The supervisor reuses the acceptance runner's owned Linux subreaper/Windows Job Object cleanup,
including Linux descendants that create another session. It never kills by process name or
touches unrelated workers. Cleanup time is reserved inside each deadline. Timeout exits 124;
unconfirmed cleanup, missing collection proof and collection errors remain nonzero even when
pytest printed passing assertions or a baseline lists all failures. Collection logs, execution
logs, node manifests, per-phase supervision/cleanup receipts and any junit/timings survive under
`test/tmp/`. The final JSON report adds selectors, bounds, phase results and total elapsed time.

| Suite | Runs |
| --- | --- |
| `fast` | all of `tests/` except `tests/live`, `tests/test_live_*.py`, `tests/acceptance` and `tests/integration`; any other heavy-tier collected path is refused |
| `all-offline` | everything except live and bounded acceptance tests (includes `tests/integration`; manual only) |
| `review` | `tests/review` |
| `orchestration` | `tests/orchestration`, the Dagster host/smoke/verify tests, the job runtime, launch and resume tests, and the operator-script tests |
| `docs` | documentation, repository hygiene, docs-sync and skill-separation tests |
| `graph` | `tests/graph` and the code-graph index job test |
| `live` | opt-in: `tests/live`, `tests/test_live_*.py`, `tests/integration`; needs Docker, the tool images, target checkouts and model access, and prints a warning |

Options: `--dry-run` prints the command, scope, bounds and log path without collection or execution.
`--background` is refused because the old detached worker had no supervisor; use your host to
background the **entire wrapper** instead. `--parallel` runs `--test-workers N` xdist workers
(default 8; never `-n auto`, which starts one worker per core and overloads a host that also runs
the review stack), requiring `pytest-xdist` rather than silently falling back to serial execution, and
`--strict` also fails on known failures. Named suites other than `live` run in a shuffled order so
order-coupled tests surface; the printed command shows `--shuffle-seed=<n>`, `--shuffle-seed <n>`
reproduces an order and `--no-shuffle` keeps collection order. For a focused selection pass
exact files/nodes and supported pytest options after `--`; that selection is shuffled only when
`--shuffle-seed` is given. Test standards and the working loop are in
[`../architecture/testing.md`](../architecture/testing.md).

`--coverage PACKAGE` (`-Coverage PACKAGE`) records line and branch coverage for `appsec_review`
or one dotted module beneath it, including with `--parallel`. Invalid module names are refused
before any subprocess starts; an import probe requires `pytest_cov` in the selected interpreter
(also for `--dry-run`). The execution command alone gains `--cov=PACKAGE --cov-branch
--cov-report=json:test/tmp/<session>.coverage.json`, with
`COVERAGE_FILE=test/tmp/<session>.coverage`; the collection command is unchanged.
This option cannot combine with `--acceptance`. Raw `--cov*` flags remain refused.
There is no cache option: `-p no:cacheprovider` remains refused, and pytest's cache already lives
under `test/tmp/.pytest_cache`. Without `--coverage`, the command and report are unchanged.

Named broad suites still require explicit selection and adequate explicit budgets; defaults
are not expanded to make them pass. Integration/live files additionally require `--allow-heavy`
in focused mode. `live` and `all-offline` are explicitly manual suites, not permission to run
them. Bounded acceptance always uses `--acceptance PROFILE` and its existing separate budgets.

`scripts/known-failures.txt` lists node ids that fail without any change of yours, one
`<node id> | <reason>` per line. The final summary reads `N failures, M known`, marks each known
failure, and exits 0 when only known failures remain (unless `--strict`). Remove a line in the same
commit that fixes the failure.

#### The fixed report

Every run also writes pytest's junit file (`test/tmp/tests-<suite>-<timestamp>.junit.xml`,
`junit_family=legacy`) and prints a fixed report after pytest's own output, saved as JSON under
`test/tmp/reports/tests-<suite>-<timestamp>.json`:

- `counts` (passed, failed, error, skipped, xfailed, xpassed) and `elapsed` from pytest's summary line;
- the `log`, `junit` and `timings` paths (the timings database `tests/conftest.py` writes beside the
  base temp);
- only with `--coverage`: two additional lines, `coverage JSON` with its path and `coverage totals`
  with covered/total and missing line and branch counts read from that JSON. Missing, unreadable
  or malformed JSON is reported as unavailable, not as zero coverage or a test failure. The saved
  report includes the same counts or error under `report.coverage`. Coverage numbers and report
  availability never change the wrapper's exit code; the caller owns any coverage gate;
- `slower than 10s`: every test over the unit limit with its duration;
- `failures`: every `FAILED`/`ERROR` node id verbatim, each followed by the `E ` lines of its report;
- `shared error text`: failures whose last `E ` line is the same (whitespace collapsed, memory
  addresses masked), with the count and the first five node ids; groups of one are not listed. It is
  a literal grouping, not a diagnosis: many failures with one signature usually share one cause, and
  naming it stays with the reader;
- with `--baseline FILE`: the differential against the node ids in `FILE` (one per line; a `FAILED`/
  `ERROR` prefix, a ` - message` tail and a `| reason` are ignored) — `new` (failing, not in the
  baseline), `fixed` (in the baseline, ran, passed), `unchanged` and `not run`. The verdict is then
  the differential for completed test runs: new failures exit 1. Collection/supervision failures
  cannot become success through a baseline. `--write-baseline FILE` saves failing ids only after
  a completed test run, never after collection refusal, timeout or uncertain cleanup.

The report classifies nothing: it never says why a test failed or whether a failure matters. That
attribution — stale fixture, runtime regression, environment — stays with whoever owns the change,
and the report gives them the ids and lines to do it from. The wrapper owns `--basetemp`,
`--junitxml` and the worker count: passing those (or `-n auto`) after `--` is refused with exit 2.

```bash
scripts/run-tests.sh -- tests/test_config.py -k overlay
# N is the reviewed collection count; both comparisons use exactly the same selectors.
scripts/run-tests.sh --expect-tests N --parallel --test-workers 2 --write-baseline test/tmp/focused-base.txt -- tests/test_config.py
scripts/run-tests.sh --expect-tests N --parallel --test-workers 2 --baseline test/tmp/focused-base.txt -- tests/test_config.py
```

```powershell
.\scripts\run-tests.ps1 -Suite docs
.\scripts\run-tests.ps1 -Extra tests/test_config.py,-k,overlay
.\scripts\run-tests.ps1 -Parallel -TestWorkers 2 -Baseline test\tmp\focused-base.txt -Extra tests/test_config.py
```

The existing PowerShell parameter surface retains the focused defaults. To pass the new
count/time or manual-heavy controls, invoke the Python entry point directly:
`.venv\Scripts\python.exe deploy/dagster/bin/ops.py run-tests --expect-tests N -- tests/test_config.py`.

## run-readiness

`run-readiness` is the scripted form of [`run-readiness.md`](run-readiness.md) steps 1–5 (T-057 Phase 0);
steps 6–8 (target, stack, gate run) stay manual. Logic: `deploy/dagster/bin/ops_readiness.py`. Steps, in
order, each idempotent and each logged to `runs/run-readiness/<timestamp>/<step>.log`:

| Step | Does | Refuses when |
| --- | --- | --- |
| `host` | `docker context show` against `--docker-context` (this machine's one daemon: `default` for an in-WSL engine, `desktop-linux` for Docker Desktop), `docker info`, `findmnt` on the checkout, `git status` (tracked changes refuse; untracked paths are listed and left alone), Python ≥ 3.11, `openssl version`, `.venv/bin/appsec-review`, the memory slices, the host capacity when one is named, free space on the Windows system drive (warning only) | context differs from the declared daemon; daemon not answering; checkout not on ext4; tracked files modified; no venv; a slice below its minimum; host below the named capacity |
| `key` | `signing keygen` only if the key is absent (never overwritten); `signing export-trust-anchor --into deploy/dagster/trusted-keys`; commits a new anchor (`Trust anchor: <host> operator public key`); `sudo … signing install-trust-anchors` | — |
| `images` | `containers/build.py validate`, `build --all --jobs N --continue-on-error`, `smoke --all`, `report` | any image failed to build: prints the report and stops before smoke, pin and sign (disable the image in the catalog, record it, `--from images`) |
| `pin` | `update-image-pins` (plan), `--write` to ignored `deploy/dagster/host-pins.toml`; no tracked edit or commit | missing/uninspectable image or invalid effective configuration; old bindings remain unchanged |
| `sign` | `signing sign-image --all-pinned --private-key …` | — |
| `codeql` | `scripts/compile-codeql-queries.sh` | — |

Options: `--from STEP` (start there, run the rest), `--only STEP`, `--jobs N` (default 4),
`--docker-context NAME` (default `default`),
`--capacity NAME` (`-Capacity NAME`; checks the host against `deploy/dagster/capacity/NAME.toml`; default:
`APPSEC_REVIEW_CAPACITY` in `deploy/dagster/.env`, else no capacity check),
`--private-key PATH`, `--host-label NAME` (used in the commit message; default: the hostname),
`--dry-run`. The script makes at most one commit, the new trust anchor of the `key` step, and never pushes. The PowerShell twin always runs the
bash twin inside WSL on Windows, because the review host is WSL.

```bash
scripts/run-readiness.sh --dry-run
scripts/run-readiness.sh --host-label "HAL5000 WSL"          # hours: the image build
scripts/run-readiness.sh --only host --capacity large-native # memory limits for a large native target
scripts/run-readiness.sh --from pin                          # after disabling a failed image and rebuilding
```

## host-limits

`host-limits` prints what fits this machine: the four memory limits of `deploy/dagster/.env`
(`APPSEC_REVIEW_CODE_LOCATION_MEMORY` and the three slices), the review's resource budget, and the CodeQL
threads, memory and containers at once. Each line has the current value and the reason. It changes
nothing, and it reads only these keys and the names of the local configuration files from `.env`. Logic:
`deploy/dagster/bin/ops_host_limits.py` and `host_limits` in `runtime/host_sizing.py`.

```bash
scripts/host-limits.sh
scripts/host-limits.sh --physical-memory-gb 64   # the whole computer, for CodeQL in Windows containers
```

```powershell
.\scripts\host-limits.ps1 -Wsl                    # fills in the computer's memory itself
```

| Machine | Slice / services / tools / code location | CodeQL |
| --- | --- | --- |
| 8 processors, Linux sees 8 GiB | 7 / 6 / 4 / 3 GiB | 1 container, 8 threads, 2048 MB |
| 24 processors, 19.5 GiB | 17 / 13 / 10 / 7 GiB | 1 container, 8 threads, 8192 MB |
| 16 processors, 47 GiB (64 GiB computer) | 42 / 32 / 21 / 26 GiB | 2 containers, 8 threads, 8192 MB; on Windows 12288 MB |

The last row equals the values that large native reviews have run with. The other rows are calculated and
have not been tried. Steps on large targets ran out of memory with 14 GiB for the code location, so the
command warns below that.

## Testing the scripts

`tests/test_operator_scripts.py` runs every script against fakes: a `docker` first on `PATH`, a
recording stand-in for `lifecycle.py`, and a local Dagster GraphQL server on a random port, all in a
sandbox copy of the repository under `test/tmp`. It checks `bash -n`, `shellcheck` and the PowerShell
parser when those tools exist, the help and error output, the arguments each script passes to
`lifecycle.py` and `docker exec`, the active-run guard, the stop policies and confirmations, and the
`clean-temp` and `run-tests` rules. For `review-start` they script the model probe's answer and
check that an unanswered probe leaves no submission intent and no launch; for `review-recover` they
script the container's stop-verification and recovery-step answers and check the
order of the container and Dagster calls, each refusal stopping the sequence, the confirmation and
the dry run; for `review-restart` they check the choice of restart jobs, the order (the error-state run
ends before the reload), the refusals before the stop, continuing after a failed step, jobs that are new
since the run started, and that the dry run changes nothing. The tests never touch the real stack, and they do not exercise the real
recovery planner or stop verifier. The planner has its own unit tests
(`tests/test_repair_admission.py`).
