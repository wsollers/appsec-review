---
title: "Starting an appsec review: features and flags"
kind: "operations"
subsystem: "testing and operations"
status: "current"
jobs: ["job_cbmc_analysis", "job_codeql_analysis", "job_cpg_analysis", "job_esbmc_analysis", "job_final_report_publication", "job_inference_security_review", "job_poc_generation", "job_sanitizer_build", "job_source_history_analysis", "job_svf_alias_analysis"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Starting an appsec review: features and flags

**For a Dagster-managed review, use `scripts/review-start` to launch `wave1_review`.**
You do not need to enable each scanner or language on the command line: the catalog and analysis
plan select applicable work from the enabled jobs. Choose the target, model profile, and any
optional features before launch. The direct `appsec-review start` command runs the same enabled
job graph, up to four ready jobs at a time; its operator/deployment route differs from
Dagster's guarded submission, pools and run tags.

## Before the first launch

Complete the [repository setup](../../README.md#what-you-need) and
[Dagster deployment setup](../../deploy/dagster/README.md) first:

- Use the documented Python 3.12 baseline, the package in this checkout's own virtual environment,
  Docker and Compose; [T-160](../TODO.md) records the advertised >=3.11 renderer limitation.
  Bootstrap the deployment before using the stack scripts.
- Sign in to Claude for `dev`/`prod`, or configure the
  [separate Copilot login](model-profiles.md#copilot-with-a-separate-github-identity) for
  the `copilot-*` profiles. A GitHub CLI login is not the Copilot worker login.
  Check inherited model declarations too: `copilot-dev`/`copilot-prod` still have Claude CLI
  profiles, so the all-Copilot catalog probe refuses them. The comparison profiles
  `copilot-dev-astra-6.2`, `copilot-dev-gemini` and `copilot-dev-opus-5.5` explicitly bind every model through Copilot.
- Place the target checkout under this repository's `targets/` directory. The guarded Dagster
  launcher requires unchanged tracked source in this appsec checkout and a clean Git target,
  including no untracked files. Leave both checkouts unchanged while a review uses them.
- Provision the enabled tool/build images and licensed CodeQL image, and verify their local
  immutable pins. The review does not build missing supplied images or silently accept moved pins;
  see [image-pin verification](image-pin-verification.md).
- Include the [CBMC tooling prerequisite](job_cbmc_analysis.md#provisioning-and-configuration)
  on each review host. Applying host pins resolves configured settings tags even when a job is
  disabled; disabling CBMC alone cannot bypass a missing image binding. Provisioned/signed WSL
  tooling does not establish HAL's bindings or native acceptance ([T-5263](../TODO.md)).
- Build the [ESBMC image](job_esbmc_analysis.md) on each review host that should run it. It isn't a
  prerequisite: without the image `job_esbmc_analysis` records a gap for every seed and the review continues.
- Prepare the required [third-party metadata](third-party-data-sync.md). Review scanners do not
  refresh their databases during scanning.
- Confirm resource headroom and required build readiness. A Docker daemon alone does not commission
  the bounded image builder or restricted native execution. Required derived-image work needs an
  eligible prepared image or a commissioned compatible builder; see
  [performance and assurance](performance-assurance.md#scheduling-and-limits).
- Declare the host's preinstalled CodeQL runtimes in `deploy/dagster/host-pins.toml` when no image
  builder is commissioned: one for the licensed source image (the extractor inventory) and one per
  compiled build-profile image the targets use, each layered with the repository's
  `containers/tools/codeql/Dockerfile`/`Dockerfile.source` for the effective application user (see
  [explicit preinstalled runtimes](codeql-analysis.md#explicit-preinstalled-runtimes)). `review-start`
  refuses a submission whose inventory image has no declaration and warns for each undeclared
  compiled profile; without them CodeQL records `TOOLCHAIN_UNAVAILABLE` and the code graph is empty.

Use the checkout that owns the running stack. Do not start a second stack or use `--force` to
work around another session's active review.

## Full review: copyable launch sequence

Replace `your-app` with the directory name of your checkout under `targets/`. These examples
explicitly select **`prod`**, which uses production models and larger budgets; use `dev` for a
smaller pipeline trial. No production profile is selected automatically.

On a Windows host, clear the disk after a review, and before one when space is short:
`.\scripts\run-upkeep.ps1` lists the finished runs it would archive and delete, and the old test output it would
delete. `-Apply` does it. After `-Schedule` it runs by itself. See
[run archive and disk upkeep](run-archive-and-disk-upkeep.md).

For a prepared WSL deployment, run from its owning checkout in PowerShell:

```powershell
# First start, or after the stack was stopped.
.\scripts\stack-start.ps1 -Wsl -Profile prod -Target your-app -Overlay none -Recording off
.\scripts\stack-status.ps1 -Wsl

# Inspect the choices and launch command without submitting, then submit once.
.\scripts\review-start.ps1 -Wsl -Target your-app -Profile prod -Overlay none -DryRun
.\scripts\review-start.ps1 -Wsl -Target your-app -Profile prod -Overlay none

# Replace DAGSTER_UUID with the id printed by review-start.
.\scripts\review-watch.ps1 -Wsl -Run DAGSTER_UUID
```

Omit `-Wsl` for a native Windows Compose deployment. Use `-Distro Ubuntu-24.04` to select the WSL
distribution explicitly; `-Wsl` itself is a switch, not a distribution argument.

The equivalent Linux/WSL shell sequence is:

```bash
scripts/stack-start.sh --profile prod --target your-app --overlay none --recording off
scripts/stack-status.sh
scripts/review-start.sh --target your-app --profile prod --overlay none --dry-run
scripts/review-start.sh --target your-app --profile prod --overlay none
scripts/review-watch.sh --run DAGSTER_UUID
```

If a stack is already running with a different target, recording mode, or provider family, use
`stack-restart` with the intended settings after its reviews are terminal. Application source,
base TOML and profiles are mounted, not baked into the tooling image: use the measured-source
reload path for those changes. Use `stack-rebuild` only for changed tooling, dependencies or the
verifier. Configuration changes still require a fresh authorized run, not mutation of an old one.

**On an already prepared stack with the correct defaults, no launch flags are required:**
`.\scripts\review-start.ps1 -Wsl` or `scripts/review-start.sh` is enough. Explicit target and profile
options make the intended review easier to verify. Launch returns after submission and a bounded
wait for the application id, not after review completion.

Just before submission, `review-start` performs the provider-specific probe used by `stack-start`:
a one-word Claude request or the Copilot account/model-catalog check without inference.
If the probe fails (for example an expired Claude token), the launch
is refused with exit 3 and nothing is recorded: no submission intent, no Dagster run. Refresh the
login as the message says (on WSL and Linux: `claude -p "ok"` on the host) and start the review
again. See [safety rule 7](operator-scripts.md#safety-rules).

## Which startup flags to specify

These are **`review-start` script options**, not `appsec-review start` options.

| PowerShell | Shell | Default / when to specify |
| --- | --- | --- |
| `-Target your-app` | `--target your-app` | Uses the running container's target when omitted; the checked-in fallback is `appsec-multi-vuln`. Accepts a name under `targets/` or its container path. This checks the target; it does not switch the stack. A different target requires `stack-restart --target` first. |
| `-Profile prod` | `--profile prod` | New runs inherit the container's profile (`dev` if unset). Choose `prod`, `copilot-prod` or `copilot-carbon-prod` explicitly for production models/budgets. A same-family profile change is per run; changing Claude/Copilot family requires a stack restart. |
| `-CompilerTarget clang\|msvc` | `--compiler-target clang\|msvc` | Selects the frozen native debug-symbol lane; default `clang`. Resume restores the recorded choice. To compile with MSVC, configure the separate [Windows build profile](windows-msvc-build.md). |
| `-Overlay none` | `--overlay none` | New runs inherit the container's capacity overlay. `none` explicitly disables it for this run. A file must be under `test/acceptance`; it may change review-team count, Dagster pools, and `review_policy.resources.*`, not models, assurance, or feature gates. |
| `-NoBuild` | `--no-build` | **Off by default.** Runs a source-only review (`appsec/no_build=true`, `build_capture.mode=disabled`) without executing target builds. Cannot combine with `-Cbmc` / `--cbmc`. |
| `-CollectionOnly` | `--collection-only` | **Off by default.** Fresh runs only. Ends normally after the evidence is collected and published; the model review jobs do not run. Such a run cannot be resumed. |
| `-Cbmc` / `-NoCbmc` | `--cbmc` / `--no-cbmc` | **Disabled by default** (`jobs.job_cbmc_analysis.settings.enabled = false`). `-Cbmc` / `--cbmc` sets `appsec/cbmc=true` and requires a stack started with CBMC in `wave1_review` (`stack-restart --cbmc` / `-Cbmc`); `-NoCbmc` / `--no-cbmc` sets `appsec/cbmc=false`, policy-skipping `job_cbmc_analysis` (`SKIPPED_POLICY`) on a CBMC-enabled stack. |
| `-Recording off` | `--recording off` | Inherits the container's model recording mode; unset means off. Choices: `off`, `reuse`, `renew`, `record`, `replay`. For a long review choose `reuse`: a restarted job then [uses the answers already paid for](recovery-repair.md#reusing-paid-answers-after-a-restart). Must match the container, so change it with `stack-restart --recording` first. Replay also needs a replay directory that the standard Compose deployment does not pass; use the [local parity procedure](../processes/local-dagster-parity.md), not this launch sequence, for replay. |
| `-StopOnFirstError` | `--stop-on-first-error` | **Off by default.** Fresh runs only. Freezes a no-retry safety policy that closes admission on the first unexpected failure. Requires matching deployed code and Linux peer-authenticated Unix sockets; native-broker cancellation is not commissioned for this mode. See [first-error policy](operator-scripts.md#opt-in-first-error-policy). |
| `-NoProbe` | `--no-probe` | **Off by default.** Skips the model login probe that otherwise runs last, before the submission intent is written. Without it an unanswered probe refuses the launch (exit 3) and records nothing. Use it only when the probe itself is the problem; a run whose model login is broken fails at its first job. |
| `-DryRun` | `--dry-run` | Prints choices and the launch command without submitting or writing an intent. Still checks preconditions and can refuse. Does not call the model. |
| `-RunId 2026-10-21-0007` | `--run-id 2026-10-21-0007` | Resume an **existing application run**, not set the id of a fresh run. The run must exist under `runs/`; its recorded profile/overlay are the defaults and cannot be changed on resume. Cannot combine with `--stop-on-first-error`; a run started with it continues through `review-restart`, which keeps that mode. |
| `-ParentRunId UUID`, `-RestartFromJob JOB`, `-RestartFromStep STEP`, `-LeftOutJob JOB` | `--parent-run-id UUID`, `--restart-from-job JOB`, `--restart-from-step STEP`, `--left-out-job JOB` | With `--run-id`: run these jobs and everything after them again and keep the parent run's other outputs. The first two require each other; a step needs both. `--left-out-job JOB` names a job that is new since the run started and must not run. `review-restart` chooses them for you; see [restarting the same run](operator-scripts.md#restarting-the-same-run-after-a-fix). |
| `-IdWait 60` | `--id-wait 60` | Wait up to 60 seconds for the application run id. `pending` means it has not been allocated yet, not that submission failed. Keep the printed Dagster UUID. |
| `-Url URL` | `--url URL` | GraphQL endpoint; defaults to `APPSEC_DAGSTER_URL`, otherwise `http://127.0.0.1:<port>/graphql`, where the port is `APPSEC_DAGSTER_WEB_PORT` (default `3000`). |
| `-Force` | `--force` | Overrides the active-run guard only. Not needed for normal launches; it cannot bypass stack ownership, submission identity, image pins, conflicting active resource budgets, or the model login probe. |
| `-Wsl`, `-Distro NAME` | Not applicable | PowerShell routing to the WSL stack; default distribution is `Ubuntu-24.04` unless inferred from the chosen WSL checkout path. |
| `-Help` | `--help` | Show the script's current option list. |

The profile choices are:

- Claude: `dev`, `prod`, `fast-triage`, `wsollers1-dev`.
- Copilot production: `copilot-prod`, `copilot-carbon-prod`, `copilot-prod-astra-6.2`, `copilot-prod-opus-5.5`,
  `copilot-prod-opus-5.6`, `copilot-prod-neon`, `copilot-prod-neon-no-build`, `copilot-prod-neon-hydrogen`,
  `copilot-prod-hybrid`.
- Copilot development and triage: `copilot-dev`, `copilot-dev-astra-6.2`, `copilot-dev-gemini`,
  `copilot-dev-opus-5.5`, `copilot-fast-triage`.

The
[profile guide](model-profiles.md) and checked-in profile TOMLs own their exact provider, model,
reasoning and budget selections rather than a second version table here.

For reusable uniform-model development comparisons choose `--profile copilot-dev-astra-6.2`,
`--profile copilot-dev-gemini` or `--profile copilot-dev-opus-5.5`; PowerShell accepts the same exact
names with `-Profile`. There is no interactive model prompt in unattended jobs or the CLI.
These profiles and `copilot-dev` have the same budgets for the whole job as the Copilot production
profiles, but development host capacity. Same-model ship-blocking findings
remain pending distinct verification; selecting a comparison profile does not weaken assurance.

`prod` and every `copilot-*` profile except `copilot-fast-triage` review all packages; at most 1,000 claims are
open at once, and the rest wait their turn. `dev` and `wsollers1-dev` review at most 200 packages. The two
fast-triage profiles review 40 packages, with 200 claims open at once, and stop after 2,700 seconds; the others
have no total time limit. Token, turn and query totals (`"all"` in `dev`, `wsollers1-dev` and `copilot-dev`) and the
per-call limits also apply. The profiles that review all packages also explore medium and low leads (reserve 20); the
others do not. See [model profiles](model-profiles.md) for exact limits and distinct-model verification behavior.

For an approved host capacity increase, select the checked-in
`prod-capacity-overlay.toml` instead of `none`. It sets four I/O slots and a scanner pool of
four and keeps the selected profile's review-team count; it does not raise CPU or RAM. It is not
implied by `--profile prod`.
Confirm the host and builder topology can support it first. A resource-budget mismatch with
an active run or recorded lease is refused even with `--force`.

For a smoke-target review (`targets/appsec-review-smoke-<lang>`, see
[test targets](test-targets.md#smoke-runs)), select `smoke-capacity-overlay.toml`: 8 review teams
instead of dev's 3, and the prod I/O slots and scanner pool. It also sets the `inference_teams` pool to 2,
the shipped value, which the Dagster adapter raises to 3. It is capacity only, so a
run under it reuses cells from a run under `none` and produces the same canonical outputs.

## Features controlled in TOML, not launch flags

The checked-in defaults below come from [`appsec-review.toml`](../../appsec-review.toml).
Edit the existing setting in central configuration before creating a new run; do not add a
duplicate TOML table. Neither a prompt nor `--overlay` can enable these features. For Dagster,
integrate the configuration change and reload the measured source before a fresh launch. Historical runs keep
their frozen configuration.

| Feature | Checked-in default / setting | What you need to do |
| --- | --- | --- |
| Applicable static scanners, builds, artifact analysis, CodeQL, code-graph/index creation, inference review and final publication | Included automatically when enabled and applicable. CodeQL has `jobs.job_codeql_analysis.settings.enabled = true`. | No per-tool launch flags. Supply the images, metadata and build prerequisites; missing or failed coverage remains a named gap, not a clean result. |
| Source history and acquired review metadata | Local Git discovery is automatic; `jobs.job_source_history_analysis.settings.github.enabled = "auto"`. | No second repository-wiring flag for `start --system` or `start --target`. GitHub enrichment needs an eligible identity and the configured token; explicit `false` denies it. Acquired review records are reused by default unless change-context review policy denies or overrides them. See [source-history operations](source-history-analysis.md). |
| Full assessment branches | Both drivers include enabled CI configuration analysis, post-build security assessment, OWASP control assessment and security tagging. | Choose the direct or Dagster route for its execution/operations boundary, not different semantic job membership. |
| ASan/UBSan rebuild evidence | `jobs.job_sanitizer_build.settings.enabled = true` | No opt-in needed. Rebuilds accepted native units; does **not** execute produced binaries. See [sanitizer builds](sanitizer-build.md). |
| CBMC bounded model checking | `jobs.job_cbmc_analysis.settings.enabled = false` | Disabled by default (CBMC `goto-cc` supports C/C++98 only and unconstrained function-entry harnesses). Opt in via base or profile TOML (`enabled = true`), `APPSEC_REVIEW_CBMC=true` (`stack-restart --cbmc` / `-Cbmc`), or `--cbmc` (`-Cbmc`) on CLI / `review-start`. See [CBMC operations](job_cbmc_analysis.md#enabling-and-disabling-cbmc). |
| ESBMC bounded model checking | `jobs.job_esbmc_analysis.settings.enabled = false` | Disabled by default; checks C and modern C++. Build `tool-esbmc` on the host; without it the job records a gap. Opt in via base or profile TOML (`enabled = true`), `APPSEC_REVIEW_ESBMC=true` (`stack-restart --esbmc` / `-Esbmc`), or `--esbmc` (`-Esbmc`) on CLI / `review-start`. See [ESBMC operations](job_esbmc_analysis.md). |
| SVF points-to cross-checks | `jobs.job_svf_alias_analysis.settings.enabled = false` | Set `true` and provision the pinned SVF image and accepted C/C++ inputs. See [SVF analysis](svf-alias-analysis.md). |
| PoC unit-test generation | `jobs.job_poc_generation.settings.enabled = true`; `settings.build.compile_check = true` | Automatic pre-gate inclusion; historical disabled runs remain disabled. Multi-language static/Python-AST checks plus Clang AST policy checks and offline C/C++ object/sanitizer compile replay run without linking or execution. See [PoC generation](poc-generation.md). |
| Remediation and dossiers | Planning, nonexecuting validation and dossier publication are enabled for new runs. | They precede the final gate; validation requires planning. Frozen historical configurations are unchanged. See [remediation](remediation.md) and [dossiers](dossier-publication.md). |
| OpenVEX export | `jobs.job_openvex_export.settings.enabled = true` for new runs | Independent model-free post-gate export; not a report prerequisite or authorization to disclose findings. See [OpenVEX operations](openvex-export.md). |
| Independent review club | `jobs.job_independent_review_club.settings.enabled = true` | No opt-in needed. Separate review teams examine the code without seeing the main review's claims. See [independent review club](job_independent_review_club.md). |
| Source-only judgment | `jobs.job_source_only_judgment.settings.enabled = true` | No opt-in needed. One agent judges each finding again from the finding's text and the source alone, without seeing the review's conclusion. The answer is recorded beside the review's own verification and changes nothing. See [source-only judgment](job_source_only_judgment.md). |
| Lean proofs | `jobs.job_lean_formalization.settings.enabled = true`; `jobs.job_lean_finding_verification.settings.enabled = true` | Need the Lean image. See [Lean formalization](job_lean_formalization.md) and [Lean finding verification](job_lean_finding_verification.md). |
| Push of the results to a repository | `jobs.job_results_repository_push.settings.enabled = false` | Sends results outside the host, so it is off. See [results repository push](job_results_repository_push.md). |
| Medium/low scanner-lead exploration | Base, `dev` and the fast-triage profiles: `jobs.job_inference_security_review.settings.lanes.exploration_enabled = false`, reserve 1; `prod` and the other `copilot-*` profiles: enabled, reserve 20 | Select the intended profile before freezing the run; the bounded alternating sample is not exhaustive coverage. Does not admit informational leads or change unknown-severity handling. See [exploration admission](inference-security-review.md#opt-in-mediumlow-exploration). |
| Native binary/component advisory leads | `tools.enable_cve_bin_tool = true`; `tools.enable_native_advisory_lookup = true` | Supply the verified offline cve-bin-tool snapshot and image. Binary version-string scans and corroborated-component CPE range lookups are separate lead producers, not vulnerability confirmation. See [artifact security](artifact-security-analysis.md) and [dependency intelligence](dependency-intelligence.md). |
| Grype scanning | `tools.disable_grype = true` | Set `false` to restore normal applicability; still requires Syft SBOM and offline database prerequisites. See [static analysis](static-analysis.md). |
| Swift execution | `tools.enable_swift = false` | Set `true` only to remove the policy gate. This does not supply a Swift grammar or a supported macOS CodeQL executor; unsupported lanes remain gaps. See [Swift policy](swift-execution-policy.md). |
| Joern CPG analysis | `jobs.job_cpg_analysis.settings.enabled = false` | Deprecated, not required for the code-graph index. Leave disabled unless deliberately opting into that producer; see [C++ index jobs](cpp-index-jobs.md). |
| Test coverage and execution profiles | Ingestion jobs are in the review graph. | Supply supported reports through accepted build receipts. There is no startup flag that runs tests or profiles the target. See [coverage ingestion](test-coverage-ingestion.md) and [profile ingestion](profile-data.md). |
| Reduced repeated evidence verification | `review_policy.mode = "strict"` | `first_party_managed` is an explicit operator approval with project, target-root and custody requirements, not a speed flag. See [assurance policy](performance-assurance.md). |
| End-of-review telemetry PDF | `reporting.telemetry_report.enabled = true`; `render_pdf = true` | No opt-in needed. Written best effort to `runs/<id>/data/telemetry/report/` on every terminal path; a rendering failure is a receipt gap, not a run failure. See [telemetry report](telemetry-report.md). |
| Pre-run third-party binary decompilation | No configured binaries by default. | Configure authorized binaries under `binary_decompilation.binaries`, then run `appsec-review binary-decompile` **before submission**. This is separate from the graph; see [binary decompilation](binary-decompilation.md). |

A deliberately disabled historical PoC job can use the explicit manual route with the application
id and matching frozen configuration. Admit that output through a fresh final gate before
republishing the report; rerunning the report alone cannot discover it:

```powershell
appsec-review --profile prod run job_poc_generation --run-id 2026-10-21-0007 --upstream-from-run
appsec-review --profile prod run job_final_publication_gate --run-id 2026-10-21-0007 --upstream-from-run --admit-manual-poc
appsec-review --profile prod run job_final_report_publication --run-id 2026-10-21-0007 --upstream-from-run
```

Restricted native execution is a separately commissioned deployment, not `-Wsl`, a review-start
feature switch, or permission to fall back to ambient Docker. Follow the
[native operator contract](../../deploy/dagster/native/README.md) for that route.

## Direct CLI alternative

From the repository root with this checkout's virtual environment active:

```powershell
appsec-review --profile prod start --target .\targets\your-app
```

`start` requires exactly one of `--target` or a configured `--system` and allocates its own
application run id. Global `--profile` and
`--config PATH-OR-FILE-URI` go **before** `start`; `--config` defaults to `appsec-review.toml`.
`APPSEC_REVIEW_PROFILE` supplies the profile when `--profile` is omitted, otherwise `dev` is used.
The direct CLI accepts `--no-build` and `--cbmc` / `--no-cbmc` on `start`, `quick-review`, and
`run`, and `--collection-only` and `--compiler-target` on `start` (and honors `APPSEC_REVIEW_CBMC=true|false`), can load a capacity overlay through
`APPSEC_REVIEW_CONFIG_OVERLAY`, and has no `start --overlay`, `--recording`,
`--stop-on-first-error`, `--dry-run`, or `--run-id` flags.

Use the separate resume commands for an existing direct run:

```powershell
appsec-review --profile prod plan-resume --run-id 2026-10-21-0007 --target .\targets\your-app
appsec-review --profile prod resume --run-id 2026-10-21-0007 --target .\targets\your-app
```

Both accept `--restart-from-job JOB_ID` (alias `--force-from`) to run an enabled graph job and everything
after it again.
`appsec-review run JOB_ID` dispatches one job; it does not start the full review.
See [the shared graph and execution routes](../../README.md#run-a-review).

## After submission

Keep both ids: the **Dagster UUID** identifies the orchestrated execution; the **application id**
(`YYYY-MM-DD-NNNN`) identifies evidence under `runs/`. `review-watch -Run` accepts either;
`appsec-review logs --run-id` takes the application id.

The launcher persists a submission intent under `runs/metadata/dagster-submission/`. A timeout
or lost response is **uncertain**, not permission to submit again. Inspect the recorded Dagster
UUID and follow [submission reconciliation](operator-scripts.md#launch-route) after the run is
terminal; do not delete the intent. First-error termination likewise does not prove all
descendants stopped or resource leases were released.

Review final outputs and named coverage gaps, not just the Dagster status. The accepted report files,
among them `final-report.json` and `final-report.md`, lie under
`runs/<application-id>/jobs/job_final_report_publication/<instance>/current/out/final_report_publications/`.
Use `current` rather than guessing the latest attempt; see
[final publication](final-report.md) and the separate [HTML/PDF renderer](report-rendering.md).
