---
title: "Recovery and repair admission"
kind: "operations"
subsystem: "testing and operations"
status: "current"
jobs: ["job_ci_configuration_analysis", "job_independent_review_club", "job_model_connectivity", "job_review_intake", "job_source_history_analysis"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Recovery and repair admission

Recovery is **fail -> inspect bounded evidence -> reproduce in a focused unit test -> repair ->
measure the release -> inspect recovery plan -> explicitly restart**. Inspection does not run tests,
captured commands, workers, Docker builds, or models.

## Minimal rerun workflow

Prefer topological recovery of the existing application run (`runs/<run_id>/run.json`,
`appsec-review/run-metadata/1`) when its frozen inputs remain compatible.
Inspect the exact plan before restarting (`appsec-review plan-repair` or
`appsec-review plan-resume`): report `REUSE` and `RUN` job counts and their reasons separately from
any top-level errors. If a small repair invalidates unrelated jobs, diagnose the `Job.consumes` /
`schedule_after` dependency boundary rather than choosing a new run or forcing the whole graph. New
runs still require the operator's explicit decision.

When `job_inference_security_review` runs again, read `vetting` in the plan first. It shows which severities are vetted and
whether reachability can set anything aside. If `reachability_limits` isn't empty, the review vets more and costs more:
see [filtered issue stream](../architecture/filtered-issue-stream.md).

**Job is the atomic recovery boundary.** Under the immutable directory protocol
(`appsec-review/immutable-directory/1`, `runtime/resume.py`, `runtime/repair.py`), each job instance
writes a fresh `runs/<run_id>/jobs/<job_id>/<instance>/attempt_NNNN/` directory (`status.json` with
schema `appsec-review/instance-status/1`, `gaps.jsonl`, and `out/<artifact_name>/`) and atomically
swaps the `current -> attempt_NNNN` symlink only on terminal completion:

| Decision | Condition | Effect on disk |
| --- | --- | --- |
| Upstream / unchanged job (`REUSE`) | Outside the `--restart-from-job` closure, `always_execute` is false, `jobs/<job_id>/*/current/status.json` (`appsec-review/instance-status/1`) has a reusable terminal status (`SUCCEEDED`, `COMPLETED_WITH_GAPS`, `NOT_APPLICABLE`), and `config_sha256` + `source_fingerprint` match | Existing `jobs/<upstream>/*/current` symlinks remain intact and downstream consumers resolve `current/out/<artifact_name>/` directly |
| Restart target and transitive descendants (`RUN`) | Selected by `--restart-from-job <job_id>`, missing a reusable `current/status.json`, changed `config_sha256` / `source_fingerprint`, `always_execute`, or transitively downstream via `Job.consumes` / `schedule_after` | `prepare_topological_restart` unlinks `current` symlinks across `<job_id>` and its transitive DAG descendants while leaving historical `attempt_0001`, `attempt_0002`, ... directories intact on disk for forensics |

Any failed, interrupted, invalidated, or forced job re-executes **as a whole** in the next monotonic
`attempt_NNNN/` directory (`attempt_0001`, `attempt_0002`, ...); individual unit, scanner, scope, or
model-cell outputs from failed or prior attempts are never salvaged across attempts, while prior
`attempt_NNNN/` directories remain untouched on disk without rewriting an active status record to
manufacture a failure. Unlinking `current` across `<job_id>` and its transitive descendants prevents
downstream jobs from reading stale outputs and schedules `<job_id>` forward cleanly. The one exception
is a provider's answer to an identical request, described next.

### Reusing paid answers after a restart

A restarted attempt may use answers that were already paid for in the same run when the request is exactly
identical. Cell, unit and receipt outputs are still never carried over: only the provider call is skipped, and the
job still runs and validates everything as a whole. New runs always start fresh.

`APPSEC_REVIEW_MODEL_RECORDING` on the `code-location` container controls this. Set it with the stack scripts:

| `--recording` | Effect |
| --- | --- |
| `reuse` | Records every answer and uses those of earlier attempts. **Must be on before the attempt that you want to protect starts.** |
| `renew` | Records every answer, but uses none from an earlier attempt, now or later. For a restart after a fault in the answers themselves. |
| `off` | Records and uses nothing. Answers already recorded stay valid for a later `reuse`. |
| `record` | Like `reuse`, but also stores the full requests, for the [parity walk](../processes/local-dagster-parity.md). Takes far more disk space and runs one job at a time under the direct runner. |

The setting isn't part of the configuration. You can switch it on for a run that has already started, and finished
jobs stay finished.

```sh
# Once, before the review starts:
scripts/stack-restart.sh --code-location-only --recording reuse

# After a crash or cancel, restart the interrupted job. The stack keeps the setting:
scripts/review-start.sh --run-id RUN --parent-run-id FAILED_DAGSTER_UUID \
  --restart-from-job job_inference_security_review

# Only if the old answers were the problem: switch, restart the job, wait until every job
# to be renewed has started, then switch back once no run is active.
scripts/stack-restart.sh --code-location-only --recording renew
scripts/stack-restart.sh --code-location-only --recording reuse
```

`renew` acts on every job that starts while it is set. Switching back doesn't bring the old answers back.

**What goes to the provider again:**

- A request that differs in any way: prompt, model, reasoning, guidance, limits, lookup answers or cell. A change in
  the code that renders the request counts too.
- A call that failed, timed out or was refused, and an answer that broke a limit.
- A conversation that ended without a valid answer because its repairs were used up: from its first invalid answer on.
- An answer that secret redaction changed on disk, and a damaged, truncated or edited file.
- Every call, if the recordings belong to another run ID. The event log then shows `MODEL_RECORDING_REUSE_REFUSED`.

**Invalid answers that were repaired:** an answer that failed validation is never accepted as a result, but the model
often repairs it in the next step. The restarted job replays such a conversation step by step: it rejects the invalid
answer again, builds the same repair request and gets the recorded repair. How the conversation ended is in
`<key>.<number>.ended` next to its first invalid answer:

| End mark | After a restart |
| --- | --- |
| `valid` | The invalid answer, its repair and the rest are reused. |
| `failed` | Everything from the first invalid answer on is asked again, so a restart can't get stuck on it. |
| Missing or damaged | The conversation was still open. Its recorded steps are reused, and the next one, such as the repair, is asked live. |

If the validation code has changed, the repair request differs and is asked live.

**What to expect:**

- A reused answer costs nothing and counts as reused in the cost figures. It still uses up the turn limits of the new
  attempt.
- Each unit writes `MODEL_RECORDING_SUMMARY` to `data/logs/pipeline.jsonl` when it ends, with the number of live,
  reused, recorded and unrecorded calls, of invalid and rejected answers, of damaged files and of conversations asked
  again because they had failed.
- An answer that can't be recorded, for example because the disk is full, never fails the call. The log shows
  `MODEL_RECORDING_FAULT`, and that answer is asked again after a restart.
- An answer belongs to its job and unit. A run started with `appsec-review` and one started with Dagster don't share
  answers for jobs with units.
- `job_independent_review_club` reuses almost nothing, because its requests contain IDs that are new in every attempt.
  Once it has finished, it is kept as a whole like any other job.

Dagster graph assembly and deployment-only asset verification stay separate from job execution
contracts (`Job.produces` and `Job.consumes` in `src/appsec_review/jobs/artifacts.py`). Actual
computation code, validators, material job configuration (`job_config_sha256`), or target checkout
fingerprint changes cause whole-job recomputation, never partial or fallback outputs.

### Lean jobs repeat when their code changes

For most jobs, a resume compares the target, the settings and the inputs of a finished job, but not its code. A
Lean result can dismiss a finding, so a result that older code made must not stay. For these nine jobs the code is
part of the input identity (`src/appsec_review/jobs/lean_code.py`): `job_lean_model_generation`,
`job_lean_correspondence`, `job_lean_claim_intake`, `job_lean_proposition_freeze`, `job_lean_statement_check`,
`job_lean_fact_proof`, `job_lean_determination`, `job_lean_round_record` and `job_lean_coverage_indexing`.

When the code has changed, `plan-resume` shows `RUN` with the reason `input identity changed`. The job runs again as
a whole, and so does every job that reads from it, including the two report jobs.

| Change in | Jobs that run again |
| --- | --- |
| A contract, library description or stand-in in `data/lean/`, the generator in `src/appsec_review/lean/extract/`, or the C and C++ files in `src/appsec_review/lean/compare/` | All nine |
| The rules that decide a finding, such as `rules.py`, `acceptance.py` and `facts.py` in `src/appsec_review/lean/determination/` | All nine. Model generation uses the same rules to decide what still holds from an earlier round |
| Claim intake: its folder, or what it shares with later jobs, such as `intake.py` and `source_search.py` in `src/appsec_review/lean/determination/`, the Lean schemas and `job_lean_finding_verification/` | All except model generation and the comparison |
| The freeze: its folder, or the prompts and skills of the statement author | The freeze and the statement check, and the four jobs of the row for proofs |
| The statement check: its folder, or its prompts and skills | The statement check, and the four jobs of the row for proofs |
| The comparison: `job_lean_correspondence/`, or the Python files in `src/appsec_review/lean/compare/` except `pointees.py` | The comparison, and the four jobs of the row for proofs |
| Proofs and counterexamples: for example `checker.py` and `counterexample.py` in `src/appsec_review/lean/determination/`, the proof libraries, the prompts and skills of the proof writer, `job_lean_determination/` or `job_lean_fact_proof/` | The fact proof, the determination, the round record and the coverage index |
| Only `job_lean_round_record/` | The round record and the coverage index |
| Only `job_lean_coverage_indexing/` | The coverage index |

**What counts as code.** The key covers the Python files in the job's folder and all project code they import,
directly or through other files, also from the folders of other jobs. A Lean job that needs the source context
therefore imports `jobs/source_context.py` and not `jobs/accepted_review.py`, which leads to the review and report
jobs. The key also covers the headers, Lean files and scripts beside the Lean code, the files in `data/lean/` that
this code names, the Lean schemas, and the instructions, skills and answer formats of the Lean workers. Any change to
such a file counts, even a comment.

**What doesn't count:**

- The general code that every job uses: `runtime/`, `config/`, `storage/`, `inference/`, `guidance/`,
  `container_runtime/`, `signing/`, `observability/`, `interchange.py`, `application_paths.py` and `jobs/artifacts.py`
  in `src/appsec_review/`. After a fix there that changes a Lean result, restart from the first Lean job it affects.
- Container images. After an image change, restart from the first Lean job that uses the image.
- `job_lean_finding_verification`, `job_lean_formalization` and `job_lean_history`. No finding is dismissed because
  of them, so they follow the general rule.
- How the reports show a decision. No Lean job repeats after such a change, only the reports.

**The two report jobs.** `job_final_report_publication` and `job_detailed_finding_report` run again after a change in
the code that shows Lean decisions, so a report doesn't keep a "refuted" that the code would no longer show. That
code is `jobs/lean_decisions.py`, `reporting/lean_marks.py`, `reporting/linked_page.py`,
`reporting/suite/lean_determination*.py`, `reporting/suite/lean_nothing_judged.py` and
`reporting/suite/library_advisories.py` in `src/appsec_review/` (`SHOWN_BY` in `jobs/lean_decisions.py`). A change in
other report code repeats nothing, also where that code places a mark or counts it, such as `reporting/executive_report.py`.
The key only exists in runs in which `job_lean_claim_intake` or `job_lean_round_record` has finished. Without the Lean
jobs, both reports are reused as before.

**Before you resume:**

- Model generation can take over an hour on a large project. The freeze, the statement check, the fact proof and
  the determination ask a model, and a repeated job asks everything again that it cannot take from an earlier *round*.
- Attempts that were recorded before these jobs had the key have none, so the first resume repeats them once. The
  same holds for the two reports of a run with Lean results.
- A Dagster restart from a chosen job doesn't run the jobs before it and doesn't compare their code. `plan-repair`
  only looks at their status. Use `plan-resume` to see which Lean job has to run first, and restart from there.

### Whole-job recovery for `job_independent_review_club`

`job_independent_review_club` follows the same whole-job atomic recovery boundary
([`independent-review-club.md`](independent-review-club.md)):

- **No partial team or area salvage:** a completed reusable instance (`current/status.json` in
  `SUCCEEDED`, `COMPLETED_WITH_GAPS`, or `NOT_APPLICABLE`) is reused as a whole (`REUSE`), while any
  failed, interrupted, or topologically restarted execution reruns from scratch in a fresh
  `jobs/job_independent_review_club/default/attempt_NNNN/` directory without importing prior area
  claims, sealed `outside_in`/`inside_out` observations, or partial propositions. Its requests contain
  assignment IDs of the attempt, so [paid answers](#reusing-paid-answers-after-a-restart) are
  almost never reused either: a restarted club costs the full amount again.
- **Attempt-scoped `club_board.sqlite3`:** the SQLite coordination database and its
  `team_inbox` / `cross_team_inbox` mailbox rows are attempt-local operational state, never
  published under `out/` and never reused across attempts or read by downstream jobs.
- **Attempt deadline:** the club ends when no model call has been answered for
  `deadlines.stage_stall_seconds` (a [shared timeout](job-tuning.md#shared-timeouts), `7200`s). Every
  answer moves the deadline in `club_board.sqlite3`; failed calls and retries do not. Once it has
  passed, the attempt stays ended. `deadlines.club_deadline_seconds` is an optional fixed cap (`0` = none).
  `worker_assignment_timeout_seconds` (`1200`s) is shortened to the time that is left.
  `concurrency.max_concurrent_inflight_calls` (a number or `"auto"`) is a
  capacity-only bound (stripped from `semantic_club_settings_sha256`), whereas `teams`,
  `deadlines`, `coordination`, `models`, `roles`, and `budgets` are semantic and apply only to
  new attempts.

## Operational configuration revisions

`config.operational.OPERATIONAL_SETTINGS` explicitly declares exact execution, coverage, and
`-dev`-only development leaves across 56 of the 65 configured jobs (the remaining nine declare no
independent mutable job-local setting; [job tuning](job-tuning.md) describes the settings), while analyzer retries isolate per-attempt working directories as
documented in [analyzer attempt scopes](analyzer-attempt-scopes.md). Names or suffixes such as
`timeout`, `workers` or `limit` never grant compatibility by convention: undeclared changes,
authority, models, scope and output semantics remain material.

Preview compares the full resolved documents without writing configuration state. Admission
writes a full immutable snapshot under `data/configuration/revisions/<resolved-sha256>/`
and records its exact deltas and original base identity. The existing atomic repair binding
is the admission commit point; an orphan revision grants no permission to execute.
Original `data/configuration/` files, accepted attempts, limits and coverage gaps remain
unchanged. New claims record the actual effective configuration hash and manifest reference;
their publications include both revision and original-base configuration artifacts.
Managed claim authentication and publication checks resolve each attempt's own snapshot.
Public-feed use receipts likewise bind the consuming claim's snapshot, while preserving
the original feed publisher's configuration and immutable publication record.

Jobs needing full resolved settings use `runtime.configuration.context_configuration(context)`,
not a mutable latest pointer. Admitted changes affect fresh attempts, never an active
attempt's deadline. Retaining an accepted output does not claim expanded coverage or erase
its original limitations. Configuration compatibility does not waive source, target,
contract, custody, stopped-worker or publication-integrity checks.

## Targeted parent re-execution

Resuming an application run ID and restarting from a specific job are complementary topological
operations (`runtime/resume.py`, `runtime/repair.py`). `review-start --run-id RUN` (or direct
`appsec-review resume --run-id RUN --target TARGET`) inspects every `jobs/<job_id>/*/current/status.json`
(`appsec-review/instance-status/1`) and reuses completed upstream jobs while running incomplete or
invalidated jobs. To restart from a specific job in Dagster or the direct CLI:

```sh
# Direct CLI topological inspection and restart:
appsec-review plan-repair --run-id RUN --target TARGET --restart-from-job job_security_tagging
appsec-review resume --run-id RUN --target TARGET --restart-from-job job_security_tagging

# Dagster parent-linked targeted restart:
scripts/review-start.sh --run-id RUN --parent-run-id FAILED_DAGSTER_UUID \
  --restart-from-job job_security_tagging --dry-run
scripts/review-start.sh --run-id RUN --parent-run-id FAILED_DAGSTER_UUID \
  --restart-from-job job_security_tagging
```

Repeat `--restart-from-job` in `scripts/review-start.sh` for independent failed jobs; the plan
selects the union of their transitive DAG descendant closures (`Job.consumes` and `schedule_after`),
not their successful common ancestor. Run the Linux Dagster wrapper over the configured WSL SSH
connection from Windows; the native PowerShell wrapper does not expose `--parent-run-id`.

The new plan must have the same steps as the parent run. A step that repeats may depend on another
step that also repeats, for example after a repair that makes one unit wait for a second one; the
dry-run plan lists these under `changed_steps`. A change to a kept step, or a repeated step that
would read an output of a kept step it didn't read before, is refused.

When `--restart-from-job <job_id>` runs, `runtime.repair.prepare_topological_restart` enforces clean
directory-level invalidation:

- **Upstream of `<job_id>`:** existing `jobs/<upstream>/*/current` symlinks are kept intact whenever
  `current/status.json` (`appsec-review/instance-status/1`) records a reusable terminal status
  (`SUCCEEDED`, `COMPLETED_WITH_GAPS`, or `NOT_APPLICABLE`). Any corrupt or non-terminal upstream
  `current` symlink is unlinked so it cannot masquerade as completed output.
- **At `<job_id>` and its transitive DAG descendants:** `runtime.repair.transitive_descendants`
  walks `graph_dependencies` (`{a.job for a in job.consumes}` plus `schedule_after`) to compute the
  full downstream closure and unlinks every `jobs/<descendant>/*/current` symlink while leaving all
  historical `attempt_0001`, `attempt_0002`, ... directories untouched on disk for forensics.
  Pipeline event `TOPOLOGICAL_RESTART_PREPARED` records `restart_from_job`, `invalidated_jobs`,
  `unlinked_instances`, and `preserved_upstreams`.

Because downstream consumers resolve upstream inputs exclusively through
`jobs/<producer>/<instance>/current/out/<artifact_name>/` (`runtime.artifacts.resolve_artifact_inputs`),
unlinking `current` across the invalidated closure guarantees downstream jobs cannot accidentally
read stale outputs from superseded attempts, and `<job_id>` plus its descendants execute fresh
`attempt_NNNN/` directories in topological order.

Before Dagster submission, the wrapper verifies the same application run (`runs/<run_id>/run.json`),
compatible frozen configuration and profile/overlay selection, stopped workers, and retained
upstream `current` instances. It refuses missing upstream outputs, failed steps outside the selected
boundary, or mismatched configuration, and never silently falls back to an unguarded whole-graph
launch. Choose an upstream producer as `--restart-from-job` whenever its computed artifacts need
repair; do not retain known-bad upstream outputs merely to save time.

## Development input overrides

In an explicitly selected development profile (`copilot-dev`, `copilot-dev-astra-6.2`,
`copilot-dev-gemini`, `wsollers1-dev`), one job may read an edited copy of a declared upstream
artifact instead of the producer's published file. Use it to test a fix to a bad lookup without
repeating an expensive upstream job. The upstream job's `current/out/` directory and status stay
unchanged. Fix the producer's source separately for its next run. The base `appsec-review.toml`, a
capacity overlay, and every non-`-dev` profile reject the table.

1. Copy the upstream file from `runs/<run_id>/jobs/<producer>/<instance>/current/out/<artifact_name>/`
   to `data/development/input-overrides/<consuming job>/` (Git-ignored) and edit the copy.
2. Add the override to the selected `-dev` profile, for example `profiles/wsollers1-dev.toml`:

   ```toml
   [[jobs.job_build_environment_analysis.development.input_overrides]]
   producer = "job_target_catalog"
   output_kind = "catalog_documents"
   artifact = "jobs/job_target_catalog/default/current/out/catalog_documents/catalog.json"
   replacement = "data/development/input-overrides/job_build_environment_analysis/catalog.json"
   ```

   `producer`/`output_kind` must match a declared `Artifact` in `Job.consumes`. Control records,
   executable code, and signing material are rejected.
3. Retry from the overridden job with `--restart-from-job job_build_environment_analysis` so its
   `current` symlink and downstream closure are unlinked and recomputed in fresh `attempt_NNNN/`
   directories while upstream `current` symlinks remain intact.
4. Turn it off by deleting the table after testing and running `--restart-from-job` from the
   overridden job again so fresh attempts read the upstream `current/out/` artifact directly and
   clear any `development_tainted` state across the downstream closure. `job_config_sha256` covers
   `development` settings, and certification/export gates (`job_final_publication_gate`,
   `job_dossier_publication`, and `job_openvex_export`) refuse `development_tainted` inputs.

## Release and deployment identity

`release-dependencies.json` declares job packages, shared application code and package resources,
container catalogs/query packs/adapters, validators/schema assets, bundled reference fixtures,
runtime guidance/rules, dependency locks, the image recipe, and scripts. The release
builder walks each job's transitive static `appsec_review` imports into `common` (including
enclosing package `__init__` files, falling back to full `common` on dynamic or unresolvable
imports, while shared modules that import job packages contribute only themselves; see
[Deployment image and source mount](../architecture/deployment-image-and-source-mount.md)) as well
as cross-job helper imports. It rejects a release lacking shared
code or validator coverage, or an absent explicitly named dependency. At release measurement:

```sh
python -m appsec_review.runtime.release            # direct (non-Dagster) runs: beside the sources
python -m appsec_review.runtime.release --root /opt/app --verify-assets --exec dagster code-server start ...
                                                   # Dagster code-location start: onto /var/dagster/release
```

This creates byte-deterministic `implementation-release.json`; it is generated, not source. In the
Dagster deployment the code-location's start command runs this builder against the mounted checkout
and then execs the code server; the `test` image stage runs it at build time because it is the one
stage that carries sources. Job handlers never scan or hash installed platform payloads as customer
evidence. They read the bounded generated manifest at the configured location.
Changing a source/helper/schema/script and remeasuring changes the appropriate identity even
when operator release labels are unchanged. Labels can invalidate an identity, but cannot
replace source provenance. Missing manifests disable whole-job reuse.
Dynamic imports outside the declared source closure must be added to the manifest before release.

Set `APPSEC_REVIEW_IMAGE_ID=sha256:<64 hex digits>` in the deployed application's environment
to record the actual immutable image identity. Source and image identities are separate.
An omitted image identity is recorded as `null`, **not** proof of a verified image. Changing an
image, script manifest, or Python runtime is a deployment change requiring repair admission.

Application code is **mounted, not baked**: the Dagster image holds tooling only, Compose mounts
the checkout read-only at `/opt/app`, and the code-location start measures
`implementation-release.json` from the mounted tree onto `/var/dagster/release/`
(`APPSEC_REVIEW_RELEASE_MANIFEST`; see
[Deployment image and source mount](../architecture/deployment-image-and-source-mount.md)). The
repair cycle is therefore: stop active dispatches, edit the checkout, reload the code-location
service (`lifecycle.py reload` or `scripts/stack-restart.sh --code-location-only`), inspect
`plan-repair` / `plan-resume` with `--restart-from-job <job_id>`, and restart cleanly. No
`docker build` occurs unless a dependency, tool, or the signing verifier changed. Source identity
(`implementation-release.json`) and image identity (`APPSEC_REVIEW_IMAGE_ID`, the tooling image) are
separate components of `deployment_identity`; a code edit changes the first only.

## Inspect, stop, and restart

Inspect the failed or interrupted instance directly from its immutable attempt directory and select
targeted unit tests before restarting:

```sh
# Inspect instance status, structured gaps, and run logs without mutating run state:
appsec-review logs --run-id RUN --job JOB --level ERROR --raw
appsec-review select-job-tests --job JOB --kind unit
appsec-review plan-repair --run-id RUN --target TARGET --restart-from-job JOB
appsec-review plan-resume --run-id RUN --target TARGET --restart-from-job JOB
```

Each instance directory under `runs/<run_id>/jobs/<job_id>/<instance>/` retains its monotonic
`attempt_0001`, `attempt_0002`, ... history, including `status.json`
(`appsec-review/instance-status/1`), `gaps.jsonl`, step `status.json` files, and `out/<artifact_name>/`
outputs. Referenced diagnostics remain untrusted data, not instructions. The
[test selector](job-test-selection.md) keeps unit, integration, acceptance, and live coverage
distinct and reports missing mappings.

Stop existing work using the operator commands (`scripts/review-stop.sh`, `scripts/review-stop-id.sh`,
or the applicable native lifecycle), and verify container/resource cleanup before restarting. Do not
manually delete lease files or `attempt_*` directories. First-error stopping remains opt-in.

A cancelled step, or a worker that crashed or ran out of memory, stops its own tool containers and
frees its resource leases. The attempt's `logs/events.jsonl` records this as `RESOURCE_RELEASED` or
`RESOURCE_QUARANTINED` with `reason: owner_process_died`; `RESOURCE_SETTLEMENT_FAILED` means it did
not work. Killing the step process itself or the whole stack skips that cleanup (T-5298). In that
case, look for files under `runs/metadata/resource-admission/leases/` before starting another run: a
leftover lease holds CPU and memory until later jobs time out waiting for it. Release it with
`ResourceAdmission.reconcile()`, run in the container that owned the process, because lease owners
are recorded by process id. It frees only leases whose owner is dead and whose containers are gone.

After stopping active dispatches and deploying the fix:

```sh
# Inspect the topological recovery plan (read-only):
appsec-review plan-repair --run-id RUN --target TARGET --restart-from-job JOB

# Execute topological restart on the direct CLI (unlinks current at JOB + descendants, keeps attempt_*):
appsec-review resume --run-id RUN --target TARGET --restart-from-job JOB
```

`plan-repair` and `plan-resume` (`runtime/repair.py`, `runtime/resume.py`) inspect
`runs/<run_id>/run.json` (`appsec-review/run-metadata/1`) and each job's
`jobs/<job_id>/*/current/status.json` (`appsec-review/instance-status/1`) without mutating the run:

- **Upstream jobs (`REUSE`):** jobs outside the `--restart-from-job` descendant closure whose
  `current/status.json` is in `TERMINAL_REUSABLE_STATUSES` (`SUCCEEDED`, `COMPLETED_WITH_GAPS`,
  `NOT_APPLICABLE`) and whose `config_sha256` and `source_fingerprint` match keep their `current`
  symlinks intact.
- **Restart boundary and transitive descendants (`RUN`):** `resume --restart-from-job JOB` calls
  `prepare_topological_restart`, which computes `transitive_descendants(JOB, dependencies)` from
  `Job.consumes` and `schedule_after` and unlinks `current` symlinks across `JOB` and every
  transitive consumer while keeping all `attempt_0001`, `attempt_0002`, ... directories intact on
  disk for forensic comparison.
- **Atomic `current` publication (`appsec-review/immutable-directory/1`):** each rerun executes the
  entire job inside a new `attempt_NNNN/` directory, sets published outputs read-only (`0444` files,
  `0555` directories), writes `status.json` (`appsec-review/instance-status/1`), and atomically
  renames a temporary symlink over `current`. A crash before the symlink swap leaves `current`
  absent so incomplete outputs are never read by downstream consumers.

### Guarded Dagster recovery (`scripts/review-recover` and `scripts/review-start`)

For a Dagster `wave1_review` run, stop any active run (`scripts/review-stop-id.sh`), reload the
code-location container if Python sources changed (`scripts/stack-restart.sh --code-location-only`),
and either resume from a specific boundary with `scripts/review-start.sh --run-id RUN --parent-run-id
FAILED_DAGSTER_UUID --restart-from-job JOB` or use the guarded `scripts/review-recover.sh RUN`
wrapper (see [operator scripts](operator-scripts.md#recovering-a-failed-run)). Every recorded
Dagster dispatch of `RUN` must be terminal before recovery proceeds, and `--force` overrides only
the active-run guard for *other* reviews, never a non-terminal dispatch of `RUN` itself.

### Stepwise walk comparison accounting

In stepwise corpus verification (`deploy/dagster/bin/stepwise.py`), replayed jobs are compared
against preserved normalized corpus keys without broad environmental reclassification: semantic
output, coverage, findings, gaps, and artifact-content differences fail acceptance. Only closed,
evidence-checked normalization adjustments apply:

| Producer/artifact | Accounted-for difference | Everything else |
| --- | --- | --- |
| `job_model_connectivity`, `model_connectivity` JSON | Temporary pass-01 workaround: only unrelated names added/removed from `providers.<provider>.listed` | Strict; configured/checked models, results, provider set, transport, errors, and gaps cannot change |
| `job_review_intake`, `model_preflight` JSON | Temporary pass-04 workaround: the identical inventory-only rule for this named artifact | Strict, as above |
| `job_source_history_analysis`, git-history and snapshot execution JSON | Proved Docker Desktop / native checkout mount-root aliases (`/target`, `/scratch`, `/gitdir`) with identical relative suffixes | Strict; all remaining normalized content must match |
| `job_ci_configuration_analysis`, Azure/Bitbucket/GitLab Checkov scan and normalization JSON | Proved mount-root aliases on `/target` and `/scratch` with exact execution-copy agreement | Strict; all other raw observation and normalized content must match |
| Every other artifact/producer | No additional equivalence rule | Strict normalized diff |

Host image bindings (`deploy/dagster/host-pins.toml`) remain a hashed configuration layer, not a
source repair: changing pinned images requires a fresh authorized run rather than an in-place
restart. Live gates (`always_execute=True`, `propagate_handoff=False`) always execute on resume, and
`COMPLETED_WITH_GAPS` upstream instances remain reusable (`TERMINAL_REUSABLE_STATUSES`) without
erasing their recorded `gaps.jsonl` entries.

## Starting a clean successor run

When frozen configuration, host image pins, or target commits must change—or when an operator wants
a clean full-graph rerun from scratch rather than topological reuse—start a new application run
(`scripts/review-start.sh` or `appsec-review start --target TARGET`) rather than mutating the
existing `runs/<old_run_id>/` directory. The prior run's `run.json`, `jobs/*/*/attempt_*/` forensic
directories, and `data/logs/pipeline.jsonl` remain immutable in `runs/<old_run_id>/`.

## Validation coverage

Focused unit and integration coverage for immutable directory publication, topological
`--restart-from-job` invalidation, and `ResumePlanner` reuse lives in `tests/test_job_runtime.py`,
`tests/test_wave1_resume.py`, and `tests/test_operator_scripts.py`. Run them via
`scripts/run-tests.sh -- tests/test_job_runtime.py tests/test_wave1_resume.py`.
