---
title: "Recovery and repair admission"
kind: "operations"
subsystem: "testing and operations"
status: "current"
jobs: ["job_ci_configuration_analysis", "job_independent_review_club", "job_model_connectivity", "job_review_intake", "job_source_history_analysis"]
last reconciled: "ea03df9695991eafe37065717624278af845a74c"
---
# Recovery and repair admission

Recovery is **fail -> inspect bounded evidence -> reproduce in a focused unit test -> repair ->
measure the release -> inspect admission -> explicitly restart**. Inspection does not run tests, captured
commands, workers, Docker builds, or models.

## Minimal rerun workflow

Prefer recovery of the existing application run when its frozen inputs remain compatible.
Inspect the exact plan before admission: report `REUSE`, `REVALIDATE`, `RUN` and `INVALIDATE`
job counts and their reasons separately from top-level refusals.
Zero refusals means the plan is safe to admit, not that its recomputation is minimal. If a small
repair re-identifies unrelated jobs, diagnose the dependency boundary rather than choosing a new
run or forcing the whole graph. New runs still require the operator's explicit decision.

**Job is the atomic recovery boundary.** There are two whole-job reuse decisions:

| Layer | Compatibility required | What is retained |
| --- | --- | --- |
| Accepted job (`REUSE`) | Same computation/validation dependencies, target, compatible configuration, input/dataset contract, valid publication and artifacts | The original accepted attempt |
| Unchanged descendant (`REVALIDATE`) | Its own compatibility checks pass; every pinned upstream is identical or has equal `content_sha256` when dispatched | The original accepted attempt plus a revalidation receipt |

Any failed, interrupted, invalidated, or forced job re-executes **as a whole** in a fresh
`attempts/<attempt_id>/` workspace; individual unit, scanner, scope, or model-cell checkpoints from
failed or prior attempts are never salvaged across attempts, while prior attempt directories and
claims remain immutable without rewriting a `RUNNING` receipt to manufacture a failure.

The [handoff header/body partition](../architecture/job-interchange.md#evidence-header-evidence-body-and-the-content-identity)
already excludes provenance from evidence equivalence. It does not waive computation admission.
Dagster graph assembly and deployment-only asset verification are kept out of the shared
computation import closure, so an adapter-only metadata edit changes the signed deployment release
without changing unrelated job identities. Actual imported computation code, validators,
material configuration, target or evidence changes still invalidate the affected work. Handlers and
validators that share a module remain conservatively coupled; this is not function-level reuse.

Only exact eligible whole-job decisions reviewed in the admitted repair plan are reused. Missing,
changed or symlinked artifacts, uncertain workers, changed inputs/implementation, and a dependency
that must run cause refusal or whole-job recomputation, never successful-looking fallback evidence.
Old release manifests remain immutable: installing a change to the identity machinery itself may
require a conservative baseline rerun; it does not retroactively certify old computations under
new rules.

### Whole-job recovery for `job_independent_review_club`

`job_independent_review_club` follows the same whole-job atomic recovery boundary
([`independent-review-club.md`](independent-review-club.md)):

- **No partial team or area salvage:** an accepted attempt is reused as a whole (`REUSE` /
  `REVALIDATE`), while any failed, interrupted, or invalidated execution reruns from scratch in a
  fresh `attempts/<attempt_id>/` workspace without importing prior area claims, sealed
  `outside_in`/`inside_out` observations, or partial propositions.
- **Attempt-scoped `club_board.sqlite3`:** the SQLite coordination database and its
  `team_inbox` / `cross_team_inbox` mailbox rows are attempt-local operational state, never
  accepted job artifacts and never reused across attempts or read by downstream jobs.
- **Monotonic attempt deadline:** `deadlines.club_deadline_seconds` (`1800`s default) is fixed
  when an attempt begins and **never reset** within that attempt by retries, inbox exchanges, or
  autonomous depth-1 follow-ups; `worker_assignment_timeout_seconds` (`900`s default) clips
  dynamically to remaining club seconds. `concurrency.max_concurrent_inflight_calls` is a
  capacity-only bound (stripped from `semantic_club_settings_sha256`), whereas `teams`,
  `deadlines`, `coordination`, `models`, `roles`, and `budgets` are semantic and apply only to
  new attempts.

## Operational configuration revisions

`config.operational.OPERATIONAL_SETTINGS` explicitly declares exact execution, coverage, and
`-dev`-only development leaves across 45 of the 48 configured jobs (the remaining three jobs have
no independent mutable job-local setting and are explicitly accounted for in
[job tuning](job-tuning.md)), while analyzer retries isolate per-attempt working directories as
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

Resuming an application run ID and resuming at a failed job are different operations.
`review-start --run-id RUN` submits the entire graph and lets the application planner decide
reuse. To retain the successful Dagster execution before a failure, explicitly select its
terminal parent dispatch and the earliest job that needs recomputation:

```sh
scripts/review-start.sh --run-id RUN --parent-run-id FAILED_DAGSTER_UUID \
  --restart-from-job job_security_tagging --dry-run
scripts/review-start.sh --run-id RUN --parent-run-id FAILED_DAGSTER_UUID \
  --restart-from-job job_security_tagging
```

Repeat `--restart-from-job` for independent failed jobs. The plan selects the union of
their whole-job descendant closures, not their successful common ancestor.

Run these Linux commands over the configured WSL SSH connection from Windows; the native
PowerShell wrapper does not expose the parent-selection flags.

The operator selects **every step of the named job**, including its begin/claim, and all
dependent steps. Rerunning the begin step is necessary after an input-contract repair: the old
claim does not acquire new permissions. Successful upstream steps are not scheduled. Native
Dagster re-execution loads their original persisted outputs through its parent execution state,
including earlier parents when a chain exists; no fake outputs or rewritten accepted pointers
are supplied. Original application handoffs retain their source provenance and are still
validated as inputs by the new consumer's typed admission/read boundaries.

Reading a named immutable index from a declared, pinned upstream publication is an **input
import**, not reuse of the consumer's computation. Its verified original receipt is retained as
`shared-input` provenance through execution and publication, even if the producer's current code
identity differs. The consumer's implementation/configuration/deployment must still match, and
the source must resolve through a committed supplied publication. Unprovided objects and the
consumer's own incompatible computation caches remain refused; nothing is relabeled as legacy
or as newly computed work. Verification-only imports do not assert semantic reads or citations.

The `parent-reexecution/2` plan also pins the original parent contexts' committed application
handoffs. A newer accepted attempt does not silently replace that snapshot. Only a native
parent-linked dispatch with the exact recorded step selection may admit these older pins;
ordinary standalone input selection still rejects stale handoffs. Their original publications,
artifacts, input schemas and authority are verified, and current `latest.json` pointers are
never changed to make the old snapshot look current.

Before submission the operator verifies the same application run, compatible frozen configuration and
profile/compiler selection, admitted deployed release, stopped workers, unchanged execution
graph/I/O types, and hash-bound retained parent outputs. It refuses missing outputs, failed
steps outside the selected boundary, unsupported mapped/custom I/O, or any plan change; it never
falls back to a whole-graph launch. First-error envelopes still require their existing successor
procedure. Image, resource-budget and model-login launch guards continue to run.

If the deployed source or effective operational configuration changed, the parent preview prepares repair admission for the
**selected application jobs only**, not all retained upstream producers. The exact scoped plan
is included in the preview and rederived under the existing admission locks before submission.
This retains source verification without repeating whole-run producer validation on the restart
path. Any scoped admission refusal stops the launch.
Each selected job that runs executes every unit from scratch inside a fresh `attempts/<attempt_id>/`
workspace without cross-attempt unit checkpoint salvage.

The exact selected steps and retained-output hashes are saved under
`data/recovery/reexecutions/<sha256>.json` and bound into the durable submission identity.
The inventory owns these JSON plans as sensitive, protected `runtime/recovery_records`;
that accounting does not turn a plan into produced evidence or grant recovery admission.
The native run records `parent_run_id`, `root_run_id` and `step_keys_to_execute`, so the UI and
monitor can distinguish a partial continuation from a new full dispatch.

Keep hot-restart latency separate from implementing/testing a fix or deploying changed sources.
With the repaired release already admitted and the services healthy, this path checks the
execution graph and its retained boundary outputs, not every producer's artifact tree. It does
not rebuild images or run the whole application repair planner. Measure command entry to the new
dispatch's observed `STARTED` state; the operational target is under one minute. A slow or
uncertain launch must report its phase and exact submission ID, never trigger an automatic
second submission.

Choose an upstream producer as the boundary if its **computed evidence** needs repair; do not
retain known-bad evidence merely to save time. Retaining accepted results as inputs is not a
claim that their original producers ran under the newly deployed implementation. Source changes still require normal deployment and the selected jobs' inspected repair
admission before this selection can launch.

## Development input overrides

In an explicitly selected development profile (`copilot-dev`, `copilot-dev-astra-6.2`,
`copilot-dev-gemini`, `wsollers1-dev`), one job may read an edited copy of a declared upstream data
artifact instead of the producer's file. Use it to test a fix to a bad lookup without repeating the
expensive upstream job. The upstream job's accepted output, receipt and hash stay unchanged. Fix the
producer's source separately for its next run. The base `appsec-review.toml`, a capacity overlay and
every other profile reject the table.

1. Copy the artifact named in the failure (a path in the producer's accepted handoff) to
   `data/development/input-overrides/<consuming job>/` (Git-ignored) and edit the copy.
2. Add the override to the selected profile, for example `profiles/wsollers1-dev.toml`:

   ```toml
   [[jobs.job_build_environment_analysis.development.input_overrides]]
   producer = "job_target_catalog"
   output_kind = "catalog_documents"
   artifact = "data/jobs/job_target_catalog/attempts/attempt_0001/artifacts/catalog/catalog.json"
   replacement = "data/development/input-overrides/job_build_environment_analysis/catalog.json"
   ```

   `producer`/`output_kind` must be a declared handoff input of the job, and `artifact` must be a declared
   artifact of that output in the supplied producer handoff. Handoff envelopes, control records,
   executable code and signing material are rejected. Repeat the table for more artifacts. There is
   no global switch and no step or task setting.
3. Check the lookup before dispatching anything. This uses the job's last claimed pins, the same
   resolver and the consumer's real function. It prints the result or the exception and does not
   claim an attempt, launch Dagster or write to the run:

   ```sh
   .venv/bin/appsec-review --profile wsollers1-dev check-dev-input --run-id RUN \
     --job job_build_environment_analysis \
     --lookup appsec_review.jobs.job_target_catalog.reader:load_accepted_catalog          # edited copy
   .venv/bin/appsec-review --profile wsollers1-dev check-dev-input --run-id RUN \
     --job job_build_environment_analysis --original \
     --lookup appsec_review.jobs.job_target_catalog.reader:load_accepted_catalog          # original
   ```

   The function is called as `function(run_root, *--args)`. Exit status is 0 when it returns and 1
   when it raises.
4. Retry the whole job with the existing restart, for example
   `scripts/review-start.sh --run-id RUN --parent-run-id FAILED_DAGSTER_UUID --restart-from-job
   job_build_environment_analysis`. The override is an admitted operational change (category
   `development`, rejected in `configuration_overlay`, base `appsec-review.toml`, and non-`-dev`
   profiles), so the preview prepares scoped repair admission for the selected jobs only.
   Successful upstream jobs are retained, and the job starts from its beginning.
5. Turn it off by deleting the table after the dispatch ends, then restart from the overridden job
   (or a clean top-level rerun). Fresh attempts read the producer's artifact again and recompute
   untainted handoffs, clearing all `development_tainted` flags across the refreshed closure.

When a fresh attempt starts, `Job.resolve_development_inputs` copies each edited file once to
`<attempt>/inputs/development/NN-<name>`. The claim records `development_input_overrides`, with the
original `{path, sha256, size_bytes}`, the snapshot's hash and the source path. A differing hash is
expected and is recorded, not rejected. Active overrides are bound across the entire attempt
(including `input_validators`, step/task execution, `finalize_result`, and `output_validators`) so
every `runtime.inputs.input_file` call sees the pinned snapshot rather than falling back to the
un-overridden file, and mid-attempt edits to the working copy do not reach that attempt. Read
receipts keep the original reference and add `development_replacement`. A consumer that reads an
overridden artifact through bare `observe_output` fails instead of reading the original. So far
`job_target_catalog`'s `load_accepted_catalog` (used by build-environment analysis and planning) is
the consumer wired through `input_file`. Another consumer must switch to `input_file` before its
inputs can be overridden.

Any attempt that uses `development.input_overrides` — or consumes an upstream handoff carrying
`development_tainted: true` — records `development_tainted: true` on its own `handoff.json`. In
`-dev` profiles this temporary taint propagates across downstream consumers so end-to-end testing
can proceed, while certification and export gates (`job_final_publication_gate`,
`job_dossier_publication`, and `job_openvex_export`) fail closed on any `development_tainted`
upstream handoff. `job_config_sha256` covers the setting, and `ResumePlanner` refuses reuse when an
accepted attempt's recorded overrides or taint state differ from the current setting or edited-copy
hash. A development-tainted result is never reused as an ordinary one, nor the reverse. Output
validation, signing, permissions and resource controls are unchanged.

Example (scratch run, 2026-11-25). The original `catalog.json` lacks
`build_discovery.catalog_build_targets`:

| Read | Result |
| --- | --- |
| `check-dev-input --original` (producer file) | `KeyError: 'build_discovery.catalog_build_targets'` |
| `check-dev-input` (edited copy adds the key) | returns `build_units: [{"target_id": "app"}]` |
| `job_build_environment_analysis` attempt, working copy edited again mid-attempt | still the snapshot: `[{"target_id": "app"}]` |
| `job_target_analysis_plan` (no override) in the same run | original file: `KeyError` |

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
repair cycle is therefore: stop, edit the checkout, `lifecycle.py reload` (re-signs the sources and
recreates the image services in seconds), `plan-repair`, `admit-repair`, `resume`. No `docker build`
occurs unless a dependency, tool or the signing verifier changed. Preserve active-run freezes: the
signed envelope fails closed on edited modules until the next reload, and every attempt pins its
own copy of the release manifest under `data/recovery/releases/`, so a reload never rewrites the
identity an active attempt recorded. Source identity (`implementation-release.json`) and image
identity (`APPSEC_REVIEW_IMAGE_ID`, the tooling image) are separate components of
`deployment_identity`; a code edit changes the first only.

## Inspect, stop, and admit

```sh
appsec-review failure-replay --run-id RUN --job-id JOB --attempt-id attempt_0001
appsec-review select-job-tests --job JOB --kind unit
appsec-review plan-resume --run-id RUN --target TARGET --force-from JOB
```

`failure-replay` emits at most 256 verified references to existing configuration, inputs,
claims, command/stream artifacts, terminal receipts and handoffs. Diagnostic contents and
ambient environment values are not copied. Environment requirements contain names and
`[REDACTED]` placeholders. Referenced diagnostics remain untrusted data, not instructions.
Large manifests fail explicitly instead of silently truncating coverage. No captured command
is automatically executed. The [test selector](job-test-selection.md) keeps unit, integration,
acceptance and live coverage distinct and reports missing mappings.

Stop existing work using the existing operator commands (`review-stop-id`, or the applicable
native lifecycle), and verify cleanup with the existing resource-admission facilities. Do not
manually delete leases to make repair pass. First-error stopping remains opt-in. Native
first-error cancellation is **not commissioned** and is not enabled by these commands.

For Dagster, a failed step alone is not proof that the run worker stopped. In a stepwise walk,
prefer `stepwise.py recover --app-run RUN` below: **every** recorded dispatch needs current
worker-stop verification, including successful replays, not only the failed dispatch.
The single-dispatch primitive remains available:

```sh
docker compose --env-file deploy/dagster/.env -f deploy/dagster/compose.yaml -f deploy/dagster/compose.claude.yaml \
  exec -T code-location python -m appsec_review verify-repair-stop --run-id RUN --dispatch-id DAGSTER_UUID
```

It runs inside the application container because it needs the configured Dagster instance (the
host virtualenv has none); `DAGSTER_UUID` is the dispatch the failed attempt's `claim.json` names,
also the suffix of `runs/metadata/stepwise/<run>/checks/<job>-<uuid>.json`. It uses the launcher's
worker-health API, without cancellation. The stack's `DefaultRunLauncher` has no such API: its run
workers are subprocesses of the code-location server, so the verifier asks that server (the address
in the run's `.dagster/grpc_info` tag) whether it still executes the dispatch — `GetCurrentRuns` on a
plain server, `CanCancelExecution` through the `dagster code-server start` proxy the stack uses,
which does not implement the former. A terminal run the server no longer holds has a stopped worker
(`NOT_FOUND`), one it still holds is refused, and an unreachable server is refused. Not covered: a
code-location reload from the Dagster UI between the failure and the check (the proxy then fronts a
new server while the old one finishes); the stack's own `lifecycle reload` recreates the container. The receipt lands in
`data/recovery/dispatches/<uuid>.json`. It refuses a missing/wrong/nonterminal run, a live/unknown
worker, and any other launcher without health support. Retained resource leases and uncertain controller permits still block admission.
Registered local workers are checked by process generation and PID namespace; a Dagster step worker
left `ACTIVE` across a host reboot or container recreation clears once its dispatch carries a verified
stop receipt (`data/recovery/dispatches/<uuid>.json`), while foreign or unverifiable workers fail closed. During a live Dagster dispatch (`current_dispatch`),
`worker_scope` and `ResourceAdmission` record `dispatch`, and `stopped_reasons` exempts that
dispatch's own `claim.json` dispatches, its `ACTIVE` sibling workers, and its non-persistent,
non-quarantined resource leases so parallel jobs in the resumed run do not block repair-bound
verification; quarantined leases and every other dispatch still block admission. Historical
receipts without worker identity are uncertainty,
even when they say `FAILED` or `SUCCEEDED`: they do not prove that independent workers stopped.

After the stopped deployment has been replaced with the repaired release:

```sh
appsec-review plan-repair --run-id RUN --target TARGET > repair-plan.json
appsec-review admit-repair --run-id RUN --target TARGET --plan repair-plan.json
appsec-review resume --run-id RUN --target TARGET
```

The plan (`appsec-review/repair-plan/2`) is deterministic and contains compatibility version, old binding identity, exact
replacement release/deployment identity, attempt snapshots, every whole-job decision and refusal reasons. Review it before admission. Each job decision is one of `REUSE`
(every identity, the accepted handoff, its artifacts and every pinned upstream handoff match),
`RUN` (something of the job's own changed, named in `reasons`), `INVALIDATE` (an ancestor will run
and this job's own identities, configuration or accepted handoff changed too, or the plan is a
historical, successor or deferred-fingerprint forced plan) or `REVALIDATE` (an ancestor will run but
everything that is this job's own still verifies, so the runtime decides at dispatch). A `REVALIDATE`
job (other than `job_target_analysis_plan`, which always runs when not `REUSE`) is reused at dispatch only when, after every existing refusal has passed, each producer it pinned
is **equivalent** to the one accepted now: the same handoff, or a newer accepted handoff whose
evidence-body `content_sha256` equals the pinned one
([job interchange](../architecture/job-interchange.md), "Evidence header, evidence body and the
content identity"). One differing producer, a pin without a `content_sha256`, or a producer pinned
but no longer supplied means the job runs. Revalidation never crosses runs. The reused attempt is not
rewritten: its claim keeps the older pins and its citations keep resolving to those immutable
artifacts, which stay in the run, so `latest.json` of a producer may name a newer attempt than the
one a revalidated consumer cites; that is expected, and `revalidation.json` beside the reused attempt
(`appsec-review/attempt-revalidation/1`: dispatch, pinned and current handoff hash per producer, the
shared `content_sha256`, `decided_at`) and the `REVALIDATED` pipeline event record why. A changed job dataset contract refuses
the whole plan (`unsupported dataset compatibility change for <job>`) unless the canonicalized JSON
comparison (`compatible_dataset_change`) shows the change only
*adds* datasets or typed input requirements and leaves every other field of the contract
identical. Such a compatible widening requires a fresh attempt: either `RUN` or `INVALIDATE`
is admissible, including a downstream job whose failed attempt has no accepted handoff.
`INVALIDATE` is not reuse; it must not trigger an accepted-attempt reuse refusal merely because
an ancestor will also run. `REUSE` and `REVALIDATE` remain refused for the widened job because
either could reuse its narrower accepted attempt ([T-5015](../TODO.md) tracks forcing a widened
job to run while revalidating unchanged descendants). A removed or
edited dataset, a removed input, a contract schema change or a changed dispatch flag is still an
incompatible wire-contract change that no source-code repair can approve. `admit-repair` rederives it while
holding the run and admission locks; stale or simultaneous claims cannot both win. This command
only records admission. It does not execute the restart.

For a previously accepted planning job, repair planning restores the environment-selection
context from its published, hash-pinned claim instead of substituting a `standalone`
workflow. The original launch contract must reproduce from that claim, and the current
environment handoff is still checked normally. Changed claims or environment inputs do
not become reusable merely because their workflow label matches.

### One command for a `wave1_review` run

For an application run launched with `review-start`, `scripts/review-recover` runs the single-step
commands above in this order, from the host, and stops at the first one that refuses:

```sh
scripts/review-recover.sh RUN --dry-run     # read-only checks, then the ordered commands; executes none
scripts/review-recover.sh RUN               # asks once before admission and resume; --yes pre-confirms
```

1. every recorded Dagster dispatch of `RUN` must be terminal, and the active-run guard must pass;
2. the terminal `SUBMITTED` submission intent of `RUN` is reconciled (`review_run.py reconcile`);
3. worker stop is verified for every recorded dispatch, inside the code-location container, with
   the same probe `stepwise.py recover` sends (it writes the same
   `data/recovery/dispatches/<uuid>.json` receipts as `verify-repair-stop`);
4. `plan-repair` runs in the container and its summary is printed: jobs reused, jobs re-run,
   refusal reasons;
5. after one confirmation, `admit-repair` receives exactly that plan, then
   `review-start --run-id RUN` resumes the run.

**It adds no new authority.** Each step is the existing command's logic with the existing
refusals; the script does not weaken, skip, retry around or automate past any of them. A failed
step is still not proof that a worker stopped, an unreconciled submission still blocks a launch,
an inadmissible plan is still not admitted, and `--force` still overrides only the active-run
guard for *other* reviews: never this run's own non-terminal dispatch, never a refusal, never the
confirmation. Everything the script does can be done, and inspected, with the single commands; use
them when a step needs a closer look. When no job of the run has an accepted handoff the script
plans no repair and prints the command for a fresh `review-start` instead. Options, exit codes and
the per-step refusals are in [operator scripts](operator-scripts.md#recovering-a-failed-run).

`plan-repair` and `admit-repair` run in the code-location container because the plan binds the
deployed release manifest and deployment identity (`APPSEC_REVIEW_RELEASE_MANIFEST`,
`APPSEC_REVIEW_IMAGE_ID`), which the host does not have. The script passes the profile and overlay
the run recorded in `data/configuration/manifest.json`, so the plan resolves the run's own frozen
configuration; a mismatch is a plan refusal, as it is by hand.

### Serial recovery of an existing stepwise walk

Keep the job-driven loop serial. These are manual operator actions, not automatic repair gates:

```sh
.venv/bin/python deploy/dagster/bin/stepwise.py recover --app-run RUN
# After stopped-source integration/reload, inspect plan-repair and explicitly admit the exact plan.
# Neither recover invocation admits it or launches any jobs.
.venv/bin/python deploy/dagster/bin/stepwise.py recover --app-run RUN --plan repair-plan.json
.venv/bin/python deploy/dagster/bin/stepwise.py next --app-run RUN
# Inspect the check and its comparison, then accept this job individually as usual.
.venv/bin/python deploy/dagster/bin/stepwise.py accept --app-run RUN --job JOB --tag CORPUS_TAG
```

Without `--plan`, `recover` verifies stops only. It gathers current and archived walk dispatches,
all attempt claims, and all Dagster runs tagged with this application run (including queued or
untracked runs). Inside the code-location namespace it rechecks each worker's current health and
uses `verify_dispatch_stop` to create any missing immutable stop receipt. Existing receipts are
not overwritten or treated as live health proof. Active, absent, foreign or uncertain dispatches,
registered workers and retained leases refuse recovery. If a later dispatch refuses, any already
verified stop receipts remain useful evidence; no operator acceptance is reset.

With `--plan`, `recover` performs that same verification and then applies the **exact already
admitted plan** using `rewind`. This deliberately leaves an inspection/admission break between
the two commands. It never implicitly admits, cancels, launches, accepts, or runs a graph.
`check`/`accept` on a replay repeat full stop verification before comparing the preserved key, so
a newly completed successful replay cannot leave its missing receipt to block the next repair.

The lower-level `rewind` still requires preexisting stop receipts and never writes them.
Under the existing run/admission locks, it
verifies the plan digest, immutable admission and current binding, deployed release and
configuration, unchanged topology, planned attempt snapshots and current operator decisions.
A read-only code-location probe checks registered workers, cleanup receipts and leases, plus
Dagster dispatches and worker health, including queued dispatches not yet recorded in the walk.
Foreign, unadmitted, stale, live or uncertain work is refused; there is no force option.
Keep operator actions serialized; `next`, `check`, `accept`, `recover` and `rewind` share a walk lock.

Only previously touched `RUN`/`INVALIDATE`/`REVALIDATE` decisions return to `pending` (meaning
**to rerun**, or to revalidate at dispatch, with explicit `replays` metadata). Independent `REUSE` acceptances and untouched pending jobs
stay unchanged. Before resetting, immutable hash-checked evidence under
`runs/metadata/stepwise/RUN/rewinds/PLAN_SHA/` retains the entire prior state, plan, admission
binding, check reports, accepted normalized keys, provenance and original claims.
Repeating the same rewind verifies that evidence without resetting completed replay work.

Each replay of an accepted job must have a fresh dispatch and a committed publication under
that admission. `check` and `accept` compare against the **preserved key**, not a replacement
corpus file. Existing normalization and diff rules apply, without broad environmental
reclassification: semantic output, coverage, findings, gaps and artifact-content differences
fail acceptance. The report separately names two narrowly verified claim bookkeeping changes:
the admitted repair reference and checkpoint decisions matching that plan (or the runner's
conservative no-reuse fallback). Only when the rest of the normalized claim is identical may
its content signature account for those changes; unrelated claim changes still fail.
Successful reacceptance writes an immutable receipt with the new provenance and comparison,
while retaining the original key, provenance, seed and rewind evidence. A changed corpus
key/provenance is refused rather than silently overwritten.

As a **temporary workaround for a producer/key-normalization defect**, the model-preflight
reports from `model_connectivity` and `review_intake` additionally allow
unrelated advertised-model inventory drift in `providers.<provider>.listed`. Both raw artifact
references and normalized content signatures must resolve and verify first. Configured and
checked model sets, their results, and every other report field must remain unchanged; adding
or removing a checked/configured model from the advertised list still fails. The comparison
receipt and CLI report exact inventory additions/removals and old/new counts, with references
to the unchanged raw evidence. Only these two named report artifacts receive this accounting;
there is no general hash, environment or volatile reclassification, and old keys stay intact.

The T-057 inventory workaround is not a permanent comparison policy. Advertised inventory is
volatile diagnostic evidence and should not enter these jobs' compared accepted content.
The intended fix belongs at the publication/key-normalization boundary of
[pass 01](../tasks/2026-11-08-job-pass-01-model-connectivity.md) and
[pass 04](../tasks/2026-11-08-job-pass-04-review-intake.md): preserve the raw inventory in an
explicitly non-compared diagnostic section or artifact, while comparing configured/checked
model identities and results, provider errors, transport and gaps strictly. Merely moving
the list is insufficient if its content hash still participates in the compared key.
Once corrected, new keys must not need the inventory comparison exemption; existing immutable
keys/evidence must not be rewritten or silently reaccepted. The publication fix is not
implemented by this operator-only change.

Source-history replay also has a closed, evidence-checked mount-path comparison. It covers only
`acquire.git_history`'s `log` and `messages` executions and `resolve_sources.bind_snapshot`'s
`tree` execution: `/target` read-only, `/scratch` writable, and `/gitdir` read-only. The original
key, provenance, claim and accepted publication must resolve; both attempts' claims must retain
the same repository/target, source fingerprint and configuration. Each affected JSON artifact's
raw reference must match its publication, and its original normalized signature must reproduce
from those exact bytes, including the preserved key's digests.

The verified execution receipts bind logical `source` paths to their recorded `runtime_source`
paths. Either side may use the exact native checkout root or a Docker Desktop alias. Accounting
permits Desktop/native changes in either direction and unchanged mounts (including a native
target alongside changed scratch/gitdir mounts), but not Desktop-to-different-Desktop remaps.
Within each attempt, each logical root must map consistently, and any Desktop roots must be
distinct and from one distribution. Both sides retain exact claim-owned relative suffixes.
Path shape alone is not proof. The embedded
execution copies must match their pinned unit results; the separately published `log` and
`messages` receipts must also agree with those copies. The `tree` execution's retained proof is
its hash-pinned `bind_snapshot/result.json` copy, not an unpinned scratch file.

Only the qualifying structured `mounts[].runtime_source` fields are projected for comparison.
All four affected normalized artifact signatures are accounted for only after **every** proof
succeeds and the remaining normalized artifact content matches. Unknown roots, traversal,
different suffixes/sources/targets/permissions, missing or corrupt pins, conflicting copies and
partial proofs cannot establish equivalence. Other path strings and semantic changes still
fail. Reports retain `verified_mount_path_changes` with raw old/new paths, logical and runtime
roots, relative suffixes, claim/provenance references, raw artifact references and both unmodified
signatures. This checks recorded evidence, not current Docker state; it neither rewrites a key
nor constitutes operator acceptance.

The same proof also covers exactly the Azure, Bitbucket and GitLab Checkov branches of
`job_ci_configuration_analysis`: each `ci_analysis.<provider>_checkov_scan` result, its
`ci_normalization.<provider>_checkov_normalize` result, and their shared, pinned
`artifacts/ci/<scan-unit-sha256-prefix>/raw-observations.json`. Each has exactly one
`tool-checkov` execution, with `/target` read-only and `/scratch` writable at the scan unit's
`scratch/file_0001`. All three execution copies must agree, and both result references must
resolve to the exact raw artifact published for that scan unit. Raw observation content outside
`executions` (including definitions, records, gaps, status and image identity) must match exactly;
execution image, argv and environment identities also remain exact. The remaining normalized
content of all nine artifacts must match before any comparison adjustment is applied. Other
CI providers, tools, units, artifacts or scratch suffixes receive no additional equivalence.

Current comparison accounting is closed, not a producer-wide exemption:

| Producer/artifact | Accounted-for difference | Everything else |
| --- | --- | --- |
| Any replay's `claim.json` | Verified current admission reference and admitted checkpoint decisions/conservative runner fallback, only if the rest of the normalized claim matches | Strict existing normalized diff |
| `job_model_connectivity`, `steps/connectivity/tasks/verify_models/model-connectivity.json` | Temporary pass-01 workaround: only unrelated names added/removed from `providers.<provider>.listed`, after raw-reference and normalized-signature proof | Strict; configured/checked models, results, provider set, transport, errors and gaps cannot change |
| `job_review_intake`, `steps/model_preflight/tasks/verify_models/model-preflight.json` | Temporary pass-04 workaround: the identical inventory-only rule for this named artifact | Strict, as above |
| `job_source_history_analysis`, `acquire.git_history` and `resolve_sources.bind_snapshot` result JSON, plus the published `log`/`messages` execution JSON | Only the proved Desktop/native mount aliases described above, in either direction with unchanged mounts permitted, including their dependent normalized signatures | Strict; all raw pins and the rest of each normalized artifact must match |
| `job_ci_configuration_analysis`, Azure/Bitbucket/GitLab Checkov scan and normalization results and their three pinned raw observation artifacts | Only the same proved mount aliases and dependent signatures, with exact execution-copy/reference agreement | Strict; all other raw observation content and remaining normalized artifact content must match |
| Every other artifact/producer | No additional equivalence rule | Strict existing normalized diff |

Comparison receipts retain both `unadjusted_differences` and the final `differences`, alongside
the exact admitted control, inventory and mount-path changes and their resolving evidence. Accounting for a
verified difference never deletes its raw artifact, prior key or provenance.

This is host-side operator tooling; it does not change measured runtime sources, release
scoping, job policies, frozen configuration or admission/signing enforcement. The three early
gates still declare `always_execute=True` and `propagate_handoff=False`; the release still
includes each job package's static cross-job import closure and shared common/validator/script
dependencies. Unit regressions for the rewind are in `tests/test_stepwise_rewind.py` and
`tests/test_stepwise_mount_paths.py`; the closed CI extension is in `tests/test_stepwise_ci_mount_paths.py`.

The original configuration, target fingerprint, review policy and evidence are retained.
Material configuration changes, schema changes and incompatible dataset-contract changes are
not compatible source repairs. The explicitly declared operational revision above is separate
from, and does not relax, those material boundaries.
Host image bindings are a hashed configuration layer, not a source repair: changing
`deploy/dagster/host-pins.toml` requires a fresh authorized run. Its old run-owned copy remains
immutable. The T-051 cutover preserves `2026-11-10-0002` and starts a fresh c094 run by explicit
operator decision; it does not promise uninterrupted reuse across that cutover.
An unchanged job may reuse an accepted predecessor only after full artifact verification.
Typed declarations and admitted pins determine input handoffs in both drivers; DAG ancestry
describes availability, not permission. Independent branches survive,
live gates always run, and `COMPLETED_WITH_GAPS` survives warm reuse. Dagster also accepts the
`appsec/force_from` tag for every job in its enabled graph.

Failed or interrupted attempts never transplant partial unit, scanner, scope, or model-cell
outputs into a fresh attempt: every rerun executes the whole job inside its own
`attempts/<attempt_id>/` workspace while leaving old attempt directories, claims, receipts, and
recorded model-budget consumption untouched in their original attempt.

Shared computation receipts have a separate provenance check: an unchanged cache key does not
authorize reusing a computation from an incompatible implementation, configuration or deployment.
Repair-scoped lookups reuse compatible producers and recompute incompatible ones; publication
checks the same rule even if a caller bypasses lookup. Resume also checks the origins of reused
shared computations, retaining genuinely independent branches. Missing or corrupt original
release snapshots reject admission; those snapshots are control-plane metadata, not indexed
customer evidence.

A named cache cannot silently relabel an incompatible producer as unknown legacy provenance.
Regenerate it under a new computation identity, preserving the original artifact, or use a
successor run when it cannot be regenerated in place. Verified public-feed bytes remain data
inputs rather than being mistaken for application computations.

Publication has an explicit final commit marker binding the handoff and terminal status.
A crash between outcomes, handoff, index/latest pointers, events and that marker never admits
partial output on recovery. A newer rejected or interrupted attempt prevents falling back to
an older accepted attempt as though the newer failure had not happened.

## Historical and permanently stopped runs

An unmeasured historical implementation needs `--historical-rerun`; none of its unverified
successes are imported. If the immutable first-error controller UUID cannot be reopened, or
an operator wants an explicit successor:

```sh
appsec-review plan-repair --run-id OLD --target TARGET --historical-rerun --successor > successor-plan.json
appsec-review admit-repair --run-id OLD --target TARGET --plan successor-plan.json
```

The returned successor has the same resolved review configuration and a versioned reference
to the original plan/run. **All jobs rerun; imported successes are explicitly empty.** Original
evidence remains in the source run. Stopped-worker/cleanup checks are not bypassed. A successor
from an older runtime that recorded no worker identity remains refused rather than treating
terminal status as shutdown proof. The automatic historical route supports unmeasured releases
whose worker shutdown can actually be verified.
A successor
requiring first-error safety must be submitted with a fresh, authorized execution-safety envelope
through the existing Dagster submission path; this command does not silently install one.

## Manual validation

Focused regressions are in `tests/test_repair_admission.py`, `tests/test_wave1_resume.py`,
`tests/test_job_runtime.py`, `tests/test_handoff_interchange.py`, and related CLI/driver contracts.
Integration and acceptance paths remain excluded from implicit pytest collection.

The following are **manual and were not run as implementation gates**:

```sh
.venv/bin/python -m pytest tests/integration/test_repair_workflow.py --basetemp=test/tmp/repair-integration-manual
.venv/bin/python -m pytest tests/acceptance/test_repair_fixture_review.py --basetemp=test/tmp/repair-acceptance-manual
```

Integration prerequisites: Linux/Python 3.12, checkout-local `.[test,dagster]`, no live models
or Docker builds. It uses real local worker/process and Dagster lifecycle execution while faking
only external launcher health/telemetry. Acceptance additionally requires an isolated fixture
configuration (`APPSEC_REPAIR_ACCEPTANCE_CONFIG`) and its matching generated implementation-release
manifest, with all required jobs enabled, nonproduction
`runs_dir`, prebuilt pinned tool images/data, a fixture target
(`APPSEC_REPAIR_ACCEPTANCE_TARGET`), and complete offline recordings
(`APPSEC_REVIEW_MODEL_REPLAY_DIR`). Model recording mode is forced to `replay` with no live
fallback. The fixture must contain a deliberate, non-retriable coverage gap.
