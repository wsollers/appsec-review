---
title: "Local and Dagster parity, one job at a time"
kind: "process"
subsystem: "testing and operations"
status: "current"
jobs: ["job_dependency_intelligence", "job_inference_security_review", "job_post_build_security_assessment", "job_project_build", "job_review_data_indexing", "job_review_prioritization", "job_target_analysis_plan"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Local and Dagster parity, one job at a time

Status: approved 2026-10-18, with model replay (section 6). This is the design as approved. The code has
changed since:

- `deploy/dagster/bin/stepwise.py`, including `parity`, does not start at present ([T-5305](../TODO.md)).
- A job no longer publishes `handoff.json` and `latest.json`. It publishes `status.json`, `gaps.jsonl` and
  `out/` under `jobs/<job>/<instance>/current/`, and a later job reads its inputs from there. The
  `appsec/upstream_handoffs` run tag is read by no job.
- `appsec-review run JOB --run-id RUN --target PATH --upstream-from-run` runs a single job from the middle
  of the graph, so item 5 under "What the code already establishes" is settled.

## Goal

Run every `wave1_review` job singly, in graph order, through both entry points against the same
project, from the same starting state, and prove that both produce the same output. Start with
one small blind C++ corpus, `targets/cpp-multivuln`. Add corpora only after the whole chain has
matched on it.

**Match** means:

- both runs exit successfully, with the same job status (`SUCCEEDED` or `COMPLETED_WITH_GAPS`)
  and the same handoff status;
- the normalized outputs are identical: findings, gaps, unit dispositions, steps, outputs and
  artifact signatures (`appsec_review.acceptance.normalize`, compared by `diff_job_outputs`);
- identifiers, hashes and paths may differ: run, attempt, job and Dagster ids, timestamps and
  durations, every hash, and paths spelled for each side's own environment. A difference whose
  two sides are both populated values of the same kind (path, hash or identifier) is classed
  `environment` and does not fail parity. An artifact signature may differ only in its digest,
  because the artifact's content is compared separately.
- on each side, those values must be present and correct (`acceptance/integrity.py`):
  - the claim, status and handoff name the right run, job and attempt;
  - the latest pointer names the handoff and its real hash;
  - every artifact and path-and-hash reference resolves to bytes with the recorded hash;
  - every upstream handoff hash bound is the one that job accepted in the run, so the chain is
    consistent from job to job.

  A value missing, empty or wrong on either side fails as `integrity`.

Any other difference stops the walk. The tool prints the difference, and a person decides whether
it is a bug to fix or a volatile field the normalizer missed.

## What the code already establishes

1. **Two drivers, one lifecycle (after this change).** The Dagster `begin` op claims an attempt
   with `JobRunner.begin_or_reuse_attempt`, one op per unit calls `execute_or_reuse_unit`, and a
   `finalize` op calls `finalize_attempt` (`orchestration/dagster/adapter.py`). Before this work,
   `appsec-review run JOB` and `GraphRunner` instead called `JobRunner._run_legacy`. That path
   ran the job-level handler in one call, wrote no claim, ran no claim-time input validators and
   built the handoff itself. It was replaced by `appsec_review.runtime.launch`, which every driver
   now uses (section 2). Parity therefore tests the drivers (claim inputs, unit scheduling,
   environment), not two implementations.
2. **The configuration is path-free.** The resolved configuration hash of the host checkout and
   of the Dagster code location are identical (`78bbf5bf…` for run `2026-10-17-0003`), so a local
   run can continue a run tree Dagster created without failing `_bind_configuration`.
3. **Both sides run as uid/gid 1000** (`deploy/dagster/.env`), so the existing write audit applies
   unchanged to local runs.
4. **Seeds restore only under their original run id** (`stepwise.seed_run`): the id is inside
   hashed artifacts. Two copies of one starting state cannot coexist in one checkout.
5. **The local CLI cannot yet run a mid-graph job.** `appsec-review run` passes neither a target
   root nor upstream handoffs. Dagster takes both from `APPSEC_REVIEW_TARGET`, from a hard-coded
   set of target-consuming jobs in `adapter.py`, and from the `appsec/upstream_handoffs` run tag.

## Design

### 1. Corpus identity

`stepwise.py accept --tag CORPUS [--target-tag GIT_TAG]` separates the acceptance directory
(`test/acceptance/CORPUS/`) from the target Git tag. `GIT_TAG` must resolve to the target's `HEAD`;
omitting it preserves the existing behavior by using `CORPUS` as the Git tag too. Provenance and
seed manifests record both names and the target commit. For example, a fresh sparse corpus can use
`--tag appsec-multi-vuln-c094-scoped-v1 --target-tag appsec-multi-vuln-c094-v1` without creating a
target tag or writing the old full-corpus keys.

Pass `--target-tag` on each acceptance when the names differ. `compare`, `seed`, `verify-job`,
`model-contract` and `system` still use `--tag` to select the corpus namespace. `parity` accepts
`--target-tag` to carry it into its suggested acceptance command. Replay/key-preservation guards
are unchanged; selecting a new namespace does not rewrite or migrate existing keys.

### 2. One launcher: started the same, validated the same

`appsec_review.runtime.launch` is the only way an attempt starts:

- `TARGET_JOBS` and `launch_inputs` decide which jobs receive the target root and its source
  fingerprint. Before, a private set inside the Dagster op decided this. Both the Dagster op
  (including the standalone Tree-sitter job) and the CLI now call them.
- `begin` claims the attempt with `begin_or_reuse_attempt`, exactly as the Dagster op does.
  Claim-time input validators run there.
- `complete` runs every unit through `execute_or_reuse_unit` in dependency order and finalizes
  with `finalize_attempt`, where output validators run. As in Dagster, a failed unit does not
  stop independent units; its dependents are skipped and successful publication is blocked.
  The shared split-unit boundary immediately records FAILED task, step and attempt state,
  preserving the original error independently of optional safety monitoring. Locked,
  replayable failure closure preserves prior accepted pointers and immutable rejected
  diagnostics; an interrupted failure closure can finish without recounting its events.
- `JobRunner.run`, which `GraphRunner` uses, is the same claim-units-finalize sequence.
  `_run_legacy` is deleted.

`appsec-review run` gains:

- `--target PATH`, defaulting to `APPSEC_REVIEW_TARGET` exactly as the Dagster op does;
- `--upstream-from-run`, which refuses to start the job unless every enabled job whose artifacts it
  reads has completed in the run. `topology.required_upstreams` names these jobs. A disabled job is
  not required, except `job_poc_generation` for the final gate with `--admit-manual-poc`.

A local claim records `orchestration = {"system": "local"}`.

Dagster's live step-failure sensor writes per-step error files before the overall
run terminates. The terminal error-state job then records the authoritative failed
or canceled orchestration receipt, graph/run terminal events and regenerated
metrics, even when success-dependent finalizers never ran. This applies only to
new run manifests declaring `split-failure-finalization/1`; historical runs are
not backfilled. Sensor replay preserves existing error files and receipts. These
files establish local recording, not external notifier delivery.

### 3. `stepwise.py parity --tag TAG --job JOB`

Each step runs alone in this checkout, never at the same time as another, because both runs share
one run id, one Docker daemon and one host. Running them in parallel would also let resource
contention cause timeouts that look like differences.

1. **Restore** the seed taken after the previous job (`--replace`). For the first job, restore the
   empty initial seed (section 4).
2. **Dagster run:** launch the job with the existing `launch_next`, then `check` and normalize it.
   Save the normalized output to `runs/metadata/stepwise/parity/<run>/<job>/dagster.json` and
   snapshot the post-run tree as a candidate seed.
3. **Restore** the same previous seed again.
4. **Local run:** `appsec-review run JOB --run-id <run> --target <host target> --upstream-from-run`,
   followed by the same write audit and normalization, saved to `local.json`.
5. **Preflight identity.** The two handoffs must agree on `implementation_identity`,
   `resolved_config_sha256`, `validation_identity`, `schema_identity`, `input_identity` and
   `upstream_handoff_sha256`. A disagreement means the comparison is invalid: for example, the
   code-location image was built from another commit. It is reported as such, never as a parity
   difference.
6. **Compare** with `diff_job_outputs(dagster, local)`.
   - No failing differences: print `PARITY OK`.
   - Otherwise: print every failing difference grouped by class, write the report, and exit 3.
     The walk stops for a decision.
7. **Accept.** After a person reviews the job, restore the Dagster candidate seed and run the
   existing `accept`. The Dagster output becomes the baseline and the starting seed for the next
   job.

The report records:
- both exit statuses and both handoff identities;
- finding, gap and unit counts for each side;
- tool identities;
- every difference, with its class.

### 4. Initial seed

The first job allocates the application run. `parity` handles it this way:

1. `init` runs the first job in Dagster, which allocates run `X`.
2. Before that job writes anything, an empty `after-none` seed of `X` is snapshotted: the bound
   configuration and nothing else.
3. The local side restores that seed and runs the first job with `--run-id X`.

### 5. Answer key report

After each accepted job, the tool lists the `expectations.toml` defects whose producers ran in that
job as found, missed or spurious. It is informative and never gates parity: the docs' Decision 2
already says a missed defect is a corpus failure, not a parity failure.

### 6. Model record and replay (decided 2026-10-18)

Model output is not deterministic, so the local run replays the model responses the Dagster run
recorded. A parity difference in a model-backed job then always means the drivers differ, never
that the model answered differently. Model variance is out of scope for parity.

- **Where.** Every job reaches a model only through `appsec_review.inference.infer`, which the job
  registry hands to jobs. Record and replay wrap that callable in the registry; the OWASP
  workbench also applies the same wrapper at its model boundary. Job adapters use the
  [shared bounded execution mechanics](../architecture/bounded-worker-execution.md).
- **Switch.** The mode comes from the process environment
  (`APPSEC_REVIEW_MODEL_RECORDING=record|replay`), never from `appsec-review.toml`. A
  configuration change would change `resolved_config_sha256`, so the two sides would no longer be
  the same run. The other two modes, `reuse` and `renew`, are for
  [restarted jobs](../operations/recovery-repair.md#reusing-paid-answers-after-a-restart). They store no
  requests, so a parity walk needs `record`.
- **Key.** A recording is keyed by the SHA-256 of the canonical request after the same masks the
  normalizer applies (repository, target and run roots). The `/opt/app` and host spellings of one
  request therefore produce one key.
- **Recording.** The Dagster side writes each request, key and `ModelResult` to
  `runs/<run>/data/inference-recordings/<job>/<key>.<sequence>.json`. Repeated requests get their
  sequence numbers before dispatch, not when concurrent calls finish. Copy the root's
  `recording-root.json` with its job directories when moving a recording set. Before the second restore, `parity`
  copies the recordings to `runs/metadata/stepwise/parity/<run>/<job>/recordings/`, and the local
  side replays from that copy.
- **Fail closed.** A replay miss means the local driver built a different request. It raises,
  the job fails, and the parity report names the unmatched key and the masked request, so the
  difference is visible rather than answered by a live model.
- **Errors and usage.** V2 and V3 use closed typed error envelopes, including real timeout and
  cancellation semantics; no exception class is dynamically imported or invented. Legacy v1
  successful responses remain supported, but v1 errors are rejected explicitly. Replay retains
  historical token reports with replay provenance and records no new billable tokens. Missing or
  invalid provider usage remains unknown, never zero actual usage.
- **Coverage.** This applies to `job_target_analysis_plan`, `job_project_build`,
  `job_dependency_intelligence`, `job_post_build_security_assessment`,
  `job_review_prioritization`, `job_review_data_indexing` and `job_inference_security_review`, the
  jobs that reference the inference layer.

## Risks and open questions

1. **Recording writes are new run-owned files.** They stay out of the job's handoff artifacts, so
   they don't change normalized output. The write audit has to accept the
   `inference-recordings` root when recording is on.
2. **Host and container toolchains.** Jobs that do host-side work (git, tree-sitter, sqlite) run
   in the host venv locally (Python 3.12.3) and in the code-location image under Dagster. A version
   difference shows up as a parity difference. The report records tool identities so it can be
   recognized.
3. **Unit scheduling.** Dagster runs units in parallel pools, while the local run is sequential.
   Output that depends on completion order is a determinism bug in the producer, to be fixed
   there, not masked.
4. **The shared Dagster stack.** Reviewing `cpp-multivuln` needs
   `APPSEC_REVIEW_TARGET=/opt/app/targets/cpp-multivuln` in `deploy/dagster/.env` and a recreated
   stack. Any other session using the stack on this host has to be told first.
5. **The Docker daemon is not running** on this host as of 2026-10-18. Nothing in the walk can run
   until it is.

## Implementation chunks

1. One shared definition of a job's target and upstream inputs, plus `run --target` and
   `--upstream-from-run`. Tests: the CLI resolves the same upstream digests and the same
   target-consuming set as the Dagster op.
2. `stepwise.py parity` with its report and preflight. Tests run against a fake runner and a fake
   Dagster client: identical outputs pass; a finding difference, a gap difference and an identity
   mismatch fail with the right class.
3. The `after-none` initial seed.
4. Model record and replay at the registry's `infer`. Tests: a recorded request replays
   identically; a request differing only in masked roots hits the same key; a miss raises.
5. Retag the target to `cpp-multivuln-v1`, move the answer key, and update
   `acceptance-and-regression-testing.md`.
6. The walk itself, job by job on `cpp-multivuln-v1`, stopping at each difference.
