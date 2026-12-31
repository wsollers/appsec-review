---
title: "Operational status, cost provenance, quality trends and retention"
kind: "operations"
subsystem: "testing and operations"
status: "current"
jobs: []
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Operational status, cost provenance, quality trends and retention

These are derived operator facilities, not a replacement scheduler, recovery controller,
evidence authority or billing service. No model, service, collector or deployment is started
implicitly. Existing `status`/`watch` commands remain available.

## Bounded status and event following

From an installed checkout, with its own Python environment:

```sh
.venv/bin/python -m appsec_review.observability.operator runs/<run-id>
.venv/bin/python -m appsec_review.observability.operator runs/<run-id> \
  --watch --pages 4 --checkpoint test/tmp/operator-checkpoint.json
.venv/bin/python deploy/dagster/bin/run_report.py --max-runs 100
```

The first two commands are offline. `--dispatches FILE` supplies a recorded array of Dagster
run results; only `run_report.py` explicitly queries its configured Dagster URL. Its existing
`operator-performance-report/1` keys remain, with a versioned `operator-join/1` extension.
The legacy `stale` array now means progress is unconfirmed, **not that a process is dead**;
an old `STARTED` dispatch remains running. Unknown/missing process evidence never proves death.

`OperatorFollower` joins run lifecycle, job attempts (including retries), dispatches, progress,
declared/reused gaps, failure categories, receipt hashes and resource cleanup ownership.
Operational success is separate from coverage. Even `no_declared_gaps` is not a claim of
complete analysis. A conflicting application/orchestrator lifecycle is named explicitly.
The status view never authorizes reuse: runtime receipt validation is still required.
`operational_dispatch_id` identifies the observed execution epoch. A child dispatch's graph
snapshot starts a new epoch even when there is no second `RUN_STARTED`; a late parent terminal
does not determine the child's status. `analysis_completeness` and the event gap list describe
the application log across dispatches, not a particular attempt's coverage or a quality verdict.

Read `dispatches[].status` for native execution, and `dispatches[].evidence` for the separate
application completion, producer coverage and independent verdicts. In `run_report.py` this is
under `operator.runs[]`; the native completed/running lists keep their original meaning. Example
offline replay with an explicitly supplied verifier manifest:

```sh
.venv/bin/python -m appsec_review.observability.operator runs/<run-id> \
  --dispatches recorded-dispatches.json --verifier-manifest /path/to/manifest.json
```

- Each completed job instance publishes `runs/<run-id>/jobs/<job_id>/<instance>/current/status.json`
  (`appsec-review/instance-status/1`), `current/gaps.jsonl`, and immutable `current/out/<artifact_name>/`
  outputs alongside `runs/<run-id>/run.json` (`appsec-review/run-metadata/1`). The operator status
  view and read-only reporting scripts (`scripts/smoke-score.py`, `scripts/cell-outcomes.py`, and
  `scripts/live-run-report.py`) read `run.json` and `jobs/<job_id>/<instance>/current/{status.json,gaps.jsonl,out/<artifact_name>/}`
  (plus `attempt_NNNN/` ledgers and cell receipts where applicable) without mutating the run.
- The committed attempt's Dagster owner distinguishes `executed` from `retained_or_reused`;
  missing ownership stays `unknown`. Parent `execute` decisions can travel with retained
  upstream `current` instances. A topological `--restart-from-job` restart can therefore finish green
  while a retained upstream instance still records `COMPLETED_WITH_GAPS` in `current/gaps.jsonl`.
  Retention neither proves a fresh observation nor proves that the child read every optional output.
- Only a supplied `verifier-manifest/1` for the **same application and dispatch** contributes
  verdicts. Verdict counts include only matched `(job_id, attempt_id)` records, never the manifest's
  aggregate counts. No matches means `null`, not zero or `PASS`; a partial audit is not a run
  verdict. Audit directories are never searched, `report_path` is not opened, and older summaries are
  not promoted to manifests. Both commands accept `--verifier-manifest`. Each dispatch is bounded to
  200 job rows, and unlinked or superseded `attempt_NNNN/` directories are never substituted for an
  active `current` symlink.

Legacy `JOB_REUSED`/`TASK_REUSED` records that omit completion metadata produce an explicit
`reuse_completion_unavailable` gap; a successful outer dispatch does not turn that unknown
into complete analysis. Flat legacy handoff hashes remain visible as unverified references.
At most 16 execution receipts of at most 1 MiB each are verified per snapshot through the
existing run-artifact verifier. Unsupported receipts are named gaps, not inferred successes.

`PipelineLog.follow()` accepts a serializable byte/sequence cursor and returns at most the
configured record/byte page. Complete corrupt records fail; a torn final line does not advance
the cursor. Inode changes, truncation and changed accepted-boundary bytes explicitly reset it.
This is an append-stream cursor, not a forensic proof that every historical byte is immutable.
Checkpoint the derived state **with** the cursor; a cursor alone is not an aggregate.
Checkpoints retain alert deduplication across restarts. They are derived local state, not evidence.
Both checkpoint writing and reading enforce the same 32 MiB byte limit; an oversized update
fails without replacing the prior checkpoint.

Only replaceable span progress samples are coalesced. Counts remain cumulative. All other
records are retained until the explicit capacity bound (default 10,000); reaching it stops
consumption without advancing the cursor or silently discarding lifecycle records. A backlog,
torn tail or capacity stop makes completion unknown. Increase `--pages`/`--capacity` deliberately
or use the existing completed-run report; this is not unlimited event compaction.

Progress/cleanup alerts are local output records, deduplicated by run generation and ownership.
They do not send external notifications. `snapshot()` exposes `stale_seconds`,
`alert_after_seconds` and `max_alerts`; the watch interval does not change lifecycle durability.
Late span progress cannot revoke a resource-release record; an admission timeout means the
resource was not acquired, not that cleanup is overdue.
Central events at `ERROR`/`CRITICAL`, event names ending in `FAILED`, and `STOP` retain
synchronous fsync. Other records are written through under the same lock immediately and
fsynced at interpreter exit by `sync_all`; they are not buffered out of other readers' view.
Threads of one process that write at the same time share one lock, one write and at most one fsync;
each returns only when its own record has reached the state above.
A machine crash may lose records since the last sync. Oversized critical records fail
explicitly; oversized progress retains its span/sequence plus an explicit truncation marker.
Existing operation spans measure `telemetry.lock_wait`, `telemetry.fsync` and
`telemetry.aggregate`; outside an active span those measurements are unavailable, not zero.
In a shared append the thread that writes counts `telemetry.lock_wait` until it has the file lock, and it
alone counts the `telemetry.fsync`; the other threads count `telemetry.lock_wait` until their record is written.

## Execution and cost accounting

Execution summaries distinguish timeout (including historical `TimeoutExpired` errors),
OOM **only when reported**, nonzero exit, cancellation, reuse and unknown. Hash-bound diagnostics
never include stderr, stdout, prompts, source, exception messages, mounts or command lines.
The receipt adapter accepts `container-execution/1` and `tree-sitter-invocation/1`.
When old events omit a duplicated terminal-status field, explicit terminal event names retain
their timeout/cancellation/failure category in both the operator view and OTLP adapter.

`run-metrics/7` retains its existing fields and adds `cost-provenance/1`. Legacy `model_tokens`
is a compatibility field; use the extension's nullable usage and completeness status when
unknown usage matters. Dispatch correlation accepts both `model_invocation_id` and historical
`invocation_id`. Conflicting terminal records remain accounting gaps even when the legacy
aggregation de-duplicates them.

The extension distinguishes:

- `provider_reported`: an event records `provider_charge` with `source: provider_reported`,
  a finite nonnegative `amount` and three-letter `currency`. This is reported provider data,
  not an independently verified invoice. Existing scalar `cost` without provenance stays unknown.
- `api_estimate`: explicit `--prices FILE` opts into a versioned table. No built-in prices,
  price lookup, billing API or dependency is introduced.
- `subscription`: usage may be known, but no per-call dollars are invented.
- `unknown`: missing, invalid, incomplete or conflicting usage/charge records stay unknown.
- `reused`: replay/cache/reuse creates no new dispatch charge; historical token usage is not
  charged again. Provider cache-token discounts on an actual dispatch are a separate concept.

Example **synthetic** price table (not a current provider price):

```json
{
  "schema": "appsec-review/api-prices/1",
  "version": "synthetic-example-1",
  "rates": {
    "provider/model": {
      "currency": "USD",
      "cache_semantics": "included_in_input",
      "input_per_million": "1",
      "output_per_million": "2",
      "cache_per_million": "0.5"
    }
  }
}
```

Prices require all three token counters and explicit cache semantics. Reported and estimated
amounts are never combined, nor are currencies. Per-job totals are partitions of the per-run
calls. Optional finding links allocate one dispatch over distinct findings using an explicit
equal-share rational fraction; this is analytical allocation, not a second billing total.
Retries with distinct invocation IDs remain distinct work; duplicate completions do not.

## Revision-bound quality observations

`quality.evaluation_trend` calls the existing `review.evaluation.score`; it does not invent a
new per-case evaluator or change guidance. `quality.acceptance_trend` adapts the existing
CASTLE scoring report for one producer. Artifacts bind source-report hash, corpus, configuration,
prompt bundle set, model identity and implementation commit. Missing identities stay `null`.
Supply implementation/model identities from the actual run/fixture provenance; they are
operator-supplied annotations where the original evaluator did not retain them.

```sh
.venv/bin/python -m appsec_review.observability.quality \
  --report <recorded-report.json> --cases <recorded-cases.json> --variant full \
  --implementation-sha <40-hex-tested-commit> --model-sha256 <64-hex-model-config-hash> \
  --output <quality-artifact-directory>
```

Artifacts are content-addressed and immutable; an identical publication reports `duplicate`.
Comparison requires the same known corpus, role, variant, case count and source scoring schema.
Those mismatches or mixed per-case configuration make it `incomparable`. Implementation,
configuration, prompt and model identities are the comparison variables: known changes are
reported in `changed` rather than refusing the comparison. Missing identities are named in
`unknown` and cannot support attribution. Missing results and empty denominators are explicit.
Evaluation precision is **case-resolution precision**, not production finding precision.
Single-turn evaluation has no retrieval-failure measurement; it stays unavailable rather than
zero. Acceptance results do not supply abstention, token or retrieval metrics.

`quality.competence_trend` also consumes the now-published `prompt-competence/1` report without
running a model or changing its per-case evaluator. The CLI selects this adapter from the
report schema. It binds the recorded model/configuration, distinguishes scripted from live
observations and preserves query/denial counters. Denials are not silently classified as
retrieval failures; a distinct failure count remains unavailable in the current upstream
record. Budget token estimates are never substituted for missing reported usage. Mixed
per-case configuration identities make observations incomparable.

`tests/fixtures/operations-quality.json` is a pinned **synthetic assessed-row** fixture, not a
live model result. Its zero-regression thresholds cover precision, recall, justified abstention
and unsupported conclusions. The existing opt-in live path remains separate:

```sh
# MANUAL ONLY: configured model credentials, budgets, guidance and a new run-owned output required.
.venv/bin/python -m appsec_review.review.evaluation --root . \
  --cases tests/fixtures/review_guidance/cases.json --role independent_verifier \
  --variant paired --live --output runs/<new-evaluation-run>
```

This package does not run that command. Live results must be source-verified; passing fixture
thresholds is not evidence of production quality.

## Conservative retention boundary

Deletion is supported only for explicitly **sealed offline stores** under exclusive POSIX
ownership, not active `runs/`, normal legacy run roots or build workspaces. Ordinary runtime
stores return a named hold. There is no automatic enrollment, sealing or migration. This narrow
boundary is intentional: existing live writers do not all share a durable-artifact deletion lock, so
general live-run deletion cannot currently be proved safe.

Whole finished runs are cleared by a different command, which works only while nothing runs on the machine and
only after a checked copy is in the archive: [run archive and disk upkeep](run-archive-and-disk-upkeep.md).

A `retention-catalog.json` with schema `appsec-review/retention-catalog/1` asserts
`custody: sealed_offline`, an operator owner, a complete `runs` map and a complete `objects` list.
Each run declares `state` (`terminal`, `active`, `held`), `leases` and `repair_hold`. Each object
declares normalized `path`, `run_id`, content `sha256`, `role`, Boolean `retain` and complete
cross-run `references`. Missing ownership/reference information holds the entire store.
The operator must have removed the store from all runtime writers before making this assertion.
All cooperating offline claims and catalog changes must take the same `.retention.lock`.

Accepted status records, immutable `jobs/` instance directories, audit roots, `run.json`
(`appsec-review/run-metadata/1`), configuration, logs, build workspaces, active/leased/held runs
and their transitive dependencies are retained when the catalog gives them a role other than
`artifact` or sets `retain`. Within a run, `data/jobs`, `data/build`,
`data/logs`, `data/configuration`, `data/guidance` and `data/orchestration` paths are protected
even if mislabelled. The run's top-level `jobs/` directory, where current job outputs are, isn't on that
list: mark its files with `retain` or another role, or an unreferenced one can be removed.
Reachability handles cycles and shared/cross-run objects once.
No dependency is deleted because it is old. Only unreferenced catalogued artifact **files**
can be removed; directories are untouched.

Planning bounds: 1,000 roots, 10,000 objects, 20,000 directory entries, 16 MiB per object and
64 MiB total object verification. Unknown files/roots, symlinks, hardlinks, nonregular files,
permissive ownership, changed content and unsupported schemas cause holds.

```sh
# MANUAL ONLY: choose a disposable, privately owned, already sealed offline fixture.
.venv/bin/python -m appsec_review.observability.retention <sealed-store>
```

Save the returned inner `plan` object outside the store. A later explicit apply uses that exact
plan, rechecks ownership/content/claims under the OS-backed lock and journals each unlink:

```sh
.venv/bin/python -m appsec_review.observability.retention <sealed-store> \
  --plan <saved-inner-plan.json> --apply
```

Interrupted deletion resumes only with its original plan/journal. The same plan is idempotent;
a changed catalog or concurrent claim refuses deletion. Existing production runs were neither
deleted nor migrated during development.
The write-ahead journal's parent directory is fsynced before an unlink, and deletion and
completion are directory-synced as well; a failed journal directory sync aborts before deletion.

## Optional OTLP adapter

`BoundedOTLP(exporter, enabled=False)` is an injected OTLP/HTTP JSON adapter, with no network
transport or collector provisioned. It exports only allowlisted categories and hashed
identifiers. A full queue returns `backpressure_retry_same_event`; the caller must not advance
its input cursor. Export failure retains the queue and returns an error class without exception
text. Delivery is at-least-once; receivers can deduplicate the hashed event identity.
This adapter runs independently of review execution and never becomes evidence authority.

## Deployment boundary

The changed observability modules are application Python code. The Dagster image is tooling only
and the checkout is mounted read-only (see
[Deployment image and source mount](../architecture/deployment-image-and-source-mount.md)), so a
running stack picks these modules up through `lifecycle.py reload`, which re-signs the mounted
sources and recreates the image services; no image rebuild is involved. No reload was run as part
of this package. Unrelated tooling images need no rebuild.

## Manual integration and acceptance commands (NOT RUN for this package)

Use this checkout's own Linux environment, installed with `.[test]`. Integration requires an
already running **isolated** Dagster instance and OTLP/HTTP logs collector. Never use customer
or production endpoints. The tests do not start services:

```sh
APPSEC_OPERATIONS_ISOLATED_SERVICES=1 \
APPSEC_OPERATIONS_DAGSTER_URL=http://127.0.0.1:<isolated-port>/graphql \
APPSEC_OPERATIONS_OTLP_URL=http://127.0.0.1:<isolated-port>/v1/logs \
.venv/bin/python -m pytest -q tests/integration/test_operations_package.py \
  --basetemp=test/tmp/operations-integration

.venv/bin/python -m pytest -q tests/acceptance/test_operations_package.py \
  --basetemp=test/tmp/operations-acceptance
```

The separate suites combine real writers/readers, an interrupted writer subprocess holding
the log lock followed by a new writer process, pinned recorded
quality observations and disposable multi-run retention with shared evidence and holds.
Default collection excludes `tests/integration` and `tests/acceptance`; these explicit commands
are manual opt-ins. Unit results do not establish either suite has passed.
