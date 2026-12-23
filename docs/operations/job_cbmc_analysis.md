---
title: "CBMC bounded analysis"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_cbmc_analysis"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# CBMC bounded analysis

## Purpose

`job_cbmc_analysis` adds bounded function-entry analysis to eligible, accepted C/C++ scanner
leads before review indexing. It is **disabled by default** (`settings.enabled = false`:
CBMC `goto-cc` supports C and C++98 only and checks unconstrained function-entry harnesses),
uses no model, and never executes a target binary. See the
[design and artifact contract](../architecture/cbmc-bounded-analysis.md).

For C++11 and later, use [`job_esbmc_analysis`](job_esbmc_analysis.md). It takes the same inputs, is
on by default and has its own switch. The two jobs don't affect each other.

## Provisioning and configuration

Provision [`tool-cbmc`](../../containers/tools/cbmc/README.md) on the review host, update its
host-local image binding and sign/verify it with the existing operator policy. The job
requires the catalog tag and immutable configured image ID to agree. Do not copy another
host's image ID, provision new keys implicitly, or rebuild the image for application-code edits.
Host-pins application checks configured settings tags even for disabled jobs, so merely setting
CBMC `enabled = false` does not bypass a missing binding. Provisioning, exact pin verification,
signature policy and native acceptance are per-host prerequisites; WSL readiness is not HAL
readiness. [T-5263](../TODO.md) retains the rollout and real-engine acceptance boundary.

The central `[jobs.job_cbmc_analysis.settings]` table selects AAA-scale defaults ([T-5275](../TODO.md)):

| Bound | Default |
| --- | --- |
| Native scopes / seeds per scope | 512 / 512 |
| Total translation units / function entries | 512 / 1,024 |
| Maximum proof runs | 4,096 |
| Command timeout / analysis launch deadline | 45 s / 300 s |
| Increasing unwind limits | 8, 32 |
| Native stdout/stderr / GOTO file | 4 MiB / 64 MiB |
| Source staging | 200,000 files / 128 MiB per scope |
| GOTO instructions / properties | 100,000 / 2,000 |
| Indexed property summaries / trace steps / value characters | 16 / 24 / 200 |

The existing executor retains its no-network, read-only, non-root, 1 GiB memory, two-CPU,
256-PID boundary. Each tool command is wrapped with the image's `timeout`, reserving three
seconds within its outer deadline for termination/cleanup. Its expected deadline exit is
an inconclusive tool result, not a verification pass. Resource admission remains governed by
the central queue; the analysis launch deadline does not bound earlier input verification
or later index publication. Guardian cancellation, OOM/fatal execution policy stops and input
integrity failures propagate; the job does not catch or bypass `ReviewStopped`.

### Enabling and disabling CBMC

CBMC is disabled by default (`[jobs.job_cbmc_analysis.settings] enabled = false`). Enable or
disable it for a fresh run across four surfaces (in precedence order):

1. **Launch flag (`--cbmc` / `--no-cbmc`, `-Cbmc` / `-NoCbmc`):**
   - Direct CLI: `appsec-review start --cbmc|--no-cbmc`, `appsec-review quick-review --cbmc|--no-cbmc`,
     and `appsec-review run --cbmc|--no-cbmc`.
   - Dagster `review-start`: `scripts/review-start.sh --cbmc|--no-cbmc`
     (`.\scripts\review-start.ps1 -Wsl -Cbmc|-NoCbmc`), setting the `appsec/cbmc` launch tag.
     Because Dagster compiles `wave1_review` at code-location startup, `review-start --cbmc`
     requires a stack started with CBMC enabled (`scripts/stack-restart.sh --cbmc` or
     `.\scripts\stack-restart.ps1 -Wsl -Cbmc`) and refuses otherwise; `--no-cbmc` on a
     CBMC-enabled stack short-circuits `load`, `analyze`, and `acceptance` per run with
     `SKIPPED_POLICY` and zero container launches.
2. **Environment variable (`APPSEC_REVIEW_CBMC=true|false`):**
   - Direct CLI or `deploy/dagster/.env` / `scripts/stack-{start,restart,rebuild}.sh --cbmc|--no-cbmc`
     (`-Cbmc` / `-NoCbmc` in PowerShell), carried across `code-location`, `webserver`, and `daemon`.
3. **Runtime profile TOML (`profiles/<name>.toml`):**
   - `[jobs.job_cbmc_analysis.settings]` with `enabled = true` or `enabled = false`.
4. **Base recipe (`appsec-review.toml`):**
   - `[jobs.job_cbmc_analysis.settings] enabled = false` (shipped default).

Combining `--no-build` (or a no-build profile) with `--cbmc` is rejected because CBMC requires
captured `compile_commands.json` scopes. Frozen runs record `selection.cbmc` in
`data/configuration/manifest.json` when overridden, preserve it across `resume` / `plan-resume` /
`plan-repair` / parent re-execution, and refuse conflicting overrides.
Disabling a producer or selecting no eligible seeds never establishes safety.

## Process

### `load`

1. Resolve `cpp_case_material` (`kind="dir"`), `cpp_plan_and_summary`, and eligible scanner
   `sqlite` `Artifact`s declared in `Job.consumes` (`ctx.inputs(...)`, `ctx.dir_inputs(...)`,
   `ctx.sqlite_inputs(...)`) from `jobs/<upstream>/*/current/out/<artifact>/`. Verify snapshot,
   source/compile identities and source-mapped seed locations. Only declared finding-observation
   `Artifact`s are consumed for seeds (`clang_static_observations` is consumed, whereas
   `clang_static_scope_coverage` is not).
2. Select deterministic bounded scope/translation-unit/function work across up to `max_scopes`
   (`512`), `max_translation_units` (`512`), `max_functions` (`1,024`), and `max_proof_runs`
   (`4,096`). Keep missing inputs, unsupported selections and budget omissions explicit; no
   whole-program fallback is inferred.
3. Write `plan.json` under `out/cbmc_plan/` with its verified nested references and stream
   canonical job-level `appsec-review/producer-gap/1` records to `gaps.jsonl`.

### `analyze`

1. Reverify the retained plan. Stage only accepted source bytes; reject unsupported semantic
   compiler arguments instead of silently dropping them.
2. Compile the original translation unit to GOTO and resolve source-located function entries
   from bounded discovery output. Reuse verified GOTO read-only within the attempt.
3. Run increasing configured unwind bounds through the pinned executor. Classify consistent
   native results, retain each launched round's output/receipt pair and name unlaunched bounds.
4. Write `analysis.json`, source/GOTO/native artifacts and receipts under `out/cbmc_raw/`,
   retaining counts and preserved selection/execution gaps. A later failed round cannot borrow
   the earlier output's receipt identity.

### `acceptance`

1. Reopen the plan/analysis and verify every nested artifact under `out/cbmc_raw/`, including
   failed-discovery diagnostics.
2. Publish indirect `review_signal` SQLite shards under `out/cbmc_results/` and coverage SQLite
   shards under `out/cbmc_coverage/` with source/seed identities, bounded property/trace previews
   and explicit omissions.
3. Write `summary.json` under `out/cbmc_summary/`, validate it against the exact image, counts and
   analysis gaps, write `<16 KB` `status.json` (`appsec-review/instance-status/1`), seal
   `jobs/job_cbmc_analysis/default/attempt_<NNNN>/` read-only (`chmod a-w`), and atomically flip
   `current -> attempt_<NNNN>`. These immutable outputs are review context, not a final finding
   decision.

## Read the result

The load step writes `plan.json` under `out/cbmc_plan/`, including exact selected source/compile
identities and selection omissions. The analysis step retains its source-only input copies, GOTO
binaries, function tables, native solver JSON and container receipts under `out/cbmc_raw/`. Only
files bound by the accepted source mapping reach the container: unlisted workspace files and
symlink ancestors cannot supply headers.

Load, analysis and acceptance expose nested raw artifact references inside the sealed attempt
directory. Acceptance and resume verification reverify staged source, GOTO,
compilation/discovery/solver stdout and stderr, and their execution receipts. Deleted or changed
raw bytes refuse reuse even when `summary.json` is unchanged.

The acceptance step publishes `cbmc_results` and `cbmc_coverage` SQLite shards plus
`out/cbmc_summary/summary.json`. Results use the existing **`review_signal`** entity kind, which is
indirect for every security predicate. They do not become duplicate scanner leads. Source-mapped
property and trace previews remain bounded; omitted preview data is counted and the complete
bounded native artifact is retained.

Inspect the judgment, function-entry assumptions, source hashes, unwind limits, property
statuses, model warnings and coverage together:

- `counterexample_candidate`: a source-mapped safety-property failure with a retained trace,
  conditional on this entry model; not exploitability or caller-reachability proof.
- `bounded_pass`: nonempty consistent successful properties, with unwinding assertions and no
  model warning; not an automatic false-positive dismissal.
- `inconclusive`: no accepted positive/negative conclusion; examine the named gap and receipt.
- `not_attempted`: a selection, staging, function or time budget prevented analysis.

Also inspect each `rounds` entry: `validated`, `failed` or `not_attempted`, its gaps and its
output/receipt pair. `unwind_limits_attempted` includes executed failed retries, not unlaunched
bounds. After a failed retry the result is inconclusive with zero candidates; retained parsed
`native_output` and `native_execution` still identify the last validated round. The failed
retry's separate artifacts and earlier unwinding gap are not discarded.

No eligible native work produces `NOT_APPLICABLE`; missing applicable build/scanner evidence
or omitted supported work streams canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`.
Review packages join results by the originating observation IDs **and exact source hash/line
range**, include their bounded previews and preserve missing/partial coverage. Existing review
adjudication, dossiers and publication gates remain authoritative.

## Dataflow

```mermaid
flowchart LR
  inputs["jobs/<upstream>/*/current/out/: C/C++ case material + scanner seeds"] --> job["job_cbmc_analysis"]
  job --> plan["load -> out/cbmc_plan/"]
  plan --> analysis["analyze: source to GOTO to conditional unwind rounds"]
  analysis --> raw["out/cbmc_raw/: staged source, GOTO, stdout/stderr + receipts"]
  analysis --> acceptance["acceptance -> out/cbmc_summary/"]
  raw --> acceptance
  acceptance --> index["out/cbmc_results/ + out/cbmc_coverage/ (sqlite)"]
  index --> current["chmod a-w + atomic current -> attempt_<NNNN>"]
  current --> packages["Review-data indexing and exact-seed package context"]
```

## Gaps

Missing applicable inputs, unsupported compilation/mapping, absent function bodies, warnings,
partial unwinding and exhausted budgets remain explicit coverage limitations streamed to
`gaps.jsonl` (`appsec-review/producer-gap/1`). No eligible work is not the same as a failed
applicable scope; payload judgments never widen `ProducerStatus`. Integrity and publication-owner
failures refuse publication/reuse rather than yielding a gap-bearing successful evidence record.

## Acceptance

These are the charter checks for a separately authorized walk, not a claim they ran here:

1. **A. Inputs:** Compare consumed upstream `current` attempt bindings, selected source/compile
   mappings, seed identities, frozen budgets and the host's actual tooling pin with `out/cbmc_plan/`.
2. **B. Independent comparison:** Compare a bounded, version-attributed native sample with its
   raw properties, source locations, unwind status and matching execution receipt. Handwritten
   JSON fixtures cannot settle real warning/missing-body or function-table behavior.
3. **C. Gaps:** Reconcile plan omissions, round outcomes, raw-retention failures, indexed coverage
   and streamed `gaps.jsonl` records against the walk's confirmed expected causes; absence is not safety.
4. **D. Baseline:** Record the exact source, target, configuration, image and accepted artifacts
   before any later comparison. Preserve old evidence and do not infer another host's readiness.

## Resume and invalidation

`ResumePlanner` reuses `jobs/job_cbmc_analysis/default/current` when its `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256`,
`input_identity`, and upstream `current` attempt bindings match. Topological `--restart-from-job`
unlinks `current` on `job_cbmc_analysis` and all transitive descendants while keeping valid
upstream `*/current` symlinks and historical `attempt_<NNNN>` directories intact; a rerun executes
all selected harnesses in a fresh `attempt_<NNNN>/` directory, seals `out/` read-only (`chmod a-w`),
and atomically flips `current -> attempt_<NNNN>`. Missing or changed source copies, GOTO,
discovery/solver output or receipts invalidate reuse even when summary bytes remain unchanged.
[T-5263](../TODO.md) tracks native rollout/acceptance. See
[job-local operational tuning](job-tuning.md) and [job_cbmc_analysis](job_cbmc_analysis.md#tuning-and-whole-job-recovery-job_cbmc_analysis).
## Manual validation boundary

Focused units fake only external container/upstream service boundaries and exercise parsing,
selection, source custody, publication, consumer joins, budgets and evidence classification.
They are not a real-engine or Dagster acceptance claim. A separately authorized trial should
cover a real accepted safe/failing native pair, sufficient/insufficient unwinding, an external
body gap, unsupported C++, deadline exhaustion and end-to-end finding-package visibility.
Do not run a target merely because this job or image is now registered.
Handwritten native JSON fixtures do not qualify an actual CBMC release's warning, missing-body,
function-discovery or trace shapes; those remain named real-engine acceptance gaps.

<!-- generated:begin job=job_cbmc_analysis -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

cbmc_analysis

Job: `job_cbmc_analysis`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cbmc_analysis/job.py#L1198) |
| `analyze` | `analyze.bounded_checks` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cbmc_analysis/job.py#L1177) |
| `load` | `load.accepted_inputs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cbmc_analysis/job.py#L1162) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | current_out | optional | gap |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/3` | current_out | required | reject |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `cbmc_coverage` | `acceptance` | `appsec-review/retrieval-index/2` | indexed | `observations` | `coverage` |
| `cbmc_plan` | `load` | `appsec-review/cbmc-plan/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `cbmc_raw` | `analyze` | `application/octet-stream` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `cbmc_results` | `acceptance` | `appsec-review/retrieval-index/2` | indexed | `observations` | `find`, `search` |
| `cbmc_summary` | `acceptance` | `appsec-review/cbmc-summary/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_cbmc_analysis/test_cbmc_analysis.py`<br>`tests/unit/job_cbmc_analysis/test_cbmc_enable_switch.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_codeql_analysis`, `job_clang_static_analysis`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_cbmc_analysis"]
  producer0["job_target_catalog"]
  input0["source_files"]
  input_schema0["appsec-review/retrieval-index/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_cpp_compiled_analysis"]
  input1["cpp_plan_and_summary"]
  input_schema1["appsec-review/cpp-compiled-analysis/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_cpp_compiled_analysis"]
  input2["cpp_case_material"]
  input_schema2["application/octet-stream"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_evidence_collection"]
  input3["static_tool_observations"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_codeql_analysis"]
  input4["codeql_observations"]
  input_schema4["appsec-review/codeql-sarif-normalizer/3"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_clang_static_analysis"]
  input5["clang_static_observations"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  output0["cbmc_coverage"]
  output_schema0["appsec-review/retrieval-index/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["cbmc_plan"]
  output_schema1["appsec-review/cbmc-plan/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["cbmc_raw"]
  output_schema2["application/octet-stream"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["cbmc_results"]
  output_schema3["appsec-review/retrieval-index/2"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["cbmc_summary"]
  output_schema4["appsec-review/cbmc-summary/1"]
  job --> output4
  output4 -. schema .-> output_schema4
```

<!-- generated:end -->


## Tuning and whole-job recovery: `job_cbmc_analysis`

Defaults below are the checked-in AAA-scale base recipe (`appsec-review.toml`); the admitted
profile/overlay may override them within `CbmcSettings` bounds ([T-5275](../TODO.md)).
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.command_timeout_seconds` | `45` | coverage | 4..600 seconds; <=total_timeout_seconds |
| `settings.max_functions` | `1024` | coverage | 1..10000; cross-field checks apply |
| `settings.max_goto_bytes` | `67108864` | coverage | 1..536870912; cross-field checks apply |
| `settings.max_instructions` | `100000` | coverage | 1..10000000; cross-field checks apply |
| `settings.max_output_bytes` | `4194304` | coverage | 1..67108864; cross-field checks apply |
| `settings.max_proof_runs` | `4096` | coverage | 1..100000; cross-field checks apply |
| `settings.max_properties` | `2000` | coverage | 1..100000; cross-field checks apply |
| `settings.max_property_summaries` | `16` | coverage | 1..256; cross-field checks apply |
| `settings.max_scopes` | `512` | coverage | 1..10000; cross-field checks apply |
| `settings.max_seeds_per_scope` | `512` | coverage | 1..10000; cross-field checks apply |
| `settings.max_source_bytes` | `134217728` | coverage | 1..2147483648; cross-field checks apply |
| `settings.max_source_files` | `200000` | coverage | 1..1000000; cross-field checks apply |
| `settings.max_trace_steps` | `24` | coverage | 1..256; cross-field checks apply |
| `settings.max_trace_value_chars` | `200` | coverage | 1..2048; cross-field checks apply |
| `settings.max_translation_units` | `512` | coverage | 1..10000; cross-field checks apply |
| `settings.total_timeout_seconds` | `300` | coverage | 1..3600; cross-field checks apply |

† The [executing job/parser](../../src/appsec_review/config/cbmc.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve published `current` results with their original limits and gaps; expanded coverage requires an explicit topological `--restart-from-job` rerun that unlinks `current` on `job_cbmc_analysis` and transitive descendants while preserving historical `attempt_<NNNN>` directories. New/failed attempts execute every unit in a fresh `attempt_<NNNN>/` directory without salvaging earlier cells. Retained `current` attempts are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [runtime interchange](../architecture/runtime-interchange.md).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `settings.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.unwind_limits` | unwind_limits changes the bounded proof/model semantics and must remain material. |
| `steps.load.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.analyze.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.acceptance.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
