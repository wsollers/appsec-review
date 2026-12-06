---
title: "sanitizer_build"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_sanitizer_build"]
last reconciled: "992489093b6a0ee78fee4fcf085b62c7c75f017d"
---

# sanitizer_build

## Purpose

Can the accepted native build be replayed with sanitizer flags, and do its resulting bytes
actually reference the required sanitizer runtime? This job publishes a hash-bound instrumented
output catalog and explicit per-unit failures. It refuses to call injected flags proof of
instrumentation, to infer safety from absent symbols, or to run produced binaries as a security
test; runtime behavior remains unverified.

<!-- generated:begin job=job_sanitizer_build -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

sanitizer_build

Job: `job_sanitizer_build`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_sanitizer_build/job.py#L551) |
| `build` | `build.units` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_sanitizer_build/job.py#L535) |
| `load` | `load.accepted_native` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_sanitizer_build/job.py#L507) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `sanitizer_build_index` | `build` | `appsec-review/retrieval-index/2` | indexed | `build` | `find`, `search` |
| `sanitizer_build_summary` | `acceptance` | `appsec-review/sanitizer-build-handoff/1` | artifact_only | Not indexed | `query_dataset_inventory`, `query_sanitizer_readiness` |
| `sanitizer_build_workspaces` | `build` | `application/octet-stream` | protected | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_sanitizer_build/test_sanitizer_build_graph.py` |
| live | `tests/live/test_sanitizer_live.py` |
| unit | `tests/unit/job_sanitizer_build/test_readiness_publication.py`<br>`tests/unit/job_sanitizer_build/test_attempt_regressions.py`<br>`tests/unit/job_sanitizer_build/test_contract.py`<br>`tests/unit/job_sanitizer_build/test_handlers.py`<br>`tests/unit/job_sanitizer_build/test_settings_and_evidence.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_language_build`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_sanitizer_build"]
  producer0["job_language_build"]
  input0["topology_refinement_inputs"]
  input_schema0["appsec-review/build-topology-refinement/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_language_build"]
  input1["build_actions"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_language_build"]
  input2["jvm_build_actions"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_language_build"]
  input3["language_build_receipts"]
  input_schema3["appsec-review/language-build-handoff/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_language_build"]
  input4["build_workspaces"]
  input_schema4["application/octet-stream"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  output0["sanitizer_build_index"]
  output_schema0["appsec-review/retrieval-index/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["sanitizer_build_summary"]
  output_schema1["appsec-review/sanitizer-build-handoff/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["sanitizer_build_workspaces"]
  output_schema2["application/octet-stream"]
  job --> output2
  output2 -. schema .-> output_schema2
```

<!-- generated:end -->

## Process

Source: [handlers and replay checks](../../src/appsec_review/jobs/job_sanitizer_build/job.py),
[flag policy](../../src/appsec_review/jobs/job_sanitizer_build/settings.py), and
[runtime-reference evidence](../../src/appsec_review/jobs/job_sanitizer_build/evidence.py).
[Sanitizer operations](sanitizer-build.md) owns settings and output-layout details; input
resolution follows the [input contract](../architecture/job-input-contracts.md).

### `load`

1. Validate the configured steps/tasks and typed sanitizer settings.
2. Resolve `LANGUAGE_BUILD_RECEIPTS`, `BUILD_ACTIONS`, optional `JVM_BUILD_ACTIONS`,
   `LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS`, and optional `BUILD_WORKSPACES` (`kind="dir"`) clumps
   from `jobs/job_language_build/*/current/out/` via `Job.consumes`, and require the language-build
   source fingerprint to match the job's snapshot. Reject duplicate build-unit identities.
3. Sort all non-skipped native receipts by build-unit ID and plan every eligible native unit
   without `max_units` truncation (`omitted = []`). Record non-native or skipped units explicitly
   as `SKIPPED_NA`.
4. Bind the planned list to the exact language-build receipt digest. Do not equate planning
   with successful or replayable native work.

### `build`

1. Re-read `LANGUAGE_BUILD_RECEIPTS` and require the same digest. Rebuild all planned native
   receipts through the configured worker pool (`workers = 2`).
2. For each native unit, require `build_succeeded(receipt)` (typed `build_outcome=built`) and an
   enabled build system, not literal prior `terminal_status=SUCCEEDED`: a built receipt can still
   have provenance gaps. Resolve the complete configure/build replay set and hash-check protected
   argv documents, working directories, image IDs, and argv hashes. Missing/redacted/invalid
   commands are unreplayable; changed command identity raises `FrameworkIntegrityError`.
3. Detect command-line or recorded-environment flags that would mask or conflict with
   sanitizer injection. On conflict, report the reason without building. Otherwise prepend
   configured sanitizer flags to `CFLAGS`, `CXXFLAGS`, and `LDFLAGS` and apply the configured
   compatible build environment. Joined and split CMake `-D` definitions receive the same checks
   without changing the recorded upstream argv or its hash.
4. Allocate a fresh zero-copy `SANITIZER_BUILD_WORKSPACES` (`kind="dir"`) clump per build-unit
   instance under
   `jobs/job_sanitizer_build/<slug>/attempt_<NNNN>/out/sanitizer_build_workspaces/rebuild/`;
   never overwrite an existing directory. Copy source and declared dependency files, then reset
   only CMake/Meson configure state at the recipe's build directory, including in-source builds.
   Keep other source files even when their containing directory is named `build`. Record the
   protected replay plan and pre-build workspace snapshot (`limit=None`, no file-count cap). Do
   not reuse the ordinary `BUILD_WORKSPACES` clump as the instrumented workspace.
5. Resolve the build image and replay its commands with bounded time/output through
   `BuildContainerExecutor`. Retain command exits and streams; stop on the first failure,
   including a recognized missing sanitizer runtime. Never invoke a produced file afterward.
6. Recheck target identity. For a nonfailed rebuild, replay output-tree classifications, prune
   dependency/excluded/bookkeeping content, and catalog every newly produced native object,
   executable, and shared library without `artifact_count_limit` truncation. Runtime publication
   treats `SANITIZER_BUILD_WORKSPACES` as an opaque `kind="dir"` clump without before/after
   SHA-256 directory walks.
7. Read ELF symbol tables and linked runtime names using the bounded in-repository reader.
   Mark each output instrumented only when all configured `required_evidence` references are
   established. Compare the normal-build control file inside `BUILD_WORKSPACES` at the same
   path/kind when available; record unavailable/changed control evidence without inventing a
   negative result.
8. Retain the output digest and `workspace-manifest.json`. A linked output without proof or
   absence of native outputs prevents a successful instrumented-unit verdict. Aggregate unit
   reasons without losing failed unit status inside the summary. Record build completion, catalog
   completeness, and common readiness blockers separately from the required-sanitizer verdict, so
   another sanitizer's proven references are not hidden.

### `acceptance`

1. Gather unit results and non-native dispositions. Count instrumented units separately from
   individually instrumented outputs: some outputs can have runtime evidence while their unit
   remains incomplete.
2. Write `SANITIZER_BUILD_SUMMARY` (`out/sanitizer_build_summary/sanitizer-build-summary.json`,
   `appsec-review/sanitizer-build-handoff/1`) and `SANITIZER_BUILD_INDEX`
   (`out/sanitizer_build_index/*.sqlite`, `appsec-review/retrieval-index/2`) with run, attempt,
   source, and upstream identities, flags/settings identity, build-output policy, per-output
   evidence/control records, counts, and gaps.
3. Seal `attempt_<NNNN>` read-only (`chmod a-w`), write compact `<16 KB` `status.json`
   (`appsec-review/instance-status/1`) plus streaming `gaps.jsonl`
   (`appsec-review/producer-gap/1`), and atomically flip `current -> attempt_<NNNN>`.
   `SANITIZER_BUILD_WORKSPACES` remains a zero-copy `kind="dir"` clump of protected bytes;
   nothing here becomes indexed source text or proof of a runtime test.
4. `job_review_data_indexing` projects sanitized per-unit/per-sanitizer readiness into
   `DATASET_INVENTORY`, preserving receipt/hash identities, unknown versus zero counts,
   non-native units, and named gaps while keeping protected binaries private. Each sanitizer's
   readiness is independent of the aggregate `instrumented` verdict, while requiring complete
   build/catalog/workspace evidence and known counts.

## Dataflow

```mermaid
flowchart LR
  accepted["job_language_build/*/current/out/language_build_receipts"] --> job["job_sanitizer_build"]
  job --> select["load.accepted_native"]
  select --> rebuild["build.units"]
  protected["protected argv + image + source"] --> rebuild
  rebuild --> outputs["native output bytes"]
  outputs --> evidence["runtime_evidence"]
  normal["job_language_build/*/current/out/build_workspaces"] --> evidence
  evidence --> summary["acceptance.publish_handoff"]
  summary --> published["current/out/sanitizer_build_summary/sanitizer-build-summary.json"]
  summary --> idx["current/out/sanitizer_build_index/*.sqlite"]
  published --> inv["job_review_data_indexing / dataset_inventory"]
  inv --> readiness["query_sanitizer_readiness: build evidence, not execution"]
  rebuild --> work["current/out/sanitizer_build_workspaces/ (kind=dir)"]
  rebuild -. "unreplayable / failed" .-> gaps["gaps.jsonl"]
  evidence -. "unproven runtime references" .-> gaps
```

## Gaps

Unit and publication reasons are streamed to `gaps.jsonl` (`appsec-review/producer-gap/1`) with
`producer_reported_gap` and `retryable=False`. `_bounded` retains a bounded unique per-unit list
plus an omitted-reasons count. These are real coverage losses, not automatically advisory.

| Where | Source-derived reasons |
| --- | --- |
| Selection/replay | Ordinary build did not succeed; unsupported configured build system; missing recipe/image/replay set; missing, invalid, or secret-redacted protected command. |
| Flag preparation | Arguments mask flag variables or already select sanitizers; recorded environment selects sanitizers or contradicts configured build environment. |
| Workspace/image | Attempt build-unit directory already exists or cannot be created; source cannot be copied/prepared; CMake build directory unavailable; build image unavailable or changed. |
| Command execution | Command cannot run, times out, or exits unsuccessfully; diagnostics can specifically identify a missing sanitizer runtime or unresolved sanitizer symbol. |
| Output/evidence | No native output; no linked output and no instrumented object; malformed ELF; absent symbol tables; missing required runtime references. |

A failed individual rebuild retains `terminal_status=FAILED`, while the aggregate can complete with
`COMPLETED_WITH_GAPS`. No native units is `NOT_APPLICABLE`. Target drift, command hash/identity
mismatch, wrong upstream snapshot, changed upstream receipt digest, or duplicate IDs raise
`FrameworkIntegrityError` before `current` moves instead of publishing a gap summary.
See [job interchange](../architecture/job-interchange.md). A walk must establish and approve
the cost of each actual cause; unsupported or ignored flags are never clean coverage.

## Acceptance

1. **A. Inputs:** Match resolved `jobs/job_language_build/*/current/out/` receipt digests to
   `sanitizer-build-summary.json`; verify planned native IDs, source snapshot, protected replay
   command hashes, and image identities. Account separately for not-applicable non-native receipts.
2. **B. Independent comparison:** Compare planned/rebuilt/instrumented counts with the upstream
   native receipt list. Independently inspect symbol/loader tables of sampled output bytes inside
   `SANITIZER_BUILD_WORKSPACES` and their normal-build controls in `BUILD_WORKSPACES` without
   executing either. Compare output hashes, sizes, and `workspace-manifest.json` membership; state
   which required sanitizer evidence was checked.
3. **C. Gaps:** Group `gaps.jsonl` records by unit and reason; reconcile aggregate coverage with
   nested failed-unit statuses and omitted-reason counts. Missing symbols do not prove absence
   of instrumentation or safety. Stop for causes outside the walk's expected-gaps list.
4. **D. Baseline:** After checks A–C, use `stepwise.py accept`; record corpus namespace and saved
   baseline of planned units, replay identities, instrumentation/control evidence, and gaps.

## Resume and invalidation

Instances write to `jobs/job_sanitizer_build/<instance>/attempt_<NNNN>/out/` and atomically flip
`current -> attempt_<NNNN>` once sealed read-only (`chmod a-w`). Reruns reuse `current` when
upstream `job_language_build/*/current` targets and configuration match. Running
`--restart-from-job job_sanitizer_build` (or `job_language_build`) topologically unlinks `current`
on `job_sanitizer_build` and its transitive descendants while preserving historical
`attempt_<NNNN>` clumps for forensic inspection and keeping upstream `*/current` intact. Changing
flags, required evidence, upstream recipes/images, or source executes a fresh `attempt_<NNNN>`
without overwriting earlier instrumented workspaces or resuming a half-instrumented tree. See
[jobs and runtime](../architecture/jobs-and-runtime.md), [recovery and repair](recovery-repair.md),
[job-local operational tuning](job-tuning.md), and
[sanitizer-build](sanitizer-build.md#tuning-and-whole-job-recovery-job_sanitizer_build).
