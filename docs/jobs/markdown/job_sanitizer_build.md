---
title: "job_sanitizer_build — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_sanitizer_build"]
last reconciled: "6ac17153496cd9541e10b40804bc2f3f25a17d62"
---

# job_sanitizer_build — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 3 — Analyze | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_sanitizer_build.md`](../../operations/job_sanitizer_build.md) | **PDF Edition:** [`job_sanitizer_build.pdf`](../pdf/job_sanitizer_build.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_sanitizer_build` (`sanitizer_build`) |
| **Stage / Subsystem** | Stage 3 (Analyze) / `target acquisition and build` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 3 steps / 3 tasks (max workers: `2`) |
| **Accepted Inputs** | 5 artifacts (3 required, 2 optional) from 1 upstream producer(s) |
| **Published Datasets** | 3 datasets (1 indexed, 2 artifact-only) |
| **Downstream Consumers** | 1 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `build` / `coverage`, `find`, `query_dataset_inventory`, `query_sanitizer_readiness`, `search` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_language_build` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Can the accepted native build be replayed with sanitizer flags, and do its resulting bytes
actually reference the required sanitizer runtime? This job publishes a hash-bound instrumented
output catalog and explicit per-unit failures. It refuses to call injected flags proof of
instrumentation, to infer safety from absent symbols, or to run produced binaries as a security
test; runtime behavior remains unverified.

---

## 1. Macro Architecture & Trust Boundaries

```mermaid
flowchart LR
  classDef up fill:#F1F5F9,stroke:#334155,stroke-width:1.5px,color:#0F172A
  classDef core fill:#0F172A,stroke:#0F766E,stroke-width:2px,color:#FFFFFF
  classDef iface fill:#F0FDFA,stroke:#0F766E,stroke-width:1.5px,color:#0F172A
  classDef llm fill:#F5F3FF,stroke:#6D28D9,stroke-width:1.5px,color:#0F172A
  classDef down fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef seal fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  subgraph UP["Upstream Producers (sealed current/out/)"]
    UP0["job_language_build<br/>5 artifacts (3 req / 2 opt)<br/>topology_refinement_inputs, build_actions +3"]:::up
  end

  subgraph JOB["job_sanitizer_build (3 steps · 3 tasks)"]
    ENGINE["job_sanitizer_build<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>3 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_review_data_indexing<br/>3 artifact(s)"]:::down
  end
  UP0 --> ENGINE
  SEAL --> DN0
```

---

## 2. Intra-Job Execution & Parallelism DAG

Ordered topologically from declared `task.dependencies` (Kahn wave sort). Tasks within the same wave execute concurrently up to configured pool/worker limits.

```mermaid
flowchart LR
  classDef DET fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef CONTAINER fill:#F0FDFA,stroke:#0F766E,stroke-width:1.5px,color:#0F172A
  classDef LLM fill:#F5F3FF,stroke:#6D28D9,stroke-width:1.5px,color:#0F172A
  classDef FEED fill:#F0F9FF,stroke:#0369A1,stroke-width:1.5px,color:#0F172A
  classDef INDEX fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef SEAL fill:#F0FDF4,stroke:#15803D,stroke-width:1.6px,color:#0F172A

  subgraph S_load["Step: load"]
    T0["accepted_native<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_build["Step: build"]
    T1["units<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_acceptance["Step: acceptance"]
    T2["publish_handoff<br/>[SEAL] W2 · 1w · application"]:::SEAL
  end
  T0 --> T2
  T1 --> T2
  T0 --> T1
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: acceptance"]:::step
  PS1["Step: build"]:::step
  DS0["sanitizer_build_index<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS1 --> DS0
  MCP0["MCP: find"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: search"]:::mcp
  DS0 --> MCP1
  DS1["sanitizer_build_summary<br/>appsec-review/sanitizer-build-handoff/1<br/>(artifact_only)"]:::art
  PS0 --> DS1
  MCP2["MCP: query_dataset_inventory"]:::mcp
  DS1 --> MCP2
  MCP3["MCP: query_sanitizer_readiness"]:::mcp
  DS1 --> MCP3
  DS2["sanitizer_build_workspaces<br/>application/octet-stream<br/>(protected)"]:::art
  PS1 --> DS2
  MCP4["MCP: coverage"]:::mcp
  DS2 --> MCP4
  DS2 --> MCP2
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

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

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_native` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L534`](../../../src/appsec_review/jobs/job_sanitizer_build/job.py#L534) |

### Step 2: `build` (1 task)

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

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `build.units` | **DET** | `1` / `application` | `load.accepted_native` | In-process / undeclared (`T-147`) · [`job.py#L597`](../../../src/appsec_review/jobs/job_sanitizer_build/job.py#L597) |

### Step 3: `acceptance` (1 task)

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

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `load.accepted_native`, `build.units` | In-process / undeclared (`T-147`) · [`job.py#L621`](../../../src/appsec_review/jobs/job_sanitizer_build/job.py#L621) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | `required` | `reject` |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `sanitizer_build_index` | `build` | `appsec-review/retrieval-index/2` | `indexed` | `build` | `find`, `search` |
| `sanitizer_build_summary` | `acceptance` | `appsec-review/sanitizer-build-handoff/1` | `artifact_only` | — | `query_dataset_inventory`, `query_sanitizer_readiness` |
| `sanitizer_build_workspaces` | `build` | `application/octet-stream` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `build_environment.ASAN_OPTIONS` | `detect_leaks=0` |
| `build_systems` | `[4 items]` |
| `command_timeout_seconds` | `1800` |
| `enabled` | `true` |
| `extra_flags` | `-fno-omit-frame-pointer, -g, -O1` |
| `output_bytes` | `8388608` |
| `required_evidence` | `address` |
| `sanitizers` | `address, undefined` |
| `workers` | `2` |

### Epistemic Gaps & Fail Gates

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
See [job interchange](../../architecture/job-interchange.md). A walk must establish and approve
the cost of each actual cause; unsupported or ignored flags are never clean coverage.

### Acceptance Checks (Charter A–D)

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

### Resume & Invalidation

Instances write to `jobs/job_sanitizer_build/<instance>/attempt_<NNNN>/out/` and atomically flip
`current -> attempt_<NNNN>` once sealed read-only (`chmod a-w`). Reruns reuse `current` when
upstream `job_language_build/*/current` targets and configuration match. Running
`--restart-from-job job_sanitizer_build` (or `job_language_build`) topologically unlinks `current`
on `job_sanitizer_build` and its transitive descendants while preserving historical
`attempt_<NNNN>` clumps for forensic inspection and keeping upstream `*/current` intact. Changing
flags, required evidence, upstream recipes/images, or source executes a fresh `attempt_<NNNN>`
without overwriting earlier instrumented workspaces or resuming a half-instrumented tree. See
[jobs and runtime](../../architecture/jobs-and-runtime.md), [recovery and repair](../../operations/recovery-repair.md),
[job-local operational tuning](../../operations/job-tuning.md), and
[sanitizer-build](../../operations/sanitizer-build.md#tuning-and-whole-job-recovery-job_sanitizer_build).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_sanitizer_build/test_sanitizer_build_graph.py` |
| `live` | `tests/live/test_sanitizer_live.py` |
| `unit` | `tests/unit/job_sanitizer_build/test_readiness_publication.py`<br>`tests/unit/job_sanitizer_build/test_attempt_regressions.py`<br>`tests/unit/job_sanitizer_build/test_contract.py`<br>`tests/unit/job_sanitizer_build/test_handlers.py`<br>`tests/unit/job_sanitizer_build/test_settings_and_evidence.py` |
