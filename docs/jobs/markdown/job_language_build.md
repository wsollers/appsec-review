---
title: "job_language_build — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_language_build"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_language_build — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 2 — Understand & Build | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_language_build.md`](../../operations/job_language_build.md) | **PDF Edition:** [`job_language_build.pdf`](../pdf/job_language_build.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_language_build` (`language_build`) |
| **Stage / Subsystem** | Stage 2 (Understand & Build) / `target acquisition and build` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 4 steps / 20 tasks (max workers: `8`) |
| **Accepted Inputs** | 18 artifacts (14 required, 4 optional) from 5 upstream producer(s) |
| **Published Datasets** | 5 datasets (2 indexed, 3 artifact-only) |
| **Downstream Consumers** | 27 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `build` / `coverage`, `find`, `query_dataset_inventory`, `query_precomputed`, `trace` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_project_build` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

What did the admitted build units actually execute and produce, with what source, toolchain,
capture and product dependencies? Language-build publishes verified receipts and build indices,
reusing project-owned native, Unity and Windows build-script executions where appropriate. It refuses to call a successful
driver exit complete compiler capture, an existing file a newly built output, or a compiled
artifact proof of runtime shipment, reachability or security.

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
    UP0["job_target_catalog<br/>7 artifacts (7 req / 0 opt)<br/>target_artifact_inputs, source_files +5"]:::up
    UP1["job_project_build<br/>4 artifacts (2 req / 2 opt)<br/>topology_refinement_inputs, project_build_dispatch +2"]:::up
    UP2["job_review_intake<br/>3 artifacts (2 req / 1 opt)<br/>model_preflight, binary_evidence +1"]:::up
    UP3["job_target_analysis_plan<br/>3 artifacts (2 req / 1 opt)<br/>planning_feedback_cache, analysis_plan +1"]:::up
    UP4["job_build_environment_analysis<br/>1 artifacts (1 req / 0 opt)<br/>build_environment"]:::up
  end

  subgraph JOB["job_language_build (4 steps · 20 tasks)"]
    ENGINE["job_language_build<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>5 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_artifact_indexing<br/>3 artifact(s)"]:::down
    DN1["job_artifact_security_analysis<br/>5 artifact(s)"]:::down
    DN2["job_codeql_analysis<br/>5 artifact(s)"]:::down
    DN3["job_cpp_compiled_analysis<br/>5 artifact(s)"]:::down
    DN4["job_debug_symbol_indexing<br/>5 artifact(s)"]:::down
    DN5["job_dependency_intelligence<br/>5 artifact(s)"]:::down
    DN6["job_detailed_finding_report<br/>1 artifact(s)"]:::down
    DN7["job_document_issue_analysis<br/>5 artifact(s)"]:::down
    DN8["job_dossier_publication<br/>5 artifact(s)"]:::down
    DN9["job_final_publication_gate<br/>1 artifact(s)"]:::down
    DN10["job_independent_review_club<br/>4 artifact(s)"]:::down
    DN11["job_inference_security_review<br/>5 artifact(s)"]:::down
    DN_MORE["+15 more downstream jobs"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  UP2 --> ENGINE
  UP3 --> ENGINE
  UP4 --> ENGINE
  SEAL --> DN0
  SEAL --> DN1
  SEAL --> DN2
  SEAL --> DN3
  SEAL --> DN4
  SEAL --> DN5
  SEAL --> DN6
  SEAL --> DN7
  SEAL --> DN8
  SEAL --> DN9
  SEAL --> DN10
  SEAL --> DN11
  SEAL --> DN_MORE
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

  subgraph S_iterations["Step: iterations"]
    T0["dispatch<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_load["Step: load"]
    T1["dotnet<br/>[DET] W1 · 1w · application"]:::DET
    T2["go<br/>[DET] W1 · 1w · application"]:::DET
    T3["java<br/>[DET] W1 · 1w · application"]:::DET
    T4["native<br/>[DET] W1 · 1w · application"]:::DET
    T5["node<br/>[DET] W1 · 1w · application"]:::DET
    T6["php<br/>[DET] W1 · 1w · application"]:::DET
    T7["python<br/>[DET] W1 · 1w · application"]:::DET
    T8["rust<br/>[DET] W1 · 1w · application"]:::DET
    T9["wasm<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_execute["Step: execute"]
    T10["dotnet<br/>[DET] W2 · 1w · cpp_build"]:::DET
    T11["go<br/>[DET] W2 · 1w · cpp_build"]:::DET
    T12["java<br/>[DET] W2 · 1w · cpp_build"]:::DET
    T13["native<br/>[DET] W2 · 1w · cpp_build"]:::DET
    T14["node<br/>[DET] W2 · 1w · cpp_build"]:::DET
    T15["php<br/>[DET] W2 · 1w · cpp_build"]:::DET
    T16["python<br/>[DET] W2 · 1w · cpp_build"]:::DET
    T17["rust<br/>[DET] W2 · 1w · cpp_build"]:::DET
    T18["wasm<br/>[DET] W2 · 1w · cpp_build"]:::DET
  end
  subgraph S_acceptance["Step: acceptance"]
    T19["publish_handoff<br/>[SEAL] W3 · 1w · application"]:::SEAL
  end
  T13 --> T19
  T11 --> T19
  T10 --> T19
  T14 --> T19
  T16 --> T19
  T17 --> T19
  T15 --> T19
  T12 --> T19
  T18 --> T19
  T1 --> T10
  T2 --> T11
  T3 --> T12
  T4 --> T13
  T5 --> T14
  T6 --> T15
  T7 --> T16
  T8 --> T17
  T9 --> T18
  T0 --> T1
  T0 --> T2
  T0 --> T3
  T0 --> T4
  T0 --> T5
  T0 --> T6
  T0 --> T7
  T0 --> T8
  T0 --> T9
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
  PS1["Step: execute"]:::step
  DS0["build_actions<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS0 --> DS0
  MCP0["MCP: find"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_precomputed"]:::mcp
  DS0 --> MCP1
  MCP2["MCP: trace"]:::mcp
  DS0 --> MCP2
  DS1["build_workspaces<br/>application/octet-stream<br/>(protected)"]:::art
  PS1 --> DS1
  MCP3["MCP: coverage"]:::mcp
  DS1 --> MCP3
  MCP4["MCP: query_dataset_inventory"]:::mcp
  DS1 --> MCP4
  DS2["jvm_build_actions<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS1 --> DS2
  DS2 --> MCP0
  DS2 --> MCP2
  DS3["language_build_receipts<br/>appsec-review/language-build-handoff/2<br/>(artifact_only)"]:::art
  PS0 --> DS3
  DS3 --> MCP3
  DS3 --> MCP4
  DS4["topology_refinement_inputs<br/>appsec-review/build-topology-refinement/1<br/>(protected)"]:::art
  PS1 --> DS4
  DS4 --> MCP3
  DS4 --> MCP4
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `iterations` (1 task)

1. Resolve `project_build_dispatch` (`job_project_build`), `job_target_catalog`,
   `job_target_analysis_plan`, and `job_build_environment_analysis` outputs via `Job.consumes`
   (`ctx.inputs(...)`, `ctx.read_json_inputs(...)`, `ctx.sqlite_inputs(...)`,
   `ctx.dir_inputs(...)`) from `jobs/<upstream>/*/current/out/`, and revalidate source, workflow,
   unique unit IDs, recipe/profile/dependency identities, preparation references and topology
   refinement. Refuse graphless/legacy execution modes and changed source bytes.
2. Select explicit recipe revisions and processing decisions. Retain upstream image failures
   and platform/policy exclusions as receipts. Consume project-owned native receipts without
   scheduling a second execution.
3. Construct `BuildIterations` from the admitted graph, selected dispatches, configuration,
   releases and output policy. Schedule serial dependency-ready nodes in the shared complete
   target/install workspace; verify product interfaces, not just predecessor statuses.
4. Invoke each production transaction through `job_build_iteration`. Generic, JVM or Wasm
   execution uses the same admitted workspace/interfaces. Configure/build commands are bounded
   by time, streams (`output_bytes = 33554432`), `build_capture.event_count_limit = 2000000`, and
   family policy, with arbitrary `artifact_count_limit` and `workspace_file_limit` truncation caps
   removed so AAA multi-target workspaces never drop produced binaries or libraries
   ([T-5275](../../TODO.md)); no model supplies new commands here.
5. Capture applicable native/Rust/.NET/Go/Node/Python/PHP process execution. Reconcile only
   successful `process_exec` events as compiler authority; preserve incomplete capture, redaction
   and missing tool execution. Use family parsers for package, generated-source and output facts.
6. Recheck target identity, classify output trees and bookkeeping, validate native/Go target
   evidence, retain argv/streams and immutable artifact bytes plus zero-copy `build_workspaces`
   (`kind="dir"`). Failed build outputs are not accepted products. Commit only successful product
   transactions with confirmed cleanup; preserve diagnostics. Sibling continuation after failure
   requires a prepared receipt and confirmed cleanup; pre-receipt refusals can stop the controller
   even after rollback, and uncertain cleanup prevents safe workspace progress.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `iterations.dispatch` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L2198`](../../../src/appsec_review/jobs/job_language_build/job.py#L2198) |

### Step 2: `load` (9 tasks)

1. Re-read accepted dispatch authority for each configured family and enforce its typed
   settings. Shared envelope/identity errors are hard failures, not missing family coverage.
2. Select Wasm output producers from configured rules rather than equating output format with
   source language. Other family selections exclude those Wasm-routed dispatches.
3. Retain project-owned native, Unity engine and Windows build-script receipts, unavailable upstream units and
   explicit platform/policy dispositions. Validate accepted Go/Rust and other family-specific
   recipe requirements; do not silently omit a planned unit whose preparation failed.
4. Record processing applicability and any unmatched configured Wasm producer reason.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `load.dotnet` | **DET** | `1` / `application` | `iterations.dispatch` | In-process / undeclared (`T-147`) · [`job.py#L2210`](../../../src/appsec_review/jobs/job_language_build/job.py#L2210) |
| W1 | `load.go` | **DET** | `1` / `application` | `iterations.dispatch` | In-process / undeclared (`T-147`) · [`job.py#L2210`](../../../src/appsec_review/jobs/job_language_build/job.py#L2210) |
| W1 | `load.java` | **DET** | `1` / `application` | `iterations.dispatch` | In-process / undeclared (`T-147`) · [`job.py#L2210`](../../../src/appsec_review/jobs/job_language_build/job.py#L2210) |
| W1 | `load.native` | **DET** | `1` / `application` | `iterations.dispatch` | In-process / undeclared (`T-147`) · [`job.py#L2210`](../../../src/appsec_review/jobs/job_language_build/job.py#L2210) |
| W1 | `load.node` | **DET** | `1` / `application` | `iterations.dispatch` | In-process / undeclared (`T-147`) · [`job.py#L2210`](../../../src/appsec_review/jobs/job_language_build/job.py#L2210) |
| W1 | `load.php` | **DET** | `1` / `application` | `iterations.dispatch` | In-process / undeclared (`T-147`) · [`job.py#L2210`](../../../src/appsec_review/jobs/job_language_build/job.py#L2210) |
| W1 | `load.python` | **DET** | `1` / `application` | `iterations.dispatch` | In-process / undeclared (`T-147`) · [`job.py#L2210`](../../../src/appsec_review/jobs/job_language_build/job.py#L2210) |
| W1 | `load.rust` | **DET** | `1` / `application` | `iterations.dispatch` | In-process / undeclared (`T-147`) · [`job.py#L2210`](../../../src/appsec_review/jobs/job_language_build/job.py#L2210) |
| W1 | `load.wasm` | **DET** | `1` / `application` | `iterations.dispatch` | In-process / undeclared (`T-147`) · [`job.py#L2210`](../../../src/appsec_review/jobs/job_language_build/job.py#L2210) |

### Step 3: `execute` (9 tasks)

1. In the admitted iterative path, collect the controller's receipts by output family and add
   the one-time Unity and Windows build-script receipts. For a successful Windows script, hash its
   products again and bind them to a new workspace manifest under
   `out/build_workspaces/<build-unit-id>/windows_script/`; the sealed project-build receipt is not
   changed. Do not rebuild after `iterations.dispatch`.
2. Carry both receipt gaps and delivery gaps into the family result. A family with no receipts
   is `NOT_APPLICABLE`; a failed planned unit remains a named receipt, not an absent lane.
3. Return per-family counts and statuses. The retained non-iterative implementation is not
   authority to bypass the earlier iterative-mode admission.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `execute.dotnet` | **DET** | `1` / `cpp_build` | `load.dotnet` | In-process / undeclared (`T-147`) · [`job.py#L2312`](../../../src/appsec_review/jobs/job_language_build/job.py#L2312) |
| W2 | `execute.go` | **DET** | `1` / `cpp_build` | `load.go` | In-process / undeclared (`T-147`) · [`job.py#L2312`](../../../src/appsec_review/jobs/job_language_build/job.py#L2312) |
| W2 | `execute.java` | **DET** | `1` / `cpp_build` | `load.java` | In-process / undeclared (`T-147`) · [`job.py#L2312`](../../../src/appsec_review/jobs/job_language_build/job.py#L2312) |
| W2 | `execute.native` | **DET** | `1` / `cpp_build` | `load.native` | In-process / undeclared (`T-147`) · [`job.py#L2312`](../../../src/appsec_review/jobs/job_language_build/job.py#L2312) |
| W2 | `execute.node` | **DET** | `1` / `cpp_build` | `load.node` | In-process / undeclared (`T-147`) · [`job.py#L2312`](../../../src/appsec_review/jobs/job_language_build/job.py#L2312) |
| W2 | `execute.php` | **DET** | `1` / `cpp_build` | `load.php` | In-process / undeclared (`T-147`) · [`job.py#L2312`](../../../src/appsec_review/jobs/job_language_build/job.py#L2312) |
| W2 | `execute.python` | **DET** | `1` / `cpp_build` | `load.python` | In-process / undeclared (`T-147`) · [`job.py#L2312`](../../../src/appsec_review/jobs/job_language_build/job.py#L2312) |
| W2 | `execute.rust` | **DET** | `1` / `cpp_build` | `load.rust` | In-process / undeclared (`T-147`) · [`job.py#L2312`](../../../src/appsec_review/jobs/job_language_build/job.py#L2312) |
| W2 | `execute.wasm` | **DET** | `1` / `cpp_build` | `load.wasm` | In-process / undeclared (`T-147`) · [`job.py#L2312`](../../../src/appsec_review/jobs/job_language_build/job.py#L2312) |

### Step 4: `acceptance` (1 task)

1. Join family receipts, controller graph and processing decisions. Name dispatch families
   outside the supported executor set rather than silently dropping them.
2. Write `accepted-language-builds.json` under `out/language_build_receipts/` binding upstream
   `current` attempt identities.
3. Build the aggregate `build_actions` and `jvm_build_actions` SQLite shards under `out/` from
   actual commands, invocations and artifact references alongside zero-copy `out/build_workspaces/`
   (`kind="dir"`).
4. Stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB`
   `status.json` (`appsec-review/instance-status/1`), seal
   `jobs/job_language_build/default/attempt_<NNNN>/` read-only (`chmod a-w`), and atomically flip
   `current -> attempt_<NNNN>`. Keep workspaces and exact command material distinct from sanitized
   queryable build actions.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `execute.native`, `execute.go`, `execute.dotnet`, `execute.node`, `execute.python`, `execute.rust`, `execute.php`, `execute.java`, `execute.wasm` | In-process / undeclared (`T-147`) · [`job.py#L2421`](../../../src/appsec_review/jobs/job_language_build/job.py#L2421) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_build_environment_analysis` | `build_environment` | `appsec-review/build-environment-analysis/1` | `required` | `reject` |
| `job_project_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | `required` | `reject` |
| `job_project_build` | `project_build_dispatch` | `appsec-review/project-build-dispatch/3` | `required` | `reject` |
| `job_project_build` | `probe_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_project_build` | `image_build_streams` | `text/plain` | `optional` | `gap` |
| `job_review_intake` | `model_preflight` | `appsec-review/model-preflight/1` | `required` | `reject` |
| `job_review_intake` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | `optional` | `gap` |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | `required` | `reject` |
| `job_target_analysis_plan` | `planning_feedback_cache` | `appsec-review/target-analysis-proposal/3` | `optional` | `gap` |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | `required` | `reject` |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `build_actions` | `acceptance` | `appsec-review/retrieval-index/2` | `indexed` | `build` | `find`, `query_precomputed`, `trace` |
| `build_workspaces` | `execute` | `application/octet-stream` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `jvm_build_actions` | `execute` | `appsec-review/retrieval-index/2` | `indexed` | `build` | `find`, `trace` |
| `language_build_receipts` | `acceptance` | `appsec-review/language-build-handoff/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `topology_refinement_inputs` | `execute` | `appsec-review/build-topology-refinement/1` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `build_capture.event_count_limit` | `2000000` |
| `build_capture.raw_trace_bytes_limit` | `536870912` |
| `build_capture.retain_raw_traces` | `true` |
| `command_timeout_seconds` | `3600` |
| `compiler_artifact_collection_mode` | `required` |
| `compiler_artifact_collection_overrides` | `{5 keys}` |
| `dotnet` | `{6 keys}` |
| `go.diagnostic_tail_bytes` | `32768` |
| `go.inspect_build_id` | `true` |
| `go.offline` | `false` |
| `go.package_catalog` | `true` |
| `jvm` | `{5 keys}` |
| `node` | `{6 keys}` |
| `output_bytes` | `33554432` |
| `php.composer_plugins` | `disabled` |
| `php.composer_scripts` | `sandboxed` |
| `php.diagnostic_tail_bytes` | `32768` |
| `php.require_lockfile` | `false` |
| `python` | `{5 keys}` |
| `rust` | `{7 keys}` |
| `wasm` | `{1 keys}` |

### Epistemic Gaps & Fail Gates

`build_outcome` distinguishes `built`, `failed` and `not_run`; `terminal_status` still describes
the whole receipt. A completed build can therefore retain `COMPLETED_WITH_GAPS` without being
relabeled a failed build. Product-reading consumers validate bytes and enforcement separately;
controller checkpoints still require a clean `SUCCEEDED` receipt and confirmed cleanup.

This job streams preserved typed records and wrapped legacy strings to `gaps.jsonl` as
`appsec-review/producer-gap/1`. Typed build gaps distinguish `provenance_unavailable` (delivery,
output-root heuristics and specified capture uncertainty) from `producer_reported_gap` or
`producer_failed` for incomplete/forbidden build work. Legacy values are wrapped as
`producer_reported_gap`, normally `retryable=False`. Unproven native enforcement keeps products in
`rejected_artifacts` even when the build outcome is `built`. Nested failed/blocked receipt status
alone does not set canonical retryability. The framework reads the unit's own status and explicit
dispositions, including processing `GAP` dispositions, for status-derived retry accounting. Inspect
canonical outcomes rather than labeling all build gaps either retryable or advisory.

Canonical upstream causes retain their identity, code, unit/scope, retryability and evidence
references through receipt and control propagation. Cause groups are validated before merging;
identical records are deduplicated without discarding distinct or conflicting causes. The first
readable reason is presentation only, not a replacement for the retained causes. Malformed
records and foreign-unit re-declarations remain accounting failures. Legacy text keeps its
registered representation until the normal publication boundary.

| Boundary | Source-derived omissions or failures |
| --- | --- |
| Dispatch/controller | Missing immutable image/release/refinement/product evidence; unsupported/unresolved topology; unavailable dependency; selected policy/capability gaps; retained upstream preparation failure. |
| Command execution | Nonzero exit, timeout, command failure and unconfirmed cleanup. Failed command artifacts are withheld; unconfirmed cleanup stops workspace progress. |
| Capture/reconciliation | Missing or truncated capture, disabled environment capture, secret-redacted records, failed/unmatched execution, missing required compiler/linker evidence and incomplete wrapper/provenance joins. |
| Family interpretation | Invalid/unsupported .NET platform or recipe; Go catalog/metadata/target mismatch; Rust metadata or linker evidence missing; Node dependency/lifecycle or invocation/output gaps; Python package/frontend or archive mapping gaps; PHP Composer/autoload/native-tool gaps; JVM provenance and Wasm producer/output gaps. |
| Output/enforcement | Stream/capture bounds, unresolved source/output/delivery mapping, missing expected outputs, invalid native target proof or compiler profile, unsupported native product closure, and processing artifact-validation/evidence gaps. |

These are reason families emitted by the linked adapters, not invented producer-gap codes.
The `appsec-review/elf-loader-dependencies/3` reader accepts string tables across adjacent
loadable mappings only when their virtual coverage and file bytes are contiguous. Gaps,
BSS-only tails, overlapping mappings, overflow and unbacked bytes remain unparseable coverage,
not resolved dependency evidence.
Absent supported work may be `NOT_APPLICABLE`; a Windows-only or otherwise unsupported planned
unit can still carry named coverage loss. Accepted input bytes are not new compiler outputs.
Source drift, corrupt retained captures/manifests, recipe identity mismatches and invalid shared
authority fail closed; they are not successful publication with a warning.
See [job interchange](../../architecture/job-interchange.md). A walk must separately approve every
actual cause and its cost, including deterministic capability limitations.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Match consumed `job_project_build`, `job_target_analysis_plan`,
   `job_target_catalog`, and `job_build_environment_analysis` `current` attempt bindings, selected
   recipe revision, image preparation and product-interface pins. Verify project-owned receipt
   hashes instead of treating reused execution as newly observed work.
2. **B. Independent comparison:** Account for every selected unit once as executed, reused,
   blocked, failed or not applicable. Compare command exits and successful exec-event counts
   with raw captures; compare retained output hashes/sizes, machine/format and source mappings
   against independent byte inspection. Compare workspace and installed-product counts.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes by unit,
   family and cause; reconcile output/delivery and capture omissions with receipts. Check
   rejected/failed products did not enter accepted artifacts. Stop on any cause outside the walk's
   expected-gaps list.
4. **D. Baseline:** After comparison, use `stepwise.py accept`; record corpus namespace and saved
   baseline of selected units, command/capture/output counts, reused products and coverage.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_language_build/default/current` when its `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256` (up to
compatible `[operational.*]` tuning), `input_identity`, and upstream `current` attempt bindings
match ([jobs and runtime](../../architecture/jobs-and-runtime.md)). Topological `--restart-from-job`
unlinks `current` on `job_language_build` and all transitive descendants while keeping valid
upstream `*/current` symlinks and historical `attempt_<NNNN>` directories intact; any rerun
executes inside a fresh `jobs/job_language_build/default/attempt_<NNNN>/` directory without
salvaging failed unit checkpoints across attempts, seals `out/` read-only (`chmod a-w`), and
atomically flips `current -> attempt_<NNNN>`. When shared `BuildIterations` state or the non-shared
verified-product receipt cache applies, `NodeBinding` and receipt fingerprints bind dependency
files, preparation, project dispatch, capture/executor identity, processing facts/decisions/modes,
family options, toolchain/provenance/layout and upstream product hashes, requiring verified
complete capture and artifacts (project-owned native execution disables the executor's private
cache).

The ELF parser identity labels freshly interpreted facts and does not rewrite immutable stored
receipts. See [job-local operational tuning](../../operations/job-tuning.md) and
[language-build](../../operations/language-build.md#tuning-and-whole-job-recovery-job_language_build).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | `tests/acceptance/job_project_build/test_family_project_builds.py` |
| `integration` | `tests/integration/job_language_build/test_language_build_graph.py`<br>`tests/integration/job_language_build/test_native_outputs_graph.py`<br>`tests/integration/job_language_build/test_go_graph.py`<br>`tests/integration/job_language_build/test_jvm_graph.py`<br>`tests/integration/job_language_build/test_node_graph.py`<br>`tests/integration/job_language_build/test_php_graph.py`<br>`tests/integration/job_language_build/test_python_graph.py`<br>`tests/integration/job_language_build/test_rust_graph.py`<br>`tests/integration/job_language_build/test_wasm_graph.py`<br>`tests/integration/job_language_build/test_elf_host.py` |
| `live` | `tests/acceptance/job_language_build/test_live_build_toolchains.py`<br>`tests/acceptance/job_language_build/test_live_gradle_provenance.py` |
| `unit` | `tests/unit/job_language_build/test_audit_correctness.py`<br>`tests/test_windows_msvc_transport.py`<br>`tests/unit/job_language_build/test_windows_publication.py`<br>`tests/unit/job_language_build/test_jvm_acceptance.py`<br>`tests/unit/job_build_iteration/test_diagnostic_tail.py`<br>`tests/unit/job_language_build/test_contract.py`<br>`tests/unit/job_language_build/test_job_graph.py`<br>`tests/unit/job_language_build/test_job_helpers.py`<br>`tests/unit/job_language_build/test_receipts_and_paths.py`<br>`tests/unit/job_language_build/test_build_output_mapping.py`<br>`tests/unit/job_language_build/test_build_output_scope.py`<br>`tests/unit/job_language_build/test_captured_build_reconciliation.py`<br>`tests/unit/job_language_build/test_elf.py`<br>`tests/unit/job_language_build/test_go.py`<br>`tests/unit/job_language_build/test_go_build_facts.py`<br>`tests/unit/job_language_build/test_go_dependency_output_filtering.py`<br>`tests/unit/job_language_build/test_go_vendored.py`<br>`tests/unit/job_language_build/test_gradle_provenance.py`<br>`tests/unit/job_language_build/test_jvm.py`<br>`tests/unit/job_language_build/test_native_layout.py`<br>`tests/unit/job_language_build/test_native_outputs.py`<br>`tests/unit/job_language_build/test_node.py`<br>`tests/unit/job_language_build/test_node_dependency_output_filtering.py`<br>`tests/unit/job_language_build/test_node_installed.py`<br>`tests/unit/job_language_build/test_node_scripts.py`<br>`tests/unit/job_language_build/test_output_attribution.py`<br>`tests/unit/job_language_build/test_php.py`<br>`tests/unit/job_language_build/test_php_dependency_output_filtering.py`<br>`tests/unit/job_language_build/test_php_installed.py`<br>`tests/unit/job_language_build/test_python.py`<br>`tests/unit/job_language_build/test_rust.py`<br>`tests/unit/job_language_build/test_wasm.py`<br>`tests/unit/job_language_build/test_upstream_gap_contract.py`<br>`tests/unit/job_language_build/test_adapters_and_capture.py`<br>`tests/unit/job_language_build/test_execution_lanes.py` |
