---
title: "job_cpg_analysis — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_cpg_analysis"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_cpg_analysis — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 3 — Analyze | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `false` | **Canonical Contract:** [`docs/operations/job_cpg_analysis.md`](../../operations/job_cpg_analysis.md) | **PDF Edition:** [`job_cpg_analysis.pdf`](../pdf/job_cpg_analysis.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_cpg_analysis` (`cpg_analysis`) |
| **Stage / Subsystem** | Stage 3 (Analyze) / `code intelligence` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 3 steps / 3 tasks (max workers: `1`) |
| **Accepted Inputs** | 18 artifacts (11 required, 7 optional) from 3 upstream producer(s) |
| **Published Datasets** | 4 datasets (2 indexed, 2 artifact-only) |
| **Downstream Consumers** | 13 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `observations` / `coverage`, `find`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_cpp_compiled_analysis` |
| **Strict Gaps** | `false` |

### Purpose & Epistemic Boundary

Retain a bounded Joern CPG for accepted native scopes and, in seeded mode, expose the bounded
per-function export that was actually produced. A retained CPG binary is not usable CPG/PDG
coverage, a security observation, or a finding. The producer deliberately publishes a blocked
evidence marker and zero security observations even when a CPG exists.

Joern remains retired by policy, disabled and omitted from normal execution plans. Omission
produces no skip attempt or handoff. The structured retirement metadata below is emitted only
if acceptance is reached; it is not evidence that the retired tool ran, and this repair does
not authorize enabling it.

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
    UP1["job_cpp_compiled_analysis<br/>8 artifacts (2 req / 6 opt)<br/>cpp_build_graph, clang_ast +6"]:::up
    UP2["job_evidence_collection<br/>3 artifacts (2 req / 1 opt)<br/>static_tool_observations, static_tool_evidence +1"]:::up
  end

  subgraph JOB["job_cpg_analysis (3 steps · 3 tasks)"]
    ENGINE["job_cpg_analysis<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>4 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_code_graph_index<br/>4 artifact(s)"]:::down
    DN1["job_document_issue_analysis<br/>2 artifact(s)"]:::down
    DN2["job_dossier_publication<br/>2 artifact(s)"]:::down
    DN3["job_independent_review_club<br/>4 artifact(s)"]:::down
    DN4["job_inference_security_review<br/>2 artifact(s)"]:::down
    DN5["job_lean_finding_verification<br/>2 artifact(s)"]:::down
    DN6["job_owasp_control_assessment<br/>2 artifact(s)"]:::down
    DN7["job_poc_generation<br/>2 artifact(s)"]:::down
    DN8["job_remediation_planning<br/>2 artifact(s)"]:::down
    DN9["job_review_data_indexing<br/>4 artifact(s)"]:::down
    DN10["job_review_package_assembly<br/>2 artifact(s)"]:::down
    DN11["job_security_tagging<br/>4 artifact(s)"]:::down
    DN_MORE["+1 more downstream jobs"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  UP2 --> ENGINE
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

  subgraph S_load["Step: load"]
    T0["accepted_cpp<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_generate["Step: generate"]
    T1["scopes<br/>[DET] W1 · 1w · application"]:::DET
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
  PS1["Step: generate"]:::step
  DS0["cpg_binary<br/>application/octet-stream<br/>(protected)"]:::art
  PS1 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["cpg_graph_coverage<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS1 --> DS1
  DS1 --> MCP0
  MCP2["MCP: find"]:::mcp
  DS1 --> MCP2
  DS2["cpg_scope_coverage<br/>appsec-review/cpp-index-coverage/1<br/>(indexed)"]:::idx
  PS0 --> DS2
  DS2 --> MCP0
  DS3["cpg_summary<br/>appsec-review/cpg-analysis/1<br/>(artifact_only)"]:::art
  PS0 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. Read and verify accepted compiled-analysis scopes, compile databases, materialized sources and
   manifest via [scope helpers](../../../src/appsec_review/jobs/cpp_index_scopes.py).
2. Require the current target snapshot and retain unavailable cases. Do not repair or rebuild them.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_cpp` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L601`](../../../src/appsec_review/jobs/job_cpg_analysis/job.py#L601) |

### Step 2: `generate` (1 task)

1. Re-read scopes and reject a changed plan. If disabled, launch nothing and return named disabled
   coverage for existing scopes. This describes the handler if dispatched; scheduling enablement
   is separate from the in-job flag.
2. If enabled, plan optional seeds and run bounded scope workers. No seeds, or no supported selected
   rows, yields a seeded ledger and blocked shard without running a container. A whole-program
   scope with no supported compile units instead records not-applicable inputs and an empty
   applicability shard, without launching Joern or inventing missing-tool gaps.
3. Verify a matching checkpoint or invoke `tool-joern` c2cpg on the accepted source root and
   rewritten compile database. Enforce `max_cpg_bytes` with `RLIMIT_FSIZE` at limit plus one;
   discard partial, oversized, empty or non-regular output. Record timeout, OOM and nonzero exits.
4. Retain a valid CPG and its manifest, accepted database, receipt and resource-limit disposition.
   Carry `JOERN_GAP` on analysis scopes: it describes missing general CPG/PDG coverage, not whether
   a binary was generated. Exact selected source identities (relative or under the known source
   mounts), not path suffixes, determine the seeded exclusion predicate.
5. In seeded mode with a valid CPG, run the separate export command with per-file limits. Reject
   failed/missing export output; parse bounded CSV into `cpg-export.json`, retaining per-function
   facts and gaps. Missing table halves, malformed columns/rows/encoding, field/file/row limits
   and unresolved AST ownership are named gaps, never evidence of a clean empty function.
   Optional labels absent in their entirety are not assumed malformed. AST ownership is bounded
   independently of row order; clipped display names never supply logical function identities.
   A unique producer-reported method name, full name, signature, filename and source coordinates
   supply the semantic function identity, hashed before display clipping. Export-local METHOD
   numbers are retained separately as `export_node_id` provenance, never in a semantic ID.
   Consistent node/edge renumbering therefore preserves established logical identities and facts.
   Missing/unresolved fields or an incomplete METHOD table yield `identity_status: unknown`.
   Multiple METHOD nodes with the same semantic key yield `ambiguous`. Both keep
   `function_id: null` and distinct
   export-local records bound to the export artifact and node number, with named gaps rather
   than guessed cross-export equivalence. A repeated native METHOD ID cannot be addressed
   uniquely and is omitted with `cpg_export_duplicate_method_id`, not resolved by row order.
   These identities describe producer-reported data, not proof of source mapping or native
   frontend fidelity. Overloads and unclipped semantic/source differences remain distinct
   through the graph-neighborhood consumer.
   Discard the owned raw export tree and staged CPG copy on every outcome, including parser or
   execution failure. Preserve receipts, streams, input CPG, prior attempts and referenced
   native evidence; an overlap with disposable paths fails integrity rather than deleting it.
6. Publish a blocked evidence entity with zero observations. Exported functions add AST-node
   facts and partial coverage; otherwise coverage is unavailable. Attach seeded ledger/selection
   reasons. A nonempty bounded export with gaps remains partial; a failed/empty export stays
   unavailable. Do not checkpoint a failed seeded build or export. Retry uses a fresh evidence
   generation, retaining earlier evidence bytes; a successful bounded subset can be checkpointed.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `generate.scopes` | **DET** | `1` / `application` | `load.accepted_cpp` | In-process / undeclared (`T-147`) · [`job.py#L610`](../../../src/appsec_review/jobs/job_cpg_analysis/job.py#L610) |

### Step 3: `acceptance` (1 task)

1. Verify per-scope SQLite shards under `out/cpg_graph_coverage/` and disabled/unavailable coverage
   under `out/cpg_scope_coverage/` alongside retained binaries in `out/cpg_binary/`.
2. Write `cpg-analysis-summary.json` under `out/cpg_summary/` with scope, disabled and
   generated-CPG counts, stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`,
   write `<16 KB` `status.json` (`appsec-review/instance-status/1`), seal
   `jobs/job_cpg_analysis/default/attempt_<NNNN>/` read-only (`chmod a-w`), and atomically flip
   `current -> attempt_<NNNN>`. Observation and item counts remain zero. An analyzed scope finishes
   with gaps; no scopes/cases, or only unsupported whole-program scopes without upstream failures,
   is `NOT_APPLICABLE`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `load.accepted_cpp`, `generate.scopes` | In-process / undeclared (`T-147`) · [`job.py#L639`](../../../src/appsec_review/jobs/job_cpg_analysis/job.py#L639) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | `optional` | `gap` |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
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
| `cpg_binary` | `generate` | `application/octet-stream` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `cpg_graph_coverage` | `generate` | `appsec-review/retrieval-index/2` | `indexed` | `observations` | `coverage`, `find` |
| `cpg_scope_coverage` | `acceptance` | `appsec-review/cpp-index-coverage/1` | `indexed` | `observations` | `coverage` |
| `cpg_summary` | `acceptance` | `appsec-review/cpg-analysis/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `enabled` | `false` |
| `max_cpg_bytes` | `2147483648` |
| `seeded_bounds.include_scan_files` | `25000` |
| `seeded_bounds.unit_limit` | `50000` |
| `workers` | `1` |

### Epistemic Gaps & Fail Gates

`JOERN_GAP`, `JOERN_DISABLED`, seeded export-scope/no-export/no-seed messages, selection omissions
and tool reasons are **legacy text**, streamed to `gaps.jsonl` as `appsec-review/producer-gap/1`
with code `producer_reported_gap` by [interchange](../../architecture/job-interchange.md) and default
non-retryable metadata, not an advisory waiver.

- Coverage missing: disabled analysis, retained binary without general source-mapped CPG/PDG
  export, seeded-only extent, absent seeds, unsupported selected units and export parser bounds.
- Tooling failure: CPG/export timeout, OOM, exit failure, missing/empty output, file-size ceiling,
  missing export directory or unusable CSV. Partial CPG bytes are discarded, not evidence.
- Input absent/failed: upstream unavailable catalogs and commandless scopes. Changed accepted
  source/database or mismatched matching-checkpoint manifest raises an integrity exception.

The permanent-looking limitation is still a cost that a specific walk must explicitly approve.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare consumed `job_cpp_compiled_analysis`, `job_target_catalog`, and optional
   `job_evidence_collection` `current` attempt bindings, scope/database/source identities, enabled
   flag and optional seed plan with actual execution receipts.
2. **B. Independent comparison:** Hash and size-check retained `out/cpg_binary/` bytes against the
   manifest and limit disposition. In seeded mode compare bounded export function rows with indexed
   facts. Verify zero security observations and distinguish blocked markers from exported functions.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes and compare
   disabled/no-seed scopes, discarded binaries, export failures and inherited unavailable cases to
   receipts and ledgers. Reconcile all causes with the walk's approved expected list.
4. **D. Baseline:** On authorized acceptance, record corpus namespace and `stepwise.py accept`
   baseline with generated/exported/disabled counts and coverage. No CPG or live acceptance was
   produced by this documentation change.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_cpg_analysis/default/current` when its `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256` (up to
compatible `[operational.*]` tuning), `input_identity`, and upstream `current` attempt bindings
match. Topological `--restart-from-job` unlinks `current` on `job_cpg_analysis` and all transitive
descendants while keeping valid upstream `*/current` symlinks and historical `attempt_<NNNN>`
directories intact; any rerun executes all selected scopes inside a fresh
`jobs/job_cpg_analysis/default/attempt_<NNNN>/` directory without reading another attempt's scope
checkpoint ([analyzer attempt scopes](../../operations/analyzer-attempt-scopes.md)), seals `out/` read-only
(`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`. Disabled work never reuses enabled
success as coverage. [Image pins](../../operations/image-pin-verification.md) and [signing](../../operations/signing.md) are shared
gates; the [source](../../../src/appsec_review/jobs/job_cpg_analysis/job.py) is authoritative for
seeded per-function export. Generated bindings remain [T-147](../../TODO.md).

The CSV reader and job adapters are mounted application sources, not Joern image assets, so source
edits deploy via signed-source reload at an explicit run boundary rather than a Joern image
rebuild. See [job-local operational tuning](../../operations/job-tuning.md) and [cpp-index-jobs](../../operations/cpp-index-jobs.md#tuning-and-whole-job-recovery-job_cpg_analysis).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_cpg_analysis/test_cpg_analysis_graph.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_cpg_analysis/test_audit_closure.py`<br>`tests/unit/job_cpg_analysis/test_contract.py`<br>`tests/unit/job_cpg_analysis/test_export_and_seeded.py`<br>`tests/unit/job_cpg_analysis/test_handlers.py`<br>`tests/test_cpg_export.py`<br>`tests/test_seeded_cpg.py`<br>`tests/test_analyzer_attempt_scopes.py` |
