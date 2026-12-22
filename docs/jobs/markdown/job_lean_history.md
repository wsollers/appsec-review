---
title: "job_lean_history — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_lean_history"]
last reconciled: "5c9ed7fb2b00d37d161e309252a99b0868c28035"
---

# job_lean_history — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 3 — Analyze | **Dispatch:** `review_graph` | **Target Access:** `accepted_evidence` | **Enabled (dev):** `false` | **Canonical Contract:** [`docs/operations/job_lean_history.md`](../../operations/job_lean_history.md) | **PDF Edition:** [`job_lean_history.pdf`](../pdf/job_lean_history.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_lean_history` (`lean_history`) |
| **Stage / Subsystem** | Stage 3 (Analyze) / `scanners and evidence collection` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 1 steps / 1 tasks (max workers: `1`) |
| **Accepted Inputs** | 2 artifacts (0 required, 2 optional) from 1 upstream producer(s) |
| **Published Datasets** | 1 datasets (0 indexed, 1 artifact-only) |
| **Downstream Consumers** | 0 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_lean_formalization` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Use `job_lean_history` to see which declarations need attention after an external contract
changes. For example, a change to the decimal separator affects a coordinate label, not a
duration conversion. **Current means the submitted metadata matches**, not that a declaration
exists, a proof succeeded, or a model is equivalent to source. The job never compiles Lean,
reads target files, follows evidence references, or changes a finding.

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
    UP0["job_lean_formalization<br/>2 artifacts (0 req / 2 opt)<br/>lean_formalization_summary, lean_formalization_coverage"]:::up
  end

  subgraph JOB["job_lean_history (1 steps · 1 tasks)"]
    ENGINE["job_lean_history<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>1 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Terminal Output Surface"]
    DN0["Run Store / Operator Deliverables<br/>(no downstream DAG consumer)"]:::seal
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

  subgraph S_compare["Step: compare"]
    T0["declaration_history<br/>[DET] W0 · 1w · application"]:::DET
  end
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: compare"]:::step
  DS0["lean_history<br/>appsec-review/lean-history/1<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `compare` (1 task)

1. Validate the submission and read only the same run's accepted summary and coverage.
2. Match each declaration to its law and module. Compare its revision, assumptions, package,
   toolchain, law summary, linked excerpt metadata and dependency digests in dependency order.
3. Read the accepted report at
   `runs/<run_id>/jobs/job_lean_history/default/current/out/lean_history/lean-history.json`.
   Check `declarations[].state`, `reasons`, `previous_sha256` and `sha256` together.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `compare.declaration_history` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L47`](../../../src/appsec_review/jobs/job_lean_history/job.py#L47) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_lean_formalization` | `lean_formalization_summary` | `appsec-review/lean-formalization-summary/1` | `optional` | `gap` |
| `job_lean_formalization` | `lean_formalization_coverage` | `appsec-review/lean-formalization-coverage/1` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `lean_history` | `compare` | `appsec-review/lean-history/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `assumptions` | `` |
| `declarations` | `` |
| `enabled` | `false` |

### Epistemic Gaps & Fail Gates

| State | What to do |
| --- | --- |
| `missing` | Supply the missing baseline, law/module, dependency or assumption evidence. |
| `stale` | Review the changed inputs or stale dependency before accepting a new digest. |
| `unknown` | Establish a first comparison point or resolve uncertain evidence or degraded baseline metadata. |
| `current` | No metadata change was detected against the supplied digest. No proof or source verdict follows. |

Each non-current row produces a provenance gap and the job completes with gaps. Missing or
uncertain evidence prevents a usable digest. A first observation with sufficient metadata
has a digest but no prior comparison. Malformed, foreign or ambiguous documents fail validation.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Check the owner, revisions, evidence references and baseline run identity.
2. **B. Independent comparison:** Compare the declared edges to the owner's contract. Changing
   only `decimal` should affect both formatting rows and leave `Duration.toMillis` current.
3. **C. Gaps:** Reconcile each non-current ID with its reasons and the job gap stream.
4. **D. Baseline:** After review, copy each accepted non-null `sha256` into that declaration's
   optional `previous_sha256` in the next submission (64 lowercase hex digits).

### Resume & Invalidation

Keep IDs stable. Bump `revision` when the contract, evidence or declaration changes, including
changes the baseline does not describe. Keep the previous digest until the change is reviewed.
The job does not fetch old runs or automatically accept changes. The runtime reuses or reruns
the whole job; per-declaration comparisons never skip proof work or authorize partial recovery.

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | _None declared_ |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_lean_history/test_history.py` |
