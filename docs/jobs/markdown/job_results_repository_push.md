---
title: "job_results_repository_push — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_results_repository_push"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_results_repository_push — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 6 — Validate & Report | **Dispatch:** `review_graph` | **Target Access:** `none` | **Enabled (dev):** `false` | **Canonical Contract:** [`docs/operations/job_results_repository_push.md`](../../operations/job_results_repository_push.md) | **PDF Edition:** not built yet

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_results_repository_push` (`results_repository_push`) |
| **Stage / Subsystem** | Stage 6 (Validate & Report) / `reporting and metrics` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 1 steps / 1 tasks (max workers: `1`) |
| **Accepted Inputs** | 4 artifacts (2 required, 2 optional) from 2 upstream producer(s) |
| **Published Datasets** | 1 datasets (0 indexed, 1 artifact-only) |
| **Downstream Consumers** | 0 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_detailed_finding_report`, `job_openvex_export`, `job_threat_model_report`, `job_final_report_publication` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

`job_results_repository_push` is an opt-in terminal export job (`enabled = false` in the default
recipe) that publishes verified run reports, dossiers, SARIF, OpenVEX, and configuration provenance
from a completed review into a dedicated private results repository. The code accepts one repository
owner only, `ALLOWED_REPOSITORY_OWNER` in
[`settings.py`](../../../src/appsec_review/jobs/job_results_repository_push/settings.py). Any other owner
or organization is refused both at configuration load and at execution time.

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
    UP0["job_final_report_publication<br/>3 artifacts (1 req / 2 opt)<br/>final_report_publications, final_report_sarif +1"]:::up
    UP1["job_final_publication_gate<br/>1 artifacts (1 req / 0 opt)<br/>publication_gate_decisions"]:::up
  end

  subgraph JOB["job_results_repository_push (1 steps · 1 tasks)"]
    ENGINE["job_results_repository_push<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>1 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Terminal Output Surface"]
    DN0["Run Store / Operator Deliverables<br/>(no downstream DAG consumer)"]:::seal
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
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

  subgraph S_publish["Step: publish"]
    T0["push_results<br/>[DET] W0 · 1w · application"]:::DET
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

  PS0["Step: publish"]:::step
  DS0["results_repository_push_receipt<br/>appsec-review/results-repository-push/1<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `publish` (1 task)

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `publish.push_results` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L586`](../../../src/appsec_review/jobs/job_results_repository_push/job.py#L586) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_final_publication_gate` | `publication_gate_decisions` | `appsec-review/final-publication-gate/2` | `required` | `reject` |
| `job_final_report_publication` | `final_report_publications` | `appsec-review/final-report/4` | `required` | `reject` |
| `job_final_report_publication` | `final_report_sarif` | `application/sarif+json;version=2.1.0` | `optional` | `gap` |
| `job_final_report_publication` | `final_report_sarif_accounting` | `appsec-review/sarif-export-result/1` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `results_repository_push_receipt` | `publish` | `appsec-review/results-repository-push/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `branch` | `main` |
| `destination_prefix` | `runs` |
| `enabled` | `false` |
| `max_files` | `10000` |
| `max_single_file_bytes` | `99614720` |
| `max_total_bytes` | `536870912` |
| `repository` | `` |
| `timeout_seconds` | `600` |
| `token_env` | `APPSEC_XBOX_PUSH_TOKEN` |

### Epistemic Gaps & Fail Gates

Missing or failed inputs are recorded as canonical `appsec-review/producer-gap/1` records in `gaps.jsonl`.

### Acceptance Checks (Charter A–D)

Follow `docs/processes/walk-charter.md` checks A–D.

### Resume & Invalidation

A new attempt uploads again. If the content is unchanged, no new commit is made. A failed push doesn't
change the gate, the reports or any finding; restart this job alone, see
[recovery and repair](../../operations/recovery-repair.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | _None declared_ |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_results_repository_push/test_job.py` |
