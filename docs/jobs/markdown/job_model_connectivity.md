---
title: "job_model_connectivity — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_model_connectivity"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_model_connectivity — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 1 — Acquire | **Dispatch:** `review_graph` | **Target Access:** `none` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_model_connectivity.md`](../../operations/job_model_connectivity.md) | **PDF Edition:** [`job_model_connectivity.pdf`](../pdf/job_model_connectivity.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_model_connectivity` (`model_connectivity`) |
| **Stage / Subsystem** | Stage 1 (Acquire) / `review inference and guidance` |
| **Execution Mode** | Feed/Net |
| **Steps / Tasks** | 2 steps / 3 tasks (max workers: `1`) |
| **Accepted Inputs** | 0 artifacts (0 required, 0 optional) from 0 upstream producer(s) |
| **Published Datasets** | 1 datasets (0 indexed, 1 artifact-only) |
| **Downstream Consumers** | 1 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | Root (none) |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Can the providers answer for the models this frozen review configuration can use? This gate
publishes fresh availability evidence, including models referenced only by disabled settings,
before target access. It refuses to equate a successful connectivity request with usable review
results, adequate context capacity, or successful execution of any downstream model task.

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

  subgraph UP["Entry Boundary"]
    UP0["Entry Trigger<br/>target_access=none<br/>dispatch=review_graph"]:::up
  end

  subgraph JOB["job_model_connectivity (2 steps · 3 tasks)"]
    ENGINE["job_model_connectivity<br/>Mode: Feed/Net<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>1 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_review_data_indexing<br/>1 artifact(s)"]:::down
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

  subgraph S_connectivity["Step: connectivity"]
    T0["resolve_models<br/>[FEED] W0 · 1w · application"]:::FEED
    T1["verify_models<br/>[FEED] W1 · 1w · application"]:::FEED
  end
  subgraph S_publication["Step: publication"]
    T2["publish_handoff<br/>[SEAL] W2 · 1w · application"]:::SEAL
  end
  T0 --> T1
  T1 --> T2
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: publication"]:::step
  DS0["model_connectivity<br/>appsec-review/model-preflight/1<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `connectivity` (2 tasks)

1. Validate the exact configured task order and bounded timeout; reject the claim if the
   availability callback is not wired.
2. Read and hash-verify the frozen resolved configuration. Traverse registered jobs' nested
   settings for provider/model pairs; omit pending jobs. Mark a pair required when an enabled
   job has an enabled setting. A pair shared with a disabled setting remains required. When a
   required pair uses the provider that the refusal fallback serves, also check each model in
   `[inference].refusal_fallback_models`; those not already required are non-required.
3. Group all pairs by provider and call the availability callback once per provider with sorted,
   distinct model names and the configured timeout.
4. Write `model-connectivity.json` and completion counts. Missing or non-true availability is
   unavailable, not an implicit success. Emit `producer_blocked`, `retryable=True`, for each
   unavailable non-required pair.
5. If any required pair is unavailable, raise `ModelConnectivityBlocked` after retaining the
   diagnostic record; otherwise return verified pairs and the observed gaps. Unexpected callback
   errors propagate rather than inventing a provider answer.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `connectivity.resolve_models` | **FEED** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L72`](../../../src/appsec_review/jobs/job_model_connectivity/job.py#L72) |
| W1 | `connectivity.verify_models` | **FEED** | `1` / `application` | `connectivity.resolve_models` | In-process / undeclared (`T-147`) · [`job.py#L78`](../../../src/appsec_review/jobs/job_model_connectivity/job.py#L78) |

### Step 2: `publication` (1 task)

1. Require `connectivity.verify_models` to finish successfully.
2. Write `model-connectivity-handoff.json` under `out/model_connectivity/` with the verified and
   non-required summaries and the original report reference inside
   `jobs/job_model_connectivity/default/attempt_<NNNN>/`. Do not copy the same gaps into this unit
   again: the runtime streams the observing unit's `appsec-review/producer-gap/1` records to
   `gaps.jsonl`.
3. Write `<16 KB` `status.json` (`appsec-review/instance-status/1`), seal `attempt_<NNNN>/`
   read-only (`chmod a-w`), and atomically flip `current -> attempt_<NNNN>`; no target evidence or
   retrieval index is produced.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `publication.publish_handoff` | **SEAL** | `1` / `application` | `connectivity.verify_models` | In-process / undeclared (`T-147`) · [`job.py#L109`](../../../src/appsec_review/jobs/job_model_connectivity/job.py#L109) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

_No upstream job artifact inputs declared (root / boundary entry job)._

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `model_connectivity` | `publication` | `appsec-review/model-preflight/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `timeout_seconds` | `120` |

### Model Usage & Guidance

This job does call providers: the injected availability checker issues tool-disabled
connectivity requests. It does not choose a review role, persona or security-review task.
Model pairs come from the frozen configuration, not from the absence of a job-level model
declaration in the generated block. The [inference entry point](../../architecture/jobs-and-runtime.md#inference-entry-point-and-model-preflight)
describes the provider boundary; availability is not authorization for downstream tools.

### Epistemic Gaps & Fail Gates

`connectivity.verify_models` streams `producer_blocked` (`appsec-review/producer-gap/1`,
`retryable=True`) with provider/model scope to `gaps.jsonl` only for unavailable **non-required**
pairs. This does not block the review gate, but is still a gap requiring a walk decision, not an
automatically authorized expected gap. Required-model failure raises `ModelConnectivityBlocked`;
its retained report is a rejected attempt diagnostic, not an accepted `current` publication. An
unwired callback, configuration hash mismatch, callback exception or write failure also prevents
acceptance. Framework failure accounting is separate from the provider's report; see
[job interchange](../../architecture/job-interchange.md).

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Verify the frozen configuration hash and enumerate required versus non-required
   pairs independently from enabled job/settings selections. This job has no semantic upstream
   `Artifact` input or target checkout permission.
2. **B. Independent comparison:** Compare the distinct pair count and each required pair's
   response with the provider availability responses retained by this attempt; compare the
   published verified list with those responses, not merely the job's terminal status.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes by cause and
   provider/model scope. Check every non-required failure against the walk's expected-gaps list;
   stop for an unlisted cause. Never accept a required-model rejection as connectivity coverage.
4. **D. Baseline:** After all checks, use `stepwise.py accept` and record the corpus namespace
   and saved baseline containing the pair inventory, response dispositions and gap counts.

### Resume & Invalidation

`always_execute=True` makes this a fresh gate on every graph dispatch, including resume, running
inside a fresh `jobs/job_model_connectivity/default/attempt_<NNNN>/` directory without caching
prior provider availability, sealing `out/` read-only (`chmod a-w`), and atomically flipping
`current -> attempt_<NNNN>`. Its target-independent fingerprint is `none`, and downstream jobs
depend on it via `Job.after` rather than `Job.consumes` so a fresh gate execution alone never
invalidates target-analysis `current` symlinks. Frozen configuration (up to compatible
`[operational.*]` timeout tuning) and normal implementation/validator checks apply under
[jobs and runtime](../../architecture/jobs-and-runtime.md); see
[job-local operational tuning](../../operations/job-tuning.md) and
[jobs-and-runtime](../../architecture/jobs-and-runtime.md#tuning-and-whole-job-recovery-job_model_connectivity).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_model_connectivity/test_dispatch.py`<br>`tests/integration/job_model_connectivity/test_model_connectivity.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_model_connectivity/test_contract.py`<br>`tests/unit/job_model_connectivity/test_job_graph.py`<br>`tests/unit/job_model_connectivity/test_steps.py` |
