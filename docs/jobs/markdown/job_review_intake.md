---
title: "job_review_intake — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_review_intake"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_review_intake — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 1 — Acquire | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_review_intake.md`](../../operations/job_review_intake.md) | **PDF Edition:** [`job_review_intake.pdf`](../pdf/job_review_intake.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_review_intake` (`review_intake`) |
| **Stage / Subsystem** | Stage 1 (Acquire) / `target acquisition and build` |
| **Execution Mode** | Feed/Net + Deterministic |
| **Steps / Tasks** | 5 steps / 10 tasks (max workers: `1`) |
| **Accepted Inputs** | 0 artifacts (0 required, 0 optional) from 0 upstream producer(s) |
| **Published Datasets** | 3 datasets (0 indexed, 3 artifact-only) |
| **Downstream Consumers** | 14 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_target_acquisition` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

What exact target, configuration layers and pre-existing binary publications does this review
start from? Intake publishes a run binding and bounded inventory coverage, together with model
readiness evidence. It refuses empty bounded-text intake, changed source identities and unusable
required binary publications; it does not acquire targets, decompile binaries or establish that
the accepted inventory covers all target behavior.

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
    UP0["Entry Trigger<br/>target_access=checkout<br/>dispatch=review_graph"]:::up
  end

  subgraph JOB["job_review_intake (5 steps · 10 tasks)"]
    ENGINE["job_review_intake<br/>Mode: Feed/Net + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>3 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_binary_evidence_indexing<br/>2 artifact(s)"]:::down
    DN1["job_build_iteration<br/>3 artifact(s)"]:::down
    DN2["job_codeql_analysis<br/>3 artifact(s)"]:::down
    DN3["job_evidence_collection<br/>1 artifact(s)"]:::down
    DN4["job_language_build<br/>3 artifact(s)"]:::down
    DN5["job_lean_formalization<br/>1 artifact(s)"]:::down
    DN6["job_openvex_export<br/>1 artifact(s)"]:::down
    DN7["job_project_build<br/>3 artifact(s)"]:::down
    DN8["job_review_data_indexing<br/>3 artifact(s)"]:::down
    DN9["job_review_prioritization<br/>3 artifact(s)"]:::down
    DN10["job_source_history_analysis<br/>3 artifact(s)"]:::down
    DN11["job_target_analysis_plan<br/>3 artifact(s)"]:::down
    DN_MORE["+2 more downstream jobs"]:::down
  end
  UP0 --> ENGINE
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

  subgraph S_binary_evidence["Step: binary_evidence"]
    T0["resolve_publications<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_model_preflight["Step: model_preflight"]
    T1["resolve_models<br/>[DET] W0 · 1w · application"]:::DET
    T2["verify_models<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_prepare_target["Step: prepare_target"]
    T3["resolve_target<br/>[DET] W0 · 1w · application"]:::DET
    T4["validate_target<br/>[DET] W1 · 1w · application"]:::DET
    T5["fingerprint_target<br/>[DET] W2 · 1w · application"]:::DET
  end
  subgraph S_resolve_configuration["Step: resolve_configuration"]
    T6["fetch_config<br/>[FEED] W0 · 1w · application"]:::FEED
    T7["resolve_layers<br/>[DET] W1 · 1w · application"]:::DET
    T8["freeze_config<br/>[DET] W2 · 1w · application"]:::DET
  end
  subgraph S_publish_intake["Step: publish_intake"]
    T9["publish_handoff<br/>[SEAL] W3 · 1w · application"]:::SEAL
  end
  T1 --> T2
  T4 --> T5
  T3 --> T4
  T2 --> T9
  T8 --> T9
  T5 --> T9
  T0 --> T9
  T7 --> T8
  T6 --> T7
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: binary_evidence"]:::step
  PS1["Step: model_preflight"]:::step
  PS2["Step: publish_intake"]:::step
  DS0["binary_evidence<br/>appsec-review/binary-evidence-intake/1<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["model_preflight<br/>appsec-review/model-preflight/1<br/>(artifact_only)"]:::art
  PS1 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["review_intake<br/>appsec-review/review-intake/1<br/>(artifact_only)"]:::art
  PS2 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `binary_evidence` (1 task)

1. Resolve each configured binary in the content-addressed publication store. Verify its
   publication and compare processor, compiler specification, loader and debug-symbol hash
   with the configured request.
2. Reject an unusable required publication. For an optional unavailable publication, retain
   `binary_decompilation_unavailable` as payload detail and emit `input_unavailable`,
   `retryable=True`, scoped to the binary ID.
3. Record external observations only for resolved publications; write
   `out/binary_evidence/binary-evidence.json` with manifest identities and publication coverage.
   Never invoke Ghidra here.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `binary_evidence.resolve_publications` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L518`](../../../src/appsec_review/jobs/job_review_intake/job.py#L518) |

### Step 2: `model_preflight` (2 tasks)

1. Hash-verify the resolved configuration; classify configured model pairs using enabled
   jobs and model settings, then check every distinct pair once per provider.
2. In the wired production path, write `out/model_preflight/model-preflight.json`; unavailable
   non-required pairs become `producer_blocked`, `retryable=True`. Raise `ModelPreflightBlocked`
   for any unavailable required pair, after retaining the report. The configured refusal fallback
   models are checked too when a required model uses their provider; an unavailable one is the same
   retryable gap and never blocks the review.
3. A directly constructed fixture without a callback returns `NOT_APPLICABLE` and a reason;
   this is not the hard gate's behavior and is not evidence that a provider was checked.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `model_preflight.resolve_models` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L304`](../../../src/appsec_review/jobs/job_review_intake/job.py#L304) |
| W1 | `model_preflight.verify_models` | **DET** | `1` / `application` | `model_preflight.resolve_models` | In-process / undeclared (`T-147`) · [`job.py#L310`](../../../src/appsec_review/jobs/job_review_intake/job.py#L310) |

### Step 3: `prepare_target` (3 tasks)

1. Resolve the supplied target directory. Inventory its files with the configured exclusions. There
   is no limit on the number of files or their total size; a file larger than
   `[inventory].max_file_bytes` (`67108864`) is a named `file_too_large` gap. Record omitted
   paths, asset exclusions and discovery counts. Perforce client files are left out and only counted.
2. If no bounded text files remain, raise `TargetIntakeError`. Convert non-policy inventory
   omissions to path-scoped records without discarding the raw coverage detail.
3. Recompute `source_fingerprint` and require equality with the planning fingerprint. Despite
   the output's legacy algorithm label, the helper hashes all regular non-VCS target bytes
   and symlink identities, including catalog-excluded bytes.
4. If a matching acquisition record exists (or `job_target_acquisition` published `current`
   `Artifact`s), copy its verified manifest into this attempt and record the external acquisition
   identity. Absence of such a record is not an instruction to acquire a target.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `prepare_target.resolve_target` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L494`](../../../src/appsec_review/jobs/job_review_intake/job.py#L494) |
| W1 | `prepare_target.validate_target` | **DET** | `1` / `application` | `prepare_target.resolve_target` | In-process / undeclared (`T-147`) · [`job.py#L498`](../../../src/appsec_review/jobs/job_review_intake/job.py#L498) |
| W2 | `prepare_target.fingerprint_target` | **DET** | `1` / `application` | `prepare_target.validate_target` | In-process / undeclared (`T-147`) · [`job.py#L510`](../../../src/appsec_review/jobs/job_review_intake/job.py#L510) |

### Step 4: `resolve_configuration` (3 tasks)

1. Read the base source identity from the frozen configuration manifest.
2. Require the host-pins layer last. Verify its bytes/hash/document; verify profile and optional
   capacity-overlay identities, order and allowed override keys, then the optional local-exclusions
   layer, which must follow them. Reject inconsistent layers. If `job_results_repository_push` is
   enabled, its token environment variable must be non-empty. In the wired production path, verify the
   Docker daemon and image of every configured Windows build script, within 30 seconds each.
3. Return the run-owned TOML path/hash and verified layers from `freeze_config`; do not replace
   the run's configuration with current host files.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `resolve_configuration.fetch_config` | **FEED** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L345`](../../../src/appsec_review/jobs/job_review_intake/job.py#L345) |
| W1 | `resolve_configuration.resolve_layers` | **DET** | `1` / `application` | `resolve_configuration.fetch_config` | In-process / undeclared (`T-147`) · [`job.py#L356`](../../../src/appsec_review/jobs/job_review_intake/job.py#L356) |
| W2 | `resolve_configuration.freeze_config` | **DET** | `1` / `application` | `resolve_configuration.resolve_layers` | In-process / undeclared (`T-147`) · [`job.py#L487`](../../../src/appsec_review/jobs/job_review_intake/job.py#L487) |

### Step 5: `publish_intake` (1 task)

1. Require configuration, target fingerprint, preflight and binary-resolution results.
2. Write `out/review_intake/review-intake.json` linking those records. Stream inventory,
   acquisition, binary, and preflight `appsec-review/producer-gap/1` records to `gaps.jsonl`.
3. Seal `jobs/job_review_intake/default/attempt_<NNNN>/` read-only (`chmod a-w`), write `<16 KB`
   `status.json` (`appsec-review/instance-status/1`), and atomically flip
   `jobs/job_review_intake/default/current -> attempt_<NNNN>`, retaining raw acquisition/coverage
   facts rather than interpreting target content as instructions.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `publish_intake.publish_handoff` | **SEAL** | `1` / `application` | `model_preflight.verify_models`, `resolve_configuration.freeze_config`, `prepare_target.fingerprint_target`, `binary_evidence.resolve_publications` | In-process / undeclared (`T-147`) · [`job.py#L558`](../../../src/appsec_review/jobs/job_review_intake/job.py#L558) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

_No upstream job artifact inputs declared (root / boundary entry job)._

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `binary_evidence` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `model_preflight` | `model_preflight` | `appsec-review/model-preflight/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `review_intake` | `publish_intake` | `appsec-review/review-intake/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `model_preflight.timeout_seconds` | `120` |

### Model Usage & Guidance

The wired preflight calls provider availability checks, with no review role or persona.
It uses the same enabled-pair policy as [model connectivity](../../operations/job_model_connectivity.md), but
intake itself is reusable and is not the always-fresh gate. A passing response does not imply
any review prompt, inference budget or downstream task has been exercised.

### Epistemic Gaps & Fail Gates

`coverage_gap_records` excludes `excluded_directory`; configured path/asset exclusions are
recorded policy, not lost-coverage gaps. Remaining inventory reasons include
`symlink_excluded`, `non_regular_descriptor`, `path_too_long`, `file_too_large` and
`inventory_bound_reached`. They stream to `gaps.jsonl` as `appsec-review/producer-gap/1` records
with `producer_reported_gap`, `retryable=False`, at target validation and publication. They still
describe unreviewed content; false does not mean advisory.

At publication, acquisition reason `component_acquisition_failed` becomes `producer_failed`.
That reason, `component_not_acquired` and `target_changed_since_acquisition` have
`retryable=True`; other acquisition reasons retain `producer_reported_gap` with false.
Optional binary failures emit `input_unavailable` with true; disabled-only and refusal-fallback
model failures emit `producer_blocked` with true. Required binary/model failures, changed target/configuration,
invalid manifests and publication errors fail the attempt before `current` is updated instead of
publishing a successful gap result. See [job interchange](../../architecture/job-interchange.md) for
canonical accounting. No known omission is automatically on a walk's expected-gaps list.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Match frozen layer hashes, target fingerprint, acquisition observation and
   binary manifest observations to the claim's external selections. Distinguish an absent
   acquisition record from a supplied manifest that failed integrity.
2. **B. Independent comparison:** Compare accepted file count/bytes, omitted-path counts and
   descriptor counts with a separate target listing under the same policy. Independently
   hash the target and configured binary/request identities; compare preflight pairs with
   retained provider responses. Record each unverified quantity.
3. **C. Gaps:** Read `gaps.jsonl` (`appsec-review/producer-gap/1`), group by cause and
   path/binary/model, and reconcile repeated inventory observations rather than summing copies as
   separate missing files. Classify real omissions and stop for causes not approved in the walk.
4. **D. Baseline:** After checks A–C, use `stepwise.py accept` and record corpus namespace and
   baseline for target/configuration identities, inventory counts and external selections under
   `jobs/job_review_intake/default/current/out/`.

### Resume & Invalidation

Each execution runs inside a fresh `jobs/job_review_intake/default/attempt_<NNNN>/` directory
without transplanting failed-attempt unit outputs, sealing `REVIEW_INTAKE`, `BINARY_EVIDENCE`, and
`MODEL_PREFLIGHT` read-only (`chmod a-w`) and atomically flipping `current -> attempt_<NNNN>`.
`external_input_identity` binds the selected acquisition manifest hash/schema and every binary's
binary/manifest identity (or explicit unavailable/not-applicable selection), while
`source_fingerprint` hashes all regular non-VCS target bytes and symlink identities.

Running `--restart-from-job` on `job_review_intake` invokes `prepare_topological_restart`,
unlinking `current` on `job_review_intake` and every transitive downstream job in the review graph
while preserving historical `attempt_<NNNN>` directories for forensics. See
[jobs and runtime](../../architecture/jobs-and-runtime.md), [recovery and repair](../../operations/recovery-repair.md)
and [job-local operational tuning](../../operations/job-tuning.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_review_intake/test_model_preflight.py`<br>`tests/integration/job_review_intake/test_review_intake.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_review_intake/test_binary_evidence.py`<br>`tests/unit/job_review_intake/test_configuration.py`<br>`tests/unit/job_review_intake/test_contract.py`<br>`tests/unit/job_review_intake/test_models.py`<br>`tests/unit/job_review_intake/test_target.py` |
