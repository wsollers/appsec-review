---
title: "job_target_acquisition — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_target_acquisition"]
last reconciled: "6ac17153496cd9541e10b40804bc2f3f25a17d62"
---

# job_target_acquisition — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 1 — Acquire | **Dispatch:** `review_graph` | **Target Access:** `none` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_target_acquisition.md`](../../operations/job_target_acquisition.md) | **PDF Edition:** [`job_target_acquisition.pdf`](../pdf/job_target_acquisition.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_target_acquisition` (`target_acquisition`) |
| **Stage / Subsystem** | Stage 1 (Acquire) / `target acquisition and build` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 3 steps / 3 tasks (max workers: `1`) |
| **Accepted Inputs** | 0 artifacts (0 required, 0 optional) from 0 upstream producer(s) |
| **Published Datasets** | 4 datasets (0 indexed, 4 artifact-only) |
| **Downstream Consumers** | 2 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_image_pin_verification` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

`job_target_acquisition` materializes or re-verifies the configured components of a requested
review system before intake. It answers which pinned source components are available and which
bytes their composed root contains. A system can combine Git, Perforce and supported code-review
exports; it is not necessarily one repository. Acquisition provenance is operational metadata,
not a finding or proof of complete coverage. An existing component is never pulled, replaced or
repaired by this gate. With no requested system, it records non-applicability without changing
the target.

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

  subgraph JOB["job_target_acquisition (3 steps · 3 tasks)"]
    ENGINE["job_target_acquisition<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>4 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_openvex_export<br/>1 artifact(s)"]:::down
    DN1["job_review_data_indexing<br/>4 artifact(s)"]:::down
  end
  UP0 --> ENGINE
  SEAL --> DN0
  SEAL --> DN1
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

  subgraph S_selection["Step: selection"]
    T0["resolve_system<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_acquisition["Step: acquisition"]
    T1["acquire_components<br/>[DET] W1 · 1w · application"]:::DET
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

  PS0["Step: acquisition"]:::step
  PS1["Step: publication"]:::step
  PS2["Step: selection"]:::step
  DS0["target_acquisition<br/>appsec-review/target-acquisition-job/2<br/>(artifact_only)"]:::art
  PS1 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["target_acquisition_plan<br/>appsec-review/target-acquisition-job/2<br/>(artifact_only)"]:::art
  PS2 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["target_acquisition_result<br/>appsec-review/target-acquisition-job/2<br/>(artifact_only)"]:::art
  PS0 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
  DS3["target_acquisition_system_manifest<br/>appsec-review/target-system-acquisition/1<br/>(artifact_only)"]:::art
  PS0 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `selection` (1 task)

1. `resolve_system`: read the requested system selector and the run's frozen configuration.
2. Reject an invalid or unknown system, a target root different from its composed root, or
   invalid topology/settings. These are execution failures, not successful empty acquisitions.
3. Write `TARGET_ACQUISITION_PLAN` (`out/target_acquisition_plan/target-acquisition-plan.json`,
   `appsec-review/target-acquisition-job/2`), binding the configuration digest and selected
   component specifications. Without a selector, write `requested: false`; do not select a default
   system.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `selection.resolve_system` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L125`](../../../src/appsec_review/jobs/job_target_acquisition/job.py#L125) |

### Step 2: `acquisition` (1 task)

1. `acquire_components`: for an unrequested plan, write `NOT_REQUESTED` in the result and return
   terminal status `NOT_APPLICABLE`.
2. Otherwise acquire components concurrently within the configured component bound. Existing
   checkout/record pairs take the verification path; new components are materialized in staging,
   inspected, fingerprinted, and moved into place only after checks succeed.
3. Preserve component-scoped reasons from provider, source, and verification checks, streaming
   `appsec-review/producer-gap/1` records to `gaps.jsonl` (`component_acquisition_failed` as
   `producer_failed`, other path reasons as `producer_reported_gap`, with retry flags as specified
   below).
4. Write `TARGET_ACQUISITION_RESULT` (`out/target_acquisition_result/target-acquisition-result.json`,
   `appsec-review/target-acquisition-job/2`). Copy the composed manifest to
   `TARGET_ACQUISITION_SYSTEM_MANIFEST` (`out/target_acquisition_system_manifest/system-manifest.json`,
   `appsec-review/target-system-acquisition/1`) only when present and its bytes match the reported
   digest.
5. Continue for domain status `COMPLETE` or `PARTIAL`. If no component is available, or acquisition
   was refused, raise `TargetAcquisitionFailed` after retaining the attempt diagnostics. A manifest
   hash race also fails execution before `current` moves.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `acquisition.acquire_components` | **DET** | `1` / `application` | `selection.resolve_system` | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_target_acquisition/job.py#L148) |

### Step 3: `publication` (1 task)

1. `publish_handoff`: write `TARGET_ACQUISITION` (`out/target_acquisition/target-acquisition-handoff.json`,
   `appsec-review/target-acquisition-job/2`) inside
   `jobs/job_target_acquisition/default/attempt_<NNNN>/out/` with the result, optional copied
   manifest, and composed-system identities.
2. Keep canonical gap records streamed by `acquisition.acquire_components` in `gaps.jsonl`;
   publication adds no duplicate gap records.
3. Seal `attempt_<NNNN>` read-only (`chmod a-w`), write compact `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), and atomically flip `current -> attempt_<NNNN>`. The four
   declared `Artifact` outputs are `target_acquisition_plan`, `target_acquisition_result`,
   conditional `target_acquisition_system_manifest`, and `target_acquisition`; the generated
   declarations above are the path/schema authority.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `publication.publish_handoff` | **SEAL** | `1` / `application` | `acquisition.acquire_components` | In-process / undeclared (`T-147`) · [`job.py#L216`](../../../src/appsec_review/jobs/job_target_acquisition/job.py#L216) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

_No upstream job artifact inputs declared (root / boundary entry job)._

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `target_acquisition` | `publication` | `appsec-review/target-acquisition-job/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `target_acquisition_plan` | `selection` | `appsec-review/target-acquisition-job/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `target_acquisition_result` | `acquisition` | `appsec-review/target-acquisition-job/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `target_acquisition_system_manifest` | `acquisition` | `appsec-review/target-system-acquisition/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `enabled` | `true` |

### Epistemic Gaps & Fail Gates

These are source reason labels streamed to `gaps.jsonl` (`appsec-review/producer-gap/1`).
[`path_gap_records`](../../../src/appsec_review/interchange.py) preserves the component/path scope.
Only `component_acquisition_failed` and `component_not_acquired` are marked retryable by this
job. All other reported reasons have `retryable: false`; that is not an advisory or expected-gap
classification. An execution failure is separately represented in `status.json` and `gaps.jsonl`
without advancing `current`.

| Reasons / failure | Condition and walk expectation |
|---|---|
| `component_acquisition_failed` | A component could not be acquired or was refused. Canonical code `producer_failed`, retryable. Resolve the cause before an authorized retry; available siblings do not erase the missing component. |
| `component_not_acquired` | A configured but unselected component is absent. Canonical code `producer_reported_gap`, retryable. The job normally selects every configured component; the acquisition helper also supports explicit subsets. |
| `component_verification_failed`, `unconfigured_system_entry` | Recorded bytes/specifications no longer agree, or the composed root contains an unconfigured entry. Nonretryable reported gaps; preserve the discrepancy for an operator decision. |
| `symlink_materialized_as_text`, `git_lfs_object_not_fetched` | A Git checkout contains a textual link or unresolved LFS pointer rather than the referenced content. Compare the actual materialization, not the expected linked file. |
| `submodule_not_materialized`, `submodule_depth_exceeded`, `submodule_url_missing`, `submodule_url_refused`, `submodule_checkout_failed`, `submodule_commit_mismatch` | Submodule policy, bounds, location, fetch, or identity prevented full materialization. Check each component-relative path and pinned gitlink. |
| `gap_list_truncated` | The provider gap list reached its bound. The retained list is not exhaustive. |
| `perforce_revision_unavailable`, `perforce_symlink_skipped`, `perforce_digest_unverified` | Perforce revision, link materialization, or digest verification was unavailable. Check the retained per-file manifest against the requested changelist. |
| `change_base_unavailable`, `change_diff_failed`, `change_diff_too_large` | A review export cannot supply its complete bounded base-to-head diff. The acquired head is not evidence that change context is complete. |
| `review_approvals_unavailable`, `review_approval_times_unavailable`, `review_commits_truncated`, `review_commit_ids_rejected`, `review_head_not_in_commit_list`, `review_not_merged` | Review metadata is incomplete or does not establish the claimed merged state. Compare provider facts and retained export bounds; do not infer approval or merge. |
| Invalid selector/configuration/root, unavailable whole system, changed manifest bytes | The gate fails before `current` moves rather than publishing empty output. Diagnose the retained `attempt_<NNNN>`; do not classify a failed gate as an advisory gap. |

`target_changed_since_acquisition` belongs to the later intake-record check in the shared
acquisition module, not this gate's successful component-acquisition path.
Any cause absent from the walk's confirmed expected-gap list requires the user's decision.

### Acceptance Checks (Charter A–D)

Apply the [four walk checks](../../processes/walk-charter.md#5-accepting-a-job-the-four-checks):

- **A. Inputs:** bind the frozen configuration digest, selector, component specs, and composed
  target root. `Job.consumes` is empty (`()`); the scheduling predecessor is not a semantic input
  grant.
- **B. Independent comparison:** compare component commits/changelists, component manifest
  hashes, and the composed tree hash in `current/out/` with independently inspected source/host
  truth. For a repeat invocation, confirm existing checkouts were verified rather than fetched or
  edited. For no selector, confirm no acquisition occurred.
- **C. Gaps:** reconcile component results, original path reasons, `gaps.jsonl`, and any
  rejected `attempt_<NNNN>`. Verify the copied manifest digest independently; a partial system is
  not complete just because intake can inspect its root.
- **D. Baseline:** record the explicitly accepted system/component corpus, pins, and expected
  omissions. A changed component set or missing source is not an automatic baseline update.

### Resume & Invalidation

`job_target_acquisition` declares `always_execute=True` and consumes zero upstream `Artifact`s,
running each dispatch in a fresh `jobs/job_target_acquisition/default/attempt_<NNNN>/out/`
directory, sealing it read-only (`chmod a-w`), and atomically flipping `current -> attempt_<NNNN>`.
It re-verifies existing component bytes, recorded specifications, and artifact hashes instead of
fetching newer source; the composed manifest is rewritten only when its canonical contents change
while invocation timestamps/actions go into the verification record. `job_review_intake` binds the
composed tree and acquisition record, so unchanged re-verification does not manufacture a new
source identity, while `--restart-from-job job_target_acquisition` topologically unlinks `current`
on `job_target_acquisition` and downstream consumers without deleting historical `attempt_<NNNN>`
directories. See [jobs and runtime](../../architecture/jobs-and-runtime.md),
[input contracts](../../architecture/job-input-contracts.md), [recovery and repair](../../operations/recovery-repair.md),
[job-local operational tuning](../../operations/job-tuning.md), and
[target-acquisition](../../operations/target-acquisition.md#tuning-and-whole-job-recovery-job_target_acquisition).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_target_acquisition/test_target_acquisition.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_target_acquisition/test_review_evidence.py`<br>`tests/unit/job_target_acquisition/test_signal_termination.py`<br>`tests/unit/job_target_acquisition/test_configuration.py`<br>`tests/unit/job_target_acquisition/test_contract.py`<br>`tests/unit/job_target_acquisition/test_handlers.py`<br>`tests/unit/job_target_acquisition/test_job_graph.py` |
