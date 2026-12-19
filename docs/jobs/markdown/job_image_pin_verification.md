---
title: "job_image_pin_verification — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "images and deployment"
status: "current"
jobs: ["job_image_pin_verification"]
last reconciled: "6ac17153496cd9541e10b40804bc2f3f25a17d62"
---

# job_image_pin_verification — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 1 — Acquire | **Dispatch:** `review_graph` | **Target Access:** `none` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_image_pin_verification.md`](../../operations/job_image_pin_verification.md) | **PDF Edition:** [`job_image_pin_verification.pdf`](../pdf/job_image_pin_verification.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_image_pin_verification` (`image_pin_verification`) |
| **Stage / Subsystem** | Stage 1 (Acquire) / `images and deployment` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 3 steps / 3 tasks (max workers: `1`) |
| **Accepted Inputs** | 0 artifacts (0 required, 0 optional) from 0 upstream producer(s) |
| **Published Datasets** | 1 datasets (0 indexed, 1 artifact-only) |
| **Downstream Consumers** | 1 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_model_connectivity` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Do the images selected by the frozen review configuration resolve on their selected daemon to their
expected identities? This pre-intake gate publishes expected/observed image bindings and stops
on missing, moved or uninspectable images. It does not build, pull or re-pin images, prove tool
behavior, or substitute an image-ID comparison for signature verification.
With the [optional Windows build profile](../../operations/windows-msvc-build.md), the MSVC tag is inspected
on its named Docker context, never by looking up a same-named image on the Linux daemon.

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

  subgraph JOB["job_image_pin_verification (3 steps · 3 tasks)"]
    ENGINE["job_image_pin_verification<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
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

  subgraph S_selection["Step: selection"]
    T0["resolve_pins<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_verification["Step: verification"]
    T1["inspect_images<br/>[DET] W1 · 1w · owasp_verification"]:::DET
  end
  subgraph S_publication["Step: publication"]
    T2["publish_handoff<br/>[SEAL] W2 · 1w · application"]:::SEAL
  end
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

  PS0["Step: publication"]:::step
  DS0["image_pin_verification<br/>appsec-review/image-pin-verification/1<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `selection` (1 task)

1. Validate task order, typed settings and the presence of the inspection runner.
2. Read `containers/catalog.toml`, frozen `resolved.json` and frozen `host-pins.toml`.
   Verify the host-file hash and parsed document against `configuration_host_pins`; reject
   mismatches or an empty pin selection.
3. Select enabled non-manual catalog images, image references in enabled jobs and enabled
   telemetry PDF rendering. A manual image can still be selected through a job reference.
   Enabled CodeQL also selects every declared preinstalled build/runtime ID. Validate the
   declarations and their agreement with the frozen host document; absence or corruption is an
   input failure, not an empty selection. An explicit empty list is valid but makes no
   preinstalled-runtime readiness claim.
4. Write `image-pin-plan.json` with catalog, configuration and host-binding hashes plus each
   reference's source, tag and expected ID. Exact-ID selections retain `tag: null` and their
   immutable `image_id`; gate inspection uses that ID directly, without substituting a tag.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `selection.resolve_pins` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L87`](../../../src/appsec_review/jobs/job_image_pin_verification/job.py#L87) |

### Step 2: `verification` (1 task)

1. Inspect each distinct (Docker context, tag or exact ID) once through `inspect_image`, using its fixed command
   timeout. Preserve separate results for references sharing an inspection argument, including
   different declaration fields or tags expecting different IDs.
2. Classify valid daemon output as `matched`, `mismatched`, or `present` when the selected
   catalog row has no expected ID. Classify missing images separately from timeout, malformed
   output, command failure and operating-system inspection errors.
3. Write `image-pin-verification.json`. For every nonpassing reference, retain
   `producer_blocked`, `retryable=True`, scoped to its configuration/catalog source.
4. If any reference is nonpassing, emit failure diagnostics and raise
   `ImagePinVerificationFailed`; do not reach accepted publication.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `verification.inspect_images` | **DET** | `1` / `owasp_verification` | `selection.resolve_pins` | In-process / undeclared (`T-147`) · [`job.py#L154`](../../../src/appsec_review/jobs/job_image_pin_verification/job.py#L154) |

### Step 3: `publication` (1 task)

1. Require successful `verification.inspect_images`.
2. Write `image-pin-verification-handoff.json` under `out/image_pin_verification/` with the
   verification reference and selected expected/observed IDs inside
   `jobs/job_image_pin_verification/default/attempt_<NNNN>/`.
3. Write `<16 KB` `status.json` (`appsec-review/instance-status/1`) with `SUCCEEDED` and zero
   gaps, seal `attempt_<NNNN>/` read-only (`chmod a-w`), and atomically flip
   `current -> attempt_<NNNN>`. Framework or publication failure is not a successful gate.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `publication.publish_handoff` | **SEAL** | `1` / `application` | `verification.inspect_images` | In-process / undeclared (`T-147`) · [`job.py#L189`](../../../src/appsec_review/jobs/job_image_pin_verification/job.py#L189) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

_No upstream job artifact inputs declared (root / boundary entry job)._

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `image_pin_verification` | `publication` | `appsec-review/image-pin-verification/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `enabled` | `true` |

### Epistemic Gaps & Fail Gates

The explicit diagnostic cause is `producer_blocked` for `missing`, `mismatched` and
`inspect_failed` pin results, with `retryable=True`. These records live in the failed
verification artifact; they are not permission to publish an accepted `current` attempt with
missing tooling. The runtime can separately account for the failed task in rejected diagnostics.
Input identity and configuration errors raise before verification; no invented pin result
stands in for an unreadable input. `present` is a passing unpinned-row status in `verify_pins`,
not evidence of an exact pin match. A walk must investigate that distinction rather than
asserting all passing rows were pinned. Any failure requires an operator decision under the
walk's terms; image repair and re-pinning are not actions performed by this job.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare the selected reference set against the enabled non-manual catalog,
   enabled job/report references and enabled CodeQL preinstalled build/runtime declarations;
   verify the frozen host-pins hash. Confirm there is no target or upstream payload consumption;
   `job_model_connectivity` is a scheduling predecessor (`Job.after`).
2. **B. Independent comparison:** Compare each expected ID with a separately recorded daemon
   inspection, including distinct tag count versus reference count. Identify any `present`
   row without an expected ID explicitly.
3. **C. Gaps:** Reconcile canonical outcomes and retained failed-pin diagnostics by reference.
   Missing, moved and uninspectable images are tooling failures, not clean coverage or
   advisory absences; a rejected attempt cannot satisfy this check.
4. **D. Baseline:** Once the gate passes and the comparisons are recorded, use
   `stepwise.py accept`; record corpus namespace and saved baseline of selected references,
   observed IDs and statuses.

### Resume & Invalidation

The gate always executes (`always_execute=True`), is target-independent (`none`), and is wired via
`Job.after` rather than semantic `Job.consumes` so a fresh gate execution does not invalidate
downstream target-analysis `current` symlinks; each dispatch runs inside a fresh
`jobs/job_image_pin_verification/default/attempt_<NNNN>/` directory without persistent image
caching or unit salvage, seals `out/` read-only (`chmod a-w`), and atomically flips
`current -> attempt_<NNNN>`. A resumed dispatch re-inspects the daemon; changed host bindings do
not rewrite a frozen run configuration. Follow [host bindings](../../operations/image-pin-verification.md#frozen-configuration)
for configuration changes, [jobs and runtime](../../architecture/jobs-and-runtime.md) for
`ResumePlanner` identity, [job-local operational tuning](../../operations/job-tuning.md) and
[image-pin-verification](../../operations/image-pin-verification.md#tuning-and-whole-job-recovery-job_image_pin_verification).
Signing and launch enforcement are unchanged, and bulk-signing `skipped_absent` policy never makes
a missing image pass this readiness gate.

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_image_pin_verification/test_host_pins.py`<br>`tests/integration/job_image_pin_verification/test_image_pin_verification.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_image_pin_verification/test_configuration.py`<br>`tests/unit/job_image_pin_verification/test_contract.py`<br>`tests/unit/job_image_pin_verification/test_host_pins.py`<br>`tests/unit/job_image_pin_verification/test_image_pin_update.py`<br>`tests/unit/job_image_pin_verification/test_job_graph.py`<br>`tests/unit/job_image_pin_verification/test_pins.py`<br>`tests/unit/job_image_pin_verification/test_update_boundaries.py`<br>`tests/unit/job_image_pin_verification/test_signing_selection.py`<br>`tests/signing/test_cli.py::test_pinned_images_adds_id_only_and_image_tag_pins_of_enabled_jobs` |
