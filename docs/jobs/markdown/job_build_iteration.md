---
title: "job_build_iteration — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_build_iteration"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_build_iteration — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 2 — Understand & Build | **Dispatch:** `internal_transaction` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_build_iteration.md`](../../operations/job_build_iteration.md) | **PDF Edition:** [`job_build_iteration.pdf`](../pdf/job_build_iteration.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_build_iteration` (`build_iteration`) |
| **Stage / Subsystem** | Stage 2 (Understand & Build) / `target acquisition and build` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 1 steps / 1 tasks (max workers: `1`) |
| **Accepted Inputs** | 18 artifacts (14 required, 4 optional) from 5 upstream producer(s) |
| **Published Datasets** | 2 datasets (0 indexed, 2 artifact-only) |
| **Downstream Consumers** | 0 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | Root (none) |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Can one controller-selected build node safely advance the shared workspace from its pinned
input generation to verified products? This internal job performs one bounded transaction and
retains immutable request, receipt and completion evidence. It refuses arbitrary standalone
commands, an unclaimed request, or a mutable ledger entry as proof of successful compilation;
the language-build parent owns review-facing publication.

The [Windows build lane](../../operations/windows-msvc-build.md) is a native build dispatch, not a second
Dagster graph or a general remote-shell operation.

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

  subgraph JOB["job_build_iteration (1 steps · 1 tasks)"]
    ENGINE["job_build_iteration<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>2 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Terminal Output Surface"]
    DN0["Run Store / Operator Deliverables<br/>(no downstream DAG consumer)"]:::seal
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  UP2 --> ENGINE
  UP3 --> ENGINE
  UP4 --> ENGINE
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

  subgraph S_execute["Step: execute"]
    T0["node<br/>[DET] W0 · 1w · cpp_build"]:::DET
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

  PS0["Step: execute"]:::step
  DS0["iteration_records<br/>appsec-review/build-iterations/1<br/>(protected)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["workspace_records<br/>application/json<br/>(protected)"]:::art
  PS0 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `execute` (1 task)

1. Require `iteration_request` in trusted orchestration metadata and resolve upstream `Artifact`
   inputs declared in `Job.consumes` (`ctx.inputs(...)` / `ctx.read_json_inputs(...)`) from
   `jobs/<upstream>/*/current/out/<artifact>/`. The controller's claim is
   `data/build/iterations/pending.json` in the run.
2. Require `pending.json` to name this exact request. Reload the selected configuration layers
   and require their resolved hash to equal the frozen run; verify the target fingerprint in
   the launch path before starting the job.
3. Reconstruct the language-build controller from consumed upstream `Artifact`s. Require request
   run/schema, node, dispatch, graph, configuration, target and product selection to equal the
   current controller selection.
4. Acquire the workspace writer. Revalidate node binding, committed producer generations,
   prerequisite products, readiness and exact interfaces; then begin the attempt against
   the request's generation. A different pending claim or prerequisite cannot be silently used.
5. Execute only the selected generic/JVM/Wasm production adapter, using language-build settings,
   the shared target/install paths and bounded executor leases without arbitrary corpus-dropping
   `artifact_count_limit` or `workspace_file_limit` caps ([T-5275](../../TODO.md)). Retain a receipt
   and immutable prepared record under `out/iteration_records/` before deciding whether products
   can commit.
6. Require `cleanup_complete=True`, a built outcome, receipt status `SUCCEEDED`, no rejected
   artifacts and verified product contracts. This is intentionally a **clean-receipt**
   checkpoint requirement: a gap-status receipt cannot authorize later execution or reuse.
   A built `COMPLETED_WITH_GAPS` receipt causes rollback and a blocked controller state while
   retaining the original build outcome/gaps; it does not create a build-failure diagnosis.
   An older mutable failure pointer is withdrawn, not its immutable diagnostic evidence.
   Actual build and transaction failures still retain diagnosis/evidence and fail the attempt.
   Recovery and reuse enforce the same clean-receipt rule.
7. Commit the product generation under `out/workspace_records/`, write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`) and streaming `gaps.jsonl` (`appsec-review/producer-gap/1`),
   seal `jobs/job_build_iteration/<instance>/attempt_<NNNN>/` read-only (`chmod a-w`), and
   atomically flip `current -> attempt_<NNNN>`. Return the completion reference to the parent
   controller; transaction/workspace artifacts are not a top-level review result.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `execute.node` | **DET** | `1` / `cpp_build` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L150`](../../../src/appsec_review/jobs/job_build_iteration/job.py#L150) |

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
| `iteration_records` | `execute` | `appsec-review/build-iterations/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `workspace_records` | `execute` | `application/json` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

_No job-specific `[jobs.<id>.settings]` keys declared beyond global defaults._

### Epistemic Gaps & Fail Gates

There is no successful job-specific producer-gap fallback in `execute.node`. Missing/mismatched
request, changed configuration/target, absent controller claim, invalid prerequisite products,
failed receipt, product rejection or unconfirmed cleanup raises. The failed framework attempt
streams rejected diagnostic outcomes (`producer_failed` or blocked-task accounting in `gaps.jsonl`,
`appsec-review/producer-gap/1`), not an accepted partial transaction.

The parent `BuildIterations.run` can produce blocked/failed **language-build receipts** for
unavailable images/releases/dispatches, failed dependencies or unsupported topology. Those
legacy reasons and any preserved typed build gaps belong to the controller/parent publication,
not invented causes emitted by this internal job. A failed worker with a prepared receipt
allows rollback only after cleanup is confirmed; without that evidence the workspace stays
held. [Job interchange](../../architecture/job-interchange.md) defines framework outcomes.
Walk acceptance cannot waive an integrity or cleanup failure as an expected missing input.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare the transaction reference with the controller's pending request, request
   binding, frozen configuration and consumed upstream `current` attempt bindings. Confirm only
   this node's selected recipe and product interfaces were supplied.
2. **B. Independent comparison:** Compare raw command/capture evidence with the immutable
   receipt, independently hash committed product bytes, and compare before/after generation
   identities and cleanup evidence. A ledger/completion count alone is insufficient.
3. **C. Gaps:** Inspect rejected framework `gaps.jsonl` outcomes and the parent's per-node receipt,
   keeping them distinct. A failed transaction is not accepted; record the blocking cause and stop
   if it is not covered by the walk's explicit recovery terms.
4. **D. Baseline:** Record the transaction request/completion/product hashes in the job record.
   This internal job has no independent unconditional walk stage: use `stepwise.py accept`
   for the enclosing language-build result after its checks, recording that corpus namespace
   and saved baseline rather than inventing a separate internal-job acceptance.

### Resume & Invalidation

`always_execute=True` ensures `ResumePlanner` never substitutes an older `current` symlink for a
newly claimed transaction. `iteration_input_identity` hashes the exact verified pending request
reference (or explicit absence). Each dispatched transaction executes in a fresh
`jobs/job_build_iteration/<instance>/attempt_<NNNN>/` directory, seals `out/` read-only
(`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`; topological `--restart-from-job`
unlinks `current` on `job_build_iteration` and transitive descendants while keeping historical
`attempt_<NNNN>` directories intact. Transaction state lives in `BuildIterations`, where
`NodeBinding` binds source, topology, configuration, recipe, image/toolchain, upstream product
hashes, execution identity and output/selection policy. Crash recovery can finish indexing an
already committed verified product; it cannot turn an uncommitted prepared receipt into success.
See [jobs and runtime](../../architecture/jobs-and-runtime.md),
[job-local operational tuning](../../operations/job-tuning.md) and [language-build](../../operations/language-build.md#tuning-and-whole-job-recovery-job_build_iteration).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_build_iteration/test_controller_recovery.py`<br>`tests/integration/job_build_iteration/test_build_recipe_replay.py`<br>`tests/integration/job_build_iteration/test_build_iteration_executor.py`<br>`tests/integration/job_build_iteration/test_build_iteration_cli.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_build_iteration/test_admission.py`<br>`tests/unit/job_build_iteration/test_contract.py`<br>`tests/unit/job_build_iteration/test_continuity.py`<br>`tests/unit/job_build_iteration/test_diagnostic_tail.py`<br>`tests/unit/job_build_iteration/test_manual_dispatch.py`<br>`tests/unit/job_build_iteration/test_native_products.py`<br>`tests/unit/job_build_iteration/test_job_graph.py`<br>`tests/unit/job_build_iteration/test_controller.py`<br>`tests/unit/job_build_iteration/test_executor_capture.py`<br>`tests/unit/job_build_iteration/test_workspace_resume.py`<br>`tests/unit/runtime/test_wave3_contracts.py` |
