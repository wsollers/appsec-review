---
title: "job_build_environment_analysis — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_build_environment_analysis"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_build_environment_analysis — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 2 — Understand & Build | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_build_environment_analysis.md`](../../operations/job_build_environment_analysis.md) | **PDF Edition:** [`job_build_environment_analysis.pdf`](../pdf/job_build_environment_analysis.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_build_environment_analysis` (`build_environment_analysis`) |
| **Stage / Subsystem** | Stage 2 (Understand & Build) / `target acquisition and build` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 1 steps / 2 tasks (max workers: `1`) |
| **Accepted Inputs** | 7 artifacts (7 required, 0 optional) from 1 upstream producer(s) |
| **Published Datasets** | 1 datasets (0 indexed, 1 artifact-only) |
| **Downstream Consumers** | 6 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_target_catalog` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

What environment declarations can be read statically from the accepted setup scripts without
executing them? This job publishes redacted, source-resolving literal/unknown declarations and
bounded coverage for planning. It refuses to identify those declarations as the effective build
environment, native compiler target proof, or evidence that arbitrary shell syntax was evaluated.
For [Windows MSVC](../../operations/windows-msvc-build.md), the environment contract carries the enabled operator
profile separately from those source declarations. It does not measure Windows tool availability.

Current environment consumers resolve both `build_environment` and `catalog_documents` through
declared `Job.consumes` `Artifact` contracts (`jobs/<upstream>/*/current/out/<artifact>/`). Each
published `attempt_<NNNN>/` directory is sealed read-only (`chmod a-w`) before the atomic
`current -> attempt_<NNNN>` flip, isolating consumers from unsealed in-flight attempts without
mutable pointer JSON files or read-receipt ledgers ([T-5275](../../TODO.md)). Explicit optional-prior
evidence resolves its separately admitted exact digest; hash, path-containment and source checks
still apply before stale prior evidence is reported unavailable.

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
  end

  subgraph JOB["job_build_environment_analysis (1 steps · 2 tasks)"]
    ENGINE["job_build_environment_analysis<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>1 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_build_iteration<br/>1 artifact(s)"]:::down
    DN1["job_language_build<br/>1 artifact(s)"]:::down
    DN2["job_post_build_security_assessment<br/>1 artifact(s)"]:::down
    DN3["job_project_build<br/>1 artifact(s)"]:::down
    DN4["job_review_data_indexing<br/>1 artifact(s)"]:::down
    DN5["job_target_analysis_plan<br/>1 artifact(s)"]:::down
  end
  UP0 --> ENGINE
  SEAL --> DN0
  SEAL --> DN1
  SEAL --> DN2
  SEAL --> DN3
  SEAL --> DN4
  SEAL --> DN5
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

  subgraph S_environment_analysis["Step: environment_analysis"]
    T0["analyze_scripts<br/>[DET] W0 · 1w · application"]:::DET
    T1["publish_handoff<br/>[SEAL] W1 · 1w · application"]:::SEAL
  end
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

  PS0["Step: environment_analysis"]:::step
  DS0["build_environment<br/>appsec-review/build-environment-analysis/1<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `environment_analysis` (2 tasks)

1. Validate the single step's task order and typed settings; reject attempts to exceed supported
   parser ceilings.
2. Load the published catalog via `Job.consumes` (`jobs/job_target_catalog/*/current/out/`) and
   require its source fingerprint to match the claim. Require target containment; select sorted
   accepted `.sh`, `.bash`, `.bat` and `.cmd` paths with environment/setup/setvars/bootstrap stems.
   Environment analysis and planning share the public catalog-owned
   [`load_accepted_catalog`](../../../src/appsec_review/jobs/job_target_catalog/reader.py) reader.
   It resolves declared `catalog_documents` `Artifact` paths from
   `jobs/job_target_catalog/*/current/out/catalog_documents/` (`ctx.inputs(...)` /
   `ctx.read_json_inputs(...)`) and validates catalog/child hashes, path containment, schemas and
   source agreement. The reader accepts up to 512 MiB for the catalog and for each of its child
   documents. This is bounded `Artifact` reader verification, not a grant to read target artifact payloads.
3. Traverse only bounded literal source references to accepted script paths: shell `source`/`.`
   are case-sensitive; batch `call`/`@call` are case-insensitive. Unsupported cross-dialect
   commands produce statement gaps, not source edges. Enforce
   script count, bytes, source depth, assignment count and internal deadline. Never execute
   scripts or discover new paths outside the accepted inventory.
4. Verify each read against its accepted hash. Recognize shell bare/`export` assignments with
   case-sensitive keywords, and batch `set`/`@set` assignments with case-insensitive keywords.
   Cross-dialect forms produce unsupported-statement gaps, not declarations. Dynamic syntax,
   conditions (including shell `until` and batch `@if`) and invocation-dependent sourcing keep
   values unknown. Backslash shell continuations and caret batch continuations taint the script;
   continued lines are not independent assignments or source references. This is not a syntax
   validator or a claim that arbitrary statements have been interpreted.
   Propagate sourcing uncertainty to already scheduled or inspected scripts even at script-count
   or source-depth limits, without another read or traversal slot. Only new reads consume slots;
   a blocked new source reference still produces a bound gap.
5. Redact sensitive names and credential-bearing URLs. Keep raw source hashes and line
   locations; do not publish raw script text or claim a redacted value is known.
6. Validate the environment document's closed schema and coverage invariants. Write bounded
   `build-environment.json` under `out/build_environment/`, stream deduplicated reason strings as
   canonical `appsec-review/producer-gap/1` (`producer_reported_gap`) records to `gaps.jsonl`,
   write `<16 KB` `status.json` (`appsec-review/instance-status/1`) with `COMPLETED_WITH_GAPS`
   when any remain, seal `jobs/job_build_environment_analysis/default/attempt_<NNNN>/` read-only
   (`chmod a-w`), and atomically flip `current -> attempt_<NNNN>`.
7. Missing/changed accepted files, a reader violating its byte contract, a catalog source
   mismatch or oversized publication raise `BuildEnvironmentAnalysisFailed`, not partial success.
   Earlier catalog loader failures retain their shared `ValueError` or integrity exception; they
   are not translated into the job-specific class.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `environment_analysis.analyze_scripts` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L425`](../../../src/appsec_review/jobs/job_build_environment_analysis/job.py#L425) |
| W1 | `environment_analysis.publish_handoff` | **SEAL** | `1` / `application` | `environment_analysis.analyze_scripts` | In-process / undeclared (`T-147`) · [`job.py#L461`](../../../src/appsec_review/jobs/job_build_environment_analysis/job.py#L461) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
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
| `build_environment` | `environment_analysis` | `appsec-review/build-environment-analysis/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `deadline_seconds` | `180` |
| `enabled` | `true` |
| `max_assignments` | `500000` |
| `max_depth` | `32` |
| `max_script_bytes` | `4194304` |
| `max_scripts` | `20000` |

### Epistemic Gaps & Fail Gates

At `environment_analysis.publish_handoff`, `gap_records` streams every bounded analysis reason to
`gaps.jsonl` (`appsec-review/producer-gap/1`) as `producer_reported_gap`, `retryable=False`;
script-path reasons retain their original case-sensitive path as `scope_id`, including root-level
uppercase script extensions. Global reasons have no scope. This parser's declarations are advisory
by design, but the missing coverage still needs a walk decision.

| Reason in the artifact | Emission condition |
| --- | --- |
| `script_count_exhausted`, `assignment_count_exhausted`, `internal_environment_deadline` | Selection, assignment or internal elapsed-time bound reached. |
| `script_byte_bound`, `source_depth_or_script_bound`, `declaration_value_byte_bound` | Script, traversal or literal-value bound prevents complete interpretation. |
| `unsupported_script_encoding`, `unsupported_script_statement` | Bytes or statements fall outside the static grammar. |
| `unresolved_script_context_or_condition`, `unresolved_sourcing`, `unresolved_declaration_value` | Invocation context, reference or value cannot be established statically. |
| PowerShell unsupported statement | An accepted `.ps1` file exists; it is not interpreted. |

Sensitive declarations have `status=redacted` and no value; redaction is not itself a fabricated
parser gap. No selected scripts and no gaps is `not_applicable` within the accepted inventory,
not a whole-target absence claim. Unexpected errors, framework deadlines or killed tasks are
failed attempts rather than the parser's named internal deadline. Canonical failure handling is
defined in [job interchange](../../architecture/job-interchange.md).

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare the consumed `job_target_catalog` `current` attempt identity, artifact
   and source hashes with the claim. Confirm every inspected and sourced path belongs to that
   accepted inventory.
2. **B. Independent comparison:** Count eligible scripts and declared assignments from source
   lines without executing them. Compare inspected/omitted counts, source hashes and sample
   line numbers; check that a conditional/sourced assignment remains unknown and sensitive
   content is absent from the published document.
3. **C. Gaps:** Group canonical `gaps.jsonl` records by reason and script scope; compare exhaustion
   counts with actual eligible scripts/assignments. Unsupported PowerShell or dynamic syntax is a
   coverage cost, not automatically an expected gap. Stop on unlisted causes.
4. **D. Baseline:** After acceptance checks, run `stepwise.py accept` and record corpus namespace
   and saved baseline of script/declaration counts, coverage and redaction dispositions.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_build_environment_analysis/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256` (including the static `RULES` identity and effective parser bounds up to
compatible `[operational.*]` tuning), `input_identity`, and the upstream `job_target_catalog`
`current` attempt match ([jobs and runtime](../../architecture/jobs-and-runtime.md)). Topological
`--restart-from-job` unlinks `current` on `job_build_environment_analysis` and all transitive
descendants while preserving historical `attempt_<NNNN>` directories and valid upstream `*/current`
symlinks; any rerun executes in full inside a fresh `attempt_<NNNN>/` directory with no per-script
persistent cache, seals `out/` read-only (`chmod a-w`), and atomically flips
`current -> attempt_<NNNN>`. Planner reuse additionally rechecks the signed environment availability
contract and exact reference: stale deliberately optional prior evidence becomes unavailable;
missing or changed expected-current evidence blocks planning. See
[job-local operational tuning](../../operations/job-tuning.md) and
[build-environment-analysis](../../operations/build-environment-analysis.md#tuning-and-whole-job-recovery-job_build_environment_analysis).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/test_build_topology_environment_lifecycle.py`<br>`tests/integration/job_build_environment_analysis/test_build_environment_graph.py`<br>`tests/integration/job_build_environment_analysis/test_build_environment_job_graph.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_build_environment_analysis/test_catalog_inputs.py`<br>`tests/unit/job_build_environment_analysis/test_analysis.py`<br>`tests/unit/job_build_environment_analysis/test_contract.py`<br>`tests/unit/job_build_environment_analysis/test_handlers.py` |
