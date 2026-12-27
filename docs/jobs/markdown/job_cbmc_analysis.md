---
title: "job_cbmc_analysis — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_cbmc_analysis"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_cbmc_analysis — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 3 — Analyze | **Dispatch:** `review_graph` | **Target Access:** `accepted_evidence` | **Enabled (dev):** `false` | **Canonical Contract:** [`docs/operations/job_cbmc_analysis.md`](../../operations/job_cbmc_analysis.md) | **PDF Edition:** [`job_cbmc_analysis.pdf`](../pdf/job_cbmc_analysis.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_cbmc_analysis` (`cbmc_analysis`) |
| **Stage / Subsystem** | Stage 3 (Analyze) / `code intelligence` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 3 steps / 3 tasks (max workers: `1`) |
| **Accepted Inputs** | 6 artifacts (5 required, 1 optional) from 5 upstream producer(s) |
| **Published Datasets** | 5 datasets (2 indexed, 3 artifact-only) |
| **Downstream Consumers** | 9 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `observations` / `coverage`, `find`, `query_dataset_inventory`, `search` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_codeql_analysis`, `job_clang_static_analysis` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

`job_cbmc_analysis` adds bounded function-entry analysis to eligible, accepted C/C++ scanner
leads before review indexing. It is **disabled by default** (`settings.enabled = false`:
CBMC `goto-cc` supports C and C++98 only and checks unconstrained function-entry harnesses),
uses no model, and never executes a target binary. See the
[design and artifact contract](../../architecture/cbmc-bounded-analysis.md).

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
    UP0["job_cpp_compiled_analysis<br/>2 artifacts (1 req / 1 opt)<br/>cpp_plan_and_summary, cpp_case_material"]:::up
    UP1["job_clang_static_analysis<br/>1 artifacts (1 req / 0 opt)<br/>clang_static_observations"]:::up
    UP2["job_codeql_analysis<br/>1 artifacts (1 req / 0 opt)<br/>codeql_observations"]:::up
    UP3["job_evidence_collection<br/>1 artifacts (1 req / 0 opt)<br/>static_tool_observations"]:::up
    UP4["job_target_catalog<br/>1 artifacts (1 req / 0 opt)<br/>source_files"]:::up
  end

  subgraph JOB["job_cbmc_analysis (3 steps · 3 tasks)"]
    ENGINE["job_cbmc_analysis<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>5 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_document_issue_analysis<br/>5 artifact(s)"]:::down
    DN1["job_dossier_publication<br/>5 artifact(s)"]:::down
    DN2["job_inference_security_review<br/>5 artifact(s)"]:::down
    DN3["job_lean_finding_verification<br/>5 artifact(s)"]:::down
    DN4["job_poc_generation<br/>5 artifact(s)"]:::down
    DN5["job_remediation_planning<br/>5 artifact(s)"]:::down
    DN6["job_review_data_indexing<br/>5 artifact(s)"]:::down
    DN7["job_review_package_assembly<br/>5 artifact(s)"]:::down
    DN8["job_source_only_judgment<br/>5 artifact(s)"]:::down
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
    T0["accepted_inputs<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_analyze["Step: analyze"]
    T1["bounded_checks<br/>[DET] W1 · 1w · application"]:::DET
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
  PS1["Step: analyze"]:::step
  PS2["Step: load"]:::step
  DS0["cbmc_coverage<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  DS1["cbmc_plan<br/>appsec-review/cbmc-plan/1<br/>(artifact_only)"]:::art
  PS2 --> DS1
  DS1 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS1 --> MCP1
  DS2["cbmc_raw<br/>application/octet-stream<br/>(protected)"]:::art
  PS1 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
  DS3["cbmc_results<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS0 --> DS3
  MCP2["MCP: find"]:::mcp
  DS3 --> MCP2
  MCP3["MCP: search"]:::mcp
  DS3 --> MCP3
  DS4["cbmc_summary<br/>appsec-review/cbmc-summary/1<br/>(artifact_only)"]:::art
  PS0 --> DS4
  DS4 --> MCP0
  DS4 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. Resolve `cpp_case_material` (`kind="dir"`), `cpp_plan_and_summary`, and eligible scanner
   `sqlite` `Artifact`s declared in `Job.consumes` (`ctx.inputs(...)`, `ctx.dir_inputs(...)`,
   `ctx.sqlite_inputs(...)`) from `jobs/<upstream>/*/current/out/<artifact>/`. Verify snapshot,
   source/compile identities and source-mapped seed locations. Only declared finding-observation
   `Artifact`s are consumed for seeds (`clang_static_observations` is consumed, whereas
   `clang_static_scope_coverage` is not).
2. Select deterministic bounded scope/translation-unit/function work across up to `max_scopes`
   (`512`), `max_translation_units` (`512`), `max_functions` (`1,024`), and `max_proof_runs`
   (`4,096`). Keep missing inputs, unsupported selections and budget omissions explicit; no
   whole-program fallback is inferred.
3. Write `plan.json` under `out/cbmc_plan/` with its verified nested references and stream
   canonical job-level `appsec-review/producer-gap/1` records to `gaps.jsonl`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_inputs` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L1107`](../../../src/appsec_review/jobs/job_cbmc_analysis/job.py#L1107) |

### Step 2: `analyze` (1 task)

1. Reverify the retained plan. Stage only accepted source bytes; reject unsupported semantic
   compiler arguments instead of silently dropping them.
2. Compile the original translation unit to GOTO and resolve source-located function entries
   from bounded discovery output. Reuse verified GOTO read-only within the attempt.
3. Run increasing configured unwind bounds through the pinned executor. Classify consistent
   native results, retain each launched round's output/receipt pair and name unlaunched bounds.
4. Write `analysis.json`, source/GOTO/native artifacts and receipts under `out/cbmc_raw/`,
   retaining counts and preserved selection/execution gaps. A later failed round cannot borrow
   the earlier output's receipt identity.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `analyze.bounded_checks` | **DET** | `1` / `application` | `load.accepted_inputs` | In-process / undeclared (`T-147`) · [`job.py#L1122`](../../../src/appsec_review/jobs/job_cbmc_analysis/job.py#L1122) |

### Step 3: `acceptance` (1 task)

1. Reopen the plan/analysis and verify every nested artifact under `out/cbmc_raw/`, including
   failed-discovery diagnostics.
2. Publish indirect `review_signal` SQLite shards under `out/cbmc_results/` and coverage SQLite
   shards under `out/cbmc_coverage/` with source/seed identities, bounded property/trace previews
   and explicit omissions.
3. Write `summary.json` under `out/cbmc_summary/`, validate it against the exact image, counts and
   analysis gaps, write `<16 KB` `status.json` (`appsec-review/instance-status/1`), seal
   `jobs/job_cbmc_analysis/default/attempt_<NNNN>/` read-only (`chmod a-w`), and atomically flip
   `current -> attempt_<NNNN>`. These immutable outputs are review context, not a final finding
   decision.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `load.accepted_inputs`, `analyze.bounded_checks` | In-process / undeclared (`T-147`) · [`job.py#L1143`](../../../src/appsec_review/jobs/job_cbmc_analysis/job.py#L1143) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | `optional` | `gap` |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | `required` | `reject` |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `cbmc_coverage` | `acceptance` | `appsec-review/retrieval-index/2` | `indexed` | `observations` | `coverage` |
| `cbmc_plan` | `load` | `appsec-review/cbmc-plan/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `cbmc_raw` | `analyze` | `application/octet-stream` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `cbmc_results` | `acceptance` | `appsec-review/retrieval-index/2` | `indexed` | `observations` | `find`, `search` |
| `cbmc_summary` | `acceptance` | `appsec-review/cbmc-summary/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `command_timeout_seconds` | `45` |
| `enabled` | `false` |
| `max_functions` | `1024` |
| `max_goto_bytes` | `67108864` |
| `max_instructions` | `100000` |
| `max_output_bytes` | `4194304` |
| `max_proof_runs` | `4096` |
| `max_properties` | `2000` |
| `max_property_summaries` | `16` |
| `max_scopes` | `512` |
| `max_seeds_per_scope` | `512` |
| `max_source_bytes` | `134217728` |
| `max_source_files` | `200000` |
| `max_trace_steps` | `24` |
| `max_trace_value_chars` | `200` |
| `max_translation_units` | `512` |
| `tag` | `appsec-review/tool-cbmc:6.11.0` |
| `total_timeout_seconds` | `300` |
| `unwind_limits` | `8, 32` |

### Epistemic Gaps & Fail Gates

Missing applicable inputs, unsupported compilation/mapping, absent function bodies, warnings,
partial unwinding and exhausted budgets remain explicit coverage limitations streamed to
`gaps.jsonl` (`appsec-review/producer-gap/1`). No eligible work is not the same as a failed
applicable scope; payload judgments never widen `ProducerStatus`. Integrity and publication-owner
failures refuse publication/reuse rather than yielding a gap-bearing successful evidence record.

### Acceptance Checks (Charter A–D)

These are the charter checks for a separately authorized walk, not a claim they ran here:

1. **A. Inputs:** Compare consumed upstream `current` attempt bindings, selected source/compile
   mappings, seed identities, frozen budgets and the host's actual tooling pin with `out/cbmc_plan/`.
2. **B. Independent comparison:** Compare a bounded, version-attributed native sample with its
   raw properties, source locations, unwind status and matching execution receipt. Handwritten
   JSON fixtures cannot settle real warning/missing-body or function-table behavior.
3. **C. Gaps:** Reconcile plan omissions, round outcomes, raw-retention failures, indexed coverage
   and streamed `gaps.jsonl` records against the walk's confirmed expected causes; absence is not safety.
4. **D. Baseline:** Record the exact source, target, configuration, image and accepted artifacts
   before any later comparison. Preserve old evidence and do not infer another host's readiness.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_cbmc_analysis/default/current` when its `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256`,
`input_identity`, and upstream `current` attempt bindings match. Topological `--restart-from-job`
unlinks `current` on `job_cbmc_analysis` and all transitive descendants while keeping valid
upstream `*/current` symlinks and historical `attempt_<NNNN>` directories intact; a rerun executes
all selected harnesses in a fresh `attempt_<NNNN>/` directory, seals `out/` read-only (`chmod a-w`),
and atomically flips `current -> attempt_<NNNN>`. Missing or changed source copies, GOTO,
discovery/solver output or receipts invalidate reuse even when summary bytes remain unchanged.
[T-5263](../../TODO.md) tracks native rollout/acceptance. See
[job-local operational tuning](../../operations/job-tuning.md) and [job_cbmc_analysis](../../operations/job_cbmc_analysis.md#tuning-and-whole-job-recovery-job_cbmc_analysis).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | _None declared_ |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_cbmc_analysis/test_cbmc_analysis.py`<br>`tests/unit/job_cbmc_analysis/test_cbmc_enable_switch.py` |
