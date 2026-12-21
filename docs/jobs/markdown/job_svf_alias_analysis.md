---
title: "job_svf_alias_analysis — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_svf_alias_analysis"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---

# job_svf_alias_analysis — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 3 — Analyze | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `false` | **Canonical Contract:** [`docs/operations/job_svf_alias_analysis.md`](../../operations/job_svf_alias_analysis.md) | **PDF Edition:** [`job_svf_alias_analysis.pdf`](../pdf/job_svf_alias_analysis.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_svf_alias_analysis` (`svf_alias_analysis`) |
| **Stage / Subsystem** | Stage 3 (Analyze) / `code intelligence` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 3 steps / 3 tasks (max workers: `2`) |
| **Accepted Inputs** | 18 artifacts (11 required, 7 optional) from 3 upstream producer(s) |
| **Published Datasets** | 4 datasets (2 indexed, 2 artifact-only) |
| **Downstream Consumers** | 13 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `analysis` / `coverage`, `find`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_cpp_compiled_analysis` |
| **Strict Gaps** | `false` |

### Purpose & Epistemic Boundary

Compute bounded points-to sets, indirect-call targets and memory-object relationships from
accepted native compile/link inputs for independent graph cross-checking. These are facts about
the analyzed bitcode, not findings. Open-world modules, incomplete sites and truncated target sets
cannot justify negative claims about aliases or callees outside the modeled program.

SVF is retired from default reviews under [T-168/T-169](../../TODO.md), replaced by Alternate CPG.
The retained manual/replay path is default-disabled. Disabled selection omits the job without a
skip summary; retirement metadata appears only when an admitted execution reaches publication.
The tool is manual-only in the image catalog. This page does not authorize activation.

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

  subgraph JOB["job_svf_alias_analysis (3 steps · 3 tasks)"]
    ENGINE["job_svf_alias_analysis<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>4 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_code_graph_index<br/>4 artifact(s)"]:::down
    DN1["job_document_issue_analysis<br/>2 artifact(s)"]:::down
    DN2["job_dossier_publication<br/>2 artifact(s)"]:::down
    DN3["job_independent_review_club<br/>3 artifact(s)"]:::down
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
  subgraph S_analyze["Step: analyze"]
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
  PS1["Step: analyze"]:::step
  DS0["svf_alias_raw<br/>application/json<br/>(protected)"]:::art
  PS1 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["svf_alias_scope_coverage<br/>appsec-review/cpp-index-coverage/1<br/>(indexed)"]:::idx
  PS0 --> DS1
  DS1 --> MCP0
  DS2["svf_alias_sets<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS1 --> DS2
  MCP2["MCP: find"]:::mcp
  DS2 --> MCP2
  DS3["svf_alias_summary<br/>appsec-review/svf-alias-analysis-handoff/1<br/>(artifact_only)"]:::art
  PS0 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. Resolve `CPP_BUILD_GRAPH`, `CPP_PLAN_AND_SUMMARY`, optional `CPP_CASE_MATERIAL` (`kind="dir"`),
   `STATIC_TOOL_OBSERVATIONS` / `STATIC_TOOL_EVIDENCE`, and `job_target_catalog` `Artifact`s from
   `jobs/<upstream>/*/current/out/<artifact>/` via `Job.consumes`, verifying source maps, compile
   databases, and snapshot agreement. Retain unavailable catalogs and commandless projects
   separately.
2. Freeze runnable scope identities; this producer does not acquire new sources or rebuild the
   `job_language_build` result.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_cpp` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L792`](../../../src/appsec_review/jobs/job_svf_alias_analysis/job.py#L792) |

### Step 2: `analyze` (1 task)

1. Re-load scopes and reject plan changes. Filter unsupported compile inputs; scopes with no
   supported commands are `SKIPPED_NA`.
2. Build bounded modules (`max_modules_per_scope = 4096`, `max_sites = 500000`,
   `max_indirect_calls = 500000`) from supported compile commands and normalized link commands.
   Preserve link-unit membership and open-world reasons; unlinked translation units remain
   separate. Record omitted trailing modules when `max_modules_per_scope` is reached.
3. Invoke `tool-svf` inside the attempt's scope directory (`SVF_ALIAS_RAW`, `out/svf_alias_raw/`)
   with a bounded plan document and a process file limit covering the largest admitted bitcode or
   JSON artifact. Keep the separate per-module/run JSON read ceilings. Read run-result JSON only
   after successful execution. Retain compile-to-bitcode failures; unavailable image, timeout,
   OOM, size limit, or bad result leaves affected modules unavailable.
4. For each planned module, require an analyzed outcome, an in-scratch output path, and a valid
   bounded driver document. Validate nested object values/references, target members/counts,
   completion flags, and source-point primitives before normalization. Reject
   missing/failed/escaping/malformed output for that module without dropping usable siblings.
   Invalid path syntax, symlink loops, and filesystem path-resolution failures are module gaps;
   local handling does not catch upstream evidence integrity failures.
5. Map pointer sites and indirect calls to cataloged source locations; count outside-source sites
   instead of giving them locations. Preserve target/object sets, truncation, incomplete reasons,
   module closed-world state, and unmodeled externals. Add bounded memory-object relations;
   truncated or unmodeled points-to sites prevent complete inverse accessor lists even when
   the omitted accessor's object remains visible at another site.
6. Write immutable `SVF_ALIAS_SETS` SQLite shards (`out/svf_alias_sets/*.sqlite`,
   `appsec-review/retrieval-index/2`) and `SVF_ALIAS_SCOPE_COVERAGE`
   (`out/svf_alias_scope_coverage/*.json`, `appsec-review/cpp-index-coverage/1`); zero modules
   yields unavailable coverage.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `analyze.scopes` | **DET** | `1` / `application` | `load.accepted_cpp` | In-process / undeclared (`T-147`) · [`job.py#L799`](../../../src/appsec_review/jobs/job_svf_alias_analysis/job.py#L799) |

### Step 3: `acceptance` (1 task)

1. Compose analysis shards and unavailable-scope coverage into `SVF_ALIAS_SUMMARY`
   (`out/svf_alias_summary/svf-alias-analysis-summary.json`,
   `appsec-review/svf-alias-analysis-handoff/1`) with record, module, and closed-world-module
   counts.
2. Seal `jobs/job_svf_alias_analysis/default/attempt_<NNNN>/` read-only (`chmod a-w`), write
   compact `<16 KB` `status.json` (`appsec-review/instance-status/1`) plus streaming `gaps.jsonl`
   (`appsec-review/producer-gap/1`), and atomically flip `current -> attempt_<NNNN>`. No runnable
   or unavailable cases is `NOT_APPLICABLE`; all analyzed scopes failed yields `FAILED` (without
   advancing `current`); usable but partial/mixed scopes yield `COMPLETED_WITH_GAPS`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `load.accepted_cpp`, `analyze.scopes` | In-process / undeclared (`T-147`) · [`job.py#L823`](../../../src/appsec_review/jobs/job_svf_alias_analysis/job.py#L823) |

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
| `svf_alias_raw` | `analyze` | `application/json` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `svf_alias_scope_coverage` | `acceptance` | `appsec-review/cpp-index-coverage/1` | `indexed` | `analysis` | `coverage` |
| `svf_alias_sets` | `analyze` | `appsec-review/retrieval-index/2` | `indexed` | `analysis` | `find` |
| `svf_alias_summary` | `acceptance` | `appsec-review/svf-alias-analysis-handoff/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `andersen_time_limit_seconds` | `240` |
| `compile_timeout_seconds` | `120` |
| `enabled` | `false` |
| `field_limit` | `64` |
| `link_timeout_seconds` | `120` |
| `max_accessors_per_object` | `64` |
| `max_indirect_calls` | `500000` |
| `max_module_bitcode_bytes` | `268435456` |
| `max_module_output_bytes` | `8388608` |
| `max_modules_per_scope` | `4096` |
| `max_objects_per_module` | `5000` |
| `max_output_bytes` | `1048576` |
| `max_pts_size` | `256` |
| `max_sites` | `500000` |
| `max_targets_per_call` | `64` |
| `max_unmodeled_names` | `64` |
| `module_timeout_seconds` | `300` |
| `workers` | `2` |

### Epistemic Gaps & Fail Gates

Module-level failures and partial reasons are streamed to `gaps.jsonl`
(`appsec-review/producer-gap/1`, `producer_reported_gap`, `retryable=False`); see
[job interchange](../../architecture/job-interchange.md). Acceptance compares module coverage with
`svf-alias-analysis-summary.json` rather than treating execution success as native-analysis
fidelity.

- Input absent/failed: unavailable upstream catalog, no commands, or no compile units to analyze.
- Tooling failure: unavailable image, timeout/OOM/nonzero exit, output limit, invalid run-result
  envelope, compile units without bitcode, unanalyzed module outcomes, missing/escaping/invalid
  module output, or malformed driver document.
- Coverage missing: module/site/indirect-call/memory-object limits (`max_modules_per_scope = 4096`,
  `max_sites = 500000`, `max_indirect_calls = 500000`), missing bitcode, lossy debug upgrades, and
  open-world reasons such as unlinked units, dynamic loading, or unmodeled externals. Per-site
  incomplete flags and outside-source counters must be inspected too.
- Points-to-set and indirect-target bounds are partial module coverage, not just per-record flags.
  Empty modeled sets remain distinct from empty unmodeled/unknown/truncated operands: the latter
  block negative alias verdicts.
- Changed upstream sources/databases raise an exception before `current` moves, not a successful
  unavailable publication.

The walk must separately approve any expected coverage loss.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Match resolved `jobs/job_cpp_compiled_analysis/*/current/out/` and
   `jobs/job_target_catalog/*/current/out/` digests and supported command sets to `status.json` and
   `svf-alias-analysis-summary.json`; independently enumerate planned versus omitted modules.
2. **B. Independent comparison:** Compare native module JSON's points-to objects, indirect targets,
   bitcode-production outcomes, and closed-world flags in `SVF_ALIAS_RAW` with `SVF_ALIAS_SETS`
   SQLite rows. Verify sampled locations against source bytes and independently count
   outside-source and truncated sites.
3. **C. Gaps:** Group `gaps.jsonl` records, then reconcile module coverage rows and scope terminal
   statuses against aggregate gaps. Compare each cause with receipts, native output, and the
   walk's approved list.
4. **D. Baseline:** At authorized acceptance save `stepwise.py accept`, corpus namespace, and
   baseline with module identities, closed-world counts, and coverage reasons. This page does not
   claim live SVF acceptance.

### Resume & Invalidation

Instances write to `jobs/job_svf_alias_analysis/default/attempt_<NNNN>/out/` and atomically flip
`current -> attempt_<NNNN>` once sealed read-only (`chmod a-w`). Reruns reuse `current` when
upstream `*/current` targets, compile/link state, and configuration match; failed or invalidated
reruns execute in a fresh `attempt_<NNNN>` directory without salvaging partial scope state from
earlier attempts. Running `--restart-from-job job_svf_alias_analysis` (or any upstream producer)
topologically unlinks `current` on `job_svf_alias_analysis` and its transitive descendants while
preserving historical `attempt_<NNNN>` directories and upstream `*/current`. Task binding omissions
remain [T-147](../../TODO.md), and no model makes points-to decisions. See
[jobs and runtime](../../architecture/jobs-and-runtime.md), [recovery and repair](../../operations/recovery-repair.md),
[job-local operational tuning](../../operations/job-tuning.md), and
[svf-alias-analysis](../../operations/svf-alias-analysis.md#tuning-and-whole-job-recovery-job_svf_alias_analysis).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | _None declared_ |
| `live` | `tests/live/test_svf_live.py` |
| `unit` | `tests/unit/job_svf_alias_analysis/test_contract.py`<br>`tests/unit/job_svf_alias_analysis/test_svf_alias_analysis.py`<br>`tests/unit/job_svf_alias_analysis/test_svf_tool.py`<br>`tests/graph/test_svf_crosscheck.py` |
