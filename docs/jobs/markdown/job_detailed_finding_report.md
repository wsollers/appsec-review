---
title: "job_detailed_finding_report — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_detailed_finding_report"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_detailed_finding_report — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 6 — Validate & Report | **Dispatch:** `review_graph` | **Target Access:** `accepted_evidence` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_detailed_finding_report.md`](../../operations/job_detailed_finding_report.md) | **PDF Edition:** [`job_detailed_finding_report.pdf`](../pdf/job_detailed_finding_report.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_detailed_finding_report` (`detailed_finding_report`) |
| **Stage / Subsystem** | Stage 6 (Validate & Report) / `reporting and metrics` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 3 steps / 5 tasks (max workers: `1`) |
| **Accepted Inputs** | 4 artifacts (3 required, 1 optional) from 3 upstream producer(s) |
| **Published Datasets** | 1 datasets (0 indexed, 1 artifact-only) |
| **Downstream Consumers** | 0 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_final_publication_gate` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Assemble a deterministic per-defect visual report (`appsec-review/detailed-finding-report/1`) from
the certified final publication gate snapshot and optional accepted code-graph slices. Each
publishable confirmed defect is paired with three complementary bounded code-flow diagrams —
**3a** (source taint / invariant flow), **3b** (call-fanout slice from accepted `alternate_cpg` or
offline `tool-exe-viewer` `peelf_viewer --graph fanout,cfg`), and **3c** (intra-procedural function control-flow graph) —
rendered across JSON, Markdown, HTML, LaTeX and PDF without re-adjudicating findings, reading the
live target tree or upgrading assurance.

After the defects, Markdown, HTML and PDF list the issues that weren't examined further, from the certified
[`review_scope`](../../architecture/filtered-issue-stream.md#what-the-reports-show). The JSON doesn't have them.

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
    UP0["job_code_graph_index<br/>2 artifacts (1 req / 1 opt)<br/>code_graph_summary, alternate_cpg"]:::up
    UP1["job_final_publication_gate<br/>1 artifacts (1 req / 0 opt)<br/>publication_gate_decisions"]:::up
    UP2["job_language_build<br/>1 artifacts (1 req / 0 opt)<br/>language_build_receipts"]:::up
  end

  subgraph JOB["job_detailed_finding_report (3 steps · 5 tasks)"]
    ENGINE["job_detailed_finding_report<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>1 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Terminal Output Surface"]
    DN0["Run Store / Operator Deliverables<br/>(no downstream DAG consumer)"]:::seal
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  UP2 --> ENGINE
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

  subgraph S_load["Step: load"]
    T0["accepted_inputs<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_report["Step: report"]
    T1["assemble<br/>[DET] W1 · 1w · application"]:::DET
    T2["render<br/>[DET] W2 · 1w · application"]:::DET
    T3["render_pdf<br/>[DET] W2 · 1w · application"]:::DET
  end
  subgraph S_acceptance["Step: acceptance"]
    T4["publish_handoff<br/>[SEAL] W3 · 1w · application"]:::SEAL
  end
  T0 --> T4
  T1 --> T4
  T2 --> T4
  T3 --> T4
  T0 --> T1
  T0 --> T2
  T1 --> T2
  T0 --> T3
  T1 --> T3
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
  DS0["detailed_finding_reports<br/>appsec-review/detailed-finding-report/1<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. In `load.accepted_inputs`, resolve `publication_gate_decisions` (`job_final_publication_gate`),
   `code_graph_summary` (`job_code_graph_index`), and `language_build_receipts`
   (`job_language_build`) via `Job.consumes` (`ctx.inputs(...)` / `ctx.read_json_inputs(...)`) from
   upstream `current/out/` directories and re-verify the gate document plus bound confirmed
   dossiers.
2. Optionally read the consumed `job_code_graph_index` `alternate_cpg` artifact via
   `Job.consumes`; when absent or degraded, stream a bounded `appsec-review/producer-gap/1`
   qualification rather than inventing call-graph edges or reading unverified files.
3. Read the Lean results that the gate bound, only to show their status and count.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_inputs` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L1104`](../../../src/appsec_review/jobs/job_detailed_finding_report/job.py#L1104) |

### Step 2: `report` (3 tasks)

1. In `report.assemble`, build one ordered defect entry per gate-publishable confirmed
   finding, resolve `3b` call-fanout and `3c` function CFG blocks from `alternate_cpg` first and—for
   compiled native/managed defects missing graph slices—batch headless `tool-exe-viewer`
   (`peelf_viewer` v1.1.0 `--headless --graph fanout,cfg --symbols-file` with optional `--debug-file`
   under `--network none`) before falling back to honest dossier structural diagrams, and
   materialize deterministic `3a`, `3b` (up to `max_fanout_nodes`), and `3c` (up to `max_cfg_nodes`)
   diagram bundles (`.svg`, `.mmd`, `.dot`) under `out/detailed_finding_reports/diagrams/<defect_slug>/`
   plus `detailed-finding-report.json`.
   Findings hidden by a [risk exception](../../operations/risk-exceptions.md) are left out. Without control-flow
   blocks, a diagram says that the guard state isn't shown.
2. In `report.render`, render `detailed-finding-report.md` and self-contained
   `detailed-finding-report.html` embedding the inline SVG slices and explicit gap notices when a
   slice has no accepted graph backing.
3. In `report.render_pdf`, emit `detailed-finding-report.tex` and compile
   `detailed-finding-report.pdf` through the pinned `tool-report-latex` image within
   `render_timeout_seconds` and `max_pdf_bytes`, recording renderer outcomes in `receipt.json`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `report.assemble` | **DET** | `1` / `application` | `load.accepted_inputs` | In-process / undeclared (`T-147`) · [`job.py#L1165`](../../../src/appsec_review/jobs/job_detailed_finding_report/job.py#L1165) |
| W2 | `report.render` | **DET** | `1` / `application` | `load.accepted_inputs`, `report.assemble` | In-process / undeclared (`T-147`) · [`job.py#L1264`](../../../src/appsec_review/jobs/job_detailed_finding_report/job.py#L1264) |
| W2 | `report.render_pdf` | **DET** | `1` / `application` | `load.accepted_inputs`, `report.assemble` | In-process / undeclared (`T-147`) · [`job.py#L1326`](../../../src/appsec_review/jobs/job_detailed_finding_report/job.py#L1326) |

### Step 3: `acceptance` (1 task)

1. In `acceptance.publish_handoff`, re-verify the bound gate snapshot, schema-validate
   `detailed-finding-report.json` under `out/detailed_finding_reports/`, re-render Markdown and
   HTML to confirm exact byte determinism, verify every referenced diagram file hash, stream
   canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), seal
   `jobs/job_detailed_finding_report/default/attempt_<NNNN>/` read-only (`chmod a-w`), and
   atomically flip `current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `load.accepted_inputs`, `report.assemble`, `report.render`, `report.render_pdf` | In-process / undeclared (`T-147`) · [`job.py#L1394`](../../../src/appsec_review/jobs/job_detailed_finding_report/job.py#L1394) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_final_publication_gate` | `publication_gate_decisions` | `appsec-review/final-publication-gate/2` | `required` | `reject` |
| `job_code_graph_index` | `code_graph_summary` | `appsec-review/code-graph-index/1` | `required` | `reject` |
| `job_code_graph_index` | `alternate_cpg` | `appsec-review/alternate-cpg/1` | `optional` | `gap` |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `detailed_finding_reports` | `acceptance` | `appsec-review/detailed-finding-report/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `enabled` | `true` |
| `image_tag` | `appsec-review/tool-report-latex:1.0.0` |
| `include_backlog` | `false` |
| `max_cfg_nodes` | `14` |
| `max_fanout_nodes` | `12` |
| `max_pdf_bytes` | `67108864` |
| `render_pdf` | `true` |
| `render_timeout_seconds` | `long_tool` |

### Epistemic Gaps & Fail Gates

Missing or corrupt required gate inputs fail closed before publication. Optional `alternate_cpg`
unavailability, findings without ordered path steps or CFG nodes, and PDF renderer unavailability
or oversize outputs stream canonical `appsec-review/producer-gap/1` records (`strict_gaps = True`)
to `gaps.jsonl` and emit explicit per-slice qualification placeholders while preserving valid
sibling defect diagrams and the JSON, Markdown and HTML publications.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Verify that `load.accepted_inputs` binds the exact consumed
   `job_final_publication_gate`, `job_code_graph_index`, and `job_language_build` `current` attempt
   bindings and artifact hashes and never mounts or reads the live target checkout.
2. **B. Independent comparison:** Compare the published defect count and IDs against the gate's
   `publishable` bucket and verify that each defect owns deterministic `3a`, `3b`, and
   `3c` diagram records matching the bound dossier evidence, `alternate_cpg`, or headless
   `tool-exe-viewer` binary graph slice.
3. **C. Gaps:** Reconcile streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) records with
   missing graph slices or PDF renderer limitations; confirm no placeholder claims unverified
   reachability or execution.
4. **D. Baseline:** Record the published `current` attempt, `detailed-finding-report.json`,
   Markdown/HTML/PDF hashes and diagram counts for whole-job reuse comparison on subsequent runs.

### Resume & Invalidation

`job_detailed_finding_report` is a deterministic, model-free terminal leaf scheduled directly after
`job_final_publication_gate` in parallel with `job_final_report_publication` and
`job_openvex_export`. `ResumePlanner` reuses `jobs/job_detailed_finding_report/default/current`
when its `<16 KB` `status.json` (`appsec-review/instance-status/1`) is reusable and
`source_fingerprint`, `job_config_sha256` (up to compatible `[operational.*]` tuning),
`input_identity`, and upstream `current` attempt bindings match; topological `--restart-from-job`
unlinks `current` on `job_detailed_finding_report` while keeping valid upstream `*/current`
symlinks and historical `attempt_<NNNN>` directories intact, executing any rerun inside a fresh
`jobs/job_detailed_finding_report/default/attempt_<NNNN>/` directory, sealing `out/` read-only
(`chmod a-w`), and atomically flipping `current -> attempt_<NNNN>`.

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | _None declared_ |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_detailed_finding_report/test_contract_and_settings.py`<br>`tests/unit/job_detailed_finding_report/test_detailed_finding_report.py` |
