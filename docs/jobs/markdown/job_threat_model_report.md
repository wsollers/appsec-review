---
title: "job_threat_model_report — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_threat_model_report"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_threat_model_report — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 4 — Index & Posture | **Dispatch:** `review_graph` | **Target Access:** `accepted_evidence` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_threat_model_report.md`](../../operations/job_threat_model_report.md) | **PDF Edition:** [`job_threat_model_report.pdf`](../pdf/job_threat_model_report.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_threat_model_report` (`threat_model_report`) |
| **Stage / Subsystem** | Stage 4 (Index & Posture) / `reporting and metrics` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 3 steps / 5 tasks (max workers: `1`) |
| **Accepted Inputs** | 5 artifacts (4 required, 1 optional) from 1 upstream producer(s) |
| **Published Datasets** | 1 datasets (0 indexed, 1 artifact-only) |
| **Downstream Consumers** | 0 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_threat_model_generation` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

`job_threat_model_report` runs immediately after `job_threat_model_generation` (and before
`job_review_data_indexing` when enabled) to render deterministic STRIDE threat model reports in
JSON, Markdown, self-contained HTML, and LaTeX/PDF (`appsec-review/tool-report-latex:1.0.0`).

### Authority and trust

- Consumes only sealed `job_threat_model_generation` `Artifact` outputs from
  `jobs/job_threat_model_generation/*/current/out/` (`TargetAccess.ACCEPTED_EVIDENCE`), never
  mounting or inspecting the live target repository.
- Every rendered diagram and STRIDE issue row remains routing context
  (`EvidenceAuthority.ROUTING_CONTEXT`, `threats_are_questions = true`), never a confirmed defect
  finding.
- Missing or skipped upstream evidence is surfaced explicitly as a named coverage gap, never as
  proof that a subsystem or trust boundary is clean.

### Report structure

1. **Executive Threat Model Summary**: system element/flow/crossing counts, STRIDE distribution bar
   chart, **What this model does not cover**, crossing observations, documented roles and trust
   assumptions.
2. **Overall System Threat Model**: system DFD (`diagrams/system-dfd.svg` in Markdown, embedded SVG
   in HTML, vector TikZ in LaTeX/PDF) and STRIDE candidate questions. The summary table identifies
   each row by a report-local `TM-…` number and lists its expected controls, **not** controls found
   to work. The primary locator supports the candidate question, not necessarily a control.
3. **Functional Piece Threat Models**: each piece has its own diagram
   (`diagrams/pieces/<slug>.svg`), scoped questions, control assessments and crossing observations,
   using that piece's evidence document.

### What this model does not cover

JSON (`coverage`), Markdown, HTML and PDF carry the same section, whatever the display settings are.
It is built only from the accepted `result.json` (`gaps`) and `threat-model.json` (`unknowns`, assets
with an empty `held_by`, pieces without elements). Topics appear in this order: limits reached,
evidence not available, items that belong to no known program, nothing located, evidence only partly
complete, open questions. Within a topic, equal causes are grouped with a count, most frequent first:
at most five reasons with three examples each, then "and N more". The section names the two files
that hold the full lists. Gap wordings the report does not know are shown as reported, with numbers,
quoted text and paths masked for grouping. An empty section states that nothing was reported, which
does not show that the model is complete. Reports published before this section existed have no
`coverage` and remain valid.

### Reading a control assessment

In `appsec-review/threat-model-report/2`, a scoped question's `control_assessments` keep the
**expectation** (release and SHA-256, ASVS requirement, failure mode) separate from **what the
evidence establishes**. `partially_supported` shows the specific fact and its citations: each `ev:`
ID must come from this threat's mitigation evidence and resolve in the scope's evidence document.
`cannot_verify` establishes no fact. Both states show the missing fact and the role that can supply
it. When no exact ASVS pair is supported, `expected` is null: the report shows the mapping gap and
missing evidence, not an invented requirement. Markdown, HTML and the PDF's LaTeX source expose
these details below the summary, keyed by `TM-…`; check the release pin before using a requirement
ID elsewhere.

**Other boundary observations** (`boundary_observations`) describe crossings, not individual
threats. A recorded label, a guard count, and the absence of an observation do not establish that a
control is present, absent or effective for any threat on that flow. When this view is disabled,
the JSON field is null, not an assertion that there were no observations.

**Historical artifacts:** Each scope records its input `model_schema`. The current job's typed
input is `appsec-review/generated-threat-model/2`. When displaying a historical
`appsec-review/generated-threat-model/1` document, the builder reports only `legacy_mitigation` as
recorded; it does not resolve new expectations or promote boundary labels. Already published v1
reports keep their own schema and rendered outputs. The new renderer does not reinterpret their old
`Control name` column.

### Configuration (`[jobs.job_threat_model_report.settings]`)

- `enabled` (`bool`, default `false` in schema; `true` in `appsec-review.toml`): requires
  `jobs.job_threat_model_generation.settings.enabled = true`.
- `include_pieces` (`bool`, default `true`): include per-piece DFD diagrams and issue tables.
- `include_roles_and_assumptions` (`bool`, default `true`): include documented roles and
  assumptions.
- `include_boundary_controls` (`bool`, default `true`): include separate system and piece crossing
  observations.
- `max_threats_per_section` (`int` in `[1, 2000]`; `1000` in `appsec-review.toml`): bound displayed
  candidates per section with explicit `truncated` gap accounting.
- `table_page_rows` (`int` in `[5, 100]`, default `18`): paginate candidate summary tables.
  Assessment fields are rendered separately so a long citation or question cannot displace the
  missing fact or supplier.
- `render_pdf` (`bool`, default `true`): compile `threat-model-report.pdf` via
  `appsec-review/tool-report-latex:1.0.0`.
- `image_tag` (`str`, default `"appsec-review/tool-report-latex:1.0.0"`), `image_id` (populated via
  `host-pins.toml`), `render_timeout_seconds` (`int` in `[1, 1800]`, `600` in `appsec-review.toml`),
  `max_pdf_bytes` (`int` in `[1, 67108864]`, `67108864` in `appsec-review.toml`).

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
    UP0["job_threat_model_generation<br/>5 artifacts (4 req / 1 opt)<br/>generated_dfd, generated_threat_model +3"]:::up
  end

  subgraph JOB["job_threat_model_report (3 steps · 5 tasks)"]
    ENGINE["job_threat_model_report<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>1 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Terminal Output Surface"]
    DN0["Run Store / Operator Deliverables<br/>(no downstream DAG consumer)"]:::seal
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

  subgraph S_load["Step: load"]
    T0["accepted_inputs<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_report["Step: report"]
    T1["assemble<br/>[DET] W1 · 1w · application"]:::DET
    T2["render<br/>[DET] W2 · 1w · application"]:::DET
    T3["render_pdf<br/>[DET] W2 · 1w · application"]:::DET
  end
  subgraph S_acceptance["Step: acceptance"]
    T4["publish_handoff<br/>[SEAL] W3 · 1w · lifecycle"]:::SEAL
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
  DS0["threat_model_reports<br/>appsec-review/threat-model-report/2<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. In `load.accepted_inputs`, resolve declared `Job.consumes` `Artifact`s (`GENERATED_DFD`,
   `GENERATED_THREAT_MODEL`, `GENERATED_MODEL_EVIDENCE`, optional `GENERATED_MODEL_VIEWS`, and
   `THREAT_MODEL_DOCUMENTS`) via `ctx.inputs(...)` and `ctx.read_json_inputs(...)` from
   `jobs/job_threat_model_generation/*/current/out/<artifact>/` without mounting or inspecting the
   live target repository (`TargetAccess.ACCEPTED_EVIDENCE`).
2. Validate the system bundle (`dfd.json`, `threat-model.json`, `evidence.json`, `result.json`) and
   every sorted functional-piece bundle (`pieces/<slug>/*`) against pinned schemas, binding optional
   system and piece SVG diagrams when present (`views/threat-model.svg`, else `views/dfd.svg`).
   The base configuration publishes none (`emit_svg = false`), and the report then draws the
   diagrams itself. That is not a gap.
3. Record `producer_reported_gap` when `job_threat_model_generation` completed with gaps, then write
   `verified-inputs.json` into `out/threat_model_reports/`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_inputs` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L694`](../../../src/appsec_review/jobs/job_threat_model_report/job.py#L694) |

### Step 2: `report` (3 tasks)

1. In `report.assemble`, reconstruct the deterministic report model
   (`appsec-review/threat-model-report/2`) from `verified-inputs.json` and frozen
   `ThreatModelReportSettings`, validate against `threat-model-report.schema.json`, assert zero
   redaction markers, write `threat-model-report.json` into `out/threat_model_reports/`, and emit
   `truncated` gap records whenever system or piece candidate rows exceed `max_threats_per_section`.
2. In `report.render`, re-verify `threat-model-report.json` byte-for-byte against fresh
   reconstruction, write standalone SVG diagrams (`diagrams/system-dfd.svg` and
   `diagrams/pieces/<slug>.svg`), and emit deterministic `threat-model-report.md` and
   self-contained `threat-model-report.html` after double-render determinism and redaction checks.
3. In `report.render_pdf`, emit `threat-model-report.tex` (vector TikZ DFD diagrams and paginated
   STRIDE summary tables) and, when `render_pdf = true`, compile `threat-model-report.pdf` inside
   pinned `appsec-review/tool-report-latex:1.0.0` (`SOURCE_DATE_EPOCH=0`) within
   `render_timeout_seconds` and `max_pdf_bytes`, writing `receipt.json` and recording retryable
   `producer_failed` (`render_failed`) or `producer_reported_gap` items when PDF compilation fails
   or is disabled.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `report.assemble` | **DET** | `1` / `application` | `load.accepted_inputs` | In-process / undeclared (`T-147`) · [`job.py#L728`](../../../src/appsec_review/jobs/job_threat_model_report/job.py#L728) |
| W2 | `report.render` | **DET** | `1` / `application` | `load.accepted_inputs`, `report.assemble` | In-process / undeclared (`T-147`) · [`job.py#L787`](../../../src/appsec_review/jobs/job_threat_model_report/job.py#L787) |
| W2 | `report.render_pdf` | **DET** | `1` / `application` | `load.accepted_inputs`, `report.assemble` | In-process / undeclared (`T-147`) · [`job.py#L835`](../../../src/appsec_review/jobs/job_threat_model_report/job.py#L835) |

### Step 3: `acceptance` (1 task)

1. In `acceptance.publish_handoff`, re-verify the resolved upstream `job_threat_model_generation`
   bundle and read back every emitted file in
   `jobs/job_threat_model_report/default/attempt_<NNNN>/out/threat_model_reports/`
   (`threat-model-report.json`, `threat-model-report.md`, `threat-model-report.html`,
   `diagrams/system-dfd.svg`, `diagrams/pieces/<slug>.svg`, `threat-model-report.tex`,
   `receipt.json`, and `threat-model-report.pdf` when rendered).
2. Join and deduplicate `appsec-review/producer-gap/1` records across `load.accepted_inputs`,
   `report.assemble`, `report.render`, and `report.render_pdf`, streaming them to `gaps.jsonl` and
   computing terminal status (`SUCCEEDED` or `COMPLETED_WITH_GAPS`).
3. Validate the publication summary against
   `docs/schemas/threat-model-report/v2/threat-model-report-handoff.schema.json`, seal the attempt
   output directory read-only (`chmod a-w`), write bounded `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), and publish by atomically flipping
   `jobs/job_threat_model_report/default/current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `acceptance.publish_handoff` | **SEAL** | `1` / `lifecycle` | `load.accepted_inputs`, `report.assemble`, `report.render`, `report.render_pdf` | In-process / undeclared (`T-147`) · [`job.py#L893`](../../../src/appsec_review/jobs/job_threat_model_report/job.py#L893) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_threat_model_generation` | `generated_dfd` | `appsec-review/generated-dfd/1` | `required` | `reject` |
| `job_threat_model_generation` | `generated_threat_model` | `appsec-review/generated-threat-model/2` | `required` | `reject` |
| `job_threat_model_generation` | `generated_model_evidence` | `appsec-review/generated-model-evidence/1` | `required` | `reject` |
| `job_threat_model_generation` | `generated_model_views` | `text/markdown` | `optional` | `gap` |
| `job_threat_model_generation` | `threat_model_documents` | `appsec-review/threat-model-generation/1` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `threat_model_reports` | `acceptance` | `appsec-review/threat-model-report/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `enabled` | `true` |
| `image_tag` | `appsec-review/tool-report-latex:1.0.0` |
| `include_boundary_controls` | `true` |
| `include_pieces` | `true` |
| `include_roles_and_assumptions` | `true` |
| `max_pdf_bytes` | `67108864` |
| `max_threats_per_section` | `1000` |
| `render_pdf` | `true` |
| `render_timeout_seconds` | `600` |
| `table_page_rows` | `18` |

### Epistemic Gaps & Fail Gates

`job_threat_model_report` streams `appsec-review/producer-gap/1` records (`strict_gaps=True`) to
`jobs/job_threat_model_report/default/attempt_<NNNN>/gaps.jsonl` via `ctx.record_gap(...)`:

- `producer_reported_gap`: upstream `job_threat_model_generation` reported non-empty coverage gaps,
  or PDF compilation was disabled (`render_pdf = false`) or left non-rendered with a diagnostic
  reason in `receipt.json`.
- `truncated`: candidate STRIDE questions in the system section or a functional-piece section
  exceeded `max_threats_per_section` (up to `2000`; `1000` in `appsec-review.toml`), bounding the
  rendered table while accounting for the omitted row count.
- `producer_failed` (`retryable = true` when `reason == "render_failed"`): `tool-report-latex`
  container compilation failed or timed out while JSON, Markdown, HTML, SVG, and `.tex` artifacts
  remained intact (`COMPLETED_WITH_GAPS`).

Schema mismatches, missing required upstream `Artifact` files, redaction markers, or
non-deterministic reconstruction raise `IntegrityError`, failing the attempt before `current` is
updated.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Verify that `load.accepted_inputs` resolved `GENERATED_DFD`,
   `GENERATED_THREAT_MODEL`, `GENERATED_MODEL_EVIDENCE`, optional `GENERATED_MODEL_VIEWS`, and
   `THREAT_MODEL_DOCUMENTS` exclusively from `jobs/job_threat_model_generation/*/current/out/`
   with matching SHA-256 digests in `verified-inputs.json` and zero live target-checkout reads.
2. **B. Independent comparison:** Recompute system and per-piece element, flow, trust-boundary
   crossing, and `TM-…` STRIDE candidate counts from the upstream `threat-model.json` and `dfd.json`
   files; verify that `control_assessments` separate expected ASVS controls from `ev:`-cited facts,
   that `threat-model-report.json`, `.md`, `.html`, `diagrams/*.svg`, and `.tex`/`.pdf` agree, and
   that no candidate row is promoted to a confirmed vulnerability finding.
3. **C. Gaps:** Reconcile `gaps.jsonl` (`appsec-review/producer-gap/1`) and `status.json`
   (`appsec-review/instance-status/1`) against upstream threat-model gaps,
   `max_threats_per_section` truncations, and `receipt.json` LaTeX/PDF status; stop on any
   unexplained gap or silent truncation.
4. **D. Baseline:** On an authorized walk, record `stepwise.py accept` with corpus namespace,
   upstream `job_threat_model_generation` digests, report SHA-256 digests across JSON/Markdown/HTML/
   SVG/LaTeX/PDF outputs, `TM-…` row counts, and gap counts under
   `jobs/job_threat_model_report/default/current/out/threat_model_reports/`.

### Resume & Invalidation

`job_threat_model_report` executes as an atomic whole-job unit inside a fresh
`jobs/job_threat_model_report/default/attempt_<NNNN>/` directory without salvaging partial unit
outputs from prior attempts. On completion, the runtime seals `attempt_<NNNN>` read-only
(`chmod a-w`), writes `<16 KB` `status.json` (`appsec-review/instance-status/1`) alongside
`gaps.jsonl`, and atomically flips `jobs/job_threat_model_report/default/current -> attempt_<NNNN>`.

Running `--restart-from-job` on `job_threat_model_report` (or an upstream producer such as
`job_threat_model_generation`) invokes topological invalidation (`prepare_topological_restart`),
unlinking `current` on `job_threat_model_report` and its transitive DAG descendants while
preserving historical `attempt_<NNNN>` directories for forensics and keeping valid upstream
`*/current` symlinks intact. See [jobs and runtime](../../architecture/jobs-and-runtime.md) and
[recovery and repair](../../operations/recovery-repair.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | _None declared_ |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_threat_model_report/test_contract_and_settings.py`<br>`tests/unit/job_threat_model_report/test_threat_model_report.py` |
