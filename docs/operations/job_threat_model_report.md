---
title: "threat_model_report"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_threat_model_report"]
last reconciled: "ea03df9695991eafe37065717624278af845a74c"
---

# threat_model_report

## Purpose

`job_threat_model_report` runs immediately after `job_threat_model_generation` (and before
`job_review_data_indexing` when enabled) to render deterministic STRIDE threat model reports in
JSON, Markdown, self-contained HTML, and LaTeX/PDF (`appsec-review/tool-report-latex:1.0.0`).

<!-- generated:begin job=job_threat_model_report -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/datasets.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

threat_model_report

Job: `job_threat_model_report`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `lifecycle` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_report/job.py#L818) |
| `load` | `load.accepted_inputs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_report/job.py#L615) |
| `report` | `report.assemble` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_report/job.py#L654) |
| `report` | `report.render` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_report/job.py#L713) |
| `report` | `report.render_pdf` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_report/job.py#L760) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_threat_model_generation` | `handoff` | `appsec-review/job-handoff/2` | handoff | required | reject |
| `job_threat_model_generation` | `generated_dfd` | `appsec-review/generated-dfd/1` | handoff | optional | gap |
| `job_threat_model_generation` | `generated_threat_model` | `appsec-review/generated-threat-model/1` | handoff | optional | gap |
| `job_threat_model_generation` | `generated_model_evidence` | `appsec-review/generated-model-evidence/1` | handoff | optional | gap |
| `job_threat_model_generation` | `generated_model_views` | `text/markdown` | handoff | optional | gap |
| `job_threat_model_generation` | `threat_model_documents` | `appsec-review/threat-model-generation/1` | handoff | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `threat_model_reports` | `acceptance` | `appsec-review/threat-model-report/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_threat_model_report/test_contract_and_settings.py`<br>`tests/unit/job_threat_model_report/test_threat_model_report.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_threat_model_generation`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_threat_model_report"]
  producer0["job_threat_model_generation"]
  input0["handoff"]
  input_schema0["appsec-review/job-handoff/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_threat_model_generation"]
  input1["generated_dfd"]
  input_schema1["appsec-review/generated-dfd/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_threat_model_generation"]
  input2["generated_threat_model"]
  input_schema2["appsec-review/generated-threat-model/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_threat_model_generation"]
  input3["generated_model_evidence"]
  input_schema3["appsec-review/generated-model-evidence/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_threat_model_generation"]
  input4["generated_model_views"]
  input_schema4["text/markdown"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_threat_model_generation"]
  input5["threat_model_documents"]
  input_schema5["appsec-review/threat-model-generation/1"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  output0["threat_model_reports"]
  output_schema0["appsec-review/threat-model-report/1"]
  job --> output0
  output0 -. schema .-> output_schema0
```

<!-- generated:end -->

## Authority and Trust

- Consumes only accepted `job_threat_model_generation` handoff artifacts (`TargetAccess.ACCEPTED_EVIDENCE`),
  never mounting or inspecting the live target repository.
- Every rendered diagram and STRIDE issue row remains routing context (`EvidenceAuthority.ROUTING_CONTEXT`,
  `threats_are_questions = true`), never a confirmed defect finding.
- Missing or skipped upstream evidence is surfaced explicitly as a named coverage gap, never as proof
  that a subsystem or trust boundary is clean.

## Report Structure

1. **Executive Threat Model Summary**: system element/flow/crossing counts, STRIDE distribution bar chart,
   trust-boundary crossing controls summary, documented roles, trust assumptions, and named gaps.
2. **Overall System Threat Model**: zero-overlap system DFD diagram (`diagrams/dfd.svg` in Markdown,
   isolated SVG in HTML, vector TikZ in LaTeX/PDF) immediately followed by the paginated 4-column
   STRIDE candidate issues table:
   - `Finding ID` — deterministic candidate `threat:<sha256[:16]>` identifier
   - `STRIDE CAT` — `S (Spoofing)` through `E (Elevation of Priv.)`
   - `Control name` — bound OWASP/ASVS controls, boundary-crossing guards, or `None observed (...)`
   - `Description of issue` — priority tag, mitigation state, candidate review question, and primary code/IaC locator
3. **Subsystem & Functional Piece Threat Models**: per-piece isolated DFD diagram (`diagrams/pieces/<slug>.svg`)
   followed by that piece's scoped 4-column STRIDE candidate issues table.

## Configuration (`[jobs.job_threat_model_report.settings]`)

- `enabled` (`bool`, default `false`): requires `jobs.job_threat_model_generation.settings.enabled = true`.
- `include_pieces` (`bool`, default `true`): include per-piece DFD diagrams and issue tables.
- `include_roles_and_assumptions` (`bool`, default `true`): include documented roles, assumptions, and gaps.
- `include_boundary_controls` (`bool`, default `true`): include trust-boundary crossing control summary.
- `max_threats_per_section` (`int` in `[1, 1000]`, default `200`): bound rows per section with explicit truncation receipt.
- `table_page_rows` (`int` in `[4, 50]`, default `18`): rows per table card so PDF pages never overflow vertically.
- `render_pdf` (`bool`, default `true`): compile `threat-model-report.pdf` via `tool-report-latex:1.0.0`.
- `image_tag` (`str`, default `"appsec-review/tool-report-latex:1.0.0"`), `image_id` (populated via `host-pins.toml`),
  `render_timeout_seconds` (`int` in `[1, 600]`, default `300`), `max_pdf_bytes` (`int` in `[1, 67108864]`, default `33554432`).
