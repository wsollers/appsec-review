---
title: "threat_model_report"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_threat_model_report"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# threat_model_report

## Purpose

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
`cannot_verify` establishes no fact. It does not say that nothing was found: when the threat's
mitigation is `gap_identified`, the question also has a `verified_failure` with its own citations, shown
first as "Verified failure", and the short summary names the failed requirement. Both states show the missing fact and the role that can supply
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

<!-- generated:begin job=job_threat_model_report -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

threat_model_report

Job: `job_threat_model_report`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `lifecycle` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_report/job.py#L895) |
| `load` | `load.accepted_inputs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_report/job.py#L697) |
| `report` | `report.assemble` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_report/job.py#L730) |
| `report` | `report.render` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_report/job.py#L789) |
| `report` | `report.render_pdf` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_report/job.py#L837) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_threat_model_generation` | `generated_dfd` | `appsec-review/generated-dfd/1` | current_out | required | reject |
| `job_threat_model_generation` | `generated_threat_model` | `appsec-review/generated-threat-model/2` | current_out | required | reject |
| `job_threat_model_generation` | `generated_model_evidence` | `appsec-review/generated-model-evidence/1` | current_out | required | reject |
| `job_threat_model_generation` | `generated_model_views` | `text/markdown` | current_out | optional | gap |
| `job_threat_model_generation` | `threat_model_documents` | `appsec-review/threat-model-generation/1` | current_out | required | reject |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `threat_model_reports` | `acceptance` | `appsec-review/threat-model-report/2` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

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
  input0["generated_dfd"]
  input_schema0["appsec-review/generated-dfd/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_threat_model_generation"]
  input1["generated_threat_model"]
  input_schema1["appsec-review/generated-threat-model/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_threat_model_generation"]
  input2["generated_model_evidence"]
  input_schema2["appsec-review/generated-model-evidence/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_threat_model_generation"]
  input3["generated_model_views"]
  input_schema3["text/markdown"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_threat_model_generation"]
  input4["threat_model_documents"]
  input_schema4["appsec-review/threat-model-generation/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  output0["threat_model_reports"]
  output_schema0["appsec-review/threat-model-report/2"]
  job --> output0
  output0 -. schema .-> output_schema0
```

<!-- generated:end -->

## Process

See the [handler](../../src/appsec_review/jobs/job_threat_model_report/job.py),
[report contracts and renderers](../../src/appsec_review/jobs/job_threat_model_report/contracts.py),
and [typed settings](../../src/appsec_review/jobs/job_threat_model_report/settings.py).

### `acceptance`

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

### `load`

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

### `report`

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

## Dataflow

```mermaid
flowchart LR
  tmg_docs["job_threat_model_generation / THREAT_MODEL_DOCUMENTS"] --> load["load.accepted_inputs"]
  tmg_model["job_threat_model_generation / GENERATED_THREAT_MODEL"] --> load
  tmg_dfd["job_threat_model_generation / GENERATED_DFD + GENERATED_MODEL_EVIDENCE + GENERATED_MODEL_VIEWS"] --> load
  job["job_threat_model_report"] --> load
  load --> verified["verified-inputs.json"]
  verified --> assemble["report.assemble"]
  assemble --> json_out["threat-model-report.json"]
  json_out --> render["report.render"]
  json_out --> pdf["report.render_pdf (tool-report-latex:1.0.0)"]
  render --> views["threat-model-report.md + .html + diagrams/*.svg"]
  pdf --> latex_out["threat-model-report.tex + .pdf + receipt.json"]
  views --> accept["acceptance.publish_handoff"]
  latex_out --> accept
  accept --> published["jobs/job_threat_model_report/default/current/out/threat_model_reports/"]
  load -. "upstream gaps" .-> gaps["streaming gaps.jsonl"]
  assemble -. "max_threats_per_section" .-> gaps
  pdf -. "render_failed / disabled" .-> gaps
  gaps --> accept
```

All upstream reads come from sealed `jobs/job_threat_model_generation/*/current/out/` directories
declared on `Job.consumes`; see [job input contracts](../architecture/job-input-contracts.md),
[job interchange](../architecture/job-interchange.md), and [image pins](image-pin-verification.md).

## Gaps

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

## Acceptance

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

## Resume and invalidation

`job_threat_model_report` executes as an atomic whole-job unit inside a fresh
`jobs/job_threat_model_report/default/attempt_<NNNN>/` directory without salvaging partial unit
outputs from prior attempts. On completion, the runtime seals `attempt_<NNNN>` read-only
(`chmod a-w`), writes `<16 KB` `status.json` (`appsec-review/instance-status/1`) alongside
`gaps.jsonl`, and atomically flips `jobs/job_threat_model_report/default/current -> attempt_<NNNN>`.

Running `--restart-from-job` on `job_threat_model_report` (or an upstream producer such as
`job_threat_model_generation`) invokes topological invalidation (`prepare_topological_restart`),
unlinking `current` on `job_threat_model_report` and its transitive DAG descendants while
preserving historical `attempt_<NNNN>` directories for forensics and keeping valid upstream
`*/current` symlinks intact. See [jobs and runtime](../architecture/jobs-and-runtime.md) and
[recovery and repair](recovery-repair.md).
