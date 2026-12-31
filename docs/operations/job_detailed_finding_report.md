---
title: "detailed_finding_report"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_detailed_finding_report"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# detailed_finding_report

## Purpose

Assemble a deterministic per-defect visual report (`appsec-review/detailed-finding-report/1`) from
the certified final publication gate snapshot and optional accepted code-graph slices. Each
publishable confirmed defect is paired with three complementary bounded code-flow diagrams —
**3a** (source taint / invariant flow), **3b** (call-fanout slice from accepted `alternate_cpg` or
offline `tool-exe-viewer` `peelf_viewer --graph fanout,cfg`), and **3c** (intra-procedural function control-flow graph) —
rendered across JSON, Markdown, HTML, LaTeX and PDF without re-adjudicating findings, reading the
live target tree or upgrading assurance.

After the defects, Markdown, HTML and PDF list the issues that weren't examined further, from the certified
[`review_scope`](../architecture/filtered-issue-stream.md#what-the-reports-show). The JSON doesn't have them.
A defect without a final rating shows the one that this view has for it, marked as not final. The JSON and the
diagrams keep `UNSPECIFIED`.

With the [Lean coverage index](job_lean_coverage_indexing.md) switched on, the job also writes
`lean-coverage.json` with what the index has on the functions of each reported defect. This file is
not part of the report or of any export.

<!-- generated:begin job=job_detailed_finding_report -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

detailed_finding_report

Job: `job_detailed_finding_report`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_detailed_finding_report/job.py#L1420) |
| `load` | `load.accepted_inputs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_detailed_finding_report/job.py#L1127) |
| `report` | `report.assemble` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_detailed_finding_report/job.py#L1188) |
| `report` | `report.render` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_detailed_finding_report/job.py#L1289) |
| `report` | `report.render_pdf` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_detailed_finding_report/job.py#L1352) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_final_publication_gate` | `publication_gate_decisions` | `appsec-review/final-publication-gate/2` | current_out | required | reject |
| `job_code_graph_index` | `code_graph_summary` | `appsec-review/code-graph-index/1` | current_out | required | reject |
| `job_code_graph_index` | `alternate_cpg` | `appsec-review/alternate-cpg/1` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_lean_round_record` | `lean_run_record` | `appsec-review/lean-run-record/1` | current_out | optional | gap |
| `job_lean_round_record` | `lean_round_bundle` | `appsec-review/lean-round-bundle/1` | current_out | optional | gap |
| `job_lean_claim_intake` | `lean_claim_intake` | `appsec-review/lean-claim-intake/1` | current_out | required | reject |
| `job_lean_coverage_indexing` | `lean_coverage_index` | `appsec-review/artifact-file/1` | current_out | optional | gap |
| `job_lean_coverage_indexing` | `lean_coverage_manifest` | `appsec-review/lean-coverage-index/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `detailed_finding_reports` | `acceptance` | `appsec-review/detailed-finding-report/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_coverage` | `acceptance` | `appsec-review/lean-coverage-report/1` | artifact_only | Not indexed | Undeclared ([T-147](../TODO.md)) |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_detailed_finding_report/test_contract_and_settings.py`<br>`tests/unit/job_detailed_finding_report/test_detailed_finding_report.py`<br>`tests/unit/job_detailed_finding_report/test_lean_decisions.py`<br>`tests/unit/lean_determination/test_decision_report.py`<br>`tests/unit/lean_determination/test_determination_times.py`<br>`tests/unit/lean_determination/test_library_advisories.py`<br>`tests/unit/lean_determination/test_nothing_judged.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_final_publication_gate`, `job_lean_coverage_indexing`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_detailed_finding_report"]
  producer0["job_final_publication_gate"]
  input0["publication_gate_decisions"]
  input_schema0["appsec-review/final-publication-gate/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_code_graph_index"]
  input1["code_graph_summary"]
  input_schema1["appsec-review/code-graph-index/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_code_graph_index"]
  input2["alternate_cpg"]
  input_schema2["appsec-review/alternate-cpg/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_language_build"]
  input3["language_build_receipts"]
  input_schema3["appsec-review/language-build-handoff/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_lean_round_record"]
  input4["lean_run_record"]
  input_schema4["appsec-review/lean-run-record/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_lean_round_record"]
  input5["lean_round_bundle"]
  input_schema5["appsec-review/lean-round-bundle/1"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_lean_claim_intake"]
  input6["lean_claim_intake"]
  input_schema6["appsec-review/lean-claim-intake/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_lean_coverage_indexing"]
  input7["lean_coverage_index"]
  input_schema7["appsec-review/artifact-file/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_lean_coverage_indexing"]
  input8["lean_coverage_manifest"]
  input_schema8["appsec-review/lean-coverage-index/1"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  output0["detailed_finding_reports"]
  output_schema0["appsec-review/detailed-finding-report/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["lean_coverage"]
  output_schema1["appsec-review/lean-coverage-report/1"]
  job --> output1
  output1 -. schema .-> output_schema1
```

<!-- generated:end -->

## Process

The [handler](../../src/appsec_review/jobs/job_detailed_finding_report/job.py) consumes the
certified [gate snapshot](../../src/appsec_review/jobs/job_final_publication_gate/verify.py) and
projects deterministic defect slices through
[`reporting/detailed_finding_report.py`](../../src/appsec_review/reporting/detailed_finding_report.py)
and [`reporting/code_flow.py`](../../src/appsec_review/reporting/code_flow.py).

### `load`

1. In `load.accepted_inputs`, resolve `publication_gate_decisions` (`job_final_publication_gate`),
   `code_graph_summary` (`job_code_graph_index`), and `language_build_receipts`
   (`job_language_build`) via `Job.consumes` (`ctx.inputs(...)` / `ctx.read_json_inputs(...)`) from
   upstream `current/out/` directories and re-verify the gate document plus bound confirmed
   dossiers.
2. Optionally read the consumed `job_code_graph_index` `alternate_cpg` artifact via
   `Job.consumes`; when absent or degraded, stream a bounded `appsec-review/producer-gap/1`
   qualification rather than inventing call-graph edges or reading unverified files.
3. Read the Lean results that the gate bound, only to show their status and count.

### `report`

1. In `report.assemble`, build one ordered defect entry per gate-publishable confirmed
   finding, resolve `3b` call-fanout and `3c` function CFG blocks from `alternate_cpg` first and—for
   compiled native/managed defects missing graph slices—batch headless `tool-exe-viewer`
   (`peelf_viewer` v1.1.0 `--headless --graph fanout,cfg --symbols-file` with optional `--debug-file`
   under `--network none`) before falling back to honest dossier structural diagrams, and
   materialize deterministic `3a`, `3b` (up to `max_fanout_nodes`), and `3c` (up to `max_cfg_nodes`)
   diagram bundles (`.svg`, `.mmd`, `.dot`) under `out/detailed_finding_reports/diagrams/<defect_slug>/`
   plus `detailed-finding-report.json`.
   Findings hidden by a [risk exception](risk-exceptions.md) are left out. Without control-flow
   blocks, a diagram says that the guard state isn't shown.
2. In `report.render`, render `detailed-finding-report.md` and self-contained
   `detailed-finding-report.html` embedding the inline SVG slices and explicit gap notices when a
   slice has no accepted graph backing.
3. In `report.render_pdf`, emit `detailed-finding-report.tex` and compile
   `detailed-finding-report.pdf` through the pinned `tool-report-latex` image within
   `render_timeout_seconds` and `max_pdf_bytes`, recording renderer outcomes in `receipt.json`.

### `acceptance`

1. In `acceptance.publish_handoff`, re-verify the bound gate snapshot, schema-validate
   `detailed-finding-report.json` under `out/detailed_finding_reports/`, re-render Markdown and
   HTML to confirm exact byte determinism, verify every referenced diagram file hash, stream
   canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), seal
   `jobs/job_detailed_finding_report/default/attempt_<NNNN>/` read-only (`chmod a-w`), and
   atomically flip `current -> attempt_<NNNN>`.

## Lean decisions

If the [Lean determination jobs](job_lean_determination.md) saved a run, the Markdown, HTML and PDF mark
each finding with its decision, and first name the findings on which the review and Lean contradict each
other. The JSON never has a decision. Refuted findings stay in their lists unless
`move_refuted_findings = true` is set for this job. The full page with every decision, and the rules for
both reports, are in [the final report job](job_final_report_publication.md#lean-decisions).

## Dataflow

```mermaid
flowchart LR
  gate["jobs/job_final_publication_gate/*/current/out/publication_gate_decisions/"] --> load["load.accepted_inputs"]
  cpg["jobs/job_code_graph_index/*/current/out/{code_graph_summary,alternate_cpg}/"] --> load
  lbuild["jobs/job_language_build/*/current/out/language_build_receipts/"] --> load
  job["job_detailed_finding_report"] --> load
  load --> assemble["report.assemble (+ headless tool-exe-viewer fanout,cfg fallback)"]
  assemble --> diag["diagrams/<defect>/{3a,3b,3c}.{svg,mmd,dot} + detailed-finding-report.json"]
  diag --> render["report.render"]
  render --> mdhtml["detailed-finding-report.md + detailed-finding-report.html"]
  diag --> pdf["report.render_pdf"]
  pdf --> texpdf["detailed-finding-report.tex + detailed-finding-report.pdf + receipt.json"]
  mdhtml --> accept["acceptance.publish_handoff -> out/detailed_finding_reports/"]
  texpdf --> accept
  accept --> out["chmod a-w + atomic current -> attempt_<NNNN>"]
```

## Gaps

Missing or corrupt required gate inputs fail closed before publication. Optional `alternate_cpg`
unavailability, findings without ordered path steps or CFG nodes, and PDF renderer unavailability
or oversize outputs stream canonical `appsec-review/producer-gap/1` records (`strict_gaps = True`)
to `gaps.jsonl` and emit explicit per-slice qualification placeholders while preserving valid
sibling defect diagrams and the JSON, Markdown and HTML publications.

## Acceptance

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

## Resume and invalidation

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

In a run with Lean results, `input_identity` covers the code that shows Lean decisions, so the job repeats after a
change there ([recovery](recovery-repair.md#lean-jobs-repeat-when-their-code-changes)). Without them it is empty.
