---
title: "Indexing what Lean covers"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_lean_coverage_indexing"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Indexing what Lean covers

## Purpose

`job_lean_coverage_indexing` answers two questions about a finished run:

- **For each function:** Does Lean cover it, how well does the model match the compiled code, which
  assumptions does it rest on, and what do the shipped programs really contain of it?
- **For each finding:** What exactly was stated, what was decided, what does the decision rest on, and
  what changed since the last round?

It reads stored artifacts only. It runs no Lean and calls no model. The index is a lookup: every row
names the artifact and hash it came from, and a decision is checked against that artifact, never
against the index.

The job is off by default. Without any Lean artifact it ends as `NOT_APPLICABLE`, so switch it on only with the Lean
jobs whose results it lists. Those need [the Lean fleet](job_lean_model_generation.md#before-you-switch-the-lean-jobs-on) (`APPSEC_REVIEW_LEAN_FLEET`).

## Who may read it

Only these readers get data. The list is `ALLOWED` in `src/appsec_review/private_index.py`:

- the operator tools, through `query_lean_coverage`;
- `job_final_report_publication` and `job_detailed_finding_report`.

Everyone else is refused, above all jobs that find or judge findings and jobs that write, check or prove
Lean statements. They could copy an earlier answer, and then nobody could tell whether Lean added
anything. Before you add a job to the list, check that nothing it writes can reach such a job, in the
same run or a later one.

`job_lean_round_record` is not on the list. It needs nothing from the index, and it exists to hand records
to the next run, where they reach the jobs that write statements and proofs.

A refused request never stops anything:

- The answer is the one that an unknown tool or index name gets, and holds no data.
- The job, the cell and the attempt go on. The request does not count toward a limit.
- A grant for the index is dropped before the cell sees it. Job code that opens the index gets nothing.
- `data/access-issues/private-index.jsonl` in the run gets a line with the job, role, attempt, time and
  a hash of what was asked. No job reads this file.

To see refused requests, call `query_lean_coverage` with `mode: issues`. The
[run monitor](run-monitor.md) shows a line about them, and `lean-coverage.json` of the final report job
lists them.

> **Limit:** Python cannot stop job code that builds the path of the index file itself and opens it.
> Such code is not logged either.

## Process

### `index`

The step has one task, `index.lean_coverage`:

1. Look for Lean artifacts in this run. If there are none, end as `NOT_APPLICABLE`.
2. Read the function inventories, contracts, model manifests and comparison records, and the Lean files that
   the target ships. An input that is missing or unreadable becomes a gap.
3. Look up every function in the symbol tables, the debug information and the build records of this run.
4. Write the function part: functions, models, assumptions, programs and totals.
5. Write the finding part: claims, statements, checks, decisions and what the saved round records say.
6. Publish both parts with a manifest that lists their hashes, row counts and gaps. If one part fails, the
   other is still published and the failure is a gap.

**Functions.** The job starts from the function inventory of `job_lean_model_generation`. Each function
gets a `kind`:

| Kind | Meaning |
| --- | --- |
| `model` | It has a generated model. |
| `contract_without_model` | A contract covers it, but it has no model. `why_no_model` says why. |
| `target_lean` | Only the Lean files that the target ships cover it. |
| `none` | Nothing covers it. |
| `unknown` | An input that would answer this is missing or unreadable. |

`level` is the result of [comparing the model with compiled code](job_lean_correspondence.md):
`none`, `tested`, `bounded` or `proven`, or `not_compared` without a comparison of exactly this model.
That comparison uses a test build, not the shipped file.

**What the build contains.** Models are made from code that was compiled without optimization. The
assumption `model:front-end-ir` says that the shipped program behaves like it. So the index shows the
shipped programs next to the models, from the symbol tables, the debug information and the recorded
build commands of the same run:

| `binary_status` | Meaning |
| --- | --- |
| `in_binary` | At least one program or library has code of its own for the function. |
| `inlined_only` | It exists only as part of other functions. |
| `unclear` | The evidence does not decide it. The row says why. |
| `in_no_binary` | Every program and library was checked and none has it. |
| `not_checked` | No program or library of this build is indexed. |

A match needs the linkage name, the build ID or hash of the file, and a verified place in the source.
A name alone is never enough. Even a sure match says only that the function is there, not that the model
behaves like it. For each file, `function` shows the address ranges, how many separately compiled copies
exist, where the function was inlined, and which compiler options the model and the file do not share.

**Findings.** Each claim has its exact statement or the reason why there is none, the answers of the
statement check, the decision with what it rests on, and what happened to it in this round
(`this_round`). Facts about objects are listed with their proofs. If
[`job_lean_round_record`](job_lean_round_record.md) saved the run, `saved_round` names the contract that
now has the finding and the one that had it before. A finding that no job answered has its answer from
there. Function changes and costs of a round are only in `lean_maintenance_round`. Results of
`job_lean_finding_verification` are kept apart under `earlier_jobs`. The text of generated models and
proofs is not in the index.

## Dataflow

```mermaid
flowchart LR
  lean["Lean jobs<br/>inventory, models, comparison,<br/>statements, checks, decisions, saved run"] --> job["job_lean_coverage_indexing"]
  shipped["job_lean_formalization, job_lean_history<br/>Lean the target ships"] --> job
  build["Symbol tables, debug information,<br/>build commands of this run"] --> job
  job --> index["Function part and finding part<br/>SQLite"]
  index --> operator["Operator tool<br/>query_lean_coverage"]
  index --> reports["lean-coverage.json<br/>of the two report jobs"]
  other["Any other job"] -. "refused and logged" .-> index
```

## Model usage

None. Neither report job calls a model, so there is no runtime skill for the index. If a job that calls
a model is ever allowed, it needs a registered runtime skill. Agents that inspect a finished run use the
development skill [`inspect-lean-coverage`](../../.claude/skills/inspect-lean-coverage/SKILL.md).

## Settings

| Setting | Meaning |
| --- | --- |
| `enabled` | Off by default. Switching it on makes the two report jobs wait for the index, and changes the configuration hash of the run. |

## Published files

| Artifact | Files |
| --- | --- |
| `lean_coverage_index` | `functions.sqlite` and `findings.sqlite` |
| `lean_coverage_manifest` | `manifest.json`: hashes, counts and gaps of both parts, and every input with its hash |

Read the index through `query_lean_coverage` or `LeanCoverage`. In the SQLite files a row is split: its
search columns are only in the columns, and `source_list` in `record_json` is the number of its list of
source files and hashes in `lean_source_lists`. Thousands of rows share one list, so it is stored once.

The two report jobs each write their own `lean-coverage.json`. It is not part of the report, the SARIF
file or an export, because an exported report can come back as a claim list of a later run.

## Gaps

A missing input is always a gap, never "no Lean". `mode: gaps` lists them with the affected function or
file.

| Code | Meaning |
| --- | --- |
| `missing_input`, `unreadable_input` | An artifact is not there or cannot be read. The text says what is unknown without it. The empty files that the runtime publishes for a job that failed twice count as missing, and the text starts with "its job failed". |
| `no_inventory`, `inventory_not_published` | There is no function inventory, or not the one a model was made from. |
| `source_state_not_compared`, `other_source_state` | It is unknown whether the inventory and the build are of the same source, or they are not. |
| `unit_not_compiled`, `contract_function_not_compiled` | A source file or a function of a contract is not in the inventory. |
| `component_without_model` | A contract has no model. |
| `no_comparison`, `correspondence_for_other_model` | Models without a comparison, or comparisons of another model. |
| `assumption_contradicted_by_compiled_code` | An assumption says that a function never returns, but its code can. |
| `no_binary_evidence`, `no_build_commands`, `binary_evidence_incomplete` | What is missing about the built files. |
| `built_function_not_in_inventory` | A shipped file has a function of the target that the inventory does not list. |
| `built_functions_of_unknown_source` | Functions in built files whose place in the source is not verified. |
| `modeled_function_in_no_binary` | The function has a model, but nothing that ships contains it. |
| `modeled_function_unclear_in_binaries` | The same question without a clear answer. |
| `program_not_found`, `program_without_listed_function`, `program_not_in_contract` | The programs of a contract and the built files do not agree. |
| `statement_of_unread_contract`, `record_of_another_claim_version`, `record_without_claim` | A record about a finding does not fit the contract or the claim set. |
| `findings_of_other_source` | Findings about another source state. The functions at their places may be wrong. |

Two things the evidence cannot show:

- The debug-symbol index leaves out inlined code of third-party libraries. So it stays `unclear` whether
  such a function was inlined.
- An inlined copy that left no instructions leaves no trace.

## Acceptance

1. **A. Inputs:** Compare the inputs in `manifest.json` with the accepted outputs of the Lean jobs and of
   the build and symbol jobs. Each input is there with its hash, or there is a gap for it.
2. **B. Independent comparison:** Count the functions of each inventory and the claims of the claim set.
   The index has every one of them. Take some functions and look for their linkage names in the shipped
   files with `nm`. Take some decisions and compare them with their files in `lean_determination_result`.
3. **C. Gaps:** Compare the gap counts in `manifest.json` with the job's gaps.
4. **D. Baseline:** Keep the counts per `kind`, `level` and `binary_status` and compare them with the next
   run.

## Resume and invalidation

An interrupted job starts over as a whole in a new attempt. A finished job is reused while its inputs,
settings and [code](recovery-repair.md#lean-jobs-repeat-when-their-code-changes) stay the same. A new decision or a new build gives a new index. The same inputs give
byte-identical files.

<!-- generated:begin job=job_lean_coverage_indexing -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

Index which functions and findings Lean covers, and what the build really contains of them.

Job: `job_lean_coverage_indexing`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `index` | `index.lean_coverage` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/lean/fault_barrier.py#L143) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_lean_model_generation` | `lean_component_contract` | `appsec-review/lean-component-contract/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_manifest` | `appsec-review/lean-model-manifest/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_snapshot_inventory` | `appsec-review/lean-snapshot-inventory/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_generation_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_lean_correspondence` | `lean_function_correspondence` | `appsec-review/lean-function-correspondence/1` | current_out | optional | gap |
| `job_lean_formalization` | `lean_formalization_summary` | `appsec-review/lean-formalization-summary/1` | current_out | optional | gap |
| `job_lean_formalization` | `lean_formalization_coverage` | `appsec-review/lean-formalization-coverage/1` | current_out | optional | gap |
| `job_lean_history` | `lean_history` | `appsec-review/lean-history/1` | current_out | required | reject |
| `job_lean_claim_intake` | `lean_claim_set` | `appsec-review/lean-claim-set/1` | current_out | required | reject |
| `job_lean_claim_intake` | `lean_claim_intake` | `appsec-review/lean-claim-intake/1` | current_out | required | reject |
| `job_lean_proposition_freeze` | `lean_frozen_proposition` | `appsec-review/lean-frozen-proposition/1` | current_out | optional | gap |
| `job_lean_proposition_freeze` | `lean_unfrozen_result` | `appsec-review/lean-determination-result/1` | current_out | optional | gap |
| `job_lean_statement_check` | `lean_statement_check` | `appsec-review/lean-statement-check/1` | current_out | optional | gap |
| `job_lean_determination` | `lean_determination_result` | `appsec-review/lean-determination-result/1` | current_out | optional | gap |
| `job_lean_determination` | `lean_determination_round_items` | `appsec-review/lean-determination-round-items/1` | current_out | optional | gap |
| `job_lean_finding_verification` | `lean_finding_results` | `appsec-review/lean-finding-result/1` | current_out | optional | gap |
| `job_lean_fact_proof` | `lean_fact_round_items` | `appsec-review/lean-fact-round-items/1` | current_out | optional | gap |
| `job_lean_fact_proof` | `lean_fact_statement` | `appsec-review/lean-fact-statement/1` | current_out | optional | gap |
| `job_lean_fact_proof` | `lean_fact_proof` | `appsec-review/lean-fact-proof/1` | current_out | optional | gap |
| `job_lean_round_record` | `lean_run_record` | `appsec-review/lean-run-record/1` | current_out | optional | gap |
| `job_lean_round_record` | `lean_maintenance_round` | `appsec-review/lean-maintenance-round/1` | current_out | optional | gap |
| `job_debug_symbol_indexing` | `normalized_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_debug_symbol_indexing` | `debug_symbol_summary` | `appsec-review/debug-symbol-indexing/1` | current_out | required | reject |
| `job_debug_symbol_indexing` | `raw_artifact_refs` | `appsec-review/debug-symbol-inputs/1` | current_out | optional | gap |
| `job_debug_symbol_indexing` | `symbol_coverage` | `appsec-review/debug-symbol-coverage/1` | current_out | required | reject |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `lean_coverage_index` | `index` | `appsec-review/artifact-file/1` | artifact_only | Not indexed | Undeclared ([T-147](../TODO.md)) |
| `lean_coverage_manifest` | `index` | `appsec-review/lean-coverage-index/1` | artifact_only | Not indexed | Undeclared ([T-147](../TODO.md)) |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_lean_coverage_indexing/test_access.py`<br>`tests/unit/job_lean_coverage_indexing/test_decisions.py`<br>`tests/unit/job_lean_coverage_indexing/test_index.py`<br>`tests/unit/job_lean_coverage_indexing/test_invisible.py`<br>`tests/unit/job_lean_coverage_indexing/test_placement.py`<br>`tests/unit/job_lean_coverage_indexing/test_readers.py`<br>`tests/unit/job_lean_coverage_indexing/test_saved_run.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_lean_history`, `job_lean_finding_verification`, `job_lean_round_record`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_lean_coverage_indexing"]
  producer0["job_lean_model_generation"]
  input0["lean_component_contract"]
  input_schema0["appsec-review/lean-component-contract/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_lean_model_generation"]
  input1["lean_model_manifest"]
  input_schema1["appsec-review/lean-model-manifest/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_lean_model_generation"]
  input2["lean_snapshot_inventory"]
  input_schema2["appsec-review/lean-snapshot-inventory/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_lean_model_generation"]
  input3["lean_model_generation_tool_io"]
  input_schema3["appsec-review/container-execution/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_lean_correspondence"]
  input4["lean_function_correspondence"]
  input_schema4["appsec-review/lean-function-correspondence/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_lean_formalization"]
  input5["lean_formalization_summary"]
  input_schema5["appsec-review/lean-formalization-summary/1"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_lean_formalization"]
  input6["lean_formalization_coverage"]
  input_schema6["appsec-review/lean-formalization-coverage/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_lean_history"]
  input7["lean_history"]
  input_schema7["appsec-review/lean-history/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_lean_claim_intake"]
  input8["lean_claim_set"]
  input_schema8["appsec-review/lean-claim-set/1"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_lean_claim_intake"]
  input9["lean_claim_intake"]
  input_schema9["appsec-review/lean-claim-intake/1"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_lean_proposition_freeze"]
  input10["lean_frozen_proposition"]
  input_schema10["appsec-review/lean-frozen-proposition/1"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_lean_proposition_freeze"]
  input11["lean_unfrozen_result"]
  input_schema11["appsec-review/lean-determination-result/1"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_lean_statement_check"]
  input12["lean_statement_check"]
  input_schema12["appsec-review/lean-statement-check/1"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_lean_determination"]
  input13["lean_determination_result"]
  input_schema13["appsec-review/lean-determination-result/1"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_lean_determination"]
  input14["lean_determination_round_items"]
  input_schema14["appsec-review/lean-determination-round-items/1"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_lean_finding_verification"]
  input15["lean_finding_results"]
  input_schema15["appsec-review/lean-finding-result/1"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_lean_fact_proof"]
  input16["lean_fact_round_items"]
  input_schema16["appsec-review/lean-fact-round-items/1"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_lean_fact_proof"]
  input17["lean_fact_statement"]
  input_schema17["appsec-review/lean-fact-statement/1"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_lean_fact_proof"]
  input18["lean_fact_proof"]
  input_schema18["appsec-review/lean-fact-proof/1"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_lean_round_record"]
  input19["lean_run_record"]
  input_schema19["appsec-review/lean-run-record/1"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_lean_round_record"]
  input20["lean_maintenance_round"]
  input_schema20["appsec-review/lean-maintenance-round/1"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_debug_symbol_indexing"]
  input21["normalized_symbols"]
  input_schema21["appsec-review/retrieval-index/2"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_debug_symbol_indexing"]
  input22["debug_symbol_summary"]
  input_schema22["appsec-review/debug-symbol-indexing/1"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_debug_symbol_indexing"]
  input23["raw_artifact_refs"]
  input_schema23["appsec-review/debug-symbol-inputs/1"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_debug_symbol_indexing"]
  input24["symbol_coverage"]
  input_schema24["appsec-review/debug-symbol-coverage/1"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_post_build_security_assessment"]
  input25["build_security"]
  input_schema25["appsec-review/retrieval-index/2"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_cpp_compiled_analysis"]
  input26["binary_symbols"]
  input_schema26["appsec-review/retrieval-index/2"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_target_catalog"]
  input27["source_files"]
  input_schema27["appsec-review/retrieval-index/2"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  producer28["job_target_catalog"]
  input28["declaration_symbols"]
  input_schema28["appsec-review/retrieval-index/2"]
  producer28 --> input28 --> job
  input28 -. schema .-> input_schema28
  output0["lean_coverage_index"]
  output_schema0["appsec-review/artifact-file/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["lean_coverage_manifest"]
  output_schema1["appsec-review/lean-coverage-index/1"]
  job --> output1
  output1 -. schema .-> output_schema1
```

<!-- generated:end -->
