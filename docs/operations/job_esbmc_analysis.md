---
title: "ESBMC bounded analysis"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_esbmc_analysis"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# ESBMC bounded analysis

## Purpose

`job_esbmc_analysis` checks the functions that contain accepted C and C++ scanner findings with
ESBMC, for small inputs and a limited number of loop iterations. It reads C++98 to C++23, so it
covers modern C++ that [`job_cbmc_analysis`](job_cbmc_analysis.md) refuses. It is **off by default**,
uses no model and never runs a target binary. The
[design page](../architecture/esbmc-bounded-analysis.md) explains the harness and the judgments.

A result is context for the finding it started from. It never confirms or dismisses a finding,
never creates a new lead and never counts as proof in a Lean decision. Nobody has to act on it
during a run.

## Provisioning and configuration

Build [`tool-esbmc`](../../containers/tools/esbmc/README.md) on the review host. **The image is
optional**: its catalog entry is `manual = true` and the job's settings name no tag or image ID, so
`job_image_pin_verification` doesn't ask for it. On a host without the image the job completes with
gaps: each selected source file gets one `not_attempted` result with the gap `image_unavailable`,
and the review continues. An image that doesn't match a pin set on the host gives `image_mismatch`,
and a refused signature gives `image_signature_refused`.

`[jobs.job_esbmc_analysis.settings]` in `appsec-review.toml` sets the limits:

| Limit | Default |
| --- | --- |
| Scopes / findings per scope | 512 / 512 |
| Source files / functions | 512 / 1,024 |
| Input sizes tried, in elements | 4, 16, 80 |
| Loop iterations for each input size | 6, 20, 84 |
| Time for one ESBMC command / one function / the whole job | 60 s / 240 s / 1,200 s |
| Container memory (ESBMC may use three quarters of it) | 4,096 MiB |
| Tool output per command | 16 MiB |
| Source copy per scope | 200,000 files / 128 MiB |
| Properties / summaries / trace steps / characters per trace value | 5,000 / 16 / 24 / 200 |

`input_limits` and `unwind_limits` form pairs, and each loop limit must be larger than its input
limit. The time limits must satisfy command ≤ function ≤ job.

Functions are checked one after another in the order of their findings' severity. On a large target
the job's time runs out first. Everything after that is recorded as `not_attempted` with the gap
`time_budget`. Raise `total_timeout_seconds` to cover more.

### Turning ESBMC on or off

The first of these that is set decides:

1. **For one run:** `--esbmc` or `--no-esbmc` on `appsec-review start`, `quick-review` and `run`, and on
   `scripts/review-start.sh` (`-Esbmc` / `-NoEsbmc` in PowerShell). Dagster runs carry it as the tag
   `appsec/esbmc`.
2. **For a stack:** `APPSEC_REVIEW_ESBMC=true|false`, also set by `--esbmc` / `--no-esbmc` on
   `scripts/stack-start.sh`, `stack-restart.sh` and `stack-rebuild.sh`.
3. **For a profile:** `enabled` under `[jobs.job_esbmc_analysis.settings]` in `profiles/<name>.toml`.
4. **Default:** `enabled = false` in `appsec-review.toml`.

A stack started with ESBMC off has no ESBMC job in its graph, so `review-start --esbmc` is refused
there. `--no-esbmc` on a stack that has it skips the job's three steps with `SKIPPED_POLICY` and
starts no container.

- **No-build runs:** allowed. Without a compilation database the job records its missing input as a gap.
- **Collection-only runs:** leave ESBMC out, also when a profile turns it on. Collection stops before
  anything reads its results, and the job can take 20 minutes. Asking for both `--collection-only` and `--esbmc` is an error.
- **Existing runs:** keep the choice they were started with. A run frozen before this job existed
  resumes without it.

## Process

### `load`

1. Verify the accepted source snapshot, compile database and scanner findings, with the same
   selection code as `job_cbmc_analysis`.
2. Choose the source files and functions to check, most severe findings first. Every finding left
   out for a limit, an unsupported compiler flag or a missing build record is named.
3. Write `plan.json` under `out/esbmc_plan/` and record the gaps.

### `analyze`

1. Copy the accepted source and have ESBMC parse the file once. Findings are matched to functions by
   source line.
2. Write a harness that calls the function once with symbolic arguments. A method is tried on a newly
   constructed object first, then on an object in any state.
3. Check the function with growing input and loop limits, stopping at a counterexample or when every
   branch has been reached. After a pass, count the branches the inputs reached.
4. Write `analysis.json`, the harnesses, ESBMC's output and the execution receipts under
   `out/esbmc_raw/`.

### `acceptance`

1. Reopen the plan and the analysis and verify every file they refer to.
2. Publish the results under `out/esbmc_results/` and the coverage records under
   `out/esbmc_coverage/`.
3. Write `summary.json` under `out/esbmc_summary/`, seal the attempt and make it current.

## Read the result

| Judgment | Meaning |
| --- | --- |
| `counterexample_candidate` | Some input within the limits breaks a checked property, with a trace. `counterexample_basis` says how far to trust it |
| `bounded_pass` | No checked error within the limits. **This is not proof that the function is safe** |
| `inconclusive` | ESBMC ran but didn't decide the function. The gaps say why |
| `not_attempted` | ESBMC didn't check the function: no image, no harness, or a limit was reached |

`counterexample_basis` is one of:

- `direct`: the failure needs nothing beyond the function's own arguments.
- `external_variable`: the function, or one it calls, names a variable that another file defines. ESBMC
  gave it any value.
- `stubbed_callee`: a function without a body was called on the way. Its result was arbitrary.
- `arbitrary_object_state`: the object was in a state that real code may never produce.

Every result records:

- **Limits:** `bounds` holds the input and loop limits, and whether the search was complete within them.
- **Coverage:** `branch_coverage` counts the function's branch outcomes and those reached.
- **Dependencies:** `dependencies` lists callees without a body and callees that ESBMC replaces with
  its own model, and the variables another file defines. `stubs_reached` lists the callees without a
  body that this check called.
- **Attempts:** `rounds` holds each command with its limits, result, output and receipt.
- **Assumptions:** `assumptions` and `input_limits` describe the harness.
- **What it can miss:** `false_safe_conditions` is stored in every result that isn't a counterexample.
  A pass also names the most important limits in its `reason`.

The known ways ESBMC can miss an error are listed on the
[design page](../architecture/esbmc-bounded-analysis.md#when-a-pass-can-be-wrong).

Review packages join a result to a finding by observation ID, source hash and line range. The package
shows the pass, its limits and its false-safe conditions together. A finding that ESBMC didn't cover
gets a coverage gap.

## Dataflow

```mermaid
flowchart LR
  inputs["Accepted C/C++ build material and scanner findings"] --> job["job_esbmc_analysis"]
  job --> plan["load: out/esbmc_plan/"]
  plan --> listing["analyze: ESBMC lists functions, branches and callees"]
  listing --> harness["Generated harness for each function"]
  harness --> check["Bounded checks with growing limits"]
  check --> cover["Branch count after a pass"]
  check --> raw["out/esbmc_raw/: harnesses, output, receipts"]
  cover --> raw
  raw --> acceptance["acceptance: verify and publish"]
  acceptance --> index["out/esbmc_results/ and out/esbmc_coverage/"]
  acceptance --> summary["out/esbmc_summary/"]
  index --> packages["Review packages, dossiers and reports"]
```

## Gaps

| Gap | Cause |
| --- | --- |
| `image_unavailable`, `image_mismatch`, `image_signature_refused` | The host has no usable ESBMC image |
| `parse_error` | ESBMC couldn't read the source file. The reason holds its first error |
| `function_missing`, `function_ambiguous` | The finding's line isn't inside exactly one function |
| `constructor_or_destructor`, `template_or_unnamed_scope`, `overloaded_function`, `lambda_or_call_operator`, `unnamed_parameter_type`, `program_entry_point` | The harness can't call this kind of function |
| `unwinding_incomplete` | A loop or recursion went past the largest loop limit |
| `larger_bound_incomplete` | The pass holds only for the smaller limits. The next check didn't finish |
| `branches_not_reached`, `branch_coverage_unavailable` | A pass that skipped code, or whose branch count is unknown |
| `harness_end_unreachable` | No input reached the end of the function, so nothing was established |
| `timeout`, `execution_limit`, `function_time_budget`, `time_budget`, `function_budget` | A limit ended the work; `execution_limit` is the container's own time, memory or output limit |

Missing build or scanner evidence is recorded the same way as in `job_cbmc_analysis`. Every gap also
goes to `gaps.jsonl`. No eligible C or C++ finding gives `NOT_APPLICABLE`.

## Acceptance

Checks for a separately authorized walk of this job:

1. **A. Inputs:** Compare the upstream attempts, source and compile mappings, findings and limits with
   `out/esbmc_plan/`.
2. **B. Independent comparison:** Rerun one retained harness by hand with the recorded command and
   compare its properties, limits and trace with the published result.
3. **C. Gaps:** Match every planned, failed and skipped item to a coverage record and to `gaps.jsonl`.
4. **D. Baseline:** Record the source, configuration, image and accepted artifacts before comparing runs.

## Resume and invalidation

The job is one recovery unit. `ResumePlanner` reuses `jobs/job_esbmc_analysis/default/current` when its
source, configuration and upstream attempts are unchanged and every retained file still verifies.
Otherwise the whole job runs again in a new attempt. See [job tuning](job-tuning.md) and the
[recovery runbook](recovery-repair.md).

<!-- generated:begin job=job_esbmc_analysis -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

esbmc_analysis

Job: `job_esbmc_analysis`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cbmc_analysis/job.py#L1198) |
| `analyze` | `analyze.bounded_checks` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cbmc_analysis/job.py#L1177) |
| `load` | `load.accepted_inputs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cbmc_analysis/job.py#L1162) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | current_out | optional | gap |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | current_out | required | reject |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `esbmc_coverage` | `acceptance` | `appsec-review/retrieval-index/2` | indexed | `observations` | `coverage` |
| `esbmc_plan` | `load` | `appsec-review/esbmc-plan/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `esbmc_raw` | `analyze` | `application/octet-stream` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `esbmc_results` | `acceptance` | `appsec-review/retrieval-index/2` | indexed | `observations` | `find`, `search` |
| `esbmc_summary` | `acceptance` | `appsec-review/esbmc-summary/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_esbmc_analysis/test_esbmc_analysis.py`<br>`tests/unit/job_esbmc_analysis/test_esbmc_switch.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_codeql_analysis`, `job_clang_static_analysis`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_esbmc_analysis"]
  producer0["job_target_catalog"]
  input0["source_files"]
  input_schema0["appsec-review/retrieval-index/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_cpp_compiled_analysis"]
  input1["cpp_plan_and_summary"]
  input_schema1["appsec-review/cpp-compiled-analysis/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_cpp_compiled_analysis"]
  input2["cpp_case_material"]
  input_schema2["application/octet-stream"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_evidence_collection"]
  input3["static_tool_observations"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_codeql_analysis"]
  input4["codeql_observations"]
  input_schema4["appsec-review/codeql-sarif-normalizer/4"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_clang_static_analysis"]
  input5["clang_static_observations"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  output0["esbmc_coverage"]
  output_schema0["appsec-review/retrieval-index/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["esbmc_plan"]
  output_schema1["appsec-review/esbmc-plan/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["esbmc_raw"]
  output_schema2["application/octet-stream"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["esbmc_results"]
  output_schema3["appsec-review/retrieval-index/2"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["esbmc_summary"]
  output_schema4["appsec-review/esbmc-summary/1"]
  job --> output4
  output4 -. schema .-> output_schema4
```

<!-- generated:end -->

## Tuning and whole-job recovery: `job_esbmc_analysis`

These settings can change for a new attempt of an existing run. A profile or overlay may override the
defaults from `appsec-review.toml`, within the bounds in
[`config/esbmc.py`](../../src/appsec_review/config/esbmc.py).

| Exact path in this job | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.command_timeout_seconds` | `60` | coverage | 4..600; at most the function timeout |
| `settings.function_timeout_seconds` | `240` | coverage | 1..3600; between the command timeout and the total |
| `settings.max_dependencies` | `64` | coverage | 1..1024 |
| `settings.max_functions` | `1024` | coverage | 1..10000 |
| `settings.max_instructions` | `2000000` | coverage | 1..10000000 |
| `settings.max_output_bytes` | `16777216` | coverage | 1..67108864 |
| `settings.max_proof_runs` | `4096` | coverage | 1..100000 |
| `settings.max_properties` | `5000` | coverage | 1..100000 |
| `settings.max_property_summaries` | `16` | coverage | 1..256 |
| `settings.max_scopes` | `512` | coverage | 1..10000 |
| `settings.max_seeds_per_scope` | `512` | coverage | 1..10000 |
| `settings.max_source_bytes` | `134217728` | coverage | 1..2147483648 |
| `settings.max_source_files` | `200000` | coverage | 1..1000000 |
| `settings.max_trace_steps` | `24` | coverage | 1..256 |
| `settings.max_trace_value_chars` | `200` | coverage | 1..2048 |
| `settings.max_translation_units` | `512` | coverage | 1..10000 |
| `settings.memory_mib` | `4096` | coverage | 512..16384 |
| `settings.total_timeout_seconds` | `1200` | coverage | 1..3600; at least the function timeout |

An accepted result keeps the limits it ran with. To apply larger ones, restart the run from
`job_esbmc_analysis`; the job and everything after it run again. See [job tuning](job-tuning.md).

These settings need a new run, because they change what a result means: `enabled`, `tool_id`,
`input_limits` and `unwind_limits`.
