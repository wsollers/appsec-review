---
title: "svf_alias_analysis"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_svf_alias_analysis"]
last reconciled: "992489093b6a0ee78fee4fcf085b62c7c75f017d"
---

# svf_alias_analysis

## Purpose

Compute bounded points-to sets, indirect-call targets and memory-object relationships from
accepted native compile/link inputs for independent graph cross-checking. These are facts about
the analyzed bitcode, not findings. Open-world modules, incomplete sites and truncated target sets
cannot justify negative claims about aliases or callees outside the modeled program.

SVF is retired from default reviews under [T-168/T-169](../TODO.md), replaced by Alternate CPG.
The retained manual/replay path is default-disabled. Disabled selection omits the job without a
skip summary; retirement metadata appears only when an admitted execution reaches publication.
The tool is manual-only in the image catalog. This page does not authorize activation.

<!-- generated:begin job=job_svf_alias_analysis -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

svf_alias_analysis

Job: `job_svf_alias_analysis`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_svf_alias_analysis/job.py#L823) |
| `analyze` | `analyze.scopes` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_svf_alias_analysis/job.py#L799) |
| `load` | `load.accepted_cpp` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_svf_alias_analysis/job.py#L792) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | current_out | optional | gap |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `svf_alias_raw` | `analyze` | `application/json` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `svf_alias_scope_coverage` | `acceptance` | `appsec-review/cpp-index-coverage/1` | indexed | `analysis` | `coverage` |
| `svf_alias_sets` | `analyze` | `appsec-review/retrieval-index/2` | indexed | `analysis` | `find` |
| `svf_alias_summary` | `acceptance` | `appsec-review/svf-alias-analysis-handoff/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | `tests/live/test_svf_live.py` |
| unit | `tests/unit/job_svf_alias_analysis/test_contract.py`<br>`tests/unit/job_svf_alias_analysis/test_svf_alias_analysis.py`<br>`tests/unit/job_svf_alias_analysis/test_svf_tool.py`<br>`tests/graph/test_svf_crosscheck.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_cpp_compiled_analysis`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_svf_alias_analysis"]
  producer0["job_cpp_compiled_analysis"]
  input0["cpp_build_graph"]
  input_schema0["appsec-review/retrieval-index/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_cpp_compiled_analysis"]
  input1["clang_ast"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_cpp_compiled_analysis"]
  input2["llvm_ir"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_cpp_compiled_analysis"]
  input3["infer_observations"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_cpp_compiled_analysis"]
  input4["binary_symbols"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_cpp_compiled_analysis"]
  input5["cpp_blocked_branches"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_cpp_compiled_analysis"]
  input6["cpp_plan_and_summary"]
  input_schema6["appsec-review/cpp-compiled-analysis/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_cpp_compiled_analysis"]
  input7["cpp_case_material"]
  input_schema7["application/octet-stream"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_evidence_collection"]
  input8["static_tool_observations"]
  input_schema8["appsec-review/retrieval-index/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_evidence_collection"]
  input9["static_tool_evidence"]
  input_schema9["appsec-review/static-tool-evidence/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_evidence_collection"]
  input10["static_tool_io"]
  input_schema10["appsec-review/container-execution/1"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_target_catalog"]
  input11["target_artifact_inputs"]
  input_schema11["appsec-review/target-artifact-intake/1"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_target_catalog"]
  input12["source_files"]
  input_schema12["appsec-review/retrieval-index/2"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_target_catalog"]
  input13["declaration_symbols"]
  input_schema13["appsec-review/retrieval-index/2"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_target_catalog"]
  input14["components"]
  input_schema14["appsec-review/retrieval-index/2"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_target_catalog"]
  input15["target_documents"]
  input_schema15["appsec-review/retrieval-index/2"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_target_catalog"]
  input16["build_units"]
  input_schema16["appsec-review/retrieval-index/2"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_target_catalog"]
  input17["catalog_documents"]
  input_schema17["appsec-review/target-catalog/1"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  output0["svf_alias_raw"]
  output_schema0["application/json"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["svf_alias_scope_coverage"]
  output_schema1["appsec-review/cpp-index-coverage/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["svf_alias_sets"]
  output_schema2["appsec-review/retrieval-index/2"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["svf_alias_summary"]
  output_schema3["appsec-review/svf-alias-analysis-handoff/1"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->

## Process

Source: [handler and record normalization](../../src/appsec_review/jobs/job_svf_alias_analysis/job.py),
[module planning](../../src/appsec_review/jobs/job_svf_alias_analysis/planning.py), and
[accepted-scope execution](../../src/appsec_review/jobs/cpp_index_scopes.py).

### `load`

1. Resolve `CPP_BUILD_GRAPH`, `CPP_PLAN_AND_SUMMARY`, optional `CPP_CASE_MATERIAL` (`kind="dir"`),
   `STATIC_TOOL_OBSERVATIONS` / `STATIC_TOOL_EVIDENCE`, and `job_target_catalog` `Artifact`s from
   `jobs/<upstream>/*/current/out/<artifact>/` via `Job.consumes`, verifying source maps, compile
   databases, and snapshot agreement. Retain unavailable catalogs and commandless projects
   separately.
2. Freeze runnable scope identities; this producer does not acquire new sources or rebuild the
   `job_language_build` result.

### `analyze`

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

### `acceptance`

1. Compose analysis shards and unavailable-scope coverage into `SVF_ALIAS_SUMMARY`
   (`out/svf_alias_summary/svf-alias-analysis-summary.json`,
   `appsec-review/svf-alias-analysis-handoff/1`) with record, module, and closed-world-module
   counts.
2. Seal `jobs/job_svf_alias_analysis/default/attempt_<NNNN>/` read-only (`chmod a-w`), write
   compact `<16 KB` `status.json` (`appsec-review/instance-status/1`) plus streaming `gaps.jsonl`
   (`appsec-review/producer-gap/1`), and atomically flip `current -> attempt_<NNNN>`. No runnable
   or unavailable cases is `NOT_APPLICABLE`; all analyzed scopes failed yields `FAILED` (without
   advancing `current`); usable but partial/mixed scopes yield `COMPLETED_WITH_GAPS`.

## Dataflow

```mermaid
flowchart LR
  cpp["job_cpp_compiled_analysis/*/current/out/cpp_build_graph"] --> job["job_svf_alias_analysis"]
  job --> plan["analyze.scopes: plan_modules"]
  plan --> svf["tool-svf: bitcode + module analysis"]
  svf --> normalize["cataloged-source points-to / indirect calls / memory objects"]
  normalize --> shard["current/out/svf_alias_sets/*.sqlite + svf_alias_scope_coverage/*.json"]
  shard --> publish["acceptance.publish_handoff"]
  publish --> summary["current/out/svf_alias_summary/svf-alias-analysis-summary.json"]
  plan -. "module bound / open world" .-> gaps["gaps.jsonl"]
  svf -. "missing bitcode / failed / malformed output" .-> gaps
  cpp -. "changed upstream evidence" .-> stop["integrity exception"]
```

## Gaps

Module-level failures and partial reasons are streamed to `gaps.jsonl`
(`appsec-review/producer-gap/1`, `producer_reported_gap`, `retryable=False`); see
[job interchange](../architecture/job-interchange.md). Acceptance compares module coverage with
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

## Acceptance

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

## Resume and invalidation

Instances write to `jobs/job_svf_alias_analysis/default/attempt_<NNNN>/out/` and atomically flip
`current -> attempt_<NNNN>` once sealed read-only (`chmod a-w`). Reruns reuse `current` when
upstream `*/current` targets, compile/link state, and configuration match; failed or invalidated
reruns execute in a fresh `attempt_<NNNN>` directory without salvaging partial scope state from
earlier attempts. Running `--restart-from-job job_svf_alias_analysis` (or any upstream producer)
topologically unlinks `current` on `job_svf_alias_analysis` and its transitive descendants while
preserving historical `attempt_<NNNN>` directories and upstream `*/current`. Task binding omissions
remain [T-147](../TODO.md), and no model makes points-to decisions. See
[jobs and runtime](../architecture/jobs-and-runtime.md), [recovery and repair](recovery-repair.md),
[job-local operational tuning](job-tuning.md), and
[svf-alias-analysis](svf-alias-analysis.md#tuning-and-whole-job-recovery-job_svf_alias_analysis).
