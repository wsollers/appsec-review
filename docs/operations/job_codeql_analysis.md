---
title: "codeql_analysis"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_codeql_analysis"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# codeql_analysis

## Purpose

Create or reuse scope-specific CodeQL databases from accepted source/build environments, execute
configured query profiles, retain native SARIF observations and optionally export bounded graph
facts. Scanner results are review inputs, not confirmed vulnerabilities. Zero observations,
unavailable extractors and disabled or seed-limited exports do not establish clean or complete
target coverage.
A CodeQL database that a [Windows build script](job_project_build.md#windows-build-script-declarations-and-imported-codeql-runs)
captured is imported and analyzed like any other. An accepted [Windows MSVC build](windows-msvc-build.md)
without such a database is not: the planner records the gap instead of attempting Linux replay.

<!-- generated:begin job=job_codeql_analysis -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

codeql_analysis

Job: `job_codeql_analysis`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_codeql_analysis/job.py#L3445) |
| `execution` | `execution.scopes` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_codeql_analysis/job.py#L3245) |
| `plan` | `plan.inventory` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_codeql_analysis/job.py#L3118) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_review_intake` | `model_preflight` | `appsec-review/model-preflight/1` | current_out | required | reject |
| `job_review_intake` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | current_out | optional | gap |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | current_out | required | reject |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |
| `job_target_analysis_plan` | `planning_feedback_cache` | `appsec-review/target-analysis-proposal/3` | current_out | optional | gap |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | current_out | required | reject |
| `job_project_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_project_build` | `project_build_dispatch` | `appsec-review/project-build-dispatch/3` | current_out | required | reject |
| `job_project_build` | `probe_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_project_build` | `image_build_streams` | `text/plain` | current_out | optional | gap |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | current_out | required | reject |
| `job_evidence_collection` | `corroborated_sast_evidence` | `appsec-review/corroborated-sast-evidence/1` | current_out | optional | gap |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_cfg` | `appsec-review/tree-sitter-cfg/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_scope_results` | `appsec-review/tree-sitter-ast/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_acceptance` | `appsec-review/tree-sitter-ast/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | current_out | optional | gap |
| `job_cpp_symbol_index` | `clangd_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_symbol_index` | `clangd_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_cpp_symbol_index` | `clangd_summary` | `appsec-review/cpp-symbol-index/1` | current_out | required | reject |
| `job_cpp_symbol_index` | `clangd_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `codeql_cache_initialization` | `execution` | `appsec-review/codeql-cache-initialization/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `codeql_database` | `analyze` | `appsec-review/codeql-database-dir/1` | protected | Not indexed | `query_dataset_inventory` |
| `codeql_graph_export` | `execution` | `appsec-review/codeql-graph-export/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `codeql_observations` | `execution` | `appsec-review/codeql-sarif-normalizer/4` | indexed | `observations` | `query_codeql`, `query_hotspots` |
| `codeql_plan_and_summary` | `acceptance` | `appsec-review/codeql-analysis-handoff/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `codeql_predecessor_import` | `execution` | `appsec-review/codeql-predecessor-import/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_codeql_analysis/test_codeql_jobrunner.py` |
| live | `tests/live/test_codeql_analysis_wave1_live.py`<br>`tests/integration/test_codeql_derived_images.py` |
| unit | `tests/unit/job_codeql_analysis/test_coverage_closure.py`<br>`tests/unit/job_codeql_analysis/test_contract.py`<br>`tests/unit/job_codeql_analysis/test_first_party_results.py`<br>`tests/unit/job_codeql_analysis/test_handlers.py`<br>`tests/unit/job_codeql_analysis/test_planning.py`<br>`tests/unit/job_codeql_analysis/test_sarif.py`<br>`tests/test_codeql_analysis.py`<br>`tests/test_codeql_derived_csharp.py`<br>`tests/test_codeql_derived_go.py`<br>`tests/test_codeql_derived_java.py`<br>`tests/test_codeql_derived_jspy.py`<br>`tests/test_codeql_derived_native.py`<br>`tests/test_codeql_execution_metrics.py`<br>`tests/test_codeql_export_step.py`<br>`tests/test_codeql_predecessor.py`<br>`tests/test_codeql_runtime_preflight.py`<br>`tests/test_codeql_seeded_export.py`<br>`tests/test_codeql_shipped_config_coverage.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_artifact_indexing`, `job_cpp_symbol_index`, `job_tree_sitter_ast`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_codeql_analysis"]
  producer0["job_review_intake"]
  input0["model_preflight"]
  input_schema0["appsec-review/model-preflight/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_review_intake"]
  input1["binary_evidence"]
  input_schema1["appsec-review/binary-evidence-intake/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_review_intake"]
  input2["review_intake"]
  input_schema2["appsec-review/review-intake/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_target_catalog"]
  input3["target_artifact_inputs"]
  input_schema3["appsec-review/target-artifact-intake/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_target_catalog"]
  input4["source_files"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_target_catalog"]
  input5["declaration_symbols"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_target_catalog"]
  input6["components"]
  input_schema6["appsec-review/retrieval-index/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_target_catalog"]
  input7["target_documents"]
  input_schema7["appsec-review/retrieval-index/2"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_target_catalog"]
  input8["build_units"]
  input_schema8["appsec-review/retrieval-index/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_target_catalog"]
  input9["catalog_documents"]
  input_schema9["appsec-review/target-catalog/1"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_target_analysis_plan"]
  input10["planning_feedback_cache"]
  input_schema10["appsec-review/target-analysis-proposal/3"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_target_analysis_plan"]
  input11["analysis_plan"]
  input_schema11["appsec-review/retrieval-index/2"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_target_analysis_plan"]
  input12["analysis_plan_documents"]
  input_schema12["appsec-review/target-analysis-plan/1"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_project_build"]
  input13["topology_refinement_inputs"]
  input_schema13["appsec-review/build-topology-refinement/1"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_project_build"]
  input14["project_build_dispatch"]
  input_schema14["appsec-review/project-build-dispatch/3"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_project_build"]
  input15["probe_workspaces"]
  input_schema15["application/octet-stream"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_project_build"]
  input16["image_build_streams"]
  input_schema16["text/plain"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_language_build"]
  input17["topology_refinement_inputs"]
  input_schema17["appsec-review/build-topology-refinement/1"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_language_build"]
  input18["build_actions"]
  input_schema18["appsec-review/retrieval-index/2"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_language_build"]
  input19["jvm_build_actions"]
  input_schema19["appsec-review/retrieval-index/2"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_language_build"]
  input20["language_build_receipts"]
  input_schema20["appsec-review/language-build-handoff/2"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_language_build"]
  input21["build_workspaces"]
  input_schema21["application/octet-stream"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_artifact_indexing"]
  input22["artifact_catalog"]
  input_schema22["appsec-review/retrieval-index/2"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_artifact_indexing"]
  input23["archive_members"]
  input_schema23["appsec-review/retrieval-index/2"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_artifact_indexing"]
  input24["artifact_relationships"]
  input_schema24["appsec-review/retrieval-index/2"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_artifact_indexing"]
  input25["artifact_index_summary"]
  input_schema25["appsec-review/artifact-indexing/1"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_evidence_collection"]
  input26["static_tool_observations"]
  input_schema26["appsec-review/retrieval-index/2"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_evidence_collection"]
  input27["static_tool_evidence"]
  input_schema27["appsec-review/static-tool-evidence/2"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  producer28["job_evidence_collection"]
  input28["corroborated_sast_evidence"]
  input_schema28["appsec-review/corroborated-sast-evidence/1"]
  producer28 --> input28 --> job
  input28 -. schema .-> input_schema28
  producer29["job_evidence_collection"]
  input29["static_tool_io"]
  input_schema29["appsec-review/container-execution/1"]
  producer29 --> input29 --> job
  input29 -. schema .-> input_schema29
  producer30["job_tree_sitter_ast"]
  input30["tree_sitter_ast"]
  input_schema30["appsec-review/tree-sitter-normalizer/1"]
  producer30 --> input30 --> job
  input30 -. schema .-> input_schema30
  producer31["job_tree_sitter_ast"]
  input31["tree_sitter_coverage"]
  input_schema31["appsec-review/tree-sitter-ast/1"]
  producer31 --> input31 --> job
  input31 -. schema .-> input_schema31
  producer32["job_tree_sitter_ast"]
  input32["tree_sitter_node_shards"]
  input_schema32["appsec-review/tree-sitter-normalizer/1"]
  producer32 --> input32 --> job
  input32 -. schema .-> input_schema32
  producer33["job_tree_sitter_ast"]
  input33["tree_sitter_cfg"]
  input_schema33["appsec-review/tree-sitter-cfg/1"]
  producer33 --> input33 --> job
  input33 -. schema .-> input_schema33
  producer34["job_tree_sitter_ast"]
  input34["tree_sitter_scope_results"]
  input_schema34["appsec-review/tree-sitter-ast/1"]
  producer34 --> input34 --> job
  input34 -. schema .-> input_schema34
  producer35["job_tree_sitter_ast"]
  input35["tree_sitter_acceptance"]
  input_schema35["appsec-review/tree-sitter-ast/1"]
  producer35 --> input35 --> job
  input35 -. schema .-> input_schema35
  producer36["job_tree_sitter_ast"]
  input36["generated_source_backing"]
  input_schema36["appsec-review/generated-source-backing/1"]
  producer36 --> input36 --> job
  input36 -. schema .-> input_schema36
  producer37["job_tree_sitter_ast"]
  input37["tree_sitter_tool_io"]
  input_schema37["appsec-review/container-execution/1"]
  producer37 --> input37 --> job
  input37 -. schema .-> input_schema37
  producer38["job_cpp_compiled_analysis"]
  input38["cpp_build_graph"]
  input_schema38["appsec-review/retrieval-index/2"]
  producer38 --> input38 --> job
  input38 -. schema .-> input_schema38
  producer39["job_cpp_compiled_analysis"]
  input39["clang_ast"]
  input_schema39["appsec-review/retrieval-index/2"]
  producer39 --> input39 --> job
  input39 -. schema .-> input_schema39
  producer40["job_cpp_compiled_analysis"]
  input40["llvm_ir"]
  input_schema40["appsec-review/retrieval-index/2"]
  producer40 --> input40 --> job
  input40 -. schema .-> input_schema40
  producer41["job_cpp_compiled_analysis"]
  input41["infer_observations"]
  input_schema41["appsec-review/retrieval-index/2"]
  producer41 --> input41 --> job
  input41 -. schema .-> input_schema41
  producer42["job_cpp_compiled_analysis"]
  input42["binary_symbols"]
  input_schema42["appsec-review/retrieval-index/2"]
  producer42 --> input42 --> job
  input42 -. schema .-> input_schema42
  producer43["job_cpp_compiled_analysis"]
  input43["cpp_blocked_branches"]
  input_schema43["appsec-review/retrieval-index/2"]
  producer43 --> input43 --> job
  input43 -. schema .-> input_schema43
  producer44["job_cpp_compiled_analysis"]
  input44["cpp_plan_and_summary"]
  input_schema44["appsec-review/cpp-compiled-analysis/2"]
  producer44 --> input44 --> job
  input44 -. schema .-> input_schema44
  producer45["job_cpp_compiled_analysis"]
  input45["cpp_case_material"]
  input_schema45["application/octet-stream"]
  producer45 --> input45 --> job
  input45 -. schema .-> input_schema45
  producer46["job_cpp_symbol_index"]
  input46["clangd_symbols"]
  input_schema46["appsec-review/retrieval-index/2"]
  producer46 --> input46 --> job
  input46 -. schema .-> input_schema46
  producer47["job_cpp_symbol_index"]
  input47["clangd_coverage"]
  input_schema47["appsec-review/cpp-index-coverage/1"]
  producer47 --> input47 --> job
  input47 -. schema .-> input_schema47
  producer48["job_cpp_symbol_index"]
  input48["clangd_summary"]
  input_schema48["appsec-review/cpp-symbol-index/1"]
  producer48 --> input48 --> job
  input48 -. schema .-> input_schema48
  producer49["job_cpp_symbol_index"]
  input49["clangd_tool_io"]
  input_schema49["appsec-review/container-execution/1"]
  producer49 --> input49 --> job
  input49 -. schema .-> input_schema49
  output0["codeql_cache_initialization"]
  output_schema0["appsec-review/codeql-cache-initialization/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["codeql_database"]
  output_schema1["appsec-review/codeql-database-dir/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["codeql_graph_export"]
  output_schema2["appsec-review/codeql-graph-export/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["codeql_observations"]
  output_schema3["appsec-review/codeql-sarif-normalizer/4"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["codeql_plan_and_summary"]
  output_schema4["appsec-review/codeql-analysis-handoff/1"]
  job --> output4
  output4 -. schema .-> output_schema4
  output5["codeql_predecessor_import"]
  output_schema5["appsec-review/codeql-predecessor-import/1"]
  job --> output5
  output5 -. schema .-> output_schema5
```

<!-- generated:end -->

## Process

Source: [handler graph](../../src/appsec_review/jobs/job_codeql_analysis/job.py),
[scope planning](../../src/appsec_review/jobs/job_codeql_analysis/planning.py),
[SARIF normalization](../../src/appsec_review/jobs/job_codeql_analysis/sarif.py) and
[ready-scope scheduler](../../src/appsec_review/codeql/scheduler.py).

### `plan`

1. Resolve `job_target_catalog`, `job_target_analysis_plan`, `job_project_build`, and
   `job_language_build` outputs via `Job.consumes` (`ctx.inputs(...)`, `ctx.read_json_inputs(...)`,
   `ctx.dir_inputs(...)`) from `jobs/<upstream>/*/current/out/<artifact>/`; verify their snapshot
   against this run and the actual target fingerprint. Load the locked CodeQL assets.
2. Resolve the configured runtime and invoke bounded extractor inventory. A host with no
   approved image builder produces an empty inventory with a reason; any other runtime failure, or
   an invalid capability/asset identity, fails the job.
3. Build scopes from accepted source, materialized build environments (`SUCCEEDED` or
   `COMPLETED_WITH_GAPS` build receipts with a replayable command set, propagating build gaps into the
   planned scope) and exact replayable commands according to language processing modes. Add one
   `imported` scope for each finished database: those captured by accepted Windows build scripts, and
   those the operator lists in `settings.external_databases` (which win when both use the same `id`).
   A Windows build that such a database covers is not applicable; one without gives the gap
   `Windows MSVC CodeQL extraction is not commissioned`. Preserve failed or non-applicable
   sibling builds, unsupported inputs, missing prerequisites/extractors and policy-disabled
   languages as decisions or reasons. Do not silently substitute autobuild for a missing manual
   replay contract. C# files without a usable build get one explicit source-only scope
   (`csharp_source_fallback`), whose results always carry a gap.
4. Verify configured query/export assets against the lock. Plan per-scope exports separately from
   queries, recording consumed upstream `current` attempt bindings.
5. Write `plan.json` and extractor inventory under `out/codeql_plan_and_summary/`; generated
   language/task metadata remains incomplete under [T-147](../TODO.md) and [T-157](../TODO.md).

### `execution`

1. Preflight every required runtime environment; perform explicitly configured predecessor-database
   import (`out/codeql_predecessor_import/`) before local execution. Reserve bounded
   CPU/memory/staging resources per action. The ready scheduler can advance one scope's
   queries/normalization/export without waiting for every other database.
   Up to `settings.concurrency` actions run at once. With
   [`settings.windows_analysis`](codeql-analysis.md#windows-analysis-container) enabled, imported
   databases and scopes without a build run in a Windows container; replayed Linux builds stay on the
   Linux image.
2. For each database (`scope_instance = sanitize_instance_slug(scope.scope_id)`), resolve the scope
   runtime and materialize the finalized database directly as the zero-copy `CODEQL_DATABASE`
   directory clump (`codeql_database`, `kind="dir"`) under
   `jobs/job_codeql_analysis/<scope_instance>/attempt_<NNNN>/out/codeql_database/database/`
   ([T-5275](../TODO.md)). Arbitrary `database_file_limit` and `database_bytes_limit` caps and full
   per-file SHA-256 walks over internal database files are retired so multi-gigabyte AAA C++, C#,
   and Java databases are never rejected for size or hashed file-by-file. Timeout/nonzero exit
   yields failed database evidence. Creating a database clears that scope's folder first. The files in
   the finished database are then compared with the files the scope should hold (`source_coverage`):
   some missing is a gap, all missing fails the scope. When C# build replays gave no database, a second pass
   runs one [source-only scope](codeql-analysis.md#c-without-a-build) over their files.
3. For each query profile, skip with a named reason if database creation failed. Otherwise mount
   the finalized `CODEQL_DATABASE` directory clump (`db_dir`) read-only into the per-action
   scratch container via `database_source=db_dir` (`database_storage="readonly-clump-bind"`, zero
   `shutil.copytree` duplication), select the exact pack/suite, narrow it to the rules rated at or above
   `minimum_codeql_query_level` (`HIGH`; recorded as `query_selection`), for C# add the configured
   [threat models](codeql-analysis.md#threat-models-for-c), and retain execution plus bounded
   SARIF. A set that stalls or nears its time limit keeps the finished queries and names the rest in a
   `queries_unfinished` gap. SARIF over the size or result limit is reduced by an equal share per rule, with exact
   dropped counts in `sarif_reduction` and a `sarif_reduced` gap; CodeQL's own file is kept.
   Invalid/missing SARIF is failure; failed bounded SARIF may be retained as incomplete native
   output, never successful observations.
4. Normalize successful SARIF into observations, exact native-result selectors, source entities and
   located supporting flow spans. The database builds the whole unit so calls into vendored code
   resolve, while query results located in non-`first_party` files under the frozen disposition
   table (`config/first_party.py`, [T-5016](../TODO.md)) are counted per query (`excluded_results`)
   instead of published. A location the scope's language file list cannot place (a C++ `.inl` file,
   a script inside HTML) is looked up by exact path in the whole accepted source catalog; a result in
   a file the accepted source does not contain is not published and is named with its file types in an
   `outside_target` gap. Preserve unresolved locations and normalization gaps. Retain
   execution/native provenance; zero normalized observations gets an explicit not-clean reason.
   Publish a scope/profile observations SQLite shard under `out/codeql_observations/`, including
   unavailable coverage for failed queries.
5. Independently evaluate graph export: disabled or no pack is a not-applicable export with a
   reason; failed database skips it; seeded mode with no seeds runs nothing and records the ledger.
   Otherwise mount the scope's `CODEQL_DATABASE` clump read-only via `database_source=db_dir` with
   staged export pack and seeds, initialize the shared compile-cache volume under a per-volume lock
   (`out/codeql_cache_initialization/`, `codeql_cache_initialization`,
   `appsec-review/codeql-cache-initialization/1`), compile the custom pack through the bounded path
   and execute exports with row/byte bounds.
6. Require export schema/columns/source identities and seeded reports; retain truncation and
   unresolved seeds. Failed compile/export/output validation yields failed export coverage.
   Publish `graph-exports.json` and exported tables under `out/codeql_graph_export/`.

### `acceptance`

1. Require each normalized query to have an `out/codeql_observations/` SQLite shard or explicit
   failure reasons; keep graph exports under `out/codeql_graph_export/` as referenced producer
   artifacts rather than claiming normalized graph facts here.
2. Finalize per-input processing decisions using actual scope outcomes and completeness. Combine
   plan/query/export reasons, record query profile/database/reuse identities and write
   `summary.json` under `out/codeql_plan_and_summary/`.
3. Stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB`
   `status.json` (`appsec-review/instance-status/1`), seal `attempt_<NNNN>/` read-only
   (`chmod a-w`), and atomically flip `current -> attempt_<NNNN>` on both default and per-scope
   instances.

## Dataflow

```mermaid
flowchart LR
  accepted["jobs/<upstream>/*/current/out/: source + build_workspaces + replay"] --> job["job_codeql_analysis"]
  job --> plan["plan.inventory: scopes + locked assets"]
  plan --> db["execution.scopes -> zero-copy CODEQL_DATABASE (kind=dir)"]
  db -->|"readonly-clump-bind (database_source)"| queries["per-profile query execution"]
  queries --> sarif["native SARIF + out/codeql_observations/"]
  db -->|"readonly-clump-bind (database_source)"| export["bounded graph export -> out/codeql_graph_export/"]
  sarif --> publish["acceptance.publish_handoff -> out/codeql_plan_and_summary/"]
  export --> publish
  publish --> current["chmod a-w + atomic current -> attempt_<NNNN>"]
  plan -. "extractor / prerequisite unavailable" .-> gaps["streaming gaps.jsonl (producer-gap/1)"]
  queries -. "failed / malformed / zero observations" .-> gaps
  export -. "disabled / no seeds / failed / truncated" .-> gaps
  gaps --> current
  db -. "accepted identity changed" .-> stop["integrity exception"]
```

## Gaps

The job streams canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`;
[interchange](../architecture/job-interchange.md) wraps legacy text as `producer_reported_gap`,
normally non-retryable, not advisory classification.

- Input absent/unsupported: failed or non-applicable build, no materialized environment, absent
  exact replay command set, Rust manifest/lock prerequisites, missing extractor, unsupported source
  languages and Swift policy/coverage limitations. Processing reason codes are not canonical
  producer-gap codes.
- Tooling failure: no approved image builder, admission timeout, database/query/export operational
  exception or timeout/nonzero exit, custom-pack compilation failure and invalid bounded
  SARIF/export output. Query/export skips retain the failed database cause. Arbitrary
  `database_file_limit` and `database_bytes_limit` caps are retired under [T-5275](../TODO.md).
- Coverage missing: zero observations, missing verified query execution receipt, unresolved source
  locations/flow spans, source files missing from a database or from a query's results,
  `queries_unfinished`, `sarif_reduced` results, SARIF normalization bounds, export row/byte truncation
  and unresolved or bounded seeds. Disabled/no-pack export has a reason but no source gap array; downstream graph
  indexing still treats it as unavailable.
- Accepted snapshot, asset lock, or exact replay/workspace hash mismatch raises
  `FrameworkIntegrityError`. Execution-safety can stop before fallback publication. Never turn
  either condition into a completed gap-only run in an acceptance record.

Inspect verified outcomes and export/processing dispositions, not just repeated summary strings.
All expected coverage costs require the particular walk's approval.

## Acceptance

1. **A. Inputs:** Compare consumed `job_target_catalog`, `job_target_analysis_plan`,
   `job_project_build`, and `job_language_build` `current` attempt bindings,
   source/workspace manifests, replay command hashes, runtime image and query/export pack
   identities. Enumerate planned, non-applicable and uncovered source scopes.
2. **B. Independent comparison:** Compare raw SARIF result counts and selectors with indexed
   observations/support spans and independently resolve source bytes. Count native export rows,
   truncation markers and seed dispositions against export manifests; verify sealed
   `out/codeql_database/database/` clumps and read-only `database_source` query/export execution
   receipts per applicable scope.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes and reconcile
   processing decisions, failed scopes, zero-result reasons and export dispositions with native
   receipts and the approved expected list.
4. **D. Baseline:** On authorized acceptance save corpus namespace and `stepwise.py accept` baseline
   with database/query/export identities, counts and coverage. No CodeQL, compilation or live
   acceptance ran for this documentation change.

## Resume and invalidation

`ResumePlanner` reuses `jobs/job_codeql_analysis/<instance>/current` when `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256` (up to
compatible `[operational.*]` tuning), `input_identity`, and upstream `current` attempt bindings
match — without re-hashing internal files inside the sealed `CODEQL_DATABASE` directory clump.
Topological `--restart-from-job` unlinks `current` on `job_codeql_analysis` (default and per-scope
instances) and all transitive descendants while preserving historical `attempt_<NNNN>` directories
and valid upstream `*/current` symlinks; any rerun executes in fresh `attempt_<NNNN>/` directories,
seals `out/` read-only (`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`. Database
identity binds scope/source/build environment, exact replay, runtime/assets and declared releases;
query identity binds the database scope, profile material/settings and query release; export
identity binds database, export pack/settings, runner/export releases and seed rows. Missing
release declarations disable reuse rather than guessing compatibility.

Explicit predecessor reuse remains an operator-admitted boundary, never automatic cross-attempt
salvage. Runtime selection, host pins and launch verification live in
[image-pin verification](image-pin-verification.md) and [signing](signing.md); observation
retention lives in [job interchange](../architecture/job-interchange.md); tuning lives in
[job-local operational tuning](job-tuning.md) and
[codeql-analysis](codeql-analysis.md#tuning-and-whole-job-recovery-job_codeql_analysis).
