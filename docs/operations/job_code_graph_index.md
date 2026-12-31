---
title: "code_graph_index"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_code_graph_index"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# code_graph_index

## Purpose

Normalize accepted CodeQL exports into bounded, source-resolving graph facts, cross-check them
against independent native producers, and correlate scanner code flows. The graph supplies
review context, not vulnerability findings. Missing exports, incomplete neighborhoods and absent
secondary evidence cannot become negative evidence; disagreement removes direct eligibility
rather than being resolved by majority vote.

The same job also composes an Alternate CPG from admitted syntax/CFG, compiler, CodeQL and
scanner context. This is a separate `analysis/alternate-cpg` projection, not a claim that the
retired Joern producer ran or that syntax-derived edges have compiler-level authority.

<!-- generated:begin job=job_code_graph_index -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

code_graph_index

Job: `job_code_graph_index`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_code_graph_index/job.py#L612) |
| `correlate` | `correlate.scopes` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_code_graph_index/job.py#L521) |
| `crosscheck` | `crosscheck.scopes` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_code_graph_index/job.py#L399) |
| `load` | `load.accepted_inputs` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_code_graph_index/job.py#L298) |
| `normalize` | `normalize.scopes` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_code_graph_index/job.py#L372) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_clang_static_analysis` | `clang_static_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_clang_static_analysis` | `clang_static_summary` | `appsec-review/clang-static-analysis-handoff/1` | current_out | required | reject |
| `job_clang_static_analysis` | `clang_static_raw` | `application/json` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_database` | `appsec-review/codeql-database-dir/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_predecessor_import` | `appsec-review/codeql-predecessor-import/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_graph_export` | `appsec-review/codeql-graph-export/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_cache_initialization` | `appsec-review/codeql-cache-initialization/1` | current_out | optional | gap |
| `job_cpg_analysis` | `cpg_graph_coverage` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpg_analysis` | `cpg_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_cpg_analysis` | `cpg_summary` | `appsec-review/cpg-analysis/1` | current_out | required | reject |
| `job_cpg_analysis` | `cpg_binary` | `application/octet-stream` | current_out | optional | gap |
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
| `job_review_prioritization` | `priority_items` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_review_prioritization` | `prioritization_documents` | `appsec-review/review-prioritization/1` | current_out | required | reject |
| `job_review_prioritization` | `prioritization_signals` | `appsec-review/review-prioritization-signals/1` | current_out | optional | gap |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_svf_alias_analysis` | `svf_alias_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_svf_alias_analysis` | `svf_alias_summary` | `appsec-review/svf-alias-analysis-handoff/1` | current_out | required | reject |
| `job_svf_alias_analysis` | `svf_alias_raw` | `application/json` | current_out | optional | gap |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_cfg` | `appsec-review/tree-sitter-cfg/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_scope_results` | `appsec-review/tree-sitter-ast/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_acceptance` | `appsec-review/tree-sitter-ast/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `alternate_cpg` | `acceptance` | `appsec-review/alternate-cpg/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `alternate_cpg_index` | `acceptance` | `appsec-review/alternate-cpg/1` | indexed | `analysis` | `query_call_paths`, `query_cpg_slice` |
| `code_graph_checkpoints` | `correlate` | `appsec-review/code-graph-checkpoint/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `code_graph_facts` | `correlate` | `appsec-review/graph-fact/1` | indexed | `graph` | `list_codeql_databases`, `query_code_graph`, `query_codeql_neighborhood`, `query_observations` |
| `code_graph_scorecard` | `acceptance` | `appsec-review/graph-quality-scorecard/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `code_graph_stages` | `normalize` | `appsec-review/code-graph-stage/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `code_graph_summary` | `acceptance` | `appsec-review/code-graph-index/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_code_graph_index/test_code_graph_index_jobrunner.py`<br>`tests/integration/test_code_graph_integration.py` |
| live | `tests/live/test_code_graph_live.py` |
| unit | `tests/graph/test_correlate.py`<br>`tests/graph/test_normalize.py`<br>`tests/graph/test_scorecard.py`<br>`tests/unit/job_code_graph_index/test_alternate_cpg.py`<br>`tests/unit/job_code_graph_index/test_contract.py`<br>`tests/unit/job_code_graph_index/test_graph_truth.py`<br>`tests/unit/job_code_graph_index/test_handlers.py`<br>`tests/unit/job_code_graph_index/test_producers.py`<br>`tests/unit/job_code_graph_index/test_scopes.py`<br>`tests/unit/job_code_graph_index/test_secondary_assignment.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_clang_static_analysis`, `job_svf_alias_analysis`, `job_review_prioritization`, `job_cpg_analysis`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_code_graph_index"]
  producer0["job_clang_static_analysis"]
  input0["clang_static_observations"]
  input_schema0["appsec-review/retrieval-index/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_clang_static_analysis"]
  input1["clang_static_scope_coverage"]
  input_schema1["appsec-review/cpp-index-coverage/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_clang_static_analysis"]
  input2["clang_static_summary"]
  input_schema2["appsec-review/clang-static-analysis-handoff/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_clang_static_analysis"]
  input3["clang_static_raw"]
  input_schema3["application/json"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_codeql_analysis"]
  input4["codeql_database"]
  input_schema4["appsec-review/codeql-database-dir/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_codeql_analysis"]
  input5["codeql_predecessor_import"]
  input_schema5["appsec-review/codeql-predecessor-import/1"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_codeql_analysis"]
  input6["codeql_graph_export"]
  input_schema6["appsec-review/codeql-graph-export/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_codeql_analysis"]
  input7["codeql_observations"]
  input_schema7["appsec-review/codeql-sarif-normalizer/4"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_codeql_analysis"]
  input8["codeql_plan_and_summary"]
  input_schema8["appsec-review/codeql-analysis-handoff/1"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_codeql_analysis"]
  input9["codeql_cache_initialization"]
  input_schema9["appsec-review/codeql-cache-initialization/1"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_cpg_analysis"]
  input10["cpg_graph_coverage"]
  input_schema10["appsec-review/retrieval-index/2"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_cpg_analysis"]
  input11["cpg_scope_coverage"]
  input_schema11["appsec-review/cpp-index-coverage/1"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_cpg_analysis"]
  input12["cpg_summary"]
  input_schema12["appsec-review/cpg-analysis/1"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_cpg_analysis"]
  input13["cpg_binary"]
  input_schema13["application/octet-stream"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_cpp_compiled_analysis"]
  input14["cpp_build_graph"]
  input_schema14["appsec-review/retrieval-index/2"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_cpp_compiled_analysis"]
  input15["clang_ast"]
  input_schema15["appsec-review/retrieval-index/2"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_cpp_compiled_analysis"]
  input16["llvm_ir"]
  input_schema16["appsec-review/retrieval-index/2"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_cpp_compiled_analysis"]
  input17["infer_observations"]
  input_schema17["appsec-review/retrieval-index/2"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_cpp_compiled_analysis"]
  input18["binary_symbols"]
  input_schema18["appsec-review/retrieval-index/2"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_cpp_compiled_analysis"]
  input19["cpp_blocked_branches"]
  input_schema19["appsec-review/retrieval-index/2"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_cpp_compiled_analysis"]
  input20["cpp_plan_and_summary"]
  input_schema20["appsec-review/cpp-compiled-analysis/2"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_cpp_compiled_analysis"]
  input21["cpp_case_material"]
  input_schema21["application/octet-stream"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_cpp_symbol_index"]
  input22["clangd_symbols"]
  input_schema22["appsec-review/retrieval-index/2"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_cpp_symbol_index"]
  input23["clangd_coverage"]
  input_schema23["appsec-review/cpp-index-coverage/1"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_cpp_symbol_index"]
  input24["clangd_summary"]
  input_schema24["appsec-review/cpp-symbol-index/1"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_cpp_symbol_index"]
  input25["clangd_tool_io"]
  input_schema25["appsec-review/container-execution/1"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_review_prioritization"]
  input26["priority_items"]
  input_schema26["appsec-review/retrieval-index/2"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_review_prioritization"]
  input27["prioritization_documents"]
  input_schema27["appsec-review/review-prioritization/1"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  producer28["job_review_prioritization"]
  input28["prioritization_signals"]
  input_schema28["appsec-review/review-prioritization-signals/1"]
  producer28 --> input28 --> job
  input28 -. schema .-> input_schema28
  producer29["job_svf_alias_analysis"]
  input29["svf_alias_sets"]
  input_schema29["appsec-review/retrieval-index/2"]
  producer29 --> input29 --> job
  input29 -. schema .-> input_schema29
  producer30["job_svf_alias_analysis"]
  input30["svf_alias_scope_coverage"]
  input_schema30["appsec-review/cpp-index-coverage/1"]
  producer30 --> input30 --> job
  input30 -. schema .-> input_schema30
  producer31["job_svf_alias_analysis"]
  input31["svf_alias_summary"]
  input_schema31["appsec-review/svf-alias-analysis-handoff/1"]
  producer31 --> input31 --> job
  input31 -. schema .-> input_schema31
  producer32["job_svf_alias_analysis"]
  input32["svf_alias_raw"]
  input_schema32["application/json"]
  producer32 --> input32 --> job
  input32 -. schema .-> input_schema32
  producer33["job_target_catalog"]
  input33["target_artifact_inputs"]
  input_schema33["appsec-review/target-artifact-intake/1"]
  producer33 --> input33 --> job
  input33 -. schema .-> input_schema33
  producer34["job_target_catalog"]
  input34["source_files"]
  input_schema34["appsec-review/retrieval-index/2"]
  producer34 --> input34 --> job
  input34 -. schema .-> input_schema34
  producer35["job_target_catalog"]
  input35["declaration_symbols"]
  input_schema35["appsec-review/retrieval-index/2"]
  producer35 --> input35 --> job
  input35 -. schema .-> input_schema35
  producer36["job_target_catalog"]
  input36["components"]
  input_schema36["appsec-review/retrieval-index/2"]
  producer36 --> input36 --> job
  input36 -. schema .-> input_schema36
  producer37["job_target_catalog"]
  input37["target_documents"]
  input_schema37["appsec-review/retrieval-index/2"]
  producer37 --> input37 --> job
  input37 -. schema .-> input_schema37
  producer38["job_target_catalog"]
  input38["build_units"]
  input_schema38["appsec-review/retrieval-index/2"]
  producer38 --> input38 --> job
  input38 -. schema .-> input_schema38
  producer39["job_target_catalog"]
  input39["catalog_documents"]
  input_schema39["appsec-review/target-catalog/1"]
  producer39 --> input39 --> job
  input39 -. schema .-> input_schema39
  producer40["job_tree_sitter_ast"]
  input40["tree_sitter_ast"]
  input_schema40["appsec-review/tree-sitter-normalizer/1"]
  producer40 --> input40 --> job
  input40 -. schema .-> input_schema40
  producer41["job_tree_sitter_ast"]
  input41["tree_sitter_coverage"]
  input_schema41["appsec-review/tree-sitter-ast/1"]
  producer41 --> input41 --> job
  input41 -. schema .-> input_schema41
  producer42["job_tree_sitter_ast"]
  input42["tree_sitter_node_shards"]
  input_schema42["appsec-review/tree-sitter-normalizer/1"]
  producer42 --> input42 --> job
  input42 -. schema .-> input_schema42
  producer43["job_tree_sitter_ast"]
  input43["tree_sitter_cfg"]
  input_schema43["appsec-review/tree-sitter-cfg/1"]
  producer43 --> input43 --> job
  input43 -. schema .-> input_schema43
  producer44["job_tree_sitter_ast"]
  input44["tree_sitter_scope_results"]
  input_schema44["appsec-review/tree-sitter-ast/1"]
  producer44 --> input44 --> job
  input44 -. schema .-> input_schema44
  producer45["job_tree_sitter_ast"]
  input45["tree_sitter_acceptance"]
  input_schema45["appsec-review/tree-sitter-ast/1"]
  producer45 --> input45 --> job
  input45 -. schema .-> input_schema45
  producer46["job_tree_sitter_ast"]
  input46["generated_source_backing"]
  input_schema46["appsec-review/generated-source-backing/1"]
  producer46 --> input46 --> job
  input46 -. schema .-> input_schema46
  producer47["job_tree_sitter_ast"]
  input47["tree_sitter_tool_io"]
  input_schema47["appsec-review/container-execution/1"]
  producer47 --> input47 --> job
  input47 -. schema .-> input_schema47
  output0["alternate_cpg"]
  output_schema0["appsec-review/alternate-cpg/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["alternate_cpg_index"]
  output_schema1["appsec-review/alternate-cpg/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["code_graph_checkpoints"]
  output_schema2["appsec-review/code-graph-checkpoint/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["code_graph_facts"]
  output_schema3["appsec-review/graph-fact/1"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["code_graph_scorecard"]
  output_schema4["appsec-review/graph-quality-scorecard/1"]
  job --> output4
  output4 -. schema .-> output_schema4
  output5["code_graph_stages"]
  output_schema5["appsec-review/code-graph-stage/1"]
  job --> output5
  output5 -. schema .-> output_schema5
  output6["code_graph_summary"]
  output_schema6["appsec-review/code-graph-index/1"]
  job --> output6
  output6 -. schema .-> output_schema6
```

<!-- generated:end -->

## Process

Source: [handler graph](../../src/appsec_review/jobs/job_code_graph_index/job.py),
[scope/publication helpers](../../src/appsec_review/jobs/job_code_graph_index/scopes.py),
[normalizer](../../src/appsec_review/graph/normalize.py) and
[producer neighborhoods](../../src/appsec_review/jobs/job_code_graph_index/producers.py).

### `load`

1. Read accepted CodeQL graph-export records and the accepted retrieval manifest. Verify the
   catalog release pin, export/source identities and source files for successful scopes.
2. Assign secondary clangd, LLVM IR, Clang AST, Tree-sitter (`tree-sitter`) and SVF shards,
   analyzer observations, scanner observations and optional priority context to matching scopes.
   Restore missing secondary shards only through their own accepted producer handoffs, not
   arbitrary files.
3. Bind those shard references, the frozen source-disposition table (`config/first_party.py`) and
   scope/export/release/settings identities. Reuse scope checkpoints only when required
   graph/validation releases are declared and output hashes verify.

### `normalize`

1. For unreused scopes with successful exports, validate bounded export documents and map rows
   against accepted source bytes and catalog classifications (`appsec-review/graph-catalog/1`
   revision 4, classifying `send`/`sendto`/`sendmsg`/`write`/`writev` as `network_output` and
   `fwrite` as `file_write` under [T-5017](../TODO.md)).
2. Build call sites, sinks, entry points, flow summaries, dataflow paths, guards and ranges,
   retaining ambiguity, unresolved operands, language-specific unavailability and truncation.
   A `dataflow_path` copies its sink site's classification so eligibility cannot diverge from
   `sink_site`. Drop facts located in non-`first_party` files with per-family
   `excluded_<disposition>` counts while preserving paths with a first-party source or sink (plus
   that sink site) and every function symbol as a callee boundary ([T-5016](../TODO.md)).
   Enforce path/step/text bounds; do not promote post-dominating-only checks to guarding predicates.
   A function over `max_neighbors_per_function` keeps every call once before any call's further possible
   targets; the function's gap counts what is left out and only a kept call that lost a target becomes
   partial (`truncated_neighbors`). A flow's paths are searched shortest first, up to 4,096 paths or
   262,144 partial paths (`path_enumeration_bound`); a flow that only returns to its own start is named
   `flow_without_end`.
3. Write a normalized stage with facts, symbols, relations and per-family coverage. Failed or
   absent exports skip this stage, not the later unavailable-family publication.

### `crosscheck`

1. Read that stage and independent call producers (`clangd`, Clang AST, LLVM IR, and `tree-sitter`
   syntax call expressions matched by exact span or C/C++ callee-name position). Compare supported call locations/targets;
   preserve agree, disagree, partial and not-covered states and bounded secondary-only sites
   (syntax never contradicts).
2. Apply analyzer sink corroboration when available, then SVF cross-checking. Only appropriately
   closed-world/complete points-to evidence can contradict a graph claim; open-world absence is
   not a refutation.
3. Record disagreements and secondary-only coverage, update family coverage and write the
   crosschecked stage. Do not equate exact symbol linking with independent security validation.

### `correlate`

1. Reuse a scope whose checkpoint and shards still verify, from this attempt or an earlier completed
   one. For an unavailable export,
   publish no graph facts and one unavailable row per family plus a database card.
2. Otherwise correlate tool-observation code flows against the graph; use optional priority only
   as context. Retain broken/unindexed flow reasons with a bounded diagnostic list, and apply
   seeded coverage limits.
3. Publish one graph SQLite shard per family, database card and bounded producer-neighborhood
   SQLite shard under `out/code_graph_facts/`, `out/code_graph_stages/`, and
   `out/code_graph_checkpoints/`. Neighborhoods retain IR flow, analyzer diagnostics, linked clangd
   symbols and optional seeded CPG function facts; they are partial when populated, unavailable
   otherwise.

### `acceptance`

1. Verify every consumed secondary/analyzer/observation/priority `Artifact` resolved via
   `Job.consumes` from `jobs/<upstream>/*/current/out/<artifact>/` and all newly written graph
   shards inside `jobs/job_code_graph_index/default/attempt_<NNNN>/out/`. Missing consumed
   identities is an integrity error.
2. Write `code-graph-summary.json` under `out/code_graph_summary/` (with family coverage counts and
   scope/database/fact/reuse counts) and `graph-quality-scorecard.json` (`code_graph_scorecard`,
   `appsec-review/graph-quality-scorecard/1`,
   [closed schema](../schemas/graph-quality-scorecard.schema.json)) plus
   `graph-quality-scorecard.txt` under `out/code_graph_scorecard/`.
3. Build the bounded Alternate CPG over consumed inputs and the newly produced graph shards.
   Publish node/edge/path JSONL and `alternate-cpg-summary.json` under `out/alternate_cpg/`, and
   the `analysis/alternate-cpg` SQLite shard under `out/alternate_cpg_index/`, both under
   `appsec-review/alternate-cpg/1`, stream canonical `appsec-review/producer-gap/1` records to
   `gaps.jsonl`, write `<16 KB` `status.json` (`appsec-review/instance-status/1`), seal
   `attempt_<NNNN>/` read-only (`chmod a-w`), and atomically flip `current -> attempt_<NNNN>`.
   Preserve resolution tiers, inherited coverage and explicit fallback/omission reasons;
   source-hash disagreement cannot be reconciled by display name. Summary counters distinguish
   nodes, semantic edges, syntactic fallback edges, linked entry points and precomputed sink paths
   from the original graph-family fact count.

   The build verifies every accepted CFG artifact first, then assembles one source file at a time.
   Nodes, edges and the sort runs behind the published order are kept in unlinked scratch files
   under the unit directory and the temporary directory, so memory follows the compact symbol and call
   indexes rather than the total CFG size. Up to four processes read the Tree-sitter shards of
   a large target ahead of the build; the result does not depend on them. Scratch space is released when
   the step ends, including after a kill. Plan disk for it: scratch, the JSONL and the shard exist at the
   same time.
   Accepted index files that `load` read in full in the same attempt are not read again to check their
   digest, unless their device, inode, size, mtime or ctime has changed. The new shards always are.

`query_cpg_slice` and `query_call_paths` read the published Alternate CPG shard through the
authenticated database boundary. They retain producer gaps, deadlines, bounded depth/hops and
cursor identity. Failure to find a path within a bound does not prove nonreachability, and the
[answer says](code-graph-index.md#alternate-graph-lookups-by-path) whether there is no way, only a longer
one, or the search was cut; neither a
slice nor a syntactic fallback supplies an independent semantic security verdict.

A large graph can't be read within one lookup's deadline. The review club and the inference review
therefore build a compact lookup index once, before their first lookup, at
`data/indexing/graph-lookup/<shard sha256>.v1.sqlite`; every process of the run shares it read-only.
It says only how nodes and edges connect: returned records still come from the published shard, and
the same shard filters and index selection apply. A failed build fails the job. A missing or
different index makes a lookup answer with a named gap, never with "no path".
The index is staged and sorted on disk, so neither its build nor a lookup needs memory in proportion to
the graph, and no graph size is refused. SQLite sorts in the temporary directory: plan space there and
beside the index.

The same step builds one file per syntax shard of `job_tree_sitter_ast`, at
`data/indexing/cfg-lookup/<shard sha256>.v1.sqlite`, for `query_cfg_function` and
`query_guard_dominators`. It holds the path, lines, names and node IDs that these lookups select
functions by; the CFG still comes from the shard. A shard without a CFG has an empty file, so "no
function" and "not indexed" stay apart. The rules above apply: here the gap means "not known", never
"no guard".

## Dataflow

```mermaid
flowchart LR
  exports["jobs/job_codeql_analysis/*/current/out/codeql_graph_export/ + catalog"] --> job["job_code_graph_index"]
  job --> normalize["normalize.scopes"]
  normalize --> cross["crosscheck.scopes"]
  secondary["clangd / LLVM IR / Clang AST / SVF + analyzer shards"] --> cross
  cross --> correlate["correlate.scopes"]
  observations["scanner flows + optional priority"] --> correlate
  correlate --> output["out/{code_graph_facts,code_graph_stages,code_graph_checkpoints}/"]
  output --> publish["acceptance -> out/{code_graph_summary,code_graph_scorecard}/"]
  output --> alt["bounded Alternate CPG composition"]
  secondary --> alt
  syntax["Tree-sitter AST / CFG"] --> alt
  alt --> altout["out/alternate_cpg/ + out/alternate_cpg_index/"]
  altout --> publish
  publish --> current["chmod a-w + atomic current -> attempt_<NNNN>"]
  current --> query["query_cpg_slice / query_call_paths"]
  normalize -. "unmapped / bounded / unsupported family" .-> gaps["streaming gaps.jsonl (producer-gap/1)"]
  cross -. "disagree / secondary-only" .-> gaps
  correlate -. "broken flow / export unavailable" .-> gaps
  gaps --> current
  job -. "pin or consumed-shard mismatch" .-> stop["integrity exception"]
```

## Gaps

The producer streams canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`;
[interchange](../architecture/job-interchange.md) maps legacy reason strings to
`producer_reported_gap` (`retryable: false`), not advisory status.

- Input absent/failed: `export_unavailable`, missing secondary producer/neighborhood output and
  missing source/priority coverage. An unavailable export produces no positive family facts.
- Coverage missing: inexact/macro/unmapped locations; unclassified sinks/sources; unavailable or
  truncated operand text; unknown sink-operand constraint; post-dominating-only checks; unsupported
  or non-integral ranges; unresolved indirect calls; limited flow summaries; truncated path steps,
  ambiguous step locations, unmatched sources and omitted paths. The syntactic models do not read
  UTF-16 files: `syntactic_models: <path>: utf_16_source_not_parsed`. CodeQL facts in those files are
  located as usual.
- Independent disagreement: `cross_check_disagreements`, `svf_cross_check_disagreements`,
  `secondary_only`; unresolvable clangd references and per-edge location omissions are retained.
- Correlation/neighborhood loss: `sarif_correlation_broken` (the first line has the totals), split into
  `sarif_correlation_mismatch` and `sarif_rule_not_modelled` (no repair needed for the latter), missing
  flow indices, producer not run, and bounded flow/diagnostic/symbol/CPG/trace/related-symbol rows.
  Inspect shard coverage as well as top-level outcome reasons.
- Export hash/source/cross-scope/catalog-pin errors or disappearance of consumed shards raise an
  integrity exception. They are not successful graph coverage gaps.

Known limitations still require the walk's explicit expected-cause decision.

## Acceptance

1. **A. Inputs:** Compare consumed `job_codeql_analysis`, `job_target_catalog`, and secondary
   producer `current` attempt bindings and shard hashes; verify scope assignment.
2. **B. Independent comparison:** Count native export rows versus accepted/dropped facts per family;
   resolve sampled spans against source bytes. Independently compare a call against clangd/IR and
   a closed-world SVF result, and trace one SARIF code flow to graph relations. Count unavailable
   family rows and bounded neighborhood rows separately.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes, reconcile
   family and neighborhood coverage with export truncations, disagreement states and broken-flow
   records, then check the walk's approved list.
4. **D. Baseline:** On authorized acceptance save corpus namespace and `stepwise.py accept` baseline
   with scope/family counts, export/shard identities and cross-check states. This page asserts no
   live graph acceptance.

## Resume and invalidation

`ResumePlanner` reuses `jobs/job_code_graph_index/default/current` when its `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256`
(up to compatible `[operational.*]` tuning), `input_identity`, and upstream `current` attempt
bindings match. Topological `--restart-from-job` unlinks `current` on `job_code_graph_index` and
all transitive descendants while preserving historical `attempt_<NNNN>` directories and valid
upstream `*/current` symlinks; any rerun runs every step in a fresh `attempt_<NNNN>/`
directory (a scope with an unchanged identity reuses its verified shards from an earlier completed
attempt), seals `out/` read-only (`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`.
Scope shard fingerprints bind snapshot, language/root/build unit, database/export identity/status/reasons,
seeds, file identities, catalog/column/normalizer releases, rules/settings/tool version and all
secondary/analyzer/observation/priority shard references. No CodeQL queries or models execute in
this job. Shared composition is in [python and retrieval](../architecture/python-and-retrieval.md);
see [job-local operational tuning](job-tuning.md) and
[code-graph-index](code-graph-index.md#tuning-and-whole-job-recovery-job_code_graph_index).
Generated task/language bindings remain [T-147](../TODO.md) and [T-157](../TODO.md).
