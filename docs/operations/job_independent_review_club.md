---
title: "independent_review_club"
kind: "operations"
subsystem: "runtime interchange"
status: "current"
jobs: ["job_independent_review_club"]
last reconciled: "ea03df9695991eafe37065717624278af845a74c"
---

# independent_review_club

This page contains the generated contract; the authored process and acceptance description are tracked by [T-130](../TODO.md).

<!-- generated:begin job=job_independent_review_club -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/datasets.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

independent_review_club

Job: `job_independent_review_club`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `board` | `board.assemble_board` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_independent_review_club/job.py#L146) |
| `club` | `club.run_teams` | 1 | `inference_teams` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_independent_review_club/job.py#L173) |
| `publication` | `publication.publish_handoff` | 1 | `lifecycle` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_independent_review_club/job.py#L253) |
| `publication` | `publication.publish_ledger_and_timeline` | 1 | `lifecycle` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_independent_review_club/job.py#L237) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_review_data_indexing` | `handoff` | `appsec-review/job-handoff/2` | handoff | required | reject |
| `job_review_data_indexing` | `accepted_input_summary` | `appsec-review/review-data-indexing-inputs/2` | handoff | optional | gap |
| `job_review_data_indexing` | `cross_domain_links` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_review_data_indexing` | `precomputed_products` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_review_data_indexing` | `derived_checkpoints` | `appsec-review/derived-shard/1` | handoff | optional | gap |
| `job_review_data_indexing` | `fts_image_validation` | `appsec-review/sqlite-fts-validation/1` | handoff | optional | gap |
| `job_review_data_indexing` | `dataset_audit_report` | `appsec-review/dataset-inventory/1` | handoff | optional | gap |
| `job_review_data_indexing` | `coverage_matrices` | `appsec-review/coverage-matrices/2` | handoff | optional | gap |
| `job_review_data_indexing` | `dataset_inventory` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_catalog` | `handoff` | `appsec-review/job-handoff/2` | handoff | required | reject |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | handoff | optional | gap |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | handoff | optional | gap |
| `job_target_analysis_plan` | `handoff` | `appsec-review/job-handoff/2` | handoff | required | reject |
| `job_target_analysis_plan` | `planning_feedback_cache` | `appsec-review/target-analysis-proposal/3` | handoff | optional | gap |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | handoff | optional | gap |
| `job_tree_sitter_ast` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | handoff | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | handoff | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | handoff | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_cfg` | `appsec-review/tree-sitter-cfg/1` | handoff | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_scope_results` | `appsec-review/tree-sitter-ast/1` | handoff | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_acceptance` | `appsec-review/tree-sitter-ast/1` | handoff | optional | gap |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | handoff | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_tool_io` | `appsec-review/container-execution/1` | handoff | optional | gap |
| `job_cpg_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_cpg_analysis` | `cpg_graph_coverage` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cpg_analysis` | `cpg_scope_coverage` | `appsec-review/cpp-index-coverage/1` | handoff | optional | gap |
| `job_cpg_analysis` | `cpg_summary` | `appsec-review/cpg-analysis/1` | handoff | optional | gap |
| `job_cpg_analysis` | `cpg_binary` | `application/octet-stream` | handoff | optional | gap |
| `job_svf_alias_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_svf_alias_analysis` | `svf_alias_scope_coverage` | `appsec-review/cpp-index-coverage/1` | handoff | optional | gap |
| `job_svf_alias_analysis` | `svf_alias_summary` | `appsec-review/svf-alias-analysis-handoff/1` | handoff | optional | gap |
| `job_svf_alias_analysis` | `svf_alias_raw` | `application/json` | handoff | optional | gap |
| `job_cpp_symbol_index` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_cpp_symbol_index` | `clangd_symbols` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cpp_symbol_index` | `clangd_coverage` | `appsec-review/cpp-index-coverage/1` | handoff | optional | gap |
| `job_cpp_symbol_index` | `clangd_summary` | `appsec-review/cpp-symbol-index/1` | handoff | optional | gap |
| `job_cpp_symbol_index` | `clangd_tool_io` | `appsec-review/container-execution/1` | handoff | optional | gap |
| `job_debug_symbol_indexing` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_debug_symbol_indexing` | `normalized_symbols` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_debug_symbol_indexing` | `symbol_coverage` | `appsec-review/debug-symbol-coverage/1` | handoff | optional | gap |
| `job_debug_symbol_indexing` | `target_decision` | `appsec-review/debug-symbol-decision/2` | handoff | optional | gap |
| `job_debug_symbol_indexing` | `raw_artifact_refs` | `appsec-review/debug-symbol-inputs/1` | handoff | optional | gap |
| `job_debug_symbol_indexing` | `reader_executions` | `appsec-review/container-execution/1` | handoff | optional | gap |
| `job_debug_symbol_indexing` | `debug_symbol_summary` | `appsec-review/debug-symbol-indexing/1` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | handoff | optional | gap |
| `job_code_graph_index` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | handoff | optional | gap |
| `job_code_graph_index` | `code_graph_stages` | `appsec-review/code-graph-stage/1` | handoff | optional | gap |
| `job_code_graph_index` | `code_graph_checkpoints` | `appsec-review/code-graph-checkpoint/1` | handoff | optional | gap |
| `job_code_graph_index` | `code_graph_summary` | `appsec-review/code-graph-index/1` | handoff | optional | gap |
| `job_code_graph_index` | `code_graph_scorecard` | `appsec-review/graph-quality-scorecard/1` | handoff | optional | gap |
| `job_code_graph_index` | `alternate_cpg_index` | `appsec-review/alternate-cpg/1` | handoff | optional | gap |
| `job_code_graph_index` | `alternate_cpg` | `appsec-review/alternate-cpg/1` | handoff | optional | gap |
| `job_project_build` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_project_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | handoff | optional | gap |
| `job_project_build` | `project_build_dispatch` | `appsec-review/project-build-dispatch/3` | handoff | optional | gap |
| `job_project_build` | `probe_workspaces` | `application/octet-stream` | handoff | optional | gap |
| `job_project_build` | `image_build_streams` | `text/plain` | handoff | optional | gap |
| `job_language_build` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | handoff | optional | gap |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | handoff | optional | gap |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | handoff | optional | gap |
| `job_artifact_indexing` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | handoff | optional | gap |
| `job_binary_evidence_indexing` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_binary_evidence_indexing` | `binary_functions` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_binary_evidence_indexing` | `binary_pseudo_c` | `appsec-review/binary-source-backing/1` | handoff | optional | gap |
| `job_binary_evidence_indexing` | `binary_evidence_summary` | `appsec-review/binary-evidence-index/1` | handoff | optional | gap |
| `job_post_build_security_assessment` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_post_build_security_assessment` | `build_security_documents` | `appsec-review/post-build-security-assessment/1` | handoff | optional | gap |
| `job_ci_configuration_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_ci_configuration_analysis` | `ci_documents` | `appsec-review/ci-configuration-analysis-handoff/1` | handoff | optional | gap |
| `job_ci_configuration_analysis` | `ci_tool_io` | `appsec-review/container-execution/1` | handoff | optional | gap |
| `job_security_tagging` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_security_tagging` | `tag_assignments` | `appsec-review/tag-assignment/1` | handoff | optional | gap |
| `job_security_tagging` | `tagging_documents` | `appsec-review/security-tagging-handoff/1` | handoff | optional | gap |
| `job_threat_model_generation` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_threat_model_generation` | `generated_dfd` | `appsec-review/generated-dfd/1` | handoff | optional | gap |
| `job_threat_model_generation` | `generated_threat_model` | `appsec-review/generated-threat-model/2` | handoff | optional | gap |
| `job_threat_model_generation` | `generated_model_evidence` | `appsec-review/generated-model-evidence/1` | handoff | optional | gap |
| `job_threat_model_generation` | `generated_model_views` | `text/markdown` | handoff | optional | gap |
| `job_threat_model_generation` | `generated_tm7` | `application/xml+tm7` | handoff | optional | gap |
| `job_threat_model_generation` | `generated_otm` | `otm/0.2.0` | handoff | optional | gap |
| `job_threat_model_generation` | `generated_sarif` | `application/sarif+json;version=2.1.0` | handoff | optional | gap |
| `job_threat_model_generation` | `threat_model_documents` | `appsec-review/threat-model-generation/1` | handoff | optional | gap |
| `job_threat_model_generation` | `threat_model_observations` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_test_coverage` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_test_coverage` | `test_coverage` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_test_coverage` | `test_coverage_handoff` | `appsec-review/test-coverage-handoff/1` | handoff | optional | gap |
| `job_profile_data` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_profile_data` | `profile_data` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_profile_data` | `profile_data_handoff` | `appsec-review/profile-data-handoff/1` | handoff | optional | gap |
| `job_source_history_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_source_history_analysis` | `history_signals` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | handoff | optional | gap |
| `job_source_history_analysis` | `raw_git_history` | `application/octet-stream` | handoff | optional | gap |
| `job_source_history_analysis` | `history_tool_io` | `appsec-review/container-execution/1` | handoff | optional | gap |
| `job_change_context_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_change_context_analysis` | `change_context` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_change_context_analysis` | `change_context_documents` | `appsec-review/change-context-analysis/1` | handoff | optional | gap |
| `job_change_context_analysis` | `operator_exports` | `application/json` | handoff | optional | gap |
| `job_change_context_analysis` | `change_context_tool_io` | `appsec-review/container-execution/1` | handoff | optional | gap |
| `job_document_issue_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_document_issue_analysis` | `document_navigation` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_document_issue_analysis` | `document_issue_ledger` | `appsec-review/document-issue-ledger/1` | handoff | optional | gap |
| `job_document_issue_analysis` | `document_drift_issues` | `appsec-review/document-drift-issue/1` | handoff | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `autonomous_followup_ledger` | `publication` | `appsec-review/independent-club-followup-ledger/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `club_accounting_and_metrics` | `publication` | `appsec-review/independent-club-accounting/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `club_board_and_coverage` | `publication` | `appsec-review/independent-club-board/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `club_coordination_store` | `club` | `application/vnd.sqlite3` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `club_operator_timeline` | `publication` | `appsec-review/independent-club-timeline/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `embedded_blue_challenges` | `publication` | `appsec-review/independent-club-challenge/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `sealed_observations` | `publication` | `appsec-review/independent-club-observation/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `verifier_handoffs` | `publication` | `appsec-review/independent-club-verifier-handoff/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

These are job-level declarations; exact per-task selection is not declared ([T-147](../TODO.md)).

```json
{
  "budgets": {
    "max_depth": 4,
    "max_input_tokens": 200000000,
    "max_model_turns": 20000,
    "max_output_tokens": 40000000,
    "max_result_bytes": 65536,
    "max_retrieval_queries": 80000,
    "page_size": 25
  },
  "models": {
    "default": {
      "max_input_tokens": 128000,
      "max_output_tokens": 32000,
      "max_queries": 40,
      "max_turns": 6,
      "model": "claude-haiku-5-5",
      "provider": "claude-cli",
      "reasoning": "high",
      "thinking_min_output_tokens": 4096,
      "timeout_seconds": 900
    }
  },
  "teams": 2
}
```


### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/test_job_selection.py`<br>`tests/orchestration/test_topology.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_document_issue_analysis`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_independent_review_club"]
  producer0["job_review_data_indexing"]
  input0["handoff"]
  input_schema0["appsec-review/job-handoff/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_review_data_indexing"]
  input1["accepted_input_summary"]
  input_schema1["appsec-review/review-data-indexing-inputs/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_review_data_indexing"]
  input2["cross_domain_links"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_review_data_indexing"]
  input3["precomputed_products"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_review_data_indexing"]
  input4["derived_checkpoints"]
  input_schema4["appsec-review/derived-shard/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_review_data_indexing"]
  input5["fts_image_validation"]
  input_schema5["appsec-review/sqlite-fts-validation/1"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_review_data_indexing"]
  input6["dataset_audit_report"]
  input_schema6["appsec-review/dataset-inventory/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_review_data_indexing"]
  input7["coverage_matrices"]
  input_schema7["appsec-review/coverage-matrices/2"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_review_data_indexing"]
  input8["dataset_inventory"]
  input_schema8["appsec-review/retrieval-index/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_target_catalog"]
  input9["handoff"]
  input_schema9["appsec-review/job-handoff/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_target_catalog"]
  input10["target_artifact_inputs"]
  input_schema10["appsec-review/target-artifact-intake/1"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_target_catalog"]
  input11["source_files"]
  input_schema11["appsec-review/retrieval-index/2"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_target_catalog"]
  input12["declaration_symbols"]
  input_schema12["appsec-review/retrieval-index/2"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_target_catalog"]
  input13["components"]
  input_schema13["appsec-review/retrieval-index/2"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_target_catalog"]
  input14["target_documents"]
  input_schema14["appsec-review/retrieval-index/2"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_target_catalog"]
  input15["build_units"]
  input_schema15["appsec-review/retrieval-index/2"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_target_catalog"]
  input16["catalog_documents"]
  input_schema16["appsec-review/target-catalog/1"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_target_analysis_plan"]
  input17["handoff"]
  input_schema17["appsec-review/job-handoff/2"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_target_analysis_plan"]
  input18["planning_feedback_cache"]
  input_schema18["appsec-review/target-analysis-proposal/3"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_target_analysis_plan"]
  input19["analysis_plan"]
  input_schema19["appsec-review/retrieval-index/2"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_target_analysis_plan"]
  input20["analysis_plan_documents"]
  input_schema20["appsec-review/target-analysis-plan/1"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_tree_sitter_ast"]
  input21["handoff"]
  input_schema21["appsec-review/job-handoff/2"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_tree_sitter_ast"]
  input22["tree_sitter_ast"]
  input_schema22["appsec-review/tree-sitter-normalizer/1"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_tree_sitter_ast"]
  input23["tree_sitter_coverage"]
  input_schema23["appsec-review/tree-sitter-ast/1"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_tree_sitter_ast"]
  input24["tree_sitter_node_shards"]
  input_schema24["appsec-review/tree-sitter-normalizer/1"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_tree_sitter_ast"]
  input25["tree_sitter_cfg"]
  input_schema25["appsec-review/tree-sitter-cfg/1"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_tree_sitter_ast"]
  input26["tree_sitter_scope_results"]
  input_schema26["appsec-review/tree-sitter-ast/1"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_tree_sitter_ast"]
  input27["tree_sitter_acceptance"]
  input_schema27["appsec-review/tree-sitter-ast/1"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  producer28["job_tree_sitter_ast"]
  input28["generated_source_backing"]
  input_schema28["appsec-review/generated-source-backing/1"]
  producer28 --> input28 --> job
  input28 -. schema .-> input_schema28
  producer29["job_tree_sitter_ast"]
  input29["tree_sitter_tool_io"]
  input_schema29["appsec-review/container-execution/1"]
  producer29 --> input29 --> job
  input29 -. schema .-> input_schema29
  producer30["job_cpg_analysis"]
  input30["handoff"]
  input_schema30["appsec-review/job-handoff/2"]
  producer30 --> input30 --> job
  input30 -. schema .-> input_schema30
  producer31["job_cpg_analysis"]
  input31["cpg_graph_coverage"]
  input_schema31["appsec-review/retrieval-index/2"]
  producer31 --> input31 --> job
  input31 -. schema .-> input_schema31
  producer32["job_cpg_analysis"]
  input32["cpg_scope_coverage"]
  input_schema32["appsec-review/cpp-index-coverage/1"]
  producer32 --> input32 --> job
  input32 -. schema .-> input_schema32
  producer33["job_cpg_analysis"]
  input33["cpg_summary"]
  input_schema33["appsec-review/cpg-analysis/1"]
  producer33 --> input33 --> job
  input33 -. schema .-> input_schema33
  producer34["job_cpg_analysis"]
  input34["cpg_binary"]
  input_schema34["application/octet-stream"]
  producer34 --> input34 --> job
  input34 -. schema .-> input_schema34
  producer35["job_svf_alias_analysis"]
  input35["handoff"]
  input_schema35["appsec-review/job-handoff/2"]
  producer35 --> input35 --> job
  input35 -. schema .-> input_schema35
  producer36["job_svf_alias_analysis"]
  input36["svf_alias_sets"]
  input_schema36["appsec-review/retrieval-index/2"]
  producer36 --> input36 --> job
  input36 -. schema .-> input_schema36
  producer37["job_svf_alias_analysis"]
  input37["svf_alias_scope_coverage"]
  input_schema37["appsec-review/cpp-index-coverage/1"]
  producer37 --> input37 --> job
  input37 -. schema .-> input_schema37
  producer38["job_svf_alias_analysis"]
  input38["svf_alias_summary"]
  input_schema38["appsec-review/svf-alias-analysis-handoff/1"]
  producer38 --> input38 --> job
  input38 -. schema .-> input_schema38
  producer39["job_svf_alias_analysis"]
  input39["svf_alias_raw"]
  input_schema39["application/json"]
  producer39 --> input39 --> job
  input39 -. schema .-> input_schema39
  producer40["job_cpp_symbol_index"]
  input40["handoff"]
  input_schema40["appsec-review/job-handoff/2"]
  producer40 --> input40 --> job
  input40 -. schema .-> input_schema40
  producer41["job_cpp_symbol_index"]
  input41["clangd_symbols"]
  input_schema41["appsec-review/retrieval-index/2"]
  producer41 --> input41 --> job
  input41 -. schema .-> input_schema41
  producer42["job_cpp_symbol_index"]
  input42["clangd_coverage"]
  input_schema42["appsec-review/cpp-index-coverage/1"]
  producer42 --> input42 --> job
  input42 -. schema .-> input_schema42
  producer43["job_cpp_symbol_index"]
  input43["clangd_summary"]
  input_schema43["appsec-review/cpp-symbol-index/1"]
  producer43 --> input43 --> job
  input43 -. schema .-> input_schema43
  producer44["job_cpp_symbol_index"]
  input44["clangd_tool_io"]
  input_schema44["appsec-review/container-execution/1"]
  producer44 --> input44 --> job
  input44 -. schema .-> input_schema44
  producer45["job_debug_symbol_indexing"]
  input45["handoff"]
  input_schema45["appsec-review/job-handoff/2"]
  producer45 --> input45 --> job
  input45 -. schema .-> input_schema45
  producer46["job_debug_symbol_indexing"]
  input46["normalized_symbols"]
  input_schema46["appsec-review/retrieval-index/2"]
  producer46 --> input46 --> job
  input46 -. schema .-> input_schema46
  producer47["job_debug_symbol_indexing"]
  input47["symbol_coverage"]
  input_schema47["appsec-review/debug-symbol-coverage/1"]
  producer47 --> input47 --> job
  input47 -. schema .-> input_schema47
  producer48["job_debug_symbol_indexing"]
  input48["target_decision"]
  input_schema48["appsec-review/debug-symbol-decision/2"]
  producer48 --> input48 --> job
  input48 -. schema .-> input_schema48
  producer49["job_debug_symbol_indexing"]
  input49["raw_artifact_refs"]
  input_schema49["appsec-review/debug-symbol-inputs/1"]
  producer49 --> input49 --> job
  input49 -. schema .-> input_schema49
  producer50["job_debug_symbol_indexing"]
  input50["reader_executions"]
  input_schema50["appsec-review/container-execution/1"]
  producer50 --> input50 --> job
  input50 -. schema .-> input_schema50
  producer51["job_debug_symbol_indexing"]
  input51["debug_symbol_summary"]
  input_schema51["appsec-review/debug-symbol-indexing/1"]
  producer51 --> input51 --> job
  input51 -. schema .-> input_schema51
  producer52["job_cpp_compiled_analysis"]
  input52["handoff"]
  input_schema52["appsec-review/job-handoff/2"]
  producer52 --> input52 --> job
  input52 -. schema .-> input_schema52
  producer53["job_cpp_compiled_analysis"]
  input53["cpp_build_graph"]
  input_schema53["appsec-review/retrieval-index/2"]
  producer53 --> input53 --> job
  input53 -. schema .-> input_schema53
  producer54["job_cpp_compiled_analysis"]
  input54["clang_ast"]
  input_schema54["appsec-review/retrieval-index/2"]
  producer54 --> input54 --> job
  input54 -. schema .-> input_schema54
  producer55["job_cpp_compiled_analysis"]
  input55["llvm_ir"]
  input_schema55["appsec-review/retrieval-index/2"]
  producer55 --> input55 --> job
  input55 -. schema .-> input_schema55
  producer56["job_cpp_compiled_analysis"]
  input56["binary_symbols"]
  input_schema56["appsec-review/retrieval-index/2"]
  producer56 --> input56 --> job
  input56 -. schema .-> input_schema56
  producer57["job_cpp_compiled_analysis"]
  input57["cpp_blocked_branches"]
  input_schema57["appsec-review/retrieval-index/2"]
  producer57 --> input57 --> job
  input57 -. schema .-> input_schema57
  producer58["job_cpp_compiled_analysis"]
  input58["cpp_plan_and_summary"]
  input_schema58["appsec-review/cpp-compiled-analysis/2"]
  producer58 --> input58 --> job
  input58 -. schema .-> input_schema58
  producer59["job_cpp_compiled_analysis"]
  input59["cpp_case_material"]
  input_schema59["application/octet-stream"]
  producer59 --> input59 --> job
  input59 -. schema .-> input_schema59
  producer60["job_code_graph_index"]
  input60["handoff"]
  input_schema60["appsec-review/job-handoff/2"]
  producer60 --> input60 --> job
  input60 -. schema .-> input_schema60
  producer61["job_code_graph_index"]
  input61["code_graph_facts"]
  input_schema61["appsec-review/graph-fact/1"]
  producer61 --> input61 --> job
  input61 -. schema .-> input_schema61
  producer62["job_code_graph_index"]
  input62["code_graph_stages"]
  input_schema62["appsec-review/code-graph-stage/1"]
  producer62 --> input62 --> job
  input62 -. schema .-> input_schema62
  producer63["job_code_graph_index"]
  input63["code_graph_checkpoints"]
  input_schema63["appsec-review/code-graph-checkpoint/1"]
  producer63 --> input63 --> job
  input63 -. schema .-> input_schema63
  producer64["job_code_graph_index"]
  input64["code_graph_summary"]
  input_schema64["appsec-review/code-graph-index/1"]
  producer64 --> input64 --> job
  input64 -. schema .-> input_schema64
  producer65["job_code_graph_index"]
  input65["code_graph_scorecard"]
  input_schema65["appsec-review/graph-quality-scorecard/1"]
  producer65 --> input65 --> job
  input65 -. schema .-> input_schema65
  producer66["job_code_graph_index"]
  input66["alternate_cpg_index"]
  input_schema66["appsec-review/alternate-cpg/1"]
  producer66 --> input66 --> job
  input66 -. schema .-> input_schema66
  producer67["job_code_graph_index"]
  input67["alternate_cpg"]
  input_schema67["appsec-review/alternate-cpg/1"]
  producer67 --> input67 --> job
  input67 -. schema .-> input_schema67
  producer68["job_project_build"]
  input68["handoff"]
  input_schema68["appsec-review/job-handoff/2"]
  producer68 --> input68 --> job
  input68 -. schema .-> input_schema68
  producer69["job_project_build"]
  input69["topology_refinement_inputs"]
  input_schema69["appsec-review/build-topology-refinement/1"]
  producer69 --> input69 --> job
  input69 -. schema .-> input_schema69
  producer70["job_project_build"]
  input70["project_build_dispatch"]
  input_schema70["appsec-review/project-build-dispatch/3"]
  producer70 --> input70 --> job
  input70 -. schema .-> input_schema70
  producer71["job_project_build"]
  input71["probe_workspaces"]
  input_schema71["application/octet-stream"]
  producer71 --> input71 --> job
  input71 -. schema .-> input_schema71
  producer72["job_project_build"]
  input72["image_build_streams"]
  input_schema72["text/plain"]
  producer72 --> input72 --> job
  input72 -. schema .-> input_schema72
  producer73["job_language_build"]
  input73["handoff"]
  input_schema73["appsec-review/job-handoff/2"]
  producer73 --> input73 --> job
  input73 -. schema .-> input_schema73
  producer74["job_language_build"]
  input74["topology_refinement_inputs"]
  input_schema74["appsec-review/build-topology-refinement/1"]
  producer74 --> input74 --> job
  input74 -. schema .-> input_schema74
  producer75["job_language_build"]
  input75["build_actions"]
  input_schema75["appsec-review/retrieval-index/2"]
  producer75 --> input75 --> job
  input75 -. schema .-> input_schema75
  producer76["job_language_build"]
  input76["jvm_build_actions"]
  input_schema76["appsec-review/retrieval-index/2"]
  producer76 --> input76 --> job
  input76 -. schema .-> input_schema76
  producer77["job_language_build"]
  input77["language_build_receipts"]
  input_schema77["appsec-review/language-build-handoff/2"]
  producer77 --> input77 --> job
  input77 -. schema .-> input_schema77
  producer78["job_language_build"]
  input78["build_workspaces"]
  input_schema78["application/octet-stream"]
  producer78 --> input78 --> job
  input78 -. schema .-> input_schema78
  producer79["job_artifact_indexing"]
  input79["handoff"]
  input_schema79["appsec-review/job-handoff/2"]
  producer79 --> input79 --> job
  input79 -. schema .-> input_schema79
  producer80["job_artifact_indexing"]
  input80["artifact_catalog"]
  input_schema80["appsec-review/retrieval-index/2"]
  producer80 --> input80 --> job
  input80 -. schema .-> input_schema80
  producer81["job_artifact_indexing"]
  input81["archive_members"]
  input_schema81["appsec-review/retrieval-index/2"]
  producer81 --> input81 --> job
  input81 -. schema .-> input_schema81
  producer82["job_artifact_indexing"]
  input82["artifact_relationships"]
  input_schema82["appsec-review/retrieval-index/2"]
  producer82 --> input82 --> job
  input82 -. schema .-> input_schema82
  producer83["job_artifact_indexing"]
  input83["artifact_index_summary"]
  input_schema83["appsec-review/artifact-indexing/1"]
  producer83 --> input83 --> job
  input83 -. schema .-> input_schema83
  producer84["job_binary_evidence_indexing"]
  input84["handoff"]
  input_schema84["appsec-review/job-handoff/2"]
  producer84 --> input84 --> job
  input84 -. schema .-> input_schema84
  producer85["job_binary_evidence_indexing"]
  input85["binary_functions"]
  input_schema85["appsec-review/retrieval-index/2"]
  producer85 --> input85 --> job
  input85 -. schema .-> input_schema85
  producer86["job_binary_evidence_indexing"]
  input86["binary_pseudo_c"]
  input_schema86["appsec-review/binary-source-backing/1"]
  producer86 --> input86 --> job
  input86 -. schema .-> input_schema86
  producer87["job_binary_evidence_indexing"]
  input87["binary_evidence_summary"]
  input_schema87["appsec-review/binary-evidence-index/1"]
  producer87 --> input87 --> job
  input87 -. schema .-> input_schema87
  producer88["job_post_build_security_assessment"]
  input88["handoff"]
  input_schema88["appsec-review/job-handoff/2"]
  producer88 --> input88 --> job
  input88 -. schema .-> input_schema88
  producer89["job_post_build_security_assessment"]
  input89["build_security"]
  input_schema89["appsec-review/retrieval-index/2"]
  producer89 --> input89 --> job
  input89 -. schema .-> input_schema89
  producer90["job_post_build_security_assessment"]
  input90["build_security_documents"]
  input_schema90["appsec-review/post-build-security-assessment/1"]
  producer90 --> input90 --> job
  input90 -. schema .-> input_schema90
  producer91["job_ci_configuration_analysis"]
  input91["handoff"]
  input_schema91["appsec-review/job-handoff/2"]
  producer91 --> input91 --> job
  input91 -. schema .-> input_schema91
  producer92["job_ci_configuration_analysis"]
  input92["ci_findings"]
  input_schema92["appsec-review/retrieval-index/2"]
  producer92 --> input92 --> job
  input92 -. schema .-> input_schema92
  producer93["job_ci_configuration_analysis"]
  input93["ci_documents"]
  input_schema93["appsec-review/ci-configuration-analysis-handoff/1"]
  producer93 --> input93 --> job
  input93 -. schema .-> input_schema93
  producer94["job_ci_configuration_analysis"]
  input94["ci_tool_io"]
  input_schema94["appsec-review/container-execution/1"]
  producer94 --> input94 --> job
  input94 -. schema .-> input_schema94
  producer95["job_security_tagging"]
  input95["handoff"]
  input_schema95["appsec-review/job-handoff/2"]
  producer95 --> input95 --> job
  input95 -. schema .-> input_schema95
  producer96["job_security_tagging"]
  input96["tag_assignments"]
  input_schema96["appsec-review/tag-assignment/1"]
  producer96 --> input96 --> job
  input96 -. schema .-> input_schema96
  producer97["job_security_tagging"]
  input97["tagging_documents"]
  input_schema97["appsec-review/security-tagging-handoff/1"]
  producer97 --> input97 --> job
  input97 -. schema .-> input_schema97
  producer98["job_threat_model_generation"]
  input98["handoff"]
  input_schema98["appsec-review/job-handoff/2"]
  producer98 --> input98 --> job
  input98 -. schema .-> input_schema98
  producer99["job_threat_model_generation"]
  input99["generated_dfd"]
  input_schema99["appsec-review/generated-dfd/1"]
  producer99 --> input99 --> job
  input99 -. schema .-> input_schema99
  producer100["job_threat_model_generation"]
  input100["generated_threat_model"]
  input_schema100["appsec-review/generated-threat-model/2"]
  producer100 --> input100 --> job
  input100 -. schema .-> input_schema100
  producer101["job_threat_model_generation"]
  input101["generated_model_evidence"]
  input_schema101["appsec-review/generated-model-evidence/1"]
  producer101 --> input101 --> job
  input101 -. schema .-> input_schema101
  producer102["job_threat_model_generation"]
  input102["generated_model_views"]
  input_schema102["text/markdown"]
  producer102 --> input102 --> job
  input102 -. schema .-> input_schema102
  producer103["job_threat_model_generation"]
  input103["generated_tm7"]
  input_schema103["application/xml+tm7"]
  producer103 --> input103 --> job
  input103 -. schema .-> input_schema103
  producer104["job_threat_model_generation"]
  input104["generated_otm"]
  input_schema104["otm/0.2.0"]
  producer104 --> input104 --> job
  input104 -. schema .-> input_schema104
  producer105["job_threat_model_generation"]
  input105["generated_sarif"]
  input_schema105["application/sarif+json;version=2.1.0"]
  producer105 --> input105 --> job
  input105 -. schema .-> input_schema105
  producer106["job_threat_model_generation"]
  input106["threat_model_documents"]
  input_schema106["appsec-review/threat-model-generation/1"]
  producer106 --> input106 --> job
  input106 -. schema .-> input_schema106
  producer107["job_threat_model_generation"]
  input107["threat_model_observations"]
  input_schema107["appsec-review/retrieval-index/2"]
  producer107 --> input107 --> job
  input107 -. schema .-> input_schema107
  producer108["job_test_coverage"]
  input108["handoff"]
  input_schema108["appsec-review/job-handoff/2"]
  producer108 --> input108 --> job
  input108 -. schema .-> input_schema108
  producer109["job_test_coverage"]
  input109["test_coverage"]
  input_schema109["appsec-review/retrieval-index/2"]
  producer109 --> input109 --> job
  input109 -. schema .-> input_schema109
  producer110["job_test_coverage"]
  input110["test_coverage_handoff"]
  input_schema110["appsec-review/test-coverage-handoff/1"]
  producer110 --> input110 --> job
  input110 -. schema .-> input_schema110
  producer111["job_profile_data"]
  input111["handoff"]
  input_schema111["appsec-review/job-handoff/2"]
  producer111 --> input111 --> job
  input111 -. schema .-> input_schema111
  producer112["job_profile_data"]
  input112["profile_data"]
  input_schema112["appsec-review/retrieval-index/2"]
  producer112 --> input112 --> job
  input112 -. schema .-> input_schema112
  producer113["job_profile_data"]
  input113["profile_data_handoff"]
  input_schema113["appsec-review/profile-data-handoff/1"]
  producer113 --> input113 --> job
  input113 -. schema .-> input_schema113
  producer114["job_source_history_analysis"]
  input114["handoff"]
  input_schema114["appsec-review/job-handoff/2"]
  producer114 --> input114 --> job
  input114 -. schema .-> input_schema114
  producer115["job_source_history_analysis"]
  input115["history_signals"]
  input_schema115["appsec-review/retrieval-index/2"]
  producer115 --> input115 --> job
  input115 -. schema .-> input_schema115
  producer116["job_source_history_analysis"]
  input116["history_documents"]
  input_schema116["appsec-review/source-history-analysis/2"]
  producer116 --> input116 --> job
  input116 -. schema .-> input_schema116
  producer117["job_source_history_analysis"]
  input117["raw_git_history"]
  input_schema117["application/octet-stream"]
  producer117 --> input117 --> job
  input117 -. schema .-> input_schema117
  producer118["job_source_history_analysis"]
  input118["history_tool_io"]
  input_schema118["appsec-review/container-execution/1"]
  producer118 --> input118 --> job
  input118 -. schema .-> input_schema118
  producer119["job_change_context_analysis"]
  input119["handoff"]
  input_schema119["appsec-review/job-handoff/2"]
  producer119 --> input119 --> job
  input119 -. schema .-> input_schema119
  producer120["job_change_context_analysis"]
  input120["change_context"]
  input_schema120["appsec-review/retrieval-index/2"]
  producer120 --> input120 --> job
  input120 -. schema .-> input_schema120
  producer121["job_change_context_analysis"]
  input121["change_context_documents"]
  input_schema121["appsec-review/change-context-analysis/1"]
  producer121 --> input121 --> job
  input121 -. schema .-> input_schema121
  producer122["job_change_context_analysis"]
  input122["operator_exports"]
  input_schema122["application/json"]
  producer122 --> input122 --> job
  input122 -. schema .-> input_schema122
  producer123["job_change_context_analysis"]
  input123["change_context_tool_io"]
  input_schema123["appsec-review/container-execution/1"]
  producer123 --> input123 --> job
  input123 -. schema .-> input_schema123
  producer124["job_document_issue_analysis"]
  input124["handoff"]
  input_schema124["appsec-review/job-handoff/2"]
  producer124 --> input124 --> job
  input124 -. schema .-> input_schema124
  producer125["job_document_issue_analysis"]
  input125["document_navigation"]
  input_schema125["appsec-review/retrieval-index/2"]
  producer125 --> input125 --> job
  input125 -. schema .-> input_schema125
  producer126["job_document_issue_analysis"]
  input126["document_issue_ledger"]
  input_schema126["appsec-review/document-issue-ledger/1"]
  producer126 --> input126 --> job
  input126 -. schema .-> input_schema126
  producer127["job_document_issue_analysis"]
  input127["document_drift_issues"]
  input_schema127["appsec-review/document-drift-issue/1"]
  producer127 --> input127 --> job
  input127 -. schema .-> input_schema127
  output0["autonomous_followup_ledger"]
  output_schema0["appsec-review/independent-club-followup-ledger/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["club_accounting_and_metrics"]
  output_schema1["appsec-review/independent-club-accounting/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["club_board_and_coverage"]
  output_schema2["appsec-review/independent-club-board/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["club_coordination_store"]
  output_schema3["application/vnd.sqlite3"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["club_operator_timeline"]
  output_schema4["appsec-review/independent-club-timeline/1"]
  job --> output4
  output4 -. schema .-> output_schema4
  output5["embedded_blue_challenges"]
  output_schema5["appsec-review/independent-club-challenge/1"]
  job --> output5
  output5 -. schema .-> output_schema5
  output6["sealed_observations"]
  output_schema6["appsec-review/independent-club-observation/1"]
  job --> output6
  output6 -. schema .-> output_schema6
  output7["verifier_handoffs"]
  output_schema7["appsec-review/independent-club-verifier-handoff/1"]
  job --> output7
  output7 -. schema .-> output_schema7
```

<!-- generated:end -->
