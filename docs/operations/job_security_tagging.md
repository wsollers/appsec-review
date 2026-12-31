---
title: "security_tagging"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_security_tagging"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# security_tagging

## Purpose

Publish evidence-bound security routing tags and a tag-cloud view from accepted source, graph,
observation and coverage records. An observed or invoked capability is not a vulnerability;
a crosswalk-derived tag means applicable, not present or satisfied. The handoff deliberately
publishes an empty `security_findings` list.

<!-- generated:begin job=job_security_tagging -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

security_tagging

Job: `job_security_tagging`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `collation` | `collation.collate_facets` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_security_tagging/job.py#L579) |
| `collation` | `collation.model_pass` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_security_tagging/job.py#L598) |
| `collection` | `collection.coverage_gaps` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_security_tagging/job.py#L574) |
| `collection` | `collection.observation_facts` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_security_tagging/job.py#L568) |
| `collection` | `collection.source_facts` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_security_tagging/job.py#L547) |
| `crosswalk` | `crosswalk.apply_crosswalk` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_security_tagging/job.py#L623) |
| `integrity` | `integrity.validate_assignments` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_security_tagging/job.py#L657) |
| `publication` | `publication.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_security_tagging/job.py#L707) |
| `publication` | `publication.publish_index` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_security_tagging/job.py#L681) |
| `publication` | `publication.publish_tag_cloud` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_security_tagging/job.py#L698) |
| `scope` | `scope.resolve_inputs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_security_tagging/job.py#L522) |
| `taxonomy` | `taxonomy.load_taxonomy` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_security_tagging/job.py#L510) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | current_out | required | reject |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_artifact_security_analysis` | `artifact_security_results` | `appsec-review/artifact-security-observation/1` | current_out | optional | gap |
| `job_artifact_security_analysis` | `artifact_security_acceptance` | `appsec-review/artifact-security-analysis/1` | current_out | required | reject |
| `job_artifact_security_analysis` | `artifact_scanner_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_binary_evidence_indexing` | `binary_functions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_binary_evidence_indexing` | `binary_pseudo_c` | `appsec-review/binary-source-backing/1` | current_out | optional | gap |
| `job_binary_evidence_indexing` | `binary_evidence_summary` | `appsec-review/binary-evidence-index/1` | current_out | required | reject |
| `job_change_context_analysis` | `change_context` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_change_context_analysis` | `change_context_documents` | `appsec-review/change-context-analysis/1` | current_out | required | reject |
| `job_change_context_analysis` | `operator_exports` | `application/json` | current_out | optional | gap |
| `job_change_context_analysis` | `change_context_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_documents` | `appsec-review/ci-configuration-analysis-handoff/1` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_clang_static_analysis` | `clang_static_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_clang_static_analysis` | `clang_static_summary` | `appsec-review/clang-static-analysis-handoff/1` | current_out | required | reject |
| `job_clang_static_analysis` | `clang_static_raw` | `application/json` | current_out | optional | gap |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | current_out | required | reject |
| `job_code_graph_index` | `code_graph_stages` | `appsec-review/code-graph-stage/1` | current_out | optional | gap |
| `job_code_graph_index` | `code_graph_checkpoints` | `appsec-review/code-graph-checkpoint/1` | current_out | optional | gap |
| `job_code_graph_index` | `code_graph_summary` | `appsec-review/code-graph-index/1` | current_out | required | reject |
| `job_code_graph_index` | `alternate_cpg_index` | `appsec-review/alternate-cpg/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_database` | `appsec-review/codeql-database-dir/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_predecessor_import` | `appsec-review/codeql-predecessor-import/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_graph_export` | `appsec-review/codeql-graph-export/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | current_out | required | reject |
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
| `job_debug_symbol_indexing` | `normalized_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_debug_symbol_indexing` | `symbol_coverage` | `appsec-review/debug-symbol-coverage/1` | current_out | required | reject |
| `job_debug_symbol_indexing` | `target_decision` | `appsec-review/debug-symbol-decision/2` | current_out | optional | gap |
| `job_debug_symbol_indexing` | `raw_artifact_refs` | `appsec-review/debug-symbol-inputs/1` | current_out | optional | gap |
| `job_debug_symbol_indexing` | `reader_executions` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_debug_symbol_indexing` | `debug_symbol_summary` | `appsec-review/debug-symbol-indexing/1` | current_out | required | reject |
| `job_dependency_intelligence` | `native_discovery` | `appsec-review/native-discovery/1` | current_out | optional | gap |
| `job_dependency_intelligence` | `native_component_curation` | `appsec-review/native-component-curation/1` | current_out | optional | gap |
| `job_dependency_intelligence` | `native_metadata_investigation` | `appsec-review/native-metadata-investigation/1` | current_out | optional | gap |
| `job_dependency_intelligence` | `native_inference_metrics` | `appsec-review/native-inference-metrics/1` | current_out | optional | gap |
| `job_dependency_intelligence` | `native_spdx` | `SPDX-2.3` | current_out | optional | gap |
| `job_dependency_intelligence` | `native_sbom_provenance` | `appsec-review/native-sbom-provenance/1` | current_out | optional | gap |
| `job_dependency_intelligence` | `native_sbom_metrics` | `appsec-review/native-sbom-metrics/1` | current_out | optional | gap |
| `job_dependency_intelligence` | `native_advisory_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_dependency_intelligence` | `native_advisory_lookup` | `appsec-review/native-advisory-lookup/1` | current_out | optional | gap |
| `job_dependency_intelligence` | `dependency_context` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_dependency_intelligence` | `scorecard_responses` | `application/json` | current_out | optional | gap |
| `job_dependency_intelligence` | `dependency_intelligence_handoff` | `appsec-review/dependency-intelligence-handoff/1` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_post_build_security_assessment` | `build_security_documents` | `appsec-review/post-build-security-assessment/1` | current_out | required | reject |
| `job_profile_data` | `profile_data` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_profile_data` | `profile_data_handoff` | `appsec-review/profile-data-handoff/1` | current_out | required | reject |
| `job_review_prioritization` | `priority_items` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_review_prioritization` | `prioritization_documents` | `appsec-review/review-prioritization/1` | current_out | required | reject |
| `job_source_history_analysis` | `history_signals` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | current_out | required | reject |
| `job_source_history_analysis` | `raw_git_history` | `application/octet-stream` | current_out | optional | gap |
| `job_source_history_analysis` | `history_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_svf_alias_analysis` | `svf_alias_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_svf_alias_analysis` | `svf_alias_summary` | `appsec-review/svf-alias-analysis-handoff/1` | current_out | required | reject |
| `job_svf_alias_analysis` | `svf_alias_raw` | `application/json` | current_out | optional | gap |
| `job_target_analysis_plan` | `planning_feedback_cache` | `appsec-review/target-analysis-proposal/3` | current_out | optional | gap |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | current_out | required | reject |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |
| `job_test_coverage` | `test_coverage` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_test_coverage` | `test_coverage_handoff` | `appsec-review/test-coverage-handoff/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `tag_assignments` | `publication` | `appsec-review/tag-assignment/1` | indexed | `tags` | `find`, `search`, `trace` |
| `tagging_documents` | `publication` | `appsec-review/security-tagging-handoff/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

These are job-level declarations; exact per-task selection is not declared ([T-147](../TODO.md)).

```json
{}
```

- Role: [unit_purpose_collator](../generated/guidance.md#roles-unit_purpose_collator).
- Task prompt: `unit_purpose_collation`.
- Runtime skill: [unit-purpose-collation](../generated/guidance.md#runtime_skills-unit-purpose-collation).

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | `tests/acceptance/job_security_tagging/test_behavioral_tags.py` |
| integration | `tests/integration/job_security_tagging/test_behavioral_tags.py`<br>`tests/integration/job_security_tagging/test_security_tagging_jobrunner.py` |
| live | None declared |
| unit | `tests/unit/job_security_tagging/test_audit_semantics.py`<br>`tests/unit/job_security_tagging/test_behavioral_tags.py`<br>`tests/unit/job_security_tagging/test_collation.py`<br>`tests/unit/job_security_tagging/test_contract.py`<br>`tests/unit/job_security_tagging/test_handler.py`<br>`tests/unit/job_security_tagging/test_model_pass.py`<br>`tests/unit/job_security_tagging/test_native_language_aliases.py`<br>`tests/unit/job_security_tagging/test_reader.py`<br>`tests/unit/job_security_tagging/test_rules_and_roles.py`<br>`tests/orchestration/dagster/test_security_tagging.py`<br>`tests/test_security_tagging.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_code_graph_index`, `job_binary_evidence_indexing`, `job_debug_symbol_indexing`, `job_post_build_security_assessment`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_security_tagging"]
  producer0["job_artifact_indexing"]
  input0["artifact_catalog"]
  input_schema0["appsec-review/retrieval-index/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_artifact_indexing"]
  input1["archive_members"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_artifact_indexing"]
  input2["artifact_relationships"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_artifact_indexing"]
  input3["artifact_index_summary"]
  input_schema3["appsec-review/artifact-indexing/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_artifact_security_analysis"]
  input4["artifact_security_observations"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_artifact_security_analysis"]
  input5["artifact_security_results"]
  input_schema5["appsec-review/artifact-security-observation/1"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_artifact_security_analysis"]
  input6["artifact_security_acceptance"]
  input_schema6["appsec-review/artifact-security-analysis/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_artifact_security_analysis"]
  input7["artifact_scanner_io"]
  input_schema7["appsec-review/container-execution/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_binary_evidence_indexing"]
  input8["binary_functions"]
  input_schema8["appsec-review/retrieval-index/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_binary_evidence_indexing"]
  input9["binary_pseudo_c"]
  input_schema9["appsec-review/binary-source-backing/1"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_binary_evidence_indexing"]
  input10["binary_evidence_summary"]
  input_schema10["appsec-review/binary-evidence-index/1"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_change_context_analysis"]
  input11["change_context"]
  input_schema11["appsec-review/retrieval-index/2"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_change_context_analysis"]
  input12["change_context_documents"]
  input_schema12["appsec-review/change-context-analysis/1"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_change_context_analysis"]
  input13["operator_exports"]
  input_schema13["application/json"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_change_context_analysis"]
  input14["change_context_tool_io"]
  input_schema14["appsec-review/container-execution/1"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_ci_configuration_analysis"]
  input15["ci_observations"]
  input_schema15["appsec-review/retrieval-index/2"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_ci_configuration_analysis"]
  input16["ci_findings"]
  input_schema16["appsec-review/retrieval-index/2"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_ci_configuration_analysis"]
  input17["ci_documents"]
  input_schema17["appsec-review/ci-configuration-analysis-handoff/1"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_ci_configuration_analysis"]
  input18["ci_tool_io"]
  input_schema18["appsec-review/container-execution/1"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_clang_static_analysis"]
  input19["clang_static_observations"]
  input_schema19["appsec-review/retrieval-index/2"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_clang_static_analysis"]
  input20["clang_static_scope_coverage"]
  input_schema20["appsec-review/cpp-index-coverage/1"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_clang_static_analysis"]
  input21["clang_static_summary"]
  input_schema21["appsec-review/clang-static-analysis-handoff/1"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_clang_static_analysis"]
  input22["clang_static_raw"]
  input_schema22["application/json"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_code_graph_index"]
  input23["code_graph_facts"]
  input_schema23["appsec-review/graph-fact/1"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_code_graph_index"]
  input24["code_graph_stages"]
  input_schema24["appsec-review/code-graph-stage/1"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_code_graph_index"]
  input25["code_graph_checkpoints"]
  input_schema25["appsec-review/code-graph-checkpoint/1"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_code_graph_index"]
  input26["code_graph_summary"]
  input_schema26["appsec-review/code-graph-index/1"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_code_graph_index"]
  input27["alternate_cpg_index"]
  input_schema27["appsec-review/alternate-cpg/1"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  producer28["job_codeql_analysis"]
  input28["codeql_database"]
  input_schema28["appsec-review/codeql-database-dir/1"]
  producer28 --> input28 --> job
  input28 -. schema .-> input_schema28
  producer29["job_codeql_analysis"]
  input29["codeql_predecessor_import"]
  input_schema29["appsec-review/codeql-predecessor-import/1"]
  producer29 --> input29 --> job
  input29 -. schema .-> input_schema29
  producer30["job_codeql_analysis"]
  input30["codeql_graph_export"]
  input_schema30["appsec-review/codeql-graph-export/1"]
  producer30 --> input30 --> job
  input30 -. schema .-> input_schema30
  producer31["job_codeql_analysis"]
  input31["codeql_observations"]
  input_schema31["appsec-review/codeql-sarif-normalizer/4"]
  producer31 --> input31 --> job
  input31 -. schema .-> input_schema31
  producer32["job_codeql_analysis"]
  input32["codeql_plan_and_summary"]
  input_schema32["appsec-review/codeql-analysis-handoff/1"]
  producer32 --> input32 --> job
  input32 -. schema .-> input_schema32
  producer33["job_cpg_analysis"]
  input33["cpg_graph_coverage"]
  input_schema33["appsec-review/retrieval-index/2"]
  producer33 --> input33 --> job
  input33 -. schema .-> input_schema33
  producer34["job_cpg_analysis"]
  input34["cpg_scope_coverage"]
  input_schema34["appsec-review/cpp-index-coverage/1"]
  producer34 --> input34 --> job
  input34 -. schema .-> input_schema34
  producer35["job_cpg_analysis"]
  input35["cpg_summary"]
  input_schema35["appsec-review/cpg-analysis/1"]
  producer35 --> input35 --> job
  input35 -. schema .-> input_schema35
  producer36["job_cpg_analysis"]
  input36["cpg_binary"]
  input_schema36["application/octet-stream"]
  producer36 --> input36 --> job
  input36 -. schema .-> input_schema36
  producer37["job_cpp_compiled_analysis"]
  input37["cpp_build_graph"]
  input_schema37["appsec-review/retrieval-index/2"]
  producer37 --> input37 --> job
  input37 -. schema .-> input_schema37
  producer38["job_cpp_compiled_analysis"]
  input38["clang_ast"]
  input_schema38["appsec-review/retrieval-index/2"]
  producer38 --> input38 --> job
  input38 -. schema .-> input_schema38
  producer39["job_cpp_compiled_analysis"]
  input39["llvm_ir"]
  input_schema39["appsec-review/retrieval-index/2"]
  producer39 --> input39 --> job
  input39 -. schema .-> input_schema39
  producer40["job_cpp_compiled_analysis"]
  input40["infer_observations"]
  input_schema40["appsec-review/retrieval-index/2"]
  producer40 --> input40 --> job
  input40 -. schema .-> input_schema40
  producer41["job_cpp_compiled_analysis"]
  input41["binary_symbols"]
  input_schema41["appsec-review/retrieval-index/2"]
  producer41 --> input41 --> job
  input41 -. schema .-> input_schema41
  producer42["job_cpp_compiled_analysis"]
  input42["cpp_blocked_branches"]
  input_schema42["appsec-review/retrieval-index/2"]
  producer42 --> input42 --> job
  input42 -. schema .-> input_schema42
  producer43["job_cpp_compiled_analysis"]
  input43["cpp_plan_and_summary"]
  input_schema43["appsec-review/cpp-compiled-analysis/2"]
  producer43 --> input43 --> job
  input43 -. schema .-> input_schema43
  producer44["job_cpp_compiled_analysis"]
  input44["cpp_case_material"]
  input_schema44["application/octet-stream"]
  producer44 --> input44 --> job
  input44 -. schema .-> input_schema44
  producer45["job_cpp_symbol_index"]
  input45["clangd_symbols"]
  input_schema45["appsec-review/retrieval-index/2"]
  producer45 --> input45 --> job
  input45 -. schema .-> input_schema45
  producer46["job_cpp_symbol_index"]
  input46["clangd_coverage"]
  input_schema46["appsec-review/cpp-index-coverage/1"]
  producer46 --> input46 --> job
  input46 -. schema .-> input_schema46
  producer47["job_cpp_symbol_index"]
  input47["clangd_summary"]
  input_schema47["appsec-review/cpp-symbol-index/1"]
  producer47 --> input47 --> job
  input47 -. schema .-> input_schema47
  producer48["job_cpp_symbol_index"]
  input48["clangd_tool_io"]
  input_schema48["appsec-review/container-execution/1"]
  producer48 --> input48 --> job
  input48 -. schema .-> input_schema48
  producer49["job_debug_symbol_indexing"]
  input49["normalized_symbols"]
  input_schema49["appsec-review/retrieval-index/2"]
  producer49 --> input49 --> job
  input49 -. schema .-> input_schema49
  producer50["job_debug_symbol_indexing"]
  input50["symbol_coverage"]
  input_schema50["appsec-review/debug-symbol-coverage/1"]
  producer50 --> input50 --> job
  input50 -. schema .-> input_schema50
  producer51["job_debug_symbol_indexing"]
  input51["target_decision"]
  input_schema51["appsec-review/debug-symbol-decision/2"]
  producer51 --> input51 --> job
  input51 -. schema .-> input_schema51
  producer52["job_debug_symbol_indexing"]
  input52["raw_artifact_refs"]
  input_schema52["appsec-review/debug-symbol-inputs/1"]
  producer52 --> input52 --> job
  input52 -. schema .-> input_schema52
  producer53["job_debug_symbol_indexing"]
  input53["reader_executions"]
  input_schema53["appsec-review/container-execution/1"]
  producer53 --> input53 --> job
  input53 -. schema .-> input_schema53
  producer54["job_debug_symbol_indexing"]
  input54["debug_symbol_summary"]
  input_schema54["appsec-review/debug-symbol-indexing/1"]
  producer54 --> input54 --> job
  input54 -. schema .-> input_schema54
  producer55["job_dependency_intelligence"]
  input55["native_discovery"]
  input_schema55["appsec-review/native-discovery/1"]
  producer55 --> input55 --> job
  input55 -. schema .-> input_schema55
  producer56["job_dependency_intelligence"]
  input56["native_component_curation"]
  input_schema56["appsec-review/native-component-curation/1"]
  producer56 --> input56 --> job
  input56 -. schema .-> input_schema56
  producer57["job_dependency_intelligence"]
  input57["native_metadata_investigation"]
  input_schema57["appsec-review/native-metadata-investigation/1"]
  producer57 --> input57 --> job
  input57 -. schema .-> input_schema57
  producer58["job_dependency_intelligence"]
  input58["native_inference_metrics"]
  input_schema58["appsec-review/native-inference-metrics/1"]
  producer58 --> input58 --> job
  input58 -. schema .-> input_schema58
  producer59["job_dependency_intelligence"]
  input59["native_spdx"]
  input_schema59["SPDX-2.3"]
  producer59 --> input59 --> job
  input59 -. schema .-> input_schema59
  producer60["job_dependency_intelligence"]
  input60["native_sbom_provenance"]
  input_schema60["appsec-review/native-sbom-provenance/1"]
  producer60 --> input60 --> job
  input60 -. schema .-> input_schema60
  producer61["job_dependency_intelligence"]
  input61["native_sbom_metrics"]
  input_schema61["appsec-review/native-sbom-metrics/1"]
  producer61 --> input61 --> job
  input61 -. schema .-> input_schema61
  producer62["job_dependency_intelligence"]
  input62["native_advisory_observations"]
  input_schema62["appsec-review/retrieval-index/2"]
  producer62 --> input62 --> job
  input62 -. schema .-> input_schema62
  producer63["job_dependency_intelligence"]
  input63["native_advisory_lookup"]
  input_schema63["appsec-review/native-advisory-lookup/1"]
  producer63 --> input63 --> job
  input63 -. schema .-> input_schema63
  producer64["job_dependency_intelligence"]
  input64["dependency_context"]
  input_schema64["appsec-review/retrieval-index/2"]
  producer64 --> input64 --> job
  input64 -. schema .-> input_schema64
  producer65["job_dependency_intelligence"]
  input65["scorecard_responses"]
  input_schema65["application/json"]
  producer65 --> input65 --> job
  input65 -. schema .-> input_schema65
  producer66["job_dependency_intelligence"]
  input66["dependency_intelligence_handoff"]
  input_schema66["appsec-review/dependency-intelligence-handoff/1"]
  producer66 --> input66 --> job
  input66 -. schema .-> input_schema66
  producer67["job_evidence_collection"]
  input67["static_tool_observations"]
  input_schema67["appsec-review/retrieval-index/2"]
  producer67 --> input67 --> job
  input67 -. schema .-> input_schema67
  producer68["job_evidence_collection"]
  input68["static_tool_evidence"]
  input_schema68["appsec-review/static-tool-evidence/2"]
  producer68 --> input68 --> job
  input68 -. schema .-> input_schema68
  producer69["job_evidence_collection"]
  input69["static_tool_io"]
  input_schema69["appsec-review/container-execution/1"]
  producer69 --> input69 --> job
  input69 -. schema .-> input_schema69
  producer70["job_language_build"]
  input70["topology_refinement_inputs"]
  input_schema70["appsec-review/build-topology-refinement/1"]
  producer70 --> input70 --> job
  input70 -. schema .-> input_schema70
  producer71["job_language_build"]
  input71["build_actions"]
  input_schema71["appsec-review/retrieval-index/2"]
  producer71 --> input71 --> job
  input71 -. schema .-> input_schema71
  producer72["job_language_build"]
  input72["jvm_build_actions"]
  input_schema72["appsec-review/retrieval-index/2"]
  producer72 --> input72 --> job
  input72 -. schema .-> input_schema72
  producer73["job_language_build"]
  input73["language_build_receipts"]
  input_schema73["appsec-review/language-build-handoff/2"]
  producer73 --> input73 --> job
  input73 -. schema .-> input_schema73
  producer74["job_language_build"]
  input74["build_workspaces"]
  input_schema74["application/octet-stream"]
  producer74 --> input74 --> job
  input74 -. schema .-> input_schema74
  producer75["job_post_build_security_assessment"]
  input75["build_security"]
  input_schema75["appsec-review/retrieval-index/2"]
  producer75 --> input75 --> job
  input75 -. schema .-> input_schema75
  producer76["job_post_build_security_assessment"]
  input76["build_security_documents"]
  input_schema76["appsec-review/post-build-security-assessment/1"]
  producer76 --> input76 --> job
  input76 -. schema .-> input_schema76
  producer77["job_profile_data"]
  input77["profile_data"]
  input_schema77["appsec-review/retrieval-index/2"]
  producer77 --> input77 --> job
  input77 -. schema .-> input_schema77
  producer78["job_profile_data"]
  input78["profile_data_handoff"]
  input_schema78["appsec-review/profile-data-handoff/1"]
  producer78 --> input78 --> job
  input78 -. schema .-> input_schema78
  producer79["job_review_prioritization"]
  input79["priority_items"]
  input_schema79["appsec-review/retrieval-index/2"]
  producer79 --> input79 --> job
  input79 -. schema .-> input_schema79
  producer80["job_review_prioritization"]
  input80["prioritization_documents"]
  input_schema80["appsec-review/review-prioritization/1"]
  producer80 --> input80 --> job
  input80 -. schema .-> input_schema80
  producer81["job_source_history_analysis"]
  input81["history_signals"]
  input_schema81["appsec-review/retrieval-index/2"]
  producer81 --> input81 --> job
  input81 -. schema .-> input_schema81
  producer82["job_source_history_analysis"]
  input82["history_documents"]
  input_schema82["appsec-review/source-history-analysis/2"]
  producer82 --> input82 --> job
  input82 -. schema .-> input_schema82
  producer83["job_source_history_analysis"]
  input83["raw_git_history"]
  input_schema83["application/octet-stream"]
  producer83 --> input83 --> job
  input83 -. schema .-> input_schema83
  producer84["job_source_history_analysis"]
  input84["history_tool_io"]
  input_schema84["appsec-review/container-execution/1"]
  producer84 --> input84 --> job
  input84 -. schema .-> input_schema84
  producer85["job_svf_alias_analysis"]
  input85["svf_alias_sets"]
  input_schema85["appsec-review/retrieval-index/2"]
  producer85 --> input85 --> job
  input85 -. schema .-> input_schema85
  producer86["job_svf_alias_analysis"]
  input86["svf_alias_scope_coverage"]
  input_schema86["appsec-review/cpp-index-coverage/1"]
  producer86 --> input86 --> job
  input86 -. schema .-> input_schema86
  producer87["job_svf_alias_analysis"]
  input87["svf_alias_summary"]
  input_schema87["appsec-review/svf-alias-analysis-handoff/1"]
  producer87 --> input87 --> job
  input87 -. schema .-> input_schema87
  producer88["job_svf_alias_analysis"]
  input88["svf_alias_raw"]
  input_schema88["application/json"]
  producer88 --> input88 --> job
  input88 -. schema .-> input_schema88
  producer89["job_target_analysis_plan"]
  input89["planning_feedback_cache"]
  input_schema89["appsec-review/target-analysis-proposal/3"]
  producer89 --> input89 --> job
  input89 -. schema .-> input_schema89
  producer90["job_target_analysis_plan"]
  input90["analysis_plan"]
  input_schema90["appsec-review/retrieval-index/2"]
  producer90 --> input90 --> job
  input90 -. schema .-> input_schema90
  producer91["job_target_analysis_plan"]
  input91["analysis_plan_documents"]
  input_schema91["appsec-review/target-analysis-plan/1"]
  producer91 --> input91 --> job
  input91 -. schema .-> input_schema91
  producer92["job_target_catalog"]
  input92["target_artifact_inputs"]
  input_schema92["appsec-review/target-artifact-intake/1"]
  producer92 --> input92 --> job
  input92 -. schema .-> input_schema92
  producer93["job_target_catalog"]
  input93["source_files"]
  input_schema93["appsec-review/retrieval-index/2"]
  producer93 --> input93 --> job
  input93 -. schema .-> input_schema93
  producer94["job_target_catalog"]
  input94["declaration_symbols"]
  input_schema94["appsec-review/retrieval-index/2"]
  producer94 --> input94 --> job
  input94 -. schema .-> input_schema94
  producer95["job_target_catalog"]
  input95["components"]
  input_schema95["appsec-review/retrieval-index/2"]
  producer95 --> input95 --> job
  input95 -. schema .-> input_schema95
  producer96["job_target_catalog"]
  input96["target_documents"]
  input_schema96["appsec-review/retrieval-index/2"]
  producer96 --> input96 --> job
  input96 -. schema .-> input_schema96
  producer97["job_target_catalog"]
  input97["build_units"]
  input_schema97["appsec-review/retrieval-index/2"]
  producer97 --> input97 --> job
  input97 -. schema .-> input_schema97
  producer98["job_target_catalog"]
  input98["catalog_documents"]
  input_schema98["appsec-review/target-catalog/1"]
  producer98 --> input98 --> job
  input98 -. schema .-> input_schema98
  producer99["job_test_coverage"]
  input99["test_coverage"]
  input_schema99["appsec-review/retrieval-index/2"]
  producer99 --> input99 --> job
  input99 -. schema .-> input_schema99
  producer100["job_test_coverage"]
  input100["test_coverage_handoff"]
  input_schema100["appsec-review/test-coverage-handoff/1"]
  producer100 --> input100 --> job
  input100 -. schema .-> input_schema100
  producer101["job_tree_sitter_ast"]
  input101["tree_sitter_ast"]
  input_schema101["appsec-review/tree-sitter-normalizer/1"]
  producer101 --> input101 --> job
  input101 -. schema .-> input_schema101
  producer102["job_tree_sitter_ast"]
  input102["tree_sitter_coverage"]
  input_schema102["appsec-review/tree-sitter-ast/1"]
  producer102 --> input102 --> job
  input102 -. schema .-> input_schema102
  producer103["job_tree_sitter_ast"]
  input103["tree_sitter_node_shards"]
  input_schema103["appsec-review/tree-sitter-normalizer/1"]
  producer103 --> input103 --> job
  input103 -. schema .-> input_schema103
  producer104["job_tree_sitter_ast"]
  input104["generated_source_backing"]
  input_schema104["appsec-review/generated-source-backing/1"]
  producer104 --> input104 --> job
  input104 -. schema .-> input_schema104
  producer105["job_tree_sitter_ast"]
  input105["tree_sitter_tool_io"]
  input_schema105["appsec-review/container-execution/1"]
  producer105 --> input105 --> job
  input105 -. schema .-> input_schema105
  output0["tag_assignments"]
  output_schema0["appsec-review/tag-assignment/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["tagging_documents"]
  output_schema1["appsec-review/security-tagging-handoff/1"]
  job --> output1
  output1 -. schema .-> output_schema1
```

<!-- generated:end -->

## Process

See the [handler](../../src/appsec_review/jobs/job_security_tagging/job.py),
[collectors](../../src/appsec_review/jobs/job_security_tagging/producers.py),
[collation collector](../../src/appsec_review/jobs/job_security_tagging/collation.py),
[model pass](../../src/appsec_review/jobs/job_security_tagging/model_pass.py),
[taxonomy validator](../../src/appsec_review/jobs/job_security_tagging/taxonomy.py) and
[crosswalk evaluator](../../src/appsec_review/jobs/job_security_tagging/crosswalk.py).

### `taxonomy`

1. In `taxonomy.load_taxonomy`, verify configured vocabulary, capability-rule and crosswalk file
   hashes. Reject unknown settings, invalid bounds or incompatible taxonomy.
2. Record identities, namespace status and crosswalk count. Proposed/fixture namespaces do not
   acquire active or authoritative status merely by being loaded.

#### Edit the PII and upload catalog

1. Open [`data/reference/taxonomy/capability-rules.json`](../../data/reference/taxonomy/capability-rules.json)
   and find `identifiable_data.categories`. For another spelling of a known field, **extend the
   existing category**. For example, in the `email` record change only the `field` array to
   `["email", "email_address", "emailAddress", "contactEmail"]`. Leave `format` and
   `environment_key` intact. This keeps the tag `data:personal-field:email`.
2. For a genuinely different category, **append a record** instead. For example,
   `{"id":"loyalty-account","kind":"personal_field","selectors":{"field":["customerLoyaltyId"]}}`
   adds `data:personal-field:loyalty-account`. Use the
   [selector guide](../architecture/security-tag-taxonomy.md#choosing-a-catalog-selector) for
   object fields, environment keys, file uploads and media types. Enter only names or types,
   never a sample value. No change to `vocabulary.json` or Python is needed for these edits.
3. From the repository root in Linux/WSL, validate the saved catalog with the job's parser,
   then compute the digest of the **whole file**, not just the edited JSON object:

   ```bash
   rules=data/reference/taxonomy/capability-rules.json
   PYTHONPATH=src .venv/bin/python -c 'import json, sys; from appsec_review.identifiable_data import parse_privacy_catalog; parse_privacy_catalog(json.load(open(sys.argv[1]))["identifiable_data"])' "$rules" &&
     sha256sum "$rules"
   ```

4. Copy the 64-character digest into **`capability_rules_sha256`** under
   `[jobs.job_security_tagging.settings.taxonomy]` in [`appsec-review.toml`](../../appsec-review.toml).
   Leave `vocabulary_sha256` and `crosswalk_sha256` alone. Review and commit the JSON and TOML
   together. A later edit, even whitespace, requires recomputing the digest. Do not edit a
   run's frozen configuration, its tag cloud, or a downstream index to apply the change.

### `scope`

1. In `scope.resolve_inputs`, resolve declared `Job.consumes` SQLite and JSON `Artifact`s directly
   from `jobs/<upstream>/*/current/out/<artifact>/` (`SOURCE_FILES`, `COMPONENTS`, `BUILD_UNITS`,
   `CODE_GRAPH_FACTS`, optional `ALTERNATE_CPG_INDEX`, `TREE_SITTER_AST`, `PRIORITY_ITEMS`,
   scanner/compiled/history/dependency shards, etc.) and verify target fingerprint agreement.
2. Resolve project/component subjects under explicit ownership rules, recording component
   coverage and a component-topology hash. Files belong to components by folder and by the source
   lists of Visual Studio projects; a file listed by several projects counts for each of them
   ([rules](../architecture/collation-pass.md#35-component-roll-up-and-target-class)). Freeze upstream shard, topology, and ownership
   identities.

### `collection`

1. In `collection.source_facts`, stream catalog language/path facts and eligible graph entry/sink
   facts in bounded shard chunks (`max_entities_per_shard = 500000`) across the AAA-scale corpus.
   For invoked tags, verify graph schema, admissibility, mapped class, exact source span, and
   component ownership; reject or qualify nonresolving facts with named reasons. The
   [behavior leaves](../architecture/security-tag-taxonomy.md#behavior-leaves-what-the-code-does)
   keep written call candidates separate from resolved operations and classify PII movement
   only on a connected output path. Large shards are read by
   [several processes](job-tuning.md#pools-for-tools-sqlite-files-and-containers), with the same result.
2. In `collection.observation_facts`, map only configured producer/rule combinations and
   observations from read-only producer SQLite shards. Preserve reported weakness/severity basis;
   do not turn a scanner assertion into independent confirmation.
3. In `collection.coverage_gaps`, turn noncomplete upstream coverage and missing required index
   families into reported gap tags. Merge duplicate assignment identities under the AAA-scale
   assignment ceiling (`max_assignments = 5000000`) without corpus-dropping truncation; overflow
   fails rather than silently dropping tags.

For an upload/PII review, use the [catalog editing procedure](#edit-the-pii-and-upload-catalog)
to change which declarations and reads qualify.
An accepted schema may yield `data:potential-upload:photo` or a declared
`data:personal-field:email` without compilation. Declarations come from inline OpenAPI 3.0/3.1
JSON/YAML request schemas, not responses or examples. For example, a resolved
`request.getParameter("customerId")` can yield `data:personal-field:account-id`;
`getPart("profilePhoto")` can yield `data:potential-upload:photo`, not a face/GPS claim.
Only a bound accessor is an observed read;
only a complete value-preserving output path yields `data:personal-flow:email`. Missing
inputs, unsupported bindings, and caps limit coverage. No upload, field sample, or value hash
is an input to a search term or an output of the classifier.

### `collation`

1. In `collation.collate_facets`, classify cataloged source files under the resolved
   `source_dispositions` table (`[jobs.job_security_tagging.settings.collation]`), stream only
   hash-verified first-party source bytes within configured per-file (`max_source_bytes_per_file = 262144`)
   and AAA-scale per-component (`max_files_per_component = 500000`) bounds, decode them as UTF-8 or
   Windows-1252, evaluate lexical/path,
   tag-to-facet, and facet-to-facet rules across the closed `role`, `exposure`, `trust`,
   `mechanism`, `asset`, and `state` namespaces, roll up facets per component, derive `target:*`
   classes, and publish `collation.json` (`appsec-review/collation-pass/1`) and `facet-facts.json`
   (indexed under shard `facets`).
2. In `collation.model_pass`, publish a disabled `unit-purposes.json` record with zero model calls
   unless `settings.collation.model_pass.enabled` is true (`false` in every shipped profile). When
   enabled, dispatch one bounded `unit_purpose` model request per first-party component and accept
   `unit-purpose-proposal/1` claims only when every `role`/`asset` value is in the pinned
   vocabulary, every claim cites a supplied `path:line` excerpt or deterministic assignment ID, and
   `purpose` is within 600 characters; rejected proposals or transport errors record a named gap
   without altering deterministic facets. When the provider refuses a request and fallback models
   are configured, one of them answers, and the record names that model under `refusal_fallback`.

### `crosswalk`

1. In `crosswalk.apply_crosswalk`, group observed inputs only by the rule's supported scope:
   same subject, component, project, or supported CI-job context.
2. Emit derived tags with rule identity and `derived_from` inputs. If a resulting namespace uses
   a catalog fixture, emit `gap:catalog-fixture`; do not present the fixture as a live feed.

### `integrity`

1. In `integrity.validate_assignments`, merge collectors and derived records.
2. Validate namespace/basis rules and assignment identity; every derived input must exist and
   every nonderived assignment must cite evidence. Compute basis/family counts only after this check.

### `publication`

1. In `publication.publish_index`, write immutable `TAG_ASSIGNMENTS` SQLite family shards
   (`out/tag_assignments/<shard_id>-<fingerprint>.sqlite`, `appsec-review/tag-assignment/1`) with
   assignment, subject, and derivation relationships, binding taxonomy, topology, upstream shard,
   and content fingerprints.
2. In `publication.publish_tag_cloud`, read `size_basis` alongside `display_count`. Site and
   flow counts distinguish behaviors within a single component; scanner, gap, and component
   counts are separate. Retain the vocabulary's namespace rollup gaps.
3. In `publication.publish_handoff`, write `TAGGING_DOCUMENTS` (`out/tagging_documents/`,
   `appsec-review/security-tagging-handoff/1`) inside
   `jobs/job_security_tagging/default/attempt_<NNNN>/out/`, joining standing and collector/rollup
   gaps, gap tags, counts, ownership policy, and artifact references. Seal `attempt_<NNNN>`
   read-only (`chmod a-w`), write compact `<16 KB` `status.json`
   (`appsec-review/instance-status/1`) plus streaming `gaps.jsonl`
   (`appsec-review/producer-gap/1`), and atomically flip `current -> attempt_<NNNN>`. Publish
   routing facts, never security findings.

When comparing runs, check `tag-cloud.json` → `identifiable_data_catalog.capability_rules_sha256`
before interpreting a change in counts. Adding a selector can produce more classified sites
without a target code change. The cloud counts classified sites and paths, not people, uploaded
files, or runtime transfers.

## Dataflow

```mermaid
flowchart LR
  job["job_security_tagging"] --> tax["taxonomy.load_taxonomy"]
  tax --> scope["scope.resolve_inputs"]
  source["job_target_catalog/*/current/out/source_files"] --> scope
  graph["job_code_graph_index/*/current/out/code_graph_facts"] --> scope
  scope --> src["collection.source_facts"]
  scope --> obs["collection.observation_facts"]
  scope --> cov["collection.coverage_gaps"]
  src --> col["collation.collate_facets"]
  col --> mpass["collation.model_pass"]
  col --> cross["crosswalk.apply_crosswalk"]
  mpass --> valid["integrity.validate_assignments"]
  obs --> cross
  cov --> cross
  cross --> valid
  valid --> idx["publication.publish_index"]
  valid --> cloud["publication.publish_tag_cloud"]
  idx --> pub["publication.publish_handoff"]
  cloud --> pub
  pub --> tags["current/out/tag_assignments/*.sqlite"]
  pub --> docs["current/out/tagging_documents/*.json"]
  src -. "ineligible / unlocated / bounded" .-> gaps["gaps.jsonl"]
  valid -. "basis or derivation invalid" .-> reject["reject attempt"]
```

Tag lookup follows [retrieval](../architecture/python-and-retrieval.md); the
[typed input contract](../architecture/job-input-contracts.md) grants access only to declared
`Job.consumes` `Artifact`s.

## Gaps

Source constructors stream `appsec-review/producer-gap/1` records to `gaps.jsonl` alongside gap
tags; interpret canonical projection through [job interchange](../architecture/job-interchange.md).

| Source reason family | Scope and cost |
| --- | --- |
| Component, source-file, and observation bound messages | Named shard population reached its AAA-scale ceiling (`max_entities_per_shard = 500000`, `max_files_per_component = 500000`). |
| `collation:source_unread:<path>: source is not decodable text` | The file is not readable as UTF-8, UTF-16 with a byte order mark or Windows-1252, so it gets no facets. |
| Disabled Swift and `language has no lang tag mapping` | Language facts are unsupported or policy-excluded. |
| `graph-capability:missing_graph`, `producer_coverage`, `producer_fact_gap`, `entity_bound`, `missing_site_facts` | Graph capability coverage is incomplete or absent. |
| `graph-capability:conflicting_fact`, `malformed_fact`, `ineligible_fact`, `unsupported_language`, `unmapped_class` | Named fact cannot supply an invoked tag. |
| `graph-capability:source_unresolved`, `source_span_mismatch`, `component_scope_disagreement`, `component_ownership` | Exact source/ownership association failed or is ambiguous/unowned. |
| `project-sources:<project file>: <reason>` | The source list of this project is missing or partial, so files it builds may have no owner. |
| Required index unavailable; upstream coverage gap tags | Missing evidence family or inherited producer coverage, not negative security evidence. |
| Standing invoked-capability, deferred MITRE crosswalk, and unimplemented crosswalk-scope statements | Only eligible mapped graph classes are covered; `taint_path`, `iac_resource`, `k8s_object`, and `container_stage` scopes are not implemented. |
| `gap:catalog-fixture` and `<namespace>: <rollup_gap>` | Inspect fixture assignments and namespace rollup limitations; these views are not complete external taxonomy coverage. |

Invalid taxonomy hashes, assignment basis/derivation errors, upstream shard drift, and assignment
overflow (`max_assignments = 5000000`) fail the attempt before `current` moves, not advisory gaps.

## Acceptance

1. **A. Inputs:** Compare resolved `jobs/<upstream>/*/current/out/<artifact>/` shard digests,
   vocabulary/rules/crosswalk hashes, and component ownership/topology identity. Record the
   eligible input populations and AAA-scale collector ceilings.
2. **B. Independent comparison:** Independently enumerate read-only graph entry/sink facts,
   source-file rows, and observation rule matches. Trace sampled assignments in `TAG_ASSIGNMENTS`
   to original evidence and exact spans; compare deduplicated assignment IDs, basis/family totals,
   and every derived input. Verify the tag cloud does not imply findings.
3. **C. Gaps:** Reconcile `gaps.jsonl`, gap-family assignments, and rollup notes with source
   omissions and rejected facts. Record standing capability/crosswalk costs; stop on unexpected
   causes, even when the job completed with gaps.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace with
   taxonomy/topology hashes, assignment IDs, basis counts, and gap-tag sets. Distinguish changed
   classification rules from changed target evidence.

## Resume and invalidation

Instances write to `jobs/job_security_tagging/default/attempt_<NNNN>/out/` and atomically flip
`current -> attempt_<NNNN>` after sealing the attempt read-only (`chmod a-w`). Reruns reuse
`current` when upstream `*/current` targets and configuration match. Running
`--restart-from-job job_security_tagging` (or any upstream producer) topologically unlinks
`current` on `job_security_tagging` and its transitive descendants (`job_owasp_control_assessment`,
`job_threat_model_generation`, `job_review_data_indexing`, etc.) while keeping historical
`attempt_<NNNN>` directories and upstream `*/current` intact. Each content-addressed
`TAG_ASSIGNMENTS` family shard fingerprint binds assignment content, target snapshot, vocabulary,
capability rules, crosswalk, component topology, and upstream shard digests. When
`settings.collation.model_pass.enabled` is `false` (default), no model is dispatched; when enabled,
`collation.model_pass` runs through the recorded inference transport after deterministic collation.
Each step loads the whole accepted index. The first step of the run to check a large sealed shard leaves
a [validation receipt](../architecture/indexing-and-query-reuse.md#shard-validation-receipts), and the
other steps accept it or wait for the check in progress, so the index is not hashed again in every step.
See [jobs and runtime](../architecture/jobs-and-runtime.md),
[recovery and repair](recovery-repair.md), [job-local operational tuning](job-tuning.md), and
[security-tagging](security-tagging.md#tuning-and-whole-job-recovery-job_security_tagging).

## Model usage

Deterministic capability collection, `collation.collate_facets`, and crosswalk derivation dispatch
no model. Optional model usage lives solely in `collation.model_pass`
([T-5008](../architecture/collation-pass.md#6-optional-model-pass-stage-4-default-off)), which is
disabled by default (`[jobs.job_security_tagging.settings.collation.model_pass] enabled = false`
in every shipped profile). When enabled, `collation.model_pass` invokes the specialized worker
`unit_purpose` (role `unit_purpose_collator`, task `unit_purpose_collation`, runtime skill
`unit-purpose-collation`, zero MCP tools) once per first-party component up to `max_components`
through the application's recorded inference transport. Each request supplies only deterministic
facet tags with assignment IDs, first-party paths, closed `role`/`asset` vocabulary values, and
bounded `path:line` excerpts (`max_excerpt_lines`). Replies must satisfy `unit-purpose-proposal/1`
and cite supplied `path:line` spans or deterministic assignment IDs; accepted claims emit
`reported` facet assignments (`producer = collation-model-pass`) and record the bounded component
purpose in `unit-purposes.json`. Local proposal rejection and standalone failure handling retain
deterministic facets with named gaps. Under active execution admission, provider failure,
cancellation, and integrity/contract failure instead preserve the global stop; optional enrichment
does not authorize continued execution or `current` symlink publication. See the
[failure policy](../architecture/collation-pass.md).
