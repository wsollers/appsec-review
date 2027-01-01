---
title: "review_data_indexing"
kind: "operations"
subsystem: "runtime interchange"
status: "current"
jobs: ["job_review_data_indexing"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# review_data_indexing

## Purpose

Reconcile accepted producer datasets, build bounded cross-domain links and stage-1 query products,
and publish a queryable inventory with coverage matrices. The inventory distinguishes declared,
available, consumed and cited evidence. Derived facts are not scanner findings, and an audit
violation blocks index acceptance rather than becoming a successful empty inventory.

<!-- generated:begin job=job_review_data_indexing -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

review_data_indexing

Job: `job_review_data_indexing`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `audit` | `audit.inventory` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1661) |
| `fts` | `fts.image_validation` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1624) |
| `links` | `links.cross_domain` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1406) |
| `load` | `load.accepted_inputs` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1224) |
| `matrix` | `matrix.coverage` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1719) |
| `precompute` | `precompute.artifact_inventory` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1430) |
| `precompute` | `precompute.build_provenance` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1430) |
| `precompute` | `precompute.ci_trust` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1430) |
| `precompute` | `precompute.control_evidence` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1430) |
| `precompute` | `precompute.dependency_advisories` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1430) |
| `precompute` | `precompute.document_context` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1430) |
| `precompute` | `precompute.history_context` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1430) |
| `precompute` | `precompute.reference_intelligence` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1430) |
| `precompute` | `precompute.scanner_correlation` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1430) |
| `precompute` | `precompute.symbol_links` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1430) |
| `precompute` | `precompute.threat_boundaries` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1430) |
| `publish` | `publish.inventory_index` | 1 | `lifecycle` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1779) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_model_connectivity` | `model_connectivity` | `appsec-review/model-preflight/1` | current_out | required | reject |
| `job_image_pin_verification` | `image_pin_verification` | `appsec-review/image-pin-verification/1` | current_out | required | reject |
| `job_target_acquisition` | `target_acquisition` | `appsec-review/target-acquisition-job/2` | current_out | required | reject |
| `job_target_acquisition` | `target_acquisition_plan` | `appsec-review/target-acquisition-job/2` | current_out | required | reject |
| `job_target_acquisition` | `target_acquisition_result` | `appsec-review/target-acquisition-job/2` | current_out | required | reject |
| `job_target_acquisition` | `target_acquisition_system_manifest` | `appsec-review/target-system-acquisition/1` | current_out | optional | gap |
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
| `job_build_environment_analysis` | `build_environment` | `appsec-review/build-environment-analysis/1` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_documents` | `appsec-review/ci-configuration-analysis-handoff/1` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_source_history_analysis` | `history_signals` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | current_out | required | reject |
| `job_source_history_analysis` | `raw_git_history` | `application/octet-stream` | current_out | optional | gap |
| `job_source_history_analysis` | `history_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_change_context_analysis` | `change_context` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_change_context_analysis` | `change_context_documents` | `appsec-review/change-context-analysis/1` | current_out | required | reject |
| `job_change_context_analysis` | `operator_exports` | `application/json` | current_out | optional | gap |
| `job_change_context_analysis` | `change_context_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_project_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_project_build` | `project_build_dispatch` | `appsec-review/project-build-dispatch/3` | current_out | required | reject |
| `job_project_build` | `probe_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_project_build` | `image_build_streams` | `text/plain` | current_out | optional | gap |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_sanitizer_build` | `sanitizer_build_summary` | `appsec-review/sanitizer-build-handoff/1` | current_out | required | reject |
| `job_sanitizer_build` | `sanitizer_build_index` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_sanitizer_build` | `sanitizer_build_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_cfg` | `appsec-review/tree-sitter-cfg/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_scope_results` | `appsec-review/tree-sitter-ast/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_acceptance` | `appsec-review/tree-sitter-ast/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_dependency_intelligence` | `native_discovery` | `appsec-review/native-discovery/1` | current_out | optional | gap |
| `job_dependency_intelligence` | `native_component_curation` | `appsec-review/native-component-curation/1` | current_out | optional | gap |
| `job_dependency_intelligence` | `native_metadata_investigation` | `appsec-review/native-metadata-investigation/1` | current_out | optional | gap |
| `job_dependency_intelligence` | `native_inference_metrics` | `appsec-review/native-inference-metrics/1` | current_out | optional | gap |
| `job_dependency_intelligence` | `native_spdx` | `SPDX-2.3` | current_out | optional | gap |
| `job_dependency_intelligence` | `native_sbom_provenance` | `appsec-review/native-sbom-provenance/1` | current_out | optional | gap |
| `job_dependency_intelligence` | `native_sbom_metrics` | `appsec-review/native-sbom-metrics/1` | current_out | optional | gap |
| `job_dependency_intelligence` | `native_advisory_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_dependency_intelligence` | `native_advisory_lookup` | `appsec-review/native-advisory-lookup/1` | current_out | optional | gap |
| `job_dependency_intelligence` | `sca_reachability` | `appsec-review/sca-reachability/1` | current_out | optional | gap |
| `job_dependency_intelligence` | `dependency_context` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_dependency_intelligence` | `scorecard_responses` | `application/json` | current_out | optional | gap |
| `job_dependency_intelligence` | `dependency_intelligence_handoff` | `appsec-review/dependency-intelligence-handoff/1` | current_out | required | reject |
| `job_dependency_intelligence` | `dependency_auxiliary_io` | `appsec-review/dependency-auxiliary-io/1` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | current_out | required | reject |
| `job_debug_symbol_indexing` | `normalized_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_debug_symbol_indexing` | `symbol_coverage` | `appsec-review/debug-symbol-coverage/1` | current_out | required | reject |
| `job_debug_symbol_indexing` | `target_decision` | `appsec-review/debug-symbol-decision/2` | current_out | optional | gap |
| `job_debug_symbol_indexing` | `raw_artifact_refs` | `appsec-review/debug-symbol-inputs/1` | current_out | optional | gap |
| `job_debug_symbol_indexing` | `reader_executions` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_debug_symbol_indexing` | `debug_symbol_summary` | `appsec-review/debug-symbol-indexing/1` | current_out | required | reject |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_artifact_security_analysis` | `artifact_security_results` | `appsec-review/artifact-security-observation/1` | current_out | optional | gap |
| `job_artifact_security_analysis` | `artifact_security_acceptance` | `appsec-review/artifact-security-analysis/1` | current_out | required | reject |
| `job_artifact_security_analysis` | `artifact_scanner_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_post_build_security_assessment` | `build_security_documents` | `appsec-review/post-build-security-assessment/1` | current_out | required | reject |
| `job_binary_evidence_indexing` | `binary_functions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_binary_evidence_indexing` | `binary_pseudo_c` | `appsec-review/binary-source-backing/1` | current_out | optional | gap |
| `job_binary_evidence_indexing` | `binary_evidence_summary` | `appsec-review/binary-evidence-index/1` | current_out | required | reject |
| `job_test_coverage` | `test_coverage` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_test_coverage` | `test_coverage_handoff` | `appsec-review/test-coverage-handoff/1` | current_out | required | reject |
| `job_profile_data` | `profile_data` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_profile_data` | `profile_data_handoff` | `appsec-review/profile-data-handoff/1` | current_out | required | reject |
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
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_clang_static_analysis` | `clang_static_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_clang_static_analysis` | `clang_static_summary` | `appsec-review/clang-static-analysis-handoff/1` | current_out | required | reject |
| `job_clang_static_analysis` | `clang_static_raw` | `application/json` | current_out | optional | gap |
| `job_cbmc_analysis` | `cbmc_plan` | `appsec-review/cbmc-plan/1` | current_out | optional | gap |
| `job_cbmc_analysis` | `cbmc_results` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cbmc_analysis` | `cbmc_coverage` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cbmc_analysis` | `cbmc_summary` | `appsec-review/cbmc-summary/1` | current_out | required | reject |
| `job_cbmc_analysis` | `cbmc_raw` | `application/octet-stream` | current_out | optional | gap |
| `job_esbmc_analysis` | `esbmc_plan` | `appsec-review/esbmc-plan/1` | current_out | optional | gap |
| `job_esbmc_analysis` | `esbmc_results` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_esbmc_analysis` | `esbmc_coverage` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_esbmc_analysis` | `esbmc_summary` | `appsec-review/esbmc-summary/1` | current_out | required | reject |
| `job_esbmc_analysis` | `esbmc_raw` | `application/octet-stream` | current_out | optional | gap |
| `job_cpg_analysis` | `cpg_graph_coverage` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpg_analysis` | `cpg_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_cpg_analysis` | `cpg_summary` | `appsec-review/cpg-analysis/1` | current_out | required | reject |
| `job_cpg_analysis` | `cpg_binary` | `application/octet-stream` | current_out | optional | gap |
| `job_memory_introspection` | `memory_operations` | `appsec-review/memory-operation/1` | current_out | required | reject |
| `job_memory_introspection` | `memory_wrappers` | `appsec-review/memory-wrapper/1` | current_out | required | reject |
| `job_memory_introspection` | `memory_allocators` | `appsec-review/memory-allocator/1` | current_out | required | reject |
| `job_memory_introspection` | `memory_disagreements` | `appsec-review/memory-disagreement/1` | current_out | required | reject |
| `job_memory_introspection` | `memory_coverage` | `appsec-review/memory-coverage/1` | current_out | required | reject |
| `job_memory_introspection` | `memory_summary` | `appsec-review/memory-summary/1` | current_out | required | reject |
| `job_memory_introspection` | `memory_tool_io` | `application/octet-stream` | current_out | optional | gap |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_svf_alias_analysis` | `svf_alias_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_svf_alias_analysis` | `svf_alias_summary` | `appsec-review/svf-alias-analysis-handoff/1` | current_out | required | reject |
| `job_svf_alias_analysis` | `svf_alias_raw` | `application/json` | current_out | optional | gap |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | current_out | required | reject |
| `job_evidence_collection` | `corroborated_sast_evidence` | `appsec-review/corroborated-sast-evidence/1` | current_out | optional | gap |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_database` | `appsec-review/codeql-database-dir/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_predecessor_import` | `appsec-review/codeql-predecessor-import/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_graph_export` | `appsec-review/codeql-graph-export/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_cache_initialization` | `appsec-review/codeql-cache-initialization/1` | current_out | optional | gap |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | current_out | required | reject |
| `job_code_graph_index` | `code_graph_stages` | `appsec-review/code-graph-stage/1` | current_out | optional | gap |
| `job_code_graph_index` | `code_graph_checkpoints` | `appsec-review/code-graph-checkpoint/1` | current_out | optional | gap |
| `job_code_graph_index` | `code_graph_summary` | `appsec-review/code-graph-index/1` | current_out | required | reject |
| `job_code_graph_index` | `code_graph_scorecard` | `appsec-review/graph-quality-scorecard/1` | current_out | optional | gap |
| `job_code_graph_index` | `alternate_cpg_index` | `appsec-review/alternate-cpg/1` | current_out | optional | gap |
| `job_code_graph_index` | `alternate_cpg` | `appsec-review/alternate-cpg/1` | current_out | optional | gap |
| `job_review_prioritization` | `priority_items` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_review_prioritization` | `prioritization_documents` | `appsec-review/review-prioritization/1` | current_out | required | reject |
| `job_review_prioritization` | `prioritization_signals` | `appsec-review/review-prioritization-signals/1` | current_out | optional | gap |
| `job_security_tagging` | `tag_assignments` | `appsec-review/tag-assignment/1` | current_out | required | reject |
| `job_security_tagging` | `tagging_documents` | `appsec-review/security-tagging-handoff/1` | current_out | required | reject |
| `job_owasp_control_assessment` | `owasp_model_receipts` | `appsec-review/owasp-model-receipt/1` | current_out | optional | gap |
| `job_owasp_control_assessment` | `owasp_workbench` | `appsec-review/owasp-index-shard/1` | current_out | required | reject |
| `job_owasp_control_assessment` | `owasp_documents` | `appsec-review/owasp-workbench-result/1` | current_out | required | reject |
| `job_owasp_control_assessment` | `owasp_control_gaps` | `appsec-review/owasp-control-gap/1` | current_out | optional | gap |
| `job_owasp_control_assessment` | `owasp_check_coverage` | `appsec-review/check-coverage/3` | current_out | optional | gap |
| `job_threat_model_generation` | `generated_dfd` | `appsec-review/generated-dfd/1` | current_out | required | reject |
| `job_threat_model_generation` | `generated_threat_model` | `appsec-review/generated-threat-model/2` | current_out | required | reject |
| `job_threat_model_generation` | `generated_model_evidence` | `appsec-review/generated-model-evidence/1` | current_out | required | reject |
| `job_threat_model_generation` | `generated_model_views` | `text/markdown` | current_out | optional | gap |
| `job_threat_model_generation` | `generated_tm7` | `application/xml+tm7` | current_out | optional | gap |
| `job_threat_model_generation` | `generated_otm` | `otm/0.2.0` | current_out | optional | gap |
| `job_threat_model_generation` | `generated_sarif` | `application/sarif+json;version=2.1.0` | current_out | optional | gap |
| `job_threat_model_generation` | `threat_model_documents` | `appsec-review/threat-model-generation/1` | current_out | required | reject |
| `job_threat_model_generation` | `threat_model_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_library_reachability` | `library_reachability_summary` | `appsec-review/library-reachability/1` | current_out | optional | gap |
| `job_library_reachability` | `library_vulnerabilities` | `appsec-review/library-vulnerability/1` | current_out | optional | gap |
| `job_library_reachability` | `library_traces` | `appsec-review/library-trace/1` | current_out | optional | gap |
| `job_library_reachability` | `library_reachability_observations` | `appsec-review/retrieval-index/2` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `accepted_input_summary` | `load` | `appsec-review/review-data-indexing-inputs/2` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `coverage_matrices` | `matrix` | `appsec-review/coverage-matrices/2` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `cross_domain_links` | `links` | `appsec-review/retrieval-index/2` | indexed | `links` | `find`, `trace` |
| `dataset_audit_report` | `audit` | `appsec-review/dataset-inventory/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `dataset_inventory` | `publish` | `appsec-review/retrieval-index/2` | indexed | `inventory` | `query_dataset_inventory` |
| `derived_checkpoints` | `precompute` | `appsec-review/derived-shard/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `fts_image_validation` | `fts` | `appsec-review/sqlite-fts-validation/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `index_manifest` | `index` | `appsec-review/retrieval-manifest/2` | artifact_only | Not indexed | `query_dataset_inventory` |
| `precomputed_products` | `precompute` | `appsec-review/retrieval-index/2` | indexed | `precomputed` | `query_observations`, `query_precomputed` |
| `validation_snapshot` | `publish` | `appsec-review/validation-snapshot/2` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_review_data_indexing/test_review_data_indexing_jobrunner.py` |
| live | None declared |
| unit | `tests/unit/test_t172_indexing_and_retrieval.py::test_t172_retrieval_core_all_ten_query_methods_over_immutable_shards`<br>`tests/unit/job_review_data_indexing/test_sanitizer_readiness.py`<br>`tests/unit/job_review_data_indexing/test_audit_semantics.py`<br>`tests/unit/job_review_data_indexing/test_codeql_scope_binding.py`<br>`tests/unit/job_review_data_indexing/test_contract.py`<br>`tests/unit/job_review_data_indexing/test_handlers.py`<br>`tests/test_review_data_indexing.py`<br>`tests/test_inventory_resume.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_library_reachability`, `job_sanitizer_build`, `job_cbmc_analysis`, `job_esbmc_analysis`, `job_memory_introspection`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_review_data_indexing"]
  producer0["job_model_connectivity"]
  input0["model_connectivity"]
  input_schema0["appsec-review/model-preflight/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_image_pin_verification"]
  input1["image_pin_verification"]
  input_schema1["appsec-review/image-pin-verification/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_target_acquisition"]
  input2["target_acquisition"]
  input_schema2["appsec-review/target-acquisition-job/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_target_acquisition"]
  input3["target_acquisition_plan"]
  input_schema3["appsec-review/target-acquisition-job/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_target_acquisition"]
  input4["target_acquisition_result"]
  input_schema4["appsec-review/target-acquisition-job/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_target_acquisition"]
  input5["target_acquisition_system_manifest"]
  input_schema5["appsec-review/target-system-acquisition/1"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_review_intake"]
  input6["model_preflight"]
  input_schema6["appsec-review/model-preflight/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_review_intake"]
  input7["binary_evidence"]
  input_schema7["appsec-review/binary-evidence-intake/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_review_intake"]
  input8["review_intake"]
  input_schema8["appsec-review/review-intake/1"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_target_catalog"]
  input9["target_artifact_inputs"]
  input_schema9["appsec-review/target-artifact-intake/1"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_target_catalog"]
  input10["source_files"]
  input_schema10["appsec-review/retrieval-index/2"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_target_catalog"]
  input11["declaration_symbols"]
  input_schema11["appsec-review/retrieval-index/2"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_target_catalog"]
  input12["components"]
  input_schema12["appsec-review/retrieval-index/2"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_target_catalog"]
  input13["target_documents"]
  input_schema13["appsec-review/retrieval-index/2"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_target_catalog"]
  input14["build_units"]
  input_schema14["appsec-review/retrieval-index/2"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_target_catalog"]
  input15["catalog_documents"]
  input_schema15["appsec-review/target-catalog/1"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_target_analysis_plan"]
  input16["planning_feedback_cache"]
  input_schema16["appsec-review/target-analysis-proposal/3"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_target_analysis_plan"]
  input17["analysis_plan"]
  input_schema17["appsec-review/retrieval-index/2"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_target_analysis_plan"]
  input18["analysis_plan_documents"]
  input_schema18["appsec-review/target-analysis-plan/1"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_build_environment_analysis"]
  input19["build_environment"]
  input_schema19["appsec-review/build-environment-analysis/1"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_ci_configuration_analysis"]
  input20["ci_observations"]
  input_schema20["appsec-review/retrieval-index/2"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_ci_configuration_analysis"]
  input21["ci_findings"]
  input_schema21["appsec-review/retrieval-index/2"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_ci_configuration_analysis"]
  input22["ci_documents"]
  input_schema22["appsec-review/ci-configuration-analysis-handoff/1"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_ci_configuration_analysis"]
  input23["ci_tool_io"]
  input_schema23["appsec-review/container-execution/1"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_source_history_analysis"]
  input24["history_signals"]
  input_schema24["appsec-review/retrieval-index/2"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_source_history_analysis"]
  input25["history_documents"]
  input_schema25["appsec-review/source-history-analysis/2"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_source_history_analysis"]
  input26["raw_git_history"]
  input_schema26["application/octet-stream"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_source_history_analysis"]
  input27["history_tool_io"]
  input_schema27["appsec-review/container-execution/1"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  producer28["job_change_context_analysis"]
  input28["change_context"]
  input_schema28["appsec-review/retrieval-index/2"]
  producer28 --> input28 --> job
  input28 -. schema .-> input_schema28
  producer29["job_change_context_analysis"]
  input29["change_context_documents"]
  input_schema29["appsec-review/change-context-analysis/1"]
  producer29 --> input29 --> job
  input29 -. schema .-> input_schema29
  producer30["job_change_context_analysis"]
  input30["operator_exports"]
  input_schema30["application/json"]
  producer30 --> input30 --> job
  input30 -. schema .-> input_schema30
  producer31["job_change_context_analysis"]
  input31["change_context_tool_io"]
  input_schema31["appsec-review/container-execution/1"]
  producer31 --> input31 --> job
  input31 -. schema .-> input_schema31
  producer32["job_project_build"]
  input32["topology_refinement_inputs"]
  input_schema32["appsec-review/build-topology-refinement/1"]
  producer32 --> input32 --> job
  input32 -. schema .-> input_schema32
  producer33["job_project_build"]
  input33["project_build_dispatch"]
  input_schema33["appsec-review/project-build-dispatch/3"]
  producer33 --> input33 --> job
  input33 -. schema .-> input_schema33
  producer34["job_project_build"]
  input34["probe_workspaces"]
  input_schema34["application/octet-stream"]
  producer34 --> input34 --> job
  input34 -. schema .-> input_schema34
  producer35["job_project_build"]
  input35["image_build_streams"]
  input_schema35["text/plain"]
  producer35 --> input35 --> job
  input35 -. schema .-> input_schema35
  producer36["job_language_build"]
  input36["topology_refinement_inputs"]
  input_schema36["appsec-review/build-topology-refinement/1"]
  producer36 --> input36 --> job
  input36 -. schema .-> input_schema36
  producer37["job_language_build"]
  input37["build_actions"]
  input_schema37["appsec-review/retrieval-index/2"]
  producer37 --> input37 --> job
  input37 -. schema .-> input_schema37
  producer38["job_language_build"]
  input38["jvm_build_actions"]
  input_schema38["appsec-review/retrieval-index/2"]
  producer38 --> input38 --> job
  input38 -. schema .-> input_schema38
  producer39["job_language_build"]
  input39["language_build_receipts"]
  input_schema39["appsec-review/language-build-handoff/2"]
  producer39 --> input39 --> job
  input39 -. schema .-> input_schema39
  producer40["job_language_build"]
  input40["build_workspaces"]
  input_schema40["application/octet-stream"]
  producer40 --> input40 --> job
  input40 -. schema .-> input_schema40
  producer41["job_sanitizer_build"]
  input41["sanitizer_build_summary"]
  input_schema41["appsec-review/sanitizer-build-handoff/1"]
  producer41 --> input41 --> job
  input41 -. schema .-> input_schema41
  producer42["job_sanitizer_build"]
  input42["sanitizer_build_index"]
  input_schema42["appsec-review/retrieval-index/2"]
  producer42 --> input42 --> job
  input42 -. schema .-> input_schema42
  producer43["job_sanitizer_build"]
  input43["sanitizer_build_workspaces"]
  input_schema43["application/octet-stream"]
  producer43 --> input43 --> job
  input43 -. schema .-> input_schema43
  producer44["job_tree_sitter_ast"]
  input44["tree_sitter_ast"]
  input_schema44["appsec-review/tree-sitter-normalizer/1"]
  producer44 --> input44 --> job
  input44 -. schema .-> input_schema44
  producer45["job_tree_sitter_ast"]
  input45["tree_sitter_coverage"]
  input_schema45["appsec-review/tree-sitter-ast/1"]
  producer45 --> input45 --> job
  input45 -. schema .-> input_schema45
  producer46["job_tree_sitter_ast"]
  input46["tree_sitter_node_shards"]
  input_schema46["appsec-review/tree-sitter-normalizer/1"]
  producer46 --> input46 --> job
  input46 -. schema .-> input_schema46
  producer47["job_tree_sitter_ast"]
  input47["tree_sitter_cfg"]
  input_schema47["appsec-review/tree-sitter-cfg/1"]
  producer47 --> input47 --> job
  input47 -. schema .-> input_schema47
  producer48["job_tree_sitter_ast"]
  input48["tree_sitter_scope_results"]
  input_schema48["appsec-review/tree-sitter-ast/1"]
  producer48 --> input48 --> job
  input48 -. schema .-> input_schema48
  producer49["job_tree_sitter_ast"]
  input49["tree_sitter_acceptance"]
  input_schema49["appsec-review/tree-sitter-ast/1"]
  producer49 --> input49 --> job
  input49 -. schema .-> input_schema49
  producer50["job_tree_sitter_ast"]
  input50["generated_source_backing"]
  input_schema50["appsec-review/generated-source-backing/1"]
  producer50 --> input50 --> job
  input50 -. schema .-> input_schema50
  producer51["job_tree_sitter_ast"]
  input51["tree_sitter_tool_io"]
  input_schema51["appsec-review/container-execution/1"]
  producer51 --> input51 --> job
  input51 -. schema .-> input_schema51
  producer52["job_dependency_intelligence"]
  input52["native_discovery"]
  input_schema52["appsec-review/native-discovery/1"]
  producer52 --> input52 --> job
  input52 -. schema .-> input_schema52
  producer53["job_dependency_intelligence"]
  input53["native_component_curation"]
  input_schema53["appsec-review/native-component-curation/1"]
  producer53 --> input53 --> job
  input53 -. schema .-> input_schema53
  producer54["job_dependency_intelligence"]
  input54["native_metadata_investigation"]
  input_schema54["appsec-review/native-metadata-investigation/1"]
  producer54 --> input54 --> job
  input54 -. schema .-> input_schema54
  producer55["job_dependency_intelligence"]
  input55["native_inference_metrics"]
  input_schema55["appsec-review/native-inference-metrics/1"]
  producer55 --> input55 --> job
  input55 -. schema .-> input_schema55
  producer56["job_dependency_intelligence"]
  input56["native_spdx"]
  input_schema56["SPDX-2.3"]
  producer56 --> input56 --> job
  input56 -. schema .-> input_schema56
  producer57["job_dependency_intelligence"]
  input57["native_sbom_provenance"]
  input_schema57["appsec-review/native-sbom-provenance/1"]
  producer57 --> input57 --> job
  input57 -. schema .-> input_schema57
  producer58["job_dependency_intelligence"]
  input58["native_sbom_metrics"]
  input_schema58["appsec-review/native-sbom-metrics/1"]
  producer58 --> input58 --> job
  input58 -. schema .-> input_schema58
  producer59["job_dependency_intelligence"]
  input59["native_advisory_observations"]
  input_schema59["appsec-review/retrieval-index/2"]
  producer59 --> input59 --> job
  input59 -. schema .-> input_schema59
  producer60["job_dependency_intelligence"]
  input60["native_advisory_lookup"]
  input_schema60["appsec-review/native-advisory-lookup/1"]
  producer60 --> input60 --> job
  input60 -. schema .-> input_schema60
  producer61["job_dependency_intelligence"]
  input61["sca_reachability"]
  input_schema61["appsec-review/sca-reachability/1"]
  producer61 --> input61 --> job
  input61 -. schema .-> input_schema61
  producer62["job_dependency_intelligence"]
  input62["dependency_context"]
  input_schema62["appsec-review/retrieval-index/2"]
  producer62 --> input62 --> job
  input62 -. schema .-> input_schema62
  producer63["job_dependency_intelligence"]
  input63["scorecard_responses"]
  input_schema63["application/json"]
  producer63 --> input63 --> job
  input63 -. schema .-> input_schema63
  producer64["job_dependency_intelligence"]
  input64["dependency_intelligence_handoff"]
  input_schema64["appsec-review/dependency-intelligence-handoff/1"]
  producer64 --> input64 --> job
  input64 -. schema .-> input_schema64
  producer65["job_dependency_intelligence"]
  input65["dependency_auxiliary_io"]
  input_schema65["appsec-review/dependency-auxiliary-io/1"]
  producer65 --> input65 --> job
  input65 -. schema .-> input_schema65
  producer66["job_artifact_indexing"]
  input66["artifact_catalog"]
  input_schema66["appsec-review/retrieval-index/2"]
  producer66 --> input66 --> job
  input66 -. schema .-> input_schema66
  producer67["job_artifact_indexing"]
  input67["archive_members"]
  input_schema67["appsec-review/retrieval-index/2"]
  producer67 --> input67 --> job
  input67 -. schema .-> input_schema67
  producer68["job_artifact_indexing"]
  input68["artifact_relationships"]
  input_schema68["appsec-review/retrieval-index/2"]
  producer68 --> input68 --> job
  input68 -. schema .-> input_schema68
  producer69["job_artifact_indexing"]
  input69["artifact_index_summary"]
  input_schema69["appsec-review/artifact-indexing/1"]
  producer69 --> input69 --> job
  input69 -. schema .-> input_schema69
  producer70["job_debug_symbol_indexing"]
  input70["normalized_symbols"]
  input_schema70["appsec-review/retrieval-index/2"]
  producer70 --> input70 --> job
  input70 -. schema .-> input_schema70
  producer71["job_debug_symbol_indexing"]
  input71["symbol_coverage"]
  input_schema71["appsec-review/debug-symbol-coverage/1"]
  producer71 --> input71 --> job
  input71 -. schema .-> input_schema71
  producer72["job_debug_symbol_indexing"]
  input72["target_decision"]
  input_schema72["appsec-review/debug-symbol-decision/2"]
  producer72 --> input72 --> job
  input72 -. schema .-> input_schema72
  producer73["job_debug_symbol_indexing"]
  input73["raw_artifact_refs"]
  input_schema73["appsec-review/debug-symbol-inputs/1"]
  producer73 --> input73 --> job
  input73 -. schema .-> input_schema73
  producer74["job_debug_symbol_indexing"]
  input74["reader_executions"]
  input_schema74["appsec-review/container-execution/1"]
  producer74 --> input74 --> job
  input74 -. schema .-> input_schema74
  producer75["job_debug_symbol_indexing"]
  input75["debug_symbol_summary"]
  input_schema75["appsec-review/debug-symbol-indexing/1"]
  producer75 --> input75 --> job
  input75 -. schema .-> input_schema75
  producer76["job_artifact_security_analysis"]
  input76["artifact_security_observations"]
  input_schema76["appsec-review/retrieval-index/2"]
  producer76 --> input76 --> job
  input76 -. schema .-> input_schema76
  producer77["job_artifact_security_analysis"]
  input77["artifact_security_results"]
  input_schema77["appsec-review/artifact-security-observation/1"]
  producer77 --> input77 --> job
  input77 -. schema .-> input_schema77
  producer78["job_artifact_security_analysis"]
  input78["artifact_security_acceptance"]
  input_schema78["appsec-review/artifact-security-analysis/1"]
  producer78 --> input78 --> job
  input78 -. schema .-> input_schema78
  producer79["job_artifact_security_analysis"]
  input79["artifact_scanner_io"]
  input_schema79["appsec-review/container-execution/1"]
  producer79 --> input79 --> job
  input79 -. schema .-> input_schema79
  producer80["job_post_build_security_assessment"]
  input80["build_security"]
  input_schema80["appsec-review/retrieval-index/2"]
  producer80 --> input80 --> job
  input80 -. schema .-> input_schema80
  producer81["job_post_build_security_assessment"]
  input81["build_security_documents"]
  input_schema81["appsec-review/post-build-security-assessment/1"]
  producer81 --> input81 --> job
  input81 -. schema .-> input_schema81
  producer82["job_binary_evidence_indexing"]
  input82["binary_functions"]
  input_schema82["appsec-review/retrieval-index/2"]
  producer82 --> input82 --> job
  input82 -. schema .-> input_schema82
  producer83["job_binary_evidence_indexing"]
  input83["binary_pseudo_c"]
  input_schema83["appsec-review/binary-source-backing/1"]
  producer83 --> input83 --> job
  input83 -. schema .-> input_schema83
  producer84["job_binary_evidence_indexing"]
  input84["binary_evidence_summary"]
  input_schema84["appsec-review/binary-evidence-index/1"]
  producer84 --> input84 --> job
  input84 -. schema .-> input_schema84
  producer85["job_test_coverage"]
  input85["test_coverage"]
  input_schema85["appsec-review/retrieval-index/2"]
  producer85 --> input85 --> job
  input85 -. schema .-> input_schema85
  producer86["job_test_coverage"]
  input86["test_coverage_handoff"]
  input_schema86["appsec-review/test-coverage-handoff/1"]
  producer86 --> input86 --> job
  input86 -. schema .-> input_schema86
  producer87["job_profile_data"]
  input87["profile_data"]
  input_schema87["appsec-review/retrieval-index/2"]
  producer87 --> input87 --> job
  input87 -. schema .-> input_schema87
  producer88["job_profile_data"]
  input88["profile_data_handoff"]
  input_schema88["appsec-review/profile-data-handoff/1"]
  producer88 --> input88 --> job
  input88 -. schema .-> input_schema88
  producer89["job_cpp_compiled_analysis"]
  input89["cpp_build_graph"]
  input_schema89["appsec-review/retrieval-index/2"]
  producer89 --> input89 --> job
  input89 -. schema .-> input_schema89
  producer90["job_cpp_compiled_analysis"]
  input90["clang_ast"]
  input_schema90["appsec-review/retrieval-index/2"]
  producer90 --> input90 --> job
  input90 -. schema .-> input_schema90
  producer91["job_cpp_compiled_analysis"]
  input91["llvm_ir"]
  input_schema91["appsec-review/retrieval-index/2"]
  producer91 --> input91 --> job
  input91 -. schema .-> input_schema91
  producer92["job_cpp_compiled_analysis"]
  input92["infer_observations"]
  input_schema92["appsec-review/retrieval-index/2"]
  producer92 --> input92 --> job
  input92 -. schema .-> input_schema92
  producer93["job_cpp_compiled_analysis"]
  input93["binary_symbols"]
  input_schema93["appsec-review/retrieval-index/2"]
  producer93 --> input93 --> job
  input93 -. schema .-> input_schema93
  producer94["job_cpp_compiled_analysis"]
  input94["cpp_blocked_branches"]
  input_schema94["appsec-review/retrieval-index/2"]
  producer94 --> input94 --> job
  input94 -. schema .-> input_schema94
  producer95["job_cpp_compiled_analysis"]
  input95["cpp_plan_and_summary"]
  input_schema95["appsec-review/cpp-compiled-analysis/2"]
  producer95 --> input95 --> job
  input95 -. schema .-> input_schema95
  producer96["job_cpp_compiled_analysis"]
  input96["cpp_case_material"]
  input_schema96["application/octet-stream"]
  producer96 --> input96 --> job
  input96 -. schema .-> input_schema96
  producer97["job_cpp_symbol_index"]
  input97["clangd_symbols"]
  input_schema97["appsec-review/retrieval-index/2"]
  producer97 --> input97 --> job
  input97 -. schema .-> input_schema97
  producer98["job_cpp_symbol_index"]
  input98["clangd_coverage"]
  input_schema98["appsec-review/cpp-index-coverage/1"]
  producer98 --> input98 --> job
  input98 -. schema .-> input_schema98
  producer99["job_cpp_symbol_index"]
  input99["clangd_summary"]
  input_schema99["appsec-review/cpp-symbol-index/1"]
  producer99 --> input99 --> job
  input99 -. schema .-> input_schema99
  producer100["job_cpp_symbol_index"]
  input100["clangd_tool_io"]
  input_schema100["appsec-review/container-execution/1"]
  producer100 --> input100 --> job
  input100 -. schema .-> input_schema100
  producer101["job_clang_static_analysis"]
  input101["clang_static_observations"]
  input_schema101["appsec-review/retrieval-index/2"]
  producer101 --> input101 --> job
  input101 -. schema .-> input_schema101
  producer102["job_clang_static_analysis"]
  input102["clang_static_scope_coverage"]
  input_schema102["appsec-review/cpp-index-coverage/1"]
  producer102 --> input102 --> job
  input102 -. schema .-> input_schema102
  producer103["job_clang_static_analysis"]
  input103["clang_static_summary"]
  input_schema103["appsec-review/clang-static-analysis-handoff/1"]
  producer103 --> input103 --> job
  input103 -. schema .-> input_schema103
  producer104["job_clang_static_analysis"]
  input104["clang_static_raw"]
  input_schema104["application/json"]
  producer104 --> input104 --> job
  input104 -. schema .-> input_schema104
  producer105["job_cbmc_analysis"]
  input105["cbmc_plan"]
  input_schema105["appsec-review/cbmc-plan/1"]
  producer105 --> input105 --> job
  input105 -. schema .-> input_schema105
  producer106["job_cbmc_analysis"]
  input106["cbmc_results"]
  input_schema106["appsec-review/retrieval-index/2"]
  producer106 --> input106 --> job
  input106 -. schema .-> input_schema106
  producer107["job_cbmc_analysis"]
  input107["cbmc_coverage"]
  input_schema107["appsec-review/retrieval-index/2"]
  producer107 --> input107 --> job
  input107 -. schema .-> input_schema107
  producer108["job_cbmc_analysis"]
  input108["cbmc_summary"]
  input_schema108["appsec-review/cbmc-summary/1"]
  producer108 --> input108 --> job
  input108 -. schema .-> input_schema108
  producer109["job_cbmc_analysis"]
  input109["cbmc_raw"]
  input_schema109["application/octet-stream"]
  producer109 --> input109 --> job
  input109 -. schema .-> input_schema109
  producer110["job_esbmc_analysis"]
  input110["esbmc_plan"]
  input_schema110["appsec-review/esbmc-plan/1"]
  producer110 --> input110 --> job
  input110 -. schema .-> input_schema110
  producer111["job_esbmc_analysis"]
  input111["esbmc_results"]
  input_schema111["appsec-review/retrieval-index/2"]
  producer111 --> input111 --> job
  input111 -. schema .-> input_schema111
  producer112["job_esbmc_analysis"]
  input112["esbmc_coverage"]
  input_schema112["appsec-review/retrieval-index/2"]
  producer112 --> input112 --> job
  input112 -. schema .-> input_schema112
  producer113["job_esbmc_analysis"]
  input113["esbmc_summary"]
  input_schema113["appsec-review/esbmc-summary/1"]
  producer113 --> input113 --> job
  input113 -. schema .-> input_schema113
  producer114["job_esbmc_analysis"]
  input114["esbmc_raw"]
  input_schema114["application/octet-stream"]
  producer114 --> input114 --> job
  input114 -. schema .-> input_schema114
  producer115["job_cpg_analysis"]
  input115["cpg_graph_coverage"]
  input_schema115["appsec-review/retrieval-index/2"]
  producer115 --> input115 --> job
  input115 -. schema .-> input_schema115
  producer116["job_cpg_analysis"]
  input116["cpg_scope_coverage"]
  input_schema116["appsec-review/cpp-index-coverage/1"]
  producer116 --> input116 --> job
  input116 -. schema .-> input_schema116
  producer117["job_cpg_analysis"]
  input117["cpg_summary"]
  input_schema117["appsec-review/cpg-analysis/1"]
  producer117 --> input117 --> job
  input117 -. schema .-> input_schema117
  producer118["job_cpg_analysis"]
  input118["cpg_binary"]
  input_schema118["application/octet-stream"]
  producer118 --> input118 --> job
  input118 -. schema .-> input_schema118
  producer119["job_memory_introspection"]
  input119["memory_operations"]
  input_schema119["appsec-review/memory-operation/1"]
  producer119 --> input119 --> job
  input119 -. schema .-> input_schema119
  producer120["job_memory_introspection"]
  input120["memory_wrappers"]
  input_schema120["appsec-review/memory-wrapper/1"]
  producer120 --> input120 --> job
  input120 -. schema .-> input_schema120
  producer121["job_memory_introspection"]
  input121["memory_allocators"]
  input_schema121["appsec-review/memory-allocator/1"]
  producer121 --> input121 --> job
  input121 -. schema .-> input_schema121
  producer122["job_memory_introspection"]
  input122["memory_disagreements"]
  input_schema122["appsec-review/memory-disagreement/1"]
  producer122 --> input122 --> job
  input122 -. schema .-> input_schema122
  producer123["job_memory_introspection"]
  input123["memory_coverage"]
  input_schema123["appsec-review/memory-coverage/1"]
  producer123 --> input123 --> job
  input123 -. schema .-> input_schema123
  producer124["job_memory_introspection"]
  input124["memory_summary"]
  input_schema124["appsec-review/memory-summary/1"]
  producer124 --> input124 --> job
  input124 -. schema .-> input_schema124
  producer125["job_memory_introspection"]
  input125["memory_tool_io"]
  input_schema125["application/octet-stream"]
  producer125 --> input125 --> job
  input125 -. schema .-> input_schema125
  producer126["job_svf_alias_analysis"]
  input126["svf_alias_sets"]
  input_schema126["appsec-review/retrieval-index/2"]
  producer126 --> input126 --> job
  input126 -. schema .-> input_schema126
  producer127["job_svf_alias_analysis"]
  input127["svf_alias_scope_coverage"]
  input_schema127["appsec-review/cpp-index-coverage/1"]
  producer127 --> input127 --> job
  input127 -. schema .-> input_schema127
  producer128["job_svf_alias_analysis"]
  input128["svf_alias_summary"]
  input_schema128["appsec-review/svf-alias-analysis-handoff/1"]
  producer128 --> input128 --> job
  input128 -. schema .-> input_schema128
  producer129["job_svf_alias_analysis"]
  input129["svf_alias_raw"]
  input_schema129["application/json"]
  producer129 --> input129 --> job
  input129 -. schema .-> input_schema129
  producer130["job_evidence_collection"]
  input130["static_tool_observations"]
  input_schema130["appsec-review/retrieval-index/2"]
  producer130 --> input130 --> job
  input130 -. schema .-> input_schema130
  producer131["job_evidence_collection"]
  input131["static_tool_evidence"]
  input_schema131["appsec-review/static-tool-evidence/2"]
  producer131 --> input131 --> job
  input131 -. schema .-> input_schema131
  producer132["job_evidence_collection"]
  input132["corroborated_sast_evidence"]
  input_schema132["appsec-review/corroborated-sast-evidence/1"]
  producer132 --> input132 --> job
  input132 -. schema .-> input_schema132
  producer133["job_evidence_collection"]
  input133["static_tool_io"]
  input_schema133["appsec-review/container-execution/1"]
  producer133 --> input133 --> job
  input133 -. schema .-> input_schema133
  producer134["job_codeql_analysis"]
  input134["codeql_database"]
  input_schema134["appsec-review/codeql-database-dir/1"]
  producer134 --> input134 --> job
  input134 -. schema .-> input_schema134
  producer135["job_codeql_analysis"]
  input135["codeql_predecessor_import"]
  input_schema135["appsec-review/codeql-predecessor-import/1"]
  producer135 --> input135 --> job
  input135 -. schema .-> input_schema135
  producer136["job_codeql_analysis"]
  input136["codeql_graph_export"]
  input_schema136["appsec-review/codeql-graph-export/1"]
  producer136 --> input136 --> job
  input136 -. schema .-> input_schema136
  producer137["job_codeql_analysis"]
  input137["codeql_observations"]
  input_schema137["appsec-review/codeql-sarif-normalizer/4"]
  producer137 --> input137 --> job
  input137 -. schema .-> input_schema137
  producer138["job_codeql_analysis"]
  input138["codeql_plan_and_summary"]
  input_schema138["appsec-review/codeql-analysis-handoff/1"]
  producer138 --> input138 --> job
  input138 -. schema .-> input_schema138
  producer139["job_codeql_analysis"]
  input139["codeql_cache_initialization"]
  input_schema139["appsec-review/codeql-cache-initialization/1"]
  producer139 --> input139 --> job
  input139 -. schema .-> input_schema139
  producer140["job_code_graph_index"]
  input140["code_graph_facts"]
  input_schema140["appsec-review/graph-fact/1"]
  producer140 --> input140 --> job
  input140 -. schema .-> input_schema140
  producer141["job_code_graph_index"]
  input141["code_graph_stages"]
  input_schema141["appsec-review/code-graph-stage/1"]
  producer141 --> input141 --> job
  input141 -. schema .-> input_schema141
  producer142["job_code_graph_index"]
  input142["code_graph_checkpoints"]
  input_schema142["appsec-review/code-graph-checkpoint/1"]
  producer142 --> input142 --> job
  input142 -. schema .-> input_schema142
  producer143["job_code_graph_index"]
  input143["code_graph_summary"]
  input_schema143["appsec-review/code-graph-index/1"]
  producer143 --> input143 --> job
  input143 -. schema .-> input_schema143
  producer144["job_code_graph_index"]
  input144["code_graph_scorecard"]
  input_schema144["appsec-review/graph-quality-scorecard/1"]
  producer144 --> input144 --> job
  input144 -. schema .-> input_schema144
  producer145["job_code_graph_index"]
  input145["alternate_cpg_index"]
  input_schema145["appsec-review/alternate-cpg/1"]
  producer145 --> input145 --> job
  input145 -. schema .-> input_schema145
  producer146["job_code_graph_index"]
  input146["alternate_cpg"]
  input_schema146["appsec-review/alternate-cpg/1"]
  producer146 --> input146 --> job
  input146 -. schema .-> input_schema146
  producer147["job_review_prioritization"]
  input147["priority_items"]
  input_schema147["appsec-review/retrieval-index/2"]
  producer147 --> input147 --> job
  input147 -. schema .-> input_schema147
  producer148["job_review_prioritization"]
  input148["prioritization_documents"]
  input_schema148["appsec-review/review-prioritization/1"]
  producer148 --> input148 --> job
  input148 -. schema .-> input_schema148
  producer149["job_review_prioritization"]
  input149["prioritization_signals"]
  input_schema149["appsec-review/review-prioritization-signals/1"]
  producer149 --> input149 --> job
  input149 -. schema .-> input_schema149
  producer150["job_security_tagging"]
  input150["tag_assignments"]
  input_schema150["appsec-review/tag-assignment/1"]
  producer150 --> input150 --> job
  input150 -. schema .-> input_schema150
  producer151["job_security_tagging"]
  input151["tagging_documents"]
  input_schema151["appsec-review/security-tagging-handoff/1"]
  producer151 --> input151 --> job
  input151 -. schema .-> input_schema151
  producer152["job_owasp_control_assessment"]
  input152["owasp_model_receipts"]
  input_schema152["appsec-review/owasp-model-receipt/1"]
  producer152 --> input152 --> job
  input152 -. schema .-> input_schema152
  producer153["job_owasp_control_assessment"]
  input153["owasp_workbench"]
  input_schema153["appsec-review/owasp-index-shard/1"]
  producer153 --> input153 --> job
  input153 -. schema .-> input_schema153
  producer154["job_owasp_control_assessment"]
  input154["owasp_documents"]
  input_schema154["appsec-review/owasp-workbench-result/1"]
  producer154 --> input154 --> job
  input154 -. schema .-> input_schema154
  producer155["job_owasp_control_assessment"]
  input155["owasp_control_gaps"]
  input_schema155["appsec-review/owasp-control-gap/1"]
  producer155 --> input155 --> job
  input155 -. schema .-> input_schema155
  producer156["job_owasp_control_assessment"]
  input156["owasp_check_coverage"]
  input_schema156["appsec-review/check-coverage/3"]
  producer156 --> input156 --> job
  input156 -. schema .-> input_schema156
  producer157["job_threat_model_generation"]
  input157["generated_dfd"]
  input_schema157["appsec-review/generated-dfd/1"]
  producer157 --> input157 --> job
  input157 -. schema .-> input_schema157
  producer158["job_threat_model_generation"]
  input158["generated_threat_model"]
  input_schema158["appsec-review/generated-threat-model/2"]
  producer158 --> input158 --> job
  input158 -. schema .-> input_schema158
  producer159["job_threat_model_generation"]
  input159["generated_model_evidence"]
  input_schema159["appsec-review/generated-model-evidence/1"]
  producer159 --> input159 --> job
  input159 -. schema .-> input_schema159
  producer160["job_threat_model_generation"]
  input160["generated_model_views"]
  input_schema160["text/markdown"]
  producer160 --> input160 --> job
  input160 -. schema .-> input_schema160
  producer161["job_threat_model_generation"]
  input161["generated_tm7"]
  input_schema161["application/xml+tm7"]
  producer161 --> input161 --> job
  input161 -. schema .-> input_schema161
  producer162["job_threat_model_generation"]
  input162["generated_otm"]
  input_schema162["otm/0.2.0"]
  producer162 --> input162 --> job
  input162 -. schema .-> input_schema162
  producer163["job_threat_model_generation"]
  input163["generated_sarif"]
  input_schema163["application/sarif+json;version=2.1.0"]
  producer163 --> input163 --> job
  input163 -. schema .-> input_schema163
  producer164["job_threat_model_generation"]
  input164["threat_model_documents"]
  input_schema164["appsec-review/threat-model-generation/1"]
  producer164 --> input164 --> job
  input164 -. schema .-> input_schema164
  producer165["job_threat_model_generation"]
  input165["threat_model_observations"]
  input_schema165["appsec-review/retrieval-index/2"]
  producer165 --> input165 --> job
  input165 -. schema .-> input_schema165
  producer166["job_library_reachability"]
  input166["library_reachability_summary"]
  input_schema166["appsec-review/library-reachability/1"]
  producer166 --> input166 --> job
  input166 -. schema .-> input_schema166
  producer167["job_library_reachability"]
  input167["library_vulnerabilities"]
  input_schema167["appsec-review/library-vulnerability/1"]
  producer167 --> input167 --> job
  input167 -. schema .-> input_schema167
  producer168["job_library_reachability"]
  input168["library_traces"]
  input_schema168["appsec-review/library-trace/1"]
  producer168 --> input168 --> job
  input168 -. schema .-> input_schema168
  producer169["job_library_reachability"]
  input169["library_reachability_observations"]
  input_schema169["appsec-review/retrieval-index/2"]
  producer169 --> input169 --> job
  input169 -. schema .-> input_schema169
  output0["accepted_input_summary"]
  output_schema0["appsec-review/review-data-indexing-inputs/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["coverage_matrices"]
  output_schema1["appsec-review/coverage-matrices/2"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["cross_domain_links"]
  output_schema2["appsec-review/retrieval-index/2"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["dataset_audit_report"]
  output_schema3["appsec-review/dataset-inventory/1"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["dataset_inventory"]
  output_schema4["appsec-review/retrieval-index/2"]
  job --> output4
  output4 -. schema .-> output_schema4
  output5["derived_checkpoints"]
  output_schema5["appsec-review/derived-shard/1"]
  job --> output5
  output5 -. schema .-> output_schema5
  output6["fts_image_validation"]
  output_schema6["appsec-review/sqlite-fts-validation/1"]
  job --> output6
  output6 -. schema .-> output_schema6
  output7["index_manifest"]
  output_schema7["appsec-review/retrieval-manifest/2"]
  job --> output7
  output7 -. schema .-> output_schema7
  output8["precomputed_products"]
  output_schema8["appsec-review/retrieval-index/2"]
  job --> output8
  output8 -. schema .-> output_schema8
  output9["validation_snapshot"]
  output_schema9["appsec-review/validation-snapshot/2"]
  job --> output9
  output9 -. schema .-> output_schema9
```

<!-- generated:end -->

## Process

See the [handler](../../src/appsec_review/jobs/job_review_data_indexing/job.py),
[inventory audit](../../src/appsec_review/indexing/inventory.py) and
[derived-shard publication](../../src/appsec_review/indexing/derive.py).

### `load`

1. In `load.accepted_inputs`, resolve declared `Job.consumes` `Artifact`s directly from completed
   producer instances under `jobs/<producer>/*/current/out/<artifact>/` (`ctx.inputs(...)`,
   `ctx.read_json_inputs(...)`, and read-only `ctx.sqlite_inputs(...)` with `mode=ro&immutable=1`),
   reconciling registered jobs, frozen configuration, dispatch classes, disabled jobs, target
   snapshot, and downstream `Artifact` declarations without relying on legacy glob-claim registries
   or mutable shared directories.
2. Merge and verify every upstream `appsec-review/retrieval-index/2` SQLite shard across multi-instance
   producers, retaining any conflicting shard identities for `audit.inventory` rather than choosing
   an arbitrary winner.
3. Write `out/accepted_input_summary/accepted-inputs.json` recording resolved `Artifact`
   declarations, unit statuses, feed pin/freshness identities, and accepted OWASP status.
4. Read `SANITIZER_BUILD_SUMMARY` (`sanitizer_build_summary`) from
   `jobs/job_sanitizer_build/*/current/out/sanitizer_build_summary/` when published, verifying
   source/run identities, payload digest, and `job_language_build` lineage. Disabled or absent
   sanitizer builds stay unavailable; no sanitizer binary is executed here.

### `links`

1. In `links.cross_domain`, select only the read-only upstream SQLite shards each explicit link
   rule declares.
2. Derive relationships up to `max_links_per_rule = 500000`, retaining exact versus ambiguous joins
   and source provenance, and write one immutable fingerprinted SQLite shard per rule into
   `out/cross_domain_links/` with its checkpoint receipt in `out/derived_checkpoints/`.
3. The symbol rule and the history rule both need Tree-sitter nodes. They share one pass over the
   syntax shards, which reads several shards at a time and keeps only the requested lines and spans.
   A rule whose link shard is reused does not build, so the other rule then reads the shards itself.

### `precompute`

1. Dispatch the configured units `precompute.build_provenance`, `precompute.artifact_inventory`,
   `precompute.dependency_advisories`, `precompute.scanner_correlation`, `precompute.ci_trust`,
   `precompute.history_context`, `precompute.control_evidence`, `precompute.reference_intelligence`,
   `precompute.symbol_links`, `precompute.document_context` and `precompute.threat_boundaries`.
2. For each product, select its declared upstream SQLite shards, `CROSS_DOMAIN_LINKS` shards, feed
   pins and optional OWASP manifest; bind the rule version and AAA-scale fact ceiling
   (`max_facts_per_product = 500000`). Preserve unavailable/partial source status.
3. Add source-matched scanner menu accounting, history metric vectors or safe build/capture facts
   only in their respective product handlers. Bind their extra inputs and bounds to reuse.
4. Write each immutable derived SQLite shard into `out/precomputed_products/` and its checkpoint
   receipt into `out/derived_checkpoints/`. Publish facts with provenance, counts and coverage; do
   not rerun raw tools or parse arbitrary unbound scanner output. `threat_boundaries` projects
   `GENERATED_DFD` / `GENERATED_THREAT_MODEL` records and cataloged target DFD/STRIDE documents
   into bounded context, retaining source/citation identities and omitted-detail counts; it is
   neither runtime exposure proof nor adjudicated findings. Build-provenance and history
   composition enforce `max_facts_per_product` after supplemental facts are merged, removing
   relations to omitted facts and retaining composition gaps.
   A generated threat model whose own publication ended degraded, or whose producer recorded gaps that
   the model doesn't list, is still projected, but with status `degraded` and those gaps first.

A `threat_boundary` fact gets its components from two sources. `component_links` names the basis of each:
`declared` when the threat model names the component, `member_files` when the component graph says that it owns
member files. `component_state` is `none`, `one` or `several`; several is recorded and never resolved by choice.
The model lists member files without a digest. Such a file links to its catalog record when the accepted
snapshot has exactly one record for the path. These links do not assign threats to a boundary; only a cited
digest does. `unlinked_source_files` and `unowned_source_files` gaps count the rest for each boundary, and
`component ownership: …` says why ownership was not usable.

A `model_check` fact is one source location that the generated model cites for an `auth_verify` or
`secret_read` flow or entry point in first-party code. It records what the check proves, where the model says
so, and the flows, entry points and boundaries that name it. It is a place to look, not evidence that the check
is right or wrong. [Package assembly](job_review_package_assembly.md) turns these facts into
`threat_model_hunt` packages. `model_check_unresolved` counts records without a usable source location.

`precompute.threat_boundaries` also indexes the **behavior cloud** from accepted tagging shards.
Use `find` in `precomputed` with `name:"behavior func:memory:release"` (or
`name:"behavior func:thread:synchronize"`) for distinct site/function/path/component counts.
The bare leaf name returns direct sites. A modeled subsystem can have no observed behavior, and
an observed site outside the model remains searchable. Inherited module rows point back to
direct observations rather than duplicating evidence.

The same routes support `data:potential-upload:*`, `data:personal-field:*`, `data:personal-flow:*`
and `data:upload-flow:*`. For example `find` with `name:"behavior data:personal-field:email"`
returns separate declared/read counts. Resolve the **bare** `data:personal-flow:email` leaf
and page `query_precomputed(query_set="threat_boundaries", subject=<observation identity>)`
for the source and output citations. Only a shared pinned path/output citation links category
transit to a DFD flow. A declaration or read is not transit, and archive/photo labels do not
assert their contents. Category IDs and their allowed selectors come from `identifiable_data`
in `data/reference/taxonomy/capability-rules.json`, pinned by `capability_rules_sha256`. Change
the [catalog once in tagging](job_security_tagging.md#edit-the-pii-and-upload-catalog);
this job does not reclassify values. Its privacy projections contain metadata and locations, not
samples, uploaded bytes or value hashes. Missing DFD, graph, selector or input coverage
remains a gap; operator and cell grants are unchanged.

If an expected term is missing, first look for the bare leaf in the accepted `tags` index.
If it exists there, inspect coverage for `precomputed/threat_boundaries`: a missing model can
explain missing membership, but not the loss of a direct observation. A reached product bound
can omit rows. If the leaf is absent upstream, inspect tagging coverage and the run's pinned
selectors instead of inferring that the target handles no such data.

### `fts`

1. In `fts.image_validation`, collect this job's `CROSS_DOMAIN_LINKS` and `PRECOMPUTED_PRODUCTS`
   SQLite shards.
2. When commissioned, require the pinned FTS image and perform bounded text-index rebuilding/
   cross-checking into `out/fts_image_validation/`. Retain the receipt and actual `verified`,
   `disabled`, `skipped`, `unavailable` or `mismatch` status. In `required` mode,
   skipped/unavailable/mismatched validation raises after retaining its receipt. Disabled validation
   is a named gap, not image verification.

### `audit`

1. In `audit.inventory`, compare sealed `jobs/<producer>/*/current/out/<artifact>/` files, SQLite
   shard owners, registered `Artifact` declarations (`ARTIFACTS_BY_JOB`), registered versus
   configured jobs and `Job.consumes` relationships. The audit reads declared artifact directories
   only; it does not walk the whole run tree. The setting `max_run_files` (1000000) limits nothing
   today, because no code reads it.
2. Write `out/dataset_audit_report/inventory.json` (`DATASET_AUDIT_REPORT`) before deciding
   acceptance. Registry/configuration mismatch, a missing required output, an unregistered shard
   producer and other audit violations raise an error and prevent flipping `current`.
3. Return only a passed audit with its warnings as coverage gaps; do not reclassify a failed
   inventory as partial success.

### `matrix`

1. In `matrix.coverage`, reconcile source languages, build units, product states and producer/
   consumer cells with resolved `Artifact` inputs, writing `out/coverage_matrices/coverage-matrices.json`
   (`COVERAGE_MATRICES`).
2. Keep availability, published `current` supply, and downstream `Job.consumes` resolution distinct;
   a topology edge alone is not proof that an optional upstream produced rows.

### `publish`

1. In `publish.inventory_index`, merge audited producer `Artifact` rows with this job's completed
   outputs to build `DATASET_INVENTORY` (`out/dataset_inventory/*.sqlite`,
   `appsec-review/retrieval-index/2`) containing inventory entities, audit facts and coverage cells.
   Add sanitized per-unit/per-sanitizer readiness from `SANITIZER_BUILD_SUMMARY`, bounded by
   `max_facts_per_product`. Preserve unknown counts as null, measured zeros, nonnative/omitted
   dispositions and named gaps. Readiness is runtime-reference build evidence, not a runtime test.
   Evaluate each sanitizer independently using explicit build/catalog completeness and known
   reference counts, retaining the aggregate required-evidence verdict and `unit_gaps` separately.
2. Fingerprint inventory/audit/matrix/FTS content (including sanitizer summary identity, projection
   version, and fact bound), write the immutable `DATASET_INVENTORY` SQLite shard, and compose
   `INDEX_MANIFEST` (`REVIEW_INDEX_MANIFEST`, `out/index_manifest/index-manifest.json`,
   `appsec-review/retrieval-manifest/2`) binding every completed upstream
   `jobs/<producer>/*/current/out/<artifact>/` SQLite shard together with `CROSS_DOMAIN_LINKS`,
   `PRECOMPUTED_PRODUCTS`, and `DATASET_INVENTORY`.
3. Verify `index-manifest.json`, stream `appsec-review/producer-gap/1` records to `gaps.jsonl`,
   seal `attempt_<NNNN>` read-only (`chmod a-w`), write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), and atomically flip
   `jobs/job_review_data_indexing/default/current -> attempt_<NNNN>`.

## Dataflow

```mermaid
flowchart LR
  producers["jobs/<producer>/*/current/out/<artifact>/ SQLite shards"] --> load["load.accepted_inputs"]
  job["job_review_data_indexing"] --> load
  load --> input["out/accepted_input_summary/"]
  input --> links["links.cross_domain"]
  links --> linkdata["out/cross_domain_links/*.sqlite"]
  linkdata --> pre["precompute"]
  threat["GENERATED_DFD + GENERATED_THREAT_MODEL + TARGET_DOCUMENTS"] --> pre
  pre --> products["out/precomputed_products/*.sqlite"]
  pre --> receipts["out/derived_checkpoints/"]
  products --> fts["fts.image_validation"]
  fts --> ftso["out/fts_image_validation/"]
  ftso --> audit["audit.inventory"]
  audit --> auditdata["out/dataset_audit_report/inventory.json"]
  auditdata --> matrix["matrix.coverage"]
  matrix --> matrices["out/coverage_matrices/coverage-matrices.json"]
  matrices --> publish["publish.inventory_index"]
  sanitizer["SANITIZER_BUILD_SUMMARY"] --> load
  input --> publish
  publish --> inventory["current/out/dataset_inventory/*.sqlite + index_manifest/index-manifest.json"]
  inventory --> readiness["query_sanitizer_readiness"]
  pre -. "partial / unavailable" .-> gaps["streaming gaps.jsonl"]
  gaps --> publish
  audit -. "audit violations" .-> reject["fail attempt (no current flip)"]
```

The `precompute` node represents the eleven exact units listed above. Retrieval reads the composed
`INDEX_MANIFEST` (`appsec-review/retrieval-manifest/2`) under
[bounded query products](../architecture/python-and-retrieval.md); input authority comes from
`Job.consumes` `Artifact` contracts in [job input contracts](../architecture/job-input-contracts.md).
FTS execution follows [host/image pins](image-pin-verification.md) and
[signing](signing.md#container-images).

## Gaps

Product, link, audit, and FTS reasons stream to
`jobs/job_review_data_indexing/default/attempt_<NNNN>/gaps.jsonl` as `appsec-review/producer-gap/1`
records; resolve them under [job interchange](../architecture/job-interchange.md) back to the named
product/link/audit/FTS receipt rather than treating strings as standalone gap codes.

| Emitted source/reason family | Scope and interpretation |
| --- | --- |
| `restored dropped shard` | Shard reconciliation recovered a completed upstream SQLite shard; inspect the upstream producer's coverage rather than treating it as a new scanner result. |
| `links/<rule>`: link bound, artifact catalog unavailable, `stale_source_hash`, `missing_source_map`, `conflicting_artifact_mapping`, unmatched build artifacts | Rule-selected relationship populations; a missing/ambiguous join is not an exact link. |
| `links/<rule>`: `uncertain_package_identity`, `unavailable_language_or_scope`, no accepted Tree-sitter shards, history shards unavailable, source-to-build mapping unavailable outside C/C++ | Limited identity/language/capture support; inspect link basis rather than inferring reachability. |
| `no <query_set> fact was derivable`, unavailable input statements, inherited index/shard coverage and `truncated` bounds | Empty or bounded products are not complete coverage. |
| Build/artifact `missing_capture`, `ambiguous_producing_action`, `missing_source_map`, no catalogued produced artifact, exec-event/per-action command bounds and unbound protected capture | Provenance gaps; exact argv/environment remain protected rather than being exposed as safe facts. |
| Dependency/reference `unresolved_dependency_identity`, `feed_unavailable` and `stale_feed` (each says how many advisory facts are affected), `identity_mismatch`, `uncertain_package_identity`, `applicability_unverified`, `no_cve_identity` | Package/advisory matches are qualified; inspect OSV version-decision reasons and feed-specific prefixes. |
| `nvd_rejected_cve`, CVE alias/pair bounds, missing CAPEC/ATT&CK normalization and discarded weakness identifiers | Pinned reference intelligence has missing or rejected dimensions, not a clean dependency conclusion. |
| Scanner coverage, unlocated observations, `conflicting_locations` and menu/fact bounds | Lead correlation does not establish a source path or vulnerability by proximity. |
| CI-to-build mapping unavailable; history signals/change-context unavailable, missing/ambiguous source binding | No inferred deployment or history evidence beyond the accepted mapping. |
| `history_unavailable:<reason>`, `history_scope_unmatched`, "priority item(s) belong to a source without history" | The first means the item's source has no history at all, for the named reason. The second means the source has history but nothing for that path or span. Neither is zero churn. |
| "the generated threat model is incomplete: job_threat_model_generation ended degraded" | The degraded model is still used, and this gap comes first on every row it feeds. |
| OWASP `assessment_unavailable`, `validator_gap` | Qualification-only, empty or nonresolving control evidence cannot become assessed target proof. |
| Symbol no-linked-syntax/ambiguous/unavailable-link reasons and unresolved overload/template/indirect-dispatch limitation | Symbol context is not a resolved call graph. |
| No accepted OpenAPI declaration/DFD boundary; document relation/fact bounds | Target-document context is incomplete and is never behavioral proof. |
| `threat_boundaries`: unavailable documents, unresolved admitted citations, unlinked or unowned member files, unusable component ownership or bounded details | Preserve generated-versus-target-document origin and missing context; boundaries are not deployed trust guarantees. |
| FTS disabled, no published shard, export skipped, capability probe unready, unavailable/invalid/unreadable report | Inspect the FTS receipt. Skipped export includes sensitive key/value text, nonlogical paths, conflicting identity and text/record/stream bounds. |
| FTS record-count/input-hash mismatch or probe term returning different identities | Image cross-check did not verify; `required` mode fails. |
| `upstream_not_run` | The inventory warning code in `DATASET_AUDIT_REPORT`; audit violations instead fail the attempt. |
| Input-source matrix discrepancies | Declared/available/consumed dimensions disagree and require investigation. |
| `<query_set>: partial` or `<query_set>: unavailable` | Summary dispositions of product coverage, not additional independent failures. |

These families come from [link rules](../../src/appsec_review/indexing/links.py),
[product constructors](../../src/appsec_review/indexing/products.py),
[build-capture facts](../../src/appsec_review/indexing/build_facts.py) and the
[FTS validator](../../src/appsec_review/indexing/fts_worker.py). Preserve the complete emitted
reason and scope in the walk record; a shared prefix does not erase individual coverage costs.

Known absent exact task/dataset publication bindings remain [T-147](../TODO.md).
Deferred consumers and protected decision products remain [T-149/T-150](../TODO.md);
this inventory does not create their future readers or grants.

## Acceptance

1. **A. Inputs:** Compare resolved `jobs/<producer>/*/current/out/<artifact>/` SQLite shard digests,
   registry/configuration membership, feed identities and `accepted-inputs.json` with the claim.
   Separate disabled/downstream jobs from active producer omissions.
2. **B. Independent comparison:** Independently enumerate upstream `current/out/` SQLite shards and
   declared `Artifact`s, then compare `DATASET_INVENTORY`, `DATASET_AUDIT_REPORT`, and
   `INDEX_MANIFEST` (`appsec-review/retrieval-manifest/2`) ownership and dispositions. Reconcile
   per-product source/fact counts, exact/ambiguous links, scanner menu membership, safe
   build-command origins, FTS receipt counts, and `COVERAGE_MATRICES` cells.
3. **C. Gaps:** Group `gaps.jsonl` (`appsec-review/producer-gap/1`) records and reconcile them with
   underlying product, FTS and `DATASET_AUDIT_REPORT` receipts. Any audit violation or unexpected
   discrepancy stops acceptance.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace with
   `Artifact` identities/dispositions, `index-manifest.json` SHA-256, product fingerprints and
   coverage matrices under `jobs/job_review_data_indexing/default/current/out/`. Distinguish
   changed feeds/rules from newly produced evidence on subsequent comparisons.

## Resume and invalidation

Each execution runs in full inside a fresh `jobs/job_review_data_indexing/default/attempt_<NNNN>/`
directory without cross-attempt unit salvage, writing fingerprinted `CROSS_DOMAIN_LINKS`,
`PRECOMPUTED_PRODUCTS`, `DATASET_INVENTORY`, `DATASET_AUDIT_REPORT`, `COVERAGE_MATRICES`, and
`INDEX_MANIFEST` (`appsec-review/retrieval-manifest/2`) outputs, sealing `attempt_<NNNN>` read-only
(`chmod a-w`), and atomically flipping `current -> attempt_<NNNN>`.

Running `--restart-from-job` on `job_review_data_indexing` or any upstream producer invokes
`prepare_topological_restart`, unlinking `current` on `job_review_data_indexing` and transitive
descendants (`job_review_package_assembly`, `job_inference_security_review`, etc.) while preserving
historical `attempt_<NNNN>` directories for forensics and keeping valid upstream `*/current`
symlinks intact. No model is dispatched; see
[jobs and runtime](../architecture/jobs-and-runtime.md), [recovery and repair](recovery-repair.md),
[job-local operational tuning](job-tuning.md) and [review-data-indexing](review-data-indexing.md).
