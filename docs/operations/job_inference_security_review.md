---
title: "inference_security_review"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_inference_security_review"]
last reconciled: "ea03df9695991eafe37065717624278af845a74c"
---

# inference_security_review

## Purpose

Investigate scanner leads and bounded hunt opportunities through separate review teams, then
publish an auditable claim ledger, scored finding packages, coverage and attack-chain outcomes.
Scanner assertions, priority, tags, document hypotheses and generated threat maps do not establish
claim predicates by themselves. Deterministic evidence/adjudication rules distinguish supported
from confirmed findings; publication, scoring, judge agreement and compile-only PoC eligibility
are separate decisions.

For a no-claim hunt, use the protected [single-hunter activity query](finding-metrics.md#following-one-hunter)
on the accepted run. It resolves the assigned task and the evidence returned, dispatched and cited
without running another review. Neither this projection nor its receipt links change a cell's grant.

An optional owner-supplied `settings.bounded_club` register adds fixed-question comparisons
after the discovery/claim ledger is sealed. The job pins a protected report and its intake,
cards and outcomes. The report is not a finding or a new job: its proposed mismatches await
human review. A stale approval, invalid comparison or broken artifact does not authorize another
dispatch. [Configure and inspect the bounded club](inference-security-review.md#bounded-hunt-club).

The typed input contract admits `job_code_graph_index/alternate_cpg_index`
(`appsec-review/alternate-cpg/1`) as optional producer evidence. Reading its
`analysis/alternate-cpg` shard still requires the exact admitted producer handoff and unchanged
shard bytes; availability alone grants no read permission. Missing graph coverage remains a gap,
not evidence of safety. This closes the downstream declaration omission tracked by T-5080.

**Blue-team interpretation.** An operator can use the [ASVS crosswalk](../architecture/owasp-control-workbench.md#control-to-failure-mode-reference)
to identify candidate attack scenarios for an issue's CWE. As the [audit logging example](../assets/control-crosswalk.svg)
shows, a neighboring failure mode may lead to a different scenario or none at all. A catalog
path is not an input grant or a claim predicate: blue and verifier cells still need admitted
target evidence for applicability, reachability and mitigation. They do not call operator MCP.

<!-- generated:begin job=job_inference_security_review -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/datasets.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

inference_security_review

Job: `job_inference_security_review`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `adjudicate` | `adjudicate.apply_policy` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L720) |
| `attack_chains` | `attack_chains.compose_candidates` | 1 | `inference_teams` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L782) |
| `attack_chains` | `attack_chains.refute_edges` | 1 | `inference_teams` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L801) |
| `attack_chains` | `attack_chains.verify_weakest_links` | 1 | `inference_teams` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L801) |
| `completeness` | `completeness.audit` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L841) |
| `hunt_review` | `hunt_review.teams` | 1 | `inference_teams` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L562) |
| `lead_review` | `lead_review.teams` | 1 | `inference_teams` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L562) |
| `merge` | `merge.claims` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L689) |
| `packages` | `packages.assemble_hunt_packages` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L451) |
| `packages` | `packages.assemble_lead_packages` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L451) |
| `packages` | `packages.plan_hunt_campaign` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L389) |
| `publication` | `publication.compare_approved_questions` | 1 | `inference_teams` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L899) |
| `publication` | `publication.publish_claim_ledger` | 1 | `lifecycle` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L876) |
| `publication` | `publication.publish_handoff` | 1 | `lifecycle` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L932) |
| `scope` | `scope.accept_manifest` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L312) |
| `scope` | `scope.assemble_scope` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L328) |
| `scoring` | `scoring.score_claims` | 1 | `inference_score` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L744) |
| `triage` | `triage.lead_severity` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L341) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_threat_model_generation` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_threat_model_generation` | `generated_dfd` | `appsec-review/generated-dfd/1` | handoff | optional | gap |
| `job_threat_model_generation` | `generated_threat_model` | `appsec-review/generated-threat-model/2` | handoff | optional | gap |
| `job_threat_model_generation` | `generated_model_evidence` | `appsec-review/generated-model-evidence/1` | handoff | optional | gap |
| `job_threat_model_generation` | `generated_sarif` | `application/sarif+json;version=2.1.0` | handoff | optional | gap |
| `job_threat_model_generation` | `threat_model_observations` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_threat_model_generation` | `threat_model_documents` | `appsec-review/threat-model-generation/1` | handoff | optional | gap |
| `job_artifact_indexing` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | handoff | optional | gap |
| `job_artifact_security_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_artifact_security_analysis` | `artifact_security_results` | `appsec-review/artifact-security-observation/1` | handoff | optional | gap |
| `job_artifact_security_analysis` | `artifact_scanner_io` | `appsec-review/container-execution/1` | handoff | optional | gap |
| `job_binary_evidence_indexing` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_binary_evidence_indexing` | `binary_functions` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_binary_evidence_indexing` | `binary_pseudo_c` | `appsec-review/binary-source-backing/1` | handoff | optional | gap |
| `job_binary_evidence_indexing` | `binary_evidence_summary` | `appsec-review/binary-evidence-index/1` | handoff | optional | gap |
| `job_change_context_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_change_context_analysis` | `change_context` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_change_context_analysis` | `change_context_documents` | `appsec-review/change-context-analysis/1` | handoff | optional | gap |
| `job_change_context_analysis` | `operator_exports` | `application/json` | handoff | optional | gap |
| `job_change_context_analysis` | `change_context_tool_io` | `appsec-review/container-execution/1` | handoff | optional | gap |
| `job_ci_configuration_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_ci_configuration_analysis` | `ci_documents` | `appsec-review/ci-configuration-analysis-handoff/1` | handoff | optional | gap |
| `job_ci_configuration_analysis` | `ci_tool_io` | `appsec-review/container-execution/1` | handoff | optional | gap |
| `job_clang_static_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_clang_static_analysis` | `clang_static_scope_coverage` | `appsec-review/cpp-index-coverage/1` | handoff | optional | gap |
| `job_clang_static_analysis` | `clang_static_summary` | `appsec-review/clang-static-analysis-handoff/1` | handoff | optional | gap |
| `job_clang_static_analysis` | `clang_static_raw` | `application/json` | handoff | optional | gap |
| `job_code_graph_index` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | handoff | optional | gap |
| `job_code_graph_index` | `alternate_cpg_index` | `appsec-review/alternate-cpg/1` | handoff | optional | gap |
| `job_code_graph_index` | `code_graph_stages` | `appsec-review/code-graph-stage/1` | handoff | optional | gap |
| `job_code_graph_index` | `code_graph_checkpoints` | `appsec-review/code-graph-checkpoint/1` | handoff | optional | gap |
| `job_code_graph_index` | `code_graph_summary` | `appsec-review/code-graph-index/1` | handoff | optional | gap |
| `job_codeql_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_codeql_analysis` | `codeql_predecessor_import` | `appsec-review/codeql-predecessor-import/1` | handoff | optional | gap |
| `job_codeql_analysis` | `codeql_graph_export` | `appsec-review/codeql-graph-export/1` | handoff | optional | gap |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/3` | handoff | optional | gap |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | handoff | optional | gap |
| `job_codeql_analysis` | `codeql_scope_material` | `application/octet-stream` | handoff | optional | gap |
| `job_cpg_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_cpg_analysis` | `cpg_graph_coverage` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cpg_analysis` | `cpg_scope_coverage` | `appsec-review/cpp-index-coverage/1` | handoff | optional | gap |
| `job_cpg_analysis` | `cpg_summary` | `appsec-review/cpg-analysis/1` | handoff | optional | gap |
| `job_cpg_analysis` | `cpg_binary` | `application/octet-stream` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | handoff | optional | gap |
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
| `job_dependency_intelligence` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_dependency_intelligence` | `native_discovery` | `appsec-review/native-discovery/1` | handoff | optional | gap |
| `job_dependency_intelligence` | `native_component_curation` | `appsec-review/native-component-curation/1` | handoff | optional | gap |
| `job_dependency_intelligence` | `native_metadata_investigation` | `appsec-review/native-metadata-investigation/1` | handoff | optional | gap |
| `job_dependency_intelligence` | `native_inference_metrics` | `appsec-review/native-inference-metrics/1` | handoff | optional | gap |
| `job_dependency_intelligence` | `native_spdx` | `SPDX-2.3` | handoff | optional | gap |
| `job_dependency_intelligence` | `native_sbom_provenance` | `appsec-review/native-sbom-provenance/1` | handoff | optional | gap |
| `job_dependency_intelligence` | `native_sbom_metrics` | `appsec-review/native-sbom-metrics/1` | handoff | optional | gap |
| `job_dependency_intelligence` | `native_advisory_observations` | `appsec-review/retrieval-index/2` | handoff | when_output_declared | not_applicable |
| `job_dependency_intelligence` | `native_advisory_lookup` | `appsec-review/native-advisory-lookup/1` | handoff | when_output_declared | not_applicable |
| `job_dependency_intelligence` | `dependency_context` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_dependency_intelligence` | `scorecard_responses` | `application/json` | handoff | optional | gap |
| `job_dependency_intelligence` | `dependency_intelligence_handoff` | `appsec-review/dependency-intelligence-handoff/1` | handoff | optional | gap |
| `job_evidence_collection` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | handoff | optional | gap |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | handoff | optional | gap |
| `job_language_build` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | handoff | optional | gap |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | handoff | optional | gap |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | handoff | optional | gap |
| `job_post_build_security_assessment` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_post_build_security_assessment` | `build_security_documents` | `appsec-review/post-build-security-assessment/1` | handoff | optional | gap |
| `job_profile_data` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_profile_data` | `profile_data` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_profile_data` | `profile_data_handoff` | `appsec-review/profile-data-handoff/1` | handoff | optional | gap |
| `job_review_data_indexing` | `handoff` | `appsec-review/job-handoff/2` | handoff | required | reject |
| `job_review_data_indexing` | `accepted_input_summary` | `appsec-review/review-data-indexing-inputs/2` | handoff | optional | gap |
| `job_review_data_indexing` | `cross_domain_links` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_review_data_indexing` | `precomputed_products` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_review_data_indexing` | `derived_checkpoints` | `appsec-review/derived-shard/1` | handoff | optional | gap |
| `job_review_data_indexing` | `fts_image_validation` | `appsec-review/sqlite-fts-validation/1` | handoff | optional | gap |
| `job_review_data_indexing` | `dataset_audit_report` | `appsec-review/dataset-inventory/1` | handoff | optional | gap |
| `job_review_data_indexing` | `coverage_matrices` | `appsec-review/coverage-matrices/2` | handoff | optional | gap |
| `job_review_data_indexing` | `dataset_inventory` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_review_package_assembly` | `handoff` | `appsec-review/job-handoff/2` | handoff | required | reject |
| `job_review_package_assembly` | `review_packages` | `appsec-review/review-package-manifest/2` | handoff | optional | gap |
| `job_review_prioritization` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_review_prioritization` | `priority_items` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_review_prioritization` | `prioritization_documents` | `appsec-review/review-prioritization/1` | handoff | optional | gap |
| `job_security_tagging` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_security_tagging` | `tag_assignments` | `appsec-review/tag-assignment/1` | handoff | optional | gap |
| `job_security_tagging` | `tagging_documents` | `appsec-review/security-tagging-handoff/1` | handoff | optional | gap |
| `job_source_history_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_source_history_analysis` | `history_signals` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | handoff | optional | gap |
| `job_source_history_analysis` | `raw_git_history` | `application/octet-stream` | handoff | optional | gap |
| `job_source_history_analysis` | `history_tool_io` | `appsec-review/container-execution/1` | handoff | optional | gap |
| `job_svf_alias_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_svf_alias_analysis` | `svf_alias_scope_coverage` | `appsec-review/cpp-index-coverage/1` | handoff | optional | gap |
| `job_svf_alias_analysis` | `svf_alias_summary` | `appsec-review/svf-alias-analysis-handoff/1` | handoff | optional | gap |
| `job_svf_alias_analysis` | `svf_alias_raw` | `application/json` | handoff | optional | gap |
| `job_target_analysis_plan` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_target_analysis_plan` | `planning_feedback_cache` | `appsec-review/target-analysis-proposal/3` | handoff | optional | gap |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | handoff | optional | gap |
| `job_target_catalog` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | handoff | optional | gap |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | handoff | optional | gap |
| `job_test_coverage` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_test_coverage` | `test_coverage` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_test_coverage` | `test_coverage_handoff` | `appsec-review/test-coverage-handoff/1` | handoff | optional | gap |
| `job_tree_sitter_ast` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | handoff | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | handoff | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | handoff | optional | gap |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | handoff | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_tool_io` | `appsec-review/container-execution/1` | handoff | optional | gap |
| `job_document_issue_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_document_issue_analysis` | `document_issue_ledger` | `appsec-review/document-issue-ledger/1` | handoff | optional | gap |
| `job_document_issue_analysis` | `document_drift_issues` | `appsec-review/document-drift-issue/1` | handoff | optional | gap |
| `job_document_issue_analysis` | `document_navigation` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cbmc_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_cbmc_analysis` | `cbmc_results` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cbmc_analysis` | `cbmc_coverage` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cbmc_analysis` | `cbmc_summary` | `appsec-review/cbmc-summary/1` | handoff | optional | gap |
| `job_independent_review_club` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_independent_review_club` | `club_board_and_coverage` | `appsec-review/independent-club-board/1` | handoff | optional | gap |
| `job_independent_review_club` | `autonomous_followup_ledger` | `appsec-review/independent-club-followup-ledger/1` | handoff | optional | gap |
| `job_independent_review_club` | `verifier_handoffs` | `appsec-review/independent-club-verifier-handoff/1` | handoff | optional | gap |
| `job_independent_review_club` | `club_accounting_and_metrics` | `appsec-review/independent-club-accounting/1` | handoff | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `accepted_scope` | `scope` | `appsec-review/inference-review-accepted-scope/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `attack_chains` | `attack_chains` | `appsec-review/attack-chain-manifest/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `bounded_club_records` | `publication` | `application/json` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `bounded_club_report` | `publication` | `appsec-review/bounded-club-report/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `claim_ledger` | `publication` | `appsec-review/ledger-event/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `independent_club_verification` | `publication` | `appsec-review/independent-club-verification/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `lead_triage` | `triage` | `application/json` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `review_audit_continuations` | `publication` | `application/x-ndjson` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `review_audit_metadata` | `publication` | `appsec-review/review-audit-publication/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `review_cells` | `lead_review` | `appsec-review/cell-attempt-receipt/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `review_decision_audit` | `publication` | `appsec-review/review-audit-manifest/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `review_decision_bases` | `publication` | `appsec-review/decision-basis/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `review_decisions` | `publication` | `appsec-review/review-decision/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `review_packages` | `packages` | `appsec-review/review-package/7` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `review_verification_coverage` | `publication` | `appsec-review/verification-coverage/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `scores_and_findings` | `publication` | `appsec-review/finding-package/2` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

These are job-level declarations; exact per-task selection is not declared ([T-147](../TODO.md)).

```json
{
  "budgets": {
    "budget_team_packages": 200,
    "max_input_tokens": 480000000,
    "max_model_turns": 12000,
    "max_output_tokens": 48000000,
    "max_requests_per_turn": 32,
    "max_retrieval_queries": 40000,
    "max_window_lines": 240,
    "min_requests_per_turn": 1,
    "timeout_seconds": 28800
  },
  "models": {
    "default": {
      "max_input_tokens": 128000,
      "max_output_tokens": 32000,
      "max_queries": 40,
      "max_turns": 4,
      "model": "claude-haiku-5-5",
      "provider": "claude-cli",
      "reasoning": "high",
      "thinking_min_output_tokens": 4096,
      "timeout_seconds": 600
    },
    "planner": {
      "max_input_tokens": 128000,
      "max_output_tokens": 32000,
      "max_queries": 0,
      "max_turns": 2,
      "model": "claude-sonnet-5-5",
      "provider": "claude-cli",
      "reasoning": "high",
      "thinking_min_output_tokens": 4096,
      "timeout_seconds": 900
    },
    "triage": {
      "max_input_tokens": 64000,
      "max_output_tokens": 16000,
      "max_queries": 0,
      "max_turns": 1,
      "model": "claude-haiku-5-5",
      "provider": "claude-cli",
      "reasoning": "medium",
      "thinking_min_output_tokens": 4096,
      "timeout_seconds": 600
    },
    "verifier": {
      "max_input_tokens": 128000,
      "max_output_tokens": 32000,
      "max_queries": 40,
      "max_turns": 4,
      "model": "claude-sonnet-5-5",
      "provider": "claude-cli",
      "reasoning": "high",
      "thinking_min_output_tokens": 4096,
      "timeout_seconds": 600
    }
  },
  "retry": {
    "backoff_seconds": [
      2,
      10
    ],
    "max_attempts": 2,
    "retry_on_invalid_output": true,
    "retry_on_provider_error": true,
    "retry_on_timeout": true
  },
  "roles": {
    "adjudication_judge": {
      "enabled": true,
      "judges_per_claim": 1,
      "max_cited_row_chars": 400,
      "max_cited_rows_per_side": 12,
      "max_why_chars": 600,
      "model_profile": "default",
      "require_distinct_from_roles": [
        "hypothesis_hunter",
        "red_team_analyst",
        "blue_team_refuter"
      ],
      "when": "all",
      "workers": 4
    },
    "independent_verifier": {
      "model_profile": "verifier",
      "require_distinct_from_roles": [
        "hypothesis_hunter",
        "red_team_analyst",
        "blue_team_refuter"
      ],
      "workers": 4
    }
  },
  "teams": {
    "blue_per_team": 1,
    "red_per_team": 1,
    "review_teams": 3,
    "verifier_per_team": 1
  },
  "triage": {
    "batch_size": 20,
    "enabled": true,
    "max_excerpt_lines": 24,
    "max_leads": 200,
    "max_reason_chars": 200,
    "model_profile": "triage",
    "rules": [
      {
        "basis": "rule_semantics",
        "reason": "Hard-coded credential in the repository (CWE-798): everyone who can read the source holds it; real exposure depends on its scope.",
        "rule": "*",
        "scanner": "gitleaks",
        "severity": "high"
      },
      {
        "basis": "rule_semantics",
        "cwe": "CWE-798",
        "reason": "Use of hard-coded credentials (CWE-798): the secret travels with the source.",
        "scanner": "*",
        "severity": "high"
      },
      {
        "basis": "rule_semantics",
        "reason": "OS command built from untrusted input (CWE-78): the catalog impact is execution of unauthorized commands.",
        "rule": "cpp/command-line-injection",
        "scanner": "codeql",
        "severity": "high"
      },
      {
        "basis": "rule_semantics",
        "reason": "Untrusted format string (CWE-134) can read or write memory.",
        "rule": "cpp/tainted-format-string",
        "scanner": "codeql",
        "severity": "high"
      },
      {
        "basis": "rule_semantics",
        "reason": "Untrusted input selects the process or library to run (CWE-114).",
        "rule": "cpp/uncontrolled-process-operation",
        "scanner": "codeql",
        "severity": "high"
      },
      {
        "basis": "rule_semantics",
        "reason": "Untrusted allocation size (CWE-789) leads to resource exhaustion or size arithmetic faults.",
        "rule": "cpp/uncontrolled-allocation-size",
        "scanner": "codeql",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "Non-constant format string (CWE-134): exploitable only when the string is attacker influenced.",
        "rule": "cpp/non-constant-format",
        "scanner": "codeql",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "Null pointer dereference (CWE-476): a crash on the analysed path, rarely more.",
        "rule": "core.NullDereference",
        "scanner": "clang-static-analysis",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "Null pointer dereference (CWE-476): a crash on the analysed path, rarely more.",
        "rule": "clang-analyzer-core.NullDereference",
        "scanner": "clang-static-analysis",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "Use after free or double free on the analysed path (CWE-416, CWE-415): memory corruption.",
        "rule": "cplusplus.NewDelete",
        "scanner": "clang-static-analysis",
        "severity": "high"
      },
      {
        "basis": "rule_semantics",
        "reason": "Use after free or double free on the analysed path (CWE-416, CWE-415): memory corruption.",
        "rule": "clang-analyzer-cplusplus.NewDelete",
        "scanner": "clang-static-analysis",
        "severity": "high"
      },
      {
        "basis": "rule_semantics",
        "reason": "Call to the command processor (CERT ENV33-C): command injection when the string is influenced.",
        "rule": "cert-env33-c",
        "scanner": "clang-static-analysis",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "Non-literal format string diagnostic (CWE-134): exploitable only with attacker influence.",
        "rule": "clang-diagnostic-format-security",
        "scanner": "clang-static-analysis",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "Unchecked return value of a library call (CERT ERR33-C): a robustness gap.",
        "rule": "cert-err33-c",
        "scanner": "clang-static-analysis",
        "severity": "low"
      },
      {
        "basis": "rule_semantics",
        "reason": "Unchecked string-to-number conversion (CERT ERR34-C): a robustness gap.",
        "rule": "cert-err34-c",
        "scanner": "clang-static-analysis",
        "severity": "low"
      },
      {
        "basis": "rule_semantics",
        "reason": "Unchecked string-to-number conversion (CERT ERR34-C): a robustness gap.",
        "rule": "appsec-review.sei-cert.cpp.err34-c.unchecked-conversion-function",
        "scanner": "semgrep",
        "severity": "low"
      },
      {
        "basis": "rule_semantics",
        "reason": "Unchecked string-to-number conversion (CERT ERR34-C): a robustness gap.",
        "rule": "appsec-review.sei-cert.cpp.err34-c.unchecked-conversion-function",
        "scanner": "opengrep",
        "severity": "low"
      },
      {
        "basis": "rule_semantics",
        "reason": "Call to a banned unbounded function (SDL banned.h): memory corruption only when the arguments are attacker influenced.",
        "rule": "*cpp-banned-function-high",
        "scanner": "semgrep",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "Call to a banned unbounded function (SDL banned.h): memory corruption only when the arguments are attacker influenced.",
        "rule": "*cpp-banned-function-high",
        "scanner": "opengrep",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "Call to the command processor (CERT ENV33-C): command injection when the string is influenced.",
        "rule": "appsec-review.sei-cert.c.env33-c.command-processor-call",
        "scanner": "semgrep",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "Call to the command processor (CERT ENV33-C): command injection when the string is influenced.",
        "rule": "appsec-review.sei-cert.c.env33-c.command-processor-call",
        "scanner": "opengrep",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "Call to the command processor (CERT ENV33-C): command injection when the string is influenced.",
        "rule": "appsec-review.sei-cert.cpp.env33-c.command-processor-call",
        "scanner": "semgrep",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "Call to the command processor (CERT ENV33-C): command injection when the string is influenced.",
        "rule": "appsec-review.sei-cert.cpp.env33-c.command-processor-call",
        "scanner": "opengrep",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "Copy length not bounded by the destination (CWE-120): memory corruption when the length is influenced.",
        "rule": "rules.appsec-review.review-signal.sink.cpp-copy-length-not-bounded",
        "scanner": "semgrep",
        "severity": "high"
      },
      {
        "basis": "rule_semantics",
        "reason": "Copy length not bounded by the destination (CWE-120): memory corruption when the length is influenced.",
        "rule": "rules.appsec-review.review-signal.sink.cpp-copy-length-not-bounded",
        "scanner": "opengrep",
        "severity": "high"
      },
      {
        "basis": "rule_semantics",
        "reason": "Thread-unsafe library call: a reliability gap unless threads are attacker driven.",
        "rule": "concurrency-mt-unsafe",
        "scanner": "clang-static-analysis",
        "severity": "low"
      },
      {
        "basis": "rule_semantics",
        "reason": "Readability warning on a signature; no security consequence.",
        "rule": "bugprone-easily-swappable-parameters",
        "scanner": "clang-static-analysis",
        "severity": "info"
      },
      {
        "basis": "rule_semantics",
        "reason": "No non-root user is created (CWE-250): a container escape or file write runs as root.",
        "rule": "CKV_DOCKER_3",
        "scanner": "checkov",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "The last USER is root (CWE-250): the container process keeps full privileges.",
        "rule": "CKV_DOCKER_8",
        "scanner": "checkov",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "Port 22 is exposed: a remote login surface inside the container.",
        "rule": "CKV_DOCKER_1",
        "scanner": "checkov",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "No HEALTHCHECK: an availability and operations gap.",
        "rule": "CKV_DOCKER_2",
        "scanner": "checkov",
        "severity": "low"
      },
      {
        "basis": "rule_semantics",
        "reason": "ADD instead of COPY can fetch remote content or unpack archives unexpectedly.",
        "rule": "CKV_DOCKER_4",
        "scanner": "checkov",
        "severity": "low"
      },
      {
        "basis": "rule_semantics",
        "reason": "The base image is not pinned to a version tag: builds are not reproducible.",
        "rule": "CKV_DOCKER_7",
        "scanner": "checkov",
        "severity": "low"
      },
      {
        "basis": "rule_semantics",
        "reason": "The last USER is root (CWE-250): the container process keeps full privileges.",
        "rule": "DL3002",
        "scanner": "hadolint",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "sudo inside a container image hides privilege use and widens what a compromise can do.",
        "rule": "DL3004",
        "scanner": "hadolint",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "The image is not tagged with an explicit version: builds are not reproducible.",
        "rule": "DL3006",
        "scanner": "hadolint",
        "severity": "low"
      },
      {
        "basis": "rule_semantics",
        "reason": "The image uses the latest tag: builds are not reproducible.",
        "rule": "DL3007",
        "scanner": "hadolint",
        "severity": "low"
      },
      {
        "basis": "rule_semantics",
        "reason": "ADD instead of COPY can fetch remote content or unpack archives unexpectedly.",
        "rule": "DL3020",
        "scanner": "hadolint",
        "severity": "low"
      },
      {
        "basis": "rule_semantics",
        "reason": "A pipe without pipefail can hide a failed step in the image build.",
        "rule": "DL4006",
        "scanner": "hadolint",
        "severity": "low"
      },
      {
        "basis": "rule_semantics",
        "reason": "Style: consecutive RUN instructions could be merged.",
        "rule": "DL3059",
        "scanner": "hadolint",
        "severity": "info"
      },
      {
        "basis": "rule_semantics",
        "reason": "Unquoted expansion splits and globs (CWE-78 when the value is influenced).",
        "rule": "SC2086",
        "scanner": "shellcheck",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "Unquoted command substitution splits and globs (CWE-78 when the value is influenced).",
        "rule": "SC2046",
        "scanner": "shellcheck",
        "severity": "medium"
      },
      {
        "basis": "rule_semantics",
        "reason": "cd without a failure branch continues in the wrong directory.",
        "rule": "SC2164",
        "scanner": "shellcheck",
        "severity": "low"
      },
      {
        "basis": "rule_semantics",
        "reason": "Unused variable: no security consequence.",
        "rule": "SC2034",
        "scanner": "shellcheck",
        "severity": "info"
      },
      {
        "basis": "rule_semantics",
        "reason": "Declare and assign separately to keep the exit status: a style point.",
        "rule": "SC2155",
        "scanner": "shellcheck",
        "severity": "info"
      }
    ]
  }
}
```


### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | `tests/acceptance/test_prompt_competence.py::test_live_prompt_competence`<br>`tests/acceptance/review_behavior/test_behavioral_review.py` |
| integration | `tests/integration/job_inference_security_review/test_inference_security_review_jobrunner.py`<br>`tests/integration/review_behavior/test_package_join.py`<br>`tests/integration/test_review_consumer_acceptance.py` |
| live | None declared |
| unit | `tests/test_bounded_club_settings.py`<br>`tests/unit/job_inference_security_review/test_bounded_comparison.py`<br>`tests/unit/job_inference_security_review/test_bounded_club_publication.py`<br>`tests/unit/job_inference_security_review/test_ordering_and_cardinality.py`<br>`tests/unit/job_inference_security_review/test_chain_seed_guidance.py`<br>`tests/review/test_attack_chain_job.py`<br>`tests/review/test_attack_chains.py`<br>`tests/review/test_bounded_cells.py`<br>`tests/review/test_discovery_competence.py`<br>`tests/review/test_execution_budget_wiring.py`<br>`tests/review/test_independence.py`<br>`tests/review/test_inference_review_schemas.py`<br>`tests/review/test_prompt_competence.py`<br>`tests/review/test_team_handler.py`<br>`tests/review/test_teams.py`<br>`tests/review/test_verifier_blindness.py`<br>`tests/test_inference_fixture_contracts.py`<br>`tests/test_inference_review_config.py`<br>`tests/test_review_guidance_execution.py`<br>`tests/unit/job_inference_security_review/test_contract.py::test_check_isolation_and_excluded_reject_evaluator_and_target_guidance`<br>`tests/unit/job_inference_security_review/test_contract.py::test_contract_datasets_topology_and_registry_parity`<br>`tests/unit/job_inference_security_review/test_contract.py::test_input_validator_rejects_mismatched_steps_tasks_and_untyped_settings`<br>`tests/unit/job_inference_security_review/test_contract.py::test_sources_index_names_and_package_works_tamper_guard`<br>`tests/unit/job_inference_security_review/test_contract.py::test_status_artifact_and_read_integrity_guards`<br>`tests/unit/job_inference_security_review/test_handlers.py`<br>`tests/unit/job_inference_security_review/test_judge_profiles.py`<br>`tests/unit/job_inference_security_review/test_t173_evidence_and_budgets.py`<br>`tests/unit/job_inference_security_review/test_stages_and_schemas.py`<br>`tests/unit/observability_findings/test_actionability_evidence.py`<br>`tests/unit/review/test_schema_set_messages.py`<br>`tests/unit/review_behavior/test_contract_and_view.py`<br>`tests/unit/review_behavior/test_coverage.py`<br>`tests/unit/review_behavior/test_handler_wiring.py`<br>`tests/unit/review_behavior/test_model_context.py`<br>`tests/unit/review_behavior/test_operations.py`<br>`tests/unit/review_behavior/test_publication_bindings.py`<br>`tests/unit/review_decision_audit_producer/test_adapter.py`<br>`tests/unit/review_decision_audit_producer/test_bounds.py`<br>`tests/unit/review_decision_audit_producer/test_capture.py`<br>`tests/unit/review_decision_audit_producer/test_integrity.py`<br>`tests/unit/review_decision_audit_producer/test_projection.py`<br>`tests/unit/review_decision_audit_producer/test_publication.py`<br>`tests/unit/review_decision_audit_producer/test_review_fixes.py`<br>`tests/unit/review_decision_audit_wiring/test_inference_handler.py`<br>`tests/unit/review_decision_audit_wiring/test_origin.py`<br>`tests/unit/review_obligations/test_pipeline_reconciliation.py`<br>`tests/unit/review_warrants/test_optin_wiring.py`<br>`tests/unit/review_warrants/test_pipeline_audit_wiring.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_independent_review_club`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_inference_security_review"]
  producer0["job_threat_model_generation"]
  input0["handoff"]
  input_schema0["appsec-review/job-handoff/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_threat_model_generation"]
  input1["generated_dfd"]
  input_schema1["appsec-review/generated-dfd/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_threat_model_generation"]
  input2["generated_threat_model"]
  input_schema2["appsec-review/generated-threat-model/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_threat_model_generation"]
  input3["generated_model_evidence"]
  input_schema3["appsec-review/generated-model-evidence/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_threat_model_generation"]
  input4["generated_sarif"]
  input_schema4["application/sarif+json;version=2.1.0"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_threat_model_generation"]
  input5["threat_model_observations"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_threat_model_generation"]
  input6["threat_model_documents"]
  input_schema6["appsec-review/threat-model-generation/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_artifact_indexing"]
  input7["handoff"]
  input_schema7["appsec-review/job-handoff/2"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_artifact_indexing"]
  input8["artifact_catalog"]
  input_schema8["appsec-review/retrieval-index/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_artifact_indexing"]
  input9["archive_members"]
  input_schema9["appsec-review/retrieval-index/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_artifact_indexing"]
  input10["artifact_relationships"]
  input_schema10["appsec-review/retrieval-index/2"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_artifact_indexing"]
  input11["artifact_index_summary"]
  input_schema11["appsec-review/artifact-indexing/1"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_artifact_security_analysis"]
  input12["handoff"]
  input_schema12["appsec-review/job-handoff/2"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_artifact_security_analysis"]
  input13["artifact_security_observations"]
  input_schema13["appsec-review/retrieval-index/2"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_artifact_security_analysis"]
  input14["artifact_security_results"]
  input_schema14["appsec-review/artifact-security-observation/1"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_artifact_security_analysis"]
  input15["artifact_scanner_io"]
  input_schema15["appsec-review/container-execution/1"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_binary_evidence_indexing"]
  input16["handoff"]
  input_schema16["appsec-review/job-handoff/2"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_binary_evidence_indexing"]
  input17["binary_functions"]
  input_schema17["appsec-review/retrieval-index/2"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_binary_evidence_indexing"]
  input18["binary_pseudo_c"]
  input_schema18["appsec-review/binary-source-backing/1"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_binary_evidence_indexing"]
  input19["binary_evidence_summary"]
  input_schema19["appsec-review/binary-evidence-index/1"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_change_context_analysis"]
  input20["handoff"]
  input_schema20["appsec-review/job-handoff/2"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_change_context_analysis"]
  input21["change_context"]
  input_schema21["appsec-review/retrieval-index/2"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_change_context_analysis"]
  input22["change_context_documents"]
  input_schema22["appsec-review/change-context-analysis/1"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_change_context_analysis"]
  input23["operator_exports"]
  input_schema23["application/json"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_change_context_analysis"]
  input24["change_context_tool_io"]
  input_schema24["appsec-review/container-execution/1"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_ci_configuration_analysis"]
  input25["handoff"]
  input_schema25["appsec-review/job-handoff/2"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_ci_configuration_analysis"]
  input26["ci_observations"]
  input_schema26["appsec-review/retrieval-index/2"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_ci_configuration_analysis"]
  input27["ci_findings"]
  input_schema27["appsec-review/retrieval-index/2"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  producer28["job_ci_configuration_analysis"]
  input28["ci_documents"]
  input_schema28["appsec-review/ci-configuration-analysis-handoff/1"]
  producer28 --> input28 --> job
  input28 -. schema .-> input_schema28
  producer29["job_ci_configuration_analysis"]
  input29["ci_tool_io"]
  input_schema29["appsec-review/container-execution/1"]
  producer29 --> input29 --> job
  input29 -. schema .-> input_schema29
  producer30["job_clang_static_analysis"]
  input30["handoff"]
  input_schema30["appsec-review/job-handoff/2"]
  producer30 --> input30 --> job
  input30 -. schema .-> input_schema30
  producer31["job_clang_static_analysis"]
  input31["clang_static_observations"]
  input_schema31["appsec-review/retrieval-index/2"]
  producer31 --> input31 --> job
  input31 -. schema .-> input_schema31
  producer32["job_clang_static_analysis"]
  input32["clang_static_scope_coverage"]
  input_schema32["appsec-review/cpp-index-coverage/1"]
  producer32 --> input32 --> job
  input32 -. schema .-> input_schema32
  producer33["job_clang_static_analysis"]
  input33["clang_static_summary"]
  input_schema33["appsec-review/clang-static-analysis-handoff/1"]
  producer33 --> input33 --> job
  input33 -. schema .-> input_schema33
  producer34["job_clang_static_analysis"]
  input34["clang_static_raw"]
  input_schema34["application/json"]
  producer34 --> input34 --> job
  input34 -. schema .-> input_schema34
  producer35["job_code_graph_index"]
  input35["handoff"]
  input_schema35["appsec-review/job-handoff/2"]
  producer35 --> input35 --> job
  input35 -. schema .-> input_schema35
  producer36["job_code_graph_index"]
  input36["code_graph_facts"]
  input_schema36["appsec-review/graph-fact/1"]
  producer36 --> input36 --> job
  input36 -. schema .-> input_schema36
  producer37["job_code_graph_index"]
  input37["alternate_cpg_index"]
  input_schema37["appsec-review/alternate-cpg/1"]
  producer37 --> input37 --> job
  input37 -. schema .-> input_schema37
  producer38["job_code_graph_index"]
  input38["code_graph_stages"]
  input_schema38["appsec-review/code-graph-stage/1"]
  producer38 --> input38 --> job
  input38 -. schema .-> input_schema38
  producer39["job_code_graph_index"]
  input39["code_graph_checkpoints"]
  input_schema39["appsec-review/code-graph-checkpoint/1"]
  producer39 --> input39 --> job
  input39 -. schema .-> input_schema39
  producer40["job_code_graph_index"]
  input40["code_graph_summary"]
  input_schema40["appsec-review/code-graph-index/1"]
  producer40 --> input40 --> job
  input40 -. schema .-> input_schema40
  producer41["job_codeql_analysis"]
  input41["handoff"]
  input_schema41["appsec-review/job-handoff/2"]
  producer41 --> input41 --> job
  input41 -. schema .-> input_schema41
  producer42["job_codeql_analysis"]
  input42["codeql_predecessor_import"]
  input_schema42["appsec-review/codeql-predecessor-import/1"]
  producer42 --> input42 --> job
  input42 -. schema .-> input_schema42
  producer43["job_codeql_analysis"]
  input43["codeql_graph_export"]
  input_schema43["appsec-review/codeql-graph-export/1"]
  producer43 --> input43 --> job
  input43 -. schema .-> input_schema43
  producer44["job_codeql_analysis"]
  input44["codeql_observations"]
  input_schema44["appsec-review/codeql-sarif-normalizer/3"]
  producer44 --> input44 --> job
  input44 -. schema .-> input_schema44
  producer45["job_codeql_analysis"]
  input45["codeql_plan_and_summary"]
  input_schema45["appsec-review/codeql-analysis-handoff/1"]
  producer45 --> input45 --> job
  input45 -. schema .-> input_schema45
  producer46["job_codeql_analysis"]
  input46["codeql_scope_material"]
  input_schema46["application/octet-stream"]
  producer46 --> input46 --> job
  input46 -. schema .-> input_schema46
  producer47["job_cpg_analysis"]
  input47["handoff"]
  input_schema47["appsec-review/job-handoff/2"]
  producer47 --> input47 --> job
  input47 -. schema .-> input_schema47
  producer48["job_cpg_analysis"]
  input48["cpg_graph_coverage"]
  input_schema48["appsec-review/retrieval-index/2"]
  producer48 --> input48 --> job
  input48 -. schema .-> input_schema48
  producer49["job_cpg_analysis"]
  input49["cpg_scope_coverage"]
  input_schema49["appsec-review/cpp-index-coverage/1"]
  producer49 --> input49 --> job
  input49 -. schema .-> input_schema49
  producer50["job_cpg_analysis"]
  input50["cpg_summary"]
  input_schema50["appsec-review/cpg-analysis/1"]
  producer50 --> input50 --> job
  input50 -. schema .-> input_schema50
  producer51["job_cpg_analysis"]
  input51["cpg_binary"]
  input_schema51["application/octet-stream"]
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
  input56["infer_observations"]
  input_schema56["appsec-review/retrieval-index/2"]
  producer56 --> input56 --> job
  input56 -. schema .-> input_schema56
  producer57["job_cpp_compiled_analysis"]
  input57["binary_symbols"]
  input_schema57["appsec-review/retrieval-index/2"]
  producer57 --> input57 --> job
  input57 -. schema .-> input_schema57
  producer58["job_cpp_compiled_analysis"]
  input58["cpp_blocked_branches"]
  input_schema58["appsec-review/retrieval-index/2"]
  producer58 --> input58 --> job
  input58 -. schema .-> input_schema58
  producer59["job_cpp_compiled_analysis"]
  input59["cpp_plan_and_summary"]
  input_schema59["appsec-review/cpp-compiled-analysis/2"]
  producer59 --> input59 --> job
  input59 -. schema .-> input_schema59
  producer60["job_cpp_compiled_analysis"]
  input60["cpp_case_material"]
  input_schema60["application/octet-stream"]
  producer60 --> input60 --> job
  input60 -. schema .-> input_schema60
  producer61["job_cpp_symbol_index"]
  input61["handoff"]
  input_schema61["appsec-review/job-handoff/2"]
  producer61 --> input61 --> job
  input61 -. schema .-> input_schema61
  producer62["job_cpp_symbol_index"]
  input62["clangd_symbols"]
  input_schema62["appsec-review/retrieval-index/2"]
  producer62 --> input62 --> job
  input62 -. schema .-> input_schema62
  producer63["job_cpp_symbol_index"]
  input63["clangd_coverage"]
  input_schema63["appsec-review/cpp-index-coverage/1"]
  producer63 --> input63 --> job
  input63 -. schema .-> input_schema63
  producer64["job_cpp_symbol_index"]
  input64["clangd_summary"]
  input_schema64["appsec-review/cpp-symbol-index/1"]
  producer64 --> input64 --> job
  input64 -. schema .-> input_schema64
  producer65["job_cpp_symbol_index"]
  input65["clangd_tool_io"]
  input_schema65["appsec-review/container-execution/1"]
  producer65 --> input65 --> job
  input65 -. schema .-> input_schema65
  producer66["job_debug_symbol_indexing"]
  input66["handoff"]
  input_schema66["appsec-review/job-handoff/2"]
  producer66 --> input66 --> job
  input66 -. schema .-> input_schema66
  producer67["job_debug_symbol_indexing"]
  input67["normalized_symbols"]
  input_schema67["appsec-review/retrieval-index/2"]
  producer67 --> input67 --> job
  input67 -. schema .-> input_schema67
  producer68["job_debug_symbol_indexing"]
  input68["symbol_coverage"]
  input_schema68["appsec-review/debug-symbol-coverage/1"]
  producer68 --> input68 --> job
  input68 -. schema .-> input_schema68
  producer69["job_debug_symbol_indexing"]
  input69["target_decision"]
  input_schema69["appsec-review/debug-symbol-decision/2"]
  producer69 --> input69 --> job
  input69 -. schema .-> input_schema69
  producer70["job_debug_symbol_indexing"]
  input70["raw_artifact_refs"]
  input_schema70["appsec-review/debug-symbol-inputs/1"]
  producer70 --> input70 --> job
  input70 -. schema .-> input_schema70
  producer71["job_debug_symbol_indexing"]
  input71["reader_executions"]
  input_schema71["appsec-review/container-execution/1"]
  producer71 --> input71 --> job
  input71 -. schema .-> input_schema71
  producer72["job_debug_symbol_indexing"]
  input72["debug_symbol_summary"]
  input_schema72["appsec-review/debug-symbol-indexing/1"]
  producer72 --> input72 --> job
  input72 -. schema .-> input_schema72
  producer73["job_dependency_intelligence"]
  input73["handoff"]
  input_schema73["appsec-review/job-handoff/2"]
  producer73 --> input73 --> job
  input73 -. schema .-> input_schema73
  producer74["job_dependency_intelligence"]
  input74["native_discovery"]
  input_schema74["appsec-review/native-discovery/1"]
  producer74 --> input74 --> job
  input74 -. schema .-> input_schema74
  producer75["job_dependency_intelligence"]
  input75["native_component_curation"]
  input_schema75["appsec-review/native-component-curation/1"]
  producer75 --> input75 --> job
  input75 -. schema .-> input_schema75
  producer76["job_dependency_intelligence"]
  input76["native_metadata_investigation"]
  input_schema76["appsec-review/native-metadata-investigation/1"]
  producer76 --> input76 --> job
  input76 -. schema .-> input_schema76
  producer77["job_dependency_intelligence"]
  input77["native_inference_metrics"]
  input_schema77["appsec-review/native-inference-metrics/1"]
  producer77 --> input77 --> job
  input77 -. schema .-> input_schema77
  producer78["job_dependency_intelligence"]
  input78["native_spdx"]
  input_schema78["SPDX-2.3"]
  producer78 --> input78 --> job
  input78 -. schema .-> input_schema78
  producer79["job_dependency_intelligence"]
  input79["native_sbom_provenance"]
  input_schema79["appsec-review/native-sbom-provenance/1"]
  producer79 --> input79 --> job
  input79 -. schema .-> input_schema79
  producer80["job_dependency_intelligence"]
  input80["native_sbom_metrics"]
  input_schema80["appsec-review/native-sbom-metrics/1"]
  producer80 --> input80 --> job
  input80 -. schema .-> input_schema80
  producer81["job_dependency_intelligence"]
  input81["native_advisory_observations"]
  input_schema81["appsec-review/retrieval-index/2"]
  producer81 --> input81 --> job
  input81 -. schema .-> input_schema81
  producer82["job_dependency_intelligence"]
  input82["native_advisory_lookup"]
  input_schema82["appsec-review/native-advisory-lookup/1"]
  producer82 --> input82 --> job
  input82 -. schema .-> input_schema82
  producer83["job_dependency_intelligence"]
  input83["dependency_context"]
  input_schema83["appsec-review/retrieval-index/2"]
  producer83 --> input83 --> job
  input83 -. schema .-> input_schema83
  producer84["job_dependency_intelligence"]
  input84["scorecard_responses"]
  input_schema84["application/json"]
  producer84 --> input84 --> job
  input84 -. schema .-> input_schema84
  producer85["job_dependency_intelligence"]
  input85["dependency_intelligence_handoff"]
  input_schema85["appsec-review/dependency-intelligence-handoff/1"]
  producer85 --> input85 --> job
  input85 -. schema .-> input_schema85
  producer86["job_evidence_collection"]
  input86["handoff"]
  input_schema86["appsec-review/job-handoff/2"]
  producer86 --> input86 --> job
  input86 -. schema .-> input_schema86
  producer87["job_evidence_collection"]
  input87["static_tool_observations"]
  input_schema87["appsec-review/retrieval-index/2"]
  producer87 --> input87 --> job
  input87 -. schema .-> input_schema87
  producer88["job_evidence_collection"]
  input88["static_tool_evidence"]
  input_schema88["appsec-review/static-tool-evidence/2"]
  producer88 --> input88 --> job
  input88 -. schema .-> input_schema88
  producer89["job_evidence_collection"]
  input89["static_tool_io"]
  input_schema89["appsec-review/container-execution/1"]
  producer89 --> input89 --> job
  input89 -. schema .-> input_schema89
  producer90["job_language_build"]
  input90["handoff"]
  input_schema90["appsec-review/job-handoff/2"]
  producer90 --> input90 --> job
  input90 -. schema .-> input_schema90
  producer91["job_language_build"]
  input91["topology_refinement_inputs"]
  input_schema91["appsec-review/build-topology-refinement/1"]
  producer91 --> input91 --> job
  input91 -. schema .-> input_schema91
  producer92["job_language_build"]
  input92["build_actions"]
  input_schema92["appsec-review/retrieval-index/2"]
  producer92 --> input92 --> job
  input92 -. schema .-> input_schema92
  producer93["job_language_build"]
  input93["jvm_build_actions"]
  input_schema93["appsec-review/retrieval-index/2"]
  producer93 --> input93 --> job
  input93 -. schema .-> input_schema93
  producer94["job_language_build"]
  input94["language_build_receipts"]
  input_schema94["appsec-review/language-build-handoff/2"]
  producer94 --> input94 --> job
  input94 -. schema .-> input_schema94
  producer95["job_language_build"]
  input95["build_workspaces"]
  input_schema95["application/octet-stream"]
  producer95 --> input95 --> job
  input95 -. schema .-> input_schema95
  producer96["job_post_build_security_assessment"]
  input96["handoff"]
  input_schema96["appsec-review/job-handoff/2"]
  producer96 --> input96 --> job
  input96 -. schema .-> input_schema96
  producer97["job_post_build_security_assessment"]
  input97["build_security"]
  input_schema97["appsec-review/retrieval-index/2"]
  producer97 --> input97 --> job
  input97 -. schema .-> input_schema97
  producer98["job_post_build_security_assessment"]
  input98["build_security_documents"]
  input_schema98["appsec-review/post-build-security-assessment/1"]
  producer98 --> input98 --> job
  input98 -. schema .-> input_schema98
  producer99["job_profile_data"]
  input99["handoff"]
  input_schema99["appsec-review/job-handoff/2"]
  producer99 --> input99 --> job
  input99 -. schema .-> input_schema99
  producer100["job_profile_data"]
  input100["profile_data"]
  input_schema100["appsec-review/retrieval-index/2"]
  producer100 --> input100 --> job
  input100 -. schema .-> input_schema100
  producer101["job_profile_data"]
  input101["profile_data_handoff"]
  input_schema101["appsec-review/profile-data-handoff/1"]
  producer101 --> input101 --> job
  input101 -. schema .-> input_schema101
  producer102["job_review_data_indexing"]
  input102["handoff"]
  input_schema102["appsec-review/job-handoff/2"]
  producer102 --> input102 --> job
  input102 -. schema .-> input_schema102
  producer103["job_review_data_indexing"]
  input103["accepted_input_summary"]
  input_schema103["appsec-review/review-data-indexing-inputs/2"]
  producer103 --> input103 --> job
  input103 -. schema .-> input_schema103
  producer104["job_review_data_indexing"]
  input104["cross_domain_links"]
  input_schema104["appsec-review/retrieval-index/2"]
  producer104 --> input104 --> job
  input104 -. schema .-> input_schema104
  producer105["job_review_data_indexing"]
  input105["precomputed_products"]
  input_schema105["appsec-review/retrieval-index/2"]
  producer105 --> input105 --> job
  input105 -. schema .-> input_schema105
  producer106["job_review_data_indexing"]
  input106["derived_checkpoints"]
  input_schema106["appsec-review/derived-shard/1"]
  producer106 --> input106 --> job
  input106 -. schema .-> input_schema106
  producer107["job_review_data_indexing"]
  input107["fts_image_validation"]
  input_schema107["appsec-review/sqlite-fts-validation/1"]
  producer107 --> input107 --> job
  input107 -. schema .-> input_schema107
  producer108["job_review_data_indexing"]
  input108["dataset_audit_report"]
  input_schema108["appsec-review/dataset-inventory/1"]
  producer108 --> input108 --> job
  input108 -. schema .-> input_schema108
  producer109["job_review_data_indexing"]
  input109["coverage_matrices"]
  input_schema109["appsec-review/coverage-matrices/2"]
  producer109 --> input109 --> job
  input109 -. schema .-> input_schema109
  producer110["job_review_data_indexing"]
  input110["dataset_inventory"]
  input_schema110["appsec-review/retrieval-index/2"]
  producer110 --> input110 --> job
  input110 -. schema .-> input_schema110
  producer111["job_review_package_assembly"]
  input111["handoff"]
  input_schema111["appsec-review/job-handoff/2"]
  producer111 --> input111 --> job
  input111 -. schema .-> input_schema111
  producer112["job_review_package_assembly"]
  input112["review_packages"]
  input_schema112["appsec-review/review-package-manifest/2"]
  producer112 --> input112 --> job
  input112 -. schema .-> input_schema112
  producer113["job_review_prioritization"]
  input113["handoff"]
  input_schema113["appsec-review/job-handoff/2"]
  producer113 --> input113 --> job
  input113 -. schema .-> input_schema113
  producer114["job_review_prioritization"]
  input114["priority_items"]
  input_schema114["appsec-review/retrieval-index/2"]
  producer114 --> input114 --> job
  input114 -. schema .-> input_schema114
  producer115["job_review_prioritization"]
  input115["prioritization_documents"]
  input_schema115["appsec-review/review-prioritization/1"]
  producer115 --> input115 --> job
  input115 -. schema .-> input_schema115
  producer116["job_security_tagging"]
  input116["handoff"]
  input_schema116["appsec-review/job-handoff/2"]
  producer116 --> input116 --> job
  input116 -. schema .-> input_schema116
  producer117["job_security_tagging"]
  input117["tag_assignments"]
  input_schema117["appsec-review/tag-assignment/1"]
  producer117 --> input117 --> job
  input117 -. schema .-> input_schema117
  producer118["job_security_tagging"]
  input118["tagging_documents"]
  input_schema118["appsec-review/security-tagging-handoff/1"]
  producer118 --> input118 --> job
  input118 -. schema .-> input_schema118
  producer119["job_source_history_analysis"]
  input119["handoff"]
  input_schema119["appsec-review/job-handoff/2"]
  producer119 --> input119 --> job
  input119 -. schema .-> input_schema119
  producer120["job_source_history_analysis"]
  input120["history_signals"]
  input_schema120["appsec-review/retrieval-index/2"]
  producer120 --> input120 --> job
  input120 -. schema .-> input_schema120
  producer121["job_source_history_analysis"]
  input121["history_documents"]
  input_schema121["appsec-review/source-history-analysis/2"]
  producer121 --> input121 --> job
  input121 -. schema .-> input_schema121
  producer122["job_source_history_analysis"]
  input122["raw_git_history"]
  input_schema122["application/octet-stream"]
  producer122 --> input122 --> job
  input122 -. schema .-> input_schema122
  producer123["job_source_history_analysis"]
  input123["history_tool_io"]
  input_schema123["appsec-review/container-execution/1"]
  producer123 --> input123 --> job
  input123 -. schema .-> input_schema123
  producer124["job_svf_alias_analysis"]
  input124["handoff"]
  input_schema124["appsec-review/job-handoff/2"]
  producer124 --> input124 --> job
  input124 -. schema .-> input_schema124
  producer125["job_svf_alias_analysis"]
  input125["svf_alias_sets"]
  input_schema125["appsec-review/retrieval-index/2"]
  producer125 --> input125 --> job
  input125 -. schema .-> input_schema125
  producer126["job_svf_alias_analysis"]
  input126["svf_alias_scope_coverage"]
  input_schema126["appsec-review/cpp-index-coverage/1"]
  producer126 --> input126 --> job
  input126 -. schema .-> input_schema126
  producer127["job_svf_alias_analysis"]
  input127["svf_alias_summary"]
  input_schema127["appsec-review/svf-alias-analysis-handoff/1"]
  producer127 --> input127 --> job
  input127 -. schema .-> input_schema127
  producer128["job_svf_alias_analysis"]
  input128["svf_alias_raw"]
  input_schema128["application/json"]
  producer128 --> input128 --> job
  input128 -. schema .-> input_schema128
  producer129["job_target_analysis_plan"]
  input129["handoff"]
  input_schema129["appsec-review/job-handoff/2"]
  producer129 --> input129 --> job
  input129 -. schema .-> input_schema129
  producer130["job_target_analysis_plan"]
  input130["planning_feedback_cache"]
  input_schema130["appsec-review/target-analysis-proposal/3"]
  producer130 --> input130 --> job
  input130 -. schema .-> input_schema130
  producer131["job_target_analysis_plan"]
  input131["analysis_plan"]
  input_schema131["appsec-review/retrieval-index/2"]
  producer131 --> input131 --> job
  input131 -. schema .-> input_schema131
  producer132["job_target_analysis_plan"]
  input132["analysis_plan_documents"]
  input_schema132["appsec-review/target-analysis-plan/1"]
  producer132 --> input132 --> job
  input132 -. schema .-> input_schema132
  producer133["job_target_catalog"]
  input133["handoff"]
  input_schema133["appsec-review/job-handoff/2"]
  producer133 --> input133 --> job
  input133 -. schema .-> input_schema133
  producer134["job_target_catalog"]
  input134["target_artifact_inputs"]
  input_schema134["appsec-review/target-artifact-intake/1"]
  producer134 --> input134 --> job
  input134 -. schema .-> input_schema134
  producer135["job_target_catalog"]
  input135["source_files"]
  input_schema135["appsec-review/retrieval-index/2"]
  producer135 --> input135 --> job
  input135 -. schema .-> input_schema135
  producer136["job_target_catalog"]
  input136["declaration_symbols"]
  input_schema136["appsec-review/retrieval-index/2"]
  producer136 --> input136 --> job
  input136 -. schema .-> input_schema136
  producer137["job_target_catalog"]
  input137["components"]
  input_schema137["appsec-review/retrieval-index/2"]
  producer137 --> input137 --> job
  input137 -. schema .-> input_schema137
  producer138["job_target_catalog"]
  input138["target_documents"]
  input_schema138["appsec-review/retrieval-index/2"]
  producer138 --> input138 --> job
  input138 -. schema .-> input_schema138
  producer139["job_target_catalog"]
  input139["build_units"]
  input_schema139["appsec-review/retrieval-index/2"]
  producer139 --> input139 --> job
  input139 -. schema .-> input_schema139
  producer140["job_target_catalog"]
  input140["catalog_documents"]
  input_schema140["appsec-review/target-catalog/1"]
  producer140 --> input140 --> job
  input140 -. schema .-> input_schema140
  producer141["job_test_coverage"]
  input141["handoff"]
  input_schema141["appsec-review/job-handoff/2"]
  producer141 --> input141 --> job
  input141 -. schema .-> input_schema141
  producer142["job_test_coverage"]
  input142["test_coverage"]
  input_schema142["appsec-review/retrieval-index/2"]
  producer142 --> input142 --> job
  input142 -. schema .-> input_schema142
  producer143["job_test_coverage"]
  input143["test_coverage_handoff"]
  input_schema143["appsec-review/test-coverage-handoff/1"]
  producer143 --> input143 --> job
  input143 -. schema .-> input_schema143
  producer144["job_tree_sitter_ast"]
  input144["handoff"]
  input_schema144["appsec-review/job-handoff/2"]
  producer144 --> input144 --> job
  input144 -. schema .-> input_schema144
  producer145["job_tree_sitter_ast"]
  input145["tree_sitter_ast"]
  input_schema145["appsec-review/tree-sitter-normalizer/1"]
  producer145 --> input145 --> job
  input145 -. schema .-> input_schema145
  producer146["job_tree_sitter_ast"]
  input146["tree_sitter_coverage"]
  input_schema146["appsec-review/tree-sitter-ast/1"]
  producer146 --> input146 --> job
  input146 -. schema .-> input_schema146
  producer147["job_tree_sitter_ast"]
  input147["tree_sitter_node_shards"]
  input_schema147["appsec-review/tree-sitter-normalizer/1"]
  producer147 --> input147 --> job
  input147 -. schema .-> input_schema147
  producer148["job_tree_sitter_ast"]
  input148["generated_source_backing"]
  input_schema148["appsec-review/generated-source-backing/1"]
  producer148 --> input148 --> job
  input148 -. schema .-> input_schema148
  producer149["job_tree_sitter_ast"]
  input149["tree_sitter_tool_io"]
  input_schema149["appsec-review/container-execution/1"]
  producer149 --> input149 --> job
  input149 -. schema .-> input_schema149
  producer150["job_document_issue_analysis"]
  input150["handoff"]
  input_schema150["appsec-review/job-handoff/2"]
  producer150 --> input150 --> job
  input150 -. schema .-> input_schema150
  producer151["job_document_issue_analysis"]
  input151["document_issue_ledger"]
  input_schema151["appsec-review/document-issue-ledger/1"]
  producer151 --> input151 --> job
  input151 -. schema .-> input_schema151
  producer152["job_document_issue_analysis"]
  input152["document_drift_issues"]
  input_schema152["appsec-review/document-drift-issue/1"]
  producer152 --> input152 --> job
  input152 -. schema .-> input_schema152
  producer153["job_document_issue_analysis"]
  input153["document_navigation"]
  input_schema153["appsec-review/retrieval-index/2"]
  producer153 --> input153 --> job
  input153 -. schema .-> input_schema153
  producer154["job_cbmc_analysis"]
  input154["handoff"]
  input_schema154["appsec-review/job-handoff/2"]
  producer154 --> input154 --> job
  input154 -. schema .-> input_schema154
  producer155["job_cbmc_analysis"]
  input155["cbmc_results"]
  input_schema155["appsec-review/retrieval-index/2"]
  producer155 --> input155 --> job
  input155 -. schema .-> input_schema155
  producer156["job_cbmc_analysis"]
  input156["cbmc_coverage"]
  input_schema156["appsec-review/retrieval-index/2"]
  producer156 --> input156 --> job
  input156 -. schema .-> input_schema156
  producer157["job_cbmc_analysis"]
  input157["cbmc_summary"]
  input_schema157["appsec-review/cbmc-summary/1"]
  producer157 --> input157 --> job
  input157 -. schema .-> input_schema157
  producer158["job_independent_review_club"]
  input158["handoff"]
  input_schema158["appsec-review/job-handoff/2"]
  producer158 --> input158 --> job
  input158 -. schema .-> input_schema158
  producer159["job_independent_review_club"]
  input159["club_board_and_coverage"]
  input_schema159["appsec-review/independent-club-board/1"]
  producer159 --> input159 --> job
  input159 -. schema .-> input_schema159
  producer160["job_independent_review_club"]
  input160["autonomous_followup_ledger"]
  input_schema160["appsec-review/independent-club-followup-ledger/1"]
  producer160 --> input160 --> job
  input160 -. schema .-> input_schema160
  producer161["job_independent_review_club"]
  input161["verifier_handoffs"]
  input_schema161["appsec-review/independent-club-verifier-handoff/1"]
  producer161 --> input161 --> job
  input161 -. schema .-> input_schema161
  producer162["job_independent_review_club"]
  input162["club_accounting_and_metrics"]
  input_schema162["appsec-review/independent-club-accounting/1"]
  producer162 --> input162 --> job
  input162 -. schema .-> input_schema162
  output0["accepted_scope"]
  output_schema0["appsec-review/inference-review-accepted-scope/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["attack_chains"]
  output_schema1["appsec-review/attack-chain-manifest/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["bounded_club_records"]
  output_schema2["application/json"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["bounded_club_report"]
  output_schema3["appsec-review/bounded-club-report/1"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["claim_ledger"]
  output_schema4["appsec-review/ledger-event/1"]
  job --> output4
  output4 -. schema .-> output_schema4
  output5["independent_club_verification"]
  output_schema5["appsec-review/independent-club-verification/1"]
  job --> output5
  output5 -. schema .-> output_schema5
  output6["lead_triage"]
  output_schema6["application/json"]
  job --> output6
  output6 -. schema .-> output_schema6
  output7["review_audit_continuations"]
  output_schema7["application/x-ndjson"]
  job --> output7
  output7 -. schema .-> output_schema7
  output8["review_audit_metadata"]
  output_schema8["appsec-review/review-audit-publication/1"]
  job --> output8
  output8 -. schema .-> output_schema8
  output9["review_cells"]
  output_schema9["appsec-review/cell-attempt-receipt/1"]
  job --> output9
  output9 -. schema .-> output_schema9
  output10["review_decision_audit"]
  output_schema10["appsec-review/review-audit-manifest/1"]
  job --> output10
  output10 -. schema .-> output_schema10
  output11["review_decision_bases"]
  output_schema11["appsec-review/decision-basis/1"]
  job --> output11
  output11 -. schema .-> output_schema11
  output12["review_decisions"]
  output_schema12["appsec-review/review-decision/1"]
  job --> output12
  output12 -. schema .-> output_schema12
  output13["review_packages"]
  output_schema13["appsec-review/review-package/7"]
  job --> output13
  output13 -. schema .-> output_schema13
  output14["review_verification_coverage"]
  output_schema14["appsec-review/verification-coverage/1"]
  job --> output14
  output14 -. schema .-> output_schema14
  output15["scores_and_findings"]
  output_schema15["appsec-review/finding-package/2"]
  job --> output15
  output15 -. schema .-> output_schema15
```

<!-- generated:end -->

## Process

See the [job handler](../../src/appsec_review/jobs/job_inference_security_review/job.py),
[team handler](../../src/appsec_review/jobs/job_inference_security_review/teams.py),
[deterministic stages](../../src/appsec_review/jobs/job_inference_security_review/stages.py) and
[adjudication table implementation](../../src/appsec_review/review/adjudication.py).

### `scope`

1. In `scope.accept_manifest`, verify the accepted retrieval manifest and every bound shard.
   Reject evaluator-root input, remove target-owned agent-guidance identities from cell scope, and
   classify each accepted source file's `disposition` (`test`, `vendored`, `generated`, `example`
   or `first_party`) against `settings.source_dispositions`.
2. In `scope.assemble_scope`, retain components, source/build languages, deterministically ordered
   `evidence_map` tuples and upstream scope gaps. Freeze the manifest hash for all subsequent work.

### `triage`

1. In `triage.lead_severity`, apply `scope_leads` (`source_dispositions` and
   `lead_filters.stylistic`) before model triage and leave reported scanner severity intact. If
   configured off, publish the disabled triage record without invoking a model.
2. Otherwise collect in-scope unknown-severity leads, resolve bounded accepted source lines and run the
   audited severity triager with pinned CWE context and guidance.
3. Reuse only valid triage receipts. Unresolved leads stay unknown with a named coverage gap;
   triage affects routing, not claim confirmation.

### `packages`

Before lane assembly, `packages.plan_hunt_campaign` builds a bounded attack-surface brief from
accepted scope, leads, functions and entry points. A tool-free planner assigns missions and
priorities within the configured area/agent budget. Invalid, empty or unavailable plans fall
back to deterministic rank with `hunt_plan_unavailable:<code>`. The accepted plan orders hunt
selection in both lane manifests; `hunt_max_units` still caps packages, and unassigned/not-reached
areas remain coverage gaps. A mission is routing context, never evidence or a retrieval grant.

1. In `packages.assemble_lead_packages` and `packages.assemble_hunt_packages`, assemble the
   same accepted scope into separate lane manifests and select each lane's packages. Operation
   discovery (`graph_operations`) excludes `entry_point`/`sink_site` facts in non-`first_party`
   sources with one `skipped` behavior gap per disposition. Hunt unit assembly restricts candidate
   units to `first_party` files, writes unit-wide context, `unit-facets/2` and
   `hunt-facet-obligations/1` once per hunted unit under `unit-context/<sha256>.json`
   (`package-unit-context/2`), and references it by SHA-256 from each hunt partition
   (`appsec-review/review-package/7`, `package-view/5`); lead assembly records observations on
   non-`first_party` files and `lead_filters.stylistic` rules under `outside_review_scope` with
   explicit `exclusion` provenance, `source_dispositions` and `counts.dispositions`
   ([review scope](inference-security-review.md#review-scope-source-dispositions-and-stylistic-observations)).
2. Bind bounded source slices, lead-family admission, operation questions and any admitted
   generated model context. Routing context does not replace original source/tool evidence.
3. Rank lead packages by effective severity and hunt packages by unit position (`review-unit-rank/5`,
   including `exposure:client-facing` and `trust:user-tainted` facet weights); retain caps,
   exclusions, missing strategy/specialist inputs and fallback scope.
4. Bind package content, dependency shard identities, assembly/admissibility/predicate-policy
   versions and accepted CWE set. Missing/stale CWE reference retains a fallback gap.
   Lead admission uses the configured reported/assessed severity basis (default `either`,
   critical/high, plus the KEV exception). Same-site leads can share a bounded cluster;
   `excluded-leads.json` retains omitted leads and their reasons rather than losing them at
   admission. Exact accepted CBMC seed context remains indirect bounded-analysis evidence.

### `lead_review`

1. In `lead_review.teams`, commission packages in canonical order under the run-wide team semaphore,
   lane allocation and job/package budgets.
2. Run the configured red-team lenses, normalize proposals and evidence, and apply package-local
   admission/caps. Re-resolve every cited relation through its capability.
3. For each admitted claim, run the configured refuters plus a blind independent
   verifier with only the claim identity and original admissible context.
4. For policy-selected claims, run judges over anonymized, deterministically ordered red/blue
   positions. Judges record verdicts and relations but do not set claim state.
5. Account for bounded rounds, follow-up evidence requests, unlaunched work and every terminal
   cell. Seal the lane ledger and retained PoC bases/chain seeds. Handled failures can become
   gaps only while the runtime permits continuation; integrity failures propagate.

Defaults select one round, one analyst, one refuter and one verifier per team, with the verifier
using its own model profile. A configured later evidence round resolves pending obligations only
against already admitted package entities, retaining accepted shard/content identities and
fulfilled/unfulfilled accounting. Delivery of a citation is not satisfaction of its predicate.

### `hunt_review`

1. In `hunt_review.teams`, use the bounded `(strategy, persona)` hunt panel instead of the lead
   lane's red lenses. Keep operation/site scope and routing/coverage gaps explicit.
2. Normalize discovered hypotheses and apply hunt admission before launching the same blue,
   blind-verifier and selected-judge sequence.
3. Record explored, omitted, failed and no-claim work without claiming whole-file coverage.
   Seal the independent lane shard; the two lane units may execute concurrently.
   Concurrent lane B does not receive lane A's sealed claims; same-defect proposals reconcile
   at merge rather than forcing sequential review.

### `merge`

1. In `merge.claims`, verify both lane shards and package/entity memberships.
2. Merge normalized claims deterministically, recording duplicate proposal counts, possible
   duplicates, scope entities and verifier-independence records. Do not merge claims merely
   because their prose sounds similar.
3. Resolve affected entities through accepted source locations. A symbol inside a package's
   source file remains in scope even if its ID was not listed explicitly. A claim outside its
   proposing packages can be rehomed to an existing owning package with recorded provenance;
   unowned claims remain out of scope. This changes neither retrieval grants nor predicates.

### `adjudicate`

1. In `adjudicate.apply_policy`, require the merged ledger head to match the verified projection.
2. Apply the ordered policy: duplicate, out-of-scope, unresolved contradiction, direct
   contradiction, fully satisfied required predicates with independent verification, partial
   support, or insufficient evidence. When `settings.warrant_policy.enabled` is true (default
   `false`), enforce `predicate-warrant/1` subject/sink/operand/config binding (`WARRANT_POLICY_SHA256`)
   across R5 contradiction and required-predicate evaluation and record warrant continuations for
   `decision_audit`.
3. Only the full direct-predicate/independence condition yields `confirmed`. Partial support is
   `supported`; missing direct evidence and unresolved contradictions remain explicit gaps.
   Judge verdicts do not override this table.
4. Append deterministic transitions/adjudications to a sealed ledger shard.

### `scoring`

1. In `scoring.score_claims`, score supported/confirmed claims with registered deterministic
   providers using re-resolved evidence factors and accepted tags.
2. Keep unknown factors, provider gaps and pinned CWE-class impact/reference limitations.
   Advisory CVSS/KEV context is not a target-specific exploit assessment; EPSS is not a scoring input.
3. Retain score packages and ledger events. A score does not alter claim state or fill missing
   evidence; final ship-block policy is evaluated separately.

### `attack_chains`

1. The stable `attack_chains.compose_candidates` unit checks only existing, adjudicated findings'
   cited `dataflow_path` facts. It re-resolves the original content hash and reads ordered steps
   from the pinned graph shard. It does not expand pairs, use seed hints, or launch a composer.
2. The `refute_edges` / `verify_weakest_links` unit IDs remain for the existing job contract. The
   deterministic checker records a contradictory endpoint only for an explicit recorded sink
   mismatch; absent anchors and conflicting evidence are limitations, not proof of refutation.
3. Publish the bounded static assessments in `finding_paths` on the protected chain manifest.
   Do not change claim state, severity or ship-block policy. Historical chain items are still
   verifiable under their original receipt and ledger contracts.

### `completeness`

1. In `completeness.audit`, record below-cutoff units, producer gaps, lead admission omissions and
   CWE-reference limitations.
2. Reconcile expected cells, terminal records and claims against the merged ledger. Prove exact
   chain-cell accounting separately, then exclude chain cells and chain gaps from base-review
   completeness. Compute the hunt coverage matrix and incomplete-gap ratio; a violated account
   is not clean completion.
3. Verify chain publication and pin ledger/projection hashes. Emit `COMPLETE`, `DEGRADED` or
   `EMPTY` review status from accounting, not from whether any model returned plausible prose.

### `publication`

1. In `publication.publish_claim_ledger`, reverify accepted scope, package manifests, sealed
   shards and retained cell receipts. Require audited ledger/projection hashes to agree and
   write canonical ledger and projection bytes.
2. In `publication.publish_handoff`, re-audit exact accounting and require the published ledger
   bytes to reproduce from its shards. Validate findings/scores/coverage/chain references.
3. Publish finding packages only for supported/confirmed claims; label supported packages
   `not_independently_confirmed`. Partition confirmed packages into remediation intake and
   supported packages into verification backlog.
4. Evaluate ship-block policy from accepted state, scores, references and verifier distinctness.
   Preserve pending/unrated decisions. Separately select PoC candidates from eligible judge
   verdicts, configured technical-severity ratings and bases with resolving entry/path identities;
   neither selection nor judge agreement confirms a claim.
5. Write the original inner review handoff with both lane-manifest hashes, ledger/projection,
   coverage, scores, findings, chain manifest, triage summary and gaps.
6. Verify the executing attempt, accepted scope and full frozen-configuration identity.
   Project the protected decision audit from the existing lead, proposal, cell, adjudication
   and finding records without another model call or changes to the original decisions.
   Cell execution is its own stage; an execution result is not a fabricated semantic verdict.
7. Publish the audit descriptor, manifest, bounded record shards and reference continuations
   under `artifacts/decision-audit/`. Return the existing `metadata_path` plus explicit artifact
   and attempt-owned source pins for common publication; upstream reads are not re-owned outputs.
   Disabled or capacity/input-unavailable projection produces a policy-bound unavailable
   descriptor, never invented records. Integrity failures reject the outer job publication.

## Dataflow

```mermaid
flowchart LR
  job["job_inference_security_review"] --> scope["scope.accept_manifest / scope.assemble_scope"]
  indexes["job_review_data_indexing / precomputed_products"] --> scope
  scope --> triage["triage.lead_severity"]
  triage --> plan["packages.plan_hunt_campaign: bounded routing or rank fallback"]
  plan --> lp["packages.assemble_lead_packages"]
  plan --> hp["packages.assemble_hunt_packages"]
  lp --> lead["lead_review.teams"]
  hp --> hunt["hunt_review.teams"]
  lead --> merge["merge.claims"]
  hunt --> merge
  merge --> policy["adjudicate.apply_policy"]
  policy --> score["scoring.score_claims"]
  score --> fpaths["attack_chains: deterministic finding_paths static path verification"]
  fpaths --> chains["attack_chains: model-free chain manifest publication"]
  chains --> complete["completeness.audit"]
  complete --> ledger["publication.publish_claim_ledger"]
  ledger --> publish["publication.publish_handoff"]
  publish --> outputs["claim_ledger / scores_and_findings / attack_chains"]
  publish --> audit["Model-free decision audit after original inner handoff"]
  audit --> auditout["Protected descriptor / manifest / records / continuations"]
  auditout --> readers["Opted-in gate / dossier; bounded operator CLI"]
  audit -. "capacity or missing input" .-> unavailable["Policy-bound unavailable descriptor"]
  audit -. "integrity failure" .-> reject
  lead -. "cell / evidence / budget gaps" .-> gaps["ledger gaps"]
  hunt -. "coverage / routing gaps" .-> gaps
  fpaths -. "unresolved / sink-mismatch path limitations" .-> gaps
  chains -. "historical ledger replay only; no active LLM chain cells" .-> complete
  gaps --> complete
  publish -. "integrity / accounting failure" .-> reject["reject publication"]
```

`attack_chains` contains the three exact units described above. Cell capabilities enforce
[accepted input/read boundaries](../architecture/job-input-contracts.md#admission-and-read-receipts)
and [bounded retrieval](../architecture/python-and-retrieval.md#query-boundary).
Generated maps can suggest questions but cannot satisfy predicates merely by being accepted.

## Gaps

Review ledger gaps use the domain `GapClass` taxonomy; they are **not** `producer-gap/1` code
values. Handler summaries still use legacy strings without a supplied retryability field.
Use [canonical outcomes](../architecture/job-interchange.md#the-control-layer-beneath-the-envelope)
for producer counting and the bound ledger for detailed cell/claim/predicate coverage.

| Emitted class or summary | Scope and walk meaning |
| --- | --- |
| `worker_gap`, `schema_error`, `authority_error`, `budget_gap` | Failed, invalid, refused or unlaunched cell/claim; terminal accounting does not mean investigation succeeded. |
| `routing_gap`, `coverage_gap` | Missing stack/persona/source strategy, specialist, below-hunt cutoff, admission omission, bounded rounds/follow-ups or upstream coverage. |
| `evidence_gap` | Unresolved/ambiguous citation, missing direct predicate evidence or unresolved contradiction. |
| `independence_gap` | Required verification independence was not established. |
| `score_gap` | Missing provider/factor evidence; do not map unrated to low severity. |
| `chain_gap` | Chain proposal/challenge/weakest-link coverage is qualified or incomplete. |
| `lead_triage`, `cwe_reference`, lane gap counts, `review_incomplete`, accounting violations, non-`COMPLETE` status | Handler summaries of unresolved severity/reference/lane/completeness facts; resolve to underlying receipts, not duplicate gap counts. |
| `decision_audit_capacity_exceeded`, `decision_audit_input_unavailable` | Protected trace projection is unavailable; the handler retains a descriptor and reports the limitation without changing existing finding decisions. |

The taxonomy also contains PoC-policy/execution and blocking integrity/publication classes; their
existence does not mean this job ran PoCs. Integrity errors block publication rather than being
accepted coverage. With the opt-in [first-error execution controller](../../src/appsec_review/runtime/execution_safety.py)
active, failure reporting raises `ReviewStopped` rather than continuing through the ordinary
lane-failure gap branch. Cancellation/admission refusal is not successful coverage.
Every unexpected canonical or ledger cause stops the walk.

[T-150](../TODO.md) is implemented as protected operational traceability, not new evidence or a
worker/MCP grant. Policy-disabled audit publication is explicitly unavailable but adds no audit
failure gap. Historical missing declarations are `legacy_unrecorded` to opted-in consumers;
present invalid declarations or unbound bytes fail verification. [T-151–T-156](../TODO.md)
remain separate operation/evidence/coverage and stage-loss work.

## Acceptance

1. **A. Inputs:** Compare claim pins and accepted manifest/shards with scope and both lane package
   manifests, including frozen `source_dispositions` and `lead_filters` snapshots. Verify
   evidence-rule, guidance, CWE/reference and any generated-model bindings; distinguish supplied
   context from actual cell read receipts.
2. **B. Independent comparison:** Independently enumerate accepted scanner leads, `counts.dispositions`,
   `outside_review_scope` exclusions (`test`, `vendored`, `generated`, `example`, `stylistic`),
   admission partitions, `first_party` hunt units/operation anchors and expected cells. Reconcile launched/reused/
   unlaunched/terminal cells, no-claim work, proposals, duplicates and ledger claims. Resolve
   sampled finding predicates to original source/tool artifacts, recompute adjudication and
   scoring/ship-block partitions, and verify supported versus confirmed versus PoC-candidate
   memberships without using an answer key. Compare each audit population's expected, emitted,
   omitted and unavailable accounting separately against those original inputs and confirm that
   audit projection did not alter findings, scores or eligibility.
3. **C. Gaps:** Group canonical outcomes and then ledger gaps by class/subject/predicate; compare
   coverage-matrix cells, omissions and incomplete ratio with independent input counts.
   `EMPTY` or `DEGRADED` is not clean. Record every accepted cost and stop on unexpected causes.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace with
   both package-manifest hashes, ledger/projection heads, finding/score/chain identities,
   lane/cell partitions and coverage. Record unverified investigation quality separately;
   a structural accounting pass is not findings-quality validation.

## Resume and invalidation

Job is the atomic recovery boundary: an accepted review is reused only as a whole when accepted
upstream handoffs, configuration (up to compatible `[operational.*]` tuning), dataset contract, and
implementation/schema/validation identities match, whereas any failed, invalidated, or forced
review re-executes all triage, hunting, package adjudication, deterministic `finding_paths`,
`attack_chains`, and audit publication steps in a fresh `attempts/<attempt_id>/` workspace without
salvaging individual failed or prior-attempt model cells. Within an attempt, cell provenance binds
semantic package content, dependency shards, lane, claim, role/persona/stack/strategy, task input,
round/delta, readable evidence, guidance, model, capabilities, budgets, output schema and validator
versions; bounded within-attempt blue-cell memoization never shares prior answers with blind
verifiers or judges, and `attack_chains` runs deterministically without model cells (replaying
historical chain cells only when auditing legacy ledgers).

Audit settings retain their own frozen policy identity within the resolved configuration; the
sidecar binds the original inner handoff and source references while the accepted publication pins
the sidecar and its source closure
([audit contract](../architecture/triage-verifier-enhancement.md#t-150-implementation-decisions-2026-11-13)).
See [Wave 1 resumability](../architecture/jobs-and-runtime.md#wave-1-resumability),
[job-local operational tuning](job-tuning.md) and [inference-security-review](../architecture/inference-security-review.md#tuning-and-whole-job-recovery-job_inference_security_review).
## Model usage

[lead_triager](../generated/guidance.md#roles-lead_triager) uses
[generalist](../generated/guidance.md#personas-generalist) for unknown-severity routing.
[red_team_analyst](../generated/guidance.md#roles-red_team_analyst) uses the package's routed
persona/stack for lead lenses; [hypothesis_hunter](../generated/guidance.md#roles-hypothesis_hunter)
uses deterministic strategy/persona panel pairs for hunts. Selection follows accepted CWE/tags,
languages and available sources, not an arbitrary “security reviewer” persona.

[blue_team_refuter](../generated/guidance.md#roles-blue_team_refuter) challenges effective controls
and reachability. [independent_verifier](../generated/guidance.md#roles-independent_verifier)
uses a fresh blind context; model distinctness is measured separately.
[adjudication_judge](../generated/guidance.md#roles-adjudication_judge) uses the generalist
viewpoint to assess anonymized positions, without state authority.
Active `attack_chains` execution runs model-free deterministic `finding_paths` static path
verification on the `application` pool without `max_challenge_cells`, `max_queries`, or `max_turns`
settings; [attack_chain_analyst](../generated/guidance.md#roles-attack_chain_analyst) and the chain
refuter/verifier tasks remain registered only for historical ledger/receipt verification, alongside
deterministic adjudication, scoring and completeness.

Exact personas and strategies are recorded in routing/cell receipts and selected through
[guidance procedures](../architecture/guidance-procedures.md#selection-and-provenance).
The [worker contract](../architecture/worker-prompt-contracts.md#dispatch-inventory) and cell
capability, not role prose, determine available evidence and permitted operations.

### Reading cell receipts

Use the admission summary to distinguish a tool the role never had from one removed for
lack of populated data. Compare `candidate_tool_count`, `admitted_tool_count`, and sorted
`omitted_unavailable_tools` with `dataset_availability_counts`, `query_sources`,
`attached_skills`, and `query_procedures`. These describe the grant, not actual tool use.

For a query call, distinguish a core timeout from an empty successful result. `gaps_truncated`
means the gap list was bounded; `oversized_item` and `narrowing_hint_emitted` describe the
result-size limit. Nonzero `capture_bytes_omitted` and `qualifiers_omitted` total the reported
omissions on returned syntax rows. Durations and cache warmth do not identify evidence.
Verifier attempts distinguish resolved evidence citations from gap citations (`X*`) and
record whether a declared conclusion was downgraded to `insufficient_evidence`. Gap citations
describe missing support, never positive evidence. The verifier result schema is unchanged.
