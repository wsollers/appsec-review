---
title: "dossier_publication"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_dossier_publication"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# dossier_publication

## Purpose

Produce protected developer dossiers for every accepted confirmed finding and, separately, every
accepted PoC outcome. Rendering preserves evidence, qualification, remediation and chain context;
it neither confirms supported findings nor converts compile-only artifacts into runtime proof.
The final publication gate certifies these dossiers later; dossiers do not consume that gate.

<!-- generated:begin job=job_dossier_publication -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

dossier_publication

Job: `job_dossier_publication`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `lifecycle` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_dossier_publication/job.py#L646) |
| `dossiers` | `dossiers.create` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_dossier_publication/job.py#L639) |
| `load` | `load.verify_inputs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_dossier_publication/job.py#L300) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | current_out | required | reject |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_binary_evidence_indexing` | `binary_functions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_binary_evidence_indexing` | `binary_pseudo_c` | `appsec-review/binary-source-backing/1` | current_out | optional | gap |
| `job_binary_evidence_indexing` | `binary_evidence_summary` | `appsec-review/binary-evidence-index/1` | current_out | required | reject |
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
| `job_change_context_analysis` | `change_context` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_change_context_analysis` | `change_context_documents` | `appsec-review/change-context-analysis/1` | current_out | required | reject |
| `job_change_context_analysis` | `operator_exports` | `application/json` | current_out | optional | gap |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_documents` | `appsec-review/ci-configuration-analysis-handoff/1` | current_out | required | reject |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_clang_static_analysis` | `clang_static_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | current_out | required | reject |
| `job_code_graph_index` | `alternate_cpg_index` | `appsec-review/alternate-cpg/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_predecessor_import` | `appsec-review/codeql-predecessor-import/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_graph_export` | `appsec-review/codeql-graph-export/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | current_out | required | reject |
| `job_cpg_analysis` | `cpg_graph_coverage` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpg_analysis` | `cpg_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_symbol_index` | `clangd_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_symbol_index` | `clangd_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_debug_symbol_indexing` | `normalized_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_debug_symbol_indexing` | `symbol_coverage` | `appsec-review/debug-symbol-coverage/1` | current_out | required | reject |
| `job_dependency_intelligence` | `native_advisory_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_library_reachability` | `library_reachability_observations` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_dependency_intelligence` | `dependency_context` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_dependency_intelligence` | `dependency_intelligence_handoff` | `appsec-review/dependency-intelligence-handoff/1` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_post_build_security_assessment` | `build_security_documents` | `appsec-review/post-build-security-assessment/1` | current_out | required | reject |
| `job_profile_data` | `profile_data` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_profile_data` | `profile_data_handoff` | `appsec-review/profile-data-handoff/1` | current_out | required | reject |
| `job_review_data_indexing` | `accepted_input_summary` | `appsec-review/review-data-indexing-inputs/2` | current_out | required | reject |
| `job_review_data_indexing` | `cross_domain_links` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_review_data_indexing` | `precomputed_products` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_review_data_indexing` | `index_manifest` | `appsec-review/retrieval-manifest/2` | current_out | required | reject |
| `job_review_data_indexing` | `validation_snapshot` | `appsec-review/validation-snapshot/2` | current_out | optional | gap |
| `job_review_prioritization` | `priority_items` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_review_prioritization` | `prioritization_documents` | `appsec-review/review-prioritization/1` | current_out | required | reject |
| `job_security_tagging` | `tag_assignments` | `appsec-review/tag-assignment/1` | current_out | required | reject |
| `job_security_tagging` | `tagging_documents` | `appsec-review/security-tagging-handoff/1` | current_out | required | reject |
| `job_source_history_analysis` | `history_signals` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | current_out | required | reject |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_svf_alias_analysis` | `svf_alias_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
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
| `job_threat_model_generation` | `generated_dfd` | `appsec-review/generated-dfd/1` | current_out | required | reject |
| `job_threat_model_generation` | `generated_threat_model` | `appsec-review/generated-threat-model/2` | current_out | required | reject |
| `job_threat_model_generation` | `generated_model_evidence` | `appsec-review/generated-model-evidence/1` | current_out | required | reject |
| `job_threat_model_generation` | `generated_model_views` | `text/markdown` | current_out | optional | gap |
| `job_threat_model_generation` | `generated_tm7` | `application/xml+tm7` | current_out | optional | gap |
| `job_threat_model_generation` | `generated_otm` | `otm/0.2.0` | current_out | optional | gap |
| `job_threat_model_generation` | `generated_sarif` | `application/sarif+json;version=2.1.0` | current_out | optional | gap |
| `job_threat_model_generation` | `threat_model_documents` | `appsec-review/threat-model-generation/1` | current_out | required | reject |
| `job_threat_model_generation` | `threat_model_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | current_out | optional | gap |
| `job_inference_security_review` | `accepted_scope` | `appsec-review/inference-review-accepted-scope/1` | current_out | required | reject |
| `job_inference_security_review` | `lead_triage` | `application/json` | current_out | optional | gap |
| `job_inference_security_review` | `review_packages` | `appsec-review/review-package/7` | current_out | optional | gap |
| `job_inference_security_review` | `review_cells` | `appsec-review/cell-attempt-receipt/1` | current_out | optional | gap |
| `job_inference_security_review` | `claim_ledger` | `appsec-review/ledger-event/1` | current_out | required | reject |
| `job_inference_security_review` | `attack_chains` | `appsec-review/attack-chain-manifest/1` | current_out | optional | gap |
| `job_inference_security_review` | `scores_and_findings` | `appsec-review/finding-package/2` | current_out | required | reject |
| `job_inference_security_review` | `independent_club_verification` | `appsec-review/independent-club-verification/1` | current_out | optional | gap |
| `job_inference_security_review` | `issue_gate` | `appsec-review/issue-gate/1` | current_out | optional | gap |
| `job_inference_security_review` | `review_audit_metadata` | `appsec-review/review-audit-publication/1` | current_out | optional | gap |
| `job_inference_security_review` | `review_decision_audit` | `appsec-review/review-audit-manifest/1` | current_out | optional | gap |
| `job_inference_security_review` | `review_decisions` | `appsec-review/review-decision/1` | current_out | required | reject |
| `job_inference_security_review` | `review_verification_coverage` | `appsec-review/verification-coverage/1` | current_out | optional | gap |
| `job_inference_security_review` | `review_decision_bases` | `appsec-review/decision-basis/1` | current_out | optional | gap |
| `job_inference_security_review` | `review_audit_continuations` | `application/x-ndjson` | current_out | optional | gap |
| `job_poc_generation` | `poc_generation_summary` | `appsec-review/poc-generation-handoff/2` | current_out | required | reject |
| `job_poc_generation` | `poc_writer_cells` | `appsec-review/poc-writer-receipt/1` | current_out | optional | gap |
| `job_poc_generation` | `poc_reproducers` | `appsec-review/poc-provenance/2` | current_out | optional | gap |
| `job_remediation_planning` | `remediation_planning_summary` | `appsec-review/remediation-planning/1` | current_out | required | reject |
| `job_remediation_planning` | `remediation_proposals` | `appsec-review/remediation-plan/1` | current_out | optional | gap |
| `job_remediation_validation` | `remediation_validation_summary` | `appsec-review/remediation-validations/1` | current_out | required | reject |
| `job_remediation_validation` | `remediation_validation_receipts` | `appsec-review/remediation-validation/1` | current_out | optional | gap |
| `job_lean_finding_verification` | `lean_finding_verification_summary` | `appsec-review/lean-finding-verification-summary/1` | current_out | optional | gap |
| `job_lean_finding_verification` | `lean_finding_results` | `appsec-review/lean-finding-result/1` | current_out | optional | gap |
| `job_lean_finding_verification` | `lean_finding_witnesses` | `appsec-review/lean-counterexample-witness/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `dossier_publications` | `acceptance` | `appsec-review/dossier-publication/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_dossier_publication/test_dossier_review_chain.py` |
| live | `tests/integration/test_dossier_live.py` |
| unit | `tests/test_dossier_publication.py`<br>`tests/test_dossiers.py`<br>`tests/unit/job_dossier_publication/test_coverage_edges.py`<br>`tests/unit/review_decision_audit_consumers/test_dossier.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_remediation_validation`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_dossier_publication"]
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
  producer5["job_binary_evidence_indexing"]
  input5["binary_functions"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_binary_evidence_indexing"]
  input6["binary_pseudo_c"]
  input_schema6["appsec-review/binary-source-backing/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_binary_evidence_indexing"]
  input7["binary_evidence_summary"]
  input_schema7["appsec-review/binary-evidence-index/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_cbmc_analysis"]
  input8["cbmc_plan"]
  input_schema8["appsec-review/cbmc-plan/1"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_cbmc_analysis"]
  input9["cbmc_results"]
  input_schema9["appsec-review/retrieval-index/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_cbmc_analysis"]
  input10["cbmc_coverage"]
  input_schema10["appsec-review/retrieval-index/2"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_cbmc_analysis"]
  input11["cbmc_summary"]
  input_schema11["appsec-review/cbmc-summary/1"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_cbmc_analysis"]
  input12["cbmc_raw"]
  input_schema12["application/octet-stream"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_esbmc_analysis"]
  input13["esbmc_plan"]
  input_schema13["appsec-review/esbmc-plan/1"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_esbmc_analysis"]
  input14["esbmc_results"]
  input_schema14["appsec-review/retrieval-index/2"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_esbmc_analysis"]
  input15["esbmc_coverage"]
  input_schema15["appsec-review/retrieval-index/2"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_esbmc_analysis"]
  input16["esbmc_summary"]
  input_schema16["appsec-review/esbmc-summary/1"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_esbmc_analysis"]
  input17["esbmc_raw"]
  input_schema17["application/octet-stream"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_change_context_analysis"]
  input18["change_context"]
  input_schema18["appsec-review/retrieval-index/2"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_change_context_analysis"]
  input19["change_context_documents"]
  input_schema19["appsec-review/change-context-analysis/1"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_change_context_analysis"]
  input20["operator_exports"]
  input_schema20["application/json"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_ci_configuration_analysis"]
  input21["ci_observations"]
  input_schema21["appsec-review/retrieval-index/2"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_ci_configuration_analysis"]
  input22["ci_findings"]
  input_schema22["appsec-review/retrieval-index/2"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_ci_configuration_analysis"]
  input23["ci_documents"]
  input_schema23["appsec-review/ci-configuration-analysis-handoff/1"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_clang_static_analysis"]
  input24["clang_static_observations"]
  input_schema24["appsec-review/retrieval-index/2"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_clang_static_analysis"]
  input25["clang_static_scope_coverage"]
  input_schema25["appsec-review/cpp-index-coverage/1"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_code_graph_index"]
  input26["code_graph_facts"]
  input_schema26["appsec-review/graph-fact/1"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_code_graph_index"]
  input27["alternate_cpg_index"]
  input_schema27["appsec-review/alternate-cpg/1"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  producer28["job_codeql_analysis"]
  input28["codeql_predecessor_import"]
  input_schema28["appsec-review/codeql-predecessor-import/1"]
  producer28 --> input28 --> job
  input28 -. schema .-> input_schema28
  producer29["job_codeql_analysis"]
  input29["codeql_graph_export"]
  input_schema29["appsec-review/codeql-graph-export/1"]
  producer29 --> input29 --> job
  input29 -. schema .-> input_schema29
  producer30["job_codeql_analysis"]
  input30["codeql_observations"]
  input_schema30["appsec-review/codeql-sarif-normalizer/4"]
  producer30 --> input30 --> job
  input30 -. schema .-> input_schema30
  producer31["job_codeql_analysis"]
  input31["codeql_plan_and_summary"]
  input_schema31["appsec-review/codeql-analysis-handoff/1"]
  producer31 --> input31 --> job
  input31 -. schema .-> input_schema31
  producer32["job_cpg_analysis"]
  input32["cpg_graph_coverage"]
  input_schema32["appsec-review/retrieval-index/2"]
  producer32 --> input32 --> job
  input32 -. schema .-> input_schema32
  producer33["job_cpg_analysis"]
  input33["cpg_scope_coverage"]
  input_schema33["appsec-review/cpp-index-coverage/1"]
  producer33 --> input33 --> job
  input33 -. schema .-> input_schema33
  producer34["job_cpp_compiled_analysis"]
  input34["cpp_build_graph"]
  input_schema34["appsec-review/retrieval-index/2"]
  producer34 --> input34 --> job
  input34 -. schema .-> input_schema34
  producer35["job_cpp_compiled_analysis"]
  input35["clang_ast"]
  input_schema35["appsec-review/retrieval-index/2"]
  producer35 --> input35 --> job
  input35 -. schema .-> input_schema35
  producer36["job_cpp_compiled_analysis"]
  input36["llvm_ir"]
  input_schema36["appsec-review/retrieval-index/2"]
  producer36 --> input36 --> job
  input36 -. schema .-> input_schema36
  producer37["job_cpp_compiled_analysis"]
  input37["infer_observations"]
  input_schema37["appsec-review/retrieval-index/2"]
  producer37 --> input37 --> job
  input37 -. schema .-> input_schema37
  producer38["job_cpp_compiled_analysis"]
  input38["binary_symbols"]
  input_schema38["appsec-review/retrieval-index/2"]
  producer38 --> input38 --> job
  input38 -. schema .-> input_schema38
  producer39["job_cpp_compiled_analysis"]
  input39["cpp_blocked_branches"]
  input_schema39["appsec-review/retrieval-index/2"]
  producer39 --> input39 --> job
  input39 -. schema .-> input_schema39
  producer40["job_cpp_symbol_index"]
  input40["clangd_symbols"]
  input_schema40["appsec-review/retrieval-index/2"]
  producer40 --> input40 --> job
  input40 -. schema .-> input_schema40
  producer41["job_cpp_symbol_index"]
  input41["clangd_coverage"]
  input_schema41["appsec-review/cpp-index-coverage/1"]
  producer41 --> input41 --> job
  input41 -. schema .-> input_schema41
  producer42["job_debug_symbol_indexing"]
  input42["normalized_symbols"]
  input_schema42["appsec-review/retrieval-index/2"]
  producer42 --> input42 --> job
  input42 -. schema .-> input_schema42
  producer43["job_debug_symbol_indexing"]
  input43["symbol_coverage"]
  input_schema43["appsec-review/debug-symbol-coverage/1"]
  producer43 --> input43 --> job
  input43 -. schema .-> input_schema43
  producer44["job_dependency_intelligence"]
  input44["native_advisory_observations"]
  input_schema44["appsec-review/retrieval-index/2"]
  producer44 --> input44 --> job
  input44 -. schema .-> input_schema44
  producer45["job_library_reachability"]
  input45["library_reachability_observations"]
  input_schema45["appsec-review/retrieval-index/2"]
  producer45 --> input45 --> job
  input45 -. schema .-> input_schema45
  producer46["job_dependency_intelligence"]
  input46["dependency_context"]
  input_schema46["appsec-review/retrieval-index/2"]
  producer46 --> input46 --> job
  input46 -. schema .-> input_schema46
  producer47["job_dependency_intelligence"]
  input47["dependency_intelligence_handoff"]
  input_schema47["appsec-review/dependency-intelligence-handoff/1"]
  producer47 --> input47 --> job
  input47 -. schema .-> input_schema47
  producer48["job_evidence_collection"]
  input48["static_tool_observations"]
  input_schema48["appsec-review/retrieval-index/2"]
  producer48 --> input48 --> job
  input48 -. schema .-> input_schema48
  producer49["job_language_build"]
  input49["topology_refinement_inputs"]
  input_schema49["appsec-review/build-topology-refinement/1"]
  producer49 --> input49 --> job
  input49 -. schema .-> input_schema49
  producer50["job_language_build"]
  input50["build_actions"]
  input_schema50["appsec-review/retrieval-index/2"]
  producer50 --> input50 --> job
  input50 -. schema .-> input_schema50
  producer51["job_language_build"]
  input51["jvm_build_actions"]
  input_schema51["appsec-review/retrieval-index/2"]
  producer51 --> input51 --> job
  input51 -. schema .-> input_schema51
  producer52["job_language_build"]
  input52["language_build_receipts"]
  input_schema52["appsec-review/language-build-handoff/2"]
  producer52 --> input52 --> job
  input52 -. schema .-> input_schema52
  producer53["job_language_build"]
  input53["build_workspaces"]
  input_schema53["application/octet-stream"]
  producer53 --> input53 --> job
  input53 -. schema .-> input_schema53
  producer54["job_post_build_security_assessment"]
  input54["build_security"]
  input_schema54["appsec-review/retrieval-index/2"]
  producer54 --> input54 --> job
  input54 -. schema .-> input_schema54
  producer55["job_post_build_security_assessment"]
  input55["build_security_documents"]
  input_schema55["appsec-review/post-build-security-assessment/1"]
  producer55 --> input55 --> job
  input55 -. schema .-> input_schema55
  producer56["job_profile_data"]
  input56["profile_data"]
  input_schema56["appsec-review/retrieval-index/2"]
  producer56 --> input56 --> job
  input56 -. schema .-> input_schema56
  producer57["job_profile_data"]
  input57["profile_data_handoff"]
  input_schema57["appsec-review/profile-data-handoff/1"]
  producer57 --> input57 --> job
  input57 -. schema .-> input_schema57
  producer58["job_review_data_indexing"]
  input58["accepted_input_summary"]
  input_schema58["appsec-review/review-data-indexing-inputs/2"]
  producer58 --> input58 --> job
  input58 -. schema .-> input_schema58
  producer59["job_review_data_indexing"]
  input59["cross_domain_links"]
  input_schema59["appsec-review/retrieval-index/2"]
  producer59 --> input59 --> job
  input59 -. schema .-> input_schema59
  producer60["job_review_data_indexing"]
  input60["precomputed_products"]
  input_schema60["appsec-review/retrieval-index/2"]
  producer60 --> input60 --> job
  input60 -. schema .-> input_schema60
  producer61["job_review_data_indexing"]
  input61["index_manifest"]
  input_schema61["appsec-review/retrieval-manifest/2"]
  producer61 --> input61 --> job
  input61 -. schema .-> input_schema61
  producer62["job_review_data_indexing"]
  input62["validation_snapshot"]
  input_schema62["appsec-review/validation-snapshot/2"]
  producer62 --> input62 --> job
  input62 -. schema .-> input_schema62
  producer63["job_review_prioritization"]
  input63["priority_items"]
  input_schema63["appsec-review/retrieval-index/2"]
  producer63 --> input63 --> job
  input63 -. schema .-> input_schema63
  producer64["job_review_prioritization"]
  input64["prioritization_documents"]
  input_schema64["appsec-review/review-prioritization/1"]
  producer64 --> input64 --> job
  input64 -. schema .-> input_schema64
  producer65["job_security_tagging"]
  input65["tag_assignments"]
  input_schema65["appsec-review/tag-assignment/1"]
  producer65 --> input65 --> job
  input65 -. schema .-> input_schema65
  producer66["job_security_tagging"]
  input66["tagging_documents"]
  input_schema66["appsec-review/security-tagging-handoff/1"]
  producer66 --> input66 --> job
  input66 -. schema .-> input_schema66
  producer67["job_source_history_analysis"]
  input67["history_signals"]
  input_schema67["appsec-review/retrieval-index/2"]
  producer67 --> input67 --> job
  input67 -. schema .-> input_schema67
  producer68["job_source_history_analysis"]
  input68["history_documents"]
  input_schema68["appsec-review/source-history-analysis/2"]
  producer68 --> input68 --> job
  input68 -. schema .-> input_schema68
  producer69["job_svf_alias_analysis"]
  input69["svf_alias_sets"]
  input_schema69["appsec-review/retrieval-index/2"]
  producer69 --> input69 --> job
  input69 -. schema .-> input_schema69
  producer70["job_svf_alias_analysis"]
  input70["svf_alias_scope_coverage"]
  input_schema70["appsec-review/cpp-index-coverage/1"]
  producer70 --> input70 --> job
  input70 -. schema .-> input_schema70
  producer71["job_target_analysis_plan"]
  input71["planning_feedback_cache"]
  input_schema71["appsec-review/target-analysis-proposal/3"]
  producer71 --> input71 --> job
  input71 -. schema .-> input_schema71
  producer72["job_target_analysis_plan"]
  input72["analysis_plan"]
  input_schema72["appsec-review/retrieval-index/2"]
  producer72 --> input72 --> job
  input72 -. schema .-> input_schema72
  producer73["job_target_analysis_plan"]
  input73["analysis_plan_documents"]
  input_schema73["appsec-review/target-analysis-plan/1"]
  producer73 --> input73 --> job
  input73 -. schema .-> input_schema73
  producer74["job_target_catalog"]
  input74["target_artifact_inputs"]
  input_schema74["appsec-review/target-artifact-intake/1"]
  producer74 --> input74 --> job
  input74 -. schema .-> input_schema74
  producer75["job_target_catalog"]
  input75["source_files"]
  input_schema75["appsec-review/retrieval-index/2"]
  producer75 --> input75 --> job
  input75 -. schema .-> input_schema75
  producer76["job_target_catalog"]
  input76["declaration_symbols"]
  input_schema76["appsec-review/retrieval-index/2"]
  producer76 --> input76 --> job
  input76 -. schema .-> input_schema76
  producer77["job_target_catalog"]
  input77["components"]
  input_schema77["appsec-review/retrieval-index/2"]
  producer77 --> input77 --> job
  input77 -. schema .-> input_schema77
  producer78["job_target_catalog"]
  input78["target_documents"]
  input_schema78["appsec-review/retrieval-index/2"]
  producer78 --> input78 --> job
  input78 -. schema .-> input_schema78
  producer79["job_target_catalog"]
  input79["build_units"]
  input_schema79["appsec-review/retrieval-index/2"]
  producer79 --> input79 --> job
  input79 -. schema .-> input_schema79
  producer80["job_target_catalog"]
  input80["catalog_documents"]
  input_schema80["appsec-review/target-catalog/1"]
  producer80 --> input80 --> job
  input80 -. schema .-> input_schema80
  producer81["job_test_coverage"]
  input81["test_coverage"]
  input_schema81["appsec-review/retrieval-index/2"]
  producer81 --> input81 --> job
  input81 -. schema .-> input_schema81
  producer82["job_test_coverage"]
  input82["test_coverage_handoff"]
  input_schema82["appsec-review/test-coverage-handoff/1"]
  producer82 --> input82 --> job
  input82 -. schema .-> input_schema82
  producer83["job_threat_model_generation"]
  input83["generated_dfd"]
  input_schema83["appsec-review/generated-dfd/1"]
  producer83 --> input83 --> job
  input83 -. schema .-> input_schema83
  producer84["job_threat_model_generation"]
  input84["generated_threat_model"]
  input_schema84["appsec-review/generated-threat-model/2"]
  producer84 --> input84 --> job
  input84 -. schema .-> input_schema84
  producer85["job_threat_model_generation"]
  input85["generated_model_evidence"]
  input_schema85["appsec-review/generated-model-evidence/1"]
  producer85 --> input85 --> job
  input85 -. schema .-> input_schema85
  producer86["job_threat_model_generation"]
  input86["generated_model_views"]
  input_schema86["text/markdown"]
  producer86 --> input86 --> job
  input86 -. schema .-> input_schema86
  producer87["job_threat_model_generation"]
  input87["generated_tm7"]
  input_schema87["application/xml+tm7"]
  producer87 --> input87 --> job
  input87 -. schema .-> input_schema87
  producer88["job_threat_model_generation"]
  input88["generated_otm"]
  input_schema88["otm/0.2.0"]
  producer88 --> input88 --> job
  input88 -. schema .-> input_schema88
  producer89["job_threat_model_generation"]
  input89["generated_sarif"]
  input_schema89["application/sarif+json;version=2.1.0"]
  producer89 --> input89 --> job
  input89 -. schema .-> input_schema89
  producer90["job_threat_model_generation"]
  input90["threat_model_documents"]
  input_schema90["appsec-review/threat-model-generation/1"]
  producer90 --> input90 --> job
  input90 -. schema .-> input_schema90
  producer91["job_threat_model_generation"]
  input91["threat_model_observations"]
  input_schema91["appsec-review/retrieval-index/2"]
  producer91 --> input91 --> job
  input91 -. schema .-> input_schema91
  producer92["job_tree_sitter_ast"]
  input92["tree_sitter_ast"]
  input_schema92["appsec-review/tree-sitter-normalizer/1"]
  producer92 --> input92 --> job
  input92 -. schema .-> input_schema92
  producer93["job_tree_sitter_ast"]
  input93["tree_sitter_coverage"]
  input_schema93["appsec-review/tree-sitter-ast/1"]
  producer93 --> input93 --> job
  input93 -. schema .-> input_schema93
  producer94["job_tree_sitter_ast"]
  input94["tree_sitter_node_shards"]
  input_schema94["appsec-review/tree-sitter-normalizer/1"]
  producer94 --> input94 --> job
  input94 -. schema .-> input_schema94
  producer95["job_tree_sitter_ast"]
  input95["generated_source_backing"]
  input_schema95["appsec-review/generated-source-backing/1"]
  producer95 --> input95 --> job
  input95 -. schema .-> input_schema95
  producer96["job_inference_security_review"]
  input96["accepted_scope"]
  input_schema96["appsec-review/inference-review-accepted-scope/1"]
  producer96 --> input96 --> job
  input96 -. schema .-> input_schema96
  producer97["job_inference_security_review"]
  input97["lead_triage"]
  input_schema97["application/json"]
  producer97 --> input97 --> job
  input97 -. schema .-> input_schema97
  producer98["job_inference_security_review"]
  input98["review_packages"]
  input_schema98["appsec-review/review-package/7"]
  producer98 --> input98 --> job
  input98 -. schema .-> input_schema98
  producer99["job_inference_security_review"]
  input99["review_cells"]
  input_schema99["appsec-review/cell-attempt-receipt/1"]
  producer99 --> input99 --> job
  input99 -. schema .-> input_schema99
  producer100["job_inference_security_review"]
  input100["claim_ledger"]
  input_schema100["appsec-review/ledger-event/1"]
  producer100 --> input100 --> job
  input100 -. schema .-> input_schema100
  producer101["job_inference_security_review"]
  input101["attack_chains"]
  input_schema101["appsec-review/attack-chain-manifest/1"]
  producer101 --> input101 --> job
  input101 -. schema .-> input_schema101
  producer102["job_inference_security_review"]
  input102["scores_and_findings"]
  input_schema102["appsec-review/finding-package/2"]
  producer102 --> input102 --> job
  input102 -. schema .-> input_schema102
  producer103["job_inference_security_review"]
  input103["independent_club_verification"]
  input_schema103["appsec-review/independent-club-verification/1"]
  producer103 --> input103 --> job
  input103 -. schema .-> input_schema103
  producer104["job_inference_security_review"]
  input104["issue_gate"]
  input_schema104["appsec-review/issue-gate/1"]
  producer104 --> input104 --> job
  input104 -. schema .-> input_schema104
  producer105["job_inference_security_review"]
  input105["review_audit_metadata"]
  input_schema105["appsec-review/review-audit-publication/1"]
  producer105 --> input105 --> job
  input105 -. schema .-> input_schema105
  producer106["job_inference_security_review"]
  input106["review_decision_audit"]
  input_schema106["appsec-review/review-audit-manifest/1"]
  producer106 --> input106 --> job
  input106 -. schema .-> input_schema106
  producer107["job_inference_security_review"]
  input107["review_decisions"]
  input_schema107["appsec-review/review-decision/1"]
  producer107 --> input107 --> job
  input107 -. schema .-> input_schema107
  producer108["job_inference_security_review"]
  input108["review_verification_coverage"]
  input_schema108["appsec-review/verification-coverage/1"]
  producer108 --> input108 --> job
  input108 -. schema .-> input_schema108
  producer109["job_inference_security_review"]
  input109["review_decision_bases"]
  input_schema109["appsec-review/decision-basis/1"]
  producer109 --> input109 --> job
  input109 -. schema .-> input_schema109
  producer110["job_inference_security_review"]
  input110["review_audit_continuations"]
  input_schema110["application/x-ndjson"]
  producer110 --> input110 --> job
  input110 -. schema .-> input_schema110
  producer111["job_poc_generation"]
  input111["poc_generation_summary"]
  input_schema111["appsec-review/poc-generation-handoff/2"]
  producer111 --> input111 --> job
  input111 -. schema .-> input_schema111
  producer112["job_poc_generation"]
  input112["poc_writer_cells"]
  input_schema112["appsec-review/poc-writer-receipt/1"]
  producer112 --> input112 --> job
  input112 -. schema .-> input_schema112
  producer113["job_poc_generation"]
  input113["poc_reproducers"]
  input_schema113["appsec-review/poc-provenance/2"]
  producer113 --> input113 --> job
  input113 -. schema .-> input_schema113
  producer114["job_remediation_planning"]
  input114["remediation_planning_summary"]
  input_schema114["appsec-review/remediation-planning/1"]
  producer114 --> input114 --> job
  input114 -. schema .-> input_schema114
  producer115["job_remediation_planning"]
  input115["remediation_proposals"]
  input_schema115["appsec-review/remediation-plan/1"]
  producer115 --> input115 --> job
  input115 -. schema .-> input_schema115
  producer116["job_remediation_validation"]
  input116["remediation_validation_summary"]
  input_schema116["appsec-review/remediation-validations/1"]
  producer116 --> input116 --> job
  input116 -. schema .-> input_schema116
  producer117["job_remediation_validation"]
  input117["remediation_validation_receipts"]
  input_schema117["appsec-review/remediation-validation/1"]
  producer117 --> input117 --> job
  input117 -. schema .-> input_schema117
  producer118["job_lean_finding_verification"]
  input118["lean_finding_verification_summary"]
  input_schema118["appsec-review/lean-finding-verification-summary/1"]
  producer118 --> input118 --> job
  input118 -. schema .-> input_schema118
  producer119["job_lean_finding_verification"]
  input119["lean_finding_results"]
  input_schema119["appsec-review/lean-finding-result/1"]
  producer119 --> input119 --> job
  input119 -. schema .-> input_schema119
  producer120["job_lean_finding_verification"]
  input120["lean_finding_witnesses"]
  input_schema120["appsec-review/lean-counterexample-witness/1"]
  producer120 --> input120 --> job
  input120 -. schema .-> input_schema120
  output0["dossier_publications"]
  output_schema0["appsec-review/dossier-publication/1"]
  job --> output0
  output0 -. schema .-> output_schema0
```

<!-- generated:end -->

## Process

The [handler](../../src/appsec_review/jobs/job_dossier_publication/job.py),
[input verifier](../../src/appsec_review/jobs/job_dossier_publication/inputs.py) and
[renderer](../../src/appsec_review/reporting/dossier_render.py) define this path.

### `load`

1. In `load.verify_inputs`, resolve `job_inference_security_review` outputs via `Job.consumes`
   (`ctx.inputs(...)` / `ctx.read_json_inputs(...)`) from
   `jobs/job_inference_security_review/*/current/out/` and verify the review, package partition,
   and projection, requiring exact claim, finding-package and content-hash identities.
2. Explicitly opt into the decision-audit reader over the consumed decision-audit artifact. Verify
   its complete bundle and original scanner/control source permissions, retaining actual read pins
   in the snapshot. A review from before the audit existed is read as `legacy_unrecorded`; undeclared
   reads and present schema/authority mismatches still fail.
3. Load optional consumed `job_poc_generation`, `job_remediation_planning` and
   `job_remediation_validation` summaries from `jobs/<upstream>/*/current/out/`. Verify their
   review binding, item/gap counts, nested references and nonexecution assurance; validation must
   name the planning summary. Refuse a remediation attachment unless its
   finding is a confirmed or supported one in the [filtered issue stream](../architecture/filtered-issue-stream.md). Read
   the bounded, hash-bound exact-edit `patch` reference when present and validate its existing
   schema. Do not look for nonexistent `proposed_patch` or `unified_diff` plan fields.
   Load the consumed [`job_lean_finding_verification`](job_lean_finding_verification.md) results the
   same way. A result is used only when its claim and finding package (id and hash) are the dossier's
   own. It adds one Lean section with the verdict, proof strength, source correspondence, axioms and any
   counterexample. It never changes the finding's state or score.
4. Bind the review's source manifest and attack-chain manifest. Write the attempt-owned input
   snapshot inside `jobs/job_dossier_publication/default/attempt_<NNNN>/`; malformed or changed
   accepted evidence fails the unit.

### `dossiers`

1. In `dossiers.create`, reverify the snapshot and audit reference/unavailability against the
   accepted reader. Form a sorted set of `(confirmed_finding, finding_package_id)` and
   `(poc, finding_package_id)` candidates. Split at the dossier bound and retain the remainder as
   explicit omissions.
2. Resolve cited direct or analyst-assessed relations first, followed by additional original
   relations from the verified decision basis, through bounded `read_excerpt`. Keep opposing,
   qualifying and noncounted relations distinct from supporting evidence. Record unavailable,
   truncated and capped excerpts. Read bounded PoC text without executing it; attach matching
   remediation and chain qualifications.
3. Build the bounded dossier projection, including evidence and text truncation records. Include
   the verified decision basis, original-policy attribution and verification limits without raw
   conversations or a new finding state. Excerpts/citations are unordered context, not an inferred
   source-to-sink path. Guard narratives and scanner corroboration remain unrecorded without
   accepted structured facts; the verifier headline uses only the explicit finding independence
   result. Preserve the audit's actual verification values separately. Render deterministic JSON
   plus Markdown, HTML and escaped LaTeX into a new item directory under
   `out/dossier_publications/`. All three text formats use the common document so decision basis,
   dissent, qualifications, risk dimensions, detailed remediation checks and provenance remain
   available. Exact-edit patches show redacted old/new text, original byte ranges, baseline/absence
   identities and the patch reference with explicit bounds, never a fabricated unified diff. The
   accepted overall validation outcome controls the headline; applicability alone cannot promote
   rejection, inconclusive or manual status. Unvalidated generated proposals are `proposal_only`;
   absent remediation is `not_available` with no invented corrective invariant.
4. If PDF is commissioned, run the pinned LaTeX renderer and retain its execution receipt. Publish
   a PDF only for successful real output; otherwise retain `render_failed` or `latex_only` with a
   reason. A pin/integrity failure is not downgraded into rendering success. The private rendering
   receipt `/2` requires both Markdown/HTML references, pinned before the external boundary and
   rechecked before sealing. The public file map remains `json`, `latex`, `pdf`, `receipt`.
5. Write the dossier summary under `out/dossier_publications/` with admitted,
   rendered/failed/LaTeX-only and omitted counts.

### `acceptance`

1. In `acceptance.publish_handoff`, reverify upstream pointers, all bound inputs and dossier
   JSON/LaTeX/PDF/receipt references and the `/2` receipt's exact Markdown/HTML bytes. Check these
   bytes against the real deterministic renderers, not replacement hashes.
2. Require items plus omissions to partition the exact expected kind/finding pairs, without
   duplicates. Require PDF presence to agree with `rendered` and receipt/model identities to agree.
3. Stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB`
   `status.json` (`appsec-review/instance-status/1`), seal
   `jobs/job_dossier_publication/default/attempt_<NNNN>/` read-only (`chmod a-w`), and atomically
   flip `current -> attempt_<NNNN>`; a partition or reference mismatch rejects publication.

The gate includes the private format references in its existing accepted binding list.
Report listings verify this membership and expose references only. Legacy receipt `/1`
keeps its existing read path and explicitly lacks Markdown/HTML certification; no sidecar
is discovered from a guessed path. See [private format custody](dossier-publication.md#private-format-custody).

## Dataflow

```mermaid
flowchart LR
  job["job_dossier_publication"] --> load["load.verify_inputs"]
  review["jobs/job_inference_security_review/*/current/out/scores_and_findings/"] --> load
  audit["decision_audit + declared original source pins"] --> load
  attachments["jobs/job_poc_generation/*/current/out/poc_generation_summary/"] --> load
  remediation["jobs/job_remediation_planning/*/current/out/remediation_planning_summary/"] --> load
  validation["jobs/job_remediation_validation/*/current/out/remediation_validation_summary/"] --> load
  load --> create["dossiers.create"]
  create --> formats["Markdown / HTML / JSON / LaTeX under out/dossier_publications/"]
  formats --> receipt["Private rendering receipt /2: exact refs"]
  receipt --> accept
  create --> accept["acceptance.publish_handoff"]
  create -. "source / render / dossier cap" .-> gaps["streaming gaps.jsonl + omitted"]
  gaps --> accept
  accept --> out["chmod a-w + atomic current -> attempt_<NNNN>"]
  out --> gate["Final gate: receipt + format bindings"]
  gate --> report["Report: reference-only listings"]
  accept -. "identity or partition mismatch" .-> reject["reject publication"]
```

Source excerpts use [accepted retrieval](../architecture/python-and-retrieval.md#query-boundary).
The renderer obeys [image and host pins](image-pin-verification.md#the-gate) and
[signing policy](signing.md#container-images). A scheduling edge is not an
[input grant](../architecture/job-input-contracts.md).

## Gaps

These source-emitted legacy strings stream to `gaps.jsonl` as `appsec-review/producer-gap/1` via
[interchange](../architecture/job-interchange.md) rather than a repeated count of summary strings.

| Reason family | Scope and interpretation |
| --- | --- |
| `source_excerpt_unavailable`, `source_excerpt_truncated`, `source_excerpt_cap` | Cited identity or dossier source budget; missing context remains missing. |
| `poc_assurance_limited`, `poc_source_cap`, `poc_source_unavailable` | Candidate status or generated source; compilation and readable text do not prove execution. |
| Inherited finding/PoC gaps | Exact finding or candidate; preserve their original limitations. |
| `dossier_cap` | Kind/finding pairs in `omitted`, never silently dropped. |
| `dossier_pdf_disabled_by_policy` | `latex_only`, no PDF was commissioned. |
| `dossier_render_failed`, `dossier_renderer_unavailable` | Render execution or renderer availability; JSON/LaTeX may survive but no successful PDF is asserted. |

Projection truncation/redaction records are additional limits to inspect, not invented gap codes.
Audit absence is an explicit decision-basis availability reason, not proof that no opposing
evidence exists. An available audit is fully verified before bounded presentation; malformed,
unbound or over-budget reads fail rather than rendering a partly verified success.
All candidate/producer integrity failures stop publication. A nonretryable canonical record is
not permission to accept the cost without the walk's expected-gap decision.

## Acceptance

1. **A. Inputs:** Compare consumed `job_inference_security_review` and optional producer `current`
   attempt bindings and hashes with the loaded snapshot; verify validation-to-planning binding,
   source-manifest identity, exact finding triples and audit/source pins.
2. **B. Independent comparison:** Count confirmed packages in the accepted review and candidate
   outcomes in the accepted PoC summary independently of the dossier summary. Their kind/finding
   union must equal items plus omissions. Compare per-kind/per-status totals; verify PDFs only
   exist for `rendered`, and compare rendered excerpts with cited accepted bytes. Check that
   audit decisions bind the same finding bytes and that counterevidence/noncounted citations
   did not become new supporting evidence.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes and reconcile
   each with item gap lists, omissions, rendering receipts and truncation records. Record the cost
   of absent PDF/source context; unexpected causes stop the walk.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace,
   recording the kind/finding partition, input and rendering identities and status counts.
   Later comparisons must not equate changed rendering with changed claim state.

## Resume and invalidation

There is no dossier-specific semantic cache or sub-job unit salvage. `ResumePlanner` reuses
`jobs/job_dossier_publication/default/current` when its `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256` (up to
compatible `[operational.*]` tuning), `input_identity`, and upstream `current` attempt bindings
match ([jobs and runtime](../architecture/jobs-and-runtime.md)). Topological `--restart-from-job`
unlinks `current` on `job_dossier_publication` and transitive descendants while keeping valid
upstream `*/current` symlinks and historical `attempt_<NNNN>` directories intact; any rerun
executes all dossiers inside a fresh `jobs/job_dossier_publication/default/attempt_<NNNN>/`
directory, seals `out/` read-only (`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`.
The handler is deterministic and dispatches no model. See [job-local operational tuning](job-tuning.md)
and [dossier-publication](dossier-publication.md#tuning-and-whole-job-recovery-job_dossier_publication).
