---
title: "Forked Lean finding verification"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_lean_finding_verification"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Forked Lean finding verification

## Purpose

`job_lean_finding_verification` forks the confirmed and supported issues of the
[filtered issue stream](../architecture/filtered-issue-stream.md) from
[`job_inference_security_review`](job_inference_security_review.md) alongside
[`job_remediation_planning`](remediation.md), intersects affected source files and line spans with
the verified coverage map from [`job_lean_formalization`](job_lean_formalization.md), formulates
bounded Lean 4 specification-negation witnesses or safety theorems via `lean_obligation_writer`,
and checks them offline in `tool-lean` (`lake env lean -DwarningAsError=true` + `leanchecker` +
`#print axioms`) against the sealed target `.olean` + Mathlib cache. It never executes target
binaries, never mutates upstream R5 ledger history, and never refutes a finding unless a
kernel-checked safety theorem holds over an `EXCERPT_SHA256_VERIFIED` `whole_value_model` with
standard Lean axioms only (`SOURCE_PROPERTY_PROVEN`). Corroborating counterexample witnesses
(`COUNTEREXAMPLE_CHECKED`) and qualified proof verdicts join optionally into
[`job_poc_generation`](job_poc_generation.md),
[`job_dossier_publication`](job_dossier_publication.md),
[`job_final_publication_gate`](final-report.md),
[`job_final_report_publication`](job_final_report_publication.md), and
[`job_detailed_finding_report`](job_detailed_finding_report.md). See the
[architecture](../architecture/lean-formalization-verification.md) and
[operator runbook](lean-formalization-verification.md).

<!-- generated:begin job=job_lean_finding_verification -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

Fork candidate findings into bounded offline Lean 4 proof and counterexample checking.

Job: `job_lean_finding_verification`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/lean/fault_barrier.py#L360) |
| `check` | `check.kernel_verify` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/lean/fault_barrier.py#L294) |
| `formulate` | `formulate.lean_obligations` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/lean/fault_barrier.py#L254) |
| `load` | `load.select_candidates` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/lean/fault_barrier.py#L226) |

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
| `job_lean_formalization` | `lean_formalization_summary` | `appsec-review/lean-formalization-summary/1` | current_out | optional | gap |
| `job_lean_formalization` | `lean_formalization_coverage` | `appsec-review/lean-formalization-coverage/1` | current_out | optional | gap |
| `job_lean_formalization` | `lean_build_cache` | `application/octet-stream` | current_out | optional | gap |
| `job_inference_security_review` | `accepted_scope` | `appsec-review/inference-review-accepted-scope/1` | current_out | required | reject |
| `job_inference_security_review` | `claim_ledger` | `appsec-review/ledger-event/1` | current_out | required | reject |
| `job_inference_security_review` | `scores_and_findings` | `appsec-review/finding-package/2` | current_out | required | reject |
| `job_inference_security_review` | `independent_club_verification` | `appsec-review/independent-club-verification/1` | current_out | optional | gap |
| `job_inference_security_review` | `issue_gate` | `appsec-review/issue-gate/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `lean_finding_results` | `check` | `appsec-review/lean-finding-result/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_finding_verification_summary` | `acceptance` | `appsec-review/lean-finding-verification-summary/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_finding_witnesses` | `check` | `appsec-review/lean-counterexample-witness/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_verification_cells` | `formulate` | `appsec-review/lean-verification-receipt/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

These are job-level declarations; exact per-task selection is not declared ([T-147](../TODO.md)).

```json
{
  "models": {
    "default": {
      "max_input_tokens": 128000,
      "max_output_tokens": 16384,
      "max_queries": 0,
      "max_turns": 2,
      "model": "claude-sonnet-4-6",
      "provider": "claude-cli",
      "reasoning": "high",
      "thinking_min_output_tokens": 2048,
      "timeout_seconds": "quick_model"
    }
  },
  "retry": {
    "max_attempts": 3,
    "retry_on_invalid_output": true,
    "retry_on_provider_error": true,
    "retry_on_timeout": true
  }
}
```

- Role: [lean_obligation_writer](../generated/guidance.md#roles-lean_obligation_writer).
- Task prompt: `formulate_lean_obligation`.
- Runtime skill: [lean-finding-verification](../generated/guidance.md#runtime_skills-lean-finding-verification).

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_lean_finding_verification/test_lean_finding_verification.py`<br>`tests/unit/job_lean_finding_verification/test_fault_containment.py`<br>`tests/unit/lean_consumers/test_downstream_lean_join.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_lean_formalization`, `job_inference_security_review`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_lean_finding_verification"]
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
  producer96["job_lean_formalization"]
  input96["lean_formalization_summary"]
  input_schema96["appsec-review/lean-formalization-summary/1"]
  producer96 --> input96 --> job
  input96 -. schema .-> input_schema96
  producer97["job_lean_formalization"]
  input97["lean_formalization_coverage"]
  input_schema97["appsec-review/lean-formalization-coverage/1"]
  producer97 --> input97 --> job
  input97 -. schema .-> input_schema97
  producer98["job_lean_formalization"]
  input98["lean_build_cache"]
  input_schema98["application/octet-stream"]
  producer98 --> input98 --> job
  input98 -. schema .-> input_schema98
  producer99["job_inference_security_review"]
  input99["accepted_scope"]
  input_schema99["appsec-review/inference-review-accepted-scope/1"]
  producer99 --> input99 --> job
  input99 -. schema .-> input_schema99
  producer100["job_inference_security_review"]
  input100["claim_ledger"]
  input_schema100["appsec-review/ledger-event/1"]
  producer100 --> input100 --> job
  input100 -. schema .-> input_schema100
  producer101["job_inference_security_review"]
  input101["scores_and_findings"]
  input_schema101["appsec-review/finding-package/2"]
  producer101 --> input101 --> job
  input101 -. schema .-> input_schema101
  producer102["job_inference_security_review"]
  input102["independent_club_verification"]
  input_schema102["appsec-review/independent-club-verification/1"]
  producer102 --> input102 --> job
  input102 -. schema .-> input_schema102
  producer103["job_inference_security_review"]
  input103["issue_gate"]
  input_schema103["appsec-review/issue-gate/1"]
  producer103 --> input103 --> job
  input103 -. schema .-> input_schema103
  output0["lean_finding_results"]
  output_schema0["appsec-review/lean-finding-result/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["lean_finding_verification_summary"]
  output_schema1["appsec-review/lean-finding-verification-summary/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["lean_finding_witnesses"]
  output_schema2["appsec-review/lean-counterexample-witness/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["lean_verification_cells"]
  output_schema3["appsec-review/lean-verification-receipt/1"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->

## Process

### `load`

1. In `load.select_candidates`, resolve `issue_gate`, `scores_and_findings`, `claim_ledger`, and
   `independent_club_verification` from `job_inference_security_review` together with optional
   `lean_formalization_summary`, `lean_formalization_coverage`, and `lean_build_cache`
   (`kind = "dir"`) from `job_lean_formalization` via `JobContext` consumer helpers
   (`ctx.read_json_inputs(...)`, `ctx.iter_jsonl_inputs(...)`, `ctx.dir_inputs(...)`).
2. When upstream formalization is `not_applicable`, short-circuit candidate dispatch so `acceptance`
   publishes a schema-valid `not_applicable` summary (`ProducerStatus.NOT_APPLICABLE`) with zero
   model or container calls. `enabled = false` does the same. When the formalization summary is
   missing, the kernel check is skipped with a gap and the findings are `inconclusive`. Otherwise, select the
   confirmed and supported issues of the stream, one per claim and also those without a finding package
   (`max_candidates = "all"`; an integer leaves the rest waiting in `work_accounting`, with their ids in
   `selection.json`)
   and intersect their resolved source paths and line spans against `lean_formalization_coverage`,
   partitioning out-of-scope items (`Excluded`, `Unsupported`, or unmodeled spans) immediately as
   `unmodeled_scope` (`proof_strength = "NONE"`, `correspondence_status = "UNMODELED"`). Findings
   promoted by the independent club and eligible claims of the ledger are included. Modeled findings
   come first, then those whose spans overlap the modeled lines most closely, then confirmed before
   other findings, then by claim ID. When a numeric `max_candidates` leaves some out, a gap says how many.

### `formulate`

1. In `formulate.lean_obligations`, iterate over `Partial` modeled candidates selected by `load`
   (or record deterministic fallback state when `enable_model_formulation = false`).
   With `enable_model_formulation = false`, modeled findings end as `inconclusive` with a gap.
2. Dispatch `lean_obligation_writer` (bounded to `max_excerpt_lines = 240` and
   `max_lean_module_bytes = 65536`) under the global `appsec-review/llm-response-contract/1` and
   3-attempt response remediation loop, recording transcripts, validated proposals
   (`appsec-review/lean-obligation-proposal/1`), and candidate `.lean` modules under
   `out/lean_verification_cells/`.
3. When the source excerpts of all affected files do not fit the model's `max_input_tokens`, whole files are left
   out, the modeled files last. The prompt and a gap of the finding say how many. The result still names every file.

### `check`

1. In `check.kernel_verify`, validate each formulated `.lean` obligation deterministically before
   execution: enforce module byte caps, restrict imports to declared target/Mathlib modules, and
   refuse every obligation whose text contains `sorry`, `admit`, `axiom`, `native_decide`,
   `bv_decide`, `#eval`, `#reduce`, `#print`, `#check`, `IO.`, `System.`, `run_cmd`, `run_elab` or
   its own `import` line (imports belong in `lean_imports`).
2. Execute `lake env lean -DwarningAsError=true -M 3072 -T 200000` inside offline `tool-lean`
   (`--network none`, `--read-only`, `--cpus 2`, `LEAN_NUM_THREADS=2`, `--memory 4g`,
   `--memory-swap 4g`, `command_timeout_seconds = "quick_tool"`, 300 s) mounting the sealed `lean_build_cache`
   read-only, then replay compiled `.olean` outputs with `leanchecker` (`require_leanchecker = true`)
   and parse `#print axioms <declaration_name>` to reject `sorryAx`, `Lean.ofReduceBool`, and
   `Lean.trustCompiler`.
3. Assign each candidate's epistemic triple (`verdict`, `proof_strength`, `correspondence_status`),
   write per-claim `appsec-review/lean-finding-result/1` records under `out/lean_finding_results/`,
   and—for verified `corroborated_by_counterexample` checks—write protected
   `appsec-review/lean-counterexample-witness/1` artifacts with concrete `witness_bindings` under
   `out/lean_finding_witnesses/`.

### `acceptance`

1. In `acceptance.publish_handoff`, aggregate per-claim results, SHA-256 artifact references
   (`result_ref`, `witness_ref`), upstream handoff digests, and exact verdict counts into
   `out/lean_finding_verification_summary/lean-finding-verification-summary.json` and validate
   against `appsec-review/lean-finding-verification-summary/1`.
2. Under the 3-layer non-halting fault barrier (`safe_item_call`, `wrap_non_halting_unit`,
   `wrap_non_halting_job`, `strict_gaps = False`), isolate any per-candidate model, Docker, timeout,
   OOM (`exit 137`), or unexpected Python error into `inconclusive` + `appsec-review/producer-gap/1`
   in `gaps.jsonl` and resolve degraded runs to `ProducerStatus.COMPLETED_WITH_GAPS` (never
   `FAILED`).
3. Flush `gaps.jsonl`, write `<16 KB` `status.json` (`appsec-review/instance-status/1`), `fsync`,
   seal `attempt_<NNNN>` read-only (`chmod a-w`), and atomically flip
   `jobs/job_lean_finding_verification/default/current -> attempt_<NNNN>`.

## Dataflow

```mermaid
flowchart LR
  isr["job_inference_security_review / scores_and_findings + claim_ledger"] --> job["job_lean_finding_verification"]
  form["job_lean_formalization / coverage + lean_build_cache"] --> job
  job --> sel["load.select_candidates"]
  sel --> cell["formulate.lean_obligations -> out/lean_verification_cells/"]
  cell --> chk["check.kernel_verify: offline tool-lean + leanchecker + #print axioms"]
  chk --> res["out/lean_finding_results/ + out/lean_finding_witnesses/"]
  res --> acc["acceptance.publish_handoff -> out/lean_finding_verification_summary/"]
  acc -. "optional=True" .-> poc["job_poc_generation"]
  acc -. "optional=True" .-> dos["job_dossier_publication"]
  acc -. "optional=True" .-> gate["job_final_publication_gate / reports"]
```

## Model usage

Only specialized worker `lean_obligation_writer` (`pipeline/prompt-fragments/roles/lean_obligation_writer.md`
paired with runtime skill `lean-finding-verification`, `metadata.audience: runtime-worker`, and no
persona or stack) is dispatched when `enable_model_formulation = true` and a candidate intersects a
`Partial` modeled file. Prompts frame obligation synthesis strictly as mathematical specification
correspondence over `<untrusted_target_data_...>` excerpts, embed the closed
`appsec-review/lean-obligation-proposal/1` response contract and per-enum meanings, and run up to
`[turn_limits].response_remediation_attempts = 3` in-place validation retries. Model output has
zero authority on its own: deterministic tactic/axiom validators, the Lean 4 kernel, `leanchecker`,
and SHA-256 excerpt correspondence decide every verdict.

## Gaps

Lean runs on the server fleet when one is set up, otherwise in a container on the review host
([Where Lean runs](../../containers/tools/lean/README.md#where-lean-runs)). When the fleet gives no
usable result, the gap says so. That is not a failed proof.

Operational faults, unavailable `tool-lean` images, model-formulation exhaustion, timeouts, and OOM
kills stream `appsec-review/producer-gap/1` records to `gaps.jsonl` and produce
`ProducerStatus.COMPLETED_WITH_GAPS`:

- **`unmodeled_scope` vs operational gaps:** Candidates touching `Excluded` or `Unsupported` files
  are normal scope boundaries (`verdict = "unmodeled_scope"`) rather than tool failures; they are
  counted in `counts.unmodeled_count` and never falsely refuted.
- **`model_proven_correspondence_assumed` (`MODEL_PROVEN`):** Theorems proved over a `projection`
  model or `EXCERPT_MISMATCH` file explicitly retain `SOURCE_CORRESPONDENCE_ASSUMED` /
  `EXCERPT_MISMATCH` so downstream consumers never treat an abstract projection proof as source
  refutation.
- **Unverified or timed-out obligations (`inconclusive`):** Failed tactic elaboration, `sorryAx` or
  forbidden native-decide axioms, a container timeout (`command_timeout_seconds`), 4 GiB OOM kills, or 3-retry response
  remediation exhaustion yield `verdict = "inconclusive"` (`proof_strength = "NONE"`) with retained
  cell and container receipts under `out/lean_verification_cells/`.

## Acceptance

1. **A. Inputs:** Reconcile consumed `job_inference_security_review` and `job_lean_formalization`
   `current` attempt digests (`upstream_review_handoff`, `upstream_formalization_summary`),
   frozen `LeanFindingVerificationSettings`, hash-pinned `lean_obligation_writer` guidance bundle,
   and pinned `tool-lean` image ID. Confirm no live target checkout write or binary execution
   occurred.
2. **B. Independent comparison:** Independently intersect upstream findings against
   `lean-formalization-coverage.json` and verify `counts` parity across `corroborated_count`,
   `refuted_source_proven_count`, `model_proven_assumed_count`, `unmodeled_count`, and
   `inconclusive_count`. For every `SOURCE_PROPERTY_PROVEN` or `COUNTEREXAMPLE_CHECKED` item,
   verify its `.lean` source, zero-`sorryAx` `#print axioms` output, `leanchecker` receipt, and
   `EXCERPT_SHA256_VERIFIED` / `whole_value_model` preconditions.
3. **C. Gaps:** Group `gaps.jsonl` (`appsec-review/producer-gap/1`) records and compare them against
   the walk's confirmed expected causes. Confirm no `projection`, `EXCERPT_MISMATCH`,
   `unmodeled_scope`, or `inconclusive` item was promoted to `refuted_by_proof`.
4. **D. Baseline:** Record the accepted run baseline (`lean-finding-verification-summary.json` and
   referenced result/witness SHA-256 digests) alongside downstream PoC, dossier, and gate joins
   before comparing later runs.

## Resume and invalidation

Each execution evaluates all selected candidates in a fresh
`jobs/job_lean_finding_verification/default/attempt_<NNNN>/` directory without salvaging individual
cells across attempts (identical requests can
[reuse paid answers](recovery-repair.md#reusing-paid-answers-after-a-restart)), seals `out/` read-only (`chmod a-w`), and atomically flips
`current -> attempt_<NNNN>`. `ResumePlanner` reuses `current` when `status.json`,
`source_fingerprint`, `job_config_sha256`, and upstream `job_inference_security_review` +
`job_lean_formalization` `current` attempt bindings match. Running
`--restart-from-job job_lean_finding_verification` reuses both upstream `job_inference_security_review`
and the sealed `lean_build_cache` from `job_lean_formalization` while re-executing obligation
checking and downstream PoC, dossier, gate, and report consumers. See
[recovery and repair](recovery-repair.md) and
[Lean operations](lean-formalization-verification.md).
