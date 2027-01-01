---
title: "Independent Review Club"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_independent_review_club"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# independent_review_club

## Purpose

Run a strictly SAST-blind, multi-team dissection review over first-party components and publish
sealed independent observations, peer reconciliations, advisory Embedded Blue challenges, depth-1
follow-up ledgers, and neutral predicate propositions (`verifier_handoffs`) for downstream blind
confirmation in `job_inference_security_review` ([T-5275](../TODO.md)). Only propositions that are severe
enough and reachable are challenged; the others are published with the
[reason why they weren't](../architecture/filtered-issue-stream.md#the-clubs-propositions).

`settings.sast_blind = true` is a hard architectural invariant (any other value is refused): the job
refuses inputs from `SAST_PRODUCER_JOBS` (`job_evidence_collection`, `job_codeql_analysis`,
`job_clang_static_analysis`, `job_cbmc_analysis`, `job_esbmc_analysis`,
`job_artifact_security_analysis`), rejects
`observations` shards, strips SAST-derived priority scores, tags, and precomputed query sets, and
rejects evaluator-root corpora (`appsec-multi-vuln-guide`, `appsec-review-smoke-guide`). Its
exported `open_club_retrieval_core` helper applies `is_club_retrieval_shard_admissible` so both
in-club reviewers and downstream depth-1 club follow-ups in `independent_club_bridge.py` query an
identical SAST-blind `RetrievalCore` without cross-index relation errors on excluded entities.

Club propositions are candidate claims, never adjudicated findings: Embedded Blue challenges are
advisory (`BlueChallengeDisposition`, no veto), lead/blue disagreements survive into
`verifier_handoffs`, and independent confirmation happens only in `job_inference_security_review`
via a fresh blinded `independent_verifier` session receiving `proposition.verifier_view()` alone.

<!-- generated:begin job=job_independent_review_club -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

independent_review_club

Job: `job_independent_review_club`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `board` | `board.assemble_board` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_independent_review_club/job.py#L573) |
| `club` | `club.run_teams` | 1 | `inference_teams` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_independent_review_club/job.py#L613) |
| `publication` | `publication.publish_handoff` | 1 | `lifecycle` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_independent_review_club/job.py#L724) |
| `publication` | `publication.publish_ledger_and_timeline` | 1 | `lifecycle` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_independent_review_club/job.py#L708) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_review_data_indexing` | `index_manifest` | `appsec-review/retrieval-manifest/2` | current_out | required | reject |
| `job_review_data_indexing` | `validation_snapshot` | `appsec-review/validation-snapshot/2` | current_out | optional | gap |
| `job_review_data_indexing` | `accepted_input_summary` | `appsec-review/review-data-indexing-inputs/2` | current_out | required | reject |
| `job_review_data_indexing` | `cross_domain_links` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_review_data_indexing` | `precomputed_products` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_review_data_indexing` | `coverage_matrices` | `appsec-review/coverage-matrices/2` | current_out | required | reject |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_cfg` | `appsec-review/tree-sitter-cfg/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_acceptance` | `appsec-review/tree-sitter-ast/1` | current_out | required | reject |
| `job_cpg_analysis` | `cpg_graph_coverage` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpg_analysis` | `cpg_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_cpg_analysis` | `cpg_summary` | `appsec-review/cpg-analysis/1` | current_out | required | reject |
| `job_cpg_analysis` | `cpg_binary` | `application/octet-stream` | current_out | optional | gap |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_svf_alias_analysis` | `svf_alias_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_svf_alias_analysis` | `svf_alias_summary` | `appsec-review/svf-alias-analysis-handoff/1` | current_out | required | reject |
| `job_cpp_symbol_index` | `clangd_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_symbol_index` | `clangd_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_cpp_symbol_index` | `clangd_summary` | `appsec-review/cpp-symbol-index/1` | current_out | required | reject |
| `job_debug_symbol_indexing` | `normalized_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_debug_symbol_indexing` | `symbol_coverage` | `appsec-review/debug-symbol-coverage/1` | current_out | required | reject |
| `job_debug_symbol_indexing` | `debug_symbol_summary` | `appsec-review/debug-symbol-indexing/1` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | current_out | optional | gap |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | current_out | required | reject |
| `job_code_graph_index` | `code_graph_summary` | `appsec-review/code-graph-index/1` | current_out | required | reject |
| `job_code_graph_index` | `alternate_cpg_index` | `appsec-review/alternate-cpg/1` | current_out | optional | gap |
| `job_code_graph_index` | `alternate_cpg` | `appsec-review/alternate-cpg/1` | current_out | optional | gap |
| `job_project_build` | `project_build_dispatch` | `appsec-review/project-build-dispatch/3` | current_out | required | reject |
| `job_project_build` | `probe_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | current_out | required | reject |
| `job_binary_evidence_indexing` | `binary_functions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_binary_evidence_indexing` | `binary_pseudo_c` | `appsec-review/binary-source-backing/1` | current_out | optional | gap |
| `job_binary_evidence_indexing` | `binary_evidence_summary` | `appsec-review/binary-evidence-index/1` | current_out | required | reject |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_post_build_security_assessment` | `build_security_documents` | `appsec-review/post-build-security-assessment/1` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_documents` | `appsec-review/ci-configuration-analysis-handoff/1` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_security_tagging` | `tag_assignments` | `appsec-review/tag-assignment/1` | current_out | required | reject |
| `job_security_tagging` | `tagging_documents` | `appsec-review/security-tagging-handoff/1` | current_out | required | reject |
| `job_threat_model_generation` | `generated_dfd` | `appsec-review/generated-dfd/1` | current_out | required | reject |
| `job_threat_model_generation` | `generated_threat_model` | `appsec-review/generated-threat-model/2` | current_out | required | reject |
| `job_threat_model_generation` | `generated_model_evidence` | `appsec-review/generated-model-evidence/1` | current_out | required | reject |
| `job_threat_model_generation` | `threat_model_documents` | `appsec-review/threat-model-generation/1` | current_out | required | reject |
| `job_threat_model_generation` | `threat_model_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_test_coverage` | `test_coverage` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_test_coverage` | `test_coverage_handoff` | `appsec-review/test-coverage-handoff/1` | current_out | required | reject |
| `job_profile_data` | `profile_data` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_profile_data` | `profile_data_handoff` | `appsec-review/profile-data-handoff/1` | current_out | required | reject |
| `job_source_history_analysis` | `history_signals` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | current_out | required | reject |
| `job_change_context_analysis` | `change_context` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_change_context_analysis` | `change_context_documents` | `appsec-review/change-context-analysis/1` | current_out | required | reject |
| `job_document_issue_analysis` | `document_navigation` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_document_issue_analysis` | `validation_snapshot` | `appsec-review/validation-snapshot/2` | current_out | optional | gap |
| `job_document_issue_analysis` | `document_issue_ledger` | `appsec-review/document-issue-ledger/1` | current_out | required | reject |
| `job_document_issue_analysis` | `document_drift_issues` | `appsec-review/document-drift-issue/1` | current_out | required | reject |
| `job_program_reachability` | `program_reachability_summary` | `appsec-review/program-reachability/1` | current_out | optional | gap |
| `job_input_route_index` | `input_route_summary` | `appsec-review/input-route-index/1` | current_out | optional | gap |
| `job_input_route_index` | `input_route_indexes` | `appsec-review/input-routes/2` | current_out | optional | gap |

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
      "timeout_seconds": "quick_model"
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
| unit | `tests/test_job_selection.py`<br>`tests/orchestration/test_topology.py`<br>`tests/unit/job_independent_review_club/test_club_issue_gate.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_document_issue_analysis`, `job_input_route_index`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_independent_review_club"]
  producer0["job_review_data_indexing"]
  input0["index_manifest"]
  input_schema0["appsec-review/retrieval-manifest/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_review_data_indexing"]
  input1["validation_snapshot"]
  input_schema1["appsec-review/validation-snapshot/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_review_data_indexing"]
  input2["accepted_input_summary"]
  input_schema2["appsec-review/review-data-indexing-inputs/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_review_data_indexing"]
  input3["cross_domain_links"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_review_data_indexing"]
  input4["precomputed_products"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_review_data_indexing"]
  input5["coverage_matrices"]
  input_schema5["appsec-review/coverage-matrices/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_target_catalog"]
  input6["target_artifact_inputs"]
  input_schema6["appsec-review/target-artifact-intake/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_target_catalog"]
  input7["source_files"]
  input_schema7["appsec-review/retrieval-index/2"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_target_catalog"]
  input8["declaration_symbols"]
  input_schema8["appsec-review/retrieval-index/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_target_catalog"]
  input9["components"]
  input_schema9["appsec-review/retrieval-index/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_target_catalog"]
  input10["target_documents"]
  input_schema10["appsec-review/retrieval-index/2"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_target_catalog"]
  input11["build_units"]
  input_schema11["appsec-review/retrieval-index/2"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_target_catalog"]
  input12["catalog_documents"]
  input_schema12["appsec-review/target-catalog/1"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_target_analysis_plan"]
  input13["analysis_plan"]
  input_schema13["appsec-review/retrieval-index/2"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_target_analysis_plan"]
  input14["analysis_plan_documents"]
  input_schema14["appsec-review/target-analysis-plan/1"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_tree_sitter_ast"]
  input15["tree_sitter_ast"]
  input_schema15["appsec-review/tree-sitter-normalizer/1"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_tree_sitter_ast"]
  input16["tree_sitter_coverage"]
  input_schema16["appsec-review/tree-sitter-ast/1"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_tree_sitter_ast"]
  input17["tree_sitter_node_shards"]
  input_schema17["appsec-review/tree-sitter-normalizer/1"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_tree_sitter_ast"]
  input18["tree_sitter_cfg"]
  input_schema18["appsec-review/tree-sitter-cfg/1"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_tree_sitter_ast"]
  input19["tree_sitter_acceptance"]
  input_schema19["appsec-review/tree-sitter-ast/1"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_cpg_analysis"]
  input20["cpg_graph_coverage"]
  input_schema20["appsec-review/retrieval-index/2"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_cpg_analysis"]
  input21["cpg_scope_coverage"]
  input_schema21["appsec-review/cpp-index-coverage/1"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_cpg_analysis"]
  input22["cpg_summary"]
  input_schema22["appsec-review/cpg-analysis/1"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_cpg_analysis"]
  input23["cpg_binary"]
  input_schema23["application/octet-stream"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_svf_alias_analysis"]
  input24["svf_alias_sets"]
  input_schema24["appsec-review/retrieval-index/2"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_svf_alias_analysis"]
  input25["svf_alias_scope_coverage"]
  input_schema25["appsec-review/cpp-index-coverage/1"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_svf_alias_analysis"]
  input26["svf_alias_summary"]
  input_schema26["appsec-review/svf-alias-analysis-handoff/1"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_cpp_symbol_index"]
  input27["clangd_symbols"]
  input_schema27["appsec-review/retrieval-index/2"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  producer28["job_cpp_symbol_index"]
  input28["clangd_coverage"]
  input_schema28["appsec-review/cpp-index-coverage/1"]
  producer28 --> input28 --> job
  input28 -. schema .-> input_schema28
  producer29["job_cpp_symbol_index"]
  input29["clangd_summary"]
  input_schema29["appsec-review/cpp-symbol-index/1"]
  producer29 --> input29 --> job
  input29 -. schema .-> input_schema29
  producer30["job_debug_symbol_indexing"]
  input30["normalized_symbols"]
  input_schema30["appsec-review/retrieval-index/2"]
  producer30 --> input30 --> job
  input30 -. schema .-> input_schema30
  producer31["job_debug_symbol_indexing"]
  input31["symbol_coverage"]
  input_schema31["appsec-review/debug-symbol-coverage/1"]
  producer31 --> input31 --> job
  input31 -. schema .-> input_schema31
  producer32["job_debug_symbol_indexing"]
  input32["debug_symbol_summary"]
  input_schema32["appsec-review/debug-symbol-indexing/1"]
  producer32 --> input32 --> job
  input32 -. schema .-> input_schema32
  producer33["job_cpp_compiled_analysis"]
  input33["cpp_build_graph"]
  input_schema33["appsec-review/retrieval-index/2"]
  producer33 --> input33 --> job
  input33 -. schema .-> input_schema33
  producer34["job_cpp_compiled_analysis"]
  input34["clang_ast"]
  input_schema34["appsec-review/retrieval-index/2"]
  producer34 --> input34 --> job
  input34 -. schema .-> input_schema34
  producer35["job_cpp_compiled_analysis"]
  input35["llvm_ir"]
  input_schema35["appsec-review/retrieval-index/2"]
  producer35 --> input35 --> job
  input35 -. schema .-> input_schema35
  producer36["job_cpp_compiled_analysis"]
  input36["binary_symbols"]
  input_schema36["appsec-review/retrieval-index/2"]
  producer36 --> input36 --> job
  input36 -. schema .-> input_schema36
  producer37["job_cpp_compiled_analysis"]
  input37["cpp_blocked_branches"]
  input_schema37["appsec-review/retrieval-index/2"]
  producer37 --> input37 --> job
  input37 -. schema .-> input_schema37
  producer38["job_cpp_compiled_analysis"]
  input38["cpp_plan_and_summary"]
  input_schema38["appsec-review/cpp-compiled-analysis/2"]
  producer38 --> input38 --> job
  input38 -. schema .-> input_schema38
  producer39["job_cpp_compiled_analysis"]
  input39["cpp_case_material"]
  input_schema39["application/octet-stream"]
  producer39 --> input39 --> job
  input39 -. schema .-> input_schema39
  producer40["job_code_graph_index"]
  input40["code_graph_facts"]
  input_schema40["appsec-review/graph-fact/1"]
  producer40 --> input40 --> job
  input40 -. schema .-> input_schema40
  producer41["job_code_graph_index"]
  input41["code_graph_summary"]
  input_schema41["appsec-review/code-graph-index/1"]
  producer41 --> input41 --> job
  input41 -. schema .-> input_schema41
  producer42["job_code_graph_index"]
  input42["alternate_cpg_index"]
  input_schema42["appsec-review/alternate-cpg/1"]
  producer42 --> input42 --> job
  input42 -. schema .-> input_schema42
  producer43["job_code_graph_index"]
  input43["alternate_cpg"]
  input_schema43["appsec-review/alternate-cpg/1"]
  producer43 --> input43 --> job
  input43 -. schema .-> input_schema43
  producer44["job_project_build"]
  input44["project_build_dispatch"]
  input_schema44["appsec-review/project-build-dispatch/3"]
  producer44 --> input44 --> job
  input44 -. schema .-> input_schema44
  producer45["job_project_build"]
  input45["probe_workspaces"]
  input_schema45["application/octet-stream"]
  producer45 --> input45 --> job
  input45 -. schema .-> input_schema45
  producer46["job_language_build"]
  input46["build_actions"]
  input_schema46["appsec-review/retrieval-index/2"]
  producer46 --> input46 --> job
  input46 -. schema .-> input_schema46
  producer47["job_language_build"]
  input47["jvm_build_actions"]
  input_schema47["appsec-review/retrieval-index/2"]
  producer47 --> input47 --> job
  input47 -. schema .-> input_schema47
  producer48["job_language_build"]
  input48["language_build_receipts"]
  input_schema48["appsec-review/language-build-handoff/2"]
  producer48 --> input48 --> job
  input48 -. schema .-> input_schema48
  producer49["job_language_build"]
  input49["build_workspaces"]
  input_schema49["application/octet-stream"]
  producer49 --> input49 --> job
  input49 -. schema .-> input_schema49
  producer50["job_artifact_indexing"]
  input50["artifact_catalog"]
  input_schema50["appsec-review/retrieval-index/2"]
  producer50 --> input50 --> job
  input50 -. schema .-> input_schema50
  producer51["job_artifact_indexing"]
  input51["archive_members"]
  input_schema51["appsec-review/retrieval-index/2"]
  producer51 --> input51 --> job
  input51 -. schema .-> input_schema51
  producer52["job_artifact_indexing"]
  input52["artifact_relationships"]
  input_schema52["appsec-review/retrieval-index/2"]
  producer52 --> input52 --> job
  input52 -. schema .-> input_schema52
  producer53["job_artifact_indexing"]
  input53["artifact_index_summary"]
  input_schema53["appsec-review/artifact-indexing/1"]
  producer53 --> input53 --> job
  input53 -. schema .-> input_schema53
  producer54["job_binary_evidence_indexing"]
  input54["binary_functions"]
  input_schema54["appsec-review/retrieval-index/2"]
  producer54 --> input54 --> job
  input54 -. schema .-> input_schema54
  producer55["job_binary_evidence_indexing"]
  input55["binary_pseudo_c"]
  input_schema55["appsec-review/binary-source-backing/1"]
  producer55 --> input55 --> job
  input55 -. schema .-> input_schema55
  producer56["job_binary_evidence_indexing"]
  input56["binary_evidence_summary"]
  input_schema56["appsec-review/binary-evidence-index/1"]
  producer56 --> input56 --> job
  input56 -. schema .-> input_schema56
  producer57["job_post_build_security_assessment"]
  input57["build_security"]
  input_schema57["appsec-review/retrieval-index/2"]
  producer57 --> input57 --> job
  input57 -. schema .-> input_schema57
  producer58["job_post_build_security_assessment"]
  input58["build_security_documents"]
  input_schema58["appsec-review/post-build-security-assessment/1"]
  producer58 --> input58 --> job
  input58 -. schema .-> input_schema58
  producer59["job_ci_configuration_analysis"]
  input59["ci_findings"]
  input_schema59["appsec-review/retrieval-index/2"]
  producer59 --> input59 --> job
  input59 -. schema .-> input_schema59
  producer60["job_ci_configuration_analysis"]
  input60["ci_documents"]
  input_schema60["appsec-review/ci-configuration-analysis-handoff/1"]
  producer60 --> input60 --> job
  input60 -. schema .-> input_schema60
  producer61["job_ci_configuration_analysis"]
  input61["ci_tool_io"]
  input_schema61["appsec-review/container-execution/1"]
  producer61 --> input61 --> job
  input61 -. schema .-> input_schema61
  producer62["job_security_tagging"]
  input62["tag_assignments"]
  input_schema62["appsec-review/tag-assignment/1"]
  producer62 --> input62 --> job
  input62 -. schema .-> input_schema62
  producer63["job_security_tagging"]
  input63["tagging_documents"]
  input_schema63["appsec-review/security-tagging-handoff/1"]
  producer63 --> input63 --> job
  input63 -. schema .-> input_schema63
  producer64["job_threat_model_generation"]
  input64["generated_dfd"]
  input_schema64["appsec-review/generated-dfd/1"]
  producer64 --> input64 --> job
  input64 -. schema .-> input_schema64
  producer65["job_threat_model_generation"]
  input65["generated_threat_model"]
  input_schema65["appsec-review/generated-threat-model/2"]
  producer65 --> input65 --> job
  input65 -. schema .-> input_schema65
  producer66["job_threat_model_generation"]
  input66["generated_model_evidence"]
  input_schema66["appsec-review/generated-model-evidence/1"]
  producer66 --> input66 --> job
  input66 -. schema .-> input_schema66
  producer67["job_threat_model_generation"]
  input67["threat_model_documents"]
  input_schema67["appsec-review/threat-model-generation/1"]
  producer67 --> input67 --> job
  input67 -. schema .-> input_schema67
  producer68["job_threat_model_generation"]
  input68["threat_model_observations"]
  input_schema68["appsec-review/retrieval-index/2"]
  producer68 --> input68 --> job
  input68 -. schema .-> input_schema68
  producer69["job_test_coverage"]
  input69["test_coverage"]
  input_schema69["appsec-review/retrieval-index/2"]
  producer69 --> input69 --> job
  input69 -. schema .-> input_schema69
  producer70["job_test_coverage"]
  input70["test_coverage_handoff"]
  input_schema70["appsec-review/test-coverage-handoff/1"]
  producer70 --> input70 --> job
  input70 -. schema .-> input_schema70
  producer71["job_profile_data"]
  input71["profile_data"]
  input_schema71["appsec-review/retrieval-index/2"]
  producer71 --> input71 --> job
  input71 -. schema .-> input_schema71
  producer72["job_profile_data"]
  input72["profile_data_handoff"]
  input_schema72["appsec-review/profile-data-handoff/1"]
  producer72 --> input72 --> job
  input72 -. schema .-> input_schema72
  producer73["job_source_history_analysis"]
  input73["history_signals"]
  input_schema73["appsec-review/retrieval-index/2"]
  producer73 --> input73 --> job
  input73 -. schema .-> input_schema73
  producer74["job_source_history_analysis"]
  input74["history_documents"]
  input_schema74["appsec-review/source-history-analysis/2"]
  producer74 --> input74 --> job
  input74 -. schema .-> input_schema74
  producer75["job_change_context_analysis"]
  input75["change_context"]
  input_schema75["appsec-review/retrieval-index/2"]
  producer75 --> input75 --> job
  input75 -. schema .-> input_schema75
  producer76["job_change_context_analysis"]
  input76["change_context_documents"]
  input_schema76["appsec-review/change-context-analysis/1"]
  producer76 --> input76 --> job
  input76 -. schema .-> input_schema76
  producer77["job_document_issue_analysis"]
  input77["document_navigation"]
  input_schema77["appsec-review/retrieval-index/2"]
  producer77 --> input77 --> job
  input77 -. schema .-> input_schema77
  producer78["job_document_issue_analysis"]
  input78["validation_snapshot"]
  input_schema78["appsec-review/validation-snapshot/2"]
  producer78 --> input78 --> job
  input78 -. schema .-> input_schema78
  producer79["job_document_issue_analysis"]
  input79["document_issue_ledger"]
  input_schema79["appsec-review/document-issue-ledger/1"]
  producer79 --> input79 --> job
  input79 -. schema .-> input_schema79
  producer80["job_document_issue_analysis"]
  input80["document_drift_issues"]
  input_schema80["appsec-review/document-drift-issue/1"]
  producer80 --> input80 --> job
  input80 -. schema .-> input_schema80
  producer81["job_program_reachability"]
  input81["program_reachability_summary"]
  input_schema81["appsec-review/program-reachability/1"]
  producer81 --> input81 --> job
  input81 -. schema .-> input_schema81
  producer82["job_input_route_index"]
  input82["input_route_summary"]
  input_schema82["appsec-review/input-route-index/1"]
  producer82 --> input82 --> job
  input82 -. schema .-> input_schema82
  producer83["job_input_route_index"]
  input83["input_route_indexes"]
  input_schema83["appsec-review/input-routes/2"]
  producer83 --> input83 --> job
  input83 -. schema .-> input_schema83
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

## Process

Source: [job handler](../../src/appsec_review/jobs/job_independent_review_club/job.py),
[dissection scope](../../src/appsec_review/jobs/job_independent_review_club/dissection_scope.py),
[coordinator](../../src/appsec_review/jobs/job_independent_review_club/manager.py),
[coordination store](../../src/appsec_review/jobs/job_independent_review_club/coordination.py),
[publication](../../src/appsec_review/jobs/job_independent_review_club/publication.py),
[timeline](../../src/appsec_review/jobs/job_independent_review_club/timeline.py), and
[club contracts](../../src/appsec_review/review/independent_club.py).

### `board`

1. Enforce `sast_blind = true` and reject evaluator-root corpora (`_check_evaluator_isolation`)
   before reading any upstream payload. Resolve non-SAST `Artifact`s
   declared in `Job.consumes` (`ctx.inputs(...)`, `ctx.read_json_inputs(...)`,
   `ctx.sqlite_inputs(...)`) from `jobs/<upstream>/*/current/out/<artifact>/`, refusing any
   `SAST_PRODUCER_JOBS` (`job_evidence_collection`, `job_codeql_analysis`,
   `job_clang_static_analysis`, `job_cbmc_analysis`, `job_esbmc_analysis`,
   `job_artifact_security_analysis`),
   `observations` SQLite shards, SAST-derived priority scores, or scanner query projections.
2. Open the shared SAST-blind `RetrievalCore` via `open_club_retrieval_core`, which loads only the shards
   that `is_club_retrieval_shard_admissible` allows and runs its lookups in worker processes, over
   `job_review_data_indexing`, `job_target_catalog`
   (`source_files`, `declaration_symbols`, `components`, `target_documents`, `build_units`,
   `catalog_documents`), `job_target_analysis_plan` (`analysis_plan`), `job_code_graph_index`
   (`code_graph_facts`), and optional structural/context shards from `job_cpp_symbol_index`,
   `job_debug_symbol_indexing`, `job_binary_evidence_indexing`, `job_cpg_analysis`,
   `job_change_context_analysis`, `job_post_build_security_assessment`,
   `job_ci_configuration_analysis`, and `job_document_issue_analysis`.
3. Partition first-party components into deterministic `DissectionBoardScope` areas
   (`dissection_scope.py`) using structural topology, entrypoints, sinks, and change/environment
   signals without scanner findings. `coordination.max_areas_per_run` is `"all"` by default: every
   eligible area goes on the board, ordered by how outside input gets to it and by exposure
   ([order of the areas](../architecture/independent-review-club.md#order-of-the-areas), [T-5275](../TODO.md)).
   A number caps the board. The areas and files that it leaves out are listed as not checked. With
   `coordination.quick_look_promoted_areas` a small model looks at them first and adds the most promising ones to the board
   ([quick look](#quick-look-at-the-areas-over-the-limit)).
   - **Slices.** An area holds what one turn can show in full, so a large file is divided at function
     boundaries over several areas (`area:<component>:m01`, `:m02`, ..., `area_slices.py`). The board
     item records the lines of each part in `source_ranges`; a file without an entry there belongs to
     the area as a whole. Every line of a file is in one area. A function longer than a part is divided
     with a short overlap, and a part that does not begin at line 1 also shows the first lines of its
     file, marked as context (`file_header_context`).
   - **Names.** An area names every function, direct graph fact, guard and located build fact of its
     lines. Constants, types, fields, debug records and build actions without a file are named as
     examples, and a gap counts the others.
   - **Skipped files.** Pure data tables and long static text without code are not reviewed. The board
     lists each of them with its number of lines and the reason (`skipped_sources`), and a gap names it.
     A file with a function or a direct graph fact is never skipped. Code and build files that the source
     policy leaves out (vendored, test, generated and other sources that aren't first party) are listed
     with their `disposition`, and one gap per disposition states how many they are.
4. Open the [issue gate](../architecture/filtered-issue-stream.md) with the program stores of
   `job_program_reachability`. If reachability can't be decided, the attempt ends here with `ReachabilityMissingError`,
   before anything is paid for. With a `[vetting]` table that filters nothing there is no gate and no store is needed.
5. Write the board (`appsec-review/independent-club-board/1`) with scope IDs, file manifests, source
   SHA-256 digests, and coverage dispositions. The step keeps it as `dissection-board-scope.json`;
   publication writes it as `out/club_board_and_coverage/board.json`. A board without areas makes no
   model calls. The job never ends `NOT_APPLICABLE`: it ends `COMPLETED_WITH_GAPS` when there is a gap
   and `SUCCEEDED` otherwise.

### `club`

1. Initialize the deterministic Python `ClubManager` (`manager.py`) and `ClubCoordinationStore`
   (`coordination.py`, backed by `coordination/club_board.sqlite3` in the attempt, in WAL mode) to
   schedule `teams` (`2`) independent teams with opaque ids (`tm_<hex>`) under a
   semaphore enforcing `max_concurrent_inflight_calls` (`4`; none with `"auto"`, where the shared
   dispatcher decides) and global call/token
   budgets. Publication copies the database to `out/club_coordination_store/club_board.sqlite`.
2. Have each [`club_team_lead`](../generated/guidance.md#roles-club_team_lead) frame the assigned
   `DissectionBoardScope`, then execute [`club_outside_in_reviewer`](../generated/guidance.md#roles-club_outside_in_reviewer)
   (external entrypoints, trust boundaries, parsers, and request/protocol handlers) and
   [`club_inside_out_reviewer`](../generated/guidance.md#roles-club_inside_out_reviewer)
   (sensitive sinks, state transitions, authorization checks, and memory/resource lifetimes) in
   strict isolation over the SAST-blind retrieval tools of `DISSECTION_TOOLS` (`dissection_scope.py`:
   `find`, `search`, `expand`, `trace`, `read_excerpt`, `query_call_paths` and others). The answer is a
   `appsec-review/club-reviewer-observation/1` document. The manager seals it in the coordination
   store (`appsec-review/independent-club-observation/1`, `seal_sha256`) before peer exchange; a
   request to read the peer observations before both are sealed raises an `IntegrityError`.
3. Once both readings of an area are sealed, run
   [`club_team_lead`](../generated/guidance.md#roles-club_team_lead) reconciliation,
   and execute bounded autonomous follow-ups and cross-team questions
   (`coordination.max_followup_depth = 1`, `max_autonomous_followups_per_team = 1`,
   `max_cross_team_questions_per_team = 2`, `appsec-review/independent-club-followup-ledger/1`
   under `out/autonomous_followup_ledger/`). A follow-up below the allowed depth is not run; the
   ledger records it as `denied_depth_limit`.
4. Rate the propositions of the area, then check those that are severe enough for reachability
   (`review/club_gate.py`, with the scorer and the settings of `job_inference_security_review`). What is below the setting,
   held or not reachable isn't challenged. It stays in the published propositions, `issue_decisions` gives the reason, and
   `propositions_set_aside` in `accounting.json` counts it. `scored_with` in each decision names the models, prompt and settings
   of the rating; the review job asks again if its own differ. When several teams made the same claim, one that was let through is
   kept, otherwise one without a score, then a held one. A copy below the setting is only kept if all copies are.
   The issue trackers show such a claim as "Not challenged" with the reason, never as unresolved by Blue.
   Once the club's time limit is over, no new rating or reachability question starts; one that was already sent is finished and
   its answer kept. A claim whose reachability wasn't settled by then goes on as `unknown`, without a challenge, and the review job
   asks the open questions.
5. Run [`club_blue_challenger`](../generated/guidance.md#roles-club_blue_challenger)
   (`team_composition.blue_per_team = 1`; answer schema `appsec-review/club-blue-challenge/1`,
   published as `appsec-review/independent-club-challenge/1` under `out/embedded_blue_challenges/`) to test
   candidate claims against concrete code guards, caller preconditions, and type invariants without
   veto authority (`BlueChallengeDisposition`), then assemble neutral predicate propositions
   (`NeutralVerifierProposition`, `appsec-review/independent-club-verifier-handoff/1`) under
   `out/verifier_handoffs/` preserving lead/blue disagreements and `proposition.verifier_view()`
   projections. A challenge stays with its claim when the Lead's answer to it changes the order or drops claims.
   `club_blue_challenge_without_claim` in `gaps.jsonl` counts the challenges whose claim the answer doesn't have any more, so
   the job ends as `completed_with_gaps` then. A claim that Blue only declined to check has a
   [gap of its own](independent-review-club.md#refused-challenges).

### `publication`

1. Verify referential integrity across `club_board_and_coverage`, `sealed_observations`,
   `embedded_blue_challenges`, `autonomous_followup_ledger`, `verifier_handoffs`, and
   `club_coordination_store` in `publication.publish_ledger_and_timeline`: every sealed observation
   must match its `seal_sha256`, every document must carry its expected schema, and no
   `asr:tool_observation:` identity may appear in any of them.
2. Write `timeline.json` (`appsec-review/independent-club-timeline/1`) under
   `out/club_operator_timeline/` and write `accounting.json`
   (`appsec-review/independent-club-accounting/1`) plus `independent-review-club-handoff.json`
   under `out/club_accounting_and_metrics/` in `publication.publish_handoff`.
3. Stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB`
   `status.json` (`appsec-review/instance-status/1`), seal
   `jobs/job_independent_review_club/default/attempt_<NNNN>/` read-only (`chmod a-w`), and
   atomically flip `jobs/job_independent_review_club/default/current -> attempt_<NNNN>`.

## Dataflow

```mermaid
flowchart LR
  inputs["jobs/<non-SAST upstream>/*/current/out/<artifact>/"] --> job["job_independent_review_club"]
  job --> board["board.assemble_board -> out/club_board_and_coverage/"]
  board --> sealed["club.run_teams: sealed outside-in + inside-out -> out/sealed_observations/"]
  sealed --> reconcile["peer exchange + lead reconciliation -> out/autonomous_followup_ledger/"]
  reconcile --> gate["issue gate: severity, then reachability"]
  gate -->|"goes on"| blue["advisory Embedded Blue challenge -> out/embedded_blue_challenges/"]
  gate -->|"set aside or held, with its reason"| handoffs
  blue --> handoffs["neutral verifier propositions -> out/verifier_handoffs/ + out/club_coordination_store/"]
  handoffs --> pub["publication.publish_ledger_and_timeline + publish_handoff -> out/club_operator_timeline/ + out/club_accounting_and_metrics/"]
  pub --> current["chmod a-w + atomic current -> attempt_<NNNN>"]
  current --> isr["job_inference_security_review (independent_club_bridge + blind independent_verifier)"]
  board -. "area/file bounds or missing optional indices" .-> gaps["streaming gaps.jsonl (producer-gap/1)"]
  reconcile -. "budget / timeout / unverified citation" .-> gaps
  gaps --> current
  inputs -. "SAST input, evaluator root or missing program store" .-> stop["attempt fails"]
```

## Model usage

Four specialized worker roles execute under the
[`independent-club-workflow`](../generated/guidance.md#runtime_skills-independent-club-workflow)
runtime skill:

- [`club_team_lead`](../generated/guidance.md#roles-club_team_lead) (`reasoning` role): frames per-area hypotheses, reconciles sealed reviewer observations after peer-exchange unlock, dispatches depth-1 follow-ups, and formulates neutral `NeutralVerifierProposition` handoffs.
- [`club_outside_in_reviewer`](../generated/guidance.md#roles-club_outside_in_reviewer) (`reasoning` role): traces attacker-controlled inputs from external entrypoints and trust boundaries inward, submitting sealed observations before peer exchange.
- [`club_inside_out_reviewer`](../generated/guidance.md#roles-club_inside_out_reviewer) (`reasoning` role): audits security-sensitive sinks, invariants, and state/memory primitives outward toward callers, submitting sealed observations before peer exchange.
- [`club_blue_challenger`](../generated/guidance.md#roles-club_blue_challenger) (`reasoning` role): attempts concrete code-cited falsification of reconciled candidates (`contradicts`, `narrows`, `unresolved`) without vetoing handoff publication.

The ratings of the propositions are model calls as well, but not of a club role: the
[review's scorer](../architecture/inference-security-review.md#score-before-vetting) makes them with the review's `models`,
`pre_vetting`, `first_check`, `reach_judgments` and `budgets` settings. They count against a budget of their own in this attempt
and carry this job's id in the run log and in the usage figures. That budget is as large as the review's own (`budgets` of
`job_inference_security_review`), and the review job starts with a full one again. So the ratings of the club and all calls that
the review counts can together use up to twice the configured amount. The questions about reachability count toward none of
these budgets, in either job.

The [quick look](#quick-look-at-the-areas-over-the-limit), which is off by default, makes its calls with the club's
`models.quick_look` profile, as `lead_triager` with the
[`club_area_scout`](../generated/guidance.md#roles-club_area_scout) guidance. They have a budget of their own of the same
size as the ratings (`budgets` of `job_inference_security_review`) and use the `retry` settings of that job.

Python `ClubManager` owns scheduling, phase gates, answer-schema validation (`ClubSchemaSet`), concurrency
(`max_concurrent_inflight_calls = 4`), whole-job budgets (`budgets.max_model_turns = 20000`,
`max_input_tokens`, `max_output_tokens`, `max_retrieval_queries = 80000`), limits per call
(`models.default.max_turns = 6`, `max_queries = 40`), deadlines
(`worker_assignment_timeout_seconds = 1200`, `stage_stall_seconds = "stage_stall"`, no total
deadline by default), and SQLite coordination state; model prose never mutates phase
state directly or overrides downstream `independent_verifier` confirmation.

## Quick look at the areas over the limit

On a large target `max_areas_per_run` leaves most areas unread. The quick look asks a small model about each of them, one short
call per area, and the best ones are read by the teams in addition to the limit. It is **off by default**. A profile or the
host's settings file (`data/local-exclusions.toml`) turns it on with a number of areas and a model. The host's file needs every
line of the model table:

```toml
[jobs.job_independent_review_club.settings.coordination]
max_areas_per_run = 100
quick_look_promoted_areas = 200

[jobs.job_independent_review_club.settings.models.quick_look]
provider = "copilot-sdk"
model = "claude-haiku-5.5"
reasoning = "low"
max_input_tokens = 32000
max_output_tokens = 8000
max_queries = 0
max_turns = 1
timeout_seconds = 300
thinking_min_output_tokens = 4096
```

Both need the `job_inference_security_review` settings in the same run. Without a limit
on the areas there is nothing to look at. Every promoted area costs as much as any other area of the club, which is far more than
the quick look itself.

- **What the model sees.** The source of the area. If that is more than `max_input_tokens` allows, the functions that outside
  input gets closest to come first, and the request says how many lines are missing. With it go the established
  [routes of outside input](job_input_route_index.md) and the programs that the area is built into. It gets no scanner result
  and no tools.
- **What it answers.** A score from 0 to 100 and up to three concerns: function, lines, what might go wrong, what would rule it
  out (`appsec-review/club-quick-look-result/1`). A concern whose lines or function aren't in the source that was shown is
  dropped and counted.
- **What follows.** The areas with the highest scores and at least one concern that holds are put on the board after the others.
  The teams aren't told why, and don't see the concerns. The answers are no findings.
- **What is reported.** All other areas stay in the gap `club_areas_not_checked`, which also says how many of them got a quick
  look only and for how many it failed. `omitted_areas` of the board document has the score and the concerns of each. An area
  without a concern is not clean. `quick-look.json` of the step has every answer, the counts and the tokens.
- **Failures.** The calls run in parallel in the work order of the areas. One that fails leaves only its own area without an
  answer. An identical request uses the [stored answer](recovery-repair.md#reusing-paid-answers-after-a-restart).

**Turning it on for a run that has already started.** Add the settings to the host's file while the run is stopped, and run the
club again. A finished club keeps its result unless you name it:

```sh
scripts/review-restart.sh --run-id RUN --rerun-job job_independent_review_club --dry-run
scripts/review-restart.sh --run-id RUN --rerun-job job_independent_review_club
```

- **The first areas aren't paid for again**, if [`--recording reuse`](recovery-repair.md#reusing-paid-answers-after-a-restart)
  was on **before the earlier club attempt started** and the version of the code builds the same requests in the same order of
  the areas. They don't see the promoted areas: a follow-up, a question to another team or a shared web route that leads there
  stays as it was without the quick look.
- **What can still be asked again:** calls that failed, and a turn that holds questions of other teams, when these arrive at
  another moment than before. Promoted areas can send questions too.
- **What runs again as well:** everything after the club.

**Measured.** On a C and C++ test program with 31 planted faults, cut into 274 areas of at least 60 lines, of which 59 are its own
code and the rest is library code. How many of the faults are in the first tenth and the first quarter of the areas:

| Order | All areas: 10 % | 25 % | Own code only: 10 % | 25 % | $ per area |
| --- | --- | --- | --- | --- | --- |
| Random | 3 | 8 | 3 | 8 | |
| Work order of the areas | 10 | 26 | 1 | 6 | |
| `claude-haiku-5.5`, low (two runs) | 26, 27 | 31, 31 | 9, 11 | 22, 22 | 0.0012 |
| `claude-haiku-5.5`, medium | 27 | 31 | 9 | 22 | 0.0014 |
| `gpt-6-luna`, low | 24 | 27 | 9 | 21 | 0.0006 |
| `gpt-6-luna`, medium | 25 | 29 | 8 | 20 | 0.0008 |
| `gemini-4-hydrogen`, low | 25 | 28 | 10 | 22 | 0.0141 |

- The 23 areas that the job makes of this program are larger and cost $0.0025 each. They are too few to tell the models apart.
  On them the work order has 8 faults in the first quarter, the small model 14 and 17.
- In two runs of the same model, 52 of the 68 areas in the first quarter of all areas were the same.
- A call took 10 to 40 seconds, depending on the load of the provider. No model refused.
- The planted faults are short and plain. Of five published faults in the library code, the first quarter had one in the one run
  and two in the other. So a low score says little about a subtle fault.

## Claims that an answer leaves out

A team lead can lose claims in three ways. Its prompt allows 12 in one answer. After a follow-up it answers again, and only that
answer counts. And its answer to the challenges of Embedded Blue takes the place of the one before. With
`remaining_claim_rounds` the club asks the lead for what is missing. It is **off by default**; a profile or the host's settings
file turns it on:

```toml
[jobs.job_independent_review_club.settings.coordination]
remaining_claim_rounds = 3
```

- **When the lead is asked.** When one of its first two answers has 12 claims or more, or when the second one lacks claims of the
  first. The same claim in other words counts as there if it is about the same function or sink and kind of fault and at least
  40 % of the words are the same.
- **What it is asked.** A call of its own (`reconcile_remaining_claims`) with the same area and observations and a list of the
  claims so far. For each claim that is missing in the second answer the lead says keep, merged into another claim, or withdrawn
  with a reason. One that it doesn't answer for stays. Then it adds the claims that are still missing.
- **When it ends.** When an answer has fewer than 12 claims or nothing new, or after the configured number of rounds.
- **What follows.** Kept and added claims get their own challenge and their own answers to it, after those of the first claims.
  Neither can take the place of the other.
- **Answers to a challenge.** With this setting a claim that such an answer drops without a word stays, with Blue's word on it,
  unless Blue contradicted it or a new claim about the same function or sink takes its place. If the answer has 12 claims or
  more, a contradicted one stays too, because there may have been no room for it. With or without the setting, a claim that only
  says an unchanged claim of the same answer in other words isn't added, unless Blue contradicted the unchanged one.
- **What is recorded.** `remaining_claims` in the area's record has the counts and what was merged. A withdrawn claim is in
  `withdrawn_propositions` with `answer_outcome = "withdrawn_by_lead"` and the reason. A claim of an answer to a challenge that
  only repeats another one is in `repeated_propositions`, with that one's id in `represented_by`.

These gaps, with counts, are recorded with and without the setting:

| Gap | Meaning |
| --- | --- |
| `club_claims_left_out` | The last answer still reached the limit of 12, so there may be more |
| `club_claims_dropped` | Claims of the first answer aren't in the second one, and the lead isn't asked about them because the setting is off |
| `club_remaining_claims_failed` | The call failed. The claims it was about stay |
| `club_answer_cut` | An answer had more than is taken: 16 claims, 8 follow-ups or 8 questions of a lead, or the text and citations of an observation |
| `club_questions_not_sent` | Questions to other teams over the configured number, or in a later answer than the first |
| `club_followups_refused` | Follow-ups of the lead that weren't looked up: over the depth limit, out of scope or after the deadline |

The lead's other requests don't change, nor do those of the reviewers and of Blue about the first claims. So it can be turned on
[for a stopped run](#quick-look-at-the-areas-over-the-limit) like the quick look, and only the new calls are paid.

The club can't tell which functions a reviewer named and the lead passed over: an observation is free text with a list of places,
and these include the ones that the reviewer found in order. So that doesn't start a call, but the call asks the lead to go
through each of them.

## Gaps

Canonical `appsec-review/producer-gap/1` records stream to `gaps.jsonl` via `ctx.record_gap(...)`
in `O(1)` memory:

- Coverage bounds and optional inputs: unavailable optional non-SAST structural/context shards
  (C/C++ symbols, debug/binary indices, CPG, change context, build/CI/document analysis),
  areas left out by an explicit `max_areas_per_run` number (`club_areas_not_checked`, and the scope `repeated_areas` for those whose source lines are in an area on the board; with a [quick look](#quick-look-at-the-areas-over-the-limit), how many got only that), skipped data tables and static text, and exhausted
  follow-up, cross-team question, or total model-call budgets (`COMPLETED_WITH_GAPS`).
- [Claims that an answer leaves out](#claims-that-an-answer-leaves-out), and parts of an answer that are over its size.
- Routes of outside input: if [`job_input_route_index`](job_input_route_index.md) has no index, or one that lacks a build or was
  made from incomplete stores, a gap with the scope `board_order` says so. Only for targets with C or C++ files.
- Source that was not shown: before each turn the club compares the excerpts with the lines the area
  is responsible for. If a line is missing, or a file could not be read, a gap names it and the area
  stays unfinished instead of being closed as reviewed. A file the board itself could not read has its
  own gap from the start and does not keep the area open.
- Unfinished work: every board area ends as done, failed or waiting, and the three counts must add
  up to the board (`work_accounting` in the board document, `areas_unfinished` and `work_complete`
  in `accounting.json`). An area left by the deadline, a used-up budget or a failed reading is
  reported with its reason, so the club cannot end `SUCCEEDED` with areas left over.
- Unrated propositions: `club_claim_scoring_unfinished` gives the number of propositions that were never asked about, because the
  budget for ratings or the time of the club was used up. `club_claim_scoring_unrated` says how many others have no
  rating, and why. If none has one, the job only finishes when a restart wouldn't change that: every model refused them, or
  they are over the models' token limits. Propositions without a rating are held as `not_scored`, except those that are known
  to be exploited or about an open password or key.
- Partial caller lists: `caller_edges` ends with one `{"caller_list": "partial", "reasons": [...]}`
  entry when a caller lookup was unanswered, cut or joined to an incomplete graph. The verifier is
  told not to read such a list as all the callers.
- Worker and citation rejections: worker turn/tool/timeout exhaustion, malformed structured tool
  envelopes, or candidate propositions whose file hashes or line spans fail first-party source
  verification (recorded in `accounting.json` and `gaps.jsonl`, excluded from verified
  propositions).
- Invariant violations: SAST producer leakage, evaluator-root access or a premature read of peer
  observations fail the attempt (`IntegrityError` or `ValueError`) rather than publishing degraded
  club outputs.
- No answer from the provider: if the provider is down, the job waits for it and then stops. Otherwise the question is
  asked once more. If at least four areas and more than `lanes.incomplete_gap_ratio` of the inference review stay open,
  the job stops. Below that the area gets the gap `not checked: no answer from the provider` ([recovery runbook](recovery-repair.md#when-the-model-provider-gives-no-answer)).
- Stops of the issue gate: a missing program store (`ReachabilityMissingError`), a run without a `[vetting]` table
  (`VettingNotConfiguredError`), an outage of the scorer (`LeadCheckOutageError`) and too many unusable ratings
  (`UnusableAnswersError`) end the attempt with the name of what is wrong.

A step that faults is retried once. A second fault of the same step fails the job (`Job.stop_on_fault`):
nothing is sealed as `current`, and no job that needs its results starts. Independent jobs, also paid ones, go on. A worker that failed
through the machine or our own code, not through a model answer, faults its step too. Fix the cause and restart
the same run ([recovery runbook](recovery-repair.md#a-step-that-fails-twice)).

## Acceptance

1. **A. Inputs:** Verify consumed `current` attempt bindings come exclusively from declared
   non-SAST producers, `open_club_retrieval_core` loaded zero `observations` or SAST-priority
   shards, and `board.json` source hashes match `job_target_catalog`'s `source_manifest`.
2. **B. Independent comparison:** Inspect `club_board.sqlite` and `timeline.json` to confirm
   both observations of an area were sealed before its reconciliation,
   no follow-up was dispatched below depth `1`, Blue challenges keep their dispositions without
   dropping disputed candidates, and `verifier_handoffs` `verifier_view()` payloads strip club
   rhetoric while citing exact first-party spans.
3. **C. Gaps:** Reconcile `gaps.jsonl` (`appsec-review/producer-gap/1`) and `accounting.json`
   against omitted optional indices, clipped board areas, worker timeouts/budget stops, and the
   walk's approved expected gap list.
4. **D. Baseline:** At authorized walk acceptance, record corpus namespace, model/role bindings,
   board scope count, sealed-observation/challenge/proposition counts, and `stepwise.py accept`
   baseline. No live model walk is claimed by this documentation.

## Resume and invalidation

`ResumePlanner` reuses `jobs/job_independent_review_club/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) records a reusable terminal status
(`SUCCEEDED`, `COMPLETED_WITH_GAPS`, `NOT_APPLICABLE`), `retry_required` is false, and
`source_fingerprint`, `job_config_sha256` (including resolved model, prompt/guidance, and role
bindings), `input_identity`, and upstream `current` attempt bindings match.

Topological `--restart-from-job job_independent_review_club` (`prepare_topological_restart`)
unlinks `current` on `job_independent_review_club` and all transitive descendants
(`job_inference_security_review`, finding reports, dossiers, and publication gates) in DAG order
while preserving historical `attempt_<NNNN>` directories (including the coordination database and
`timeline.json`) for forensic inspection and keeping valid upstream `*/current` symlinks intact.
A rerun executes in a fresh `attempt_<NNNN>/` directory, seals `out/` read-only (`chmod a-w`), and
atomically flips `current -> attempt_<NNNN>`. See [jobs and runtime](../architecture/jobs-and-runtime.md)
and [job-local operational tuning](job-tuning.md).
