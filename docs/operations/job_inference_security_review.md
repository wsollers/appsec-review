---
title: "inference_security_review"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_inference_security_review"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# inference_security_review

## Purpose

Investigate scanner leads and bounded hunt opportunities through separate review teams, then
publish an auditable claim ledger, scored finding packages, coverage and attack-chain outcomes.
Scanner assertions, priority, tags, document hypotheses and generated threat maps do not establish
claim predicates by themselves. Deterministic evidence/adjudication rules distinguish supported
from confirmed findings; publication, scoring, judge agreement and compile-only PoC eligibility
are separate decisions.

Every issue is scored before it is vetted. Issues below `[vetting] severities`, and issues for which the
reachability step finds no way from untrusted input, are set aside: they aren't refuted, verified or judged, and the
reports list them. The [filtered issue stream](../architecture/filtered-issue-stream.md) describes the rule
and who reads it.

For a no-claim hunt, use the protected [single-hunter activity query](finding-metrics.md#following-one-hunter)
on the accepted run. It resolves the assigned task and the evidence returned, dispatched and cited
without running another review. Neither this projection nor its receipt links change a cell's grant.

An optional owner-supplied `settings.bounded_club` register adds fixed-question comparisons
after the discovery/claim ledger is sealed. Separately, when `job_independent_review_club`
publishes neutral propositions (`verifier_handoffs`, `club_board_and_coverage`,
`club_accounting_and_metrics`) via `Job.consumes`,
[`independent_club_bridge.py`](../../src/appsec_review/jobs/job_inference_security_review/independent_club_bridge.py)
evaluates every `NeutralVerifierProposition` (including those disputed by Embedded Blue) in
parallel fresh blinded `independent_verifier` sessions (`independent-club-verifier-bridge/1`) using
the shared SAST-blind `open_club_retrieval_core` for depth-1 club follow-ups, receiving only
`proposition.verifier_view()` (zero club prose, zero votes, zero `blue_disposition`), enforcing
`verify_independence()` against `origin_actor_records` and `forbidden_markers`, publishing
`independent_club_verification` without mutating Lane A (`lead`) or Lane B (`hunt`) denominators,
and synthesizing hash-bound `appsec-review/independent-club-promoted-downstream/1` +
`appsec-review/independent-club-promoted-relations/1` packages for novel confirmed/supported Club
findings so they flow into PoC, remediation, dossiers, and `job_final_publication_gate`.
[Configure and inspect the bounded club](inference-security-review.md#bounded-hunt-club).

The typed `Job.consumes` contract admits `job_code_graph_index/alternate_cpg_index`
(`appsec-review/alternate-cpg/1`) as optional producer evidence from
`jobs/job_code_graph_index/*/current/out/alternate_cpg_index/`. Reading its
`analysis/alternate-cpg` shard still requires the exact consumed `Artifact` binding and unchanged
shard bytes; availability alone grants no read permission. Missing graph coverage remains a gap,
not evidence of safety. This closes the downstream declaration omission tracked by T-5080.

**Blue-team interpretation.** An operator can use the [ASVS crosswalk](../architecture/owasp-control-workbench.md#control-to-failure-mode-reference)
to identify candidate attack scenarios for an issue's CWE. As the [audit logging example](../assets/control-crosswalk.svg)
shows, a neighboring failure mode may lead to a different scenario or none at all. A catalog
path is not an input grant or a claim predicate: blue and verifier cells still need admitted
target evidence for applicability, reachability and mitigation. They do not call operator MCP.

<!-- generated:begin job=job_inference_security_review -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

inference_security_review

Job: `job_inference_security_review`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `adjudicate` | `adjudicate.apply_policy` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L1565) |
| `attack_chains` | `attack_chains.compose_candidates` | 1 | `inference_teams` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L1630) |
| `attack_chains` | `attack_chains.refute_edges` | 1 | `inference_teams` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L1661) |
| `attack_chains` | `attack_chains.verify_weakest_links` | 1 | `inference_teams` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L1661) |
| `club_verification` | `club_verification.verify_propositions` | 1 | `inference_teams` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L2112) |
| `completeness` | `completeness.audit` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L1712) |
| `hunt_review` | `hunt_review.teams` | 1 | `inference_teams` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L1409) |
| `lead_review` | `lead_review.teams` | 1 | `inference_teams` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L1409) |
| `merge` | `merge.claims` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L1520) |
| `packages` | `packages.assemble_hunt_packages` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L1176) |
| `packages` | `packages.assemble_lead_packages` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L1176) |
| `packages` | `packages.plan_hunt_campaign` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L903) |
| `publication` | `publication.compare_approved_questions` | 1 | `inference_teams` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L1789) |
| `publication` | `publication.publish_claim_ledger` | 1 | `lifecycle` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L1750) |
| `publication` | `publication.publish_handoff` | 1 | `lifecycle` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L1833) |
| `scope` | `scope.accept_manifest` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L751) |
| `scope` | `scope.assemble_scope` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L770) |
| `scoring` | `scoring.score_claims` | 1 | `inference_score` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L1593) |
| `triage` | `triage.lead_severity` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_inference_security_review/job.py#L784) |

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
| `job_review_package_assembly` | `review_packages` | `appsec-review/review-package-manifest/2` | current_out | required | reject |
| `job_document_issue_analysis` | `document_issue_ledger` | `appsec-review/document-issue-ledger/1` | current_out | required | reject |
| `job_document_issue_analysis` | `document_drift_issues` | `appsec-review/document-drift-issue/1` | current_out | required | reject |
| `job_document_issue_analysis` | `document_navigation` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_document_issue_analysis` | `validation_snapshot` | `appsec-review/validation-snapshot/2` | current_out | optional | gap |
| `job_independent_review_club` | `club_board_and_coverage` | `appsec-review/independent-club-board/1` | current_out | required | reject |
| `job_independent_review_club` | `autonomous_followup_ledger` | `appsec-review/independent-club-followup-ledger/1` | current_out | required | reject |
| `job_independent_review_club` | `verifier_handoffs` | `appsec-review/independent-club-verifier-handoff/1` | current_out | required | reject |
| `job_independent_review_club` | `club_accounting_and_metrics` | `appsec-review/independent-club-accounting/1` | current_out | required | reject |
| `job_owasp_control_assessment` | `owasp_workbench` | `appsec-review/owasp-index-shard/1` | current_out | required | reject |
| `job_owasp_control_assessment` | `owasp_documents` | `appsec-review/owasp-workbench-result/1` | current_out | required | reject |
| `job_owasp_control_assessment` | `owasp_control_gaps` | `appsec-review/owasp-control-gap/1` | current_out | optional | gap |
| `job_program_reachability` | `program_reachability_summary` | `appsec-review/program-reachability/1` | current_out | optional | gap |
| `job_input_route_index` | `input_route_summary` | `appsec-review/input-route-index/1` | current_out | optional | gap |
| `job_input_route_index` | `input_route_indexes` | `appsec-review/input-routes/2` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `accepted_scope` | `scope` | `appsec-review/inference-review-accepted-scope/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `attack_chains` | `attack_chains` | `appsec-review/attack-chain-manifest/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `bounded_club_records` | `publication` | `application/json` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `bounded_club_report` | `publication` | `appsec-review/bounded-club-report/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `claim_ledger` | `publication` | `appsec-review/ledger-event/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `independent_club_verification` | `publication` | `appsec-review/independent-club-verification/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `issue_gate` | `publication` | `appsec-review/issue-gate/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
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
    "max_input_tokens": "all",
    "max_model_turns": "all",
    "max_output_tokens": "all",
    "max_requests_per_turn": 32,
    "max_retrieval_queries": "all",
    "max_window_lines": 240,
    "min_requests_per_turn": 1,
    "stage_stall_seconds": "stage_stall",
    "timeout_seconds": 0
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
      "timeout_seconds": "detailed_model"
    },
    "first_check": {
      "max_input_tokens": 128000,
      "max_output_tokens": 32000,
      "max_queries": 0,
      "max_turns": 1,
      "model": "claude-haiku-5-5",
      "provider": "claude-cli",
      "reasoning": "medium",
      "thinking_min_output_tokens": 4096,
      "timeout_seconds": "quick_model"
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
      "timeout_seconds": "detailed_model"
    },
    "second_opinion": {
      "max_input_tokens": 128000,
      "max_output_tokens": 32000,
      "max_queries": 0,
      "max_turns": 1,
      "model": "claude-sonnet-5-5",
      "provider": "claude-cli",
      "reasoning": "medium",
      "thinking_min_output_tokens": 4096,
      "timeout_seconds": "detailed_model"
    },
    "third_look": {
      "max_input_tokens": 128000,
      "max_output_tokens": 32000,
      "max_queries": 0,
      "max_turns": 1,
      "model": "claude-haiku-5-5",
      "provider": "claude-cli",
      "reasoning": "medium",
      "thinking_min_output_tokens": 4096,
      "timeout_seconds": "quick_model"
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
      "timeout_seconds": "quick_model"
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
      "timeout_seconds": "detailed_model"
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
  producer96["job_review_package_assembly"]
  input96["review_packages"]
  input_schema96["appsec-review/review-package-manifest/2"]
  producer96 --> input96 --> job
  input96 -. schema .-> input_schema96
  producer97["job_document_issue_analysis"]
  input97["document_issue_ledger"]
  input_schema97["appsec-review/document-issue-ledger/1"]
  producer97 --> input97 --> job
  input97 -. schema .-> input_schema97
  producer98["job_document_issue_analysis"]
  input98["document_drift_issues"]
  input_schema98["appsec-review/document-drift-issue/1"]
  producer98 --> input98 --> job
  input98 -. schema .-> input_schema98
  producer99["job_document_issue_analysis"]
  input99["document_navigation"]
  input_schema99["appsec-review/retrieval-index/2"]
  producer99 --> input99 --> job
  input99 -. schema .-> input_schema99
  producer100["job_document_issue_analysis"]
  input100["validation_snapshot"]
  input_schema100["appsec-review/validation-snapshot/2"]
  producer100 --> input100 --> job
  input100 -. schema .-> input_schema100
  producer101["job_independent_review_club"]
  input101["club_board_and_coverage"]
  input_schema101["appsec-review/independent-club-board/1"]
  producer101 --> input101 --> job
  input101 -. schema .-> input_schema101
  producer102["job_independent_review_club"]
  input102["autonomous_followup_ledger"]
  input_schema102["appsec-review/independent-club-followup-ledger/1"]
  producer102 --> input102 --> job
  input102 -. schema .-> input_schema102
  producer103["job_independent_review_club"]
  input103["verifier_handoffs"]
  input_schema103["appsec-review/independent-club-verifier-handoff/1"]
  producer103 --> input103 --> job
  input103 -. schema .-> input_schema103
  producer104["job_independent_review_club"]
  input104["club_accounting_and_metrics"]
  input_schema104["appsec-review/independent-club-accounting/1"]
  producer104 --> input104 --> job
  input104 -. schema .-> input_schema104
  producer105["job_owasp_control_assessment"]
  input105["owasp_workbench"]
  input_schema105["appsec-review/owasp-index-shard/1"]
  producer105 --> input105 --> job
  input105 -. schema .-> input_schema105
  producer106["job_owasp_control_assessment"]
  input106["owasp_documents"]
  input_schema106["appsec-review/owasp-workbench-result/1"]
  producer106 --> input106 --> job
  input106 -. schema .-> input_schema106
  producer107["job_owasp_control_assessment"]
  input107["owasp_control_gaps"]
  input_schema107["appsec-review/owasp-control-gap/1"]
  producer107 --> input107 --> job
  input107 -. schema .-> input_schema107
  producer108["job_program_reachability"]
  input108["program_reachability_summary"]
  input_schema108["appsec-review/program-reachability/1"]
  producer108 --> input108 --> job
  input108 -. schema .-> input_schema108
  producer109["job_input_route_index"]
  input109["input_route_summary"]
  input_schema109["appsec-review/input-route-index/1"]
  producer109 --> input109 --> job
  input109 -. schema .-> input_schema109
  producer110["job_input_route_index"]
  input110["input_route_indexes"]
  input_schema110["appsec-review/input-routes/2"]
  producer110 --> input110 --> job
  input110 -. schema .-> input_schema110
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
  output6["issue_gate"]
  output_schema6["appsec-review/issue-gate/1"]
  job --> output6
  output6 -. schema .-> output_schema6
  output7["lead_triage"]
  output_schema7["application/json"]
  job --> output7
  output7 -. schema .-> output_schema7
  output8["review_audit_continuations"]
  output_schema8["application/x-ndjson"]
  job --> output8
  output8 -. schema .-> output_schema8
  output9["review_audit_metadata"]
  output_schema9["appsec-review/review-audit-publication/1"]
  job --> output9
  output9 -. schema .-> output_schema9
  output10["review_cells"]
  output_schema10["appsec-review/cell-attempt-receipt/1"]
  job --> output10
  output10 -. schema .-> output_schema10
  output11["review_decision_audit"]
  output_schema11["appsec-review/review-audit-manifest/1"]
  job --> output11
  output11 -. schema .-> output_schema11
  output12["review_decision_bases"]
  output_schema12["appsec-review/decision-basis/1"]
  job --> output12
  output12 -. schema .-> output_schema12
  output13["review_decisions"]
  output_schema13["appsec-review/review-decision/1"]
  job --> output13
  output13 -. schema .-> output_schema13
  output14["review_packages"]
  output_schema14["appsec-review/review-package/7"]
  job --> output14
  output14 -. schema .-> output_schema14
  output15["review_verification_coverage"]
  output_schema15["appsec-review/verification-coverage/1"]
  job --> output15
  output15 -. schema .-> output_schema15
  output16["scores_and_findings"]
  output_schema16["appsec-review/finding-package/2"]
  job --> output16
  output16 -. schema .-> output_schema16
```

<!-- generated:end -->

## Process

See the [job handler](../../src/appsec_review/jobs/job_inference_security_review/job.py),
[team handler](../../src/appsec_review/jobs/job_inference_security_review/teams.py),
[deterministic stages](../../src/appsec_review/jobs/job_inference_security_review/stages.py) and
[adjudication table implementation](../../src/appsec_review/review/adjudication.py).

### `scope`

1. In `scope.accept_manifest`, resolve upstream SQLite index shards and optional
   `job_independent_review_club` neutral propositions (`verifier_handoffs`,
   `club_board_and_coverage`, `club_accounting_and_metrics`) via `Job.consumes`
   (`ctx.inputs(...)`, `ctx.sqlite_inputs(...)`, `ctx.read_json_inputs(...)`) from
   `jobs/<upstream>/*/current/out/`. Reject evaluator-root input, remove target-owned
   agent-guidance identities from cell scope, and classify each accepted source file's
   `disposition` (`test`, `vendored`, `generated`, `example` or `first_party`) against
   `settings.source_dispositions`.
2. In `scope.assemble_scope`, retain components, source/build languages, deterministically ordered
   `evidence_map` tuples and upstream scope gaps. Freeze the scope binding for all subsequent work.

### `triage`

1. In `triage.lead_severity`, apply `scope_leads` (`source_dispositions` and
   `lead_filters.stylistic`) before model triage and leave reported scanner severity intact. If
   configured off, publish the disabled triage record without invoking a model.
2. Otherwise collect in-scope unknown-severity leads, resolve bounded accepted source lines and run the
   audited severity triager with pinned CWE context and guidance.
3. With `first_check` on, ask about every in-scope lead whether it looks real and how bad it is if it does
   ([first check](lead-severity-triage.md#first-check-of-every-lead)). A rating below `[vetting] severities`
   sets the lead aside: it gets no lead package and keeps its row with the score. Of the leads that admission
   would leave out, one that looks real is admitted; one that needs more context gets a second look, then a
   [third one](lead-severity-triage.md#the-third-look), and is admitted when it stays undecided; one without an answer is recorded as unchecked and admitted. Excluded test
   and style leads are not sent. Steps 2 and 3 read a lead whose index record has no location at its recorded path and
   line, and count the leads whose source can't be read in a gap per family and reason.
4. Reuse only valid triage receipts. Unresolved leads stay unknown with a named coverage gap;
   triage affects routing, not claim confirmation.

### `packages`

Before lane assembly, `packages.plan_hunt_campaign` builds a bounded attack-surface brief from
accepted scope, leads, functions and entry points. A tool-free planner assigns missions and
priorities within the configured area/agent budget. Invalid, empty or unavailable plans fall
back to deterministic rank with `hunt_plan_unavailable:<code>`. The accepted plan orders hunt
selection in both lane manifests; units outside every reached area are hunted after it, and only an
integer `hunt_max_units` leaves units out, as waiting with a coverage gap. A mission is routing context, never evidence or a retrieval grant.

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
3. Rank lead packages by effective severity and hunt packages by unit position (`review-unit-rank/6`,
   including `exposure:client-facing` and `trust:user-tainted` facet weights); retain caps,
   exclusions, missing strategy/specialist inputs and fallback scope.
4. Bind package content, dependency shard identities, assembly/admissibility/predicate-policy
   versions and accepted CWE set. Missing/stale CWE reference retains a fallback gap.
   Lead admission uses the configured reported/assessed severity basis (default `either`,
   critical/high, plus the KEV exception). Same-site leads can share a bounded cluster;
   `excluded-leads.json` retains omitted leads and their reasons rather than losing them at
   admission. Exact accepted ESBMC and CBMC seed context remains indirect bounded-analysis evidence.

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
2. Normalize discovered hypotheses and apply hunt admission before streaming admitted claims via
   `CooperatingStagePipeline` and lock-free `AtomicMaildirSpool` into the cooperating blue,
   blind-verifier, selected-judge, and optional `max_reanalysis_bounces` (`reanalysis-ticket/1`)
   sequence.
3. Record explored, omitted, failed and no-claim work without claiming whole-file coverage.
   Seal the independent lane shard; the two lane units may execute concurrently.
   Concurrent lane B does not receive lane A's sealed claims; same-defect proposals reconcile
   at merge rather than forcing sequential review.

### `club_verification`

1. In `club_verification.verify_propositions`, start once every lead is rated and both lanes have their packages, beside
   `lead_review.teams` and `hunt_review.teams`, when `job_independent_review_club` published
   `verifier_handoffs`, `club_board_and_coverage`, and `club_accounting_and_metrics`.
2. Evaluate every `NeutralVerifierProposition` in parallel fresh blinded `independent_verifier`
   sessions (`independent-club-verifier-bridge/1`) using the shared SAST-blind
   `open_club_retrieval_core` (`proposition.verifier_view()` only, enforcing `verify_independence()`
   against `origin_actor_records` and `forbidden_markers`), with bounded SAST-blind scope-expansion
   re-verification up to `rounds.max_reanalysis_bounces`, and stage verified proposition results for
   the deterministic novelty join and downstream promotion (`independent-club-promoted-downstream/1`)
   at `publication`.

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
3. With `scoring.assume_real = true` (the checked-in value) the technical severity rates the claimed
   problem as if it is real: verification counts as confirmed, and a missing factor takes its
   fixed low value instead of leaving the severity unrated
   ([details](inference-security-review.md#rating-a-finding-as-if-it-is-real)).
4. Retain score packages and ledger events. A score does not alter claim state or fill missing
   evidence; final ship-block policy is evaluated separately.

### `attack_chains`

1. The stable `attack_chains.compose_candidates` unit first checks existing, adjudicated findings'
   cited `dataflow_path` facts. It re-resolves the original content hash and reads ordered steps
   from the pinned graph shard. The checker records a contradictory endpoint only for an explicit
   recorded sink mismatch; absent anchors and conflicting evidence are limitations, not proof of
   refutation. It then pairs findings. A pair is considered only when a seed names it or its
   predicates plausibly chain, and a continuity source covers it. With at least two supported or
   confirmed findings and at least one such pair, composer cells (model calls) propose chains;
   otherwise no composer runs.
2. `refute_edges` and `verify_weakest_links` run their challenge cells on the proposed chains. With
   no candidate they make no model call and publish an empty manifest.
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
   write canonical ledger and projection bytes under `out/claim_ledger/` (plus
   `out/independent_club_verification/` when `job_independent_review_club` propositions were
   evaluated through `independent_club_bridge.py` using `open_club_retrieval_core` for SAST-blind
   depth-1 club follow-ups).
2. In `publication.publish_handoff`, re-audit exact accounting and require the published ledger
   bytes to reproduce from its shards. Validate findings/scores/coverage/chain references. Merge the rows of the
   severity and reachability filter into `out/issue_gate/` (`records.jsonl`, `summary.json`). In the lead
   accounting, a lead that was set aside has a disposition of its own (`set_aside:<reason>`): it is neither
   reviewed nor lost.
3. Publish finding packages only for supported/confirmed claims; label supported packages
   `not_independently_confirmed`, or `confirmed_without_machine_check` when all verifiers confirmed one but no machine
   check could judge its missing bound. Partition confirmed packages into remediation intake and
   supported packages into verification backlog.
4. Evaluate ship-block policy from accepted state, scores, references and verifier distinctness. A finding confirmed
   without its machine check is not blocking; its reason is `confirmed_by_all_verifiers_without_machine_check`.
   Preserve pending/unrated decisions. Separately select PoC candidates from eligible judge
   verdicts, configured technical-severity ratings and bases with resolving entry/path identities;
   neither selection nor judge agreement confirms a claim.
5. Write the inner review summary under `out/scores_and_findings/` with both lane-manifest hashes,
   ledger/projection, coverage, scores, findings, chain manifest (`out/attack_chains/`), triage
   summary and gaps.
6. Verify the executing attempt, accepted scope and full frozen-configuration identity.
   Project the decision audit from the existing lead, proposal, cell, adjudication and finding
   records without another model call or changes to the original decisions. Cell execution is its
   own stage; an execution result is not a fabricated semantic verdict.
7. Publish the audit descriptor, manifest, bounded record shards and reference continuations under
   `out/decision_audit/`, stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`,
   write `<16 KB` `status.json` (`appsec-review/instance-status/1`), seal
   `jobs/job_inference_security_review/default/attempt_<NNNN>/` read-only (`chmod a-w`), and
   atomically flip `current -> attempt_<NNNN>`; upstream reads are not re-owned outputs. Disabled
   or capacity/input-unavailable projection produces a policy-bound unavailable descriptor, never
   invented records. Integrity failures reject the outer job publication.

## Dataflow

```mermaid
flowchart LR
  job["job_inference_security_review"] --> scope["scope.accept_manifest / scope.assemble_scope"]
  indexes["jobs/<upstream>/*/current/out/ (SQLite shards)"] --> scope
  club["jobs/job_independent_review_club/*/current/out/ (optional)"] --> bridge["club_verification.verify_propositions: parallel blind verifier + SAST-blind reanalysis"]
  lp --> bridge
  hp --> bridge
  scope --> triage["triage.lead_severity: parallel severity triage + binary-hardening-rules/1 + YAML/HCL/Dockerfile excerpts, then first check"]
  triage --> plan["packages.plan_hunt_campaign: unclamped multi-wave plan or rank fallback"]
  plan --> lp["packages.assemble_lead_packages (max_leads_per_package=16)"]
  plan --> hp["packages.assemble_hunt_packages (max_operations_per_hunt_package=10)"]
  lp --> lead["lead_review.teams (streaming CooperatingStagePipeline)"]
  hp --> hunt["hunt_review.teams (streaming CooperatingStagePipeline)"]
  lead --> merge["merge.claims"]
  hunt --> merge
  merge --> policy["adjudicate.apply_policy"]
  policy --> score["scoring.score_claims"]
  score --> fpaths["attack_chains: deterministic finding_paths static path verification"]
  fpaths --> chains["attack_chains: composer and challenge cells when a pair is eligible; chain manifest"]
  chains --> complete["completeness.audit"]
  complete --> ledger["publication.publish_claim_ledger"]
  bridge --> publish
  ledger --> publish["publication.publish_handoff -> out/{claim_ledger,issue_gate,scores_and_findings,attack_chains,independent_club_verification}/"]
  publish --> audit["Model-free decision audit -> out/decision_audit/"]
  audit --> current["chmod a-w + atomic current -> attempt_<NNNN>"]
  current --> readers["Opted-in gate / dossier; bounded operator CLI"]
  audit -. "capacity or missing input" .-> unavailable["Policy-bound unavailable descriptor"]
  audit -. "integrity failure" .-> reject
  lead -. "cell / evidence / budget gaps" .-> gaps["ledger gaps + streaming gaps.jsonl"]
  hunt -. "coverage / routing gaps" .-> gaps
  fpaths -. "unresolved / sink-mismatch path limitations" .-> gaps
  chains -. "no eligible pair: no chain cells" .-> complete
  gaps --> complete
  publish -. "integrity / accounting failure" .-> reject["reject publication"]
```

`attack_chains` contains the three exact units described above. Cell capabilities enforce
[input boundaries](../architecture/job-input-contracts.md) and
[bounded retrieval](../architecture/python-and-retrieval.md#query-boundary).
Generated maps can suggest questions but cannot satisfy predicates merely by being accepted.

## Gaps

Review ledger gaps use the domain `GapClass` taxonomy; they are **not** `producer-gap/1` code
values. Handler summaries stream to `gaps.jsonl` as `appsec-review/producer-gap/1` via
[interchange](../architecture/job-interchange.md) for producer counting, while the bound ledger
retains detailed cell/claim/predicate coverage.

| Emitted class or summary | Scope and walk meaning |
| --- | --- |
| `worker_gap`, `schema_error`, `authority_error`, `budget_gap` | Failed, invalid, refused or unlaunched cell/claim; terminal accounting does not mean investigation succeeded. |
| `routing_gap`, `coverage_gap` | Missing stack/persona/source strategy, specialist, below-hunt cutoff, admission omission, bounded rounds/follow-ups or upstream coverage. |
| `evidence_gap` | Unresolved/ambiguous citation, missing direct predicate evidence or unresolved contradiction. |
| `independence_gap` | Required verification independence was not established. |
| `score_gap` | Missing provider/factor evidence; do not map unrated to low severity. |
| `chain_gap` | Chain proposal/challenge/weakest-link coverage is qualified or incomplete. |
| `lead_triage`, `cwe_reference`, lane gap counts, `review_incomplete`, accounting violations, non-`COMPLETE` status | Handler summaries of unresolved severity/reference/lane/completeness facts; resolve to underlying receipts, not duplicate gap counts. |
| `decision_audit_<reason>: protected audit unavailable`, for example `decision_audit_max_records` or `decision_audit_max_input_bytes` | Protected trace projection is unavailable; the handler retains a descriptor and reports the limitation without changing existing finding decisions. |

The taxonomy also contains PoC-policy/execution and blocking integrity/publication classes; their
existence does not mean this job ran PoCs. Integrity errors block publication rather than being
accepted coverage. With the opt-in [first-error execution controller](../../src/appsec_review/runtime/execution_safety.py)
active, failure reporting raises `ReviewStopped` rather than continuing through the ordinary
lane-failure gap branch. Cancellation/admission refusal is not successful coverage.
Every unexpected canonical or ledger cause stops the walk.

A step that faults is retried once. A second fault of the same step fails the job (`Job.stop_on_fault`):
nothing is sealed as `current`, and no job that needs its results starts. Independent jobs, also paid ones, go on. A package that failed
through the machine or our own code, not through a model answer, faults its step too. Fix the cause and restart
the same run ([recovery runbook](recovery-repair.md#a-step-that-fails-twice)).

[T-150](../TODO.md) is implemented as protected operational traceability, not new evidence or a
worker/MCP grant. Policy-disabled audit publication is explicitly unavailable but adds no audit
failure gap. Historical missing declarations are `legacy_unrecorded` to opted-in consumers;
present invalid declarations or unbound bytes fail verification. [T-151–T-156](../TODO.md)
remain separate operation/evidence/coverage and stage-loss work.

## Acceptance

1. **A. Inputs:** Compare consumed `current` attempt bindings and SQLite shards with scope and both
   lane package manifests, including frozen `source_dispositions`, `lead_filters`, and optional
   `job_independent_review_club` proposition snapshots. Verify evidence-rule, guidance,
   CWE/reference and any generated-model bindings; distinguish supplied context from actual cell
   retrieval traces.
2. **B. Independent comparison:** Independently enumerate accepted scanner leads, `counts.dispositions`,
   `outside_review_scope` exclusions (`test`, `vendored`, `generated`, `example`, `stylistic`),
   admission partitions, `first_party` hunt units/operation anchors and expected cells. Reconcile launched/reused/
   unlaunched/terminal cells, no-claim work, proposals, duplicates and ledger claims. Resolve
   sampled finding predicates to original source/tool artifacts, recompute adjudication and
   scoring/ship-block partitions, and verify supported versus confirmed versus PoC-candidate
   memberships without using an answer key. Compare each audit population's expected, emitted,
   omitted and unavailable accounting separately against those original inputs and confirm that
   audit projection did not alter findings, scores or eligibility.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes and then
   ledger gaps by class/subject/predicate; compare coverage-matrix cells, omissions and incomplete
   ratio with independent input counts. `EMPTY` or `DEGRADED` is not clean. Record every accepted
   cost and stop on unexpected causes.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace with
   both package-manifest hashes, ledger/projection heads, finding/score/chain identities,
   lane/cell partitions and coverage. Record unverified investigation quality separately;
   a structural accounting pass is not findings-quality validation.

## Resume and invalidation

`ResumePlanner` reuses `jobs/job_inference_security_review/default/current` as a whole when its
`<16 KB` `status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256` (up to compatible `[operational.*]` tuning), `input_identity`, and upstream
`current` attempt bindings match ([jobs and runtime](../architecture/jobs-and-runtime.md)).
Topological `--restart-from-job` unlinks `current` on `job_inference_security_review` and
transitive descendants while keeping valid upstream `*/current` symlinks and historical
`attempt_<NNNN>` directories intact; any rerun executes all triage, hunting, package adjudication,
blinded club verification (`independent_club_bridge.py`), `finding_paths`,
`attack_chains`, and audit publication steps inside a fresh
`jobs/job_inference_security_review/default/attempt_<NNNN>/` directory without salvaging individual
failed or prior-attempt model cells, seals `out/` read-only (`chmod a-w`), and atomically flips
`current -> attempt_<NNNN>`. With answer reuse switched on (off by default), a new attempt of the
same run can take a recorded model answer for an exactly identical request; the answer is
validated again and no cell output is carried over
([recovery runbook](recovery-repair.md)). Within an attempt, cell provenance binds semantic package content,
dependency shards, lane, claim, role/persona/stack/strategy, task input, round/delta, readable
evidence, guidance, model, capabilities, budgets, output schema and validator versions; bounded
within-attempt blue-cell memoization never shares prior answers with blind verifiers or judges.

Audit settings retain their own frozen policy identity within the resolved configuration; the
sidecar binds the original inner summary and source references while the published artifacts pin
the sidecar and its source closure
([audit contract](../architecture/triage-verifier-enhancement.md#t-150-implementation-decisions-2026-11-13)).
See [jobs and runtime](../architecture/jobs-and-runtime.md),
[job-local operational tuning](job-tuning.md) and
[inference-security-review](../architecture/inference-security-review.md#tuning-and-whole-job-recovery-job_inference_security_review).

## Model usage

[lead_triager](../generated/guidance.md#roles-lead_triager) uses
[generalist](../generated/guidance.md#personas-generalist) for unknown-severity routing;
[lead_first_checker](../generated/guidance.md#roles-lead_first_checker) checks and rates every lead before packages are built, and
[pre_vetting_scorer](../generated/guidance.md#roles-pre_vetting_scorer) rates every candidate issue before it is vetted.
[red_team_analyst](../generated/guidance.md#roles-red_team_analyst) uses the package's routed
persona/stack for lead lenses; [hypothesis_hunter](../generated/guidance.md#roles-hypothesis_hunter)
uses deterministic strategy/persona panel pairs for hunts. Selection follows accepted CWE/tags,
languages and available sources, not an arbitrary “security reviewer” persona.

[blue_team_refuter](../generated/guidance.md#roles-blue_team_refuter) challenges effective controls
and reachability. [independent_verifier](../generated/guidance.md#roles-independent_verifier)
uses a fresh blind context; model distinctness is measured separately.
[adjudication_judge](../generated/guidance.md#roles-adjudication_judge) uses the generalist
viewpoint to assess anonymized positions, without state authority.
`attack_chains` runs the deterministic `finding_paths` check without a model, on the
`inference_teams` pool. [attack_chain_analyst](../generated/guidance.md#roles-attack_chain_analyst)
proposes chains only when an eligible pair exists, and the chain refuter and weakest-link verifier
challenge what it proposed. The chain settings have no `max_challenge_cells`, `max_queries` or
`max_turns`; the cells use the limits of their role's model profile. Adjudication, scoring and
completeness are deterministic.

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
result-size limit, and `shortened_row_bytes` is the whole size of a row that was shown shortened. Nonzero `capture_bytes_omitted` and `qualifiers_omitted` total the reported
omissions on returned syntax rows. Durations and cache warmth do not identify evidence.
Verifier attempts distinguish resolved evidence citations from gap citations (`X*`) and
record whether a declared conclusion was downgraded to `insufficient_evidence`. Gap citations
describe missing support, never positive evidence. The verifier result schema is unchanged.

### Reading request outcomes

The offline [decision quality summary](smoke-scorecard.md#decision-quality) counts recorded
requests separately for `lead` and `hunt`. `original_requests` counts distinct submissions;
`obligations` counts their canonical questions. `coalesced_repeats` is the difference. The
`outcomes` and `reasons` histograms count each obligation once, not once per cell or round.
A separately superseded obligation still counts. Delivery does not establish satisfaction;
an answered question can support **or contradict** a claim.

The reader uses the accepted `default/current` publication. It reconstructs the two streams
from the sealed merged claim ledger, checking its receipt, each lane's digest and the event
chains. It never opens working ledger shards. Only sealed, hash-pinned lane documents can
supply additional obligation or warrant records. `warrant_outcomes` counts recorded warrant
results per relation, not questions or findings; `null` means unavailable, not zero. No warrant
is evaluated here and the reader adds no job setting.

Each lane's `transport.states` counts the `delivery_state` recorded on each distinct
`(receipt_id, artifact_sha256)` reference. Repeated identical references count once.
Conflicting records or a reference reused across obligations or lanes stop the summary.
`obligations_with_refs` and `obligations_without_refs` count questions, not receipts: one
question can have several references. The reader never follows them. A `delivered` reference
does not verify receipt contents, establish that anyone read them or answer the question.
Without a sealed, hash-bound obligation document, `transport` is `null` with a named gap;
a verified document with no references instead has an empty `states` histogram.

Check `available`, `partial` and `gaps` before comparing lanes. A verified empty stream has
zero recorded requests. An absent lane is omitted with a gap; requests lacking canonical
bindings retain their submission count but have unknown (`null`) obligation metrics.
Sealed obligation records alone give partial coverage when the merged ledger is unavailable.
Inconsistent bindings stop the summary. These counts say nothing about unrecorded work.
