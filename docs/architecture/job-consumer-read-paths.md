---
title: "Job consumer read-path inventory"
kind: "architecture"
subsystem: "runtime interchange"
status: "current"
jobs: ["job_artifact_indexing", "job_artifact_security_analysis", "job_binary_evidence_indexing", "job_build_environment_analysis", "job_build_iteration", "job_cbmc_analysis", "job_change_context_analysis", "job_ci_configuration_analysis", "job_clang_static_analysis", "job_code_graph_index", "job_codeql_analysis", "job_cpg_analysis", "job_cpp_compiled_analysis", "job_cpp_symbol_index", "job_debug_symbol_indexing", "job_dependency_intelligence", "job_document_issue_analysis", "job_dossier_publication", "job_esbmc_analysis", "job_evidence_collection", "job_final_publication_gate", "job_final_report_publication", "job_image_pin_verification", "job_inference_security_review", "job_language_build", "job_lean_claim_intake", "job_lean_correspondence", "job_lean_coverage_indexing", "job_lean_determination", "job_lean_fact_proof", "job_lean_finding_verification", "job_lean_formalization", "job_lean_history", "job_lean_model_generation", "job_lean_proposition_freeze", "job_lean_round_record", "job_lean_statement_check", "job_memory_introspection", "job_model_connectivity", "job_openvex_export", "job_owasp_control_assessment", "job_poc_generation", "job_post_build_security_assessment", "job_profile_data", "job_project_build", "job_remediation_planning", "job_remediation_validation", "job_review_data_indexing", "job_review_intake", "job_review_package_assembly", "job_review_prioritization", "job_sanitizer_build", "job_security_tagging", "job_source_history_analysis", "job_source_only_judgment", "job_svf_alias_analysis", "job_target_acquisition", "job_target_analysis_plan", "job_target_catalog", "job_test_coverage", "job_third_party_data_sync", "job_threat_model_generation", "job_tree_sitter_ast"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Job consumer read-path inventory

This is a navigation inventory of principal read families across all 71 registered jobs, not a
second runtime registry. First-class Python `Artifact` declarations in
[`src/appsec_review/runtime/artifacts.py`](../../src/appsec_review/runtime/artifacts.py) and
[`src/appsec_review/jobs/artifacts.py`](../../src/appsec_review/jobs/artifacts.py) (`PRODUCES` /
`Job.produces` and `CONSUMES` / `Job.consumes`), validated at import/build time by
[`runtime/registry.py`](../../src/appsec_review/runtime/registry.py), remain authoritative.
Downstream jobs read upstream outputs exclusively through [`JobContext`](../../src/appsec_review/runtime/job.py)
consumer helpers (`inputs`, `require_inputs`, `read_json_inputs`, `read_first_json`,
`iter_jsonl_inputs`, `sqlite_inputs`, `dir_inputs`, `upstream_statuses`, `iter_upstream_gaps`),
which resolve `runs/<run_id>/jobs/<job_id>/*/current/out/<artifact_name>/` (`T-5275`).
The [generated inventory](../generated/inventory.json) and [canonical job pages](../operations/README.md)
own the complete serialized declarations (`appsec-review/job-contract/2`).

| Job | Principal `Artifact` input and read boundary |
|---|---|
| `job_third_party_data_sync` | Frozen feed configuration, feed source transport and snapshot provenance; standalone fresh maintenance (`CONSUMES = ()`). |
| `job_model_connectivity` | Frozen enabled model profiles; operational readiness (`CONSUMES = ()`), no target or upstream data grant. |
| `job_image_pin_verification` | Frozen image catalog/pins; operational readiness (`CONSUMES = ()`), no target or upstream data grant. |
| `job_target_acquisition` | Approved component acquisition configuration and acquisition records (`CONSUMES = ()`); stages/verifies `targets/<system>/` before intake. |
| `job_review_intake` | Target checkout and configured binary-publication identities (`CONSUMES = ()`); ordered after `job_target_acquisition`. |
| `job_target_catalog` | `MODEL_PREFLIGHT`, `BINARY_EVIDENCE`, `REVIEW_INTAKE`, and streaming target bytes (no `max_files`/`max_units` cap); partitions `SOURCE_FILES` (`appsec-review/retrieval-index/2`) into `FIRST_PARTY`, `THIRD_PARTY`, `GENERATED`, and `TEST`. |
| `job_build_environment_analysis` | `SOURCE_FILES`, `CATALOG_DOCUMENTS`, and static environment files without executing them. |
| `job_source_history_analysis` | `REVIEW_INTAKE`, `SOURCE_FILES`, `CATALOG_DOCUMENTS`, plus Git/review history metadata. |
| `job_ci_configuration_analysis` | `SOURCE_FILES`, `CATALOG_DOCUMENTS`, and static CI workflow definitions. |
| `job_target_analysis_plan` | `SOURCE_FILES`, `COMPONENTS`, `BUILD_UNITS`, `CATALOG_DOCUMENTS`, `BUILD_ENVIRONMENT`, and `HISTORY_DOCUMENTS`. |
| `job_project_build` | `ANALYSIS_PLAN_DOCUMENTS`, `CATALOG_DOCUMENTS`, `BUILD_ENVIRONMENT`, and configured build profiles; publishes zero-copy `PROBE_WORKSPACES` (`kind="dir"`). |
| `job_language_build` | `PROJECT_BUILD_DISPATCH`, `ANALYSIS_PLAN_DOCUMENTS`, `CATALOG_DOCUMENTS`, `REVIEW_INTAKE`, and optional `BUILD_ENVIRONMENT`; publishes zero-copy `BUILD_WORKSPACES` (`kind="dir"`). |
| `job_build_iteration` | Immutable controller request plus `PROJECT_BUILD_DISPATCH` / `ANALYSIS_PLAN_DOCUMENTS` (`INTERNAL_TRANSACTION` dispatch class). |
| `job_tree_sitter_ast` | `REVIEW_INTAKE`, `SOURCE_FILES`, `CATALOG_DOCUMENTS`, and optional generated-source context from `LANGUAGE_BUILD_RECEIPTS` / `BUILD_WORKSPACES`. |
| `job_change_context_analysis` | `SOURCE_FILES`, `CATALOG_DOCUMENTS`, `HISTORY_SIGNALS`, `HISTORY_DOCUMENTS`, and `TREE_SITTER_AST` shards via `sqlite_inputs` / `read_json_inputs`. |
| `job_artifact_indexing` | `LANGUAGE_BUILD_RECEIPTS`, `BUILD_WORKSPACES` (`dir_inputs`), and `CATALOG_DOCUMENTS` without `max_artifacts` or `artifact_count_limit` caps. |
| `job_debug_symbol_indexing` | `ARTIFACT_CATALOG`, `ARTIFACT_INDEX_SUMMARY`, `LANGUAGE_BUILD_RECEIPTS`, and `BUILD_WORKSPACES` (`dir_inputs`). |
| `job_test_coverage` | `SOURCE_FILES`, `CATALOG_DOCUMENTS`, and optional `LANGUAGE_BUILD_RECEIPTS` / `ARTIFACT_CATALOG`; imported coverage, not test execution. |
| `job_profile_data` | `SOURCE_FILES`, `CATALOG_DOCUMENTS`, and optional `LANGUAGE_BUILD_RECEIPTS` / `ARTIFACT_CATALOG`; imported workload observations. |
| `job_artifact_security_analysis` | `ARTIFACT_CATALOG`, `ARTIFACT_INDEX_SUMMARY`, `LANGUAGE_BUILD_RECEIPTS`, and `BUILD_WORKSPACES` (`dir_inputs`). |
| `job_evidence_collection` | `REVIEW_INTAKE`, `SOURCE_FILES`, `CATALOG_DOCUMENTS`, `ANALYSIS_PLAN`, `ANALYSIS_PLAN_DOCUMENTS`, and pinned local feed snapshots. |
| `job_cpp_compiled_analysis` | `LANGUAGE_BUILD_RECEIPTS`, `BUILD_WORKSPACES` (`dir_inputs`), `CATALOG_DOCUMENTS`, `ANALYSIS_PLAN_DOCUMENTS`, and optional `STATIC_TOOL_OBSERVATIONS`; publishes zero-copy `CPP_CASE_MATERIAL` (`kind="dir"`). |
| `job_clang_static_analysis` | `CPP_CASE_MATERIAL` (`dir_inputs`), `CPP_PLAN_AND_SUMMARY`, `SOURCE_FILES`, and optional scanner seeds. |
| `job_cbmc_analysis` | `CPP_CASE_MATERIAL` (`dir_inputs`), `CPP_PLAN_AND_SUMMARY`, `SOURCE_FILES`, and exact `STATIC_TOOL_OBSERVATIONS` / `CLANG_STATIC_OBSERVATIONS` / `CODEQL_OBSERVATIONS` seeds; no target execution. |
| `job_esbmc_analysis` | The same inputs and seeds as `job_cbmc_analysis`; no target execution. |
| `job_svf_alias_analysis` | `CPP_CASE_MATERIAL` (`dir_inputs`), `LLVM_IR`, `CPP_PLAN_AND_SUMMARY`, and seed context; disabled selection stays explicit. |
| `job_memory_introspection` | `SOURCE_FILES`, `LLVM_IR`, `CPP_CASE_MATERIAL` (`dir_inputs`) and `CPP_PLAN_AND_SUMMARY`; disabled by default. |
| `job_cpp_symbol_index` | `CPP_CASE_MATERIAL` (`dir_inputs`), `CPP_PLAN_AND_SUMMARY`, `SOURCE_FILES`, and optional scanner seeds. |
| `job_cpg_analysis` | `CPP_CASE_MATERIAL` (`dir_inputs`), `CPP_PLAN_AND_SUMMARY`, and seed context; publishes `CPG_BINARY` (`kind="dir"`) when enabled. |
| `job_sanitizer_build` | `LANGUAGE_BUILD_RECEIPTS`, `BUILD_WORKSPACES` (`dir_inputs`), `BUILD_ACTIONS`, `JVM_BUILD_ACTIONS`, and `LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS`; publishes zero-copy `SANITIZER_BUILD_WORKSPACES` (`kind="dir"`), compilation only. |
| `job_binary_evidence_indexing` | `BINARY_EVIDENCE` and `CATALOG_DOCUMENTS` / `SOURCE_FILES` for retrieval-manifest composition (`appsec-review/retrieval-manifest/2`). |
| `job_post_build_security_assessment` | `LANGUAGE_BUILD_RECEIPTS`, `BUILD_ACTIONS`, `CPP_PLAN_AND_SUMMARY`, `PROJECT_BUILD_DISPATCH`, `PROBE_WORKSPACES`, `ANALYSIS_PLAN_DOCUMENTS`, and `BUILD_ENVIRONMENT`. |
| `job_dependency_intelligence` | `SOURCE_FILES`, `COMPONENTS`, `BUILD_UNITS`, `LANGUAGE_BUILD_RECEIPTS`, `ARTIFACT_CATALOG`, `STATIC_TOOL_OBSERVATIONS`, the C++ compiled-analysis artifacts, and pinned feed snapshots (no `max_packages` cap). |
| `job_codeql_analysis` | `ANALYSIS_PLAN_DOCUMENTS`, `CATALOG_DOCUMENTS`, `SOURCE_FILES`, `BUILD_WORKSPACES` (`dir_inputs`), `LANGUAGE_BUILD_RECEIPTS`, plus optional C++/symbol/scanner context; publishes zero-copy `CODEQL_DATABASE` (`kind="dir"`, `appsec-review/codeql-database-dir/1`) and mounts `database_source` read-only with writable container-local cache overlays. |
| `job_review_prioritization` | `REVIEW_INTAKE`, `SOURCE_FILES`, `DECLARATION_SYMBOLS`, `TREE_SITTER_AST`, `HISTORY_SIGNALS`, `CHANGE_CONTEXT`, `STATIC_TOOL_OBSERVATIONS`, and `CODEQL_OBSERVATIONS`. |
| `job_code_graph_index` | `CODEQL_GRAPH_EXPORT`, `SOURCE_FILES`, `DECLARATION_SYMBOLS`, `TREE_SITTER_AST`, and optional `CLANG_AST` / `LLVM_IR` / `CLANGD_SYMBOLS` / `SVF_ALIAS_SETS` / `PRIORITY_ITEMS` shards. |
| `job_security_tagging` | Declared original `SOURCE_FILES`, `DECLARATION_SYMBOLS`, `TREE_SITTER_AST`, `CODE_GRAPH_FACTS`, `STATIC_TOOL_OBSERVATIONS`, `CODEQL_OBSERVATIONS`, and `TARGET_DOCUMENTS` shards; tags remain routing context. |
| `job_owasp_control_assessment` | Declared source, build, scanner, `TAG_ASSIGNMENTS`, `CODE_GRAPH_FACTS`, and reference context; publishes `OWASP_WORKBENCH` shards. |
| `job_threat_model_generation` | Declared catalog, `ARTIFACT_CATALOG`, `BUILD_ACTIONS`, `CODE_GRAPH_FACTS`, `TREE_SITTER_AST`, `DEPENDENCY_CONTEXT`, `TAG_ASSIGNMENTS`, `ARTIFACT_SECURITY_OBSERVATIONS`, `OWASP_WORKBENCH`, `OWASP_CONTROL_GAPS`, `CI_FINDINGS`, `STATIC_TOOL_OBSERVATIONS`, `CODEQL_OBSERVATIONS`, `CLANG_STATIC_OBSERVATIONS`, and `PRIORITY_ITEMS` shards via `RetrievalCore`; `LANGUAGE_BUILD_RECEIPTS`, `CODEQL_PLAN_AND_SUMMARY`, and the file list in `CODEQL_DATABASE` source archives; no checkout. |
| `job_threat_model_report` | `GENERATED_DFD`, `GENERATED_THREAT_MODEL`, `GENERATED_MODEL_EVIDENCE`, `GENERATED_MODEL_VIEWS`, and `THREAT_MODEL_DOCUMENTS` from `jobs/job_threat_model_generation/*/current/out/`. |
| `job_library_reachability` | `LANGUAGE_BUILD_RECEIPTS`, `PROJECT_BUILD_DISPATCH`, `CODEQL_DATABASE` (`dir_inputs`, captured source only), `SOURCE_FILES`, `CODE_GRAPH_FACTS`, `TAG_ASSIGNMENTS`, `NATIVE_SPDX`, `ARTIFACT_SECURITY_OBSERVATIONS`, the binaries of the build workspaces the receipts name, and the synced feeds; missing inputs are named gaps. |
| `job_linked_binary_index` | `LANGUAGE_BUILD_RECEIPTS`, and the binaries and PDBs of the build workspaces that the Windows receipts name. |
| `job_input_route_index` | `CODEQL_PLAN_AND_SUMMARY`, `PROGRAM_REACHABILITY_SUMMARY`, and the stores in the metadata folder that it names. |
| `job_program_reachability` | `CODEQL_DATABASE` (`dir_inputs`, read only), `CODEQL_PLAN_AND_SUMMARY`, `CODEQL_GRAPH_EXPORT`, `LANGUAGE_BUILD_RECEIPTS` (container image and compile lists), `SOURCE_FILES`, `LINKED_BINARY_INDEX_SUMMARY` and `LINKED_BINARY_RECORDINGS` (optional), and optional binary evidence from `<metadata directory>/program-evidence/`. |
| `job_review_data_indexing` | Upstream `Artifact` outputs across all review-graph producers (`ARTIFACTS_BY_JOB`), feed pins, `OWASP_WORKBENCH`, generated threat context, and `SANITIZER_BUILD_SUMMARY`; publishes `DATASET_INVENTORY` (`appsec-review/dataset-inventory/1`), `DATASET_AUDIT_REPORT` (`appsec-review/dataset-audit/1`), and `REVIEW_INDEX_MANIFEST` (`appsec-review/retrieval-manifest/2`). |
| `job_review_package_assembly` | `REVIEW_INDEX_MANIFEST`, `VALIDATION_SNAPSHOT`, `ACCEPTED_INPUT_SUMMARY`, `PRECOMPUTED_PRODUCTS`, `CROSS_DOMAIN_LINKS`, plus original source and observation `Artifact` shards without `max_units` / package-drop caps. |
| `job_document_issue_analysis` | `ASSEMBLED_REVIEW_PACKAGES`, `TARGET_DOCUMENTS`, `SOURCE_FILES`, `DECLARATION_SYMBOLS`, `TREE_SITTER_AST`, and `CODE_GRAPH_FACTS`. |
| `job_independent_review_club` | SAST-blind structural/source/build/graph/document `Artifact` shards (`SOURCE_FILES`, `TREE_SITTER_AST`, `CODE_GRAPH_FACTS`, `BUILD_SECURITY`, `TAG_ASSIGNMENTS`, `GENERATED_DFD`, `DOCUMENT_ISSUE_LEDGER`, `TARGET_DOCUMENTS`, `REVIEW_INDEX_MANIFEST`), and `PROGRAM_REACHABILITY_SUMMARY`, whose stores only the issue gate opens (`published_stores`), before the first model call; never imports SAST observation artifacts. |
| `job_inference_security_review` | `ASSEMBLED_REVIEW_PACKAGES`, `REVIEW_INDEX_MANIFEST`, `DOCUMENT_ISSUE_LEDGER`, optional `VERIFIER_HANDOFFS`, and declared retrieval shards scoped to `FIRST_PARTY` via `SourceDispositions`. |
| `job_source_only_judgment` | `CLAIM_LEDGER` and `INDEPENDENT_CLUB_VERIFICATION` for the findings, `REVIEW_INDEX_MANIFEST` and `SOURCE_FILES` for the target source, and the source-context shards only to turn the identity of an affected entity into a file and lines. The agent gets the text and places of one finding; the review's states stay in a separate file that only `acceptance` opens. |
| `job_lean_formalization` | `REVIEW_INTAKE`, `SOURCE_FILES`, `COMPONENTS`, `CATALOG_DOCUMENTS`, `TARGET_DOCUMENTS`, and the target checkout; publishes `LEAN_BUILD_CACHE` (`kind="dir"`), `LEAN_FORMALIZATION_SUMMARY` and `LEAN_FORMALIZATION_COVERAGE`. |
| `job_lean_finding_verification` | `SCORES_AND_FINDINGS`, `CLAIM_LEDGER`, `REVIEW_ACCEPTED_SCOPE`, `INDEPENDENT_CLUB_VERIFICATION`, `LEAN_BUILD_CACHE` (`dir_inputs`), `LEAN_FORMALIZATION_SUMMARY`, `LEAN_FORMALIZATION_COVERAGE`, plus the downstream source-context `Artifact` set; no checkout. |
| `job_lean_claim_intake` | `REVIEW_INTAKE`, `HISTORY_DOCUMENTS`, `LEAN_SNAPSHOT_INVENTORY`, `LEAN_GENERATED_SOURCES`, and, when `run_findings` is on, `CLAIM_LEDGER`, `SCORES_AND_FINDINGS`, `ISSUE_GATE`, `INDEPENDENT_CLUB_VERIFICATION` and the declared source-context shards. Also the lists, SARIF files and saved rounds that the settings name with their SHA-256, and the target checkout. |
| `job_lean_model_generation` | `CPP_PLAN_AND_SUMMARY`, `CPP_CASE_MATERIAL` and `REVIEW_INTAKE`, plus the component contracts and saved rounds that the settings name with their SHA-256; no checkout. |
| `job_lean_fact_proof` | `LEAN_CLAIM_SET`, `LEAN_FROZEN_PROPOSITION`, `LEAN_UNFROZEN_RESULT`, `LEAN_STATEMENT_CHECK`, `LEAN_FUNCTION_CORRESPONDENCE`, `LEAN_CORRESPONDENCE_ROUND_ITEMS`, and the contract, inventory, manifest, model package and tool records of `job_lean_model_generation`, plus the saved rounds and the target checkout. |
| `job_lean_proposition_freeze` | `LEAN_CLAIM_SET`, `LEAN_COMPONENT_CONTRACT`, `LEAN_SNAPSHOT_INVENTORY`, `LEAN_GENERATED_SOURCES`, `LEAN_MODEL_MANIFEST` and `LEAN_MODEL_PACKAGE`, plus the saved rounds and the target checkout. |
| `job_lean_statement_check` | `LEAN_CLAIM_SET`, `LEAN_FROZEN_PROPOSITION`, `LEAN_COMPONENT_CONTRACT`, `LEAN_MODEL_MANIFEST`, `LEAN_SNAPSHOT_INVENTORY` and `LEAN_GENERATED_SOURCES`, plus the saved rounds and the target checkout; never this run's round items, proofs or results. |
| `job_lean_correspondence` | `LEAN_COMPONENT_CONTRACT`, `LEAN_SNAPSHOT_INVENTORY`, `LEAN_MODEL_MANIFEST` and `LEAN_MODEL_GENERATION_TOOL_IO`, plus only the contract, inventory and correspondence records of a saved round; never claims, statements or results. |
| `job_lean_determination` | Everything that `job_lean_fact_proof` reads, plus that job's `LEAN_FACT_STATEMENT`, `LEAN_FACT_PROOF`, `LEAN_FACT_LEMMAS` and `LEAN_FACT_ROUND_ITEMS`. |
| `job_lean_round_record` | The claim, contract, inventory, manifest, correspondence, description-test, statement, statement-check, fact, proof and result records of every other determination job, with their status and gaps, plus the saved rounds; no checkout and no tool. |
| `job_lean_coverage_indexing` | The published Lean records of this run (contracts, inventories, manifests, comparisons, claims, statements, checks, decisions and round records), `NORMALIZED_SYMBOLS`, `DEBUG_SYMBOL_SUMMARY`, `DEBUG_RAW_ARTIFACT_REFS`, `SYMBOL_COVERAGE`, `BUILD_SECURITY`, `CPP_BINARY_SYMBOLS`, `SOURCE_FILES` and `DECLARATION_SYMBOLS`; no checkout and no tool. Its index is read only by the two report jobs and the operator tools. |
| `job_lean_history` | `LEAN_FORMALIZATION_SUMMARY` and `LEAN_FORMALIZATION_COVERAGE` of this run, compared with the history in the settings; no checkout and no Lean. |
| `job_poc_generation` | `SCORES_AND_FINDINGS`, `CLAIM_LEDGER`, `LANGUAGE_BUILD_RECEIPTS`, `BUILD_WORKSPACES` (`dir_inputs`), plus the explicit downstream source-context `Artifact` set. |
| `job_remediation_planning` | `SCORES_AND_FINDINGS`, `CLAIM_LEDGER`, `LANGUAGE_BUILD_RECEIPTS`, plus the explicit downstream source-context `Artifact` set (`SourceReader.resolve` runs before model dispatch). |
| `job_remediation_validation` | `REMEDIATION_PLANNING_SUMMARY`, `REMEDIATION_PROPOSALS`, `SCORES_AND_FINDINGS`, `LANGUAGE_BUILD_RECEIPTS`, and `BUILD_WORKSPACES` (`dir_inputs`); never executes target code. |
| `job_dossier_publication` | `SCORES_AND_FINDINGS`, `REVIEW_DECISION_AUDIT`, `POC_GENERATION_SUMMARY`, `REMEDIATION_PLANNING_SUMMARY`, `REMEDIATION_VALIDATION_SUMMARY`, plus the downstream source-context `Artifact` set for cited excerpts. |
| `job_final_publication_gate` | `SCORES_AND_FINDINGS`, `REVIEW_DECISION_AUDIT`, and optional completion artifacts (`POC_GENERATION_SUMMARY`, `REMEDIATION_PLANNING_SUMMARY`, `REMEDIATION_VALIDATION_SUMMARY`, `DOSSIER_PUBLICATIONS`, `LANGUAGE_BUILD_RECEIPTS`); optional `SOURCE_ONLY_JUDGMENT_SUMMARY`, bound for the report and used in no decision. |
| `job_final_report_publication` | Certified `PUBLICATION_GATE_DECISIONS` from `jobs/job_final_publication_gate/default/current/out/`; no rediscovery of upstream producer heads. The verdicts of `job_source_only_judgment` come from the summary the gate bound. `LEAN_COVERAGE_INDEX`, when it exists, for the separate `lean-coverage.json`, and `LEAN_RUN_RECORD`, `LEAN_ROUND_BUNDLE` and `LEAN_CLAIM_INTAKE`, when they exist, for the Lean decisions. |
| `job_openvex_export` | Certified `PUBLICATION_GATE_DECISIONS` and `SCORES_AND_FINDINGS`, `TARGET_ACQUISITION`, `REVIEW_INTAKE`, plus optional `SCA_REACHABILITY` / `DEPENDENCY_HANDOFF`; no arbitrary source-index rescan. |
| `job_detailed_finding_report` | Certified `PUBLICATION_GATE_DECISIONS` for the findings, plus `CODE_GRAPH_SUMMARY`, `ALTERNATE_CPG` and optional `LANGUAGE_BUILD_RECEIPTS` for the deterministic `3a`/`3b`/`3c` visual reports. `LEAN_COVERAGE_INDEX`, when it exists, for the separate `lean-coverage.json`, and `LEAN_RUN_RECORD`, `LEAN_ROUND_BUNDLE` and `LEAN_CLAIM_INTAKE`, when they exist, for the Lean decisions. |
| `job_results_repository_push` | `PUBLICATION_GATE_DECISIONS`, `FINAL_REPORT_PUBLICATIONS`, `FINAL_REPORT_SARIF`, and `FINAL_REPORT_SARIF_ACCOUNTING`; ordered after every other report job. Off in the checked-in recipe; it pushes selected reports to a configured results repository. |

## Downstream source-context view

`jobs.bound_artifacts.source_context_artifacts` selects explicit original `Artifact` declarations
from [`src/appsec_review/jobs/artifacts.py`](../../src/appsec_review/jobs/artifacts.py) for
catalog source/declarations/documents, syntax/compiled/symbol facts, scanner observations,
graph facts, dependency context, tags/priorities, and derived links/precomputed facts.
It is a finite semantic selection, not the scheduling closure or every output of those jobs.
The downstream consumers add it to their own `CONSUMES: tuple[Artifact, ...]`.

`source_context_core` verifies `REVIEW_INDEX_MANIFEST` (`appsec-review/retrieval-manifest/2`) and
restricts SQLite shard connections (`?mode=ro&immutable=1`) to shards published under the declared
`Artifact` directories (`jobs/<job_id>/*/current/out/<artifact_name>/`). It does not write a
re-export or change producer identities. Operational inventory, history-only context, working
clumps, and undeclared `Artifact` outputs are not implicitly queried. Cursors and session
identities bind the selected shard set.

The view explicitly includes `TREE_SITTER_COVERAGE`, `CLANGD_COVERAGE`,
`CLANG_STATIC_SCOPE_COVERAGE`, `CPG_SCOPE_COVERAGE`, `SVF_ALIAS_SCOPE_COVERAGE`, and
`CPP_BLOCKED_BRANCHES`. Their unavailable/partial scopes and `appsec-review/producer-gap/1` records
remain queryable. A coverage-only shard does not establish that the broader AST, symbol, or
observation shard exists, and undeclared `Artifact` objects are rejected by `JobContext._require_consumed`
(`ValueError`).

## Verification surfaces

Contract and read-path verification checks live in unit and integration suites that exercise the
real `JobRunner`, `JobContext`, and `builtin_registry().validate_contracts()`:

- Import/build-time registry validation (`runtime/registry.py`) proves every `Artifact` in every
  job's `CONSUMES` is an exact member of `producer.produces`, every artifact name is unique within
  its producer, and the resulting 71-job dependency graph is acyclic.
- `JobContext` unit tests verify that undeclared `Artifact` reads fail immediately with `ValueError`,
  in-progress or failed `attempt_<NNNN>` directories without a `current` symlink are invisible to
  downstream `inputs()` / `sqlite_inputs()` / `dir_inputs()`, and `seal_tree` marks published files
  read-only (`0o444`/`0o555`) before `flip_current_symlink` atomically publishes `current`.
- Downstream consumer tests (`job_poc_generation`, `job_remediation_planning`,
  `job_dossier_publication`, `job_final_publication_gate`, `job_detailed_finding_report`) run real
  units with scripted model boundaries over immutable `jobs/<job_id>/<instance>/current/out/`
  fixtures without Docker, live model calls, or target code execution.
