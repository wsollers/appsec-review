---
title: "Job Architecture & Dataflow Dossiers"
kind: "operations"
subsystem: "runtime interchange"
status: "current"
jobs: []
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# Job Visual Architecture & Dataflow Dossiers (Style 03)

Generated per-job **Style 03 (Visual Architecture & Dataflow Dossier)** documentation for all **55 registered semantic jobs**, projected from [`docs/generated/inventory.json`](../generated/inventory.json) and the authored operational contracts under [`docs/operations/`](../operations/README.md). Every job PDF is also collected into Section 10 of [`docs/developer-guide.pdf`](../developer-guide.pdf).

Regenerate all Markdown dossiers, PDF dossiers, and the Developer Guide collection fragment with:

```bash
python scripts/generate-job-dossiers.py
scripts/build-developer-guide.sh
```

## Stage 1 — Acquire (7 jobs)

| Job ID | Steps / Tasks | Inputs / Outputs | Consumers | Mode | Enabled | Markdown | PDF | Canonical Contract |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `job_model_connectivity` | 2 / 3 | 0 / 1 | 1 | Feed/Net | `true` | [MD](markdown/job_model_connectivity.md) | [PDF](pdf/job_model_connectivity.pdf) | [Contract](../operations/job_model_connectivity.md) |
| `job_image_pin_verification` | 3 / 3 | 0 / 1 | 1 | Deterministic | `true` | [MD](markdown/job_image_pin_verification.md) | [PDF](pdf/job_image_pin_verification.pdf) | [Contract](../operations/job_image_pin_verification.md) |
| `job_target_acquisition` | 3 / 3 | 0 / 4 | 2 | Deterministic | `true` | [MD](markdown/job_target_acquisition.md) | [PDF](pdf/job_target_acquisition.pdf) | [Contract](../operations/job_target_acquisition.md) |
| `job_review_intake` | 5 / 10 | 0 / 3 | 14 | Feed/Net + Deterministic | `true` | [MD](markdown/job_review_intake.md) | [PDF](pdf/job_review_intake.pdf) | [Contract](../operations/job_review_intake.md) |
| `job_target_catalog` | 5 / 14 | 3 / 7 | 41 | Container + Index + Deterministic | `true` | [MD](markdown/job_target_catalog.md) | [PDF](pdf/job_target_catalog.pdf) | [Contract](../operations/job_target_catalog.md) |
| `job_source_history_analysis` | 4 / 17 | 10 / 4 | 14 | Index + Deterministic | `true` | [MD](markdown/job_source_history_analysis.md) | [PDF](pdf/job_source_history_analysis.pdf) | [Contract](../operations/job_source_history_analysis.md) |
| `job_change_context_analysis` | 4 / 9 | 17 / 4 | 12 | Index + Deterministic | `true` | [MD](markdown/job_change_context_analysis.md) | [PDF](pdf/job_change_context_analysis.pdf) | [Contract](../operations/job_change_context_analysis.md) |

## Stage 2 — Understand & Build (11 jobs)

| Job ID | Steps / Tasks | Inputs / Outputs | Consumers | Mode | Enabled | Markdown | PDF | Canonical Contract |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `job_build_environment_analysis` | 1 / 2 | 7 / 1 | 6 | Deterministic | `true` | [MD](markdown/job_build_environment_analysis.md) | [PDF](pdf/job_build_environment_analysis.pdf) | [Contract](../operations/job_build_environment_analysis.md) |
| `job_target_analysis_plan` | 3 / 7 | 12 / 3 | 19 | LLM + Index + Deterministic | `true` | [MD](markdown/job_target_analysis_plan.md) | [PDF](pdf/job_target_analysis_plan.pdf) | [Contract](../operations/job_target_analysis_plan.md) |
| `job_tree_sitter_ast` | 4 / 4 | 13 / 8 | 17 | Deterministic | `true` | [MD](markdown/job_tree_sitter_ast.md) | [PDF](pdf/job_tree_sitter_ast.pdf) | [Contract](../operations/job_tree_sitter_ast.md) |
| `job_project_build` | 6 / 39 | 14 / 4 | 6 | LLM + Deterministic | `true` | [MD](markdown/job_project_build.md) | [PDF](pdf/job_project_build.pdf) | [Contract](../operations/job_project_build.md) |
| `job_build_iteration` | 1 / 1 | 18 / 2 | 0 | Deterministic | `true` | [MD](markdown/job_build_iteration.md) | [PDF](pdf/job_build_iteration.pdf) | [Contract](../operations/job_build_iteration.md) |
| `job_language_build` | 4 / 20 | 18 / 5 | 27 | Deterministic | `true` | [MD](markdown/job_language_build.md) | [PDF](pdf/job_language_build.pdf) | [Contract](../operations/job_language_build.md) |
| `job_artifact_indexing` | 3 / 5 | 7 / 4 | 19 | Index + Deterministic | `true` | [MD](markdown/job_artifact_indexing.md) | [PDF](pdf/job_artifact_indexing.pdf) | [Contract](../operations/job_artifact_indexing.md) |
| `job_debug_symbol_indexing` | 3 / 4 | 10 / 6 | 11 | Container + Deterministic | `true` | [MD](markdown/job_debug_symbol_indexing.md) | [PDF](pdf/job_debug_symbol_indexing.pdf) | [Contract](../operations/job_debug_symbol_indexing.md) |
| `job_test_coverage` | 4 / 4 | 16 / 2 | 13 | Index + Deterministic | `true` | [MD](markdown/job_test_coverage.md) | [PDF](pdf/job_test_coverage.pdf) | [Contract](../operations/job_test_coverage.md) |
| `job_profile_data` | 4 / 4 | 16 / 2 | 13 | Index + Deterministic | `true` | [MD](markdown/job_profile_data.md) | [PDF](pdf/job_profile_data.pdf) | [Contract](../operations/job_profile_data.md) |
| `job_post_build_security_assessment` | 7 / 7 | 28 / 2 | 14 | LLM + Index + Deterministic | `true` | [MD](markdown/job_post_build_security_assessment.md) | [PDF](pdf/job_post_build_security_assessment.pdf) | [Contract](../operations/job_post_build_security_assessment.md) |

## Stage 3 — Analyze (16 jobs)

| Job ID | Steps / Tasks | Inputs / Outputs | Consumers | Mode | Enabled | Markdown | PDF | Canonical Contract |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `job_evidence_collection` | 7 / 62 | 10 / 4 | 23 | Container + Index + Deterministic | `true` | [MD](markdown/job_evidence_collection.md) | [PDF](pdf/job_evidence_collection.pdf) | [Contract](../operations/job_evidence_collection.md) |
| `job_dependency_intelligence` | 6 / 11 | 28 / 14 | 15 | LLM + Feed/Net + Deterministic | `true` | [MD](markdown/job_dependency_intelligence.md) | [PDF](pdf/job_dependency_intelligence.pdf) | [Contract](../operations/job_dependency_intelligence.md) |
| `job_ci_configuration_analysis` | 7 / 51 | 7 / 4 | 16 | Container + Index + Deterministic | `true` | [MD](markdown/job_ci_configuration_analysis.md) | [PDF](pdf/job_ci_configuration_analysis.pdf) | [Contract](../operations/job_ci_configuration_analysis.md) |
| `job_artifact_security_analysis` | 4 / 14 | 10 / 4 | 15 | Container + Index + Deterministic | `true` | [MD](markdown/job_artifact_security_analysis.md) | [PDF](pdf/job_artifact_security_analysis.pdf) | [Contract](../operations/job_artifact_security_analysis.md) |
| `job_cpp_compiled_analysis` | 9 / 9 | 18 / 8 | 24 | Container + Deterministic | `true` | [MD](markdown/job_cpp_compiled_analysis.md) | [PDF](pdf/job_cpp_compiled_analysis.pdf) | [Contract](../operations/job_cpp_compiled_analysis.md) |
| `job_clang_static_analysis` | 3 / 3 | 18 / 4 | 16 | Deterministic | `true` | [MD](markdown/job_clang_static_analysis.md) | [PDF](pdf/job_clang_static_analysis.pdf) | [Contract](../operations/job_clang_static_analysis.md) |
| `job_cbmc_analysis` | 3 / 3 | 6 / 5 | 9 | Deterministic | `false` | [MD](markdown/job_cbmc_analysis.md) | [PDF](pdf/job_cbmc_analysis.pdf) | [Contract](../operations/job_cbmc_analysis.md) |
| `job_lean_formalization` | 4 / 4 | 5 / 4 | 3 | Deterministic | `true` | [MD](markdown/job_lean_formalization.md) | [PDF](pdf/job_lean_formalization.pdf) | [Contract](../operations/job_lean_formalization.md) |
| `job_lean_history` | 1 / 1 | 2 / 1 | 0 | Deterministic | `false` | [MD](markdown/job_lean_history.md) | [PDF](pdf/job_lean_history.pdf) | [Contract](../operations/job_lean_history.md) |
| `job_sanitizer_build` | 3 / 3 | 5 / 3 | 1 | Deterministic | `true` | [MD](markdown/job_sanitizer_build.md) | [PDF](pdf/job_sanitizer_build.pdf) | [Contract](../operations/job_sanitizer_build.md) |
| `job_cpp_symbol_index` | 3 / 3 | 18 / 4 | 15 | Index + Deterministic | `true` | [MD](markdown/job_cpp_symbol_index.md) | [PDF](pdf/job_cpp_symbol_index.pdf) | [Contract](../operations/job_cpp_symbol_index.md) |
| `job_binary_evidence_indexing` | 3 / 3 | 7 / 3 | 13 | Index + Deterministic | `true` | [MD](markdown/job_binary_evidence_indexing.md) | [PDF](pdf/job_binary_evidence_indexing.pdf) | [Contract](../operations/job_binary_evidence_indexing.md) |
| `job_codeql_analysis` | 3 / 3 | 50 / 6 | 17 | Deterministic | `true` | [MD](markdown/job_codeql_analysis.md) | [PDF](pdf/job_codeql_analysis.pdf) | [Contract](../operations/job_codeql_analysis.md) |
| `job_code_graph_index` | 5 / 5 | 48 / 7 | 14 | Index | `true` | [MD](markdown/job_code_graph_index.md) | [PDF](pdf/job_code_graph_index.pdf) | [Contract](../operations/job_code_graph_index.md) |
| `job_cpg_analysis` | 3 / 3 | 18 / 4 | 13 | Deterministic | `false` | [MD](markdown/job_cpg_analysis.md) | [PDF](pdf/job_cpg_analysis.pdf) | [Contract](../operations/job_cpg_analysis.md) |
| `job_svf_alias_analysis` | 3 / 3 | 18 / 4 | 14 | Deterministic | `false` | [MD](markdown/job_svf_alias_analysis.md) | [PDF](pdf/job_svf_alias_analysis.pdf) | [Contract](../operations/job_svf_alias_analysis.md) |

## Stage 4 — Index & Posture (8 jobs)

| Job ID | Steps / Tasks | Inputs / Outputs | Consumers | Mode | Enabled | Markdown | PDF | Canonical Contract |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `job_owasp_control_assessment` | 8 / 19 | 43 / 4 | 3 | LLM + Index + Deterministic | `true` | [MD](markdown/job_owasp_control_assessment.md) | [PDF](pdf/job_owasp_control_assessment.pdf) | [Contract](../operations/job_owasp_control_assessment.md) |
| `job_security_tagging` | 7 / 12 | 106 / 2 | 12 | LLM + Index + Deterministic | `true` | [MD](markdown/job_security_tagging.md) | [PDF](pdf/job_security_tagging.pdf) | [Contract](../operations/job_security_tagging.md) |
| `job_review_prioritization` | 4 / 7 | 44 / 3 | 13 | Index + Deterministic | `true` | [MD](markdown/job_review_prioritization.md) | [PDF](pdf/job_review_prioritization.pdf) | [Contract](../operations/job_review_prioritization.md) |
| `job_threat_model_generation` | 6 / 10 | 30 / 9 | 13 | Deterministic | `true` | [MD](markdown/job_threat_model_generation.md) | [PDF](pdf/job_threat_model_generation.pdf) | [Contract](../operations/job_threat_model_generation.md) |
| `job_threat_model_report` | 3 / 5 | 5 / 1 | 0 | Deterministic | `true` | [MD](markdown/job_threat_model_report.md) | [PDF](pdf/job_threat_model_report.pdf) | [Contract](../operations/job_threat_model_report.md) |
| `job_review_data_indexing` | 7 / 17 | 153 / 10 | 11 | Index | `true` | [MD](markdown/job_review_data_indexing.md) | [PDF](pdf/job_review_data_indexing.pdf) | [Contract](../operations/job_review_data_indexing.md) |
| `job_review_package_assembly` | 1 / 1 | 90 / 1 | 2 | Deterministic | `true` | [MD](markdown/job_review_package_assembly.md) | [PDF](pdf/job_review_package_assembly.pdf) | [Contract](../operations/job_review_package_assembly.md) |
| `job_document_issue_analysis` | 1 / 1 | 91 / 4 | 2 | Deterministic | `true` | [MD](markdown/job_document_issue_analysis.md) | [PDF](pdf/job_document_issue_analysis.pdf) | [Contract](../operations/job_document_issue_analysis.md) |

## Stage 5 — AI Review (2 jobs)

| Job ID | Steps / Tasks | Inputs / Outputs | Consumers | Mode | Enabled | Markdown | PDF | Canonical Contract |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `job_independent_review_club` | 3 / 4 | 81 / 8 | 2 | LLM + Deterministic | `true` | [MD](markdown/job_independent_review_club.md) | [PDF](pdf/job_independent_review_club.pdf) | [Contract](../operations/job_independent_review_club.md) |
| `job_inference_security_review` | 12 / 19 | 102 / 16 | 8 | LLM + Deterministic | `true` | [MD](markdown/job_inference_security_review.md) | [PDF](pdf/job_inference_security_review.pdf) | [Contract](../operations/job_inference_security_review.md) |

## Stage 6 — Validate & Report (11 jobs)

| Job ID | Steps / Tasks | Inputs / Outputs | Consumers | Mode | Enabled | Markdown | PDF | Canonical Contract |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `job_source_only_judgment` | 3 / 3 | 93 / 2 | 1 | LLM + Deterministic | `true` | [MD](markdown/job_source_only_judgment.md) | not built yet | [Contract](../operations/job_source_only_judgment.md) |
| `job_lean_finding_verification` | 4 / 4 | 97 / 4 | 3 | LLM + Deterministic | `true` | [MD](markdown/job_lean_finding_verification.md) | [PDF](pdf/job_lean_finding_verification.pdf) | [Contract](../operations/job_lean_finding_verification.md) |
| `job_poc_generation` | 7 / 7 | 99 / 3 | 3 | Container + LLM + Deterministic | `true` | [MD](markdown/job_poc_generation.md) | [PDF](pdf/job_poc_generation.pdf) | [Contract](../operations/job_poc_generation.md) |
| `job_remediation_planning` | 3 / 3 | 97 / 2 | 3 | LLM | `true` | [MD](markdown/job_remediation_planning.md) | [PDF](pdf/job_remediation_planning.pdf) | [Contract](../operations/job_remediation_planning.md) |
| `job_remediation_validation` | 3 / 3 | 16 / 2 | 2 | LLM | `true` | [MD](markdown/job_remediation_validation.md) | [PDF](pdf/job_remediation_validation.pdf) | [Contract](../operations/job_remediation_validation.md) |
| `job_dossier_publication` | 3 / 3 | 113 / 1 | 1 | Deterministic | `true` | [MD](markdown/job_dossier_publication.md) | [PDF](pdf/job_dossier_publication.pdf) | [Contract](../operations/job_dossier_publication.md) |
| `job_final_publication_gate` | 3 / 3 | 43 / 1 | 4 | Deterministic | `true` | [MD](markdown/job_final_publication_gate.md) | [PDF](pdf/job_final_publication_gate.pdf) | [Contract](../operations/job_final_publication_gate.md) |
| `job_final_report_publication` | 3 / 5 | 1 / 3 | 1 | Deterministic | `true` | [MD](markdown/job_final_report_publication.md) | [PDF](pdf/job_final_report_publication.pdf) | [Contract](../operations/job_final_report_publication.md) |
| `job_detailed_finding_report` | 3 / 5 | 4 / 1 | 0 | Deterministic | `true` | [MD](markdown/job_detailed_finding_report.md) | [PDF](pdf/job_detailed_finding_report.pdf) | [Contract](../operations/job_detailed_finding_report.md) |
| `job_openvex_export` | 3 / 3 | 29 / 5 | 0 | Deterministic | `true` | [MD](markdown/job_openvex_export.md) | [PDF](pdf/job_openvex_export.pdf) | [Contract](../operations/job_openvex_export.md) |
| `job_results_repository_push` | 1 / 1 | 4 / 1 | 0 | Deterministic | `false` | [MD](markdown/job_results_repository_push.md) | not built yet | [Contract](../operations/job_results_repository_push.md) |

## Maintenance — Offline Feed Sync (1 jobs)

| Job ID | Steps / Tasks | Inputs / Outputs | Consumers | Mode | Enabled | Markdown | PDF | Canonical Contract |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `job_third_party_data_sync` | 7 / 21 | 0 / 1 | 0 | Feed/Net | `true` | [MD](markdown/job_third_party_data_sync.md) | [PDF](pdf/job_third_party_data_sync.pdf) | [Contract](../operations/job_third_party_data_sync.md) |
