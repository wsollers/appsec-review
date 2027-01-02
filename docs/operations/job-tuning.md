---
title: "Job-local operational tuning"
kind: "operations"
subsystem: "runtime interchange"
status: "current"
jobs: ["job_artifact_indexing", "job_artifact_security_analysis", "job_binary_evidence_indexing", "job_build_environment_analysis", "job_build_iteration", "job_cbmc_analysis", "job_change_context_analysis", "job_ci_configuration_analysis", "job_clang_static_analysis", "job_code_graph_index", "job_codeql_analysis", "job_cpg_analysis", "job_cpp_compiled_analysis", "job_cpp_symbol_index", "job_debug_symbol_indexing", "job_dependency_intelligence", "job_document_issue_analysis", "job_dossier_publication", "job_esbmc_analysis", "job_evidence_collection", "job_final_publication_gate", "job_final_report_publication", "job_image_pin_verification", "job_inference_security_review", "job_language_build", "job_lean_claim_intake", "job_lean_correspondence", "job_lean_coverage_indexing", "job_lean_determination", "job_lean_fact_proof", "job_lean_history", "job_lean_model_generation", "job_lean_proposition_freeze", "job_lean_round_record", "job_lean_statement_check", "job_memory_introspection", "job_model_connectivity", "job_openvex_export", "job_owasp_control_assessment", "job_poc_generation", "job_post_build_security_assessment", "job_profile_data", "job_project_build", "job_remediation_planning", "job_remediation_validation", "job_review_data_indexing", "job_review_intake", "job_review_package_assembly", "job_review_prioritization", "job_sanitizer_build", "job_security_tagging", "job_source_history_analysis", "job_svf_alias_analysis", "job_target_acquisition", "job_target_analysis_plan", "job_target_catalog", "job_test_coverage", "job_third_party_data_sync", "job_threat_model_generation", "job_tree_sitter_ast"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# All-job operational tuning

All 71 registered jobs are listed below. Sixty-eight have at least one setting of their own that may
change between two attempts of a run; `job_build_iteration`, `job_image_pin_verification` and
`job_target_acquisition` have none. The count covers only settings that carry the job's own id. Shared
settings (for example `[timeouts]`, `[capacity]`, `[turn_limits]`, `[orchestration]`, `[target_acquisition]`
and `[binary_decompilation]`) are declared separately and also apply to the jobs that read them. All other
fields of a job stay fixed for a run.

The authoritative declarations are in
[`config/operational.py`](../../src/appsec_review/config/operational.py).
The [architecture](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership)
defines execution, coverage, material/authority and source-layer provenance handling.
Each linked job section lists exact paths, checked-in base defaults, value/parser bounds,
whole-job/downstream impact and specifically excluded candidates. Profile/overlay
values can differ from the base defaults; immutable revisions retain their exact layers.

**Post-run measurement is not a job tunable.** The [decision-quality exporter](smoke-scorecard.md#decision-quality)
selects an output directory and optional independent labels at the operator CLI. It measures the
accepted attempt without changing model pools, round limits, evidence grants, warrant enforcement
or recovery compatibility. Compare the frozen settings of the measured runs, not today's defaults.
The [paired mode](smoke-scorecard.md#paired-decision-comparison) takes two completed runs
and two separately bound label files. Its control digests identify operator records; they do
not override the settings or prove that worker grants, models and budgets were the same.

| Configured job | Own declared settings | Canonical tuning/recovery documentation |
| --- | ---: | --- |
| `job_artifact_indexing` | 4 | [artifact-indexing](artifact-indexing.md#tuning-and-whole-job-recovery-job_artifact_indexing) |
| `job_artifact_security_analysis` | 6 | [artifact-security-analysis](artifact-security-analysis.md#tuning-and-whole-job-recovery-job_artifact_security_analysis) |
| `job_binary_evidence_indexing` | 7 | [binary-decompilation](binary-decompilation.md#tuning-and-whole-job-recovery-job_binary_evidence_indexing) |
| `job_build_environment_analysis` | 5 | [build-environment-analysis](build-environment-analysis.md#tuning-and-whole-job-recovery-job_build_environment_analysis) |
| `job_build_iteration` | 0 | [language-build](language-build.md#tuning-and-whole-job-recovery-job_build_iteration) |
| `job_cbmc_analysis` | 16 | [job_cbmc_analysis](job_cbmc_analysis.md#tuning-and-whole-job-recovery-job_cbmc_analysis) |
| `job_change_context_analysis` | 7 | [change-context-analysis](change-context-analysis.md#tuning-and-whole-job-recovery-job_change_context_analysis) |
| `job_ci_configuration_analysis` | 3 | [ci-configuration-analysis](ci-configuration-analysis.md#tuning-and-whole-job-recovery-job_ci_configuration_analysis) |
| `job_clang_static_analysis` | 5 | [clang-static-analysis](clang-static-analysis.md#tuning-and-whole-job-recovery-job_clang_static_analysis) |
| `job_code_graph_index` | 4 | [code-graph-index](code-graph-index.md#tuning-and-whole-job-recovery-job_code_graph_index) |
| `job_codeql_analysis` | 18 | [codeql-analysis](codeql-analysis.md#tuning-and-whole-job-recovery-job_codeql_analysis) |
| `job_cpg_analysis` | 4 | [cpp-index-jobs](cpp-index-jobs.md#tuning-and-whole-job-recovery-job_cpg_analysis) |
| `job_cpp_compiled_analysis` | 4 | [cpp-compiled-analysis](cpp-compiled-analysis.md#tuning-and-whole-job-recovery-job_cpp_compiled_analysis) |
| `job_cpp_symbol_index` | 5 | [cpp-index-jobs](cpp-index-jobs.md#tuning-and-whole-job-recovery-job_cpp_symbol_index) |
| `job_debug_symbol_indexing` | 9 | [debug-symbol-indexing](../architecture/debug-symbol-indexing.md#tuning-and-whole-job-recovery-job_debug_symbol_indexing) |
| `job_dependency_intelligence` | 44 | [dependency-intelligence](dependency-intelligence.md#tuning-and-whole-job-recovery-job_dependency_intelligence) |
| `job_detailed_finding_report` | 4 | [job_detailed_finding_report](job_detailed_finding_report.md#resume-and-invalidation) |
| `job_document_issue_analysis` | 7 | [document-issue-analysis](document-issue-analysis.md#tuning-and-whole-job-recovery-job_document_issue_analysis) |
| `job_dossier_publication` | 9 | [dossier-publication](dossier-publication.md#tuning-and-whole-job-recovery-job_dossier_publication) |
| `job_esbmc_analysis` | 19 | [job_esbmc_analysis](job_esbmc_analysis.md#tuning-and-whole-job-recovery-job_esbmc_analysis) |
| `job_evidence_collection` | 7 | [static-analysis](static-analysis.md#tuning-and-whole-job-recovery-job_evidence_collection) |
| `job_final_publication_gate` | 1 | [final-report](final-report.md#tuning-and-whole-job-recovery-job_final_publication_gate) |
| `job_final_report_publication` | 4 | [final-report](final-report.md#tuning-and-whole-job-recovery-job_final_report_publication) |
| `job_image_pin_verification` | 0 | [image-pin-verification](image-pin-verification.md#tuning-and-whole-job-recovery-job_image_pin_verification) |
| `job_independent_review_club` | 9 | [job_independent_review_club](job_independent_review_club.md#resume-and-invalidation) |
| `job_inference_security_review` | 141 | [inference-security-review](../architecture/inference-security-review.md#tuning-and-whole-job-recovery-job_inference_security_review) |
| `job_input_route_index` | 3 | [job_input_route_index](job_input_route_index.md#settings) |
| `job_language_build` | 10 | [language-build](language-build.md#tuning-and-whole-job-recovery-job_language_build) |
| `job_lean_claim_intake` | 3 | [job_lean_claim_intake](job_lean_claim_intake.md#turn-it-on) |
| `job_lean_correspondence` | 6 | [job_lean_correspondence](job_lean_correspondence.md#settings) |
| `job_lean_coverage_indexing` | 1 | [job_lean_coverage_indexing](job_lean_coverage_indexing.md#settings) |
| `job_lean_determination` | 22 | [job_lean_determination](job_lean_determination.md#settings) |
| `job_lean_fact_proof` | 3 | [job_lean_fact_proof](job_lean_fact_proof.md#settings) |
| `job_lean_finding_verification` | 21 | [job_lean_finding_verification](job_lean_finding_verification.md#resume-and-invalidation) |
| `job_lean_formalization` | 9 | [job_lean_formalization](job_lean_formalization.md#resume-and-invalidation) |
| `job_lean_history` | 1 | [job_lean_history](job_lean_history.md#first-submission) |
| `job_lean_model_generation` | 11 | [job_lean_model_generation](job_lean_model_generation.md#settings) |
| `job_lean_proposition_freeze` | 22 | [job_lean_proposition_freeze](job_lean_proposition_freeze.md#settings) |
| `job_lean_round_record` | 1 | [job_lean_round_record](job_lean_round_record.md#settings) |
| `job_lean_statement_check` | 15 | [job_lean_statement_check](job_lean_statement_check.md#settings) |
| `job_library_reachability` | 3 | [job_library_reachability](job_library_reachability.md#settings) |
| `job_linked_binary_index` | 16 | [job_linked_binary_index](job_linked_binary_index.md#settings) |
| `job_memory_introspection` | 8 | [job_memory_introspection](job_memory_introspection.md#load-on-the-machine) |
| `job_model_connectivity` | 1 | [jobs-and-runtime](../architecture/jobs-and-runtime.md#tuning-and-whole-job-recovery-job_model_connectivity) |
| `job_openvex_export` | 7 | [openvex-export](../architecture/openvex-export.md#tuning-and-whole-job-recovery-job_openvex_export) |
| `job_owasp_control_assessment` | 67 | [owasp-control-assessment](owasp-control-assessment.md#tuning-and-whole-job-recovery-job_owasp_control_assessment) |
| `job_poc_generation` | 37 | [poc-generation](poc-generation.md#tuning-and-whole-job-recovery-job_poc_generation) |
| `job_post_build_security_assessment` | 17 | [post-build-security-assessment](post-build-security-assessment.md#tuning-and-whole-job-recovery-job_post_build_security_assessment) |
| `job_profile_data` | 5 | [profile-data](profile-data.md#tuning-and-whole-job-recovery-job_profile_data) |
| `job_program_reachability` | 13 | [job_program_reachability](job_program_reachability.md#settings) |
| `job_project_build` | 14 | [project-build](project-build.md#tuning-and-whole-job-recovery-job_project_build) |
| `job_remediation_planning` | 19 | [remediation](remediation.md#tuning-and-whole-job-recovery-job_remediation_planning) |
| `job_remediation_validation` | 22 | [remediation](remediation.md#tuning-and-whole-job-recovery-job_remediation_validation) |
| `job_results_repository_push` | 4 | [job_results_repository_push](job_results_repository_push.md#configuration) |
| `job_review_data_indexing` | 8 | [review-data-indexing](review-data-indexing.md#tuning-and-whole-job-recovery-job_review_data_indexing) |
| `job_review_intake` | 1 | [jobs-and-runtime](../architecture/jobs-and-runtime.md#tuning-and-whole-job-recovery-job_review_intake) |
| `job_review_package_assembly` | 8 | [review-package-contract](../architecture/review-package-contract.md#tuning-and-whole-job-recovery-job_review_package_assembly) |
| `job_review_prioritization` | 14 | [review-prioritization](review-prioritization.md#tuning-and-whole-job-recovery-job_review_prioritization) |
| `job_sanitizer_build` | 3 | [sanitizer-build](sanitizer-build.md#tuning-and-whole-job-recovery-job_sanitizer_build) |
| `job_security_tagging` | 10 | [security-tagging](security-tagging.md#tuning-and-whole-job-recovery-job_security_tagging) |
| `job_source_history_analysis` | 25 | [source-history-analysis](source-history-analysis.md#tuning-and-whole-job-recovery-job_source_history_analysis) |
| `job_source_only_judgment` | 13 | [job_source_only_judgment](job_source_only_judgment.md#switching-it-on-and-off) |
| `job_svf_alias_analysis` | 16 | [svf-alias-analysis](svf-alias-analysis.md#tuning-and-whole-job-recovery-job_svf_alias_analysis) |
| `job_target_acquisition` | 0 | [target-acquisition](target-acquisition.md#tuning-and-whole-job-recovery-job_target_acquisition) |
| `job_target_analysis_plan` | 24 | [target-analysis-planning](target-analysis-planning.md#tuning-and-whole-job-recovery-job_target_analysis_plan) |
| `job_target_catalog` | 7 | [target-analysis-planning](target-analysis-planning.md#tuning-and-whole-job-recovery-job_target_catalog) |
| `job_test_coverage` | 5 | [test-coverage-ingestion](test-coverage-ingestion.md#tuning-and-whole-job-recovery-job_test_coverage) |
| `job_third_party_data_sync` | 16 | [third-party-data-sync](third-party-data-sync.md#tuning-and-whole-job-recovery-job_third_party_data_sync) |
| `job_threat_model_generation` | 32 | [threat-model-generation](threat-model-generation.md#tuning-and-whole-job-recovery-job_threat_model_generation) |
| `job_threat_model_report` | 4 | [job_threat_model_report](job_threat_model_report.md) |
| `job_tree_sitter_ast` | 11 | [tree-sitter-ast](tree-sitter-ast.md#tuning-and-whole-job-recovery-job_tree_sitter_ast) |

## Shared timeouts

`[timeouts]` in `appsec-review.toml` holds the time limits that the review, report and publication jobs
share. A profile changes one in its own `[timeouts]` table; no job or role has to repeat it.

| Knob | What it limits | Default | When to change it |
| --- | --- | ---: | --- |
| `quick_model_seconds` | One model call of a short task: triage, the club's readings, a challenge, a patch, a test, the judgment from source | 900 | Raise it for a model that thinks long before it answers. Lower it for a triage run in which a slow answer isn't worth waiting for |
| `detailed_model_seconds` | One model call that hunts, verifies or plans | 1800 | As above. It must stay below `stage_stall_seconds` |
| `lookup_seconds` | One query of the code index | 60 | Raise it when `retrieval query` events of a very large target end with `timeout` |
| `quick_tool_seconds` | One compiler, kernel or debug-symbol command | 300 | Raise it when a check on a slow host ends with a timeout gap |
| `long_tool_seconds` | One report rendering, or the OpenVEX export going without checking a single file or step | 1800 | Raise it when a very large report isn't finished in time |
| `network_seconds` | One request to another host that isn't a model call | 60 | None of the jobs below makes such a request today. The limit is for the jobs that are converted later |
| `stage_stall_seconds` | How long a review stage may run without finishing anything | 7200 | Raise it when one piece of work can take longer than two hours. It never ends a stage that keeps finishing work |

The defaults are well above what two finished reviews needed (a small target on Haiku and a medium-sized one on Opus):
the longest successful model call took 212 s, the longest lookup 36 s, the longest PDF 198 s, and 99 of 100
model calls of the inference review took at most 126 s. Raising a limit costs nothing while calls answer;
it only delays the moment at which a call that hangs is given up.

These jobs take their limits from the table: `job_independent_review_club`, `job_inference_security_review`,
`job_source_only_judgment`, `job_lean_finding_verification`, `job_poc_generation`, `job_remediation_planning`,
`job_remediation_validation`, `job_detailed_finding_report`, `job_dossier_publication`, `job_openvex_export`
and `job_final_report_publication`. All other jobs still state their own seconds.

A setting of one of these jobs names its limit, for example `timeout_seconds = "detailed_model"`. A number in
its place overrides the shared limit for that setting only. Such numbers remain where one setting really differs:

- `job_independent_review_club` `deadlines.worker_assignment_timeout_seconds` is 1200, because one assignment
  is several model calls.
- `fast-triage` and `copilot-fast-triage` cap the inference review at 2700 s in total.

**A stage ends when nothing finishes any more, not after a fixed time.** In the club and in the inference
review, every model answer and every finished lookup, package or cell starts the time again. Errors and
timeouts don't. Time in which the provider itself refuses calls doesn't count. When the time runs out, the
stage starts no new work and records what is left as unfinished. A fixed limit for the whole stage is still
possible: set `deadlines.club_deadline_seconds` or `budgets.timeout_seconds` to a number of seconds. Both
are 0 by default, which means no such limit.

**One host only.** The untracked `APPSEC_REVIEW_EXCLUSIONS_FILE` (`data/local-exclusions.toml`) takes a
`[timeouts]` table as well, with any of the seven settings. It wins over the base file and the profile, but
not over a number that a job setting states itself:

```toml
[timeouts]
detailed_model_seconds = 2700
lookup_seconds = 120
```

The same file takes these other tables. Any other key is refused, and the message names it:

- `[exclusions]` with `patterns` and `[[exclusions.asset_classes]]`, `[jobs.<job>.exclusions]` with `patterns`,
  [`[risk_exceptions]`](risk-exceptions.md) and `[[declared_entry_points.entries]]` (see below). Lists are added to the lists of the base file; an asset class
  replaces the one with the same name.
- `[jobs.<job>.settings]` with only these keys:

| Job | Keys |
| --- | --- |
| `job_inference_security_review` | `source_dispositions.{vendored,sdk,generated,test}` |
| `job_source_history_analysis` | `filters.{generated,lockfile,fixture,documentation,vendored,test}` |
| `job_codeql_analysis` | `external_databases`, `export_queries`, `windows_analysis`, `minimum_codeql_query_level`, `csharp_source_fallback`, `csharp_threat_models`, and its time, thread and memory limits |
| `job_tree_sitter_ast` | [limits per file and per scope](#very-large-source-files): `max_file_bytes`, `max_nodes_per_file`, `max_nodes_per_scope`, `max_source_bytes_per_scope`, `max_cfg_functions_per_file`, `max_cfg_blocks_per_function`, `max_cfg_edges_per_function` |
| `job_code_graph_index` | the numeric limits under `graph` |
| `job_independent_review_club` | `coordination.max_areas_per_run`, and the [quick look](job_independent_review_club.md#quick-look-at-the-areas-over-the-limit): `coordination.quick_look_promoted_areas` with the whole `models.quick_look` table. Also `coordination.remaining_claim_rounds`, for the [claims that an answer leaves out](job_independent_review_club.md#claims-that-an-answer-leaves-out) |
| `job_threat_model_generation` | the limits on the size of the model: `max_processes`, `max_data_stores`, `max_external_entities`, `max_boundaries`, `max_roles`, `max_assumptions`, `max_threats`, `max_threats_per_piece`, `max_tm7_threats`, `max_declaration_records`, `max_core_bundle_kb` |
| `job_review_data_indexing` | `max_facts_per_product`, `fts_max_records`, `fts_max_input_bytes` |
| `job_owasp_control_assessment` | `max_discovery_bytes`, `max_discovery_files`, `max_evidence_per_component`, `max_tag_records` |
| `job_review_package_assembly` | `max_sinks_per_package`, `max_guards_per_package`, `max_findings_per_package`, `max_dependencies_per_package` |
| `job_project_build` | `windows_build_script`, `windows_build_scripts` |
| `job_results_repository_push` | its [push settings](job_results_repository_push.md#configuration) |

The path must be under `data/`. `lifecycle.py start` and `reload` refuse when the file is named but missing.

**Functions that receive network data.** The review finds socket reads by itself. When a program passes
received messages on to a class of its own, list the functions that handle them, so that their files count
as reachable from the network. The list goes in the same private file; the repository's
configuration refuses it:

```toml
[[declared_entry_points.entries]]
function = "Receiver::HandleMessage"
path = "src/net/Receiver.cpp"
parameter = "message"
```

Only `function` and `path` are required:

| Field | Meaning |
|---|---|
| `function` | the name without parameters. Outer namespaces may be left out. `*` stands for any part of a name, but never crosses a `::`: `*::Execute`, `Receiver::On*`, `Receiver::*`. |
| `path` | the file, relative to the reviewed source, with forward slashes. `*` stands for any part of one folder or file name, and `**` for any number of folders: `src/orders/**/*.cpp`. |
| `parameter` | the parameter that carries the data; in tagging, a function without it doesn't match. `-1` means that the object itself holds the data and no parameter does. |
| `parameter_type` | the type of one parameter, to tell overloads apart: `const Customer&`. Write it as the source does, without the namespace. A part of the type is enough. |
| `sender` | who controls the data: `unauthenticated_remote`, `logged_in_user`, `other_user_through_server`, `server_only`, `local_user` or `unknown` (the default) |
| `certain` | `false` if it isn't proved that the function reads data from outside, such as a serializer that both reads and writes. The default is `true`. |

A family of functions, whose objects hold the received data, and a function that isn't certain:

```toml
[[declared_entry_points.entries]]
function = "*::Execute"
path = "src/orders/**/*.cpp"
parameter = -1
parameter_type = "const Customer&"
sender = "logged_in_user"

[[declared_entry_points.entries]]
function = "Basket::Serialize"
path = "src/orders/Basket.cpp"
certain = false
```

A name or path may have at most 8 wildcards, and one entry may match at most 5000 functions. What each field
does to the tags is in the [collation pass](../architecture/collation-pass.md#37-entry-points-the-operator-lists),
and what it does to reachability answers is in the
[reachability core](../architecture/reachability-core.md#functions-that-the-operator-listed). A listed function
that is not found is reported as a gap. The list also gives the code graph entry points, at which its stored
paths start ([alternate graph](code-graph-index.md#alternate-graph-context)). A changed list makes
`job_code_graph_index`, `job_security_tagging` and everything after them run again, and no earlier job; a frozen
run accepts it. Without a list both jobs keep their identity.

Keep `stage_stall_seconds` longer than all attempts of one model call together (attempts times
`detailed_model_seconds`). Otherwise the last call of a stage can end the stage while it is still retried.

A changed `[timeouts]` value is an operational change: a continued run accepts it and keeps its finished
jobs. A frozen run configuration without the table is read with the defaults above. Waiting for a free place
at the provider isn't part of a model call's limit.

## Which issues are vetted

`[vetting] severities` in `appsec-review.toml` decides which potential issues are vetted. The default is
`["critical", "high"]`. A profile changes it in its own `[vetting]` table.

Hunters and lead analysts see all code whatever the value is, and every issue they find is scored and
reported. Refutation, verification, judgment, attack chains, the judgment from source, proofs of concept,
remediation and Lean only take issues from the [filtered issue stream](../architecture/filtered-issue-stream.md).
An issue gets there in two steps:

1. **Severity.** An issue whose range reaches a listed severity goes on (`low` to `high` with the default). A SAST claim
   that only a model rated lower also goes on if its weakness type is usually critical. An issue that has no valid score
   after all tries is never treated as low: it is held as "not scored", and the report shows what a tool said of it. Only
   one that is known to be exploited or is about an open password or key goes on without a score. All others stay in the report as "not vetted".
2. **Reachability.** An issue that untrusted input can reach goes on. So does one for which this can't be decided,
   unless the analysis can name the fact that it lacks, every analysed build records the C or C++ file as not compiled, or
   tree-sitter has no usable output for it. A missing fact doesn't stop an issue whose weakness type does harm without any input, such as a certificate that
   isn't checked, weak encryption or missing authentication, and a file that isn't built doesn't stop one that is known to be
   exploited. All others stay in the report as "no route found, not ruled out",
   with the missing fact if there is one, as "route not checked", or as "no input path found (model-judged)" (a model ruled out every way in).

| Setting under `[vetting]` | Default | Meaning |
| --- | --- | --- |
| `severities` | `["critical", "high"]` | the severities that are vetted |
| `reachable_only` | `true` | `false` switches the second step off: then severity alone decides |
| `not_reachable_is_proof` | `false` | whether the reachability analysis is trusted when it finds no route. With `false`, an issue without a route, or with a missing fact, is [held](../architecture/filtered-issue-stream.md#held-issues); only for a missing fact, weakness types that do harm without any input are an exception. With `true`, no route means "not reachable", and a model is asked about what a missing fact leaves open |
| `allow_missing_reachability` | `false` | what happens when reachability can't be decided because the run has no C++ database for the target's C and C++ files, a C++ database has no usable program store, or the run has no tree-sitter output. With `false`, the review [stops before its first model call](../architecture/filtered-issue-stream.md#when-reachability-cant-be-decided). With `true`, it vets every C++ issue that is severe enough |
| `allow_files_not_built` | `false` | what happens to issues in C and C++ files, sources and headers, that every analysed build records as not compiled. With `false`, they are [held](../architecture/filtered-issue-stream.md#held-issues) with that reason, and no model is asked about them. With `true`, each gets one question and goes on unless a model rules every way in out. Files in other languages aren't affected |

A finished review is read as it was made: later jobs and reports take a setting that its configuration lacks as
`reachable_only = false` and as `true` for each of the other three switches, and without the table every severity was vetted. A review that runs again uses the defaults above. If its configuration has no `[vetting]` table
at all, it [stops before its first model call](../architecture/filtered-issue-stream.md#a-configuration-without-the-table).
While either step filters anything,
`jobs.job_inference_security_review.settings.rounds.max_rounds` must be 1.

The issues left out are in the reports with their score, location and reason, and they count in the totals.
Being left out says nothing about whether they are real.

Vetting can lower the severity of a finding. If it no longer reaches a listed severity, the finding stays in the
report, but proofs of concept, remediation, Lean and the other later stages don't work on it.

The list goes from `critical` downwards without a gap: `critical`, `high`, `medium`, `low`, `info`. All five
vet everything. Add `medium` for a small target or before a release; the cost grows with the number of
vetted issues. A continued run accepts a changed value and keeps its finished jobs. The new value takes effect
when the review job runs again: the jobs after it use the value that the review ran with.

The score comes from a cheap model before the vetting starts:

| Setting under `jobs.job_inference_security_review.settings` | Default | Meaning |
| --- | --- | --- |
| `first_check.enabled` | `true` | scores the leads of the tools. Must be `true` while `[vetting]` filters anything, otherwise the configuration doesn't load |
| `pre_vetting.model_profile` | `first_check` | which entry of `settings.models` scores the candidate issues |
| `pre_vetting.batch_size` | 20 | how many issues of one package go into one question; more are split, none is dropped |
| `models.first_check.*` | Haiku; `gemini-4-hydrogen` in `copilot-dev` | provider, model, reasoning and limits, shared with the first check of the leads |
| `first_check.outage_fallback_model` | empty; `claude-haiku-5.5` in `copilot-dev` | the model that takes over when the first one can't be reached; it gives the second opinion only when `second_opinion_profile` is empty |
| `first_check.second_opinion_profile` | `second_opinion` | which entry of `settings.models` gives the second opinions on leads and claims. It should be another model than `models.first_check`, because a lead is set aside as not real only when [two models say so](lead-severity-triage.md#the-second-opinion) |
| `models.second_opinion.*` | Sonnet; `gemini-4-neon` in the production Copilot profiles | provider, model, reasoning and limits; `max_queries` must be 0 |
| `first_check.max_unusable_share` | `0.1` | the largest share of the asked leads, and of the claims, that may stay without a usable answer, over all and over the last ones in a row; above it the job stops, for claims only if several packages are concerned, see [when the job stops](lead-severity-triage.md#when-too-many-answers-cant-be-used) |
| `first_check.max_questions` | `"all"` | the most scoring questions that the whole run may ask, in all jobs together; above it a job stops before it asks more, see [what counts](lead-severity-triage.md#a-limit-on-the-questions-of-a-run) |
| `first_check.admit_true_but_harmless` | `false` | only matters when all five levels are vetted, see [the first check](lead-severity-triage.md#configuration-and-recovery) |

A continued run accepts changes to all of them. How the score works, and when it isn't used, is described in
[Score before vetting](../architecture/inference-security-review.md#score-before-vetting).

A known library vulnerability needs no model call: `src/appsec_review/review/library_scores.py` takes the
score from its published CVSS base score. The first check of the leads uses it, see
[First check of every lead](lead-severity-triage.md#first-check-of-every-lead).

- From 9.0 it is `critical`, from 7.0 `high`, from 4.0 `medium`, below that `low`, and 0 is `info`. If sources
  disagree, the score is a range. If an advisory names several CVEs, the worst counts.
- A vulnerability in the KEV list (known to be exploited) is at least `high`.
- It has no valid score without a usable CVSS score, when the advisory was withdrawn, or when the record leaves out CVEs
  that could be worse. It is then held as "not scored", unless it is in the KEV list.
- The score doesn't say whether this copy of the library has the flaw or whether an attacker can reach it.

## Very large source files

`job_tree_sitter_ast` stops at 200,000 syntax nodes in one file. The rest of the file then has no syntax
tree, and the job reports the gap `node limit reached`. C++ has roughly one node for every two or three
bytes, so files over about 500 KB can reach the limit. Raise it for one host in the private file:

```toml
[jobs.job_tree_sitter_ast.settings]
max_nodes_per_file = 1500000
max_nodes_per_scope = 20000000
max_file_bytes = 8388608
max_cfg_functions_per_file = 20000
```

Without these keys the run configuration is the same as before. In a run that already finished the job, a
changed value makes the job and everything that reads its output run again.

| Limit | Default | Highest | What happens beyond it |
| --- | --- | --- | --- |
| `max_file_bytes` | 2 MiB | 64 MiB | the file has no syntax tree |
| `max_nodes_per_file` | 200,000 | 2,000,000 | the rest of the file has no syntax tree |
| `max_nodes_per_scope` | 5,000,000 | 20,000,000 | later files of the scope have no syntax tree, or part of one |
| `max_source_bytes_per_scope` | 32 MiB | 2 GiB | a single larger file is left out |
| `max_cfg_functions_per_file` | 4,000 | 50,000 | later functions have no control-flow graph |
| `max_cfg_blocks_per_function` | 8,192 | 100,000 | the function's control-flow graph is cut |
| `max_cfg_edges_per_function` | 32,768 | 500,000 | the function's control-flow graph is cut |

Every one of them is reported as a gap. Generated files have a fixed limit of 16 MiB each, which no
setting changes.

**What it costs.** One file is held in memory as a whole, not read in pieces. For each node, the parser needs
about 1.5 KB, storing the result about 3.5 KB, and the run folder about 4.5 KB. A file with 1.5 million
nodes therefore takes about 2.5 GB in the parser container, then about 5 GB in the code location, and 7 GB
of disk. These figures are extrapolated from a synthetic C++ file with 288,000 nodes.

- The parser container has 1 GB. When a file can need more, the job asks for up to 2 KB per allowed node:
  3 GB at 1.5 million, 4 GB at 2 million. That has to fit in the review's memory budget.
- Such large files are stored one at a time. The others still run beside them, four at once at most, so leave room in
  `APPSEC_REVIEW_CODE_LOCATION_MEMORY` (14 GB by default).

## Global controls

Exact global declarations cover the [shared timeouts](#shared-timeouts) and runtime observation intervals; existing named Dagster
pools and maximum concurrency; the four review resource capacities; reviewed target
acquisition waits/parallelism/coverage ceilings; inventory file bytes; pre-review binary
resource and analysis limits; universal retrieval-turn request, window, and structured
response-remediation defaults (`turn_limits.min_requests_per_turn`,
`turn_limits.max_requests_per_turn`, `turn_limits.max_window_lines`, and execution-category
`turn_limits.response_remediation_attempts = 3` in `0..16`, see
[LLM response remediation](../architecture/llm-response-remediation.md)) inherited by worker jobs;
the models that get a request after a Copilot model refuses it, in this order, one call each
(`inference.refusal_fallback_models`, category `execution`, default `gemini-4-neon`, `gemini-helium`,
`gemini-4-hydrogen`, `claude-opus-5.5`; an empty list switches it off, see
[When a Copilot model refuses](model-profiles.md#when-a-copilot-model-refuses));
whether a Copilot conversation stays in one session (`inference.continue_copilot_sessions`, category
`execution`, default `true`, see
[Conversations and the prompt cache](model-profiles.md#conversations-and-the-prompt-cache));
how long a job waits for a model provider that is down (`inference.provider_wait_seconds`, category `execution`,
default `600`, see [When the model provider gives no answer](recovery-repair.md#when-the-model-provider-gives-no-answer));
and telemetry-render waits/output ceilings. Each still passes its typed parser and resource
admission. Resource tuning cannot resize or bypass incompatible active, persistent or
quarantined leases.

Memory strings are accepted only for explicitly declared memory fields. Review backoff
uses the existing nondecreasing integer-array parser (including empty arrays); declared
retry booleans are coverage, not authority. Layer changes are compatible only when all
changed layer leaves and the full effective configuration remain operational. Raw
profile/overlay bytes, digests and the original snapshot are preserved.

### How many calls and workers run at once

Every process that runs a job has one dispatcher (`runtime/capacity.py`). It decides when the next model
call, thread or lookup worker process may start. There is no fixed pool size: it starts at
`capacity.start_model_calls` per model and then follows what it measures.

| Measured | Effect |
|---|---|
| Free memory of the container and the machine | New calls wait when it falls below `capacity.host_memory_floor_mb` plus `capacity.memory_reserve_mb`. One call always runs. |
| Processor load | No growth below one free processor; lookup workers take at most half of the free ones at a time. |
| Rate-limit and overload answers | The call is sent again after a pause of 2 to 60 seconds, and the model's limit drops by 30 %, further with every refusal in a row. After 15 minutes without any answer the error is returned. |
| Response time | Compared with earlier answers of the same role and length. No growth from 1.5 times as long. From 2.5 times, or when 2 of the last 20 calls timed out, the limit drops to 70 % of the most calls that ran at once. |

A model's limit grows by a twelfth at a time while it is full and everything above is healthy. After a
refusal it returns to where it was within seconds, as soon as the provider accepts calls again. If the provider
refuses calls above a certain number while it accepts that many, the limit stays there, and one more call is
tried after every full round of answers, less often each time it is refused. After slow answers or timeouts, or
while more than 10 % of the calls are refused, it returns by a twelfth every 30 seconds. After a
retry because of a memory fault the job starts with 4 to 8 calls and grows back the same way. When memory
can't be measured, nothing grows. What was started counts for 5 seconds with its planned memory and
processors; after that the measurement shows it. A pool that ends earlier gives them back at once, and free
memory is then measured again, so anything it still holds counts. Processes of one container see each other's
new starts through files in `/tmp/appsec-review-capacity-<uid>/`, without a lock.

Every change is a `CAPACITY_CHANGED` entry in the pipeline log with its reason and the measured values.

**The next review package waits for memory.** A thread or a call costs little, but an open review package keeps its
view, its requests and claims, and later the answers of its follow-up lookups, which can take hundreds of MB for a
package with 16,000 entities. So a lane with `review_teams = "auto"` opens its next package only when the free memory
covers what that package may need plus what all open packages may still need.

- **What a package may need** is known before it opens: its number of entities times the measured memory of one entity
  in a lookup answer, plus a quarter; its document or unit context once; and that size twice more while its view is
  built. Until the lane has seen an answer it counts with 13 KiB per entity, measured on DDNet. Every answer corrects
  this, for the open packages too.
- **How long it is promised:** the part for the view until the package is built and for 5 more seconds, when the free
  memory shows it. The rest until the package is released, because its claims and lookups can come at any time. While
  an answer is in memory it therefore counts twice.
- **What never waits:** claims, judging, the gate, lookups and calls of open packages. Each lane always has one package
  open, even without any free memory. If memory stays short, a lane works on one package at a time, which is slow.
- **When it is asked again:** at least twice a second, with a memory reading at most a second old. Memory given back by
  another program counts too.
- **Other processes** see the promises as files ending in `.packages` in the folder above. They are renewed every
  second and count for 5 seconds, so those of a dead process vanish by themselves.

Its `CAPACITY_CHANGED` entries have the kind `packages`; `before` and `after` are the lane's open packages:

| Reason | When |
|---|---|
| `memory_low_next_package_waits` | The next package starts to wait. |
| `memory_ok` | The package goes on because there is enough memory. |
| `one_package_always_open` | The package goes on because no other package of its lane is open. |
| `hold_ended` | The package was opened without asking for memory again. |
| `lane_ended` | Once per lane, also when nothing waited. |

They name the lane (`review_lane`), `expected_mb` for this package, `free_memory_mb`, `promised_mb` for all open
packages of all processes, and `held_seconds`: the time from the first refusal until the package may start, which can
include a wait for judges or a thread. `held_times_total` and `held_seconds_total` count since the lane began, so the
last entry has the totals; `lane_ended` adds `most_open_packages` and `answer_kb_per_entity`.
There is no setting for this. A fixed `review_teams` number, a review with more than one round and the review club don't
use it.

| Setting | Default | Change it when |
|---|---|---|
| `capacity.start_model_calls` | 12 | The provider is known to refuse earlier, or a large account should start higher. |
| `capacity.host_memory_floor_mb` | 4096 (at least 3584) | Other programs on the machine need more memory. It must stay above the limit of an outside memory guard. |
| `capacity.memory_reserve_mb` | 1024 | Calls or workers grow a lot after they start. |

All three are execution settings, so they can change on a continued run.

Copies of a build workspace follow the free disk space instead. Under WSL, `host_disk.folder` and
`host_disk.keep_free_mb` add the free space of the Windows drive that holds the Linux disk
([how to set it up](poc-generation.md#the-drive-below-a-wsl-disk)). They are off by default, belong in the host's
configuration overlay, and can change on a continued run too.

### Pools for tools, SQLite files and containers

These pools are sized by `runtime/host_sizing.py` from the dispatcher's readings. A laptop gets fewer
workers than a workstation, and a server gets more. The smallest of these limits decides, and one worker
always runs:

| Limit | Rule |
|---|---|
| work | No more workers than items. |
| cap | The most workers of this kind; see below. |
| processors | Half of what the process may use (its affinity or its container's limit). |
| free processors | Half of the idle ones, but never less than an eighth of all, because up to eight long steps run at once. The reading covers at most the last 5 seconds. If there is none, the pool measures for up to a second before it starts. Pools in quick succession share a reading. Where the counters can't be read, the load average is used, if there is one. |
| memory | Half of the total less the floor and the reserve, divided by the memory per worker. |
| free memory | What is free now, less what open pools and other processes have just started. When nothing is left, a pool gives up one worker. |

| Kind of work | Memory per worker | Cap | Pools |
|---|---|---|---|
| SQLite files, in threads | 256 MiB | 8 | checking index shards, reading them for the validation snapshot |
| Hashing, in threads | 32 MiB | 8 | validation snapshot |
| Reader processes | 512 MiB | 8 | alternate CPG shard readers, node records, edge records, edge groups, security tagging shard readers |
| Python code, in threads | 512 MiB | 4 | binary inspection |
| OWASP assessment processes | 1536 MiB | 4 | the cells of `validation` that work through the batches |
| Tool processes and containers | 512 MiB | 4 | Git readers, debug symbols, dossier and final report PDFs |

Measured, in 36 runs on 16-processor and 24-processor machines: SQLite and hashing workers use up to one
core each (up to 3.6 cores with 4 threads); 8 threads of Python parsing together use one core; a parser
container uses at most one core. An OWASP assessment process held up to 765 MiB in a simulated run; a cell
that gets no process of its own asks again every 2 seconds. **Assumed:** all other memory figures, and that the kinds with a cap of 8
still gain between 4 and 8 workers. The caps of 4 are the numbers used before.

Shard checks, binary inspection and PDF rendering ask again before each item and every second, so they
follow other steps that start or finish. The other pools decide once, when they start.

The alternate CPG readers start when there are at least two Tree-sitter shards with 512 MiB in total. With
less to read, one process is done before the others would have started. On Windows one process always reads.
The 512 MiB per reader process is also its limit, which the kernel enforces, so all readers together never
hold more than the planned memory in the record below. Pages of the shard files do not count, because the
system can drop them. The publishing process itself reads an item that needs more, and records that.

The same kind of process prepares the node and edge records of the finished graph, from 20,000 nodes and
200,000 edges on, and joins the edges between the same two nodes into one relation, from 60,000 edges on. A
process gets one batch at a time: up to 1,024 nodes or 8,192 edges, or fewer once their records reach 8 MiB.
All edges of one relation stay in one batch, which can make it larger. The publishing process only hands out the
batches and stores the results in order, but it does that alone, so these pools gain less than the number of
processes suggests. The edge record processes look up the kinds of the nodes themselves, in a table in a scratch
file that they all map into memory. The pools run one after the other, never together.

Security tagging uses the same kind of process, at most four, to read the call and sink sites of the graph and
Tree-sitter shards (pool `tagging-shard-readers`), when these are at least two with 512 MiB in total. The result
is put together in shard order and is the same as with one process.

The decision is a `WORKERS_CHOSEN` entry in the pipeline log ([telemetry](../architecture/telemetry.md#memory-and-worker-counts)).
A worker count changes only the time a step takes. It is not part of a job's configuration, input
identity or output, so a run can continue on another machine.

`workers`, `concurrency` and other counts in the configuration are not changed by this. To see which
memory limits and CodeQL settings fit a machine, run
[`scripts/host-limits.sh`](operator-scripts.md#host-limits).

### Pools for model calls

These pool sizes accept `"auto"`, which means the dispatcher decides. `copilot-dev` uses it for all five.
A number keeps a fixed pool of that size.

| Setting | With `"auto"` |
|---|---|
| `job_inference_security_review` `settings.teams.review_teams` | Each lane starts a package whenever a call can be made, no claim is waiting for its judges and memory is free for the package. The team lock files are not used. |
| `job_independent_review_club` `settings.teams` | The club starts with as many teams as there may be calls (at most one per area) and adds one whenever capacity is free and an area is waiting. |
| `job_independent_review_club` `settings.concurrency.max_concurrent_inflight_calls` | The club has no call limit of its own. |
| `job_source_only_judgment` `settings.parallel_findings` | Findings judged at once. |
| `job_lean_finding_verification` `settings.formulation_workers` | Obligation writers running at once. `settings.workers` still limits the Lean containers. |

PoC writers, remediation planning, the remediation reviewers and both passes of `job_owasp_control_assessment`
always follow the dispatcher. Their
`workers` settings limit only local work: compile checks, patch application and sandbox runs.

`max_candidates` of PoC generation, Lean finding verification and both remediation jobs is `"all"`. A number
limits how many findings are worked on; the rest are recorded as omitted.

## Remaining material boundaries

* CodeQL step/task workers remain fixed at one; use `settings.concurrency`. Structural
  worker fields elsewhere are not substitutes for actual job-local pool controls.
* `target_acquisition.max_path_bytes` bounds safe path parsing;
  `target_acquisition.max_submodule_depth` selects source traversal scope.
* `binary_decompilation.min_string_length` changes interpretation, not execution cost.
* Global and job-local `build_capture` argv/env/path/event/raw-trace limits participate
  in required kernel evidence, redaction and secret-handling custody; they are not
  ordinary resource ceilings. Capture mode/backend/env collection/retention likewise
  remain material or authority settings.
* Archive expansion/ratio/member/depth admission remains a decompression safety boundary.
  CBMC and ESBMC input and unwind limits, SVF field abstraction, graph path/guard traversal, CodeQL seed/query
  selection, required PoC forms and sandbox grants, scoring thresholds, freshness rules,
  participant composition and stable package partition identities retain their specific
  material meanings, as detailed on the job pages.
* `containers/runtime-policy.toml` and tool manifests are measured tooling/release inputs,
  not resolved central-TOML fields; changing them still changes that release identity.
  This pass does not bypass source/signing verification to disguise those changes.
* Optional image-builder endpoint/tenant/release/cleanup controls and workspace retention
  are authority/lifecycle settings, not permission for an operational revision to delete
  evidence or provision services.

## Execution and verification

Admit the changed configuration through the existing repair mechanism, then explicitly
request the affected whole producer/downstream reruns when new coverage is wanted.
An accepted job retained under tuning keeps its original typed configuration and gaps.
No individual failed cells are imported into a new job attempt. The model readiness
check remains always-executed; feed maintenance and pre-review binary publication remain
separate explicitly requested operations.

Focused unit regressions cover operational compatibility, layer provenance, and
attempt-local whole-job re-execution; live reviews and targeted restarts remain manual
operator validation.
