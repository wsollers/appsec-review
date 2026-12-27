---
title: "Job-local operational tuning"
kind: "operations"
subsystem: "runtime interchange"
status: "current"
jobs: ["job_artifact_indexing", "job_artifact_security_analysis", "job_binary_evidence_indexing", "job_build_environment_analysis", "job_build_iteration", "job_cbmc_analysis", "job_change_context_analysis", "job_ci_configuration_analysis", "job_clang_static_analysis", "job_code_graph_index", "job_codeql_analysis", "job_cpg_analysis", "job_cpp_compiled_analysis", "job_cpp_symbol_index", "job_debug_symbol_indexing", "job_dependency_intelligence", "job_document_issue_analysis", "job_dossier_publication", "job_esbmc_analysis", "job_evidence_collection", "job_final_publication_gate", "job_final_report_publication", "job_image_pin_verification", "job_inference_security_review", "job_language_build", "job_model_connectivity", "job_openvex_export", "job_owasp_control_assessment", "job_poc_generation", "job_post_build_security_assessment", "job_profile_data", "job_project_build", "job_remediation_planning", "job_remediation_validation", "job_review_data_indexing", "job_review_intake", "job_review_package_assembly", "job_review_prioritization", "job_sanitizer_build", "job_security_tagging", "job_source_history_analysis", "job_svf_alias_analysis", "job_target_acquisition", "job_target_analysis_plan", "job_target_catalog", "job_test_coverage", "job_third_party_data_sync", "job_threat_model_generation", "job_tree_sitter_ast"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# All-job operational tuning

Forty-eight jobs below have exact declared local or inherited controls; two expose no
independent mutable job setting. This is not
blanket compatibility for every field in those jobs.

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

| Configured job | Declared local/inherited fields | Canonical tuning/recovery documentation |
| --- | ---: | --- |
| `job_artifact_indexing` | 4 | [artifact-indexing](artifact-indexing.md#tuning-and-whole-job-recovery-job_artifact_indexing) |
| `job_artifact_security_analysis` | 5 | [artifact-security-analysis](artifact-security-analysis.md#tuning-and-whole-job-recovery-job_artifact_security_analysis) |
| `job_binary_evidence_indexing` | 20 | [binary-decompilation](binary-decompilation.md#tuning-and-whole-job-recovery-job_binary_evidence_indexing) |
| `job_build_environment_analysis` | 5 | [build-environment-analysis](build-environment-analysis.md#tuning-and-whole-job-recovery-job_build_environment_analysis) |
| `job_build_iteration` | 0 | [language-build](language-build.md#tuning-and-whole-job-recovery-job_build_iteration) |
| `job_cbmc_analysis` | 16 | [job_cbmc_analysis](job_cbmc_analysis.md#tuning-and-whole-job-recovery-job_cbmc_analysis) |
| `job_change_context_analysis` | 7 | [change-context-analysis](change-context-analysis.md#tuning-and-whole-job-recovery-job_change_context_analysis) |
| `job_ci_configuration_analysis` | 3 | [ci-configuration-analysis](ci-configuration-analysis.md#tuning-and-whole-job-recovery-job_ci_configuration_analysis) |
| `job_clang_static_analysis` | 5 | [clang-static-analysis](clang-static-analysis.md#tuning-and-whole-job-recovery-job_clang_static_analysis) |
| `job_code_graph_index` | 4 | [code-graph-index](code-graph-index.md#tuning-and-whole-job-recovery-job_code_graph_index) |
| `job_codeql_analysis` | 17 | [codeql-analysis](codeql-analysis.md#tuning-and-whole-job-recovery-job_codeql_analysis) |
| `job_cpg_analysis` | 4 | [cpp-index-jobs](cpp-index-jobs.md#tuning-and-whole-job-recovery-job_cpg_analysis) |
| `job_cpp_compiled_analysis` | 4 | [cpp-compiled-analysis](cpp-compiled-analysis.md#tuning-and-whole-job-recovery-job_cpp_compiled_analysis) |
| `job_cpp_symbol_index` | 5 | [cpp-index-jobs](cpp-index-jobs.md#tuning-and-whole-job-recovery-job_cpp_symbol_index) |
| `job_debug_symbol_indexing` | 6 | [debug-symbol-indexing](../architecture/debug-symbol-indexing.md#tuning-and-whole-job-recovery-job_debug_symbol_indexing) |
| `job_dependency_intelligence` | 44 | [dependency-intelligence](dependency-intelligence.md#tuning-and-whole-job-recovery-job_dependency_intelligence) |
| `job_document_issue_analysis` | 7 | [document-issue-analysis](document-issue-analysis.md#tuning-and-whole-job-recovery-job_document_issue_analysis) |
| `job_dossier_publication` | 9 | [dossier-publication](dossier-publication.md#tuning-and-whole-job-recovery-job_dossier_publication) |
| `job_esbmc_analysis` | 18 | [job_esbmc_analysis](job_esbmc_analysis.md#tuning-and-whole-job-recovery-job_esbmc_analysis) |
| `job_evidence_collection` | 4 | [static-analysis](static-analysis.md#tuning-and-whole-job-recovery-job_evidence_collection) |
| `job_final_publication_gate` | 1 | [final-report](final-report.md#tuning-and-whole-job-recovery-job_final_publication_gate) |
| `job_final_report_publication` | 7 | [final-report](final-report.md#tuning-and-whole-job-recovery-job_final_report_publication) |
| `job_image_pin_verification` | 0 | [image-pin-verification](image-pin-verification.md#tuning-and-whole-job-recovery-job_image_pin_verification) |
| `job_inference_security_review` | 99 | [inference-security-review](../architecture/inference-security-review.md#tuning-and-whole-job-recovery-job_inference_security_review) |
| `job_language_build` | 12 | [language-build](language-build.md#tuning-and-whole-job-recovery-job_language_build) |
| `job_model_connectivity` | 1 | [jobs-and-runtime](../architecture/jobs-and-runtime.md#tuning-and-whole-job-recovery-job_model_connectivity) |
| `job_openvex_export` | 7 | [openvex-export](../architecture/openvex-export.md#tuning-and-whole-job-recovery-job_openvex_export) |
| `job_owasp_control_assessment` | 31 | [owasp-control-assessment](owasp-control-assessment.md#tuning-and-whole-job-recovery-job_owasp_control_assessment) |
| `job_poc_generation` | 41 | [poc-generation](poc-generation.md#tuning-and-whole-job-recovery-job_poc_generation) |
| `job_post_build_security_assessment` | 16 | [post-build-security-assessment](post-build-security-assessment.md#tuning-and-whole-job-recovery-job_post_build_security_assessment) |
| `job_profile_data` | 5 | [profile-data](profile-data.md#tuning-and-whole-job-recovery-job_profile_data) |
| `job_project_build` | 14 | [project-build](project-build.md#tuning-and-whole-job-recovery-job_project_build) |
| `job_remediation_planning` | 22 | [remediation](remediation.md#tuning-and-whole-job-recovery-job_remediation_planning) |
| `job_remediation_validation` | 26 | [remediation](remediation.md#tuning-and-whole-job-recovery-job_remediation_validation) |
| `job_review_data_indexing` | 8 | [review-data-indexing](review-data-indexing.md#tuning-and-whole-job-recovery-job_review_data_indexing) |
| `job_review_intake` | 15 | [jobs-and-runtime](../architecture/jobs-and-runtime.md#tuning-and-whole-job-recovery-job_review_intake) |
| `job_review_package_assembly` | 8 | [review-package-contract](../architecture/review-package-contract.md#tuning-and-whole-job-recovery-job_review_package_assembly) |
| `job_review_prioritization` | 14 | [review-prioritization](review-prioritization.md#tuning-and-whole-job-recovery-job_review_prioritization) |
| `job_sanitizer_build` | 5 | [sanitizer-build](sanitizer-build.md#tuning-and-whole-job-recovery-job_sanitizer_build) |
| `job_security_tagging` | 10 | [security-tagging](security-tagging.md#tuning-and-whole-job-recovery-job_security_tagging) |
| `job_source_history_analysis` | 25 | [source-history-analysis](source-history-analysis.md#tuning-and-whole-job-recovery-job_source_history_analysis) |
| `job_svf_alias_analysis` | 16 | [svf-alias-analysis](svf-alias-analysis.md#tuning-and-whole-job-recovery-job_svf_alias_analysis) |
| `job_target_acquisition` | 9 | [target-acquisition](target-acquisition.md#tuning-and-whole-job-recovery-job_target_acquisition) |
| `job_target_analysis_plan` | 24 | [target-analysis-planning](target-analysis-planning.md#tuning-and-whole-job-recovery-job_target_analysis_plan) |
| `job_target_catalog` | 8 | [target-analysis-planning](target-analysis-planning.md#tuning-and-whole-job-recovery-job_target_catalog) |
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

The defaults are well above what two finished reviews needed (a small target on Haiku and DDNet on Opus):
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

1. **Severity.** An issue whose range reaches a listed severity goes on (`low` to `high` with the default). So
   does an issue without a valid score. It is never treated as low. A SAST claim that only a model rated lower
   also goes on if its weakness type is usually critical. All others stay in the report as "not vetted".
2. **Reachability.** An issue that untrusted input can reach goes on. So does one for which this can't be decided.
   All others stay in the report as "not reachable" (the code shows no way in) or "no input path found
   (model-judged)" (a model ruled out every way in).

`[vetting] reachable_only = false` switches the second step off: then severity alone decides. A run whose frozen
configuration doesn't have the setting is read as `false`. While either step filters anything,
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
| `pre_vetting.model_profile` | `first_check` | which entry of `settings.models` scores the candidate issues |
| `pre_vetting.batch_size` | 20 | how many issues of one package go into one question; more are split, none is dropped |
| `models.first_check.*` | Haiku; `gemini-4-hydrogen` in `copilot-dev` | provider, model, reasoning and limits, shared with the first check of the leads |
| `first_check.outage_fallback_model` | empty; `claude-haiku-5.5` in `copilot-dev` | the model that takes over when the first one can't be reached; it also gives the second opinion |
| `first_check.admit_true_but_harmless` | `false` | only matters when all five levels are vetted, see [the first check](lead-severity-triage.md#configuration-and-recovery) |

A continued run accepts changes to all of them. How the score works, and when it isn't used, is described in
[Score before vetting](../architecture/inference-security-review.md#score-before-vetting).

A known library vulnerability needs no model call: `src/appsec_review/review/library_scores.py` takes the
score from its published CVSS base score. The first check of the leads uses it, see
[First check of every lead](lead-severity-triage.md#first-check-of-every-lead).

- From 9.0 it is `critical`, from 7.0 `high`, from 4.0 `medium`, below that `low`, and 0 is `info`. If sources
  disagree, the score is a range. If an advisory names several CVEs, the worst counts.
- A vulnerability in the KEV list (known to be exploited) is at least `high`.
- It has no valid score, and so is vetted, without a usable CVSS score, when the advisory was withdrawn, or
  when the record leaves out CVEs that could be worse.
- The score doesn't say whether this copy of the library has the flaw or whether an attacker can reach it.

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
can't be measured, nothing grows. Processes of one container see each other's new starts through files
in `/tmp/appsec-review-capacity-<uid>/`, without a lock.

Every change is a `CAPACITY_CHANGED` entry in the pipeline log with its reason and the measured values.

| Setting | Default | Change it when |
|---|---|---|
| `capacity.start_model_calls` | 12 | The provider is known to refuse earlier, or a large account should start higher. |
| `capacity.host_memory_floor_mb` | 4096 (at least 3584) | Other programs on the machine need more memory. It must stay above the limit of an outside memory guard. |
| `capacity.memory_reserve_mb` | 1024 | Calls or workers grow a lot after they start. |

All three are execution settings, so they can change on a continued run.

These pool sizes accept `"auto"`, which means the dispatcher decides. `copilot-dev` uses it for all five.
A number keeps a fixed pool of that size.

| Setting | With `"auto"` |
|---|---|
| `job_inference_security_review` `settings.teams.review_teams` | Each lane starts a package whenever a call can be made and no claim is waiting for its judges. The team lock files are not used. |
| `job_independent_review_club` `settings.teams` | The club starts with as many teams as there may be calls (at most one per area) and adds one whenever capacity is free and an area is waiting. |
| `job_independent_review_club` `settings.concurrency.max_concurrent_inflight_calls` | The club has no call limit of its own. |
| `job_source_only_judgment` `settings.parallel_findings` | Findings judged at once. |
| `job_lean_finding_verification` `settings.formulation_workers` | Obligation writers running at once. `settings.workers` still limits the Lean containers. |

PoC writers, remediation planning and the remediation reviewers always follow the dispatcher. Their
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
