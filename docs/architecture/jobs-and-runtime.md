---
title: "Jobs and runtime"
kind: "architecture"
subsystem: "runtime interchange"
status: "current"
jobs: ["job_artifact_indexing", "job_artifact_security_analysis", "job_binary_evidence_indexing", "job_build_environment_analysis", "job_build_iteration", "job_cbmc_analysis", "job_change_context_analysis", "job_ci_configuration_analysis", "job_clang_static_analysis", "job_code_graph_index", "job_codeql_analysis", "job_cpg_analysis", "job_cpp_compiled_analysis", "job_cpp_symbol_index", "job_debug_symbol_indexing", "job_dependency_intelligence", "job_detailed_finding_report", "job_document_issue_analysis", "job_dossier_publication", "job_esbmc_analysis", "job_evidence_collection", "job_final_publication_gate", "job_final_report_publication", "job_image_pin_verification", "job_inference_security_review", "job_language_build", "job_memory_introspection", "job_model_connectivity", "job_openvex_export", "job_owasp_control_assessment", "job_poc_generation", "job_post_build_security_assessment", "job_profile_data", "job_project_build", "job_remediation_planning", "job_remediation_validation", "job_review_data_indexing", "job_review_intake", "job_review_package_assembly", "job_review_prioritization", "job_sanitizer_build", "job_security_tagging", "job_source_history_analysis", "job_source_only_judgment", "job_svf_alias_analysis", "job_target_acquisition", "job_target_analysis_plan", "job_target_catalog", "job_test_coverage", "job_third_party_data_sync", "job_threat_model_generation", "job_tree_sitter_ast"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Jobs and runtime

## Wave 1 resumability

An ordered application graph sits above [`JobRunner`](../../src/appsec_review/runtime/runner.py)
and writes into the canonical immutable directory layout (`appsec-review/immutable-directory/1`,
`T-5275`):

```text
runs/<run_id>/
  run.json                          # appsec-review/run-metadata/1: target git SHA, resolved config, image digests
  data/configuration/               # Immutable resolved config snapshot for the run
  data/guidance/<bundle-sha256>/    # Hash-pinned runtime worker guidance bundles
  data/logs/                        # pipeline.jsonl, cyber-filter-rejections/, response-remediation/, telemetry
  jobs/<job_id>/<instance>/
    attempt_<NNNN>/
      <task>/<step>/                # Internal step execution scratch/logs/forensics
      out/<artifact_name>/          # Published files, shards, SQLite DBs, or directory clumps
      status.json                   # <16 KB summary (appsec-review/instance-status/1): terminal_status, timings, counts, gaps_file
      gaps.jsonl                    # Streaming appsec-review/producer-gap/1 records (O(1) memory, unbounded count)
    current -> attempt_<NNNN>       # Atomic symlink flipped ONLY when the instance completes cleanly
```

Singleton jobs publish under `<instance> = "default"`; multi-project, multi-language, and
multi-scope jobs publish per-scope `<instance>` directories. On clean completion, `JobRunner`
flushes `gaps.jsonl`, `fsync`s files and directories, seals `out/` read-only (`chmod a-w`), writes
`<16 KB` `status.json` (`appsec-review/instance-status/1`), and atomically flips
`current -> attempt_<NNNN>` (`os.symlink` + `os.replace`). Failed retries write `status.json`
(`terminal_status: "FAILED"`) inside the failed `attempt_<NNNN>/` directory, leave any prior clean
`attempt_0001` untouched, and never corrupt `current`. Downstream consumers read exclusively
through `jobs/<job_id>/*/current/out/<artifact_name>/` via [`JobContext`](../../src/appsec_review/runtime/job.py)
helpers; there are no `handoff.json` or `latest.json` files, no `data/shared/<job_id>/` pointers,
and no recursive SHA-256 `tree_manifest` directory walks. See
[job interchange](job-interchange.md) and [job input contracts](job-input-contracts.md).

[`ResumePlanner`](../../src/appsec_review/runtime/resume.py) walks jobs in topological order. A
completed instance is reused (`REUSE`) only when `current -> attempt_<NNNN>` resolves cleanly
inside the instance directory, `status.json` (`appsec-review/instance-status/1`) carries a
reusable terminal status (`SUCCEEDED`, `COMPLETED_WITH_GAPS`, or `NOT_APPLICABLE`) with
`retry_required == False` and matching `source_fingerprint`, and `claim.json`
(`appsec-review/attempt-claim/2`) matches the current `job_config_sha256`, `input_identity`, and
upstream `current` attempt targets (`upstream_attempts`). When a job must run (`RUN`), downstream
consumers in its `Artifact` dependency closure (`{a.job for a in job.consumes}`) are invalidated
and scheduled (`INVALIDATE`), while unrelated scheduling-only branches remain reusable.
[`prepare_topological_restart`](../../src/appsec_review/runtime/repair.py) unlinks `current`
symlinks across `from_job_id` and its downstream closure (`appsec-review/immutable-directory/1`,
`appsec-review/immutable-worker/1`) while preserving historical `attempt_*` directories.

First-class Python `Artifact` declarations (`PRODUCES` / `CONSUMES` in
[`jobs/artifacts.py`](../../src/appsec_review/jobs/artifacts.py), serialized via
`appsec-review/job-contract/2`) are the sole authority for producer/consumer membership, validated
at import/build time by [`runtime/registry.py`](../../src/appsec_review/runtime/registry.py).
The graph holds a kernel-backed per-run claim lock across planning and execution so two resume
processes cannot claim the same run concurrently. Each `(job_id, instance)` is an atomic recovery
boundary: failed or invalidated instances re-execute inside a fresh `attempt_<NNNN>/` directory
without salvaging partial unit checkpoints (`runtime/checkpoints.py` and `runtime/failure_replay.py`
are deleted). Per-job `development.input_overrides` is accepted only from an explicitly selected
development profile (refused in base `appsec-review.toml`, overlays, and every other profile) and is
part of the job configuration hash. Its replacement files are not used by a review at present; see
[job input contracts](job-input-contracts.md#jobcontext-consumer-helpers).

**Restarting work in the same run.** The planner decides `RUN` or `REUSE` per job instance. It
reuses an attempt when its status is reusable and its target fingerprint (for jobs that read the
checkout), job configuration hash, input identity and upstream attempts still match; a job whose
parent will run also runs. A targeted restart unlinks `current` for the named job and everything
downstream of it, and also for any other job whose recorded status cannot be reused.
`scripts/review-restart.sh` stops a run, repairs from a named job and starts it again; see the
[recovery runbook](../operations/recovery-repair.md).

**Recorded model answers.** A job that runs again can take answers that were already paid for. With
`scripts/stack-restart.sh --recording reuse`, [`inference/recording.py`](../../src/appsec_review/inference/recording.py)
keeps each model answer under the run's `data/inference-recordings/<job>/`, and an identical request
from the same run, job and unit gets the earlier answer instead of a new call. An answer that failed
validation is replayed only as a step of its conversation and is validated again; refusals, timeouts
and provider failures always go back to the provider. Recording must be on before the attempt it
should protect starts, and the switch is off by default. See
[reusing paid answers](../operations/recovery-repair.md#reusing-paid-answers-after-a-restart).

**Shared time limits.** `[timeouts]` holds seven limits (`quick_model`, `detailed_model`, `lookup`,
`quick_tool`, `long_tool`, `network`, `stage_stall`). In the twelve late jobs listed as
`SHARED_TIMEOUT_JOBS` in [`config/timeouts.py`](../../src/appsec_review/config/timeouts.py), a
timeout setting can name one of them instead of a number, and the loader puts the seconds in. A long
stage has no total limit there: a stall clock ([`stall.py`](../../src/appsec_review/stall.py)) ends it
only when nothing has finished for `stage_stall` seconds, and the clock pauses while the provider
refuses calls. See [shared timeouts](../operations/job-tuning.md#shared-timeouts).

**How much runs at once.** [`runtime/capacity.py`](../../src/appsec_review/runtime/capacity.py)
decides in each process whether one more model call or lookup worker may start, from free memory in
the container and on the host, processor use, the provider's rate-limit answers and response times.
`[capacity]` sets the first number of model calls and the memory to keep free. A number of model
calls, review teams or finding workers set to `auto` is left to this decision. Pools for tools,
SQLite files and containers are sized for the host by
[`runtime/host_sizing.py`](../../src/appsec_review/runtime/host_sizing.py).
The events `CAPACITY_CHANGED` and `WORKERS_CHOSEN` record what was chosen. The numbers change only
speed: a pool size is not part of the job configuration hash. See
[how many calls and workers run at once](../operations/job-tuning.md#how-many-calls-and-workers-run-at-once).

The direct CLI (`GraphRunner`, `src/appsec_review/runtime/graph.py`, `max_workers = 4` parallel
ready-DAG dispatch under a single run lock) runs the same enabled jobs as Dagster's `wave1_review`,
in a topological DAG derived from `orchestration.topology.wave1_dependencies`
(`{a.job for a in job.consumes}` plus `schedule_after`); both Dagster and `GraphRunner` execute
independent ready branches concurrently, while inside each job
[`UnitExecutor`](../../src/appsec_review/runtime/units.py) dispatches ready intra-job units
concurrently up to configured step/job `workers` and
[`runtime/resources.py`](../../src/appsec_review/runtime/resources.py) stages host resource leases
(`[review_policy.resources]`: `cpu = 12`, `memory_mb = 16384`, `io_slots = 6`) lock-free via
`.tmp -> os.replace`. Disabled vertices are projected out transparently. Standalone `job_third_party_data_sync`
and internal `job_build_iteration` remain outside the unconditional review graph.
Both refuse to start when the registered and configured jobs differ. Both place decoupled parallel
PoC (`job_poc_generation`) and `4x` parallel remediation (`job_remediation_planning` ->
`job_remediation_validation`) followed by `4x` parallel dossier publication between inference review
(plus SAST-blind `job_independent_review_club` where enabled) and the single final gate, followed by
`4x` parallel report PDF publication, default-enabled `1x` `job_openvex_export`, and default-enabled
`job_detailed_finding_report`. When it is enabled, `job_results_repository_push` runs after all of
these. Both surfaces use the same `Artifact` registry and immutable
directory protocol. The operator-visible execution distinction is documented in
[`../operations/wave1-review.md`](../operations/wave1-review.md).

**Delivered completion source:** `b702eb7` registers the pre-gate graph, three new jobs, typed
settings/profiles and dataset/input-matrix wiring. PoC/planning/validation/dossiers default enabled
for new configurations; old frozen runs are unchanged. Validation without planning is rejected.
The [completion design](evidence-completion-and-remediation.md) preserves compile-only policy.
Checkpoint `18eae9f` aligns the shared review reader with writer `/3` and verifies nested chain
and package bindings. Integration `dd9c9ad` supplies immutable protected PoC `/2`,
gate/report `/2`, authenticated disabled-manual-PoC admission and chain/base completeness isolation.
Gate certification rehashes nested optional artifacts and freezes capability/attachment accounting;
the report never discovers later producers. The
[seeded PDF sample](../operations/dossier-publication.md#verified-seeded-sample) is owner-verified;
the historical owner `039b24e4` all-lane result uses offline model/compiler/renderer boundary
doubles. Its bounded pass is not live reproduction or a full-repository/current-main acceptance;
see the [acceptance ledger](../reviews/evidence-completion-documentation-inventory.md#acceptance-ledger).
Registration and unit coverage alone establish neither. The
[dossier inventory change map](dossier-data-inventory.md#8-completion-change-map-and-unresolved-integration)
lists the central config/schema/version, target-independent dispatch, CLI/Dagster, resume and
dataset/input-matrix surfaces that must change together.
Combined source `6975aef2` retains main's topology-derived CLI `_graph_order` rather than restoring
a separate hardcoded job list. Both required hunt/lead package-manifest hashes are checked by the
shared `/3` reader, and PoC briefs resolve entry/path entity identities rather than display labels.
Standalone OpenVEX is registered and enabled by default in both configuration and typed settings,
with truthful tool author, conservative action and an exact accepted-snapshot namespace requiring
no operator setup. Explicit disable opts out; old frozen disabled runs remain disabled and refuse
manual redispatch. Optional author/action/IRI overrides remain strict and pre-run only.
At that historical combined source, this brought the
inventory to 44 jobs; it is not the current registry count. Its bounded review `/3` verifier and the report share accepted gate `/2`
snapshot authority without optional producer-head discovery. It never becomes a report input
or completion barrier; generation adds no model, external publication, signature or new topology;
see the [export contract](openvex-export.md) and [verification record](../reviews/openvex-export-implementation.md).
In both graphs, enabled prioritization and code-graph indexing feed security tagging,
then OWASP consumes accepted tag-cloud/classification context before review data indexing and
package/hunt/red-blue assembly. Tags are routing, not control proof. The OWASP job is enabled by
default in assessment mode across shipped profiles; it selects the same chain in direct
`start`/`resume`/`plan-resume` and Dagster. Direct `--force-from` accepts tagging/OWASP only when
enabled, and `jobs.job_owasp_control_assessment.settings.enabled = false` explicitly opts out.
Standalone metadata sync remains outside the review graph. The
[workbench design](owasp-control-workbench.md) describes the four supported
Python static procedures, separate blinded reviewer, provisional result boundary and named
unresolved coverage.

A boolean at `[jobs.<job_id>.settings].enabled` is the generic job dispatch gate. Missing means
enabled. `false` removes the job from automatic direct/Dagster graph dispatch and makes its
scheduling vertex transparent. That dispatch does no new work for it; registered ownership and
historical attempt files remain accounted for by inventory. Explicitly supported manual routes,
such as disabled PoC admission, have separate rules. Nested feature
flags such as `settings.model.enabled` or `settings.github.enabled` control only that feature and do
not suppress the containing job. An enabled job is dispatched normally and must satisfy its full
input, output, tool, and acceptance contracts.

## Registered jobs

`runtime/registry.py` registers **70** jobs, matching the 70 `[jobs.<job_id>]` tables in
`appsec-review.toml` and `ARTIFACTS_BY_JOB` in
[`src/appsec_review/jobs/artifacts.py`](../../src/appsec_review/jobs/artifacts.py); each Dagster
job is named from that table's `name`. Sixty-eight are `REVIEW_GRAPH` jobs, while
`job_build_iteration` (`INTERNAL_TRANSACTION`) and `job_third_party_data_sync`
(`MAINTENANCE`) execute outside the unconditional review graph. The checked-in recipe turns 18
review-graph jobs off: `job_cbmc_analysis`, `job_esbmc_analysis`, `job_cpg_analysis`, `job_svf_alias_analysis`,
`job_library_reachability`, `job_linked_binary_index`, `job_results_repository_push`, `job_memory_introspection`
and the ten jobs that decide findings with Lean models.

| Job | Purpose | Operations |
| --- | --- | --- |
| `job_third_party_data_sync` | NVD (with `index/nvd.sqlite`), OSV, Grype, MITRE, CISA KEV, FIRST EPSS and cve-bin-tool feed snapshots (scheduled, outside reviews) | [third-party-data-sync](../operations/third-party-data-sync.md) |
| `job_model_connectivity` | Mandatory fresh provider/model connectivity gate | [below](#inference-entry-point-and-model-preflight) |
| `job_image_pin_verification` | Mandatory check that every enabled catalog image and configured image-ID pin resolves locally to exactly its pinned image; any mismatch fails the run. Builds nothing | [image-pin-verification](../operations/image-pin-verification.md) |
| `job_target_acquisition` | Acquires (or re-verifies) every component of the review system named by `start --system`, in parallel, into `targets/<system>/` before intake; a failed component is a named gap; a no-op without a requested system | [target-acquisition](../operations/target-acquisition.md) |
| `job_review_intake` | Configuration and target intake; copies a target-acquisition manifest to `target-acquisition.json` and resolves configured binary decompilation publications to `binary-evidence.json` | [below](#inference-entry-point-and-model-preflight) |
| `job_target_catalog` | Streaming AAA-scale target catalog and `SOURCE_FILES` index (`FIRST_PARTY`, `THIRD_PARTY`, `GENERATED`, `TEST` disposition partitioning, no `max_files`/`max_units` cap) | [target-analysis-planning](../operations/target-analysis-planning.md) |
| `job_build_environment_analysis` | Default-enabled bounded static developer-environment declarations and authoritative availability; no execution | [build-environment-analysis](../operations/build-environment-analysis.md) |
| `job_source_history_analysis` | Git/GitHub history instability signals | [source-history-analysis](../operations/source-history-analysis.md) |
| `job_ci_configuration_analysis` | CI/CD configuration analysis | [ci-configuration-analysis](../operations/ci-configuration-analysis.md) |
| `job_target_analysis_plan` | Scanner selection and build recipes | [target-analysis-planning](../operations/target-analysis-planning.md) |
| `job_tree_sitter_ast` | Concrete syntax trees, AST shards and bounded syntax-derived CFGs with explicit lowering gaps | [tree-sitter-ast](../operations/tree-sitter-ast.md) |
| `job_change_context_analysis` | Change-context signals | [change-context-analysis](../operations/change-context-analysis.md) |
| `job_project_build` | Project images, probes, image repair, and zero-copy `PROBE_WORKSPACES` (`kind="dir"`) | [project-build](../operations/project-build.md) |
| `job_language_build` | Generic language and WebAssembly builds publishing zero-copy `BUILD_WORKSPACES` (`kind="dir"`) | [language-build](../operations/language-build.md), [wasm-build](../operations/wasm-build.md) |
| `job_build_iteration` | One immutable, admitted build request/node transaction; not a second whole-target build | [language-build](../operations/language-build.md#detached-recipe-selection) |
| `job_artifact_indexing` | Streaming produced-artifact index (no `max_artifacts` or `artifact_count_limit` cap) | [artifact-indexing](../operations/artifact-indexing.md) |
| `job_debug_symbol_indexing` | Run-selected Clang/DWARF or MSVC/PDB evidence, bounded normalized symbol queries and explicit coverage | [debug-symbol-indexing](debug-symbol-indexing.md) |
| `job_test_coverage` | Hash-verified import of retained LCOV, Cobertura, JaCoCo and LLVM coverage | [test-coverage-ingestion](../operations/test-coverage-ingestion.md) |
| `job_profile_data` | Hash-verified import of retained folded-stack, perf-script, Callgrind and LLVM sample profiles | [profile-data](../operations/profile-data.md) |
| `job_artifact_security_analysis` | Produced-artifact security analysis | [artifact-security-analysis](../operations/artifact-security-analysis.md) |
| `job_cpp_compiled_analysis` | C/C++ compiled analysis publishing zero-copy `CPP_CASE_MATERIAL` (`kind="dir"`) | [cpp-compiled-analysis](../operations/cpp-compiled-analysis.md) |
| `job_clang_static_analysis` | Clang-Tidy and Clang Static Analyzer over accepted compile scopes | [clang-static-analysis](../operations/clang-static-analysis.md) |
| `job_cbmc_analysis` | Bounded function-entry analysis of exact accepted C/C++ scanner seeds, off in the checked-in recipe; conditional judgments, not security verdicts | [CBMC bounded analysis](../operations/job_cbmc_analysis.md) |
| `job_esbmc_analysis` | Opt-in bounded function-entry analysis of exact accepted C and modern C++ scanner seeds; conditional judgments, not security verdicts; a host without the image records a gap | [ESBMC bounded analysis](../operations/job_esbmc_analysis.md) |
| `job_svf_alias_analysis` | Opt-in SVF points-to cross-check producer over linked `-O0` bitcode | [svf-alias-analysis](../operations/svf-alias-analysis.md) |
| `job_memory_introspection` | Opt-in map of C/C++ memory operations, wrappers and project allocators from IR, source text and object files | [memory introspection](../operations/job_memory_introspection.md) |
| `job_sanitizer_build` | ASan/UBSan rebuild of accepted native units in a separate zero-copy `SANITIZER_BUILD_WORKSPACES` (`kind="dir"`) clump; proves instrumentation from the ELF, never executes them | [sanitizer-build](../operations/sanitizer-build.md) |
| `job_cpp_symbol_index` | clangd symbol index | [cpp-index-jobs](../operations/cpp-index-jobs.md) |
| `job_cpg_analysis` | Joern code property graph (deprecated; shipped `settings.enabled = false`) | [cpp-index-jobs](../operations/cpp-index-jobs.md) |
| `job_binary_evidence_indexing` | Bounded `binary` retrieval shards over the Ghidra publications that review intake froze; not applicable when no binary is configured | [binary-decompilation](../operations/binary-decompilation.md) |
| `job_post_build_security_assessment` | Build-hardening assessment | [post-build-security-assessment](../operations/post-build-security-assessment.md) |
| `job_evidence_collection` | Deterministic static evidence | [static-analysis](../operations/static-analysis.md) |
| `job_dependency_intelligence` | Streaming declared, SBOM, linker and loader dependency identity with OpenSSF Scorecard context (no `max_packages` cap) | [dependency-intelligence](../operations/dependency-intelligence.md) |
| `job_codeql_analysis` | Cross-language CodeQL publishing zero-copy `CODEQL_DATABASE` (`kind="dir"`, `appsec-review/codeql-database-dir/1`) with read-only `database_source` mounts and writable container-local cache overlays | [codeql-analysis](../operations/codeql-analysis.md) |
| `job_code_graph_index` | Normalized, cross-checked `graph` facts plus the provenance-qualified `analysis/alternate-cpg` and interprocedural paths | [code-graph-index](../operations/code-graph-index.md) |
| `job_owasp_control_assessment` | OWASP control assessment | [owasp-control-assessment](../operations/owasp-control-assessment.md) |
| `job_review_prioritization` | Function-level review prioritization | [review-prioritization](../operations/review-prioritization.md) |
| `job_security_tagging` | Basis-qualified security tags | [security-tagging](../operations/security-tagging.md) |
| `job_threat_model_generation` | Default-enabled deterministic generated DFD and candidate threat model from accepted evidence; artifact-only routing context | [threat-model-generation](../operations/threat-model-generation.md) |
| `job_threat_model_report` | Standalone visual report over generated threat-model artifacts | [job_threat_model_report](../operations/job_threat_model_report.md) |
| `job_library_reachability` | Opt-in analysis of known CVEs in bundled native libraries: version, linkage per binary, callers of the vulnerable function | [job_library_reachability](../operations/job_library_reachability.md) |
| `job_linked_binary_index` | Opt-in reading of the binaries that a Windows build script linked, for calls through pointers | [job_linked_binary_index](../operations/job_linked_binary_index.md) |
| `job_input_route_index` | Where outside input enters each C++ program and how it gets to each function, for the reviewers to look up | [job_input_route_index](../operations/job_input_route_index.md) |
| `job_program_reachability` | Program store of each C++ CodeQL database, for the reachability check before vetting | [job_program_reachability](../operations/job_program_reachability.md) |
| `job_review_data_indexing` | `Artifact` inventory (`appsec-review/dataset-inventory/1`) and publication audit (`appsec-review/dataset-audit/1`) | [review-data-indexing](../operations/review-data-indexing.md) |
| `job_review_package_assembly` | Deterministic pre-adjudication lead and hunt packages without `max_units` / package-drop caps | [review-package-contract](review-package-contract.md) |
| `job_document_issue_analysis` | Private document candidate ledger with verified source mappings | [document-issue-analysis](../operations/document-issue-analysis.md) |
| `job_independent_review_club` | SAST-blind multi-agent architectural and logic vulnerability discovery over `FIRST_PARTY` code | [job_independent_review_club](../operations/job_independent_review_club.md) |
| `job_inference_security_review` | Two-lane evidence-bound inference review over `FIRST_PARTY` packages (claim ledger, adjudication, scoring, decision audit) | [inference-security-review](inference-security-review.md) |
| `job_source_only_judgment` | One blind verdict per finding (real, not real, can't tell) from its text and the target source alone; recorded for the report and the metrics, read by no other agent and by no decision | [job_source_only_judgment](../operations/job_source_only_judgment.md) |
| `job_lean_formalization` | Finds Lean 4 projects in the target, builds them in a network-isolated container and records theorem coverage; not applicable when there are none | [job_lean_formalization](../operations/job_lean_formalization.md) |
| `job_lean_finding_verification` | Tries to state each selected finding as a Lean 4 proof obligation, checks the proof in a container and records the outcome and any counterexample as evidence | [job_lean_finding_verification](../operations/job_lean_finding_verification.md) |
| `job_lean_claim_intake` | Opt-in collection of findings into one claim set; decides nothing | [job_lean_claim_intake](../operations/job_lean_claim_intake.md) |
| `job_lean_model_generation` | Opt-in Lean models of the compiled C and C++ functions that a component contract names | [job_lean_model_generation](../operations/job_lean_model_generation.md) |
| `job_lean_proposition_freeze` | Opt-in Lean statement for each claim, fixed before any proof search | [job_lean_proposition_freeze](../operations/job_lean_proposition_freeze.md) |
| `job_lean_statement_check` | Opt-in independent check that each statement says what its finding claims | [job_lean_statement_check](../operations/job_lean_statement_check.md) |
| `job_lean_correspondence` | Opt-in comparison of each Lean model with its native code | [job_lean_correspondence](../operations/job_lean_correspondence.md) |
| `job_lean_fact_proof` | Opt-in proofs of facts about objects that some claims need | [job_lean_fact_proof](../operations/job_lean_fact_proof.md) |
| `job_lean_determination` | Opt-in result for each claim: refuted, confirmed or undecided, with its reason and cost | [job_lean_determination](../operations/job_lean_determination.md) |
| `job_lean_round_record` | Opt-in record of a finished round, from which a later run continues | [job_lean_round_record](../operations/job_lean_round_record.md) |
| `job_lean_coverage_indexing` | Opt-in index of what Lean covers, for the user and the report jobs only | [job_lean_coverage_indexing](../operations/job_lean_coverage_indexing.md) |
| `job_lean_history` | Opt-in comparison of external assumptions and Lean declarations with an earlier submission; replays no proof | [job_lean_history](../operations/job_lean_history.md) |
| `job_final_publication_gate` | Deterministic, model-free gate: verifies completed review and engineering artifacts and classifies every finding package as publishable, verification backlog or withheld, with named limitations | [final-report](../operations/final-report.md) |
| `job_poc_generation` | Default enabled for new configurations; reads completed review directly, writes immutable protected compile-only test/control functions and `/2` outcome/provenance before the gate | [poc-generation](../operations/poc-generation.md) |
| `job_remediation_planning` | Inert exact patches for the confirmed and supported findings in the [filtered issue stream](filtered-issue-stream.md), separate regression specifications and accounted manual/insufficient/capped outcomes | [remediation](../operations/remediation.md) |
| `job_remediation_validation` | Exact scratch applicability, independent semantic assessment, selected static/native syntax checks and cleanup; never runtime verification | [remediation](../operations/remediation.md) |
| `job_dossier_publication` | Protected per-confirmed-finding and per-PoC-outcome JSON/LaTeX/PDF/receipts before the final gate; real PDF only when rendered | [dossier-publication](../operations/dossier-publication.md) |
| `job_final_report_publication` | Model-free report artifacts from the certified gate, including JSON/Markdown/HTML/PDF, compact visual `Candidate A`/`B`/`C` executive reports, and independently recorded PDF/SARIF export outcomes | [final-report](../operations/final-report.md) |
| `job_openvex_export` | Default-enabled conservative OpenVEX statement export from the same immutable certified gate snapshot; no report fan-in or external publication | [openvex-export](openvex-export.md) |
| `job_detailed_finding_report` | Default-enabled model-free per-defect visual report pairing each gate-publishable confirmed finding with deterministic `3a` (source taint flow), `3b` (call-fanout slice), and `3c` (function CFG) diagrams across JSON/Markdown/HTML/LaTeX/PDF | [job_detailed_finding_report](../operations/job_detailed_finding_report.md) |
| `job_results_repository_push` | Off by default; pushes the selected reports of a finished run to a configured results repository, after every other report job | [job_results_repository_push](../operations/job_results_repository_push.md) |

Each orchestrated graph launch also publishes an immutable run-level orchestration receipt. This
keeps the current Dagster run linked to the application run even when every job is reused and the
completed job attempt receipts remain linked to their original launch.

A job may also declare a cheap, deterministic `input_identity` probe for inputs the target
fingerprint deliberately excludes. The runner records the probe value in `claim.json`
(`appsec-review/attempt-claim/2`), and
the resume planner re-probes it against the graph target; a mismatch reruns the job and invalidates
its downstream closure. `job_source_history_analysis` uses its history probe for selected
repository roots, resolved Git identity, object format, shallow boundary and configuration,
because `.git` is outside the ordinary source fingerprint.

## Global events

Every job and unit event is mirrored through one process-safe writer to
`runs/<run-id>/data/logs/pipeline.jsonl`, while attempt-local event logs remain available. Sequence
allocation and append occur under the same kernel lock; error, failure and stop records are fsynced as they
are written and every other record at interpreter exit. Records have bounded/redacted details, and a
torn final line is truncated under that lock before the next append, preserving a readable total
order after a writer crash. `PipelineLog.iterate()` and `PipelineLog.contains()` stream complete
sequence-valid lines so attempt startup and failure checks never load multi-gigabyte logs into
memory.

The runtime composes each job from one handler and explicit input/output validator lists. Specific
jobs do not subclass the runtime and cannot replace its attempt, status, logging, or publication
lifecycle.

```text
src/appsec_review/
  runtime/       composed Job, registry, runner and context
  config/        typed TOML loading
  observability/ structured execution events
  storage/       atomic writes, run allocation and locks
  jobs/
    job_third_party_data_sync/
      steps/
        nvd_sync/        fetch -> process -> publish
        osv_sync/        fetch -> index -> publish
        grype_db_sync/   fetch -> import -> publish
        mitre_sync/      fetch -> normalize -> publish
        kev_sync/        fetch -> normalize -> publish
        epss_sync/       fetch -> normalize -> publish
        cve_bin_tool_db_build/
```

Stable hierarchy is `job -> step -> task`. Every identifier is a descriptive lowercase snake-case
name. Add step or task modules only when the work actually has independently validated or
dispatchable units; do not make empty structural classes.

Configuration uses nested stable ids:

```toml
[jobs.job_third_party_data_sync]
name = "third_party_data_sync"

[jobs.job_third_party_data_sync.schedule]
enabled = true
cron = "0 0 * * *"
timezone = "UTC"

[jobs.job_third_party_data_sync.steps.nvd_sync.tasks.fetch]
workers = 1
```

Step/task overrides use
`[jobs.<job_name>.steps.<step_name>.tasks.<task_name>]`; for example, the NVD step declares
`fetch`, `process`, and `publish` tasks.

## Processing-mode configuration reference

Three independently typed controls are resolved by the central TOML loader:

```toml
[build_capture]
mode = "required" # required | auto | disabled

[jobs.job_language_build.settings]
compiler_artifact_collection_mode = "required" # required | auto | disabled

[jobs.job_language_build.settings.compiler_artifact_collection_overrides]
native = "required"
go = "required"
dotnet = "required"
rust = "required"

[jobs.job_codeql_analysis.settings]
enabled = true
execution_mode = "auto" # build | source | auto | disabled

[jobs.job_codeql_analysis.settings.languages.cpp]
enabled = true
mode = "build" # build | source | auto | disabled
```

`build_capture.mode` defaults to `required`. Only `job_project_build` and
`job_language_build` may override it through their existing `settings.build_capture` table; all
other job targets are rejected. `compiler_artifact_collection_mode` defaults to `required`, and
its override table accepts only the configured language-build families: `native`, `go`, `dotnet`,
`node`, `python`, `rust`, `php`, `java`, and `wasm`. An omitted family inherits the default.

CodeQL `execution_mode` defaults to `auto`; each of the fixed CodeQL language entries can override
it with `build`, `source`, `auto`, or `disabled`. The checked-in configuration preserves verified
behavior explicitly: C/C++, Go, Java/Kotlin, and C# use `build`, while JavaScript/TypeScript,
Python, Ruby, Rust, and Actions use `source`. The old per-language spellings normalize only at load time:
`manual` becomes `build` and `none` becomes `source`. The typed object and resolved configuration
never retain the legacy spelling. A legacy `enabled` Boolean that conflicts with `disabled` is
rejected rather than guessed.

Every run retains both the exact source TOML and canonical `resolved.json` under
`runs/<run-id>/data/configuration/`. The version 2 configuration manifest hashes both. Canonical
JSON and its SHA-256 include defaults, overrides, and normalized CodeQL values; accepted handoffs,
job configuration hashes, and resume planning use the resolved hash. Changing any processing mode
therefore invalidates reuse deterministically.

The generic deterministic evaluator makes these controls operational. Its immutable decision binds
resolved policy and configuration hash to the accepted project/language identity, bounded facts,
selected capability, descriptor source path/hash identities, reason code, and one of `SUCCEEDED`,
`SKIPPED_NA`, `SKIPPED_POLICY`, or `GAP`. Decisions are retained in project-build,
language-build, and CodeQL artifacts and handoffs. They are checkpoint inputs, participate in
resume invalidation, and feed completeness accounting; `GAP` is retriable and blocks clean claims,
while either skip remains explicit without becoming a gap or evidence of security.

### Per-input tool support

The same dispositions apply to each input a job hands to an external tool. The inputs every
tool consumer can process are declared once, typed, in `src/appsec_review/tool_inputs.py`
(`TOOL_INPUT_SUPPORT`): file suffixes, names, or path shapes for source/configuration scanners,
bounded-magic artifact formats for produced-artifact scanners (with media/asset formats from
`src/appsec_review/media_assets.py` excluded from the Syft and Grype package catalogers), and
translation-unit suffixes for
Clang-family compile databases. Target-analysis planning, evidence collection, CI configuration
analysis, artifact security analysis, and the C/C++ scope jobs partition their candidates through
that table **before launch**:

- an input outside a tool's declared support is never launched; it is recorded as `SKIPPED_NA`
  with reason code `INPUT_FORMAT_UNSUPPORTED` and a reason, in a separately counted
  `not_applicable_inputs` summary that is neither a gap nor a failure;
- a tool whose every planned input is unsupported publishes `NOT_APPLICABLE` with
  `coverage_disposition: SKIPPED_NA` and no gap;
- artifact security analysis also records a verified installed npm package as `SKIPPED_NA` before
  launch, with reason code `INSTALLER_RECORD_COVERED`, for Syft and Grype when the same unit scans
  that package's npm installer record once instead. The disposition names the covering record
  (`input_covered_by`, `input_evidence_ref`). If no such record is scanned, the package is
  launched as before (see
  [installed npm packages](../operations/artifact-security-analysis.md#installed-npm-packages-one-scan-per-installer-record));
- only where support cannot be decided exactly before launch is a tool's own documented
  "unsupported input" report accepted after the run (`TOOL_REPORTED_UNSUPPORTED_INPUT`): ShellCheck
  SC1071, Semgrep/OpenGrep skip reasons that mean no rule or language applies, and osv-scanner's
  exit-128 "No package sources found" for one produced artifact. Every other error stays a gap;
- a supported input on which the tool fails, times out, is OOM-killed, truncates, or whose image
  or database is unavailable remains a `GAP`/`FAILED` exactly as before;
- a cataloged source file that no declared source analyzer supports is never treated as clean:
  evidence collection publishes it as `unsupported_coverage` (kind `unsupported-language`) and a
  named `unsupported-language coverage` gap.

### Configured path exclusions

A review can deliberately leave target paths out of analysis (`src/appsec_review/config/exclusions.py`).

```toml
[exclusions]                                  # every job
patterns = [".gitignore"]

[jobs.job_source_history_analysis.exclusions] # this job only, after the global patterns
patterns = ["docs/"]
```

The patterns match the target-relative path:

- A pattern without `/` matches any path component. `.gitignore` or `*.md` match that file
  anywhere, and `fixtures` matches every folder of that name.
- A pattern ending in `/` is a folder. With no other `/`, it matches the folder anywhere;
  otherwise it is anchored at the target root (`docs/api/`). Everything beneath the folder is
  excluded.
- Any other pattern containing `/` is anchored at the target root and globbed against the whole
  path.

**Where they apply.** Intake and catalog apply the exclusions to their inventory. Every job that
reads the accepted catalog therefore inherits the global and catalog-level patterns. Source
history also applies its own job-level patterns to the catalog's file list.

**Job-level tables.** Only `job_review_intake`, `job_target_catalog` and
`job_source_history_analysis` accept a job-level table. Naming one on any other job fails at
load, so a pattern is never silently ignored.

**Recording.** Each excluded path is listed once under `configured_exclusions`, with the
pattern and scope that excluded it. This is a declared scope decision, not a coverage gap.

**What exclusions don't change.** They don't change what is built, and the target's source
fingerprint still covers every byte. Both tables are frozen into the run's resolved
configuration, so changing an exclusion changes the run's configuration identity.

**Asset classes.** The global table also names classes of non-code assets, excluded by file-name
suffix:

```toml
[[exclusions.asset_classes]]
name = "raster-image"
reason = "raster and icon images are not code"
suffixes = [".png", ".jpg"]
```

A suffix matches the end of the file name, case-insensitively; a compound suffix such as
`.sav.gz` is allowed, and `.png` does not match `sprite.pngx` or a folder. The shipped classes
are `art-source`, `raster-image`, `video`, `audio`, `font` and `game-save`. Each excluded file is
listed under `configured_exclusions` with its `asset_class`, and the inventory totals files and
bytes per class under `excluded_assets`; like a path exclusion it is a declared scope decision,
not a coverage gap, and an excluded binary is not an artifact candidate. Suffixes that can carry
code, build logic or packed content (archives, `.svg`, `.xpm`, `.xml`, `.json`, scripts, build
files, `.obj`) are refused at load. Whether an excluded file is referenced as a build input is
not checked here.

### Settings of one host

`data/local-exclusions.toml` on the review host is a small settings layer that is never committed.
The stack passes its path in `APPSEC_REVIEW_EXCLUSIONS_FILE`, and each run records its hash among the
configuration layers. It may set only `[exclusions]` and the job-level exclusion tables above,
`[risk_exceptions]`, `[timeouts]`, and a fixed list of settings that depend on the host: the
Windows build script, imported CodeQL databases, CodeQL time, memory and thread limits, code graph
export limits, limits of the syntax trees and of some late jobs, the results repository, and the source folders the review
skips. `local_exclusions_keys` in
[`config/loader.py`](../../src/appsec_review/config/loader.py) is the authority; anything else is
refused when the configuration is loaded. `scripts/host-limits.sh` is a separate tool: it proposes
the container limits of the stack itself.

`[risk_exceptions]` lists rules and findings the owner has accepted, optionally limited to paths and
with an owner, reason and expiry date. The review skips leads of a listed rule, and the final and
detailed reports leave listed findings out. See [risk exceptions](../operations/risk-exceptions.md).

### The inventory file bound

```toml
[inventory]
max_file_bytes = 67108864
```

Intake and the catalog read a target file into the inventory only up to this size; a larger file
is a named `file_too_large` gap and no later job sees it. The checked-in 64 MiB admits large
translation catalogues, changelogs and generated sources. Without the table the
bound is 2 MiB. Jobs that parse files keep their own, smaller per-file bounds (tree-sitter,
prioritization, source-history line and symbol analysis), so a large admitted file can still be
a named gap of those jobs.

### Named build-output exclusions

`[exclusions]` acts on the target's source tree. Build outputs have their own top-level table,
`[build_outputs]` (`src/appsec_review/config/build_outputs.py`), read only by
`job_project_build`, `job_language_build` and `job_sanitizer_build`:

```toml
[build_outputs]                               # the three build jobs
heuristic_min_confidence = "medium"

[[build_outputs.exclusions]]
name = "cmake-fetchcontent-subbuild"
reason = "FetchContent download sub-builds are CMake bookkeeping, not dependency or target output"
patterns = ["*-subbuild/"]
families = ["native"]
```

Each rule is named and has a reason. Its patterns use the `[exclusions]` semantics above, matched
against the workspace-relative path, and `families` limits the build families it applies to. A
`jobs.<id>.build_outputs` table fails at load. Each excluded path is recorded once under the
receipt's `build_output_dispositions.configured_exclusions` with its name, pattern and scope
`build_outputs`, as a declared scope decision rather than a gap. The table also bounds native
build-layout discovery, which routes created dependency trees to the `supply_chain` lane. It is
frozen into the resolved configuration, and its policy identity is part of the language-build and
probe checkpoint identities and is recorded in the sanitizer summary. See
[`native-build-output-discovery.md`](native-build-output-discovery.md) and the
[language-build settings](../operations/language-build.md#build_outputs).

## NVD synchronization

`job_third_party_data_sync.nvd_sync` is a standalone, network-enabled reference publisher. It bootstraps from the official
NVD CVE 2.0 yearly feeds and then consumes bounded CVE API last-modified windows. Raw source bytes
and a compact CVE metadata JSONL projection are stored as content-addressed gzip blobs. Each snapshot
also publishes `index/nvd.sqlite`, a compact CVE-id lookup built deterministically from the parent
index plus the new layers (a later `last_modified` overrides), hashed in the manifest's `files`. An
immutable manifest links each snapshot to its parent; `current.json` advances only after complete
validation.

The schedule declaration is midnight UTC. Direct CLI invocations enter `JobRunner` with an explicit
trigger:

```powershell
python -m appsec_review run job_third_party_data_sync --trigger manual
python -m appsec_review run job_third_party_data_sync --trigger schedule
```

The application runtime exposes a typed `ExecutionPlan` and safe lifecycle methods to claim an
attempt (`claim.json`), execute units inside `jobs/<job_id>/<instance>/attempt_<NNNN>/`, seal
`out/<artifact_name>/` (`fsync` + `chmod a-w`), write `<16 KB` `status.json`
(`appsec-review/instance-status/1`) plus streaming `gaps.jsonl` (`appsec-review/producer-gap/1`),
and atomically flip `current -> attempt_<NNNN>`. Dagster consumes `Artifact` edges
(`{a.job for a in job.consumes}`) and `schedule_after` to display and schedule the dependency
graph. TOML controls the multiprocess executor and concurrency bounds.

Graph completion is a separate lifecycle node that waits for every enabled terminal consumer's
`current` instance completion (report publication, default-enabled `job_openvex_export`, and
default-enabled `job_detailed_finding_report`) before the adapter emits graph/run completion,
publishes the orchestration receipt, or refreshes final metrics. A failed terminal prevents
successful graph completion. Explicitly disabling an optional export leaves the remaining enabled
terminals authoritative without adding fan-in to `job_final_report_publication`.

Dagster run UUIDs and application run ids are separate identities. The adapter passes the Dagster
UUID into `JobRunner` as orchestration correlation, and the runner records it in terminal
`status.json`. The adapter tags the Dagster run with `appsec/application_run_id` and
`appsec/trigger` when it claims each attempt, and with `appsec/<job_id>/attempt` and
`appsec/<job_id>/status` when each job finalizes. This creates a checked bidirectional trace without allowing Dagster to write
application receipts or allocate application ids.

Deployment layout and exact operator commands are documented in
[`deploy/dagster/README.md`](../../deploy/dagster/README.md). The process-safe central log and
immutable publication checks remain coherent across Dagster worker processes. Direct
`JobRunner.run` remains available for fast runtime tests and controlled application execution;
integration and acceptance tests use the Dagster DAG.

## Inference entry point and model preflight

`appsec_review.inference.infer` is the only path from the application to a language model. A job
builds a `ModelRequest` naming its configured provider and model and calls `infer`; the inference
package resolves the provider to one transport function (`anthropic-api`, `claude-cli` or
`copilot-sdk`). Jobs
receive `infer` as a parameter from the registry and never import a provider module, an SDK, or a
provider endpoint. A test fails if any module outside the inference package does.

The three transports grant the model no tools:

- `claude-cli` runs the operator-authenticated `claude` binary as `claude -p --output-format json
  --no-session-persistence --permission-mode bypassPermissions --model <model> --effort <reasoning>
  --allowedTools ""`, sending the bounded JSON request on stdin. It removes `ANTHROPIC_API_KEY` and
  `ANTHROPIC_AUTH_TOKEN` from the child environment so the CLI uses its subscription login.
- `anthropic-api` posts to the Messages API with `ANTHROPIC_API_KEY` (missing key is an error) and
  enables extended thinking. The configured `reasoning` maps to a thinking budget of 1024 (`low`),
  2048 (`medium`, also the fallback), 4096 (`high`), or 6144 (`xhigh`) tokens, capped at
  `max_output_tokens - 1024` and never below 1024.
- `copilot-sdk` uses a GitHub Copilot subscription through a dedicated operator login, in reused
  worker processes.

Every review graph starts with `job_model_connectivity`. Unlike semantic review jobs, the gate is
always executed for each graph dispatch: an accepted handoff from an earlier attempt cannot satisfy
it. Its handoff enforces ordering but does not enter downstream semantic identities, so a successful
fresh probe does not invalidate otherwise reusable review work.

- `resolve_models` reads the run's frozen configuration and collects every provider/model pair any
  job's settings name, including jobs whose model is disabled and nested model tables.
- `verify_models` asks each named provider once, through `inference.check_models`, whether it serves
  each model. API providers return their model listing and resolve aliases by lookup; the Claude CLI
  has no listing, so each model is confirmed by one minimal call that the model itself must answer.

The provider listings, per-model results, and provider errors are written to
`model-connectivity.json` before any decision. If one configured model is unavailable, its provider
cannot be reached or authenticated, or its provider has no inference transport, `verify_models`
fails, the gate handoff is not published, and no later job in the review can start. A job instance
built outside the registry has no check wired and reports `NOT_APPLICABLE` rather than claiming the
models were confirmed. `jobs.job_model_connectivity.settings.timeout_seconds` bounds each provider
request or probe. Review intake retains its bound preflight receipt when intake itself executes, but
the dedicated first job is the authoritative fresh check when a run is resumed.

`job_image_pin_verification` follows the model gate and precedes intake in every review graph. It
is also always executed and non-propagating. It builds nothing: it reads `containers/catalog.toml`
and the run's frozen configuration, runs `docker image inspect` for every enabled non-manual catalog
image, enabled job image reference, enabled telemetry PDF image, and enabled CodeQL preinstalled
build/runtime ID. Manual catalog images remain selected when an enabled job/report references them.
Declared runtimes retain exact-ID inspection and must match the frozen host document. The gate
records every expected and observed ID and fails on missing, mismatched or uninspectable references,
retaining one diagnostic gap per failed reference but never publishing an accepted failed handoff.
Inspection does not establish compiled-query readiness or change signing policy. Images are rebuilt
and re-pinned on the host by the operator. Setting `jobs.job_image_pin_verification.settings.enabled = false` makes
the next gate follow the model gate directly. See
[`../operations/image-pin-verification.md`](../operations/image-pin-verification.md).

`job_target_acquisition` is the last pre-intake gate, also always executed and non-propagating.
A review **system** is composed of one or more components (Git by default, Perforce, or a GitLab,
Gerrit or Azure DevOps review export), so the target may not exist when the run starts. With
`start --system <id>` (or `APPSEC_REVIEW_SYSTEM`), `GraphRunner` runs the leading gates with no
target and source fingerprint `none`, the acquisition gate acquires every component concurrently
(a worker pool bounded by `target_acquisition.max_parallel_components`) into
`targets/<system>/<component>/`, or re-verifies those already acquired, and only then fingerprints
the composed `targets/<system>/` root and plans the remaining jobs against it. Intake, cataloging
and every discovery branch therefore run once over all components. Because the gate does not
propagate its handoff, a resume re-verifies the components but reuses downstream work while the
composed tree is unchanged. Intake binds the acquisition through the system manifest whose
`target_path` is the reviewed root. Under Dagster, the gate reads the same environment variable and
`launch_inputs` fingerprints the target lazily for intake. Without a requested system the gate
records `NOT_REQUESTED`. See [`../operations/target-acquisition.md`](../operations/target-acquisition.md).

```mermaid
sequenceDiagram
  participant G as GraphRunner
  participant A as job_target_acquisition
  participant W as component workers
  participant I as job_review_intake and later jobs
  G->>A: run (target none, fingerprint none)
  A->>W: acquire or verify each component (bounded pool)
  W-->>A: per-component manifest or named gap
  A-->>G: system manifest (composed tree hash)
  G->>G: fingerprint targets/<system>, plan the suffix
  G->>I: run once over the composed root
```

## Target analysis planning

`job_target_analysis_plan` is the semantic boundary between the accepted target catalog and costly
producer branches. It consumes only hash-verified catalog artifacts and accepted index identities;
it never walks the target during inference and never builds or executes target code. Its bounded
summary groups large trees by prefix and component while preserving exact target-relative path and
hash identities for every accepted scope.

Deterministic rules select mandatory baseline coverage, language-specific scanners, dependency
managers, and generic build units first. Units come from accepted project descriptors or a bounded
source-only fallback for directly compiled languages; their stable identities never include fixture
names or fixed repository layouts. A centrally configured model resolves how each unit should be
built from a bounded descriptor package. Proposal/3 returns one typed recipe or explicit abstention
per unit and can request exact bounded accepted-inventory evidence. Recipes include the
throwaway-image profile, declared dependencies, environment, argv arrays, and expected outputs.

Model proposals are untrusted, versioned data. Every identity and path must resolve against the
accepted catalog. Validators reject unknown executables, shell syntax, secret environment keys,
absolute or escaping paths, package/tool installers, tests, and target execution. The model cannot
invent a build unit or authorize execution; a later build job may execute only an accepted recipe
inside its matching image profile and matching accepted refinement. Recognized bounded failures
leave named gaps; unexpected bugs and integrity failures block publication. Static environment
availability is persisted and rechecked, never substituted for recipe-enforced target proof.

`job_project_build` can derive a native CMake recipe deterministically from an accepted
`CMakeLists.txt` marker. It uses that recipe when the plan has none, when the accepted refinement
refuses the model-proposed one, or when `cmake_recipe_preference` is `"full_build"`; an admitted
model recipe is otherwise kept unchanged. The derived recipe passes the same allowlist and
refinement, is marked `deterministic-cmake-marker`, and leaves a `recipe_replacements` record when
it displaces a model recipe; it does not generalize to ambiguous build systems. Project-build prepares images and dispatches; generic probes
are compatibility no-ops, not a second compilation. Authoritative language-build iterations use
the existing bounded recovery path. The image-repair schema permits only typed, bounded data: a complete apt package set, a
complete environment drawn from a per-family allowlist, a package manager the family image already
pins, and restores of accepted dependency manifests by the family's own package manager. Supported
recipe revisions receive a new immutable accepted refinement; original plans remain immutable. See
[`../operations/project-build.md`](../operations/project-build.md). A successful repair promotes the exact Dockerfile, derived
image digest, and repaired operational recipe into a cache keyed by the original recipe identity,
so unchanged recipes reuse the accepted image while changed recipes return to the default probe.

The accepted plan is an immutable run artifact and an `analysis/target-analysis-plan` retrieval
shard. Its manifest composes the catalog shards rather than replacing them. Evidence producers read
the accepted plan, execute only selected scanner scopes, and publish explicit `NOT_APPLICABLE`
dispositions for unselected families. Because the planner is a real job in the Dagster graph,
catalog changes invalidate the plan and downstream producers while unrelated upstream work can be
reused.

## Generic language-build execution

`job_language_build` is the execution boundary after project-build probing. It hash-verifies the
accepted dispatch, probe receipt, recipe, dependency files, source snapshot, and exact derived
image before executing accepted argv in a fresh run-owned workspace. Native builds, Rust/Cargo, JVM Java/Kotlin
projects, Go modules and
workspaces, manifest-declared Node/JavaScript/TypeScript projects, and Linux-capable .NET SDK projects
are implemented; a Windows-only or .NET Framework unit publishes an explicit platform gap, unless
the host configures a build for it. Such a build runs in a native Windows container: either one
`.vcxproj` through `windows_msvc`, or operator-written scripts for C/C++ and C# through
`windows_build_script`, which `job_project_build` runs together with the CodeQL capture and
language-build then accepts. The Windows engine is a second Docker daemon; a named Docker context
must be a local socket or pipe, SSH, or TCP with certificates checked on both sides. See
[Windows builds](../operations/windows-msvc-build.md) and [project build](../operations/project-build.md). Families without an executor publish a named unsupported gap. Build dependencies form topological layers, while unrelated units share the configured
worker pool. Receipts bind command, compile-database, link, artifact, workspace-manifest, image,
and checkpoint identities. The Go capture derives actual compiler/assembler/linker/cgo/package
invocations from the toolchain trace and catalogs package relationships and build IDs.
The Rust capture binds Cargo metadata and accepted workspace/package/target/profile/feature choices
to protected rustc/linker/archiver/build-script provenance, Rust artifact identities, and exact
package dependency relationships without executing examples, benchmarks, tests, or binaries.
The Node capture binds npm, pnpm, or Yarn to its accepted dependency identity, executes lifecycle
scripts as untrusted build code with dependency egress available, catalogs generated/bundled/package/native outputs and
source maps, and records only actually observed or successful package-script tool provenance.
Exact argv remains in protected run-owned artifacts; central logs and
retrieval-visible records contain hashes and sanitized facts only. See
[`../operations/language-build.md`](../operations/language-build.md).

The JVM family is an independent DAG branch. Maven and Gradle wrapper recipe names resolve to the
pinned system tools without trusting target wrapper payloads. Mixed Java/Kotlin units share their
accepted topology and dependency layers. The adapter catalogs generated sources/resources,
classes, JVM metadata, and JAR/WAR/EAR packages, and publishes sanitized command/artifact entities
to the composable `build` index while exact argv and streams remain protected.

Python is a first-class parallel family node rather than a repository-specific lane. It consumes
the same accepted dispatch/probe contract, binds checkpoints to declared dependency inputs and typed
network policy, executes packaging hooks only inside the generic sandbox, and publishes wheel,
sdist, metadata, generated-source, bytecode, native-extension, invocation, and package-relationship
evidence through the shared receipt and retrieval contracts.

## WebAssembly output-family execution

The `job_language_build` WebAssembly lane is an output-family adapter alongside its generic
source-family lanes. It selects accepted source-family recipes by typed producer rules rather than treating WebAssembly as
one source language. Rust wasm targets, Emscripten, WASI SDK/Clang, AssemblyScript, WAT tooling, and
additional explicit producers therefore reuse catalog discovery, recipe validation, derived images,
probe receipts, dependency topology, execution isolation, and immutable handoffs.

The adapter adds bounded diagnostic verbosity where supported, retains protected command streams
and argv, catalogs WebAssembly modules/components plus bindings and interface/debug/package
artifacts, and publishes sanitized command/artifact entities into the shared composable `build` shard. It
never instantiates produced modules. Producer failures are receipt gaps; accepted-input, path,
configuration, hash, checkpoint, and manifest failures stop publication. See
[`../operations/wasm-build.md`](../operations/wasm-build.md).

## C/C++ compiled-analysis lane

`job_cpp_compiled_analysis` consumes successful native receipts from the accepted generic
language-build handoff. It does not configure or compile projects. Its graph is repository-independent:
one task per stage batches an arbitrary project
set while retaining per-project checkpoints, terminal states, and shard identities. Once a project
catalog is terminal, compiled indexing, Clang AST, LLVM IR, Infer, and binary/symbol branches
can be produced without encoding project names or counts in the graph.

`job_cpp_symbol_index` (clangd) and `job_cpg_analysis` (Joern) are independent consumers of the
accepted C++ handoff. Each derives the same generic index scopes (accepted, hash-verified files plus
their exact compile commands) from that handoff, runs one pinned tool per scope, and publishes its
own shards. Neither depends on the other; both compose the accepted manifest without dropping
sibling producers' shards, and CodeQL composes both.

`job_codeql_analysis` is a separate cross-language consumer of the completed catalog,
`BUILD_WORKSPACES`, `LANGUAGE_BUILD_RECEIPTS`, `ARTIFACT_CATALOG`, and C++ `Artifact` outputs. It
owns C/C++, Go, Java/Kotlin, C#, JavaScript/TypeScript, Python, Ruby, Rust, and GitHub Actions
database/query/SARIF/graph-export production, publishes zero-copy `CODEQL_DATABASE` (`kind="dir"`,
`appsec-review/codeql-database-dir/1`) clumps without `shutil.copytree` or
`database_file_limit` / `database_bytes_limit`, and mounts `CODEQL_DATABASE` read-only
(`database_source`) with container-local writable `db-<lang>/default/cache` overlays for SARIF and
graph-export queries.

The generic native build container executes untrusted build logic but never target binaries or tests.
`job_sanitizer_build` replays the accepted native build commands with sanitizer flags in a separate
workspace under the same rule and publishes an instrumented-output catalog that no existing job
consumes ([`../operations/sanitizer-build.md`](../operations/sanitizer-build.md)).

`job_poc_generation` is now ordered before the single gate alongside the remediation/dossier
producers, and remains transparent when disabled. It reads no target tree (the source copy is the run's accepted native build
workspace, so it is registered with `TargetAccess.ACCEPTED_EVIDENCE`), calls one model under the no-tools in-process loop, and compiles
but never links or runs what the model wrote. A direct dispatch of this one job is allowed while it is disabled
(`cli.MANUAL_JOB_IDS`) ([`../operations/poc-generation.md`](../operations/poc-generation.md)).

`job_final_publication_gate` and `job_final_report_publication` call no model. The gate reads the
accepted inference review and completion handoffs and re-hashes every artifact it binds; the report
reads only the accepted gate snapshot, never discovering later producer pointers. Neither may
reinterpret a claim state or ship-block status, and integrity failure fails the job.
[Final-report operations](../operations/final-report.md) describes the certified capability and
attachment boundary.
The C++ analysis container only replays bounded compile units for analysis. Application code validates
workspace manifests, compile commands, and artifacts; converts tool failures to explicit gaps; and
retains framework integrity failures as hard failures. See
[`../operations/cpp-compiled-analysis.md`](../operations/cpp-compiled-analysis.md).

## Post-build security assessment

`job_post_build_security_assessment` runs after the accepted C/C++ compiled-analysis handoff and
before the CodeQL and OWASP joins. Static evidence collection is a sibling branch and does not wait
for this job. The assessment reads the accepted handoff and manifest rather than walking the target.
A dynamic project set reuses the generic build's protected exact argv artifacts plus redacted
indexed command summaries, inspects produced files as bytes without executing them, applies
platform-aware deterministic hardening rules, validates bounded model observations against exact
command or artifact identities, and publishes independently fingerprinted `build_security` shards.

The fingerprint for each shard binds its protected command artifacts, produced-binary hashes,
tool/image identity, rule version, parser and normalizer versions, model/guidance identity, and
upstream manifest. A changed translation unit therefore invalidates its case and dependent linked
artifacts without invalidating unrelated case shards. Missing action timing, link maps, loader
metadata, unsupported formats, unavailable model/tooling, truncation, and parser limitations are
coverage gaps rather than clean results. Exact command text is never written to the central log or
retrieval databases. Operational details are in
[`../operations/post-build-security-assessment.md`](../operations/post-build-security-assessment.md).


## Tuning and whole-job recovery: `job_model_connectivity`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.timeout_seconds` | `120` | execution | 1..600 seconds |

† The [executing job/parser](../../src/appsec_review/jobs/job_model_connectivity/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. The readiness gate remains always-executed rather than reusable. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.connectivity.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.publication.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.


## Tuning and whole-job recovery: `job_review_intake`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `[global] binary_decompilation.analysis_timeout_seconds` | `3600` | coverage | positive integer; exact parser/cross-field bounds† |
| `[global] binary_decompilation.cpus` | `4` | execution | finite number >0; exact parser/cross-field bounds† |
| `[global] binary_decompilation.decompile_timeout_seconds` | `60` | coverage | positive integer; exact parser/cross-field bounds† |
| `[global] binary_decompilation.max_binary_bytes` | `536870912` | coverage | positive integer; exact parser/cross-field bounds† |
| `[global] binary_decompilation.max_function_bytes` | `262144` | coverage | positive integer; exact parser/cross-field bounds† |
| `[global] binary_decompilation.max_functions` | `50000` | coverage | positive integer; exact parser/cross-field bounds† |
| `[global] binary_decompilation.max_heap` | `"6g"` | execution | positive integer m/g; memory/headroom admission |
| `[global] binary_decompilation.max_pcode_ops` | `20000` | coverage | positive integer; exact parser/cross-field bounds† |
| `[global] binary_decompilation.max_strings` | `100000` | coverage | positive integer; exact parser/cross-field bounds† |
| `[global] binary_decompilation.memory` | `"8g"` | execution | positive integer m/g; memory/headroom admission |
| `[global] binary_decompilation.output_file_bytes` | `2147483648` | coverage | positive integer; exact parser/cross-field bounds† |
| `[global] binary_decompilation.pids_limit` | `1024` | execution | positive integer; exact parser/cross-field bounds† |
| `[global] binary_decompilation.timeout_seconds` | `7200` | coverage | positive integer; exact parser/cross-field bounds† |
| `[global] inventory.max_file_bytes` | `67108864` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.model_preflight.timeout_seconds` | `120` | execution | 1..600 seconds |

† The [executing job/parser](../../src/appsec_review/jobs/job_review_intake/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.model_preflight.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.resolve_configuration.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.prepare_target.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.binary_evidence.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.publish_intake.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
