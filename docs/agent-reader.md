---
title: "Agent navigation"
kind: "process"
subsystem: "testing and operations"
status: "current"
jobs: ["job_binary_evidence_indexing", "job_code_graph_index", "job_final_publication_gate", "job_final_report_publication", "job_independent_review_club", "job_lean_claim_intake", "job_lean_coverage_indexing", "job_lean_determination", "job_lean_fact_proof", "job_lean_finding_verification", "job_lean_formalization", "job_lean_proposition_freeze", "job_lean_round_record", "job_lean_statement_check", "job_memory_introspection", "job_poc_generation", "job_sanitizer_build", "job_source_only_judgment", "job_svf_alias_analysis", "job_target_acquisition"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Agent navigation

Repository-wide authority and trust rules live only in [`../AGENTS.md`](../AGENTS.md).

Current documentation entrypoints:

- [`overview.md`](overview.md) — the executive view and its evidence/coverage limits.
- [`user-guide.md`](user-guide.md) — operator and engineering guide: pipeline stages, analyzer and language matrices, runtime model profiles, Day-1/Day-2 commands, recovery and deliverables.
- [`operations/README.md`](operations/README.md) — canonical `job_*.md` contracts, process,
  dataflow, gaps and acceptance, alongside specialized operator procedures.
- [`jobs/README.md`](jobs/README.md) — generated per-job Style 03 visual architecture & dataflow
  dossiers (Markdown + landscape PDF), also collected into Section 10 of
  [`developer-guide.pdf`](developer-guide.pdf) (layout and regeneration in
  [`architecture/reporting-and-metrics.md`](architecture/reporting-and-metrics.md#developer-guide-and-per-job-style-03-architecture-dossiers)
  and [`operations/report-rendering.md`](operations/report-rendering.md#developer-guide-and-per-job-style-03-dossiers)).
- [`generated/inventory.json`](generated/inventory.json) — source-derived job, task, dataset,
  schema and test declarations, not observed run coverage.
- [`generated/guidance.md`](generated/guidance.md) — registered model guidance and allowed
  bindings, not evidence of dispatch.
- [`generated/matrix-tool-bucket.md`](generated/matrix-tool-bucket.md) and
  [`generated/matrix-bucket-availability.md`](generated/matrix-bucket-availability.md) —
  provisional purpose/applicability views with explicit unknown cells.

| Subsystem | Current view |
|---|---|
| Images and deployment | [Images, source mounts and policy](architecture/images-and-deployment.md) |
| Acquisition and build | [Targets, topology and build evidence](architecture/target-acquisition-and-build.md) |
| Code intelligence | [Syntax, symbols, graph and dataflow](architecture/code-intelligence.md) |
| Scanners and evidence | [Producer observations and coverage](architecture/scanners-and-evidence-collection.md) |
| Review and guidance | [Bounded inference and evidence use](architecture/review-inference-and-guidance.md) |
| Runtime interchange | [Admission, reads, publication and manifests](architecture/runtime-interchange.md) |
| Reporting and metrics | [Certification, rendering and measurement](architecture/reporting-and-metrics.md) |
| Testing and operations | [Validation boundaries and recovery](architecture/testing-and-operations.md) |

Relevant bounded procedures and design references:

- [`architecture/README.md`](architecture/README.md) — full architecture navigation.
- [`architecture/llm-response-remediation.md`](architecture/llm-response-remediation.md) — global
  up-front structured response contracts (`response_contract.py` + `enum_meanings.py`), input shape
  verification and handoff isolation (`input_verification.py`), and the tunable
  `[turn_limits].response_remediation_attempts = 3` in-place remediation state machine and telemetry.
- [`architecture/testing.md`](architecture/testing.md) — test tiers, the unit harness, test standards and the working loop.
- [`processes/walk-charter.md`](processes/walk-charter.md) — standing agreement for a job-by-job walk of a review: roles, the four checks, stops, fresh sessions; each walk's terms and state are under `walks/`.
- [`processes/system-review-prompt.md`](processes/system-review-prompt.md) — orchestrator prompt for a component-by-component review of the whole system: the eighteen-component map with every registered job assigned, the per-component sub-agent brief and return format, and the merge into one report under `reviews/`.
- [`processes/commit-review-prompt.md`](processes/commit-review-prompt.md) — commit-range audit prompt for multi-agent code quality, unit-test isolation, and documentation parity review.
- [`processes/monitoring-report.md`](processes/monitoring-report.md) and [`operations/run-monitor.md`](operations/run-monitor.md) — five-minute run monitoring, parallel physical job-output verification, isolated per-fix worktrees off `main`, and epoch-boundary reload.
- [`operations/job-tuning.md`](operations/job-tuning.md) and [`operations/analyzer-attempt-scopes.md`](operations/analyzer-attempt-scopes.md) — operational setting compatibility across jobs and attempt-scoped tool/index recovery.
- [`operations/review-startup.md`](operations/review-startup.md) — required review inputs, full-review launch examples, startup flags and TOML-only feature gates.
- [`operations/wave1-review.md`](operations/wave1-review.md) — direct CLI scope, resume behavior, and the Dagster entrypoint.
- [`operations/operator-scripts.md`](operations/operator-scripts.md) — `scripts/` for the Dagster stack, starting, watching and ending reviews, cleaning `test/tmp` and running named test suites, with the active-run guard.
- [`../scripts/README.md`](../scripts/README.md) — every script in `scripts/`; [`operations/codeql-analysis.md#compiling-codeql-queries`](operations/codeql-analysis.md#compiling-codeql-queries) — recompiling the CodeQL graph-export packs into the shared compile cache with `scripts/compile-codeql-queries.sh`.
- [`operations/wsl-native-docker.md`](operations/wsl-native-docker.md) — native WSL Docker migration lessons: preservation, cross-shell inspection, image and volume identity, resource gates, and launch provenance.
- [`operations/ssh.md`](operations/ssh.md) — SSH from Windows into the WSL checkout: server, key, named connection, the connectivity check the testing protocol runs first, and the desktop-app registration.
- [`operations/image-pin-verification.md`](operations/image-pin-verification.md) — mandatory pre-intake verification that local images match their pins, its failure report, and the host rebuild/re-pin/reload procedure.
- [`operations/signing.md`](operations/signing.md) — Ed25519 container-image and `appsec_review` module signing: threat model, key custody, `[signing]`, enforcement points, operator runbook, tests and named gaps.
- [`operations/model-profiles.md`](operations/model-profiles.md) — the eighteen shipped runtime profiles (including `copilot-prod-neon`, `copilot-prod-neon-hydrogen`, `copilot-prod-opus-5.6`, `copilot-prod-neon-no-build`, `copilot-prod-hybrid`, `fast-triage`, and `copilot-fast-triage`),
  selection with `APPSEC_REVIEW_PROFILE` or `--profile`, resolved models and limits, verifier
  policy and inherited planner bindings, and profile fingerprints.
- [`architecture/lean-formalization-verification.md`](architecture/lean-formalization-verification.md) —
  baseline Lean 4 `formalization/` verification (`job_lean_formalization`), forked candidate finding
  verification (`job_lean_finding_verification`), `SOURCE_PROPERTY_PROVEN` vs `MODEL_PROVEN` vs
  `COUNTEREXAMPLE_CHECKED` epistemic rules, offline `tool-lean` (`2 CPU / 4 GiB`), and the 3-layer
  non-halting `COMPLETED_WITH_GAPS` fault barrier; operator runbook in
  [`operations/lean-formalization-verification.md`](operations/lean-formalization-verification.md)
  and canonical job contracts in [`operations/job_lean_formalization.md`](operations/job_lean_formalization.md)
  and [`operations/job_lean_finding_verification.md`](operations/job_lean_finding_verification.md).
- [`operations/job_lean_claim_intake.md`](operations/job_lean_claim_intake.md) — supplying vulnerability lists
  and SARIF files as claims for Lean to decide, how earlier claims are followed, and what is reported as a gap.
- [`operations/job_lean_proposition_freeze.md`](operations/job_lean_proposition_freeze.md) — how each claim gets its
  Lean statement before any proof search, and why some claims get none.
- [`operations/job_lean_statement_check.md`](operations/job_lean_statement_check.md) ? how an independent model checks
  that each Lean statement says what its finding claims, and the `appsec-review lean check-statement` command.
- [`operations/job_lean_fact_proof.md`](operations/job_lean_fact_proof.md) — which facts about objects are proved before
  any claim is decided, and when an earlier proof counts again.
- [`operations/job_lean_determination.md`](operations/job_lean_determination.md) — how each claim is refuted,
  confirmed or left undecided, what the proof writer may see, and where the time and cost of each claim are recorded.
- [`operations/job_lean_round_record.md`](operations/job_lean_round_record.md) — how a finished round is saved, how the next run
  continues from it, and what happens to claims that no contract covers.
- [`operations/job_final_report_publication.md`](operations/job_final_report_publication.md#lean-decisions) — how the
  reports show those decisions, the setting for refuted findings, and which files never carry a decision.
- [`operations/job_lean_coverage_indexing.md`](operations/job_lean_coverage_indexing.md) — looking up what Lean
  covers in a finished run and what the shipped programs contain, and who may not read it.
- [`operations/job_source_only_judgment.md`](operations/job_source_only_judgment.md) — one blind verdict per finding
  from its text and the source alone: what the agent may see, the switch, the gaps, and where the verdict appears.
- [`operations/job_library_reachability.md`](operations/job_library_reachability.md) — known vulnerabilities in bundled
  libraries: how to run it in a review or on a finished run, statuses, gaps and metrics; design in
  [`architecture/library-reachability.md`](architecture/library-reachability.md).
- [`operations/job_linked_binary_index.md`](operations/job_linked_binary_index.md) ? the linked binaries of a Windows build: which are
  read, how to set up a host, outcomes and gaps; design in [`architecture/binary-evidence.md`](architecture/binary-evidence.md).
- [`operations/job_input_route_index.md`](operations/job_input_route_index.md) ? where outside input enters each C++ program and how
  it gets to each function, for the reviewers to look up; design in
  [`architecture/reachability-core.md`](architecture/reachability-core.md#routes-of-outside-input).
- [`operations/job_program_reachability.md`](operations/job_program_reachability.md) ? the program store of each C++ CodeQL
  database that the vetting asks for reachability: settings, failures, restart, import from another host; design in
  [`architecture/reachability-core.md`](architecture/reachability-core.md).
- [`operations/independent-review-club.md`](operations/independent-review-club.md) — `job_independent_review_club` configuration, profile parity, read-only CLI inspection and telemetry; design in [`architecture/independent-review-club.md`](architecture/independent-review-club.md).
- [`operations/inference-security-review.md`](operations/inference-security-review.md) — model selection and upgrade, local capacity overlay, and outcomes for the inference security review; design in [`architecture/inference-security-review.md`](architecture/inference-security-review.md).
- [`operations/lead-severity-triage.md`](operations/lead-severity-triage.md) — deterministic-first severity ordering for scanner leads that reported no severity, its bounded Haiku fallback, audit artifact, and recovery.
- [`operations/review-data-indexing.md`](operations/review-data-indexing.md) — dataset inventory and publication audit, lead menus, stage-1 products, and offline FTS validation; design in [`architecture/indexing-and-query-reuse.md`](architecture/indexing-and-query-reuse.md).
- [`architecture/code-graph-precomputation.md`](architecture/code-graph-precomputation.md) — historical code-graph decisions and revision-specific implementation/verification records; the current subsystem view is linked above.
- [`architecture/cbmc-bounded-analysis.md`](architecture/cbmc-bounded-analysis.md) — finding-seeded original-source CBMC analysis, conditional judgments and exact-seed review context; [operations](operations/job_cbmc_analysis.md) lists its typed budgets and manual validation boundary.
- [`architecture/esbmc-bounded-analysis.md`](architecture/esbmc-bounded-analysis.md) — the same finding-seeded checks with ESBMC for C and modern C++, off by default: harness rules, judgments, and when a pass can be wrong; [operations](operations/job_esbmc_analysis.md) lists settings and the switch.
- [`tasks/seeded-clang-neighborhoods-prompt.md`](tasks/seeded-clang-neighborhoods-prompt.md) — task prompt and acceptance requirements for seeded Clang AST/IR, static-analyzer and CPG producers.
- [`architecture/seeded-neighborhoods.md`](architecture/seeded-neighborhoods.md) — seeded neighborhoods for the Clang AST/IR, Clang-Tidy/Static Analyzer and CPG producers: shared seeding module, card `producers`, flow, diagnostics and symbol exposure.
- [`architecture/seeded-codeql-neighborhoods.md`](architecture/seeded-codeql-neighborhoods.md) — seeded, bounded-depth CodeQL neighborhoods around findings, database cards and their MCP tools.
- [`architecture/dataflow-bounded-slices.md`](architecture/dataflow-bounded-slices.md) — lead packages bounded by correlated dataflow paths; pluggable source-slice strategies and multi-language function spans (`package-slice/2`).
- [`architecture/review-protocol-v3.md`](architecture/review-protocol-v3.md) — decided target state: scanner observations and model hunting as two intakes of one analyse-verify-decide review; evidence from runs 2026-11-15-0005 and -0006, data contracts, bounds, migration steps M1 to M6 and the open questions.
- [`operations/code-graph-index.md`](operations/code-graph-index.md) — `job_code_graph_index` inputs, units, shards, resume and verification.
- [`architecture/svf-alias-producer.md`](architecture/svf-alias-producer.md) — preserved SVF design and implementation record; current behavior and accounting limits are in the code-intelligence view and canonical job page.
- [`operations/svf-alias-analysis.md`](operations/svf-alias-analysis.md) — `job_svf_alias_analysis` settings, image pin, coverage rows, resume and verification commands.
- [`operations/job_memory_introspection.md`](operations/job_memory_introspection.md) — `job_memory_introspection`: memory operations, wrappers and project allocators of C/C++ code, how each is recognised, lookup by source line, known limits and gaps.
- [`operations/sanitizer-build.md`](operations/sanitizer-build.md) — `job_sanitizer_build`: ASan/UBSan rebuild of accepted native units, sanitizer settings, the no-execution invariant, ELF runtime evidence, named gaps, and how a later execution stage would consume the handoff.
- [`operations/smoke-scorecard.md`](operations/smoke-scorecard.md) — scoring a smoke run against the answer key: the per-item loss-funnel stage and its owner, axes derived from the key or the CWE, per-axis recall, precision, coverage and severity handling, the radar-chart PDF and its receipt, and the `--compare` trend.
- [`operations/test-targets.md`](operations/test-targets.md) — pinned evaluation repositories,
  external evaluator guides, case-094 and CASTLE-C250; fixture isolation does not establish
  automatic answer-key exclusion for an arbitrary target.
- [`operations/poc-generation.md`](operations/poc-generation.md) — `job_poc_generation`: the `poc_writer` turn, policy/syntax checks, optional compile replay, immutable protected attempt outputs, pre-gate `/2` outcomes and explicit manual admission.
- [`architecture/openvex-export.md`](architecture/openvex-export.md) — automatic standalone affected-only
  local OpenVEX generation/validation: tool author, no-setup snapshot namespace, strict frozen
  overrides, source-snapshot/full-configuration identity, protected companion,
  assembled certified gate `/2` reader/verifier/projector, gate-only reporting and telemetry.
- [`operations/openvex-export.md`](operations/openvex-export.md) — OpenVEX defaults, explicit opt-out/overrides,
  certified-gate/independent-export diagrams, operator status, privacy and metrics refresh;
  whole-chain/manual validation and final exact-main reconciliation remain separately tracked.
- [`operations/final-report.md`](operations/final-report.md) — `job_final_publication_gate` and
  `job_final_report_publication`: certified gate `/2`, report `/4` and radar `/2`, separate package
  accounting and unknown metrics, deterministic Markdown/HTML and receipted executive PDF outcomes.
- [`architecture/evidence-completion-and-remediation.md`](architecture/evidence-completion-and-remediation.md) —
  delivered completion source and approved dossier decisions: compile-only PoC before one final gate,
  chains before review seal, confirmed-only remediation and nonexecuting validation.
- [`architecture/dossier-data-inventory.md`](architecture/dossier-data-inventory.md) — preserved
  dossier input inventory and implementation change map; current reporting boundaries are linked above.
- [`operations/dossier-publication.md`](operations/dossier-publication.md) — implemented protected
  dossier job, one dossier per confirmed finding regardless of origin and per PoC outcome,
  retained deterministic artifacts, render gaps and public-reference boundary.
- [`architecture/filtered-issue-stream.md`](architecture/filtered-issue-stream.md) — which issues are vetted
  and which ones the later stages get, what is set aside, and how both are counted and reported.
- [`operations/remediation.md`](operations/remediation.md) — inert exact patches for confirmed and supported findings,
  bounded nonexecuting static/native syntax validation, manual outcomes, protected receipts and
  new-run defaults versus frozen historical configurations.
- [`reviews/evidence-completion-documentation-inventory.md`](reviews/evidence-completion-documentation-inventory.md) —
  documentation inventory/reconciliation record and checks, with implementation gaps kept explicit.
- [`architecture/graph-alias-slice-layout-modes.md`](architecture/graph-alias-slice-layout-modes.md) — proposed alias, slice, type-layout and buffer-bound `query_code_graph` modes and sink CFG context (design only, not implemented).
- [`reviews/detector-coverage-checklist.md`](reviews/detector-coverage-checklist.md) — detector coverage checklist (use after free, double free, null dereference, overflows, uninitialized reads, integer overflow, format string, TOCTOU, command injection, taint, bounds checks) against the registered rule packs and configured scanners, with proposed remediations.
- [`reviews/castle-style-detector-scoring.md`](reviews/castle-style-detector-scoring.md) — CASTLE-style detector scoring: numbered decisions for negative controls, per-producer and combination scores, the paired case-094 key and the pinned blind CASTLE-C250 regression corpus.
- [`reviews/code-graph-precomputation-implementation.md`](reviews/code-graph-precomputation-implementation.md) — code-graph implementation record: decisions, chunks and merges, reconciliations, C9 integration fixes, verification, live-unverified items, and next work.
- [`../deploy/dagster/README.md`](../deploy/dagster/README.md) — deployment lifecycle and live verification.
- [`../pipeline/skills/target-analysis-planning/SKILL.md`](../pipeline/skills/target-analysis-planning/SKILL.md) — model-side proposal constraints for target analysis ambiguity.
- [`../pipeline/skills/build-image-repair/SKILL.md`](../pipeline/skills/build-image-repair/SKILL.md) — model-side repair proposal contract for a build image that lacks something; `job_project_build` loads it when a build attempt fails that way.
- [`../pipeline/skills/post-build-security-assessment/SKILL.md`](../pipeline/skills/post-build-security-assessment/SKILL.md) — bounded guidance for the post-build security inference task.
- [`../pipeline/skills/binary-evidence/SKILL.md`](../pipeline/skills/binary-evidence/SKILL.md) — review-cell guidance on how decompiled binary evidence differs from source and how to cite it (binary hash, function address, pseudo-C line).
- [`../.claude/skills/parallel-implementation/SKILL.md`](../.claude/skills/parallel-implementation/SKILL.md) — development skill (repository agents only) for splitting an approved design into parallel agent chunks and merging them.
- [`../.claude/skills/multi-session-coordination/SKILL.md`](../.claude/skills/multi-session-coordination/SKILL.md) — development skill (repository agents only) for working alongside other agent sessions: claims, single owners of host-specific pins, shared hosts, and handoffs.
- [`../.claude/skills/docs-sync/SKILL.md`](../.claude/skills/docs-sync/SKILL.md) — development skill (repository agents only) for reconciling the docs with the code delta since the commit recorded in [`docs-sync.json`](docs-sync.json).
- [`../.agents/skills/repository-development-skills/SKILL.md`](../.agents/skills/repository-development-skills/SKILL.md) — pointer that sends Codex, Gemini CLI, Copilot and Cursor to the canonical `.claude/skills/`.
- [`reviews/inference-security-review-implementation.md`](reviews/inference-security-review-implementation.md) — slice 1 implementation record: readiness decisions, partition, merges, reconciliations, verification, and outstanding work.
- [`architecture/jobs-and-runtime.md`](architecture/jobs-and-runtime.md) — semantic jobs and orchestration.
- [`architecture/deployment-image-and-source-mount.md`](architecture/deployment-image-and-source-mount.md) — tooling-only Dagster image, mounted checkout, launch-time source identity, per-launch module signing, no-rebuild repair cycle.
- [`architecture/build-environments-and-execution-capture.md`](architecture/build-environments-and-execution-capture.md) — shared capture architecture, conditional-control design status, and the pinned fixture matrix.
- [`architecture/engineering-security-signals.md`](architecture/engineering-security-signals.md) — canonical end-to-end design for Clang static analysis, coverage and profile ingestion, dependency identity, OpenSSF Scorecard context, and their review handoffs.
- [`operations/language-build.md`](operations/language-build.md) — operator behavior for generic language builds and conditional applicability.
- [`architecture/python-and-retrieval.md`](architecture/python-and-retrieval.md) — accepted immutable retrieval indexes.
- [`operations/target-analysis-planning.md`](operations/target-analysis-planning.md) — operator behavior and recovery.
- [`operations/cpp-compiled-analysis.md`](operations/cpp-compiled-analysis.md) — isolated C/C++ build, deep-analysis, licensing, evidence, and recovery.
- [`SEI-CERT.md`](SEI-CERT.md) — SEI CERT coverage overview and links to the official standards.
- [`operations/sei-cert-rule-pack.md`](operations/sei-cert-rule-pack.md) — validating, extending, and evaluating the SEI CERT rule pack under Semgrep and OpenGrep.

Specialized operator procedures (canonical job contracts are in the entrypoints above):

- [`operations/third-party-data-sync.md`](operations/third-party-data-sync.md) — NVD, OSV, MITRE, and cve-bin-tool feed publication.
- [`operations/source-history-analysis.md`](operations/source-history-analysis.md) and
  [`operations/change-context-analysis.md`](operations/change-context-analysis.md) — history and change-context signals.
- [`operations/ci-configuration-analysis.md`](operations/ci-configuration-analysis.md) — CI/CD configuration analysis.
- [`operations/tree-sitter-ast.md`](operations/tree-sitter-ast.md) — Tree-sitter image and AST shards.
- [`operations/project-build.md`](operations/project-build.md) — project-image resolution, probes, and image repair.
- [`operations/wasm-build.md`](operations/wasm-build.md) — WebAssembly output-family builds.
- [`operations/artifact-indexing.md`](operations/artifact-indexing.md) and
  [`operations/artifact-security-analysis.md`](operations/artifact-security-analysis.md) — produced-artifact indexing and analysis.
- [`operations/clang-static-analysis.md`](operations/clang-static-analysis.md),
  [`operations/test-coverage-ingestion.md`](operations/test-coverage-ingestion.md),
  [`operations/profile-data.md`](operations/profile-data.md), and
  [`operations/dependency-intelligence.md`](operations/dependency-intelligence.md) — engineering
  security-signal production and recovery.
- [`operations/cpp-index-jobs.md`](operations/cpp-index-jobs.md) — accepted clangd symbol generations
  and the disabled-by-default/manual Joern CPG boundary.
- [`operations/target-acquisition.md`](operations/target-acquisition.md) — multi-component review systems:
  the `job_target_acquisition` gate and `acquire-target` acquire pinned Git (default, with submodules),
  Perforce, and GitLab/Gerrit/Azure DevOps review-export components in parallel into `targets/<system>/`.
- [`operations/binary-decompilation.md`](operations/binary-decompilation.md) — pre-run Ghidra decompilation of
  third-party binaries, publications, review intake, `job_binary_evidence_indexing`, and the
  known-binary efficacy check; design in
  [`architecture/binary-decompilation.md`](architecture/binary-decompilation.md).
- [`operations/post-build-security-assessment.md`](operations/post-build-security-assessment.md) — build-hardening assessment.
- [`operations/static-analysis.md`](operations/static-analysis.md) — deterministic static evidence collection.
- [`operations/codeql-analysis.md`](operations/codeql-analysis.md) — cross-language CodeQL.
- [`operations/codeql-rule-triage.md`](operations/codeql-rule-triage.md) — which CodeQL rules run: the minimum level and the rules left out by name.
- [`operations/owasp-control-assessment.md`](operations/owasp-control-assessment.md) — default-enabled assessment
  versus synthetic qualification, pre-hunt ordering, typed bounds, receipts and unresolved coverage;
  [architecture and flow diagram](architecture/owasp-control-workbench.md).
- [`operations/review-prioritization.md`](operations/review-prioritization.md) — review prioritization.
- [`operations/security-tagging.md`](operations/security-tagging.md) — security tagging.
- [`architecture/collation-pass.md`](architecture/collation-pass.md) — collation pass (T-5008): facet vocabulary, deterministic derivation, placement, consumers, optional model pass, proving cases.
- [`operations/document-issue-analysis.md`](operations/document-issue-analysis.md) — source-mapped document candidate ledger.
- [`operations/retrieval-mcp.md`](operations/retrieval-mcp.md) — local retrieval MCP gateway.
- [`architecture/retrieval-surfaces.md`](architecture/retrieval-surfaces.md) — retrieval tools vs the MCP adapter vs review-cell retrieval vs runtime skills.
- [`operations/swift-execution-policy.md`](operations/swift-execution-policy.md) — the global
  `tools.enable_swift` gate (`src/appsec_review/swift_policy.py`) and its durable coverage gap.
- [`operations/metrics.md`](operations/metrics.md) — derived run metrics.
- [`architecture/finding-metrics.md`](architecture/finding-metrics.md) — finding-quality metrics design and implementation state.
- [`operations/finding-metrics.md`](operations/finding-metrics.md) — finding snapshot, scorecard, crash-ingest and audit-sample commands.
- [`operations/telemetry-report.md`](operations/telemetry-report.md) — the end-of-review telemetry LaTeX/PDF report: structure, receipt, gaps, configuration and re-rendering.

Records, task prompts, and schemas:

- Reviews: [`reviews/container-migration.md`](reviews/container-migration.md),
  [`reviews/archived-container-assets.md`](reviews/archived-container-assets.md),
  [`reviews/cppcheck-pmd-producers.md`](reviews/cppcheck-pmd-producers.md),
  [`reviews/inference-security-review-migration.md`](reviews/inference-security-review-migration.md).
- Implementation task prompts: [`tasks/review-data-indexing-prompt.md`](tasks/review-data-indexing-prompt.md),
  [`tasks/review-graph-precomputation-prompt.md`](tasks/review-graph-precomputation-prompt.md).
- JSON schemas for run artifacts and model proposals: [`schemas/`](schemas/).
- Historical handoff: [`handoffs/2026-10-09-build-execution-capture-restart.md`](handoffs/2026-10-09-build-execution-capture-restart.md).
- Open work: [`TODO.md`](TODO.md), the single TODO registry (entries `T-NNN`; format in `AGENTS.md`).

This file is navigation only and introduces no additional instructions.
