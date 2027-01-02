---
title: "TODO registry"
kind: "process"
subsystem: "testing and operations"
status: "current"
jobs: ["job_artifact_indexing", "job_artifact_security_analysis", "job_binary_evidence_indexing", "job_build_environment_analysis", "job_build_iteration", "job_change_context_analysis", "job_ci_configuration_analysis", "job_clang_static_analysis", "job_code_graph_index", "job_codeql_analysis", "job_cpg_analysis", "job_cpp_compiled_analysis", "job_cpp_symbol_index", "job_debug_symbol_indexing", "job_dependency_intelligence", "job_document_issue_analysis", "job_dossier_publication", "job_evidence_collection", "job_final_publication_gate", "job_final_report_publication", "job_image_pin_verification", "job_inference_security_review", "job_language_build", "job_model_connectivity", "job_openvex_export", "job_owasp_control_assessment", "job_poc_generation", "job_post_build_security_assessment", "job_profile_data", "job_project_build", "job_remediation_planning", "job_remediation_validation", "job_review_data_indexing", "job_review_intake", "job_review_package_assembly", "job_review_prioritization", "job_sanitizer_build", "job_source_history_analysis", "job_svf_alias_analysis", "job_target_acquisition", "job_target_analysis_plan", "job_target_catalog", "job_test_coverage", "job_third_party_data_sync", "job_threat_model_generation", "job_threat_model_report", "job_tree_sitter_ast"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# TODO registry

This is the only TODO file in the repository (`AGENTS.md`, "Deferred work and TODOs"). Every
deferred item has a stable id `T-NNN`, a state, and an observable "done when". Ids are never
reused or renumbered; closing an item changes its state, it does not delete the entry. Ids come in
two ranges, each sequential with no gaps: `T-001` upward is shared by every machine that pushes to
origin, and `T-5000` upward is allocated by the review host's sessions (decided 2026-11-14 after
locally allocated ids collided with published ones), so concurrent machines never take the same
number. A task doc
under `docs/tasks/` that works an item names its id in its first paragraph; a `TODO` comment in
code names an id or does not exist.

Entry format:

```
### T-NNN — Imperative title
- **State:** open | in-progress | blocked | done (YYYY-MM-DD, commit or task doc)
- **Area:** build | topology | images | windows | mobile | scanners | codeql | graph | native |
            data | history | evidence | review | binary | testing | pipeline
- **Blocked by:** T-… · **Blocks:** T-…        (either line omitted when empty)
- **Why:** the observed problem, one to three lines
- **Scope:** what changes, bounded
- **Done when:** the test, run or document that proves it
- **Refs:** files, task docs, architecture docs
```

Entries T-001–T-034 are the former prose backlog; they keep their text under "Legacy backlog"
until each is rewritten into the entry format when it is next touched.

The 2026-11-19 ALL-ISSUES repair registration preserves the immutable reports in
`audit-results/`. Its entries include latent/non-C++ defects and conditional questions, not just
next-run blockers. An archived assertion is not a current-source confirmation. Related closed
T-169–T-173 and T-176 entries are not reopened; exact existing open work keeps its original ID.
New repair completion uses focused unit regressions, not automatic live/acceptance runs.
Native/provider behavior and meaningful live finding quality remain separately unvalidated.
File ownership and integration are serialized by the campaign coordinator; T-178 remains reserved
for the separate binary-symbolic design.
The inventory counts **records**, including duplicate confirmations, historical context,
documented nondefects and referenced deferred features—not confirmed independent bugs.
Only bounded defect/test/documentation repairs belong in the actionable repair queue.
Conditional leads require attribution first; linking a legacy TODO does not authorize implementing
its broader feature scope or executing its live/acceptance coverage. Preserve those records with
explicit context/deferred dispositions rather than silently dropping them or scheduling them.

## Index

| Id | Title | Area | State |
| --- | --- | --- | --- |
| T-057 | [First end-to-end review run and the break/fix loop](#t-057-first-end-to-end-review-run-and-the-breakfix-loop) | pipeline | in-progress |
| T-058 | [Build drivers live in the shared toolchain base](#t-058-build-drivers-live-in-the-shared-toolchain-base) | images | done (2026-11-08, T-058 entry; measurement owed by the next full build) |
| T-059 | [Register of the retired implementation fleet's goals](#t-059-register-of-the-retired-implementation-fleets-goals) | pipeline | blocked |
| T-035 | [Component layer between catalog and plan](#t-035-component-layer-between-catalog-and-plan) | topology | blocked |
| T-036 | [Build-mode disposition per component at plan time](#t-036-build-mode-disposition-per-component-at-plan-time) | topology | open |
| T-037 | [Recipe provenance: declared, canonical, inferred](#t-037-recipe-provenance-declared-canonical-inferred) | build | open |
| T-038 | [Declared builds: operator build plan file](#t-038-declared-builds-operator-build-plan-file) | build | open |
| T-039 | [Component-root materialization](#t-039-component-root-materialization) | build | open |
| T-040 | [Per-component dispatch and coverage reconciliation](#t-040-per-component-dispatch-and-coverage-reconciliation) | build | open |
| T-041 | [Toolchain runner kinds behind one executor contract](#t-041-toolchain-runner-kinds-behind-one-executor-contract) | windows | open |
| T-042 | [MSVC Windows container image](#t-042-msvc-windows-container-image) | windows | open |
| T-043 | [MSVC compile capture tiers and CodeQL on Windows](#t-043-msvc-compile-capture-tiers-and-codeql-on-windows) | windows | open |
| T-044 | [Unity editor image: operator provisioning runbook and settings](#t-044-unity-editor-image-operator-provisioning-runbook-and-settings) | mobile | open |
| T-045 | [Topology fixture xfail burn-down](#t-045-topology-fixture-xfail-burn-down) | testing | open |
| T-046 | [Barracuda slice target and declaration](#t-046-barracuda-slice-target-and-declaration) | build | open |
| T-047 | [Post-merge unit-test failure triage](#t-047-post-merge-unit-test-failure-triage) | testing | open |
| T-048 | [Rethink unit-test speed](#t-048-rethink-unit-test-speed) | testing | open |
| T-049 | [Supersede the Windows native-analysis VM design for builds](#t-049-supersede-the-windows-native-analysis-vm-design-for-builds) | windows | open |
| T-050 | [Container catalog: deferred acceptance work](#t-050-container-catalog-deferred-acceptance-work) | images | open |
| T-051 | [Host-local image pins: bind the observed image ID into the run](#t-051-host-local-image-pins-bind-the-observed-image-id-into-the-run) | images | done (2026-11-10, docs/tasks/2026-11-10-t051-host-local-pins.md) |
| T-052 | [Decide the home of Docker-engine-touching unit tests](#t-052-decide-the-home-of-docker-engine-touching-unit-tests) | testing | done (2026-11-12, branch t052-docker-engine-tests; moved to tests/integration and tests/live, see Refs) |
| T-053 | [Decide whether review_intake keeps its own model gate](#t-053-decide-whether-review_intake-keeps-its-own-model-gate) | pipeline | done (2026-11-08, docs/tasks/2026-11-08-job-pass-04-review-intake.md) |
| T-054 | [Declare the inputs binary_evidence_indexing and artifact_indexing actually read](#t-054-declare-the-inputs-binary_evidence_indexing-and-artifact_indexing-actually-read) | pipeline | done (2026-11-11, 962ed773) |
| T-055 | [Catalog gaps as records so job_target_catalog can be strict](#t-055-catalog-gaps-as-records-so-job_target_catalog-can-be-strict) | topology | done (2026-11-15, 4ea6146a7) |
| T-056 | [Build discovery test program: build points, total assignment, case matrix](#t-056-build-discovery-test-program-build-points-total-assignment-case-matrix) | topology | open |
| T-060 | [Track findings across revisions with a stable identity](#t-060-track-findings-across-revisions-with-a-stable-identity) | review | done (2026-11-11, docs/architecture/finding-metrics.md section 12) |
| T-061 | [Verify a fix by re-checking the prior finding](#t-061-verify-a-fix-by-re-checking-the-prior-finding) | review | in-progress |
| T-062 | [Measure triage effectiveness against answer-key labels](#t-062-measure-triage-effectiveness-against-answer-key-labels) | review | done (2026-11-11, docs/architecture/finding-metrics.md section 12) |
| T-063 | [Score the published review findings by default](#t-063-score-the-published-review-findings-by-default) | testing | done (2026-11-11, docs/architecture/finding-metrics.md section 12) |
| T-064 | [Report severity-banded actionable yield](#t-064-report-severity-banded-actionable-yield) | review | done (2026-11-11, docs/architecture/finding-metrics.md section 12) |
| T-065 | [Feed real runs into the stability experiments](#t-065-feed-real-runs-into-the-stability-experiments) | testing | done (2026-11-11, docs/architecture/finding-metrics.md section 12) |
| T-066 | [Compare quality trends across prompt model and configuration changes](#t-066-compare-quality-trends-across-prompt-model-and-configuration-changes) | testing | done (2026-11-11, docs/architecture/finding-metrics.md section 12) |
| T-067 | [Build a CVE fix-pair corpus and a private holdout](#t-067-build-a-cve-fix-pair-corpus-and-a-private-holdout) | testing | in-progress |
| T-068 | [Measure hunt-lane value and attack-surface coverage](#t-068-measure-hunt-lane-value-and-attack-surface-coverage) | review | done (2026-11-11, docs/architecture/finding-metrics.md section 12) |
| T-069 | [Ingest developer outcomes and audit dismissed leads](#t-069-ingest-developer-outcomes-and-audit-dismissed-leads) | review | done (2026-11-11, docs/architecture/finding-metrics.md section 12) |
| T-070 | [Slice findings by a game threat model](#t-070-slice-findings-by-a-game-threat-model) | review | in-progress |
| T-071 | [Measure model-specific failure rates](#t-071-measure-model-specific-failure-rates) | review | in-progress |
| T-072 | [Ingest crash reports as finding evidence](#t-072-ingest-crash-reports-as-finding-evidence) | evidence | done (2026-11-11, docs/architecture/finding-metrics.md section 12) |
| T-073 | [Derive reviewed units and entry points from a run](#t-073-derive-reviewed-units-and-entry-points-from-a-run) | review | in-progress |
| T-074 | [Wire the fix re-check to the verifier role](#t-074-wire-the-fix-re-check-to-the-verifier-role) | review | in-progress |
| T-075 | [Run crash evidence as a job and a lane A lead family](#t-075-run-crash-evidence-as-a-job-and-a-lane-a-lead-family) | evidence | open |
| T-076 | [Record attacker position owner function and remediation on findings](#t-076-record-attacker-position-owner-function-and-remediation-on-findings) | review | open |
| T-077 | [Derive lead records with stage attribution from a run](#t-077-derive-lead-records-with-stage-attribution-from-a-run) | review | in-progress |
| T-078 | [Check the model login before a review is submitted](#t-078-check-the-model-login-before-a-review-is-submitted) | pipeline | done (2026-11-11, 2f6c5ae1) |
| T-079 | [One guarded command for run recovery](#t-079-one-guarded-command-for-run-recovery) | pipeline | done (2026-11-11, 83c81a60) |
| T-080 | [Derive default release ids and allow an overlay to override them](#t-080-derive-default-release-ids-and-allow-an-overlay-to-override-them) | pipeline | done (2026-11-11, cab4d770) |
| T-081 | [Fix the stepwise system call to review_run submit](#t-081-fix-the-stepwise-system-call-to-review_run-submit) | pipeline | done (2026-11-11, 49fa3e1a) |
| T-082 | [Check the guard order in project_build repair reuse](#t-082-check-the-guard-order-in-project_build-repair-reuse) | build | open |
| T-083 | [Classify the failing judge and budget-clock unit tests](#t-083-classify-the-failing-judge-and-budget-clock-unit-tests) | testing | open |
| T-084 | [Test language-build iteration dispatch with a ready build unit](#t-084-test-language-build-iteration-dispatch-with-a-ready-build-unit) | testing | open |
| T-085 | [Probe the model login before recovery admits a repair](#t-085-probe-the-model-login-before-recovery-admits-a-repair) | pipeline | open |
| T-086 | [Record source ids on un-hunted units and produce entry-point tags](#t-086-record-source-ids-on-un-hunted-units-and-produce-entry-point-tags) | review | open |
| T-087 | [Normalize crash symbols for corroboration](#t-087-normalize-crash-symbols-for-corroboration) | evidence | open |
| T-088 | [Keep a target registry and a read-only verify command](#t-088-keep-a-target-registry-and-a-read-only-verify-command) | testing | open |
| T-089 | [Fetch answer keys from the private answers repository in memory](#t-089-fetch-answer-keys-from-the-private-answers-repository-in-memory) | testing | open |
| T-090 | [Identify known targets and self-grade a completed run](#t-090-identify-known-targets-and-self-grade-a-completed-run) | testing | blocked |
| T-091 | [Resolve conditional automake SUBDIRS in build discovery](#t-091-resolve-conditional-automake-subdirs-in-build-discovery) | topology | done (2026-11-12, walk 05 record) |
| T-092 | [Decide whether a refused build command fails one unit or the whole language build](#t-092-decide-whether-a-refused-build-command-fails-one-unit-or-the-whole-language-build) | build | open |
| T-093 | [Bind generated Make drivers of configure-style builds to their accepted inputs](#t-093-bind-generated-make-drivers-of-configure-style-builds-to-their-accepted-inputs) | build | open |
| T-094 | [Let stepwise accept a target by commit instead of a tag](#t-094-let-stepwise-accept-a-target-by-commit-instead-of-a-tag) | testing | open |
| T-095 | [Report an intake coverage gap once, not once per unit](#t-095-report-an-intake-coverage-gap-once-not-once-per-unit) | pipeline | open |
| T-096 | [Stop inferring run artifacts from a data/ path prefix](#t-096-stop-inferring-run-artifacts-from-a-data-path-prefix) | pipeline | open |
| T-097 | [Use ChangeLog files as a source-history signal](#t-097-use-changelog-files-as-a-source-history-signal) | history | in-progress |
| T-098 | [Identify vendored third-party code in a target](#t-098-identify-vendored-third-party-code-in-a-target) | topology | blocked |
| T-099 | [Build one dependency finder with a common observation record](#t-099-build-one-dependency-finder-with-a-common-observation-record) | topology | open |
| T-100 | [Find dependencies declared in native build systems](#t-100-find-dependencies-declared-in-native-build-systems) | topology | blocked |
| T-101 | [Find dependencies in manifests and lockfiles of every recognised ecosystem](#t-101-find-dependencies-in-manifests-and-lockfiles-of-every-recognised-ecosystem) | data | blocked |
| T-102 | [Find components in built binaries with a cve-bin-tool scan adapter](#t-102-find-components-in-built-binaries-with-a-cve-bin-tool-scan-adapter) | binary | blocked |
| T-103 | [Sync the Trivy databases nightly and add a Trivy SBOM vulnerability adapter](#t-103-sync-the-trivy-databases-nightly-and-add-a-trivy-sbom-vulnerability-adapter) | data | open |
| T-104 | [Look up CPE candidates in the pinned NVD snapshot](#t-104-look-up-cpe-candidates-in-the-pinned-nvd-snapshot) | data | open |
| T-105 | [Match vulnerabilities in one stage over the merged dependency inventory](#t-105-match-vulnerabilities-in-one-stage-over-the-merged-dependency-inventory) | scanners | blocked |
| T-106 | [Restart the nightly data sync and refuse stale feeds at run readiness](#t-106-restart-the-nightly-data-sync-and-refuse-stale-feeds-at-run-readiness) | data | open |
| T-107 | [Generate a data-flow diagram and threat model from accepted run evidence](#t-107-generate-a-data-flow-diagram-and-threat-model-from-accepted-run-evidence) | review | in-progress |
| T-108 | [Publish the static deployment inventory as a job](#t-108-publish-the-static-deployment-inventory-as-a-job) | evidence | open |
| T-109 | [Put a hard ceiling on test runs and enforce the ten-second unit limit](#t-109-put-a-hard-ceiling-on-test-runs-and-enforce-the-ten-second-unit-limit) | testing | open |
| T-110 | [Decide what the walk does with shell environment scripts the bounded reader cannot read](#t-110-decide-what-the-walk-does-with-shell-environment-scripts-the-bounded-reader-cannot-read) | build | open |
| T-111 | [Surface build-descriptor bounds as gap records and size them against real targets](#t-111-surface-build-descriptor-bounds-as-gap-records-and-size-them-against-real-targets) | build | open |
| T-112 | [Record what the analysis-summary trim removed, and do not report truncation under the bounds](#t-112-record-what-the-analysis-summary-trim-removed-and-do-not-report-truncation-under-the-bounds) | build | open |
| T-113 | [Walk every job into tests/unit with code-level tests under the enforced tier](#t-113-walk-every-job-into-testsunit-with-code-level-tests-under-the-enforced-tier) | testing | in-progress |
| T-114 | [Declare the debug-symbol decision dataset with the schema the job writes](#t-114-declare-the-debug-symbol-decision-dataset-with-the-schema-the-job-writes) | binary | done (2026-11-13, 9c41d5e45f8bbcc5bb473db52b4cf72c0507fa16) |
| T-115 | [Record code-graph live verification in fixture provenance and test it against the lock](#t-115-record-code-graph-live-verification-in-fixture-provenance-and-test-it-against-the-lock) | graph | open |
| T-116 | [Make the code-graph docs name all eight pinned export packs](#t-116-make-the-code-graph-docs-name-all-eight-pinned-export-packs) | graph | done (2026-12-27, branch docs/sync-2026-12-27) |
| T-117 | [Fix the stale image_id comments in appsec-review.toml (not during an active walk)](#t-117-fix-the-stale-image_id-comments-in-appsec-reviewtoml-not-during-an-active-walk) | images | open |
| T-118 | [Run and record the JavaScript/TypeScript graph-export live tier](#t-118-run-and-record-the-javascripttypescript-graph-export-live-tier) | codeql | open |
| T-119 | [Run and record the C# graph-export live tier](#t-119-run-and-record-the-c-graph-export-live-tier) | codeql | open |
| T-120 | [Decide the unclassified sink models and whether html_output is the cross-site scripting class](#t-120-decide-the-unclassified-sink-models-and-whether-html_output-is-the-cross-site-scripting-class) | graph | open |
| T-121 | [Fail when a live export carries a CodeQL model with no catalog decision](#t-121-fail-when-a-live-export-carries-a-codeql-model-with-no-catalog-decision) | graph | blocked |
| T-122 | [Replace every hand-authored recording of a pinned language with its live export](#t-122-replace-every-hand-authored-recording-of-a-pinned-language-with-its-live-export) | codeql | blocked |
| T-123 | [Write the code-graph acceptance record from a live run](#t-123-write-the-code-graph-acceptance-record-from-a-live-run) | graph | blocked |
| T-124 | [Close or confirm the Rust remote-flow pruning gap](#t-124-close-or-confirm-the-rust-remote-flow-pruning-gap) | graph | open |
| T-125 | [Close or confirm the Rust canonicalize sanitizer gap](#t-125-close-or-confirm-the-rust-canonicalize-sanitizer-gap) | graph | open |
| T-126 | [Design the multi-producer plan for code-graph and dataflow facts](#t-126-design-the-multi-producer-plan-for-code-graph-and-dataflow-facts) | graph | blocked |
| T-127 | [Inventory the documentation in a disposition ledger](#t-127-inventory-the-documentation-in-a-disposition-ledger) | pipeline | done (2026-11-13, docs/docs-ledger.json) |
| T-128 | [Generate the documentation inventory and enforce frontmatter and links](#t-128-generate-the-documentation-inventory-and-enforce-frontmatter-and-links) | pipeline | done (2026-11-13, docs/generated/inventory.json) |
| T-129 | [Map tools and datasets to intelligence buckets and availability matrices](#t-129-map-tools-and-datasets-to-intelligence-buckets-and-availability-matrices) | pipeline | done (2026-11-13, docs/intelligence-buckets.json) |
| T-130 | [Author job operations pages around the generated contracts](#t-130-author-job-operations-pages-around-the-generated-contracts) | pipeline | done (2026-11-14, docs/docs-sync.json) |
| T-131 | [Document the forward testing contract and its enforcement](#t-131-document-the-forward-testing-contract-and-its-enforcement) | testing | done (2026-11-14, docs/architecture/testing.md) |
| T-132 | [Write current-state subsystem architecture dives](#t-132-write-current-state-subsystem-architecture-dives) | pipeline | done (2026-11-14, docs/architecture/README.md) |
| T-133 | [Apply approved documentation merges and retirements](#t-133-apply-approved-documentation-merges-and-retirements) | pipeline | done (2026-11-14, Stage 7: merged ci-configuration-analysis and cross-language-codeql into operations pages with one-release pointers; docs/docs-ledger.json) |
| T-134 | [Smoke targets: one minimal buildable repository per language, plus the guide](#t-134-smoke-targets-one-minimal-buildable-repository-per-language-plus-the-guide) | testing | done (2026-11-13, nine repositories and the guide published at v1.0.0; see T-135 to T-145 and docs/operations/test-targets.md) |
| T-135 | [Create the C and C++ smoke target appsec-review-smoke-cpp](#t-135-create-the-c-and-c-smoke-target-appsec-review-smoke-cpp) | testing | done (2026-11-13, appsec-review-smoke-cpp v1.0.0 = bededb650d0c; Syft gap recorded in the guide) |
| T-136 | [Create the Java smoke target appsec-review-smoke-java](#t-136-create-the-java-smoke-target-appsec-review-smoke-java) | testing | done (2026-11-13, appsec-review-smoke-java v1.0.0 = 3219d1700d69; mvn -o fails offline in the image, recorded as a gap) |
| T-137 | [Create the JavaScript smoke target appsec-review-smoke-javascript](#t-137-create-the-javascript-smoke-target-appsec-review-smoke-javascript) | testing | done (2026-11-13, appsec-review-smoke-javascript v1.0.0 = 84e3c01a2b31) |
| T-138 | [Create the Python smoke target appsec-review-smoke-python](#t-138-create-the-python-smoke-target-appsec-review-smoke-python) | testing | done (2026-11-13, appsec-review-smoke-python v1.0.0 = 0821c008da6e; complexity pass does not score Python, recorded as a gap) |
| T-139 | [Create the Ruby smoke target appsec-review-smoke-ruby](#t-139-create-the-ruby-smoke-target-appsec-review-smoke-ruby) | testing | done (2026-11-13, appsec-review-smoke-ruby v1.0.0 = c82179dbe7a7; no build proof, no Ruby image, recorded as a gap) |
| T-140 | [Create the Go smoke target appsec-review-smoke-go](#t-140-create-the-go-smoke-target-appsec-review-smoke-go) | testing | done (2026-11-13, appsec-review-smoke-go v1.0.0 = 5f83d5062052) |
| T-141 | [Create the C# smoke target appsec-review-smoke-csharp](#t-141-create-the-c-smoke-target-appsec-review-smoke-csharp) | testing | done (2026-11-13, appsec-review-smoke-csharp v1.0.0 = 887af65120b0) |
| T-142 | [Create the Rust smoke target appsec-review-smoke-rust](#t-142-create-the-rust-smoke-target-appsec-review-smoke-rust) | testing | done (2026-11-13, appsec-review-smoke-rust v1.0.0 = 6a11cc967702; no Semgrep rules for Rust, false positives recorded as unflagged) |
| T-143 | [Create the PHP smoke target appsec-review-smoke-php](#t-143-create-the-php-smoke-target-appsec-review-smoke-php) | testing | done (2026-11-13, appsec-review-smoke-php v1.0.0 = ef0c942de7d2; guzzle substituted for monolog) |
| T-144 | [Create the smoke answer-key repository appsec-review-smoke-guide](#t-144-create-the-smoke-answer-key-repository-appsec-review-smoke-guide) | testing | done (2026-11-13, https://github.com/wsollers/appsec-review-smoke-guide, commit dc69349) |
| T-145 | [Clone the smoke targets and document them in test-targets.md](#t-145-clone-the-smoke-targets-and-document-them-in-test-targetsmd) | testing | done (2026-11-13, docs/operations/test-targets.md; clones under targets/ in the WSL checkout) |
| T-146 | [Make review behavior-oriented and developer-actionable](#t-146-make-review-behavior-oriented-and-developer-actionable) | review | done (2026-11-13, docs/tasks/2026-11-13-behavior-oriented-review.md) |
| T-147 | [Declare exact task and dataset publication bindings for documentation](#t-147-declare-exact-task-and-dataset-publication-bindings-for-documentation) | pipeline | open |
| T-148 | [Resolve historical archive citations without restoring the archive](#t-148-resolve-historical-archive-citations-without-restoring-the-archive) | testing | open |
| T-149 | [Route scoped dependency decision packets into review and account for their use](#t-149-route-scoped-dependency-decision-packets-into-review-and-account-for-their-use) | review | blocked |
| T-150 | [Publish complete protected review decision products](#t-150-publish-complete-protected-review-decision-products) | review | done (2026-11-13, 08d50a742) |
| T-151 | [Bind hunt coverage obligations to accepted operation identities](#t-151-bind-hunt-coverage-obligations-to-accepted-operation-identities) | review | blocked |
| T-152 | [Bind decisive evidence to scoped propositions and polarity](#t-152-bind-decisive-evidence-to-scoped-propositions-and-polarity) | evidence | done (2026-11-14, docs/architecture/triage-verifier-enhancement.md#t-152-implementation-record) |
| T-153 | [Reconcile bounded evidence obligations with verified resolutions](#t-153-reconcile-bounded-evidence-obligations-with-verified-resolutions) | review | done (2026-11-15, docs/architecture/triage-verifier-enhancement.md#t-153-implementation-record) |
| T-154 | [Audit labelled stage loss and dismissals by stratum](#t-154-audit-labelled-stage-loss-and-dismissals-by-stratum) | testing | blocked |
| T-155 | [Allocate bounded hunt work fairly across surface and evidence strata](#t-155-allocate-bounded-hunt-work-fairly-across-surface-and-evidence-strata) | review | blocked |
| T-156 | [Bind hunt investigation and omission coverage to execution receipts](#t-156-bind-hunt-investigation-and-omission-coverage-to-execution-receipts) | review | blocked |
| T-157 | [Declare language and applicability metadata for intelligence matrices](#t-157-declare-language-and-applicability-metadata-for-intelligence-matrices) | pipeline | open |
| T-158 | [Close the documented test-tier enforcement gaps](#t-158-close-the-documented-test-tier-enforcement-gaps) | testing | open |
| T-159 | [Preserve SVF module partial reasons in canonical outcomes](#t-159-preserve-svf-module-partial-reasons-in-canonical-outcomes) | graph | done (2026-11-17, superseded by T-168 and T-169; SVF retired from default runs due to bitcode OOM at scale) |
| T-160 | [Reconcile the advertised Python minimum with renderer syntax](#t-160-reconcile-the-advertised-python-minimum-with-renderer-syntax) | testing | open |
| T-161 | [Revalidate unchanged descendants at dispatch instead of invalidating them at plan time](#t-161-revalidate-unchanged-descendants-at-dispatch-instead-of-invalidating-them-at-plan-time) | pipeline | done (2026-11-13, repair-reuse: REVALIDATE in `runtime/resume.py`, `equivalent_upstreams` in `runtime/equivalence.py`) |
| T-162 | [Scope the dataset-contract repair refusal to the changed job](#t-162-scope-the-dataset-contract-repair-refusal-to-the-changed-job) | pipeline | done (2026-11-13, repair-reuse: `compatible_dataset_change` in `src/appsec_review/runtime/repair.py`) |
| T-163 | [Measure a job's implementation identity from the modules it imports](#t-163-measure-a-jobs-implementation-identity-from-the-modules-it-imports) | pipeline | done (2026-11-13, repair-reuse: import-walk closure in `src/appsec_review/runtime/release.py`) |
| T-164 | [Require a producing job on every index shard identity](#t-164-require-a-producing-job-on-every-index-shard-identity) | pipeline | open |
| T-165 | [Review only first-party code: vendored, SDK and generated paths leave the review lanes](#t-165-review-only-first-party-code-vendored-sdk-and-generated-paths-leave-the-review-lanes) | review | in-progress |
| T-166 | [Verify whether first-party code uses vendored code named by a CVE or finding](#t-166-verify-whether-first-party-code-uses-vendored-code-named-by-a-cve-or-finding) | evidence | open |
| T-167 | [Stylistic observations are not security leads](#t-167-stylistic-observations-are-not-security-leads) | review | in-progress |
| T-168 | [Retire Joern and SVF active paths and standardize universal Tree-sitter CFG extraction](#t-168-retire-joern-and-svf-active-paths-and-standardize-universal-tree-sitter-cfg-extraction) | graph | done (2026-11-17, a26c79f13, docs/tasks/2026-11-17-t168-retire-joern-svf-universal-treesitter-cfg.md) |
| T-169 | [Synthesize universal alternate CPG and CFG from Tree-sitter and CodeQL](#t-169-synthesize-universal-alternate-cpg-and-cfg-from-tree-sitter-and-codeql) | graph | done (2026-11-17, a26c79f13, docs/tasks/2026-11-17-t169-universal-alternate-cpg-cfg-synthesis.md) |
| T-170 | [Preserve Semgrep codeFlows deduplicate scanner leads and verify SCA reachability](#t-170-preserve-semgrep-codeflows-deduplicate-scanner-leads-and-verify-sca-reachability) | scanners | done (2026-11-17, 3c76b820e, docs/tasks/2026-11-17-t170-sast-taint-preservation-sca-reachability.md) |
| T-171 | [Rewire change context test coverage and profile data into review prioritization](#t-171-rewire-change-context-test-coverage-and-profile-data-into-review-prioritization) | review | done (2026-11-17, 3c76b820e, docs/tasks/2026-11-17-t171-rewire-engineering-signals-prioritization.md) |
| T-172 | [Index threat models OWASP control gaps document drift and build mitigations](#t-172-index-threat-models-owasp-control-gaps-document-drift-and-build-mitigations) | evidence | done (2026-11-17, 748b7a06b, docs/tasks/2026-11-17-t172-unified-evidence-indexing-retrieval-skills.md) |
| T-173 | [Publish common querying skills rebalance frontier prompts and widen attack chains](#t-173-publish-common-querying-skills-rebalance-frontier-prompts-and-widen-attack-chains) | review | done (2026-11-17, 69af3a43d, docs/tasks/2026-11-17-t173-frontier-prompt-role-skill-overhaul.md) |
| T-174 | [Unify compile-only PoC harnesses and add multi-language remediation validation](#t-174-unify-compile-only-poc-harnesses-and-add-multi-language-remediation-validation) | review | in-progress |
| T-175 | [Gate dynamic PoC and sanitizer execution on sandboxing architecture review](#t-175-gate-dynamic-poc-and-sanitizer-execution-on-sandboxing-architecture-review) | testing | blocked |
| T-176 | [Expand radar dimensions to 12 axes and redesign executive reports and dossiers](#t-176-expand-radar-dimensions-to-12-axes-and-redesign-executive-reports-and-dossiers) | review | done (2026-11-17, 4c9cb5ef2, docs/tasks/2026-11-17-t176-executive-report-dossier-and-12axis-radar.md) |
| T-177 | [Rebuild and register container images compile CodeQL packs and refresh Dagster pins](#t-177-rebuild-and-register-container-images-compile-codeql-packs-and-refresh-dagster-pins) | images | done (2026-11-17, docs/tasks/2026-11-17-t177-wsl-container-dagster-smoke-readiness.md) |
| T-178 | [Publish the delay-load imports of built Windows programs](#t-178-publish-the-delay-load-imports-of-built-windows-programs) | binary | open |
| T-179 | [Hide credentials that an excerpt shows only in part](#t-179-hide-credentials-that-an-excerpt-shows-only-in-part) | review | open |
| T-180 | [Hide credentials that model requests still show](#t-180-hide-credentials-that-model-requests-still-show) | review | open |
| T-182 | [Read adopted settings in the remaining jobs and reports](#t-182-read-adopted-settings-in-the-remaining-jobs-and-reports) | pipeline | open |
| T-183 | [Use one list of C and C++ file endings in review and reachability](#t-183-use-one-list-of-c-and-c-file-endings-in-review-and-reachability) | review | open |
| T-184 | [Decide what the implementation identity of a job is used for](#t-184-decide-what-the-implementation-identity-of-a-job-is-used-for) | pipeline | open |
| T-185 | [Name the identical binary when a debug-symbol lookup finds a duplicate](#t-185-name-the-identical-binary-when-a-debug-symbol-lookup-finds-a-duplicate) | evidence | open |
| T-186 | [Report gaps of the two older Lean jobs as records](#t-186-report-gaps-of-the-two-older-lean-jobs-as-records) | pipeline | open |
| T-187 | [Bring the OWASP provider test with 130 rows under ten seconds](#t-187-bring-the-owasp-provider-test-with-130-rows-under-ten-seconds) | review | open |
| T-188 | [Put the Lean rule files of the finding confirmation in the key of their first job](#t-188-put-the-lean-rule-files-of-the-finding-confirmation-in-the-key-of-their-first-job) | native | open |
| T-189 | [Bring the review-lane cases of the malformed-answer test under ten seconds](#t-189-bring-the-review-lane-cases-of-the-malformed-answer-test-under-ten-seconds) | testing | open |
| T-190 | [Rank remediation candidates of equal severity the same way in every run](#t-190-rank-remediation-candidates-of-equal-severity-the-same-way-in-every-run) | pipeline | open |
| T-191 | [Bring the unanswered earlier-failure test under ten seconds](#t-191-bring-the-unanswered-earlier-failure-test-under-ten-seconds) | testing | open |
| T-5000 | [Hunt packages reference their unit's context once](#t-5000-hunt-packages-reference-their-units-context-once) | review | in-progress |
| T-5001 | [Bound the run-wide pipeline log and stream its reporting consumers](#t-5001-bound-the-run-wide-pipeline-log-and-stream-its-reporting-consumers) | pipeline | open |
| T-5002 | [Bind OWASP finding packages to their obligations so a batch fits the model input budget](#t-5002-bind-owasp-finding-packages-to-their-obligations-so-a-batch-fits-the-model-input-budget) | review | done (2026-11-25, T-5002 entry) |
| T-5003 | [Dispatch OWASP validation only for rows with a supported obligation](#t-5003-dispatch-owasp-validation-only-for-rows-with-a-supported-obligation) | review | done (2026-11-21, 9e159ce52eb2a4dc1bb63a7257362c89ce8a8cf8; verified at 9841059dd380eac50f12fdf0002e1fa82787aff9) |
| T-5004 | [Make the OWASP job declare, read and report only what it uses](#t-5004-make-the-owasp-job-declare-read-and-report-only-what-it-uses) | pipeline | open |
| T-5005 | [Fingerprint OWASP shards with the guidance bundle the model actually received](#t-5005-fingerprint-owasp-shards-with-the-guidance-bundle-the-model-actually-received) | review | done (2026-11-21, 9e159ce52eb2a4dc1bb63a7257362c89ce8a8cf8; verified at 9841059dd380eac50f12fdf0002e1fa82787aff9) |
| T-5006 | [Carry OWASP verdict dispositions into leads and stop projecting unassessed rows into packages](#t-5006-carry-owasp-verdict-dispositions-into-leads-and-stop-projecting-unassessed-rows-into-packages) | review | open |
| T-5007 | [Reconcile OWASP documentation, role text and tool advertisement with the code](#t-5007-reconcile-owasp-documentation-role-text-and-tool-advertisement-with-the-code) | review | done (2026-11-21, 9e159ce52eb2a4dc1bb63a7257362c89ce8a8cf8; verified at 9841059dd380eac50f12fdf0002e1fa82787aff9) |
| T-5008 | [Collation pass: facet-tag first-party units before hunting and route the review on the tags](#t-5008-collation-pass-facet-tag-first-party-units-before-hunting-and-route-the-review-on-the-tags) | review | in-progress |
| T-5009 | [Project only assessed, subject-bound OWASP rows into control_evidence and package context](#t-5009-project-only-assessed-subject-bound-owasp-rows-into-control_evidence-and-package-context) | review | done (2026-11-21, 9e159ce52eb2a4dc1bb63a7257362c89ce8a8cf8; verified at 9841059dd380eac50f12fdf0002e1fa82787aff9) |
| T-5010 | [Publish per-component languages and frameworks from the target catalog](#t-5010-publish-per-component-languages-and-frameworks-from-the-target-catalog) | topology | open |
| T-5011 | [Attach routed ASVS controls as control_gap hunt obligations for web and API components](#t-5011-attach-routed-asvs-controls-as-control_gap-hunt-obligations-for-web-and-api-components) | review | open |
| T-5012 | [Publish a control-report projection and render the OWASP section of the final report](#t-5012-publish-a-control-report-projection-and-render-the-owasp-section-of-the-final-report) | review | open |
| T-5013 | [Per-language OWASP subject recognisers (alternative to T-5011, not in addition)](#t-5013-per-language-owasp-subject-recognisers-alternative-to-t-5011-not-in-addition) | review | open |
| T-5014 | [Partition OWASP independent review into cells and build the evidence resolver once](#t-5014-partition-owasp-independent-review-into-cells-and-build-the-evidence-resolver-once) | review | open |
| T-5015 | [Repair plans force a job whose dataset contract widened and revalidate its descendants](#t-5015-repair-plans-force-a-job-whose-dataset-contract-widened-and-revalidate-its-descendants) | pipeline | open |
| T-5016 | [Graph quality scorecard: first-party AST and symbol indexes cross-checked against CodeQL](#t-5016-graph-quality-scorecard-first-party-ast-and-symbol-indexes-cross-checked-against-codeql) | graph | open |
| T-5017 | [Classify network output sinks and make dataflow-path sink classification agree with sink sites](#t-5017-classify-network-output-sinks-and-make-dataflow-path-sink-classification-agree-with-sink-sites) | graph | open |
| T-5018 | [Configurable cppcheck profile: turn style, performance and portability checks off by default](#t-5018-configurable-cppcheck-profile-turn-style-performance-and-portability-checks-off-by-default) | scanners | open |
| T-5019 | [Smoke-run verification harness: did the run do the right thing and produce the right things](#t-5019-smoke-run-verification-harness-did-the-run-do-the-right-thing-and-produce-the-right-things) | testing | open |
| T-5020 | [Repair the five review unit tests broken by merge debt on main](#t-5020-repair-the-five-review-unit-tests-broken-by-merge-debt-on-main) | testing | done (2026-11-14, `scope.py` `evidence_map` ordering + review test/fixture repairs) |
| T-5021 | [Make the evidence-collection job unit test fast and green again](#t-5021-make-the-evidence-collection-job-unit-test-fast-and-green-again) | testing | done (2026-11-15, T-113 `job_evidence_collection` walk; 17 GB OSV host-feed copy eliminated, 98 unit cases in ~6–10 s) |
| T-5022 | [Dependency intelligence: native resolution proposals fail the response contract and the recordings cannot say why](#t-5022-dependency-intelligence-native-resolution-proposals-fail-the-response-contract-and-the-recordings-cannot-say-why) | pipeline | open |
| T-5023 | [Right-size red-team cell budgets: the lead lane spent its token cap on thinking and retrieval and raised no claim](#t-5023-right-size-red-team-cell-budgets-the-lead-lane-spent-its-token-cap-on-thinking-and-retrieval-and-raised-no-claim) | review | open |
| T-5024 | [The expand retrieval tool raises KeyError inside red-team cells and the ledger keeps no traceback](#t-5024-the-expand-retrieval-tool-raises-keyerror-inside-red-team-cells-and-the-ledger-keeps-no-traceback) | review | done (2026-11-15, claim-identity branch) |
| T-5025 | [Cluster lead units by enclosing symbol and sink line so one defect becomes one review package](#t-5025-cluster-lead-units-by-enclosing-symbol-and-sink-line-so-one-defect-becomes-one-review-package) | review | in-progress |
| T-5026 | [Repair the drifted end-to-end publish test in test_review_guidance_execution](#t-5026-repair-the-drifted-end-to-end-publish-test-in-test_review_guidance_execution) | testing | open |
| T-5027 | [Coalesce telemetry event fsyncs so lane units stop spending a fifth of their wall time in fsync](#t-5027-coalesce-telemetry-event-fsyncs-so-lane-units-stop-spending-a-fifth-of-their-wall-time-in-fsync) | review | in-progress |
| T-5028 | [Adjudicate each claim identity once and stop re-running timed-out red cells at full cost](#t-5028-adjudicate-each-claim-identity-once-and-stop-re-running-timed-out-red-cells-at-full-cost) | review | open |
| T-5029 | [Admit only critical and high leads to lane A; unknown severity enters through an assessment or becomes a named gap](#t-5029-admit-only-critical-and-high-leads-to-lane-a-unknown-severity-enters-through-an-assessment-or-becomes-a-named-gap) | review | in-progress |
| T-5030 | [Gate the hunt lane on admitted leads and bound its share of the review](#t-5030-gate-the-hunt-lane-on-admitted-leads-and-bound-its-share-of-the-review) | review | open |
| T-5031 | [Design triage-first, incremental and distributed review for million-line targets](#t-5031-design-triage-first-incremental-and-distributed-review-for-million-line-targets) | review | in-progress |
| T-5032 | [Repair the lead-coverage audit tests: the secret fixture yields no secret lead and job_dependency_intelligence lacks a lead decision](#t-5032-repair-the-lead-coverage-audit-tests-the-secret-fixture-yields-no-secret-lead-and-job_dependency_intelligence-lacks-a-lead-decision) | testing | open |
| T-5033 | [Run the analyse-then-verify measurement review on the cpp smoke target with the roles reduced by configuration](#t-5033-run-the-analyse-then-verify-measurement-review-on-the-cpp-smoke-target-with-the-roles-reduced-by-configuration) | review | in-progress |
| T-5034 | [Remove lane B from the inference review once the hunting producer exists](#t-5034-remove-lane-b-from-the-inference-review-once-the-hunting-producer-exists) | review | open |
| T-5035 | [Make the judge an escalation for disputed high and critical findings and the blue refuter opt-in](#t-5035-make-the-judge-an-escalation-for-disputed-high-and-critical-findings-and-the-blue-refuter-opt-in) | review | open |
| T-5036 | [Retain a bounded redacted copy of an unparseable model reply and find why blue cells produce them](#t-5036-retain-a-bounded-redacted-copy-of-an-unparseable-model-reply-and-find-why-blue-cells-produce-them) | review | open |
| T-5037 | [Route a lead package to a specialist persona through the rule-to-CWE crosswalk when its leads carry no CWE](#t-5037-route-a-lead-package-to-a-specialist-persona-through-the-rule-to-cwe-crosswalk-when-its-leads-carry-no-cwe) | review | done (2026-12-28, `persona-routing/2`) |
| T-5038 | [Find why a shared feed snapshot manifest no longer verifies after a run and keep replays of accepted reviews possible](#t-5038-find-why-a-shared-feed-snapshot-manifest-no-longer-verifies-after-a-run-and-keep-replays-of-accepted-reviews-possible) | pipeline | open |
| T-5039 | [Read build_outcome in the remaining language-build receipt consumers](#t-5039-read-build_outcome-in-the-remaining-language-build-receipt-consumers) | build | done (2026-11-20, 96ede4dfd80380b697efd3d57ce0444cc4dfbd67) |
| T-5040 | [Render the language-build outcome and gap-class counts in the final and telemetry reports](#t-5040-render-the-language-build-outcome-and-gap-class-counts-in-the-final-and-telemetry-reports) | pipeline | open |
| T-5041 | [Attribute attack-chain cell telemetry to its own step](#t-5041-attribute-attack-chain-cell-telemetry-to-its-own-step) | review | open |
| T-5042 | [Cover the attack-chain analyst in the guidance vocabulary parity tests](#t-5042-cover-the-attack-chain-analyst-in-the-guidance-vocabulary-parity-tests) | testing | open |
| T-5043 | [Repair the pre-existing tests/test_final_report.py failures and its over-budget module fixture](#t-5043-repair-the-pre-existing-teststest_final_reportpy-failures-and-its-over-budget-module-fixture) | testing | open |
| T-5044 | [Capture native build outputs as accepted artifacts when target enforcement is unproven](#t-5044-capture-native-build-outputs-as-accepted-artifacts-when-target-enforcement-is-unproven) | build | open |
| T-5045 | [Bind lead admission accounting through the final publication gate for the executive dimension chart](#t-5045-bind-lead-admission-accounting-through-the-final-publication-gate-for-the-executive-dimension-chart) | pipeline | open |
| T-5046 | [Report cve-bin-tool checker coverage gaps and scan static-library members](#t-5046-report-cve-bin-tool-checker-coverage-gaps-and-scan-static-library-members) | scanners | open |
| T-5047 | [Curate native advisory vendor confidence and populate purl2cpe](#t-5047-curate-native-advisory-vendor-confidence-and-populate-purl2cpe) | data | open |
| T-5048 | [Join CPE-range advisory facts to NVD first instead of requiring an OSV identity](#t-5048-join-cpe-range-advisory-facts-to-nvd-first-instead-of-requiring-an-osv-identity) | pipeline | open |
| T-5049 | [Index cve_range by product in the cve-bin-tool database build](#t-5049-index-cve_range-by-product-in-the-cve-bin-tool-database-build) | data | open |
| T-5050 | [Corroborate header version macros and derive generic PURLs without a model plan](#t-5050-corroborate-header-version-macros-and-derive-generic-purls-without-a-model-plan) | pipeline | open |
| T-5051 | [Tag the review-signal sink rules with CWEs and rank the CodeQL and clang format-string rows by impact](#t-5051-tag-the-review-signal-sink-rules-with-cwes-and-rank-the-codeql-and-clang-format-string-rows-by-impact) | scanners | open |
| T-5052 | [Carry claim re-homing on the finding package and list unit symbols as package entities](#t-5052-carry-claim-re-homing-on-the-finding-package-and-list-unit-symbols-as-package-entities) | review | open |
| T-5053 | [Investigate the budget clock regression flake in the team-handler dispatch tests](#t-5053-investigate-the-budget-clock-regression-flake-in-the-team-handler-dispatch-tests) | testing | open |
| T-5054 | [Smoke scorecard follow-ups: chains, unmatched reports, key spans, table widths](#t-5054-smoke-scorecard-follow-ups-chains-unmatched-reports-key-spans-table-widths) | testing | open |
| T-5055 | [Decide a distinct model for independent verification so ship-block and chain verification can complete](#t-5055-decide-a-distinct-model-for-independent-verification-so-ship-block-and-chain-verification-can-complete) | review | done (2026-12-16, feat/audit-remediation — distinct blue_team_refuter and independent_verifier models in profiles/prod.toml and fast-triage profiles; builds on 0f849cdb) |
| T-5056 | [Attribute the remaining pre-existing unit failures outside T-5043](#t-5056-attribute-the-remaining-pre-existing-unit-failures-outside-t-5043) | testing | open |
| T-5057 | [Make hunters give a usable proof-of-trigger basis on claims they affirm](#t-5057-make-hunters-give-a-usable-proof-of-trigger-basis-on-claims-they-affirm) | review | open |
| T-5058 | [Record campaign cell runtime and coverage in a hunting ledger](#t-5058-record-campaign-cell-runtime-and-coverage-in-a-hunting-ledger) | review | open |
| T-5059 | [Give the hunt planner a bounded threat catalog in the attack-surface brief](#t-5059-give-the-hunt-planner-a-bounded-threat-catalog-in-the-attack-surface-brief) | review | open |
| T-5060 | [Fix the hunt view's labels for unit leads, sinks and entries](#t-5060-fix-the-hunt-views-labels-for-unit-leads-sinks-and-entries) | testing | open |
| T-5061 | [Derive scanner-rule weakness classes from rule CWE declarations instead of a hand table](#t-5061-derive-scanner-rule-weakness-classes-from-rule-cwe-declarations-instead-of-a-hand-table) | review | open |
| T-5062 | [Bound the finding package body size and record the trim](#t-5062-bound-the-finding-package-body-size-and-record-the-trim) | review | open |
| T-5063 | [Declare the OWASP workbench parser identities in the job contract](#t-5063-declare-the-owasp-workbench-parser-identities-in-the-job-contract) | review | open |
| T-5064 | [Bring the publish-handler lineage test under the 10 s unit budget](#t-5064-bring-the-publish-handler-lineage-test-under-the-10-s-unit-budget) | testing | open |
| T-5065 | [Make the OWASP evidence budget a setting and narrow the C error-path recogniser](#t-5065-make-the-owasp-evidence-budget-a-setting-and-narrow-the-c-error-path-recogniser) | review | open |
| T-5066 | [Find the hang in the worker-precomputed downstream test](#t-5066-find-the-hang-in-the-worker-precomputed-downstream-test) | testing | open |
| T-5067 | [Recognise K&R and macro-wrapped C function definitions in the C/C++ OWASP subjects](#t-5067-recognise-kr-and-macro-wrapped-c-function-definitions-in-the-cc-owasp-subjects) | review | open |
| T-5068 | [Score attack chains and list unmatched reports in the smoke scorecard](#t-5068-score-attack-chains-and-list-unmatched-reports-in-the-smoke-scorecard) | testing | open |
| T-5069 | [Correct the cpp smoke answer key: cjson 1.7.17 is affected and FX-C2 overlaps TP-C3](#t-5069-correct-the-cpp-smoke-answer-key-cjson-1717-is-affected-and-fx-c2-overlaps-tp-c3) | testing | open |
| T-5070 | [Cover secret leads and the budget clock in unit tests](#t-5070-cover-secret-leads-and-the-budget-clock-in-unit-tests) | testing | open |
| T-5071 | [Grow the cpp smoke corpus with vulnerabilities and look-alikes across the radar dimensions](#t-5071-grow-the-cpp-smoke-corpus-with-vulnerabilities-and-look-alikes-across-the-radar-dimensions) | testing | open |
| T-5072 | [Retain provider stderr on cli_exit review-lane failures](#t-5072-retain-provider-stderr-on-cli_exit-review-lane-failures) | review | open |
| T-5073 | [Bound OWASP part multiplication after request batching](#t-5073-bound-owasp-part-multiplication-after-request-batching) | review | open |
| T-5074 | [Reject a renamed library per candidate, not per curation batch](#t-5074-reject-a-renamed-library-per-candidate-not-per-curation-batch) | native | open |
| T-5075 | [Collapse duplicate native dependency candidates before curation](#t-5075-collapse-duplicate-native-dependency-candidates-before-curation) | native | open |
| T-5076 | [Fix the failing benign-source counterevidence OWASP test](#t-5076-fix-the-failing-benign-source-counterevidence-owasp-test) | testing | open |
| T-5077 | [Validate common-reference namespaces once, at retention time](#t-5077-validate-common-reference-namespaces-once-at-retention-time) | evidence | open |
| T-5078 | [Resolve the misleading-output items of the run 0003 and 0004 audits](#t-5078-resolve-the-misleading-output-items-of-the-run-0003-and-0004-audits) | pipeline | open |
| T-5079 | [Size model output caps so thinking tokens do not fail OWASP, PoC and validation calls](#t-5079-size-model-output-caps-so-thinking-tokens-do-not-fail-owasp-poc-and-validation-calls) | review | open |
| T-001 | [Finish OWASP acceptance beyond bounded static assessment](#t-001-finish-owasp-acceptance-beyond-bounded-static-assessment) | scanners | open |
| T-002 | [Hook up Lua game-security rule scanning](#t-002-hook-up-lua-game-security-rule-scanning) | scanners | open |
| T-003 | [Complete the Linux execution vertical before expanding platforms](#t-003-complete-the-linux-execution-vertical-before-expanding-platforms) | build | open |
| T-004 | [Implement conditional build-capture controls](#t-004-implement-conditional-build-capture-controls) | build | open |
| T-005 | [Scale native acceptance from fixtures to a game-sized build](#t-005-scale-native-acceptance-from-fixtures-to-a-game-sized-build) | build | open |
| T-006 | [Add Windows and large native-build coverage after the Linux acceptance gate](#t-006-add-windows-and-large-native-build-coverage-after-the-linux-acceptance-gate) | windows | open |
| T-007 | [Add Android, iOS, and Unity application coverage](#t-007-add-android-ios-and-unity-application-coverage) | mobile | open |
| T-008 | [Close the SEI CERT rule-pack execution and coverage gaps](#t-008-close-the-sei-cert-rule-pack-execution-and-coverage-gaps) | scanners | open |
| T-009 | [Add `grype_db_sync` to `job_third_party_data_sync`](#t-009-add-grype_db_sync-to-job_third_party_data_sync) | data | done (2026-11-12, docs/operations/third-party-data-sync.md) |
| T-010 | [Optimize produced-artifact Grype without reducing coverage](#t-010-optimize-produced-artifact-grype-without-reducing-coverage) | scanners | open |
| T-011 | [Summarize installed dependencies for the remaining ecosystems](#t-011-summarize-installed-dependencies-for-the-remaining-ecosystems) | data | open |
| T-012 | [Follow-ups from the scanner launch reduction](#t-012-follow-ups-from-the-scanner-launch-reduction) | scanners | open |
| T-013 | [Match OSV advisories against the snapshot's own index](#t-013-match-osv-advisories-against-the-snapshots-own-index) | data | open |
| T-014 | [Measure and extend seeded CodeQL neighborhoods](#t-014-measure-and-extend-seeded-codeql-neighborhoods) | codeql | open |
| T-015 | [Validate and measure dataflow-bounded package slices](#t-015-validate-and-measure-dataflow-bounded-package-slices) | codeql | open |
| T-016 | [Measure and extend seeded Clang neighborhoods](#t-016-measure-and-extend-seeded-clang-neighborhoods) | native | open |
| T-017 | [Close the remaining CodeQL platform and accepted-build gaps](#t-017-close-the-remaining-codeql-platform-and-accepted-build-gaps) | codeql | open |
| T-018 | [Make CodeQL database throughput tunable end to end](#t-018-make-codeql-database-throughput-tunable-end-to-end) | codeql | open |
| T-019 | [Define and test the CodeQL checkpoint identity matrix](#t-019-define-and-test-the-codeql-checkpoint-identity-matrix) | codeql | open |
| T-020 | [Graph modes: aliases, slices, type layouts, buffer bounds, sink CFG context](#t-020-graph-modes-aliases-slices-type-layouts-buffer-bounds-sink-cfg-context) | graph | open |
| T-021 | [Joern bounded export and acceptance](#t-021-joern-bounded-export-and-acceptance) | graph | done (2026-11-17, superseded by T-168 and T-169 universal Tree-sitter and CodeQL CPG and CFG) |
| T-022 | [Evaluate additional Joern language frontends](#t-022-evaluate-additional-joern-language-frontends) | graph | done (2026-11-17, superseded by T-168 and T-169 universal Tree-sitter and CodeQL CPG and CFG) |
| T-023 | [Scale the clangd symbol index](#t-023-scale-the-clangd-symbol-index) | native | open |
| T-024 | [Replace the Python build-capture tool wrapper with a static Go binary](#t-024-replace-the-python-build-capture-tool-wrapper-with-a-static-go-binary) | build | open |
| T-025 | [Prove and extend the dataflow lane; build the contract and deployment lanes](#t-025-prove-and-extend-the-dataflow-lane-build-the-contract-and-deployment-lanes) | graph | open |
| T-026 | [Acquire dynamic execution evidence](#t-026-acquire-dynamic-execution-evidence) | evidence | open |
| T-027 | [Add Perforce history to source history analysis](#t-027-add-perforce-history-to-source-history-analysis) | history | in-progress |
| T-028 | [Consider following Git submodules in source history analysis](#t-028-consider-following-git-submodules-in-source-history-analysis) | history | open |
| T-029 | [Finish deferred source history signals](#t-029-finish-deferred-source-history-signals) | history | open |
| T-030 | [Extend change-context analysis](#t-030-extend-change-context-analysis) | history | open |
| T-031 | [Narrow review-prioritization approximations](#t-031-narrow-review-prioritization-approximations) | review | open |
| T-032 | [Wire binary decompilation publications into a review](#t-032-wire-binary-decompilation-publications-into-a-review) | binary | open |
| T-033 | [Decide how to assert correctness for large query-set jobs](#t-033-decide-how-to-assert-correctness-for-large-query-set-jobs) | testing | open |
| T-034 | [Host a dependency proxy so builds can run without external egress](#t-034-host-a-dependency-proxy-so-builds-can-run-without-external-egress) | images | open |
| T-5080 | [Admit alternate CPG in every consuming review contract](#t-5080-admit-alternate-cpg-in-every-consuming-review-contract) | graph | done (2026-11-19, 9efede41a4ab1e1bb5984cc89a5976a224a331ec) |
| T-5081 | [Admit querying guidance from trusted job wiring](#t-5081-admit-querying-guidance-from-trusted-job-wiring) | review | done (2026-11-19, d492b21b0d7736441a1cb41ca728a6f534235d62) |
| T-5082 | [Read the accepted dependency task key in OpenVEX](#t-5082-read-the-accepted-dependency-task-key-in-openvex) | evidence | done (2026-11-19, f9f04585ac12449328be849cce45d57d3ffe126a) |
| T-5083 | [Separate validation execution receipts from source custody and expected compile failures](#t-5083-separate-validation-execution-receipts-from-source-custody-and-expected-compile-failures) | review | done (2026-11-19, 9d141ce1135406d4bf19657c420cefaaa3b70ade) |
| T-5084 | [Keep composite priority scores and consumer ordering coherent](#t-5084-keep-composite-priority-scores-and-consumer-ordering-coherent) | review | done (2026-11-19, 01c540f59ab5ff109000179bad40ee49872cde32) |
| T-5085 | [Rank remediation from the actual accepted finding projection](#t-5085-rank-remediation-from-the-actual-accepted-finding-projection) | review | done (2026-11-19, 7cc5c7c564f0081afb4d3eb94ff6488dae74e0bd) |
| T-5086 | [Render dossier claims only from explicit accepted evidence](#t-5086-render-dossier-claims-only-from-explicit-accepted-evidence) | review | done (2026-11-19, 7ccbafbb4f72604498c25750f74fd9d3d5a34043) |
| T-5087 | [Render accepted patches and validation tiers truthfully](#t-5087-render-accepted-patches-and-validation-tiers-truthfully) | review | done (2026-11-19, 7ccbafbb4f72604498c25750f74fd9d3d5a34043) |
| T-5088 | [Derive report coverage and chain dimensions from certified evidence](#t-5088-derive-report-coverage-and-chain-dimensions-from-certified-evidence) | review | done (2026-11-19, 38707646255ff5122caca9498989847dade2b02e) |
| T-5089 | [Preserve certified chain severity and dossier availability in executive output](#t-5089-preserve-certified-chain-severity-and-dossier-availability-in-executive-output) | review | done (2026-11-19, 7dd477153cf5aedd2183755c7393b3230a5797b6) |
| T-5090 | [Require real header release evidence for dependency versions](#t-5090-require-real-header-release-evidence-for-dependency-versions) | evidence | done (2026-11-19, b577faf8fe20300ec0572a1e6780dbdf26b6b350) |
| T-5091 | [Bind advisory reachability to exact package symbols and bounded call sites](#t-5091-bind-advisory-reachability-to-exact-package-symbols-and-bounded-call-sites) | evidence | done (2026-11-19, 874b13235ffcc340072489cda97da1840d372e2a) |
| T-5092 | [Preserve clangd call occurrences locations and coverage](#t-5092-preserve-clangd-call-occurrences-locations-and-coverage) | graph | done (2026-11-19, 0c37a8bb505c4f9b6049350002368f86f8d18261) |
| T-5093 | [Preserve overload linkage and exact AST source identities](#t-5093-preserve-overload-linkage-and-exact-ast-source-identities) | graph | done (2026-11-19, 081722277a076f38db3b95082611c343ee430bc9) |
| T-5094 | [Preserve failed and partial compiled-analysis outcomes through reuse](#t-5094-preserve-failed-and-partial-compiled-analysis-outcomes-through-reuse) | graph | done (2026-11-19, b098c02682352a487da5265ab1426c5b5d66bab0) |
| T-5095 | [Preserve full-mode control flow under presentation and AST filtering bounds](#t-5095-preserve-full-mode-control-flow-under-presentation-and-ast-filtering-bounds) | graph | done (2026-11-19, b098c02682352a487da5265ab1426c5b5d66bab0) |
| T-5096 | [Retain accepted native link source and compile-directory context](#t-5096-retain-accepted-native-link-source-and-compile-directory-context) | build | done (2026-11-19, b098c02682352a487da5265ab1426c5b5d66bab0) |
| T-5097 | [Select header seeds and enforce actual include-read budgets](#t-5097-select-header-seeds-and-enforce-actual-include-read-budgets) | graph | done (2026-11-19, a6a46b517a7965a53d62b39256f01f07ab09008d) |
| T-5098 | [Preserve alternate graph symbol kinds identities and disputed evidence](#t-5098-preserve-alternate-graph-symbol-kinds-identities-and-disputed-evidence) | graph | done (2026-11-19, a4a68abcbab037514c0a0e5f81cba3b75a5401d7) |
| T-5099 | [Keep alternate graph storage immutable and traversal honestly bounded](#t-5099-keep-alternate-graph-storage-immutable-and-traversal-honestly-bounded) | graph | done (2026-11-19, a4a68abcbab037514c0a0e5f81cba3b75a5401d7) |
| T-5100 | [Preserve artifact index content and unambiguous relationship identities](#t-5100-preserve-artifact-index-content-and-unambiguous-relationship-identities) | evidence | done (2026-11-19, 0c613e7e3b4bf06f16d021b2a9b7cce5aff9850e) |
| T-5101 | [Validate artifact scanner native selectors output shapes and staging custody](#t-5101-validate-artifact-scanner-native-selectors-output-shapes-and-staging-custody) | scanners | done (2026-11-19, fdee874d3625f01514d55ed77ecc2e7aaa565ab0) |
| T-5102 | [Bound artifact scan reads and guarantee archive parser progress](#t-5102-bound-artifact-scan-reads-and-guarantee-archive-parser-progress) | scanners | done (2026-11-19, bc4ae5fc78b3e10192ac12759d94d93d1538cfe0) |
| T-5103 | [Recognize imported Wasm features and universal Mach-O format correctly](#t-5103-recognize-imported-wasm-features-and-universal-mach-o-format-correctly) | binary | done (2026-11-19, 0d1be7b45444d50fe0f274611e695094e2668a03) |
| T-5104 | [Deliver artifact risks without losing identity or inventing severity](#t-5104-deliver-artifact-risks-without-losing-identity-or-inventing-severity) | review | done (2026-11-19, 0d1be7b45444d50fe0f274611e695094e2668a03) |
| T-5105 | [Bind artifact scan indexes to immutable result content](#t-5105-bind-artifact-scan-indexes-to-immutable-result-content) | evidence | done (2026-11-19, 0d1be7b45444d50fe0f274611e695094e2668a03) |
| T-5106 | [Resolve binary external references and real pseudo-C call sites](#t-5106-resolve-binary-external-references-and-real-pseudo-c-call-sites) | binary | done (2026-11-19, 89485b4c9578aba7a9895ac33a0569c1e17509a9) |
| T-5107 | [Report stored binary relationships and truncated evidence accurately](#t-5107-report-stored-binary-relationships-and-truncated-evidence-accurately) | binary | done (2026-11-19, 89485b4c9578aba7a9895ac33a0569c1e17509a9) |
| T-5108 | [Preserve shell dialect and uncertainty under environment bounds](#t-5108-preserve-shell-dialect-and-uncertainty-under-environment-bounds) | build | done (2026-11-19, 49a9d98df10f1da14bb47e705c80ade48838999a) |
| T-5109 | [Reconstruct build iterations and preserve current failure context](#t-5109-reconstruct-build-iterations-and-preserve-current-failure-context) | build | done (2026-11-19, 083f216e12b0eed9aa0e9cb86548bf7002545416) |
| T-5110 | [Read manual build transaction requests before unrelated checkout requirements](#t-5110-read-manual-build-transaction-requests-before-unrelated-checkout-requirements) | build | done (2026-11-19, 083f216e12b0eed9aa0e9cb86548bf7002545416) |
| T-5111 | [Validate native product bytes against declared product kind](#t-5111-validate-native-product-bytes-against-declared-product-kind) | build | done (2026-11-19, 083f216e12b0eed9aa0e9cb86548bf7002545416) |
| T-5112 | [Retain unknown review state bounded hunks and unique change churn](#t-5112-retain-unknown-review-state-bounded-hunks-and-unique-change-churn) | history | done (2026-11-19, 8ab58ca676257f337cee31bd18ca1a6dba60142d) |
| T-5113 | [Preserve function identity through change-priority consumption](#t-5113-preserve-function-identity-through-change-priority-consumption) | review | done (2026-11-19, 8ab58ca676257f337cee31bd18ca1a6dba60142d) |
| T-5114 | [Reject incomplete CI scanner output and bound reads before execution](#t-5114-reject-incomplete-ci-scanner-output-and-bound-reads-before-execution) | scanners | done (2026-11-19, fb969549b24fb7d733622a9031d5038a1cd874be) |
| T-5115 | [Honor CI provider tool framework and identity settings](#t-5115-honor-ci-provider-tool-framework-and-identity-settings) | scanners | done (2026-11-19, fb969549b24fb7d733622a9031d5038a1cd874be) |
| T-5116 | [Preserve exact CI locations and real job hierarchy](#t-5116-preserve-exact-ci-locations-and-real-job-hierarchy) | scanners | done (2026-11-20, b41d62d0e1be972789eea1bd6500cba1bd095dfc) |
| T-5117 | [Replay static analysis in the accepted compile working directory](#t-5117-replay-static-analysis-in-the-accepted-compile-working-directory) | graph | done (2026-11-20, 39c905cad22774c00a7dfa35226e52697d3ab9be) |
| T-5118 | [Preserve bounded resolving Clang diagnostic traces and valid spans](#t-5118-preserve-bounded-resolving-clang-diagnostic-traces-and-valid-spans) | graph | done (2026-11-20, 39c905cad22774c00a7dfa35226e52697d3ab9be) |
| T-5119 | [Distinguish failed unsupported and missing Clang scopes](#t-5119-distinguish-failed-unsupported-and-missing-clang-scopes) | graph | done (2026-11-20, 97da81467f706f82b45d150c2f17d00143595380) |
| T-5120 | [Retain missing-build and per-scope CodeQL coverage decisions](#t-5120-retain-missing-build-and-per-scope-codeql-coverage-decisions) | codeql | done (2026-11-20, 583b25283ed5485b0230a87892504ca23d57d359) |
| T-5121 | [Preserve meaningful leading dots in CodeQL source paths](#t-5121-preserve-meaningful-leading-dots-in-codeql-source-paths) | codeql | done (2026-11-20, 583b25283ed5485b0230a87892504ca23d57d359) |
| T-5122 | [Return scoped CodeQL export timeout outcomes without KeyError](#t-5122-return-scoped-codeql-export-timeout-outcomes-without-keyerror) | codeql | done (2026-11-20, 583b25283ed5485b0230a87892504ca23d57d359) |
| T-5123 | [Normalize only selected CPG facts with stable identities and parse gaps](#t-5123-normalize-only-selected-cpg-facts-with-stable-identities-and-parse-gaps) | graph | done (2026-11-20, eadf2c800980733179d5cfbbff8fcb5aa84456e3) |
| T-5124 | [Do not cache failed CPG exports or retain failed intermediates](#t-5124-do-not-cache-failed-cpg-exports-or-retain-failed-intermediates) | graph | done (2026-11-20, eadf2c800980733179d5cfbbff8fcb5aa84456e3) |
| T-5125 | [Preserve debug range lookup bounds and public-only PDB symbols](#t-5125-preserve-debug-range-lookup-bounds-and-public-only-pdb-symbols) | binary | done (2026-11-20, e9db4656b905f985262ded943a4b2a84d409ae6e) |
| T-5126 | [Preserve package coordinates across dependency consumers](#t-5126-preserve-package-coordinates-across-dependency-consumers) | evidence | done (2026-11-19, dfe9e91ff22fd14963f1ac126cf4ca671fa5302d) |
| T-5127 | [Fingerprint dependency reachability and its advisory snapshot](#t-5127-fingerprint-dependency-reachability-and-its-advisory-snapshot) | evidence | done (2026-11-19, 023cb1e007f610c2bca289dd11e15d2020354a60) |
| T-5128 | [Align dependency input requirements with actual required reads](#t-5128-align-dependency-input-requirements-with-actual-required-reads) | pipeline | done (2026-11-19, 023cb1e007f610c2bca289dd11e15d2020354a60) |
| T-5129 | [Read real catalog documents once with custody and parse gaps](#t-5129-read-real-catalog-documents-once-with-custody-and-parse-gaps) | evidence | done (2026-11-19, 4f0e40aa655e2a8bc2b16ab2ef475ee430e90da3) |
| T-5130 | [Preserve route-local guards authentication methods and operation context](#t-5130-preserve-route-local-guards-authentication-methods-and-operation-context) | evidence | done (2026-11-19, 4f0e40aa655e2a8bc2b16ab2ef475ee430e90da3) |
| T-5131 | [Deliver document drift through the actual inference retrieval path](#t-5131-deliver-document-drift-through-the-actual-inference-retrieval-path) | review | done (2026-11-19, bf0833cc7644a18ea01e3626d95b41e03ef92cac) |
| T-5132 | [Treat parseable scanner error documents as coverage failures](#t-5132-treat-parseable-scanner-error-documents-as-coverage-failures) | scanners | done (2026-11-19, 4c26abe1dc3756e51ab1d43f1517bbc54e2e0cad) |
| T-5133 | [Corroborate before caps with order-independent evidence clustering](#t-5133-corroborate-before-caps-with-order-independent-evidence-clustering) | scanners | done (2026-11-19, 4c26abe1dc3756e51ab1d43f1517bbc54e2e0cad) |
| T-5134 | [Keep scanner submission scope and full coverage counts truthful](#t-5134-keep-scanner-submission-scope-and-full-coverage-counts-truthful) | scanners | done (2026-11-19, 4c26abe1dc3756e51ab1d43f1517bbc54e2e0cad) |
| T-5135 | [Read retained corroboration payloads rather than stripped control fields](#t-5135-read-retained-corroboration-payloads-rather-than-stripped-control-fields) | review | done (2026-11-19, bf0833cc7644a18ea01e3626d95b41e03ef92cac) |
| T-5136 | [Bind every verified unit context into the durable publication snapshot](#t-5136-bind-every-verified-unit-context-into-the-durable-publication-snapshot) | evidence | done (2026-11-19, bca9e61c66c9a529155dc5177959d90004788bc9) |
| T-5137 | [Reject contradictory certified buckets and counts](#t-5137-reject-contradictory-certified-buckets-and-counts) | evidence | done (2026-11-19, bca9e61c66c9a529155dc5177959d90004788bc9) |
| T-5138 | [Export only evidence-backed SARIF flows fixes classifications and severity](#t-5138-export-only-evidence-backed-sarif-flows-fixes-classifications-and-severity) | review | done (2026-11-19, 9586762a38875517b0ab20652839d99581dee20f) |
| T-5139 | [Carry certified reachable supply-chain facts into the report](#t-5139-carry-certified-reachable-supply-chain-facts-into-the-report) | review | done (2026-11-19, e80e099908d74e4f1fca7714c8bcd99e7dce76ce) |
| T-5140 | [Conserve report bounds completion metrics and renderer outcomes](#t-5140-conserve-report-bounds-completion-metrics-and-renderer-outcomes) | review | done (2026-11-19, e80e099908d74e4f1fca7714c8bcd99e7dce76ce) |
| T-5141 | [Update only active required image pins by default](#t-5141-update-only-active-required-image-pins-by-default) | images | done (2026-11-21, b6b50202eabe1cc13c70570be50cb37e66030164; verified at f8afa77480ca0065278ec0abde7b3916db764abd) |
| T-5142 | [Verify declared preinstalled CodeQL runtime identities at readiness](#t-5142-verify-declared-preinstalled-codeql-runtime-identities-at-readiness) | images | done (2026-11-21, b6b50202eabe1cc13c70570be50cb37e66030164 and f8afa77480ca0065278ec0abde7b3916db764abd) |
| T-5143 | [Honor evidence request wire shapes and zero retrieval budgets](#t-5143-honor-evidence-request-wire-shapes-and-zero-retrieval-budgets) | review | done (2026-11-19, d6e7b56c398525abe058d8d06b7a6143994e18a1) |
| T-5144 | [Require verifier blindness evidence for independent confirmation](#t-5144-require-verifier-blindness-evidence-for-independent-confirmation) | review | done (2026-11-19, c1343965c1af975f7cb786e2657c852b099c9823) |
| T-5145 | [Keep failed judges distinct from intentionally not-convened judges](#t-5145-keep-failed-judges-distinct-from-intentionally-not-convened-judges) | review | done (2026-11-19, a588fa2247a2c4eb743753a7d84973bf1a6f0ff2) |
| T-5146 | [Honor disabled model profiles throughout inference dispatch](#t-5146-honor-disabled-model-profiles-throughout-inference-dispatch) | review | done (2026-11-19, a588fa2247a2c4eb743753a7d84973bf1a6f0ff2) |
| T-5147 | [Publish JVM provenance and invalidate changed command indexes](#t-5147-publish-jvm-provenance-and-invalidate-changed-command-indexes) | build | done (2026-11-19, ee2c095f1622c281ad87b10b34bd8f972c2da46f) |
| T-5148 | [Honor Rust metadata and dotnet PHP build policies](#t-5148-honor-rust-metadata-and-dotnet-php-build-policies) | build | done (2026-11-19, ee2c095f1622c281ad87b10b34bd8f972c2da46f) |
| T-5149 | [Keep identical compiler argv distinct across working directories](#t-5149-keep-identical-compiler-argv-distinct-across-working-directories) | build | done (2026-11-19, ee2c095f1622c281ad87b10b34bd8f972c2da46f) |
| T-5150 | [Apply configured diagnostic tail bounds to every build family](#t-5150-apply-configured-diagnostic-tail-bounds-to-every-build-family) | build | done (2026-11-19, ee2c095f1622c281ad87b10b34bd8f972c2da46f) |
| T-5151 | [Preserve dependency OpenVEX identity gaps nullable coordinates and telemetry](#t-5151-preserve-dependency-openvex-identity-gaps-nullable-coordinates-and-telemetry) | evidence | done (2026-11-19, 3dd3c1f441148caf3361796daf7897e847d4a198) |
| T-5152 | [Enforce dependency result and aggregate OpenVEX input bounds](#t-5152-enforce-dependency-result-and-aggregate-openvex-input-bounds) | evidence | done (2026-11-19, 3dd3c1f441148caf3361796daf7897e847d4a198) |
| T-5153 | [Reject malformed OWASP model field types within the bounded cell](#t-5153-reject-malformed-owasp-model-field-types-within-the-bounded-cell) | review | done (2026-11-19, 033ef93d037e2a07389beef76c809275d7abf8f5) |
| T-5154 | [Conserve OWASP dispatch and characterization gap accounting](#t-5154-conserve-owasp-dispatch-and-characterization-gap-accounting) | review | done (2026-11-19, 033ef93d037e2a07389beef76c809275d7abf8f5) |
| T-5155 | [Accept resolving OWASP prerequisite citations and adverse qualifications](#t-5155-accept-resolving-owasp-prerequisite-citations-and-adverse-qualifications) | review | done (2026-11-19, 033ef93d037e2a07389beef76c809275d7abf8f5) |
| T-5156 | [Make workbench filters retrieve finding-package records](#t-5156-make-workbench-filters-retrieve-finding-package-records) | review | done (2026-11-21, 9e159ce52eb2a4dc1bb63a7257362c89ce8a8cf8; verified at 9841059dd380eac50f12fdf0002e1fa82787aff9) |
| T-5157 | [Resolve bounded PoC declarations from the correct accepted build](#t-5157-resolve-bounded-poc-declarations-from-the-correct-accepted-build) | review | done (2026-11-19, e5cc0b31a47de2447c3d9a7ed6e7bdb39b224d2b) |
| T-5158 | [Validate actual PoC calls bounds numeric triggers and denied names](#t-5158-validate-actual-poc-calls-bounds-numeric-triggers-and-denied-names) | review | done (2026-11-19, 77d228461b7a2ee344cef5587b26ad387a4d2761) |
| T-5159 | [Bound PoC briefs and retain nested compile qualifications](#t-5159-bound-poc-briefs-and-retain-nested-compile-qualifications) | review | done (2026-11-19, e5cc0b31a47de2447c3d9a7ed6e7bdb39b224d2b) |
| T-5160 | [Bind hardening conclusions to the exact binary command and evidence](#t-5160-bind-hardening-conclusions-to-the-exact-binary-command-and-evidence) | evidence | done (2026-11-19, 1bad89cb4bbb8dd813f5b12826109f3e53d92b31) |
| T-5161 | [Keep post-build shards immutable and rejected artifact hashes rejected](#t-5161-keep-post-build-shards-immutable-and-rejected-artifact-hashes-rejected) | evidence | done (2026-11-19, 1bad89cb4bbb8dd813f5b12826109f3e53d92b31) |
| T-5162 | [Reject error-shaped post-build model assessments](#t-5162-reject-error-shaped-post-build-model-assessments) | review | done (2026-11-19, 1bad89cb4bbb8dd813f5b12826109f3e53d92b31) |
| T-5163 | [Interpret PE Mach-O and truncated ELF protection evidence correctly](#t-5163-interpret-pe-mach-o-and-truncated-elf-protection-evidence-correctly) | binary | done (2026-11-19, 1bad89cb4bbb8dd813f5b12826109f3e53d92b31) |
| T-5164 | [Index duplicate profile content without conflicting source identities](#t-5164-index-duplicate-profile-content-without-conflicting-source-identities) | evidence | done (2026-11-19, 7834895251763484c3098da73318c8ebe97f8256) |
| T-5165 | [Preserve Callgrind perf LLVM and UTF-8 profile semantics](#t-5165-preserve-callgrind-perf-llvm-and-utf-8-profile-semantics) | evidence | done (2026-11-19, 7834895251763484c3098da73318c8ebe97f8256) |
| T-5166 | [Route profile queries and retain source attribution and gaps](#t-5166-route-profile-queries-and-retain-source-attribution-and-gaps) | evidence | done (2026-11-19, 7834895251763484c3098da73318c8ebe97f8256) |
| T-5167 | [Keep canonical CMake build directories and output requirements aligned](#t-5167-keep-canonical-cmake-build-directories-and-output-requirements-aligned) | build | done (2026-11-19, aeb53814124562953ed5c4e77f2d9a681c67209e) |
| T-5168 | [Admit reusable native planning records without invented image bindings](#t-5168-admit-reusable-native-planning-records-without-invented-image-bindings) | build | done (2026-11-19, aeb53814124562953ed5c4e77f2d9a681c67209e) |
| T-5169 | [Handle absent optional builds without sticky admission violations](#t-5169-handle-absent-optional-builds-without-sticky-admission-violations) | review | done (2026-11-19, 3dce5c2ff5b907536058dcbd90394fc36e9dae24) |
| T-5170 | [Retain discovered source gaps when remediation writing fails](#t-5170-retain-discovered-source-gaps-when-remediation-writing-fails) | review | done (2026-11-19, 3dce5c2ff5b907536058dcbd90394fc36e9dae24) |
| T-5171 | [Preserve bounded validation source and exact build working-directory context](#t-5171-preserve-bounded-validation-source-and-exact-build-working-directory-context) | review | done (2026-11-19, 6bb90ba113133bf67f484ba76c621ab10c3315ba) |
| T-5172 | [Apply valid C++ patches and unified diffs without lexical misclassification](#t-5172-apply-valid-c-patches-and-unified-diffs-without-lexical-misclassification) | review | done (2026-11-19, 6bb90ba113133bf67f484ba76c621ab10c3315ba) |
| T-5173 | [Preserve failed CodeQL language coverage in review indexes](#t-5173-preserve-failed-codeql-language-coverage-in-review-indexes) | evidence | done (2026-11-20, 177965e7ff284390dbc620bc05ecdf683b5e3b43) |
| T-5174 | [Bound review-index relations facts and threat retrieval without corrupting totals](#t-5174-bound-review-index-relations-facts-and-threat-retrieval-without-corrupting-totals) | evidence | done (2026-11-20, 177965e7ff284390dbc620bc05ecdf683b5e3b43) |
| T-5175 | [Build OWASP inventory from the admitted publication rather than a floating pointer](#t-5175-build-owasp-inventory-from-the-admitted-publication-rather-than-a-floating-pointer) | evidence | done (2026-11-20, 177965e7ff284390dbc620bc05ecdf683b5e3b43) |
| T-5176 | [Retain package gaps qualifications and scoped artifact grants](#t-5176-retain-package-gaps-qualifications-and-scoped-artifact-grants) | review | done (2026-11-19, 119476b93aa8812648dc2db983f6f301a4d03644) |
| T-5177 | [Deliver promoted leads and the bounded hunt queue to real consumers](#t-5177-deliver-promoted-leads-and-the-bounded-hunt-queue-to-real-consumers) | review | done (2026-11-20, 5efafe0ef48610ad5ef9ab07d28f9fd65d4cf2ee) |
| T-5178 | [Preserve prioritization coverage and omitted-context qualifications](#t-5178-preserve-prioritization-coverage-and-omitted-context-qualifications) | review | done (2026-11-20, 5efafe0ef48610ad5ef9ab07d28f9fd65d4cf2ee) |
| T-5179 | [Assign semantic evidence to the exact function rather than shared lines](#t-5179-assign-semantic-evidence-to-the-exact-function-rather-than-shared-lines) | review | done (2026-11-20, 5efafe0ef48610ad5ef9ab07d28f9fd65d4cf2ee) |
| T-5180 | [Keep sanitizer attempts immutable with clean accepted-source copies](#t-5180-keep-sanitizer-attempts-immutable-with-clean-accepted-source-copies) | build | done (2026-11-19, 9c69e8b8b0c03d002ed8b28ae1c888de2a0761e4) |
| T-5181 | [Distinguish sanitizer limit equality and split CMake flag masking](#t-5181-distinguish-sanitizer-limit-equality-and-split-cmake-flag-masking) | build | done (2026-11-19, 9c69e8b8b0c03d002ed8b28ae1c888de2a0761e4) |
| T-5182 | [Publish per-unit sanitizer readiness through its advertised query](#t-5182-publish-per-unit-sanitizer-readiness-through-its-advertised-query) | evidence | done (2026-11-20, 632820daf08ac3870150fabf31c568b17419040c) |
| T-5183 | [Classify only eligible first-party components from real producer shapes](#t-5183-classify-only-eligible-first-party-components-from-real-producer-shapes) | review | done (2026-11-20, 64d99abfc069aeb63138d81170c0acbbe4228176) |
| T-5184 | [Contain malformed and optional security-tagging inference failures](#t-5184-contain-malformed-and-optional-security-tagging-inference-failures) | review | done (2026-11-20, 64d99abfc069aeb63138d81170c0acbbe4228176) |
| T-5185 | [Express tagging evidence columns in the required UTF-16 units](#t-5185-express-tagging-evidence-columns-in-the-required-utf-16-units) | evidence | done (2026-11-20, 64d99abfc069aeb63138d81170c0acbbe4228176) |
| T-5186 | [Preserve history boundaries rename identities and empty-ranking precedence](#t-5186-preserve-history-boundaries-rename-identities-and-empty-ranking-precedence) | history | done (2026-11-19, 894b6000096253c31d6983d549f5aba08c9f2170) |
| T-5187 | [Contain optional GitHub enrichment transport failures](#t-5187-contain-optional-github-enrichment-transport-failures) | history | done (2026-11-19, 894b6000096253c31d6983d549f5aba08c9f2170) |
| T-5188 | [Publish schema-consistent proportional hotspot counts](#t-5188-publish-schema-consistent-proportional-hotspot-counts) | history | done (2026-11-19, 894b6000096253c31d6983d549f5aba08c9f2170) |
| T-5189 | [Preserve incomplete SVF operands before alias contradiction decisions](#t-5189-preserve-incomplete-svf-operands-before-alias-contradiction-decisions) | graph | done (2026-11-21, 709ccbfedbb2b8165fbb1900fc2ef167d3868063; verified at 3200c77c021458989a2471e5ec5f6177c13cb096) |
| T-5190 | [Preserve SVF resource bounds nested validation and partial outcomes](#t-5190-preserve-svf-resource-bounds-nested-validation-and-partial-outcomes) | graph | done (2026-11-21, 709ccbfedbb2b8165fbb1900fc2ef167d3868063 and 3200c77c021458989a2471e5ec5f6177c13cb096) |
| T-5191 | [Bound Gerrit and bundle reviews without assigning current facts to old patchsets](#t-5191-bound-gerrit-and-bundle-reviews-without-assigning-current-facts-to-old-patchsets) | history | done (2026-11-20, 0f4bc0ab33cb591ea01ed4f3c6fb615538395fe7) |
| T-5192 | [Retain materializable acquisitions when changed-path diff fails](#t-5192-retain-materializable-acquisitions-when-changed-path-diff-fails) | pipeline | done (2026-11-20, 0f4bc0ab33cb591ea01ed4f3c6fb615538395fe7) |
| T-5193 | [Reject malformed nested planning values through bounded repair](#t-5193-reject-malformed-nested-planning-values-through-bounded-repair) | build | done (2026-11-21, f03d690f3424d71e4217b4f01ada039a7a3b845d; verified at 01c34c4708e4afa61f1400fe9ff170f907d0c85b) |
| T-5194 | [Carry real prebuilt artifact intake into plan selection](#t-5194-carry-real-prebuilt-artifact-intake-into-plan-selection) | build | done (2026-11-21, 30e9fcfc37d57a53103ba3ad27d725ea0af41ca5; verified at 01c34c4708e4afa61f1400fe9ff170f907d0c85b) |
| T-5195 | [Align dotnet planning guidance with the accepted recipe contract](#t-5195-align-dotnet-planning-guidance-with-the-accepted-recipe-contract) | build | done (2026-11-21, 585d30aa97fda68dd3d11c281291800f6ac1dd28; verified at 01c34c4708e4afa61f1400fe9ff170f907d0c85b) |
| T-5196 | [Preserve CRLF source offsets and declaration coverage gaps](#t-5196-preserve-crlf-source-offsets-and-declaration-coverage-gaps) | evidence | done (2026-11-20, 732c9a3c56b8c3a163531194b7766f2bf463a4b5) |
| T-5197 | [Handle malformed npm and preserve Android descriptor facts](#t-5197-handle-malformed-npm-and-preserve-android-descriptor-facts) | topology | done (2026-11-20, 732c9a3c56b8c3a163531194b7766f2bf463a4b5) |
| T-5198 | [Parse bounded OpenAPI JSON structurally with exact operations](#t-5198-parse-bounded-openapi-json-structurally-with-exact-operations) | evidence | done (2026-11-20, 732c9a3c56b8c3a163531194b7766f2bf463a4b5) |
| T-5199 | [Count unique coverage lines and preserve malformed counter uncertainty](#t-5199-count-unique-coverage-lines-and-preserve-malformed-counter-uncertainty) | evidence | done (2026-11-20, 1a414624095a3eb5a96794651908cd9f22889906) |
| T-5200 | [Index duplicate coverage content without conflicting source identities](#t-5200-index-duplicate-coverage-content-without-conflicting-source-identities) | evidence | done (2026-11-20, 1a414624095a3eb5a96794651908cd9f22889906) |
| T-5201 | [Route coverage retrieval and distinguish file from build aggregates](#t-5201-route-coverage-retrieval-and-distinguish-file-from-build-aggregates) | evidence | done (2026-11-20, 1a414624095a3eb5a96794651908cd9f22889906) |
| T-5202 | [Read completion status consistently across engineering signal loaders](#t-5202-read-completion-status-consistently-across-engineering-signal-loaders) | review | done (2026-11-20, 1a414624095a3eb5a96794651908cd9f22889906) |
| T-5203 | [Advance NVD cursors only across complete validated snapshot intervals](#t-5203-advance-nvd-cursors-only-across-complete-validated-snapshot-intervals) | data | done (2026-11-21, c7761e1874e9b1c570b9ecd4a2646013734928ed; verified at 53176290621e5c65ccc86860cae8107c53c08fdb) |
| T-5204 | [Preserve newer OSV state and configured snapshot roots in consumers](#t-5204-preserve-newer-osv-state-and-configured-snapshot-roots-in-consumers) | data | done (2026-11-21, c7761e1874e9b1c570b9ecd4a2646013734928ed and 53176290621e5c65ccc86860cae8107c53c08fdb) |
| T-5205 | [Validate MITRE identity and account for character truncation](#t-5205-validate-mitre-identity-and-account-for-character-truncation) | data | done (2026-11-21, c7761e1874e9b1c570b9ecd4a2646013734928ed; verified at 53176290621e5c65ccc86860cae8107c53c08fdb) |
| T-5206 | [Validate actual cve-bin-tool range rows against declared counts](#t-5206-validate-actual-cve-bin-tool-range-rows-against-declared-counts) | data | done (2026-11-21, c7761e1874e9b1c570b9ecd4a2646013734928ed; verified at 53176290621e5c65ccc86860cae8107c53c08fdb) |
| T-5207 | [Keep feed redirects within configured HTTPS source identity](#t-5207-keep-feed-redirects-within-configured-https-source-identity) | data | done (2026-11-21, c7761e1874e9b1c570b9ecd4a2646013734928ed; verified at 53176290621e5c65ccc86860cae8107c53c08fdb) |
| T-5208 | [Return snapshot identities from the publisher transaction actually completed](#t-5208-return-snapshot-identities-from-the-publisher-transaction-actually-completed) | data | done (2026-11-21, c7761e1874e9b1c570b9ecd4a2646013734928ed; verified at 53176290621e5c65ccc86860cae8107c53c08fdb) |
| T-5209 | [Index the real threat-model schema without dropping owners and threats](#t-5209-index-the-real-threat-model-schema-without-dropping-owners-and-threats) | evidence | done (2026-11-20, 575260351792605f17111abd77afa3349e72fba6) |
| T-5210 | [Retain graph eligibility language restrictions and distinct threat sites](#t-5210-retain-graph-eligibility-language-restrictions-and-distinct-threat-sites) | evidence | done (2026-11-20, 575260351792605f17111abd77afa3349e72fba6) |
| T-5211 | [Preserve language control flow and explicit CFG incompleteness](#t-5211-preserve-language-control-flow-and-explicit-cfg-incompleteness) | graph | done (2026-11-19, 6e91ad8a10f208d3b1f7b0de347147d01240dbab) |
| T-5212 | [Bind CFG cache semantics and apply bounds before materialization](#t-5212-bind-cfg-cache-semantics-and-apply-bounds-before-materialization) | graph | done (2026-11-19, 5b92dae8befb957b3413595eaeb9af0ea28d507e) |
| T-5213 | [Align optional intake declarations and Tree-sitter loader behavior](#t-5213-align-optional-intake-declarations-and-tree-sitter-loader-behavior) | pipeline | open |
| T-5214 | [Verify every native scope checkpoint evidence artifact](#t-5214-verify-every-native-scope-checkpoint-evidence-artifact) | graph | done (2026-11-21, 3200c77c021458989a2471e5ec5f6177c13cb096; prior caller proofs below) |
| T-5215 | [Bind seed omission and provenance accounting into native checkpoint reuse](#t-5215-bind-seed-omission-and-provenance-accounting-into-native-checkpoint-reuse) | graph | done (2026-11-20, eadf2c800980733179d5cfbbff8fcb5aa84456e3) |
| T-5216 | [Bind dossier Markdown and HTML through publication and the gate](#t-5216-bind-dossier-markdown-and-html-through-publication-and-the-gate) | evidence | done (2026-11-19, d945d9a698f1d107e2d3ffcb6b81d5e5a9a40e9b) |
| T-5217 | [Observe exact accepted build payload reads](#t-5217-observe-exact-accepted-build-payload-reads) | evidence | open |
| T-5218 | [Observe exact private analysis payload reads](#t-5218-observe-exact-private-analysis-payload-reads) | evidence | open |
| T-5219 | [Observe exact completion payload reads](#t-5219-observe-exact-completion-payload-reads) | evidence | open |
| T-5220 | [Align CodeQL optional declarations with required loader inputs](#t-5220-align-codeql-optional-declarations-with-required-loader-inputs) | pipeline | done (2026-11-20, 583b25283ed5485b0230a87892504ca23d57d359) |
| T-5221 | [Reject missing claimed acquisitions and inconsistent intake identities](#t-5221-reject-missing-claimed-acquisitions-and-inconsistent-intake-identities) | pipeline | open |
| T-5222 | [Reconcile actual payload shapes declarations and schema versions](#t-5222-reconcile-actual-payload-shapes-declarations-and-schema-versions) | evidence | blocked |
| T-5223 | [Repair the four audited stale unit cases against current contracts](#t-5223-repair-the-four-audited-stale-unit-cases-against-current-contracts) | testing | done (2026-11-19, 100dfd75fdeb5e0b0cb4f34341691e970cac7454) |
| T-5224 | [Grant querying capabilities only for admitted evidence](#t-5224-grant-querying-capabilities-only-for-admitted-evidence) | review | open |
| T-5225 | [Honor the resolved structural fallback policy](#t-5225-honor-the-resolved-structural-fallback-policy) | codeql | done (2026-11-20, 28c1cd829d5380883a98b59d97a3d0f1ff7d7b72) |
| T-5226 | [Emit dependency gaps only for applicable required evidence](#t-5226-emit-dependency-gaps-only-for-applicable-required-evidence) | evidence | open |
| T-5227 | [Count canonical report gaps once without erasing distinct scopes](#t-5227-count-canonical-report-gaps-once-without-erasing-distinct-scopes) | review | done (2026-11-20, 54c0645a64e448166fad2f50d56ae7079dd8e741) |
| T-5228 | [Read build environment inputs through the public admitted boundary](#t-5228-read-build-environment-inputs-through-the-public-admitted-boundary) | pipeline | done (2026-11-20, ca5ad85f953d2ceccbb12db11811ecb772cc6517) |
| T-5229 | [Reconcile audit-identified as-built prose and test navigation](#t-5229-reconcile-audit-identified-as-built-prose-and-test-navigation) | pipeline | open |
| T-5230 | [Resolve clang static analysis conditional audit boundaries](#t-5230-resolve-clang-static-analysis-conditional-audit-boundaries) | pipeline | done (2026-11-20, 39c905cad22774c00a7dfa35226e52697d3ab9be) |
| T-5231 | [Resolve code graph index conditional audit boundaries](#t-5231-resolve-code-graph-index-conditional-audit-boundaries) | pipeline | open |
| T-5232 | [Resolve cpp compiled analysis conditional audit boundaries](#t-5232-resolve-cpp-compiled-analysis-conditional-audit-boundaries) | pipeline | blocked |
| T-5233 | [Resolve cpp symbol index conditional audit boundaries](#t-5233-resolve-cpp-symbol-index-conditional-audit-boundaries) | pipeline | open |
| T-5234 | [Resolve debug symbol indexing conditional audit boundaries](#t-5234-resolve-debug-symbol-indexing-conditional-audit-boundaries) | pipeline | done (2026-11-20, e9db4656b905f985262ded943a4b2a84d409ae6e) |
| T-5235 | [Resolve dossier publication conditional audit boundaries](#t-5235-resolve-dossier-publication-conditional-audit-boundaries) | pipeline | open |
| T-5236 | [Resolve evidence collection conditional audit boundaries](#t-5236-resolve-evidence-collection-conditional-audit-boundaries) | pipeline | done (2026-12-16, feat/audit-remediation — 20-adapter native format and error-document validation in 8d24210dd) |
| T-5237 | [Resolve final publication gate conditional audit boundaries](#t-5237-resolve-final-publication-gate-conditional-audit-boundaries) | pipeline | open |
| T-5238 | [Resolve final report publication conditional audit boundaries](#t-5238-resolve-final-report-publication-conditional-audit-boundaries) | pipeline | done (2026-11-20, 54c0645a64e448166fad2f50d56ae7079dd8e741) |
| T-5239 | [Resolve inference security review conditional audit boundaries](#t-5239-resolve-inference-security-review-conditional-audit-boundaries) | pipeline | done (2026-11-20, d375a0a99681ce9796a3e8f52f26c40e907d498e) |
| T-5240 | [Resolve language build conditional audit boundaries](#t-5240-resolve-language-build-conditional-audit-boundaries) | pipeline | blocked |
| T-5241 | [Resolve model connectivity conditional audit boundaries](#t-5241-resolve-model-connectivity-conditional-audit-boundaries) | pipeline | open |
| T-5242 | [Resolve poc generation conditional audit boundaries](#t-5242-resolve-poc-generation-conditional-audit-boundaries) | testing | open |
| T-5243 | [Resolve post build security assessment conditional audit boundaries](#t-5243-resolve-post-build-security-assessment-conditional-audit-boundaries) | pipeline | open |
| T-5244 | [Resolve profile data conditional audit boundaries](#t-5244-resolve-profile-data-conditional-audit-boundaries) | pipeline | open |
| T-5245 | [Resolve remediation planning conditional audit boundaries](#t-5245-resolve-remediation-planning-conditional-audit-boundaries) | pipeline | blocked |
| T-5246 | [Resolve test coverage conditional audit boundaries](#t-5246-resolve-test-coverage-conditional-audit-boundaries) | pipeline | open |
| T-5247 | [Resolve third party data sync conditional audit boundaries](#t-5247-resolve-third-party-data-sync-conditional-audit-boundaries) | pipeline | done (2026-11-21, c7761e1874e9b1c570b9ecd4a2646013734928ed and 53176290621e5c65ccc86860cae8107c53c08fdb) |
| T-5248 | [Resolve tree sitter ast conditional audit boundaries](#t-5248-resolve-tree-sitter-ast-conditional-audit-boundaries) | pipeline | open |
| T-5249 | [Reproduce and repair recurrent Grype database listing selection](#t-5249-reproduce-and-repair-recurrent-grype-database-listing-selection) | data | open |
| T-5250 | [Repair the three stateful guidance prompt-size test failures](#t-5250-repair-the-three-stateful-guidance-prompt-size-test-failures) | testing | done (2026-11-19, 86d81cae0680fd8fa97ffe6c7fd773fdc55e3a8e) |
| T-5251 | [Bound shared subprocess stream capture before materialization](#t-5251-bound-shared-subprocess-stream-capture-before-materialization) | pipeline | done (2026-11-19, 6fba1536b9c228fcf973af4b68b6940d360e2c98) |
| T-5252 | [Reconcile inherited documentation contract failures](#t-5252-reconcile-inherited-documentation-contract-failures) | testing | done (2026-11-19, f131b7c48ac4623e71cbe1b93cbc6ec393d6ca95) |
| T-5253 | [Keep documentation fixtures stable across exact file selections](#t-5253-keep-documentation-fixtures-stable-across-exact-file-selections) | testing | done (2026-11-19, 358c93d7a49003342e2f81159a58762a8f954e4e) |
| T-5254 | [Keep recovery-map selection checks independently bounded](#t-5254-keep-recovery-map-selection-checks-independently-bounded) | testing | done (2026-11-19, d3603a204ab144bc04ec61da441a82c65d6e60dc) |
| T-5255 | [Preserve exact accepted SARIF paths before workspace aliases](#t-5255-preserve-exact-accepted-sarif-paths-before-workspace-aliases) | codeql | done (2026-11-20, 9e5874a2310c5469706f98638d15c0a67ebd3e78) |
| T-5256 | [Separate semantic CPG identity from export-local node numbers](#t-5256-separate-semantic-cpg-identity-from-export-local-node-numbers) | graph | done (2026-11-20, ca2b9b0d10e5d428997100159cf498ec2be676e8) |
| T-5257 | [Preserve native Clang plist notes and verify format fidelity](#t-5257-preserve-native-clang-plist-notes-and-verify-format-fidelity) | scanners | done (2026-11-20, 8d6cd37c0a811060443a52d0d3c2373588596fe0) |
| T-5258 | [Classify unmapped Clang compile rows before execution](#t-5258-classify-unmapped-clang-compile-rows-before-execution) | scanners | done (2026-11-20, 8d6cd37c0a811060443a52d0d3c2373588596fe0) |
| T-5259 | [Verify CodeQL SARIF base and scope-relative URI semantics](#t-5259-verify-codeql-sarif-base-and-scope-relative-uri-semantics) | codeql | done (2026-11-20, 7dcd2d60f47dcaafb9747070e447eb57b453dd8d) |
| T-5260 | [Attribute structural seed origins and scope accounting](#t-5260-attribute-structural-seed-origins-and-scope-accounting) | codeql | done (2026-11-20, 7dcd2d60f47dcaafb9747070e447eb57b453dd8d) |
| T-5261 | [Preserve Clang AST file elision across macro locations](#t-5261-preserve-clang-ast-file-elision-across-macro-locations) | graph | done (2026-11-20, 9c669701a7f1b11f4fb575492a90ac7a9b04a48b) |
| T-5262 | [Retain bounded diagnostics when descendant pipe draining fails](#t-5262-retain-bounded-diagnostics-when-descendant-pipe-draining-fails) | native | done (2026-11-20, 8ed56f29a9407ab9e044428b37d4b21fab27f90d) |
| T-5263 | [Complete authorized native tooling rollout and positive acceptance](#t-5263-complete-authorized-native-tooling-rollout-and-positive-acceptance) | images | blocked |
| T-5264 | [Parse LCOV function end-line records without duplicate functions](#t-5264-parse-lcov-function-end-line-records-without-duplicate-functions) | evidence | done (2026-11-21, ad89e95f92b262bc85bf1f37b8e879a5e2f0b8fd) |
| T-5265 | [Exclude proven foreign macro nodes before AST budget accounting](#t-5265-exclude-proven-foreign-macro-nodes-before-ast-budget-accounting) | graph | done (2026-11-21, 339b98d0fcc4a10a67b374aa6f2b632bf96699d4) |
| T-5266 | [Separate optional SARIF capabilities from completion gaps](#t-5266-separate-optional-sarif-capabilities-from-completion-gaps) | review | done (2026-11-21, 65880fb539713e6037ccb5b4ba5d34c22fa61312) |
| T-5267 | [Repair review-cell telemetry profile fixtures](#t-5267-repair-review-cell-telemetry-profile-fixtures) | testing | done (2027-01-01, fix/stale-tests) |
| T-5268 | [Admit shared-artifact retry fixtures through verified stop state](#t-5268-admit-shared-artifact-retry-fixtures-through-verified-stop-state) | testing | open |
| T-5269 | [Establish the smoke-target evaluator isolation boundary](#t-5269-establish-the-smoke-target-evaluator-isolation-boundary) | testing | open |
| T-5270 | [Align shipped profile notices and inherited model bindings](#t-5270-align-shipped-profile-notices-and-inherited-model-bindings) | pipeline | open |
| T-5271 | [Align Alternate CPG transport directions with the core](#t-5271-align-alternate-cpg-transport-directions-with-the-core) | graph | done (2026-11-25, c8dd1350 + follow-up) |
| T-5272 | [Carry authenticated attack paths and standard scores into report inputs](#t-5272-carry-authenticated-attack-paths-and-standard-scores-into-report-inputs) | review | open |
| T-5273 | [Complete whole-job-safe operational tuning declarations](#t-5273-complete-whole-job-safe-operational-tuning-declarations) | pipeline | done (2026-11-25, all-job tuning implementation and canonical documentation) |
| T-5274 | [Dispatch smoke benchmark finalization on the operator host](#t-5274-dispatch-smoke-benchmark-finalization-on-the-operator-host) | pipeline | done (2026-12-04, `reporting/benchmark_job.py`) |
| T-5275 | [Migrate pipeline to immutable directory artifacts and unbounded AAA scale](#t-5275-migrate-pipeline-to-immutable-directory-artifacts-and-unbounded-aaa-scale) | pipeline | done (2026-12-05, `runtime/artifacts.py`, `jobs/artifacts.py`, all 51 jobs) |
| T-5276 | [Isolate a development routing rejection to one remediation cell](#t-5276-isolate-a-development-routing-rejection-to-one-remediation-cell) | pipeline | done (2026-12-12, remediation cell routing) |
| T-5277 | [Isolate Copilot routing and prompt-budget rejections as non-faulting review gaps](#t-5277-isolate-copilot-routing-and-prompt-budget-rejections-as-non-faulting-review-gaps) | review | done (2026-12-13, fix/copilot-routing-gaps) |
| T-5278 | [Investigate GitHub Copilot claude-opus-5.5 128k prompt-budget enforcement vs 1M catalog limit](#t-5278-investigate-github-copilot-claude-opus-55-128k-prompt-budget-enforcement-vs-1m-catalog-limit) | pipeline | open |
| T-5279 | [Cache review_admission shard population across all cell roles and isolate RetrievalGap as WORKER_GAP](#t-5279-cache-review_admission-shard-population-across-all-cell-roles-and-isolate-retrievalgap-as-worker_gap) | review | done (2026-12-14, fix/retrieval-gap-and-step-salvage) |
| T-5280 | [Extract and run CodeQL cert-c-coding-standards for C translation units](#t-5280-extract-and-run-codeql-cert-c-coding-standards-for-c-translation-units) | codeql | open |
| T-5281 | [Accept the snapshot argument in the integration retrieval manifest patch](#t-5281-accept-the-snapshot-argument-in-the-integration-retrieval-manifest-patch) | testing | done (2026-12-22, ae39acbf5) |
| T-5282 | [Repair the job tests that the snapshot error was hiding](#t-5282-repair-the-job-tests-that-the-snapshot-error-was-hiding) | testing | open |
| T-5283 | [Generate the missing job dossiers and refresh the rest](#t-5283-generate-the-missing-job-dossiers-and-refresh-the-rest) | pipeline | open |
| T-5284 | [Stop containers that a killed worker left running](#t-5284-stop-containers-that-a-killed-worker-left-running) | pipeline | open |
| T-5285 | [Limit an unreadable execution folder to its CodeQL scope](#t-5285-limit-an-unreadable-execution-folder-to-its-codeql-scope) | codeql | open |
| T-5286 | [Check where the Windows build keeps its own records](#t-5286-check-where-the-windows-build-keeps-its-own-records) | windows | open |
| T-5287 | [Report where special compiler options were used or left out](#t-5287-report-where-special-compiler-options-were-used-or-left-out) | native | open |
| T-5288 | [Give the CodeQL images Node.js for TypeScript](#t-5288-give-the-codeql-images-nodejs-for-typescript) | codeql | open |
| T-5289 | [Record every option the C++ replay leaves out](#t-5289-record-every-option-the-c-replay-leaves-out) | native | done (2026-12-23, 3dbcf671e and `lean/extract/build_difference.py`) |
| T-5290 | [Reconcile the documentation with the code since b51de8986](#t-5290-reconcile-the-documentation-with-the-code-since-b51de8986) | pipeline | done (2026-12-27, 038e6c185) |
| T-5291 | [Look up known vulnerabilities of the system libraries that the target links](#t-5291-look-up-known-vulnerabilities-of-the-system-libraries-that-the-target-links) | data | open |
| T-5292 | [Build a CMake project whose directories come from add_subdirectory](#t-5292-build-a-cmake-project-whose-directories-come-from-add_subdirectory) | topology | open |
| T-5293 | [Model the code of app that its own Dockerfile builds](#t-5293-model-the-code-of-app-that-its-own-dockerfile-builds) | native | open |
| T-5294 | [Let a repaired comparison end a contradiction it checked again](#t-5294-let-a-repaired-comparison-end-a-contradiction-it-checked-again) | native | open |
| T-5295 | [Finish the fallback for refused model calls](#t-5295-finish-the-fallback-for-refused-model-calls) | review | open |
| T-5296 | [Complete the source-only judgment after its first reviews](#t-5296-complete-the-source-only-judgment-after-its-first-reviews) | review | open |
| T-5297 | [Build parallel Windows tool containers to eliminate WSL Plan 9 I/O overhead](#t-5297-build-parallel-windows-tool-containers-to-eliminate-wsl-plan-9-io-overhead) | windows | open |
| T-5298 | [Support target text that is not UTF-8 in remediation patches and build descriptors](#t-5298-support-target-text-that-is-not-utf-8-in-remediation-patches-and-build-descriptors) | evidence | open |
| T-5299 | [Let workspace copies wait for the host disk below WSL](#t-5299-let-workspace-copies-wait-for-the-host-disk-below-wsl) | pipeline | done (2026-12-29, docs/operations/poc-generation.md) |
| T-5300 | [Answer CPG slice and call-path queries from the shard instead of memory](#t-5300-answer-cpg-slice-and-call-path-queries-from-the-shard-instead-of-memory) | graph | done (2026-12-26, fix/cpg-lookup-index) |
| T-5301 | [Free the leases of a killed step process or stack](#t-5301-free-the-leases-of-a-killed-step-process-or-stack) | pipeline | open |
| T-5302 | [Read the pages of a large shard's payload check in order](#t-5302-read-the-pages-of-a-large-shards-payload-check-in-order) | graph | open |
| T-5303 | [Fit the memory per worker and the caps of 8 to measured runs](#t-5303-fit-the-memory-per-worker-and-the-caps-of-8-to-measured-runs) | pipeline | open |
| T-5304 | [Size the pools whose worker count comes from the configuration](#t-5304-size-the-pools-whose-worker-count-comes-from-the-configuration) | pipeline | open |
| T-5305 | [Read current job outputs in the stepwise and verification tools](#t-5305-read-current-job-outputs-in-the-stepwise-and-verification-tools) | testing | open |
| T-5306 | [Prove the library analysis on a large product and decide whether to switch it on](#t-5306-prove-the-library-analysis-on-a-large-product-and-decide-whether-to-switch-it-on) | testing | open |
| T-5307 | [Export the library call graph to the shared reachability core](#t-5307-export-the-library-call-graph-to-the-shared-reachability-core) | graph | open |
| T-5308 | [Read more kinds of binaries in the library analysis](#t-5308-read-more-kinds-of-binaries-in-the-library-analysis) | binary | open |
| T-5309 | [Find the vulnerable function of more library CVEs](#t-5309-find-the-vulnerable-function-of-more-library-cves) | data | open |
| T-5310 | [Report a library CVE once and export it without a dependency bundle](#t-5310-report-a-library-cve-once-and-export-it-without-a-dependency-bundle) | evidence | open |
| T-5311 | [Record the compiler's own options in a Windows project build](#t-5311-record-the-compilers-own-options-in-a-windows-project-build) | windows | open |
| T-5312 | [Assess session controls in C# and Python code](#t-5312-assess-session-controls-in-c-and-python-code) | review | open |
| T-5313 | [Ask the remaining controls of network services that are not HTTP](#t-5313-ask-the-remaining-controls-of-network-services-that-are-not-http) | review | open |
| T-5314 | [Leave out control questions about functions the linker dropped](#t-5314-leave-out-control-questions-about-functions-the-linker-dropped) | evidence | open |
| T-5315 | [Decide the CodeQL threat model for programs without remote input](#t-5315-decide-the-codeql-threat-model-for-programs-without-remote-input) | codeql | done (2026-12-28, fix/csharp-source-scan) |
| T-5316 | [Count the source files in excluded directories](#t-5316-count-the-source-files-in-excluded-directories) | evidence | open |
| T-5317 | [Analyze Java without a build when no build is usable](#t-5317-analyze-java-without-a-build-when-no-build-is-usable) | codeql | open |
| T-5318 | [Use the check cards in the running reviews](#t-5318-use-the-check-cards-in-the-running-reviews) | review | in-progress |
| T-5319 | [Find the places for replay, workflow state and client-supplied state](#t-5319-find-the-places-for-replay-workflow-state-and-client-supplied-state) | review | open |
| T-5320 | [Write check cards for build pipelines, containers and cloud files](#t-5320-write-check-cards-for-build-pipelines-containers-and-cloud-files) | review | open |
| T-5321 | [Find the places for signal handlers, page protection and mail](#t-5321-find-the-places-for-signal-handlers-page-protection-and-mail) | review | open |
| T-5322 | [Close two weak spots in how two verifiers agree and are replaced](#t-5322-close-two-weak-spots-in-how-two-verifiers-agree-and-are-replaced) | review | open |
| T-5323 | [Give each part of an OWASP package only the rules that its own callers need](#t-5323-give-each-part-of-an-owasp-package-only-the-rules-that-its-own-callers-need) | review | open |
| T-5324 | [Find every refusal of a restart before the run is stopped](#t-5324-find-every-refusal-of-a-restart-before-the-run-is-stopped) | pipeline | open |
| T-5325 | [Close the open points of the OWASP rule for passes that rest on callers](#t-5325-close-the-open-points-of-the-owasp-rule-for-passes-that-rest-on-callers) | review | open |
| T-5326 | [Refute findings about code that no input can reach](#t-5326-refute-findings-about-code-that-no-input-can-reach) | native | open |
| T-5327 | [Complete memory introspection after its first runs](#t-5327-complete-memory-introspection-after-its-first-runs) | scanners | open |
| T-5328 | [Close the open points of the search for checks far from the claimed code](#t-5328-close-the-open-points-of-the-search-for-checks-far-from-the-claimed-code) | review | open |
| T-5329 | [Finish the job that confirms C and C++ findings with Lean](#t-5329-finish-the-job-that-confirms-c-and-c-findings-with-lean) | native | open |
| T-5330 | [Find network services whose listener the code readers cannot see](#t-5330-find-network-services-whose-listener-the-code-readers-cannot-see) | review | open |
| T-5331 | [Give programs without a project file a component](#t-5331-give-programs-without-a-project-file-a-component) | pipeline | done (2027-01-01, `src/appsec_review/jobs/job_target_catalog/source_components.py`) |
| T-5332 | [Name the code that no component owns](#t-5332-name-the-code-that-no-component-owns) | pipeline | open |

## Active entries

### T-057 — First end-to-end review run and the break/fix loop

- **State:** in-progress
- **Area:** pipeline
- **Since:** 2026-11-08 — Phase 0 operator-run and Phase 1 agent-run proceed in parallel
- **Blocks:** T-035, T-036, T-037 (demoted to after the first scored run), T-045
- **Why:** nothing has run end to end since the runtime's typed input contract, strict gap
  records and the mounted-source deployment landed. The job-by-job pass (task docs
  `docs/tasks/2026-11-08-job-pass-NN-*.md`, order and rules in
  `docs/processes/job-pass-checklist.md`) found a run-stopping defect in a job roughly every other
  pass (undeclared intake reads in `job_ci_configuration_analysis` and `job_artifact_indexing`,
  `OPTIONAL_PRIOR` consumption in `job_target_analysis_plan`), and 7 of 46 jobs are done: finishing
  the pass linearly before running would take the better part of a week and still miss what only a
  run shows. The goal is a running system that breaks, is fixed with a focused unit test, and is
  resumed re-running only what the fix invalidates — the loop `recovery-repair.md` designs but
  nobody has driven on a real break.
- **Scope:** four phases.
  0. **Run readiness** (operator, each review host — HAL5000 and WSOLLERS1, both on the engine
     inside their WSL distro — `docs/operations/run-readiness.md`, `scripts/run-readiness.sh`): WSL
     host on the machine's one declared Docker daemon, ext4 checkout, key + committed anchor
     (`deploy/dagster/trusted-keys/`), build + smoke every enabled image, re-pin (own commit) and
     sign, compile the CodeQL packs, stack up on `targets/appsec-multi-vuln-c094`, gate run through
     `job_model_connectivity` and `job_image_pin_verification`. Image enforcement stays disabled for
     the first runs. An image that fails for a reason unrelated to the run is disabled in
     configuration and recorded, not fixed (T-050). **Target identity (resolved 2026-11-08):** the first-run target is
     `targets/appsec-multi-vuln-c094` at tag `appsec-multi-vuln-c094-v1` (`bd69bfe83fec…`, on `main`'s
     ancestry; key verified at the tag and at `main`'s tip). `cpp-multivuln-v1` was a separate local
     corpus (`targets/cpp-multivuln`, `9acaa340…`) that never reached GitHub; its acceptance records
     are historical (`run-readiness.md` step 6, `test-targets.md`).
  1. **Critical-path passes** (agent, in parallel with 0), in dependency order:
     `job_source_history_analysis` first (the plan's contract consumes its handoff, so its typed
     outputs are fixed before the plan's tests pin them), then `job_target_analysis_plan` (the 12
     `OPTIONAL_PRIOR` failures block any graph run; T-035/036/037 context), then T-054 — both
     `job_artifact_indexing` (fails every run under the typed input contract today; the
     `intake_target_root=False` seam exists) and `job_binary_evidence_indexing` (undeclared
     `job_target_catalog/handoff`). Each under the checklist, one commit per job.
  2. **First run**: `stepwise.py init/next/accept` on `targets/appsec-multi-vuln-c094` at tag
     `appsec-multi-vuln-c094-v1`, job by job, until a break.
  3. **The loop**, repeated until `stepwise.py system --tag appsec-multi-vuln-c094-v1` scores: for each break
     `failure-replay` → reproduce in a unit test under the pass checklist for that job (a break *is*
     that job's pass, done when the run needs it, not in catalog order) → fix → `lifecycle.py
     reload` → `plan-repair` / `admit-repair` / `resume` → confirm the plan's REUSE/RUN decisions
     reran only what the fix invalidated. A wrong reuse decision is itself a break with its own fix
     and test. Pass order from here is "whatever the run breaks on next".
  Standing rule: nothing in the loop rebuilds an image (`run-readiness.md`, "What triggers a
  rebuild"); if a step seems to need one, the step is wrong or the change is an image change and
  gets its own commit.
  **Carry-forward from the retired fleet worktrees** (assessment of 2026-11-08; the fleet backlog
  F00–F17 is not revived — anything kept lands through a job pass and this registry): X07's
  production correction — `job_post_build_security_assessment` declares the CPP envelope optional
  but `load_accepted_cpp` reads it unconditionally; make the envelope `REQUIRED`/`REJECT` without
  making the per-scope graph outputs mandatory — goes into that job's pass with runner-produced
  fixtures, not the historical synthetic-publication tests. The six language-build fixture
  corrections on `ceb8ea57` (`tests/test_go_language_build.py`, `test_language_build_node.py`,
  `test_language_build_python.py`, `test_php_language_build.py`, `test_rust_language_build.py`,
  `test_wasm_build.py`; 57+/28−) are hints to read during `job_language_build`'s pass against the
  T-047 baseline, never a diff to apply. X04 (four lines in `tests/handoff_fixture.py`, a handwritten
  publication default) is dropped; its negative controls — legacy or unknown worker identity, active
  workers and uncertain cleanup must refuse repair — are requirements of the repair-admission pass.
  The combined candidate's test-map expansion (whole `tests/test_repair_admission.py` in a shared
  mapping) is not inherited. Everything else in the fleet worktrees is already in `main`'s ancestry
  or was never implemented. Out of scope: Windows build containers (T-041, T-042, T-043, T-049) — the
  first runs are Linux-only and the Windows family follows a working Linux loop; catalog work
  (T-050); unit-suite speed (T-048, measured in job pass 07: `storage.shared.safe_path` dominates
  runner-driven tests) and the baseline triage (T-047) stay the differential baseline, not blockers.
  First measured cycle (WSOLLERS1, 2026-11-10, `job_target_catalog`, run `2026-11-10-0003`):
  **248.25 minutes** from observed content defect to rerun, **253.84 minutes** to verified acceptance.
  Shared-source changes correctly replayed the four predecessors under an admitted plan; guarded
  rewind preserved and re-compared their original keys. The measurement includes a **132.52-minute
  unintended broad test execution**, disclosed and not counted as authorized validation. This is
  one compound cycle toward the required three. See `docs/tasks/2026-11-08-job-pass-05-target-catalog.md`
  and `runs/c094-catalog-cycle-metrics.json` for the exact plan, outcomes and process failure.
  Model-availability normalization follow-up (passes 01 and 04): preserve raw advertised-provider
  inventory as diagnostic evidence outside compared content, including indirect artifact hashes.
  Compared keys must retain configured/checked model identities, availability/results, transport,
  errors/gaps and all other intake evidence. The approved operator-side inventory adjustment is
  a temporary stopgap until that producer/key boundary is corrected, not a permanent equivalence rule.
- **Done when:** (a) Phase 0's gate run accepts on HAL5000; (b) `stepwise.py system --tag
  appsec-multi-vuln-c094-v1` produces a score; (c) the edit → resumed-run turnaround of the loop is measured
  on at least three real breaks and recorded here with the REUSE/RUN decision each produced; (d)
  every job the run exercised has its task doc.
- **Refs:** `docs/operations/run-readiness.md`, `docs/operations/recovery-repair.md`,
  `docs/architecture/deployment-image-and-source-mount.md`, `docs/processes/job-pass-checklist.md`,
  `docs/operations/acceptance-funnel.md`, `docs/operations/signing.md`.

### T-058 — Build drivers live in the shared toolchain base

- **State:** done (2026-11-08, T-058 entry; measurement owed by the next full build)
- **Area:** images
- **Note:** landed before T-057 Phase 0's first `build --all`; the "done when" build measurement
  is still owed by that build's `build.py report`
- **Why:** `buildenv-native-toolchain` (gcc 13.3, clang 18.1, make, pkg-config) is the base of six
  language build environments, but the build *drivers* are installed per language: `audit-buildenv-cpp`
  adds autoconf/automake/libtool/cmake/ninja, `audit-buildenv-php` adds autoconf/automake/libtool,
  `tool-native-cpp` carries its own cmake, and go/python/rust-wasm/typescript have none. A Go
  module with cgo + CMake, a Python package built with scikit-build or meson-python, a Rust crate
  using the `cc`/`cmake` crates, or a node-gyp addon lands in a build environment without the driver
  it needs, and the plan has no single capability table to consult. The same apt layer is also built
  and stored several times.
- **Scope:** (done) the drivers moved into `buildenv-native-toolchain` — autoconf 2.71, automake
  1.16.5, libtool 2.4.7, cmake 3.28.3, ninja-build 1.11.1, meson 1.3.2 (python3 was already there),
  pkg-config — pinned in its `packages.lock`, probed in `check-toolchain.sh` (which every family
  re-runs) and in the catalog `probe_expect`; `cpp` installs nothing of its own any more and `php`
  only PHP and Composer. One image, not a third tier: a separate "build-tools" layer between
  compilers and languages buys only the ability to rebuild compilers without drivers, which never
  happens. **Left alone on inspection:** `tool-native-cpp` keeps its own cmake. It is not a build
  environment but the offline compile-capture tool, built network-free from a locked 263-package
  `.deb` closure (`assets.lock.json`, 316 MB) that also carries bear and the PHP/Python development
  headers; rebasing it on the snapshot-built toolchain would trade that locked closure for
  snapshot-pinned apt — a provenance downgrade for no build-time gain (the closure is a tar extract). **Not** in the shared base: Bazel (a JVM
  binary with a 200 MB+ footprint that fetches rules at build time and needs a vendored repository
  cache to work offline — a per-target decision when a target needs it, T-050), Gradle/Maven
  (already in the JVM environments), language package managers. Separate question, not here:
  `audit-buildenv-java`, `-dotnet` and `-android` build `FROM` ubuntu/temurin directly rather than
  from the toolchain; whether a JVM or .NET target ever needs the native compilers decides that.
- **Done when:** every buildenv that builds `FROM` the toolchain can run `cmake`, `ninja`, `meson`,
  `autoreconf` and `libtool` at the pinned versions; the `cpp`/`php` Dockerfiles install nothing
  the base has; `containers/build.py report` of the next full build shows the critical path
  (`base-ubuntu → buildenv-native-toolchain → slowest buildenv`) no longer than before, and the
  plan's build-mode disposition (T-036) can read one capability set for the toolchain family.
- **Refs:** `containers/buildenv/native-toolchain/`, `containers/catalog.toml`, T-036, T-050,
  `docs/operations/run-readiness.md` ("What triggers a rebuild").

### T-059 — Register of the retired implementation fleet's goals

- **State:** blocked
- **Area:** pipeline
- **Blocked by:** T-057
- **Why:** the "appsec implementation fleet" (coordinated agent sessions, packages F00–F17 plus
  X-repairs, plan and ledger formerly under `docs/plans/appsec-system-improvements/`) was paused on
  2026-11-07 and disposed of on 2026-11-08. Its plan was a second registry; this is the single one.
  The design it implemented is kept at `docs/reviews/appsec-system-review-2026-11-06.md`. The
  reconciliation assessment of 2026-11-08 established what landed and what did not; the carried
  fragments (X07, the six language-build fixtures, X04's negative controls) are in T-057's
  carry-forward list. This entry holds the *goals* that did not land, one line each, so nothing is
  lost and nothing is started before the first run shows which of them matter.
- **Landed (closed, in `main`'s ancestry):** F00 integration docs; F01 publication/inventory
  repairs; F02 typed input and dispatch contracts (+ corrections; its consumption-authority policy
  stands); F05 static deployment/service inventory core; F08 worker competence and stateful
  guidance; F09 Glasswing quality metrics core; X01, X02, X03, X05, X06. F03 (shared readers) is
  closed by decision: `runtime.consume.accepted_upstream` is the one reader; T-054 enforces it.
  F04 (recoverability) became T-057 Phase 3.
- **Scope:** the surviving goals below, each re-cut as job passes with typed inputs, gap records
  and runner-driven tests when taken up; package boundaries are historical. Every row is gated on
  T-057's first scored run.
  - **F06 deployment/exposure jobs** — deployment-topology and imported service-observation
    producers consuming F05's inventory; queryable topology/exposure evidence with freshness/drift;
    build graph and deployment graph kept distinct; live collectors permission-gated.
  - **F07 threat model** — an evidence-backed producer of assets/actors/boundaries/flows/threats/
    obligations/unknowns consuming classification, applicability, deployment and build facts;
    document-candidate routing into independent review; typed missing-evidence requests rather than
    worker self-expansion; target-owned exclusions are untrusted context.
  - **F10 operational telemetry** — per-job lifecycle/failure/metrics are now a checklist requirement
    (done per pass); still open: queue/admission/scheduler/resource wait accounting, supplied/
    retrieved/cited evidence views, offline dashboard rendering, optional bounded OTLP export with
    durable position, cost/yield/marginal-role metrics, no source or secrets in telemetry.
  - **F11 experiment planning** — engine-neutral experiment schemas, planner and admission over
    accepted builds; exact source/build/harness/oracle/corpus/config identity and bounds; the
    compile-only review contract preserved; no arbitrary shell or self-issued consent.
  - **F12 downstream replay and campaigns** — appsec campaign lifecycle over the APS-owned DDNet
    runner; deterministic replay first, then bounded coverage-guided campaigns; persisted inputs,
    corpus snapshots, controls and partial outcomes; reduction with parentage; APS replay delivery
    does not itself authorize campaigns.
  - **F13 Lean/formal evidence bridge** — restricted observed-trace projection, pinned Lean
    execution/result contract, assumption applicability and model-mismatch publication; kernel-only
    checking per `docs/formal-verification/design-review-2026-11-07.md`; the APS Lean model only for
    compatible trace work, not as the source-to-IR correspondence program.
  - **F14 re-adjudication and final publication** — runtime evidence admitted as a new publication
    version, never an edit; original vs repaired builds under one observation contract;
    non-reproduction is not refutation; gate/report/dossier/OpenVEX snapshots.
  - **F15 capability report, skills and MCP** — configured/installed/reachable/compatible/
    commissioned/permitted reported separately; one CLI/runner, MCP only if justified; read-only
    inspection without execution permission; no blanket installs or unrestricted endpoints.
  - **F16 measured optimization** — representative performance fixtures; hash/copy/fsync/index/
    lock/cache costs measured before any hot-path change; a native boundary only if evidence
    supports it (T-048's `safe_path` measurement is the first data point).
  - **F17 closeout** — docs, job/input/output inventories, release closure, test mappings and
    supported-mode claims reconciled; known-failure and skip lists reviewed; implementation,
    commissioning, live efficacy and deferred-by-evidence labelled separately. Largely subsumed by
    T-057's done-when and the `docs-sync` skill.
- **Done when:** after T-057 scores, each surviving goal above is either promoted to its own
  `T-NNN` entry (with the job passes it needs) or struck here with the reason the first run gave;
  this entry then closes.
- **Refs:** `docs/reviews/appsec-system-review-2026-11-06.md`, T-057 (carry-forward list), T-054,
  T-048, `docs/formal-verification/design-review-2026-11-07.md`.

### T-035 — Component layer between catalog and plan

- **State:** blocked
- **Area:** topology
- **Blocked by:** T-056, T-057
- **Note:** design work that does not block a first run; resumes after T-057's first scored run
- **Blocks:** T-036, T-037, T-040, T-045
- **Why:** `job_target_catalog` emits one build unit per marker and one "component" per manifest,
  flat. `compile_build_topology` folds a unit into an owner only on literal CMake/Make evidence, so
  vendored libraries, Cargo/Go/npm workspace members, settings-only Gradle roots and sibling-source
  directories become independent roots that are planned and built standalone (Barracuda: 295
  units, 271 roots). A component — one buildable product with one driver and one materialization
  root — does not exist as a concept.
- **Scope:** introduce components in the plan (root, family, build system, owner reasons); default
  nested units of a compatible family to `contained` unless they have their own configure authority
  and no ancestor driver; parse Cargo `[workspace] members`, `go.work use`, npm `workspaces`
  (`node_workspace()` already computes them) and Gradle `settings.gradle`/`project(':x')` into
  ownership and `requires_product` relations; make `_resolve()` accept Gradle project paths
  containing `:`. *Job pass 05 (2026-11-08) landed the discovery side:* `workspace` facts
  (`manager`, `role`, `root`, `members`) for Cargo, Go and settings-only Gradle roots, the Xcode
  unit, and no manufactured `direct-native` root for a source a sibling descriptor names. The
  compiler now has the facts to fold `role == member` units as `contained`; when it does, remove
  the Gradle root-with-build-file absorption in `discover_build_units` so both Gradle shapes agree.
  Static target proof is no longer load-bearing; T-035 still owns component identity and ownership.
- **Done when:** `tests/test_topology_fixture.py` xfails `ownership-*`, `relation-*` and
  `ownership-gradle-settings` flip to passes with their marks removed; a Barracuda slice plan shows
  tens of components, not hundreds of roots.
- **Refs:** `docs/tasks/2026-11-07-topology-fixture-monorepo.md`,
  `docs/architecture/build-topology-and-iterations.md`, `src/appsec_review/jobs/build_topology.py`.

### T-036 — Build-mode disposition per component at plan time

- **State:** open
- **Area:** topology
- **Blocked by:** T-035
- **Blocks:** T-040
- **Why:** components we cannot or must not build (Unity while `unity.enabled=false`, iOS with no
  macOS executor, PHP sites without `composer.json`, Android without a routed SDK image) surface as
  per-unit BLOCKED gaps inside `job_project_build` instead of a decision in the plan. Downstream
  static and source-only analysis should run on them and the report should name the disposition.
- **Scope:** `build_mode ∈ {compiled, package-only, source-only, skipped_policy, unsupported_platform}`
  on every plan component; `.xcodeproj/project.pbxproj` becomes a discovery marker so iOS is a
  component with a disposition rather than absent; selection-policy rows for `composer`,
  `npm|pnpm|yarn`, `gradle` (by build system, not only `declared_platform`); `job_project_build`
  never sends a non-`compiled` component to an image handler.
  Static target proof is no longer load-bearing; T-036 still owns component build-mode disposition.
- **Done when:** fixture xfails `build-mode-disposition` and `discovery-marker` flip; a plan on the
  fixture publishes with zero BLOCKED image entries for shapes D–G.
- **Refs:** T-035, `appsec-review.toml` `[jobs.job_project_build.settings.build_selection]`.

### T-037 — Recipe provenance: declared, canonical, inferred

- **State:** open
- **Area:** build
- **Blocked by:** T-035
- **Blocks:** T-038, T-041
- **Why:** every build recipe is model-inferred (`ambiguity_reasons` always adds "buildable units
  require inference-derived build recipes"), partitioned 16 units per scope with up to 4 calls
  each. Barracuda spent hours of inference and still had 101 null recipes. Canonical build systems
  have known recipes; the model should be the exception path.
- **Scope:** per component, resolve in order `declared` (T-038) › `canonical` (deterministic
  per build system: cmake -S/-B + --build, make, cargo build --workspace, go build over `go.work`
  use entries, npm run build, composer install/dump-autoload, gradle assemble) › `inferred`;
  record `recipe_provenance` and the declaration hash in the plan; run inference only for
  components still null or marked `infer`; all three pass `validate_build_recipe` and the same
  command policy.
  Static target proof is no longer load-bearing; T-037 still owns declared/canonical/inferred recipe provenance.
- **Done when:** fixture xfail `deterministic-recipe` flips; a Barracuda slice plan has no null
  recipes for cmake/make units and model calls fall by an order of magnitude (recorded in
  `plan["feedback"]`).
- **Refs:** `src/appsec_review/jobs/job_target_analysis_plan/{job,planning}.py`,
  `src/appsec_review/jobs/build_discovery.py::build_recipe_inference_policy`.

### T-038 — Declared builds: operator build plan file

- **State:** open
- **Area:** build
- **Blocked by:** T-037
- **Blocks:** T-046
- **Why:** real targets ship their own build scripts. An operator must be able to say "root X,
  run this script, in this image" and have the pipeline run and capture it without inference.
- **Scope:** an operator-side TOML (never inside the target) passed as `start --build-plan`,
  hashed into the intake handoff and the claim; entries carry `id`, `root` (materialization root),
  `image` (a pinned profile) or `image_id`, `run` argv, `cwd`, optional `products`, allowlisted
  `env`, or just a `mode` disposition; the same block is accepted on
  `[[target_acquisition.systems]].components`. A declaration must name an image: the run never
  builds images. The script runs inside the pinned image with no network under the normal output
  policy. `.bat`/`.cmd`/MSBuild declarations route to the `msvc` profile (T-046) or are recorded
  `unsupported_platform` until it exists. Declared-build failure is an operator fault: no model
  repair; fix the declaration, `plan-repair`, `resume`.
- **Done when:** a declaration for the fixture's `server` and `tools/packer` builds both from the
  repository root with capture, discovery marks their units `covered_by: declared:<id>`, and the
  refinement step reports which covered units compiled.
- **Refs:** T-037, `docs/operations/target-acquisition.md`.

### T-039 — Component-root materialization

- **State:** open
- **Area:** build
- **Blocks:** T-040
- **Why:** `job_language_build._copy_source` (and the probe copy in `job_project_build`) copy only
  the unit's root plus named `dependency_files`. Both documented Barracuda GoogleTest failures are
  `../samples/sample1.cc` missing from a partial workspace; every workspace member and sibling
  include fails the same way, and the repair loop then "repairs" a correct recipe.
  `validate_build_recipe` also requires `source_dir == unit root`, so a recipe cannot even express
  "materialize the repository root".
- **Scope:** materialize the component root (T-035) or, as the first step, the whole accepted
  target, keeping `cwd` at the unit's directory; keep the symlink/escape checks; relax
  `validate_build_recipe` to allow `source_dir` to be an ancestor of the unit root; record the
  materialization root in the receipt.
- **Done when:** fixture xfail `workspace-materialization` flips and
  `test_topology_fixture.py`'s sibling-source compile checks run through the real lane; a Barracuda
  slice builds the vendored gtest from the parent tree.
- **Refs:** `src/appsec_review/jobs/job_language_build/job.py::_copy_source`,
  `src/appsec_review/jobs/job_project_build/job.py::_copy_source`.

### T-040 — Per-component dispatch and coverage reconciliation

- **State:** open
- **Area:** build
- **Blocked by:** T-035, T-036, T-039
- **Why:** `job_project_build` dispatches per unit, so contained units are built standalone and
  the plan's defects are carried forward faithfully. The refinement step already reconciles
  captured compiles back to units; it should be the source of per-unit coverage under a component.
- **Scope:** one dispatch per `compiled` component (root, image, recipe, provenance); sub-units
  never dispatch; after execution, mark each unit under the component `compiled | not-compiled |
  not-applicable` from the capture; coverage and gaps are per component with the per-unit list
  attached.
- **Done when:** a fixture live run (`appsec-review start --target targets/topology-monorepo`)
  dispatches exactly the expected components and `acceptance.topology score` reports no diff.
- **Refs:** T-035, T-039, `docs/architecture/build-topology-and-iterations.md`.

### T-041 — Toolchain runner kinds behind one executor contract

- **State:** open
- **Area:** windows
- **Blocked by:** T-037
- **Blocks:** T-042, T-043
- **Why:** Windows/MSVC targets need an isolated runner and a check of the actual Windows daemon,
  not Linux image inspection or a host-native fallback.
- **Scope:** The [first slice](plans/windows-msvc-build.md) binds one standalone `Release|x64`
  application to an operator Windows context and pinned MSVC profile. Pin update, verification
  and signing distinguish the daemon. A remote canary and drift refusal remain to be demonstrated.
- **Done when:** pin verification passes against a Windows-daemon image and refuses a drifted one;
  a `WindowsContainerExecutor` fake runs through the language-build lane in unit tests.
- **Refs:** `src/appsec_review/container_runtime/build_executor.py`,
  `src/appsec_review/jobs/job_image_pin_verification/`.

### T-042 — MSVC Windows container image

- **State:** open
- **Area:** windows
- **Blocked by:** T-041
- **Blocks:** T-043
- **Why:** MSVC/MSBuild targets (`.bat`, `.sln`, `.vcxproj`) are a real share of the game
  codebase. Microsoft's Build Tools container pattern (`windowsservercore` + `vs_BuildTools.exe
  --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended`) gives a pinned, disposable
  image under the existing Visual Studio license (never published to a public registry).
- **Scope:** The [private Windows image](../containers/buildenv/msvc/README.md) is in the catalog,
  not in the Linux bulk build. Its fixed worker uses a verified offline VS layout and the
  operator-provisioned toolset. Commissioning, licensing and live acceptance on the designated
  Windows daemon are still outstanding; no observed image ID is committed.
- **Done when:** `audit-buildenv-msvc:local` is pinned on HAL5000, the fixture gains a `.vcxproj`
  shape that builds through the lane, and PDBs reach `job_debug_symbol_indexing` via
  `--compiler-target msvc`.
- **Refs:** T-006 (legacy Windows section; this supersedes its VM-only sequencing),
  `docs/architecture/windows-native-analysis-vm.md` (gates to fold in; see T-049).

### T-043 — MSVC compile capture tiers and CodeQL on Windows

- **State:** open
- **Area:** windows
- **Blocked by:** T-042
- **Why:** no `bear` on Windows; capture quality must be recorded, not assumed.
- **Scope:** tier 1 CMake `-G Ninja -DCMAKE_EXPORT_COMPILE_COMMANDS=ON` under `cl.exe`; tier 2
  `msbuild -bl` binlog → CL/Link invocations; tier 3 `_CL_=/sourceDependencies <dir>` per-TU JSON
  plus a `cl.exe` PATH shim for arbitrary scripts; receipt field `capture_quality ∈ {complete,
  partial, inventory-only}`; CodeQL Windows CLI in-image tracing the accepted build for
  `job_cpp_compiled_analysis`.
- **Done when:** each tier has a fixture and the refinement step consumes all three.
- **Refs:** T-042, `docs/operations/codeql-analysis.md`, `docs/operations/windows-msvc-build.md`.
  The first slice retains the protected MSBuild binary log, not an extracted per-TU command database.

### T-044 — Unity editor image: operator provisioning runbook and settings

- **State:** open
- **Area:** mobile
- **Why:** `config/unity.py` requires an already provisioned, licensed editor image; the pipeline
  never installs or licenses Unity (correct). Nothing documents how the operator provides it, and
  `[jobs.job_project_build.settings.unity]` holds only `enabled = false`.
- **Scope:** `docs/operations/unity-editor-image.md`: match `m_EditorVersion` from the target's
  `ProjectSettings/ProjectVersion.txt`, pull the GameCI `unityci/editor:ubuntu-<version>-android-3`
  image, activate the operator's license inside it, verify `license_ready`, pin with
  `update-image-pins --write`; a complete settings stanza ready to flip `enabled = true`. Unity stays
  `skipped_policy` (T-036) until then.
- **Done when:** the runbook exists and a Unity fixture (topology shape D) is dispositioned
  `skipped_policy` with `enabled = false` and `compiled` with a declared image in a unit test.
- **Refs:** `src/appsec_review/config/unity.py`, `src/appsec_review/jobs/unity_build.py`, T-007.

### T-045 — Topology fixture xfail burn-down

- **State:** open
- **Area:** testing
- **Blocked by:** T-035, T-036, T-037, T-039
- **Why:** `tests/test_topology_fixture.py` carries 54 strict xfails, each tagged with a reason
  code; they are the executable form of T-035–T-039. A strict xfail that starts passing fails the
  suite, so marks must be removed as behavior lands.
- **Scope:** when a T-item above closes, remove its reason code's marks and update the task doc's
  gap table; add fixture shapes for `.vcxproj` (T-042) and a declared build (T-038).
- **Done when:** zero xfails remain and the live `acceptance.topology score` run is clean.
- **Refs:** `docs/tasks/2026-11-07-topology-fixture-monorepo.md`.

### T-046 — Barracuda slice target and declaration

- **State:** open
- **Area:** build
- **Blocked by:** T-038, T-039
- **Why:** the full Barracuda run takes eight hours per iteration; polyglot-case targets exercise
  lanes, not topology. A slice (`fsh-server/Server`, or the protobuf/gtest subtree plus its
  consumers) reproduces the real failure shapes at a tenth of the size.
- **Scope:** `targets/barracuda-slice` (gitignored, operator-prepared), a `targets/barracuda-slice.build.toml`
  declaring the server build in the `native` image and the website/Unity/iOS dispositions; run with
  `start --target … --build-plan …`.
- **Done when:** the slice plan publishes with components and no sibling-source failures, and the
  declared server build produces compile captures on the first run.
- **Refs:** `docs/architecture/build-topology-and-iterations.md` (historical run 2026-11-04-0003).

### T-047 — Post-merge unit-test failure triage

- **State:** open
- **Area:** testing
- **Why:** the fleet "typed job input contracts" merge (`fe328d76`) introduced ~70 new unit-test
  failures (native SBOM, language_build dotnet, tool_input_support, target_artifact_intake,
  review/test_judge, project_build) with messages such as `required input unavailable:
  job_artifact_indexing/handoff`. Most look like fixtures that build run trees by hand without the
  now-mandatory producers; some may be runtime regressions for buildless components.
- **Scope:** classify each failing test as stale fixture or runtime regression; fix fixtures
  through `consume`/`inputs` helpers, not by relaxing contracts; file any runtime regression as its
  own T-item.
- **Progress:** 2026-11-11: four stale fixtures repaired (`61a7718a`: the shared fake executor in
  `tests/capture_fakes.py` supplies compiler profiles, default-collection tests, acceptance
  inventory job list, configuration-layer assertions, judge-test fixture). The undeclared-input
  runtime regressions were T-054. Remaining, classified stale and not fixed: about 75 tests that
  build single-job graphs or hand-written run trees in `tests/test_language_build.py`,
  `tests/test_project_build.py`, `tests/test_tool_input_support.py` and
  `tests/test_native_sbom_job.py`. Unclassified judge and budget-clock failures are T-083.
  T-009 validation on 2026-11-12 also reproduced two stale release-insertion fixtures against
  clean base `60e562e0`: `test_configured_disabled_grype_never_calls_runner_and_publishes_gap`
  in `tests/test_artifact_security_analysis.py` and
  `test_job_has_explicit_dispositions_and_reuses_only_successful_tool_checkpoints` in
  `tests/test_evidence_collection_job.py` duplicate existing TOML release keys (lines 113 and 148).
  They fail before scanner behavior and remain unfixed; focused Grype consumer units cover the
  changed cache boundary separately.
  The 2026-11-18 origin-main repair also reproduced five stale model/default assertions in
  `tests/test_runtime_profiles.py` and the conflicting `job_review_data_indexing` lineage in
  `tests/test_remediation_jobs.py` against unchanged code in `4ab4a1e` (base `3d1dc3d7`).
  They remain named baseline gaps; the new report, remediation, model-floor and profile-parity
  regressions are covered by the focused repair units.
  The ALL-ISSUES ledger independently reproduced the five profile nodes at `b9aad27b` on
  2026-11-19: `tests/test_runtime_profiles.py::test_dev_is_the_default_and_keeps_todays_values`,
  `::test_prod_loads_the_exact_models_and_limits`,
  `::test_model_preflight_and_connectivity_list_the_active_profiles_models`,
  `::test_prod_is_a_hashed_layer_frozen_in_the_resolved_document`, and
  `::test_profile_and_capacity_overlay_produce_both_layers_in_order`.
  Two focused selections returned 3 failed/2 passed (6.70 s) and 2 failed (2.80 s), with two
  shuffled workers and no case over ten seconds. These are stale verifier/model assertions;
  preserve the checked-in profile policy when repairing them. Four other audited stale cases
  are separately registered in T-5223, not included in this count.
  The five profile assertions were repaired in `100dfd75fdeb5e0b0cb4f34341691e970cac7454`,
  preserving declared models and verifier policy. The combined six-file selection passed
  134 cases in 33.54 s on main, two shuffled workers, no skips or cases over ten seconds.
  This closes those five named cases, not this broader baseline-triage item.
- **Done when:** the differential against `fe328d76`'s baseline shows no failures attributable to
  the merge.
- **Refs:** `docs/tasks/2026-11-07-job-control-schema-standardization.md` (differential method).

### T-048 — Rethink unit-test speed

- **State:** open
- **Area:** testing
- **Why:** the full unit suite is slow enough that live tests are being run instead of it, and it
  carries ~900 environment-dependent failures outside the reference host. Deferred by the owner
  until after the next live test cycle.
- **Scope:** to be defined; candidates include splitting Docker-touching tests out of the unit
  path (see T-052), session-scoped fixtures for run trees, and `pytest-xdist` by default.
- **Measured (job pass 07):** a runner-driven unit test (intake → catalog → one job on a tiny
  synthetic target) costs ~7 s serially; a profile puts about half in `storage.shared.safe_path`
  (≈14.7k calls per run, each a per-component symlink walk) and most of the rest in the handoff's
  reference verification. Every job pass adds ~10 such tests, so this is the lever.
  The 2026-11-18 audit found `tests/test_final_report.py` repeatedly rebuilding a whole scripted
  review/gate/report chain under shuffled collection (90-94 seconds per case). The 300-second
  run was stopped without increasing its deadline; this legacy coverage remains a named gap.
  Report-unit tests exercise the repaired publication independently. Three OSV graph-fixture
  tests were narrowed to the real scanner unit with the same assertions: the whole file now
  finishes in 3.52 seconds, with no case over ten seconds.
- **Done when:** a scoped decision is recorded here and the unit path runs in minutes on a
  developer host.

### T-049 — Supersede the Windows native-analysis VM design for builds

- **State:** open
- **Area:** windows
- **Blocked by:** T-042
- **Why:** `docs/architecture/windows-native-analysis-vm.md` designs an ephemeral Windows VM with
  legal, provenance, isolation, tooling, capacity, mock-test and live-acceptance gates. The MSVC
  Windows container (T-042) supersedes the VM for builds; the still-valid gates (licensing, no
  target execution, immutable evidence export, verified teardown) must be carried into the new
  design rather than silently dropped.
- **Scope:** decide per gate: carried into T-042, kept for a VM-only capability (e.g. target
  execution for dynamic evidence, T-026), or retired; mark the VM doc superseded for builds.
  (Formerly `docs/windows-native-analysis-todo.md`.)
- **Done when:** the VM doc states its remaining scope and `T-042`'s doc lists the inherited gates.

### T-050 — Container catalog: deferred acceptance work

- **State:** open
- **Area:** images
- **Why:** items carried from the former `containers/TODO.md`.
- **Scope:**
  - GCC counterpart to `audit-buildenv-cpp` (`CC=gcc CXX=g++`, sanitizer runtimes, `-fanalyzer`)
    and a recorded retry on GCC when the clang build fails; needs a second native profile per
    family in `job_project_build`.
  - SVF now has a dedicated image and producer. Its live fixture still loads an unbound catalog
    and compares the absent `image_id`, so an installed image can be skipped. Bind that fixture
    to the host-owned effective configuration and cover image selection offline before any
    separately authorized live run. Decide the remaining CodeChecker/deferred
    `audit-native`, `audit-codeql`, `audit-lsp-vendor` entries independently.
  - Share only explicit LSP payload layers; add language-server fixtures.
  - Binary analysis: a specialized capability only when BLint/Syft/Grype/Trivy fail a job contract;
    no curl-to-shell installers, no duplicated scanners.
  - `tool-ghidra`: close `containers/tools/ghidra/LICENSE.md` open items, one reviewed `base-jdk`,
    pin `image_id`, lint the Dockerfile, add a PE fixture.
  - ScanCode: evaluate a fixed release; compare incremental value with Syft before enabling.
  - Microsoft SBOM Tool / SBOM Assembly: stay replaced by Syft unless a contract proves a gap.
  - Document conversion: complete hashed `.deb` closure for pandoc/poppler; PDF/DOCX fixtures.
  - `tool-report-latex` is already called by dossier publication; correct its stale catalog
    purpose text rather than claiming the integration is missing. Any change to its manual
    catalog policy and the pdftoppm visual check remains a separate decision/validation.
    Observed image IDs belong in host bindings, not the tracked catalog.
  - Correct `buildenv-native-toolchain`'s purpose description: Java, Android and .NET images
    do not all inherit that image. README corrections do not change the authoritative catalog.
  - Reconcile the cve-bin-tool maintenance builder's legacy `image`/optional `image_id` pair
    with host-owned bindings. Its unpinned Docker path can build a missing image and skips
    signature verification for that newly built output; document this existing commissioning
    boundary without instructing operators to store observed IDs in tracked TOML.
  - Dagster: orchestration is a deployment concern; do not restore its archived image.
- **Done when:** each bullet is either closed or promoted to its own T-item.
- **Refs:** `containers/README.md`, `containers/buildenv/README.md`, T-051,
  `containers/catalog.toml`, `tests/live/test_svf_live.py`,
  `src/appsec_review/jobs/job_dossier_publication/job.py`,
  `src/appsec_review/reporting/dossier_render.py`,
  `src/appsec_review/jobs/job_third_party_data_sync/steps/cve_bin_tool_db_build/database.py`,
  `docs/operations/signing.md`.

### T-051 — Host-local image pins: bind the observed image ID into the run

- **State:** done (2026-11-10, docs/tasks/2026-11-10-t051-host-local-pins.md)
- **Area:** images
- **Why:** Docker IDs and installed CodeQL runtimes describe one host's daemon, not a portable
  recipe. Committing these observations makes hosts overwrite each other's identity bindings.
- **Scope:** ignored `deploy/dagster/host-pins.toml`, generated by `update-image-pins`, carries observed
  IDs and explicit CodeQL preinstalled runtime declarations. The typed loader applies it before
  validation; gate, signer, preflight and executors consume the effective configuration. Runs freeze
  its bytes and identity. Readiness makes no pin commit; recipe tags and asset payload hashes stay
  committed. Manual build fixtures use host bindings rather than an opt-in temporary re-pin.
  William approved a fresh c094 run after this incompatible cutover; preserve `2026-11-10-0002`,
  its frozen configuration and acceptance evidence. Do not weaken repair admission to reuse it.
- **Done when:** the focused unit differential has no new failures, an updater invocation changes no
  tracked recipe, and a fresh c094 run verifies and freezes this host's exact image bindings.
- **Refs:** `docs/tasks/2026-11-10-t051-host-local-pins.md`,
  `docs/operations/image-pin-verification.md`, `docs/operations/run-readiness.md`.

### T-052 — Decide the home of Docker-engine-touching unit tests

- **State:** done (2026-11-12, branch t052-docker-engine-tests; moved to tests/integration and tests/live, see Refs)
- **Area:** testing
- **Blocks:** T-048
- **Why:** several unit-collected tests invoke a real Docker engine and skip when it or an image
  is missing, so their outcome depends on host state: `tests/test_banned_functions.py`,
  `tests/test_cpp_cert_rules.py`, `tests/test_cpp_memory_safety_rules.py`,
  `tests/test_dossier_live.py`, `tests/test_lua_game_rules.py`, `tests/test_native_sbom_image.py`,
  `tests/test_poc_live_compile.py`, `tests/test_syntax_retrieval.py`,
  `tests/test_tree_sitter_ast.py`, `tests/reporting/test_pdf_docker.py`, and
  `tests/orchestration/dagster/test_definitions.py::test_wave1_dagster_path_runs_application_graph`
  (whose `skipif` decorates the helper `_missing_catalog_images`, not the test). Tests that only
  assert `docker` argv through fakes are unit tests and out of scope. (Formerly the "Deferred work"
  section of `AGENTS.md`.)
- **Scope:** move them to an explicit integration path or replace the engine with a fake at the
  subprocess boundary. Not a merge or test gate.
- **Done when:** the unit path has no test whose result depends on a running engine.
- **Refs:** `tests/integration/test_banned_functions_engines.py`,
  `tests/integration/test_cpp_cert_rules_engines.py`,
  `tests/integration/test_cpp_memory_safety_rules_engines.py`,
  `tests/integration/test_lua_game_rules_engines.py`,
  `tests/integration/test_syntax_retrieval_live.py`, `tests/integration/test_tree_sitter_ast_live.py`,
  `tests/integration/test_dossier_live.py`, `tests/integration/test_poc_live_compile.py`,
  `tests/integration/test_native_sbom_image.py`, `tests/integration/test_pdf_docker.py`,
  `tests/live/test_dagster_wave1_live.py`; the tests skip there, naming the gap, without the engine
  or an image, because faking the engine would prove nothing about the rule packs and images they
  exist to check. `docs/architecture/testing.md` (unit harness, item 7).

### T-053 — Decide whether review_intake keeps its own model gate

- **State:** done (2026-11-08, docs/tasks/2026-11-08-job-pass-04-review-intake.md)
- **Area:** pipeline
- **Why:** `job_review_intake.model_preflight` repeats `job_model_connectivity`'s live provider
  check two jobs later, with one difference: an unwired check returns `NOT_APPLICABLE` and the
  intake publishes, where the connectivity gate refuses the claim. Both now call
  `verify_configured_models`, so they cannot drift again, but a review pays two provider
  round-trips and has two places to fail for one question. Found in job pass 01
  (`docs/tasks/2026-11-08-job-pass-01-model-connectivity.md`).
- **Scope:** at the intake audit decide: drop the intake preflight and have intake consume the
  connectivity handoff (it is `propagate_handoff=False` today, so that means a contract input), or
  keep it as a deliberate second check and make its unwired behaviour refuse like the gate.
- **Done when:** one of the two is implemented and `tests/test_model_preflight.py` asserts it.
  Decided: keep it. Intake's handoff must be self-contained to be reusable (pinning the
  always-execute gate would invalidate intake on every dispatch), downstream contracts declare
  intake's `model_preflight` dataset as the cited evidence, and both checks share
  `verify_configured_models`. The unwired behaviour stays `NOT_APPLICABLE`, explicit and tested
  (`tests/test_review_intake.py::test_an_unwired_check_is_recorded_as_not_applicable_not_hidden`).
- **Refs:** `src/appsec_review/jobs/job_review_intake/job.py`, `src/appsec_review/jobs/job_model_connectivity/job.py`.

### T-054 — Declare the inputs binary_evidence_indexing and artifact_indexing actually read

- **State:** done (2026-11-11, 962ed773)
- **Area:** pipeline
- **Why:** since the fleet "typed job input contracts" merge, `job_binary_evidence_indexing` fails
  at publication with `undeclared consumption by job_binary_evidence_indexing: job_target_catalog/handoff`
  (6 tests in `tests/test_binary_evidence_indexing.py`) and `job_artifact_indexing` fails on the
  prebuilt, buildless path with `undeclared consumption by job_artifact_indexing: job_review_intake/handoff`
  (`tests/test_target_artifact_intake.py`, 2 tests). Both jobs read a producer their `JobContract`
  does not declare. These are runtime regressions for the no-build path, not stale fixtures.
- **Scope:** add the missing `InputRequirement`s to each job's `datasets.py` contract (and
  `schedule_after` where ordering is implied), re-run the two files, and check the other
  post-merge failures for the same signature when their jobs come up in the pass. For
  `job_artifact_indexing` the intake read comes through `load_target_catalog`, which job pass 07 gave
  an `intake_target_root` keyword: a job that does not use `ScanCatalog.target_root` passes `False`
  rather than declaring an input it never reads. Part of T-057 Phase 1.
- **Outcome:** `962ed773` (branch commit `d4aabebe`) declared the missing inputs. The scope was
  wider than the title: review `2026-11-11-0002` failed at 13 of 42 jobs on the same signature in
  `job_evidence_collection`, `job_language_build` and `job_build_iteration`, which the commit also
  covers. The undeclared-consumption check is unchanged.
- **Done when:** the eight tests pass without weakening the undeclared-consumption check.
- **Refs:** T-047, `src/appsec_review/runtime/inputs.py`, `src/appsec_review/runtime/consume.py`.

### T-055 — Catalog gaps as records so job_target_catalog can be strict

- **State:** done (2026-11-15, 4ea6146a7)
- **Area:** topology
- **Why:** `job_target_catalog` emits free-text and `{path, reason}` gaps from the inventory,
  engine discovery, unsupported-build detection and the four retrieval-index builders
  (`IndexIdentity.gaps` are strings rendered by `_gap_text`), so it stays on the legacy free-text
  list and its failures are untyped `RuntimeError`/`ValueError`s. Found in job pass 05
  (`docs/tasks/2026-11-08-job-pass-05-target-catalog.md`).
- **Scope:** `producer-gap/1` records at every catalog unit (path-scoped via
  `interchange.path_gap_records`), index coverage rows carrying the record ids rather than joined
  text, typed `CatalogError` classes, `strict_gaps=True`, and the job removed from
  `tests/test_gap_contract.py`'s legacy list. The retrieval-index schema (`retrieval-index/2`)
  must keep its shape or bump.
- **Done when:** `tests/test_target_catalog_job.py::test_configured_topology_matches_the_job`
  asserts `strict_gaps` and the legacy list shrinks by one.
- **Refs:** T-035, `src/appsec_review/jobs/job_target_catalog/job.py`, `src/appsec_review/indexing/`.

### T-056 — Build discovery test program: build points, total assignment, case matrix

- **State:** open
- **Area:** topology
- **Blocks:** T-035, T-036, T-039
- **Why:** discovery's atom is a marker file and its fallback atom is a source file; neither is a
  build point (a CMake target, a Make rule, a `.sln` project, a Cargo package, a Gradle module…),
  and a source is never a unit. Build systems nest, run in parallel over the same sources, reach
  across trees and are conditional, across languages; the code has pairwise rules for a few of
  these and no systematic positive/negative tests. Discovery decides what the buildable things are,
  so it must be the most tested piece of the review.
- **Scope:** `docs/plans/build-discovery-test-program-2026-11-08.md`: the discovery contract (a
  total, explainable assignment of every path to a unit's evidence, a source-only scope, context or
  a policy exclusion; named non-units; evidence with file and line; determinism), the
  `test/discovery/cases/<NNN>-<slug>/{tree,expect.json}` fixture layout with strict `pending`
  entries, the case matrix (A single systems and look-alikes, B nesting, C parallel systems, D
  cross-tree, E conditional, F multi-language, G scale/hostile) and the sub-items T-056.1–.7
  (harness; build points; loose sources become source-only scopes; the matrix in three tranches).
  `native_components` from job pass 05 was interim and is retired (2026-11-08). Progress: T-056.1
  done, T-056.2 done (`jobs/build_points.py`, 2026-11-08), T-056.3 done in discovery/catalog; cases
  010–120 written (73 cases) with strict `pending` entries; plan §2.1 (2026-11-08) records the
  contract decisions the first tranche raised — a root that drives members is the unit and the
  members are its build points (`drives`), parallel systems at one root both exist with a
  `capture_authority`, solution family follows the listed projects, generated trees are never
  units, the context/evidence/inert name tables, the fact vocabulary. Decision 1 landed 2026-11-08
  (members fold into the driving root: `.sln` projects, Gradle includes, Cargo/Go/npm workspace
  members, Maven modules, `add_subdirectory`/`FetchContent`/`ExternalProject_Add`, `$(MAKE) -C`,
  `subdir`, `SUBDIRS`; cross-system drives via `invokes:<tool>`/`externalNativeBuild` leave the
  driven unit standing with `driven_by`; `build-systems/4`; vocabulary in plan §2.1 item 11;
  pending 542 → 313). Decision 2 landed 2026-11-08 (Makefiles beside cmake/meson/autotools are
  read: generated → inert, wrapper → context, compiling → parallel unit; `parallel_with`,
  `capture_authority`, `generated_by`; pending → 294). Decision 3 landed 2026-11-08 (solution
  family from the listed projects, listed projects are never markers, `missing_project` unresolved
  kind, CMake build trees inert; pending → 187). Decision 4 landed 2026-11-08 (`installed_trees`:
  node_modules, Cargo/Go/Composer vendor, Pods → context; buildSrc → context; Go testdata → inert;
  pending → 164). Items 5–8 landed 2026-11-12 (context files owned by the unit of the system that
  reads them, prose and `.filters` inert, `setup.cfg`/`Makefile.am`/doc-only Makefile/tooling-only
  `package.json` look-alikes demoted, `.asmdef`/`pnpm-workspace.yaml`/root `.xcworkspacedata`
  evidence, header prerequisites and meson include dirs bind, unnamed headers follow the first
  point, every interpreted language is a source-only scope; pending → 103). Next: T-056.5/.6
  facts; the remaining matrix-A entries are Unity player targets, Xcode target sources, SwiftPM,
  and node/Python/Composer package sources (T-056.2).
- **Done when:** every case in the matrix has no `pending` entry and `build-systems.json` carries
  build points with evidence for every unit; the composite monorepo's xfails are re-expressed as
  `pending` entries or closed.
- **Refs:** `docs/plans/build-discovery-test-program-2026-11-08.md`, `src/appsec_review/jobs/build_discovery.py`,
  `docs/tasks/2026-11-08-job-pass-05-target-catalog.md`, T-045.

### T-060 — Track findings across revisions with a stable identity

- **State:** done (2026-11-11, docs/architecture/finding-metrics.md section 12)
- **Area:** review
- **Blocks:** T-061
- **Why:** nothing can say whether a previous finding was fixed. The experiments normalizer hashes
  the source revision into `root_cause_id` ("different source revisions remain different
  identities"), and no run reads a prior run's findings, so the same defect at two commits is two
  unrelated findings. Found in the 2026-11-11 metrics critique.
- **Scope:** a revision-independent finding fingerprint (CWE, normalized path, enclosing function,
  source and sink symbols, code-context hash; no commit and no line number) with exact and
  relocated match tiers, and a per-run lifecycle against a named prior run: `new`, `persisting`,
  `regressed`, `not_redetected` (absent, code unchanged), `not_covered` (the unit was not reviewed
  this run) and `fix_candidate` (absent, code changed). Absence alone never yields `fixed`; that
  state belongs to T-061. Per-changelist use reports the findings a change introduced.
- **Done when:** a unit test over two recorded finding sets of one target at two revisions assigns
  every prior finding exactly one lifecycle state, including a moved function and an uncovered
  unit, and the run-metrics summary carries the counts with null, not zero, when no prior run is
  named.
- **Refs:** `src/appsec_review/observability/experiments/contracts.py` (`root_cause_id`),
  `docs/operations/glasswing-experiments.md`, `docs/operations/metrics.md`, T-030.
  Remaining work: T-073.

### T-061 — Verify a fix by re-checking the prior finding

- **State:** in-progress
- **Area:** review
- **Blocked by:** T-067, T-074
- **Why:** open-ended discovery is not repeatable enough to treat a finding's absence as a fix, and
  `docs/operations/metrics.md` already states that no completion metric establishes a fixed finding.
- **Scope:** for each `fix_candidate` and `not_redetected` finding of T-060, one bounded
  verifier task on the new revision that is given the prior claim and its evidence and returns
  `fixed` (the guard or change is cited), `still_present`, or `insufficient_evidence`. Results are
  recorded per finding; counts by state enter the run metrics.
- **Done when:** on the fix-pair corpus of T-067 the post-fix revision yields `fixed` and the
  pre-fix revision `still_present` for the keyed defects, with the miss and false-fix counts
  reported.
- **Refs:** T-060, T-067, `src/appsec_review/jobs/job_remediation_validation/`,
  `src/appsec_review/jobs/job_poc_generation/sandbox.py`,
  `tests/unit/job_poc_generation/test_slim_repro_and_sandbox.py`,
  `tests/unit/job_remediation_validation/test_sandbox_repro_validation.py`.
  Progress (2026-12-16, `feat/audit-remediation`, `f83b67ac2`): in-run opt-in isolated container
  sandbox PoC execution (`execute_in_sandbox`, `sandbox-execution.json`), post-patch PoC
  re-verification proving `patch_stops_repro` (`sandbox-repro-validation.json`), and slim
  standalone developer reproducers (`slim_reproducer.json`) are implemented and unit-tested.
  Remaining work: T-074 cross-run `observability/findings/recheck.py` verifier transport and live
  T-067 CVE fix-pair corpus evaluation.

### T-062 — Measure triage effectiveness against answer-key labels

- **State:** done (2026-11-11, docs/architecture/finding-metrics.md section 12)
- **Area:** review
- **Why:** `triage_reduction` measures volume only. `ratio_over_resolved` reaches 1.0 when triage
  dismisses everything, it adds `no_claim_raised` (silence) to `dismissed_by_adjudication`
  (a reasoned refutation), and no run reports how many true leads triage removed. The
  retention and removal formulas exist only in the offline experiments module.
- **Scope:** on a corpus run, label every lane A lead inside a key scope from the answer key and
  add to the section: true-lead retention, false-lead removal, the stage that removed each true
  lead (red no-proposal, blue, judge, verifier), and the share of negative controls that end
  `supported` or `confirmed`. Report the two reduced dispositions as separate ratios and stop
  presenting a combined ratio without the retention figure beside it. Without a key the labelled
  fields are null.
- **Done when:** unit tests over a recorded lane A document and key produce the labelled counts and
  per-stage attribution, and `stepwise.py system` prints them beside the funnel.
- **Refs:** `src/appsec_review/observability/triage_reduction.py`,
  `src/appsec_review/acceptance/funnel.py`, `src/appsec_review/observability/experiments/metrics.py`
  (`_triage`), `docs/operations/metrics.md`.
  Remaining work: T-077.

### T-063 — Score the published review findings by default

- **State:** done (2026-11-11, docs/architecture/finding-metrics.md section 12)
- **Area:** testing
- **Why:** detector scoring treats scanners as the subject and the final findings as an optional
  producer (`--include-review`), although the published findings are the product. The strict
  two-line match undercounts model findings that cite the missing check and not the sink, the
  CASTLE score is a composite with arbitrary weights and a Top-25 bonus that favours web weaknesses,
  and `accuracy` mixes per-report false positives with per-case true negatives.
- **Scope:** `review` scored by default, with an unavailable final report still a named gap; a
  function-scope and weakness-family match for `review` reported beside the strict match; marginal
  contribution computed on true and false positives; the CASTLE score kept only in the
  paper-reference comparison; `accuracy` removed or recomputed on cases. Schema bump of
  `appsec-review/detector-scoring/1`.
- **Done when:** `tests/test_detector_scoring.py` covers the default `review` producer, both match
  rules and the case-based rates, and the `acceptance_trend` adapter reads `review` without a flag.
- **Refs:** `src/appsec_review/acceptance/scoring.py`, `docs/reviews/castle-style-detector-scoring.md`,
  `docs/operations/acceptance-funnel.md`.

### T-064 — Report severity-banded actionable yield

- **State:** done (2026-11-11, docs/architecture/finding-metrics.md section 12)
- **Area:** review
- **Why:** no metric says how many results are worth a developer's time. `finding_states` counts
  `FINDING_TRANSITION` events, so one finding with two transitions is counted twice, and it has no
  severity, CWE or component dimension. Severity bands and ship-block status exist per finding but
  feed no metric, and answer keys carry no expected severity, so over- and under-rating cannot be
  measured.
- **Scope:** a final-state snapshot of published findings, deduplicated by root cause, by severity
  band, ship-block status, CWE family and lane; yield of confirmed high and critical findings per
  run, per reviewed KLOC and per known cost; the unrated (`decision_pending`) share; the duplicate
  rate after clustering. Optional `severity` on `[[defect]]` in `expectations.toml`, with a severity
  agreement count and precision within the high and critical band on corpus runs.
- **Done when:** the run-metrics summary carries the section with null for unavailable inputs, and a
  unit test shows a finding with several transitions counted once.
- **Refs:** `src/appsec_review/observability/telemetry.py` (`finding_states`),
  `src/appsec_review/review/ship_block.py`, `src/appsec_review/review/scoring/risk_model.py`,
  `src/appsec_review/acceptance/scoring.py`.

### T-065 — Feed real runs into the stability experiments

- **State:** done (2026-11-11, docs/architecture/finding-metrics.md section 12)
- **Area:** testing
- **Why:** run-over-run stability, pairwise stability and recurrence are implemented but
  `rebuild` reads only a hand-assembled document; the accepted-artifact adapter is still owed, so
  no real run has a stability figure. Single-run recall on a seven-defect key moves 14 points per
  defect and carries no interval.
- **Scope:** an adapter that builds launch and completion records from an accepted run at the
  candidate, verified and published stages; per-defect detection rate over repeated corpus runs
  with a binomial interval; stability of the high and critical subset; counts of root causes whose
  severity or disposition changes between comparable runs.
- **Done when:** the adapter turns recorded run fixtures into a valid
  `appsec-review/quality-experiment/1` document under unit test, and the operations doc gives the
  manual command for a five-run corpus series. The series itself is user-owned.
- **Refs:** `src/appsec_review/observability/experiments/`, `docs/operations/glasswing-experiments.md`,
  `docs/reviews/appsec-system-review-2026-11-06.md` (section 10).

### T-066 — Compare quality trends across prompt model and configuration changes

- **State:** done (2026-11-11, docs/architecture/finding-metrics.md section 12)
- **Area:** testing
- **Why:** `compare_trends` returns `incomparable` unless corpus, configuration, prompt and model
  identities are all equal, so it cannot answer whether a prompt or model change helped. The
  implementation and model identities are operator-supplied arguments, not read from the run.
- **Scope:** comparability requires the same corpus, key, scorer, role and case count; prompt, model
  and configuration identities become recorded independent variables named in the result.
  Identities are read from the run's frozen configuration and guidance bundle, and a mismatch with
  a supplied value is an error.
- **Done when:** `tests/test_operations_quality.py` compares two trends that differ only in prompt
  identity and reports the changed variable with the metric deltas.
- **Refs:** `src/appsec_review/observability/quality.py`, `docs/operations/quality-and-retention.md`.

### T-067 — Build a CVE fix-pair corpus and a private holdout

- **State:** in-progress
- **Area:** testing
- **Blocks:** T-061
- **Why:** the keyed corpora are seven seeded defects with seven controls and CASTLE-C250, which is
  public single-file C that a model may have memorised. Neither resembles a game codebase or
  exercises fix detection.
- **Scope:** pinned pairs of pre-fix and post-fix commits for published CVEs in open game and
  engine code, each with a key entry on the pre-fix revision and a control on the post-fix
  revision, held outside the target like the existing keys; a second set never used for prompt or
  guidance tuning, with its use recorded. Target acquisition and pinning stay with the user.
- **Done when:** at least ten pairs are keyed, the loader validates them, and a document lists the
  candidate projects and the licence of each.
- **Refs:** `test/acceptance/`, `src/appsec_review/acceptance/scoring.py`,
  `docs/reviews/castle-style-detector-scoring.md`, T-005. Candidates (26 verified pairs, none
  pinned or keyed yet): `docs/reviews/fix-pair-corpus-candidates.md`,
  `test/acceptance/fix-pairs-candidates/pairs.toml`.
  Shortlist and qualifications:
  [`docs/reviews/fix-pair-corpus-shortlist.md`](reviews/fix-pair-corpus-shortlist.md).

### T-068 — Measure hunt-lane value and attack-surface coverage

- **State:** done (2026-11-11, docs/architecture/finding-metrics.md section 12)
- **Area:** review
- **Why:** lane B claims are only counted as excluded from triage reduction, so nothing shows what
  the review found that no scanner flagged, which is the case for running it at all. Finding
  counts also have no denominator: nothing reports how much of the exposed surface was reviewed.
- **Scope:** per run, confirmed and supported hunt-lane findings with no scanner observation at the
  same root cause, by CWE family; and coverage of catalogued entry points (network handlers,
  parsers, RPC handlers, file loaders) as reviewed, not admitted and not built, from existing
  package and admission records. No target scan at metric time.
- **Done when:** both sections are in the run-metrics summary under unit test, with uncovered
  entry points listed by residual-coverage reason.
- **Refs:** `src/appsec_review/observability/triage_reduction.py` (`hunt_lane_claims_excluded`),
  `src/appsec_review/review/packages.py`, `docs/architecture/review-prioritization.md`.
  Remaining work: T-073, T-156. Completed offline formulas do not establish independently
  labelled hunt novelty or receipt-backed surface coverage; see
  [hunting review](reviews/2026-11-13-threat-driven-hunting-review.md) and
  [evaluation design](architecture/threat-driven-hunting-enhancement.md#verification-and-empirical-evaluation).

### T-069 — Ingest developer outcomes and audit dismissed leads

- **State:** done (2026-11-11, docs/architecture/finding-metrics.md section 12)
- **Area:** review
- **Why:** on a real target the only ground truth is what the developers do with a finding, and
  nothing records it. Dismissed leads are never sampled, so the miss rate of triage on real code is
  unknown. No metric says whether a finding is complete enough to act on.
- **Scope:** an operator-supplied outcome file keyed by the T-060 fingerprint (fixed, rejected as
  false, accepted risk with expiry, duplicate), admitted as labels; fix rate, rejected rate and
  time to disposition by severity band; a reproducible random sample of dismissed and no-claim
  leads exported for human labelling, with the estimated miss rate and interval; per finding, the
  presence of a resolving entry-to-sink path, stated preconditions, an owner and a validated fix.
- **Done when:** unit tests admit an outcome file and a labelled sample and produce the rates, and
  the final report states actionability completeness per finding.
- **Refs:** T-060, `src/appsec_review/observability/experiments/contracts.py` (labels),
  `docs/operations/final-report.md`.
  Remaining work: T-076. T-154 extends the completed random-audit mechanism with stratified,
  population-bound sampling; it does not reopen the implemented formulas. See
  [triage design](architecture/triage-verifier-enhancement.md#5-independent-evaluation-design).

### T-070 — Slice findings by a game threat model

- **State:** in-progress
- **Area:** review
- **Why:** severity and every metric use a generic application matrix. A game team ranks by
  attacker position and by what it can fix, and no persona, corpus case or key entry covers the
  weaknesses specific to games.
- **Scope:** per finding, recorded attacker position (client to dedicated server, server to client,
  peer to peer, hostile content such as mods, maps, replays and save files, local), ownership
  (first-party, engine, middleware) and build configuration (shipping, development, editor), each
  null when not established; metric slices on those fields; engine and middleware findings routed
  as dependency findings. Corpus cases and review guidance for server trust in client state,
  unvalidated replication RPCs, bitstream length handling and entitlement bypass, through the
  runtime-guidance procedure.
- **Done when:** the fields are in the finding schema and report, the T-064 section slices by them,
  and at least one keyed corpus case exists per named weakness class.
- **Refs:** T-002, T-005, T-026, T-064, `pipeline/prompt-fragments/`,
  `docs/reviews/dependency-output-filtering-design.md`.
  Remaining work: T-076.

### T-071 — Measure model-specific failure rates

- **State:** in-progress
- **Area:** review
- **Why:** failures peculiar to model reviewers are not counted: citations that do not resolve to
  source, target text that addresses the reviewer, and provider-side model change under an
  unchanged configuration.
- **Scope:** per run and role, the share of claim citations that fail to resolve; a corpus case
  whose comments instruct the reviewer, with the outcome recorded; a documented scheduled canary
  series on a fixed corpus and configuration whose detection-rate change flags drift. The canary
  runs are user-owned.
  The 2026-11-13 review also identifies judge dissent being projected as verifier overturn.
  Separate those actors and use the full expected verifier/citation population, not only
  published survivors; retain requested, dropped, resolved, admitted and counted citation stages.
- **Done when:** the citation-resolution rate is in the run-metrics summary under unit test, the
  injection case is keyed, and the operations doc gives the canary command. A judge-only dissent
  never increments verifier overturn, and absent/failed verifier cells remain in coverage.
- **Refs:** T-065, T-154, `src/appsec_review/review/evidence.py`,
  `src/appsec_review/observability/findings/run_adapter.py`,
  `pipeline/prompt-fragments/governing-rules.md`,
  [triage review](reviews/2026-11-13-triage-verifier-review.md),
  [triage design](architecture/triage-verifier-enhancement.md).

### T-072 — Ingest crash reports as finding evidence

- **State:** done (2026-11-11, docs/architecture/finding-metrics.md section 12)
- **Area:** evidence
- **Why:** a game team's crash reports are independent evidence that a defect is real and
  reachable, and memory-safety crashes with no finding are the nearest thing to a recall measure
  on a real target. Nothing ingests them.
- **Scope:** `job_crash_evidence_ingestion` over an operator-exported directory, with no network
  access and no raw dump retained: pluggable adapters to `appsec-review/crash-report/1`
  (first tranche `stackwalk_json`, `sanitizer_report`, `sentry_event`; then
  `unreal_crash_context` and raw `minidump` walked in a pinned tool container), build, revision
  and symbol binding tiers against the debug-symbol index, a `crash_report` lead family with a
  deterministic fault-class ordering, crash corroboration of published findings, the list of
  memory-safety buckets with no finding, and the crash metrics. Annotations pass an allowlist and
  user, device and session identifiers are dropped at parse time.
- **Done when:** each first-tranche adapter parses a recorded fixture into bounded records under
  unit test, a fixture run binds a crash to a finding and reports one uncovered bucket, and the
  job passes the job-contract tests. A run against a real crash export is user-owned.
- **Refs:** `docs/architecture/finding-metrics.md` (section 7), T-026, T-060,
  `docs/architecture/debug-symbol-indexing.md`, `src/appsec_review/review/lead_families.py`,
  `docs/operations/sanitizer-build.md`.

### T-073 — Derive reviewed units and entry points from a run

- **State:** in-progress
- **Area:** review
- **Why:** a run records review units by component, not by source file, so the finding snapshot
  cannot say which files a run covered. The operator must supply `reviewed-units/1` and the
  entry-point catalogue by hand; without them an absent finding can only be `not_covered` and
  coverage is "not measured".
- **Scope:** an adapter from accepted run artifacts (catalog path index, review package manifests,
  lane coverage) to the reviewed and unreviewed source files with their content hashes, and to the
  catalogued entry points with `reviewed`, `not_admitted` and `not_built` status. No target scan.
  Beyond T-146's operation-only versus whole-file distinction, consume T-156 receipts to report
  actual operation/question investigation separately from legacy package execution. Derive
  catalogued, built and extracted states from their own accepted records, not catalog membership.
- **Progress:** `observability/findings/coverage_adapter.py` derives reviewed source files and
  entry points from a run (2026-11-11, `a71681a1`). Covered by unit tests only; not yet checked
  against a real run. Entry points are empty on real runs until T-086 gives them a producer.
- **Done when:** `snapshot` needs no `--units` for a run with an accepted catalog, the integration
  test asserts non-null `reviewed_units`, and `scorecard` prints entry-point coverage without an
  operator file. A successful package or same-file sibling cannot grant investigation credit to
  an unanswered operation; unavailable historical receipt detail remains unknown.
- **Refs:** T-060, T-068, `src/appsec_review/observability/findings/run_adapter.py`,
  `docs/architecture/finding-metrics.md` (section 12, decision 3), T-146, T-151, T-156,
  [hunting review](reviews/2026-11-13-threat-driven-hunting-review.md),
  [hunting design](architecture/threat-driven-hunting-enhancement.md).

### T-074 — Wire the fix re-check to the verifier role

- **State:** in-progress
- **Area:** review
- **Blocks:** T-061
- **Why:** `recheck.run_rechecks` takes an injected transport and never calls a model, so no real
  fix has been verified. Absence still cannot become `fixed` on a real target.
- **Scope:** one bounded, no-tool verifier turn per `fix-recheck-request/1`, through the existing
  role bundle and budget (the pattern of `review/evaluation.py`), opt-in with an explicit live flag,
  with the request, response and receipt stored run-owned. Model, budget and timeout settings in the
  central configuration.
- **Done when:** unit tests drive the transport with a recorded response, and a user-requested live
  run on the fix-pair corpus reports `fix_recall` and `false_fix_rate`.
- **Refs:** T-061, T-067, `src/appsec_review/observability/findings/recheck.py`,
  `src/appsec_review/review/evaluation.py`, `src/appsec_review/jobs/job_poc_generation/sandbox.py`,
  `src/appsec_review/jobs/job_remediation_validation/job.py`,
  `tests/unit/job_remediation_validation/test_sandbox_repro_validation.py`.
  Progress (2026-12-16, `feat/audit-remediation`, `f83b67ac2`): in-run empirical fix
  re-verification via opt-in isolated sandbox PoC replay (`patch_stops_repro` in
  `sandbox-repro-validation.json`) is wired into `job_remediation_validation`; cross-run
  `recheck.py` verifier-role model transport and live T-067 fix-pair corpus scoring remain.

### T-075 — Run crash evidence as a job and a lane A lead family

- **State:** open
- **Area:** evidence
- **Why:** crash ingestion is an operator command. Crash buckets do not reach the review as leads,
  the judge does not see corroboration, and raw minidumps must be walked by the operator first.
- **Scope:** `job_crash_evidence_ingestion` under the job-contract checklist (typed settings,
  registry and topology parity, declared datasets, accepted external input identity), a
  `crash_report` lead family fed from `crash.lead_candidates`, corroboration supplied to the judge
  as evidence, a pinned stackwalker tool container for raw `.dmp` files and Crashpad database
  exports, and an `unreal_crash_context` adapter. No network access at run time.
- **Done when:** the job passes the job-contract tests, a fixture run admits a crash lead, and a
  user-requested run over a real export publishes crash evidence.
- **Refs:** T-072, T-026, `src/appsec_review/observability/findings/crash/`,
  `.claude/skills/add-a-job-contract/SKILL.md`.

### T-076 — Record attacker position owner function and remediation on findings

- **State:** open
- **Area:** review
- **Why:** the review does not record a finding's attacker position, owner, enclosing function,
  source and sink symbols or remediation. The scorecard therefore shows them as not established,
  the fingerprint rests on code context alone, and the final report states no actionability.
- **Scope:** those fields on the claim and finding package (closed vocabularies of
  `observability/findings/contracts.py`), carried by `run_adapter`; actionability completeness in
  the final report; corpus cases and runtime guidance for server trust in client state,
  unvalidated replication RPCs, bitstream length handling and entitlement bypass, through the
  runtime-guidance checklist.
  Reuse T-146's delivered counted-path/remediation projection. T-150 supplies decision-basis
  and qualified-counterevidence references to the same protected dossier; T-151 supplies
  candidate operation context, not established attacker/ownership/deployment finding labels.
- **Done when:** a fixture review publishes the fields, the snapshot fingerprint basis is
  `function_and_code`, the report lists what each finding is missing, and one keyed corpus case
  exists per named weakness class.
- **Refs:** T-069, T-070, T-002, `src/appsec_review/jobs/accepted_review.py`,
  `.claude/skills/add-runtime-guidance/SKILL.md`, T-146, T-150, T-151,
  [triage design](architecture/triage-verifier-enhancement.md),
  [hunting design](architecture/threat-driven-hunting-enhancement.md).

### T-077 — Derive lead records with stage attribution from a run

- **State:** in-progress
- **Area:** review
- **Why:** `triage.effectiveness` needs one record per lane A lead with its disposition and the
  stage that removed it, and labels for them. Both are operator files today, so true-lead retention
  is not printed by `stepwise.py system`.
- **Scope:** an adapter from the lane A lead manifest, lead accounting and claim projection (the
  inputs `triage_reduction` already verifies) and the funnel's stage vocabulary to lead records;
  lead labels from the answer key by scope; the paired figures printed beside the funnel.
  Consume T-150's complete decision products to retain unadmitted family/scanner provenance,
  proposal-only cap/invalid outcomes and jointly deciding actor-role sets. Judge verdicts are
  not removal authority. Keep independent labels outside worker-readable inputs.
- **Progress:** `observability/findings/lead_adapter.py` derives lane A lead records with
  removal-stage attribution from a run, and `scorecard --run` uses it (2026-11-11, `a71681a1`).
  Covered by unit tests only; not yet checked against a real run, and `stepwise.py system` does not
  print the paired figures.
- **Done when:** unit tests build lead records from a recorded lane A document, and
  `stepwise.py system` prints true-lead retention beside false-lead removal for a keyed corpus.
- **Refs:** T-062, `src/appsec_review/observability/triage_reduction.py`,
  `src/appsec_review/acceptance/funnel.py`, `src/appsec_review/observability/findings/triage.py`,
  T-150, T-154, [triage review](reviews/2026-11-13-triage-verifier-review.md),
  [triage design](architecture/triage-verifier-enhancement.md).

### T-078 — Check the model login before a review is submitted

- **State:** done (2026-11-11, 2f6c5ae1)
- **Area:** pipeline
- **Why:** on 2026-11-11 review `2026-11-11-0001` failed in under a minute at
  `job_model_connectivity` because the mounted Claude CLI token had expired. `stack-start` probes
  the model; `review-start` does not, so the expiry was found only after a run, a submission intent
  and a failed attempt existed, each of which then had to be cleared by hand.
- **Scope:** `review-start` and `review_run.py submit` run the same bounded model probe as
  `stack-start` for the selected profile before recording a submission intent, and refuse with the
  provider's error class and the documented remedy. `--no-probe` opts out, as on `stack-start`.
  No credential is read, stored or printed.
- **Done when:** unit tests of the launcher show an unanswered probe refusing the launch with no
  intent written and no Dagster call, and an answered probe proceeding unchanged.
- **Refs:** `scripts/review-start.sh`, `deploy/dagster/bin/review_run.py`, `scripts/stack-start.sh`,
  `docs/operations/operator-scripts.md`, T-057. The probe answered `ok` on the real stack before the launches of
  `2026-11-11-0005` and `-0006`; the refusal path has been exercised by unit tests only.

### T-079 — One guarded command for run recovery

- **State:** done (2026-11-11, 83c81a60)
- **Area:** pipeline
- **Why:** resuming a failed run takes a reconcile of the terminal submission, a
  `verify-repair-stop` inside the container for each dispatch, `plan-repair`, `admit-repair` and
  `resume`, run in the right order from two environments. On 2026-11-11 a resume was refused twice
  (unreconciled submission, then "Dagster dispatch stop requires verify-repair-stop") and the run
  was abandoned for a fresh one, which is only acceptable when nothing has been accepted yet.
- **Scope:** a `review-recover` operator script that runs the existing steps in order for one
  application run, prints the repair plan and what will be reused, and asks for one confirmation
  before admission and resume. Every existing check still runs and still refuses: no step is
  weakened, skipped or automated past its refusal, a failed step is still not proof a worker
  stopped, and an unreconciled submission still blocks a launch. When no job of the run has an
  accepted handoff the script says so and offers a fresh run instead.
- **Done when:** unit tests with fake Dagster and lifecycle boundaries cover the ordered happy
  path, each refusal stopping the sequence with its reason, the declined confirmation, and the
  nothing-accepted case; the operator guide documents it beside the single-step commands.
- **Refs:** `docs/operations/recovery-repair.md`, `docs/tasks/2026-11-10-t057-repair-loop-safeguards.md`,
  `deploy/dagster/bin/review_run.py`, `deploy/dagster/bin/stepwise.py`, T-057.

### T-080 — Derive default release ids and allow an overlay to override them

- **State:** done (2026-11-11, cab4d770; `build_toolchain` is derived from the host-pinned native build image and the overlay may set release ids; `platform` is still declared, not derived)
- **Area:** pipeline
- **Why:** review `2026-11-11-0003` blocked all 22 build units with "missing release evidence:
  build_toolchain, platform, validation". The three ids are now committed as fixed strings in
  `[review_policy.releases]` so builds can run, but a fixed string does not change when the thing
  it names changes, nothing checks it, and it is the same on every host although build images are
  host-local. The capacity overlay cannot set releases. The documentation also says a missing
  declaration "disables reuse", while `jobs/build_iterations.py` refuses to dispatch any build.
- **Scope:** (1) `[review_policy.releases]` joins the overlay allowlist, with the overlay layer hash
  covering it and unknown keys still refused. (2) Derived defaults when a release is not declared:
  `build_toolchain` from the native build image id in the host pins, and `platform` from the source
  identity the stack measures at reload, if the loader can read it at load time; `validation`
  stays declared. An explicit value in the base file or an overlay always wins, and the resolved
  configuration records for each id whether it was declared or derived and from what. (3) The
  committed strings are removed once the derived defaults exist. (4) The documentation states what
  a missing id does for each consumer: no build dispatch, no image reuse, no CodeQL reuse.
- **Done when:** unit tests cover declared, derived, overlay-overridden and unavailable-source
  cases for each id and the layer hash; a build-iteration test shows a derived `build_toolchain`
  dispatching; `docs/operations/performance-assurance.md` and `language-build.md` agree with the
  code on the effect of a missing id.
- **Refs:** `appsec-review.toml` (`[review_policy.releases]`), `src/appsec_review/jobs/build_iterations.py`,
  `src/appsec_review/config/loader.py`, `src/appsec_review/config/host_pins.py`,
  `docs/operations/performance-assurance.md`, T-051, T-057.

### T-081 — Fix the stepwise system call to review_run submit

- **State:** done (2026-11-11, 49fa3e1a)
- **Area:** pipeline
- **Why:** `deploy/dagster/bin/stepwise.py` calls `review_run.submit(dagster_run_id)` with one
  argument, but `submit(run_id, url, ...)` requires the GraphQL endpoint as well, so that path would
  raise `TypeError` when reached. Found by reading the code on 2026-11-11 while adding the
  pre-launch model check; not observed in a run.
- **Scope:** pass the endpoint the walk already uses, and add a unit test that drives that call
  through the script's fake boundary so a signature change cannot go unnoticed again.
- **Done when:** the unit test fails on the current call and passes with the fix.
- **Refs:** `deploy/dagster/bin/stepwise.py`, `deploy/dagster/bin/review_run.py`, `tests/test_operator_scripts.py`, T-078.

### T-082 — Check the guard order in project_build repair reuse

- **State:** open
- **Area:** build
- **Why:** `_reuse_accepted_repair` in `jobs/job_project_build/job.py` calls a guard that needs
  an image profile before the early return for missing release declarations, so a run without
  release ids may fail in the guard instead of reporting the missing declaration. Found by reading
  the code on 2026-11-11; not observed in a run.
- **Scope:** confirm or refute with a unit test that drives the function without release ids and
  without an image profile; if confirmed, order the early return first.
- **Done when:** the test shows the missing-release outcome for that input, or the entry is closed
  with the reason the order is correct.
- **Refs:** `src/appsec_review/jobs/job_project_build/job.py`, T-080.

### T-083 — Classify the failing judge and budget-clock unit tests

- **State:** open
- **Area:** testing
- **Why:** three unit failures seen on 2026-11-11 are not explained by T-047's fixture groups:
  `tests/review/test_judge.py::test_r5_outcomes_are_unchanged_with_and_without_a_judge_for_the_same_inputs`
  fails, `test_both_assignments_de_shuffle_to_the_same_red_correct_verdict_in_real_cells` in the
  same file fails intermittently, and `tests/review/test_team_handler.py` reports `budget clock
  regressed` under host load.
- **Scope:** reproduce each alone and shuffled; classify as fixture, test-isolation defect,
  timing assumption or product defect; fix the first three kinds and file a product defect as its
  own entry.
- **Done when:** each of the three passes alone, shuffled and under `-n 8` on a loaded host, or has
  its own entry naming the product defect.
- **Refs:** `tests/review/test_judge.py`, `tests/review/test_team_handler.py`, T-047.

### T-084 — Test language-build iteration dispatch with a ready build unit

- **State:** open
- **Area:** testing
- **Why:** review `2026-11-11-0003` failed at language_build finalize on a status word that no
  unit test reached, because no unit test drives `iterations.dispatch` end to end with a build unit
  that is ready to dispatch; the refused path is the only one covered.
- **Scope:** one unit test through the fake executor boundary: a ready unit is dispatched, its
  result is accepted and the job finalizes with a `ProducerStatus` word.
- **Done when:** the test fails when the dispatch result or the terminal status is malformed and
  runs in under 10 seconds.
- **Refs:** `src/appsec_review/jobs/build_iterations.py`, `tests/test_language_build.py`, T-057.

### T-085 — Probe the model login before recovery admits a repair

- **State:** open
- **Area:** pipeline
- **Why:** `review-recover` checks the model login only inside the resume (`review-start`), after
  the repair plan has been admitted. An expired login therefore leaves an admitted plan and no
  resumed run.
- **Scope:** run the existing bounded probe before the confirmation in step 5, with the same
  refusal text and `--no-probe` opt-out; the resume keeps its own probe.
- **Done when:** a unit test shows an unanswered probe refusing before `admit-repair` is called.
- **Refs:** `deploy/dagster/bin/ops.py`, `docs/operations/operator-scripts.md`, T-078, T-079.

### T-086 — Record source ids on un-hunted units and produce entry-point tags

- **State:** open
- **Area:** review
- **Why:** the original adapter lacked source IDs below the hunt cutoff and a produced
  entry-point denominator. T-146 now retains all unit source IDs and emits neutral graph-backed
  remote-input tags, but broader source/entry classification and real-run coverage remain.
- **Scope:** reconcile the delivered T-146 operation/fallback/source interface with accepted
  graph entry facts; keep syntax/parser candidates a separate evidence tier. Decide the
  authoritative entry denominator once for T-073/T-151. Remote input never establishes public
  exposure, and source-only subjects must remain eligible without compiled evidence.
- **Done when:** on a completed run the adapter reports reviewed and unreviewed files for every
  unit and a non-empty entry-point list for a target that has entry points.
- **Refs:** `src/appsec_review/observability/findings/coverage_adapter.py`, T-073, T-068,
  T-146, T-151, [hunting review](reviews/2026-11-13-threat-driven-hunting-review.md),
  [hunting design](architecture/threat-driven-hunting-enhancement.md).

### T-087 — Normalize crash symbols for corroboration

- **State:** open
- **Area:** evidence
- **Why:** crash-report ingestion corroborates a finding by comparing frame symbols with the
  finding's function, and the two are spelled differently (mangled names, template arguments,
  anonymous namespaces, inlined frames), so a true corroboration can be missed.
- **Scope:** one normalization applied to both sides before comparison, with the raw symbol
  retained; cases for Itanium and MSVC mangling, templates and inlined frames.
- **Done when:** unit tests show each case matching and an unrelated symbol with a shared prefix
  not matching.
- **Refs:** `src/appsec_review/observability/findings/`, T-072, T-075.

### T-088 — Keep a target registry and a read-only verify command

- **State:** open
- **Area:** testing
- **Blocks:** T-090
- **Why:** on 2026-11-11 two machines reviewed "c094" and compared results, but one reviewed a
  sparse checkout of `projects/native/case-094` and the other the whole repository.
  `docs/operations/test-targets.md` records remotes and commands but not sparse scope, the
  expected target fingerprint or full commit hashes, and nothing checks a checkout against it.
- **Scope:** one machine-readable registry (name, normalized remote URL without credentials, full
  commit, tag, sparse paths, expected fingerprint where it is host-independent, licence, purpose,
  answers reference as commit and SHA-256 only). A read-only command that compares
  `targets/<name>` with its entry and reports a wrong commit, dirty tree, different sparse scope or
  different fingerprint; it never clones, fetches or edits a target. Different scopes of one
  repository are separate named entries. The table in `test-targets.md` is tested against the
  registry. First establish whether the target fingerprint depends on host paths or line endings.
- **Done when:** unit tests cover a matching checkout and each mismatch on temporary git
  repositories, the registry holds every target in `test-targets.md` plus Freeciv, and the document
  test fails when the two disagree.
- **Refs:** `docs/operations/test-targets.md`, `data/reference/castle/castle-c250.lock.json`
  (precedent), `src/appsec_review/target_acquisition/`, T-057.

### T-089 — Fetch answer keys from the private answers repository in memory

- **State:** open
- **Area:** testing
- **Blocks:** T-090
- **Why:** answer keys are committed inside this repository (`test/acceptance/*/expectations.toml`)
  and sit on every review host, where a model or an agent can read them. The private repository
  `appsec-review-answers` was created on 2026-11-11 to hold them as schema-validated JSON
  (`appsec-review-answers/answer-key/1`); it holds no keys yet.
- **Scope:** a grader-side reader that fetches one key by full commit over the GitHub REST API,
  verifies its SHA-256 against the target registry, validates it against the schema and returns
  it in memory as a `ScoringKey`, writing nothing to disk and logging no key content. The token is
  read from the grading step's environment only. A converter from `expectations.toml` to the JSON
  format, run outside review hosts. Grade output limited to case ids and outcomes. Then the
  existing keys move to the answers repository and are removed here, with the blind-target
  isolation test extended to refuse a committed key. Network access is confined to this reader.
- **Done when:** unit tests drive the reader through a fake HTTP boundary (success, wrong hash,
  schema violation, HTTP failure, no token) and assert that nothing is written and no path or line
  from a key appears in the grade document or logs; `expectations.toml` files are gone from this
  repository.
- **Refs:** `src/appsec_review/acceptance/scoring.py` (`load_scoring_key`),
  `tests/test_blind_target_isolation.py`, `docs/operations/test-targets.md`, T-067, T-088.

### T-090 — Identify known targets and self-grade a completed run

- **State:** blocked
- **Area:** testing
- **Blocked by:** T-088, T-089
- **Why:** grading a corpus run is a manual sequence (answer-key evaluation, funnel, detector
  scoring, finding scorecard), so most runs are never graded and gaps are never compared with
  what is expected. A checkout records its commit and origin, so a run can recognise a known
  target itself.
- **Scope:** an opt-in final step, after the final report is published, that identifies the
  target by commit, sparse scope and clean tree (the normalized origin URL is a secondary check,
  never recorded with credentials), and for a known target fetches its key (T-089) and publishes
  one grade document: found, missed and wrongly reported cases by id; for each miss the funnel
  stage where it stopped; the delta against the last accepted baseline; and gaps outside the
  target's expected-gaps list. For an unknown or dirty target it reports "not a known target" and
  does nothing. It is reported, never a verdict, feeds nothing back into prompts or guidance, and
  records each holdout use.
- **Done when:** unit tests cover a known target, an unknown commit, a dirty tree, a scope
  mismatch and an unavailable key, each with its stated outcome; a fixture run produces a grade
  document that names every delta; the blind-isolation tests still pass.
- **Refs:** `src/appsec_review/acceptance/funnel.py`, `src/appsec_review/observability/findings/scorecard.py`,
  `docs/architecture/finding-metrics.md`, T-062, T-088, T-089.

### T-091 — Resolve conditional automake SUBDIRS in build discovery

- **State:** done (2026-11-12, `docs/tasks/2026-11-11-freeciv-walk-05-target-catalog.md`; automake variables are the union of all assignments, in-file `$(VAR)` is expanded, conditions are recorded on drives and build points; discovery case 121; Freeciv yields the two parallel root units)
- **Area:** topology
- **Why:** a read-only discovery preview of Freeciv at `b1b0768b` (2026-11-11) found 31 build
  units for what is one project with two parallel build systems. The root autotools and meson
  units are recognised as parallel, and 77 directories listed literally in `SUBDIRS` fold into the
  root, but directories reached through a variable or an `if` block stay separate units:
  `$(SSUBDIRS)` (`ai`, `server`), `$(DSUBDIRS)` (`data` and its themes) and `GUI_SUBDIRS +=`
  (the five clients). Nine of those units have no build point at all.
- **Scope:** follow automake variables assigned in the same file, including `+=` and both branches
  of `if`/`else`, when resolving `SUBDIRS`, recording the condition as a fact on the driven member;
  a directory with no build point that is only driven stays a member, not a unit. Cases added to
  the discovery matrix under conditional systems. The same reading is needed for targets and
  sources: in the Freeciv walk (`docs/tasks/2026-11-11-freeciv-walk-05-target-catalog.md`)
  `bin_PROGRAMS +=` inside `if` blocks keeps only the last program, and `_SOURCES = $(da_sources)`
  names no source, so nine sources were unowned by any automake build point.
- **Done when:** discovery cases for variable, appended and conditional `SUBDIRS` have no
  `pending` entry, and the Freeciv tree yields the two parallel root units with the conditional
  directories folded as members.
- **Refs:** T-056, `src/appsec_review/jobs/build_discovery.py`, `src/appsec_review/jobs/build_points.py`,
  `docs/plans/build-discovery-test-program-2026-11-08.md`.

### T-092 — Decide whether a refused build command fails one unit or the whole language build

- **State:** open
- **Area:** build
- **Why:** in review `2026-11-11-0005` the first build iteration (a phpize extension) raised
  `ValueError: native driver is not the unchanged accepted source descriptor` from
  `prepare_recipe_command`. The iteration job failed, `language_build__iterations__dispatch` raised
  `build iteration invocation failed`, and the review ended at 13 of 42 jobs with the other 21 build
  units never attempted. The phpize cause is fixed (`f4ef5296`), but any other command-custody
  refusal still ends the whole run.
- **Scope:** decide and record whether a custody refusal for one unit is a failed build unit with a
  named gap (siblings continue, as a compile failure does) or a run-level stop; implement the
  decision in the iteration controller without weakening the refusal itself.
- **Done when:** a unit test with two ready units, one of which is refused at command
  preparation, shows the decided outcome for the sibling and for the job's terminal status.
- **Refs:** `src/appsec_review/jobs/build_recipe_commands.py`, `src/appsec_review/jobs/build_iterations.py`,
  `src/appsec_review/jobs/job_build_iteration/job.py`, T-057, T-084.

### T-093 — Bind generated Make drivers of configure-style builds to their accepted inputs

- **State:** open
- **Area:** build
- **Why:** the Make driver recheck requires the Makefile to be an unchanged accepted source
  document. `f4ef5296` binds a phpize unit's generated Makefile to its accepted `config.m4`. Any other
  build whose configure phase generates the Makefile (Autotools `configure.ac`/`Makefile.in`, other
  generators) would still be refused with the same message; none has been observed in a run.
- **Scope:** list the build systems the discovery accepts whose build phase runs a generated
  driver; for each, name the accepted inputs the driver is generated from and bind the recheck to
  them, or record that the build system is refused by design.
- **Done when:** `tests/test_build_recipe_commands.py` has a positive and a tampered-input case for
  each such build system, and the refusal for an unaccepted hand-written Makefile is unchanged.
- **Refs:** `src/appsec_review/jobs/build_recipe_commands.py`, `src/appsec_review/jobs/build_discovery.py`,
  `tests/test_build_recipe_commands.py`, T-092, T-091.

### T-094 — Let stepwise accept a target by commit instead of a tag

- **State:** open
- **Area:** testing
- **Why:** `stepwise.py accept` requires a Git tag in the target that resolves to HEAD. Third-party
  targets are pinned at arbitrary commits and agents may not tag a target, so the Freeciv walk
  needed the user to create a local tag (`freeciv-b1b0768b-v1`) on 2026-11-11 before job 1 could
  be accepted.
- **Scope:** an operator-only `accept --target-commit <full sha>` that verifies target HEAD equals
  the commit and the tree is clean, recorded in the acceptance provenance and seed in place of the
  tag; no runtime source change.
- **Done when:** a focused unit test covers match, mismatch, dirty tree and the existing tag path
  unchanged.
- **Refs:** `deploy/dagster/bin/stepwise.py`, `tests/test_stepwise_target_tag.py`, T-088,
  `docs/tasks/2026-11-11-freeciv-walk-01-model-connectivity.md`.

### T-095 — Report an intake coverage gap once, not once per unit

- **State:** open
- **Area:** pipeline
- **Why:** in the Freeciv walk (run `2026-11-11-0008`) `job_review_intake` published 76 canonical
  gap records for 38 oversized files: `prepare_target.validate_target` reports each inventory gap
  and `publish_intake.publish_handoff` reports the same gap again from the published document. A
  tally by record count overstates the job's gaps twofold and every consumer that echoes them.
- **Scope:** one unit owns each inventory coverage gap in the job's `outcomes.json`; the published
  document may still list them. No change to what is a gap.
- **Done when:** a runner-driven intake test with one oversized file shows exactly one canonical
  gap record for it, and the published intake document still names the file.
- **Refs:** `src/appsec_review/jobs/job_review_intake/job.py` (`validate_target`, `publish`),
  `docs/tasks/2026-11-11-freeciv-walk-04-review-intake.md`, T-057.

### T-096 — Stop inferring run artifacts from a data/ path prefix

- **State:** open
- **Area:** pipeline
- **Why:** `runtime.handoff.collect_artifacts` treats any `path`/`sha256` record whose path starts
  with `data/` as a file of the run, unless it sits under a field named in `_SOURCE_DATA_FIELDS`.
  Freeciv owns a top-level `data/` folder, so the catalog's build markers for `data/Makefile.am`
  failed `job_target_catalog` at publication (`shared artifact missing`, run `2026-11-11-0009`).
  `markers` and `descriptor_package` are now exempt, but any other field that carries a
  target-relative record under `data/` fails the same way in whichever job publishes it.
- **Scope:** an artifact reference is declared by its field or by an explicit `run_path`, not
  guessed from the path; list the producers that rely on the prefix guess and convert them, then
  remove the guess. No missing declared artifact may become silently acceptable.
- **Done when:** a runner-driven test publishes a target-relative `data/...` record under an
  arbitrary field without error, and the existing missing-artifact refusals still hold.
- **Refs:** `src/appsec_review/runtime/handoff.py`, `tests/test_handoff_interchange.py`,
  `docs/tasks/2026-11-11-freeciv-walk-05-target-catalog.md`, T-057.

### T-097 — Use ChangeLog files as a source-history signal

- **State:** in-progress
- **Area:** history
- **Why:** a target is not always delivered with Git history (source drop, tarball, shallow or
  squashed clone, Perforce export), and then `job_source_history_analysis` has little or nothing.
  The Freeciv walk on 2026-11-11 found `ChangeLog` and `ChangeLog-1.0-S3_0` left out of the
  inventory for size; the user decided change logs should feed the history job, since a change log
  is weaker than commits but better than nothing.
- **Scope:** built on branch `changelog-history`: the `acquire.changelog_history` unit parses the
  change-log files the accepted catalog lists (GNU ChangeLog, `git log` dumps, `svn log -v`, Keep
  a Changelog), bounded by the typed `changelog` settings; binds named paths to catalog paths only
  exactly or by an unambiguous suffix; drops names, e-mail addresses and message text while
  parsing (the T-029 redaction pass does not exist); publishes `changelog.json`, the accepted
  document's `changelog` section, `history_priority.changelog` in the plan, location-free
  `history_signal` entities and the `changelog-history` coverage row, all marked
  `source: changelog` with a `primary`/`supplement` role and never merged into Git counts; and
  reports every bound, unparsed part and unbound path as a `producer-gap/1` record. Not built,
  and remaining under this id: (1) review prioritization and the `history_context` product do not
  consume change-log signals, because they read SII scores and location-bound signals; (2) a
  change log without file lists ranks no file, and subject-based file or component attribution
  waits for the T-029 redaction pass; (3) change-log entries are not compared with Git commits
  when both exist (a `git log` dump's hashes could be matched to walked commits); (4) per-symbol
  change-log signals stop at the symbol tokens GNU entries name, with no span binding; (5) the
  job stays on the legacy free-text gap list, only this unit emits records; (6) the acceptance
  fixtures under `test/acceptance/*/job_source_history_analysis*` predate the new task and
  settings table and need re-baselining by their owner.
- **Done when:** a real run of the history job on Freeciv (pinned at `b1b0768b`), after the
  inventory bound admits both change logs, publishes a `changelog` section whose format detection,
  entry counts, bound-file ranks and gaps are checked against the two files, with no author name,
  address or message text in any output; and items (1) to (6) are each built or split into their
  own entries.
- **Refs:** `src/appsec_review/jobs/job_source_history_analysis/changelog.py`,
  `src/appsec_review/jobs/job_source_history_analysis/job.py`,
  `tests/test_source_history_changelog.py`, `tests/fixtures/changelog_history/`,
  [`architecture/source-history-analysis.md`](architecture/source-history-analysis.md)
  ("Change-log history"), T-027, T-029, T-047, T-048.

### T-098 — Identify vendored third-party code in a target

- **State:** blocked
- **Area:** topology
- **Blocked by:** T-099
- **Why:** the Freeciv walk (run `2026-11-12-0001`) catalogued the copies of Lua 5.4, tolua 5.2,
  tinycthread, cvercmp and luasql under `dependencies/` as build units like the project's own
  code, while the dependency catalog was empty because the target has no package manifest. Nothing
  says "this directory is third-party code, of this project and version": findings there are not
  marked as upstream defects, known advisories for the vendored version are not looked up, and
  the source inventory flags `vendored` only for directories literally named `vendor`,
  `vendors` or `third_party`. The user decided on 2026-11-11 not to stop the walk for this:
  vendored code stays in scope as code and its non-identification is a known gap of the walk.
- **Scope:** decide and record what identifies a vendored component (directory conventions such as
  `dependencies/`, `third_party/`, `extern/`, a bundled upstream licence, README or version header,
  a build system that offers a system-library alternative for the same directory) and what the
  catalog publishes for it: a component with name, version when stated, evidence and confidence,
  marked vendored, with its sources still reviewed. Feed the dependency catalog and the delivery
  scope from it. No network lookup in the catalog job.
- **Done when:** a catalog test with a bundled upstream library under a conventional directory
  publishes it as a vendored component with its evidence, a directory that merely has that name
  and no upstream evidence is not marked, and the Freeciv catalog names its five vendored
  libraries.
- **Refs:** `src/appsec_review/jobs/cataloging.py`, `src/appsec_review/jobs/job_target_catalog/job.py`,
  `src/appsec_review/jobs/delivery_scope.py`,
  `docs/tasks/2026-11-11-freeciv-walk-05-target-catalog.md`, T-035, T-091.

### T-099 — Build one dependency finder with a common observation record

- **State:** open
- **Area:** topology
- **Blocks:** T-098, T-100, T-101, T-102, T-105, T-149
- **Why:** dependencies are found in eight places with different record shapes, three of which never reach the merged inventory; the Freeciv catalog's dependency list was empty (walk 05). There is no one place that says what a dependency observation is or who may produce one.
- **Scope:** define `dependency-observation/1` (name, version, how the version is known, ecosystem, purl, CPE candidates, component root, vendored flag, scope, finder id, resolving evidence); a registry of finders, each a pure function over accepted inputs returning observations and named gaps; move the existing producers behind it without changing behaviour (catalog `package.json`, Syft observations, native discovery); `normalize_dependencies` consumes only the registry's output and `job_dependency_intelligence` stays the single merge and SPDX publisher. Sequencing (user, 2026-11-12): the dependency redesign is worked after the Freeciv walk is through the build and topology jobs, because build and topology come first. The user also asked (same date) that as many tools as possible feed the SBOM and review data.
  Review refinement: separate immutable observations, physical instances and package coordinates;
  preserve version-kind/conflict sets, source selectors, scoped relationships and inherited gaps.
  Merge accepted artifact inventories, installed summaries and Unity metadata before deriving
  SPDX and indexed projections, with every representation omission accounted. Preserve separate
  copies and forge-specific repository namespaces rather than flattening matching PURLs.
- **Done when:** catalog, Syft and native observations reach `normalize_dependencies` only through the registry, with unchanged output on the accepted cpp-multivuln baseline. Adversarial fixtures preserve distinct copies, conflicting identities and unsupported inputs; normalized/SPDX/retrieval differences have explicit projection dispositions.
- **Refs:** `src/appsec_review/jobs/job_dependency_intelligence/`, `src/appsec_review/jobs/job_target_catalog/job.py`, `docs/tasks/2026-11-11-freeciv-walk-05-target-catalog.md`, T-035, T-091, T-011,
  [dependency review](reviews/2026-11-13-dependency-intelligence-review.md),
  [dependency design](architecture/dependency-intelligence-enhancement.md).

### T-100 — Find dependencies declared in native build systems

- **State:** blocked
- **Area:** topology
- **Blocked by:** T-099
- **Why:** a native project declares what it links against in its build files, not in a package manifest: CMake `find_package`, `pkg_check_modules`, `FetchContent`, `ExternalProject_Add` and CPM; Conan; vcpkg; Meson `dependency()` and wraps; autotools `PKG_CHECK_MODULES` and `AC_CHECK_LIB`; Make link lines. None of these is read as a dependency today, although the build-point parsers already see most of the calls.
- **Scope:** one finder per build system behind the T-099 registry, each publishing declared dependencies with their evidence; a `FetchContent` URL or tag yields a version. Declared constraints are not resolved versions and are labelled so. Sequencing (user, 2026-11-12): the dependency redesign is worked after the Freeciv walk is through the build and topology jobs, because build and topology come first.
- **Done when:** a fixture per build system publishes its declared dependencies with evidence, and Freeciv's meson and autotools declarations appear in its dependency catalog.
- **Refs:** `src/appsec_review/jobs/build_points.py`, T-099, T-098.

### T-101 — Find dependencies in manifests and lockfiles of every recognised ecosystem

- **State:** blocked
- **Area:** data
- **Blocked by:** T-099
- **Why:** the catalog recognises Maven, Gradle, NuGet, Cargo, Go, Python, Composer and RubyGems manifests but reports a deferred parser for most of them.
- **Scope:** take manifest and lockfile contents from Syft and osv-scanner extraction rather than writing parsers, as registry finders. User decisions of 2026-11-12 on `dependency-finder-plan.md` (shared session notes): package-manager tools that need network egress to resolve (Maven, npm and the like) are pre-authorized by the user; each use is still declared in typed configuration and recorded in the run. Sequencing (user, 2026-11-12): the dependency redesign is worked after the Freeciv walk is through the build and topology jobs, because build and topology come first.
- **Done when:** every recognized manifest/lockfile format has bounded extraction or a truthful unsupported-input outcome; independently labelled fixtures measure instance/identity recall, preserve transitive relationships and distinguish declared constraints from installed/resolved versions. Merely removing a deferred-parser message does not establish coverage.
- **Refs:** `src/appsec_review/jobs/job_target_catalog/job.py`, `src/appsec_review/jobs/job_evidence_collection/`, T-099, T-011,
  [dependency review](reviews/2026-11-13-dependency-intelligence-review.md),
  [dependency design](architecture/dependency-intelligence-enhancement.md).

### T-102 — Find components in built binaries with a cve-bin-tool scan adapter

- **State:** blocked
- **Area:** binary
- **Blocked by:** T-099
- **Why:** a statically linked or bundled library leaves no manifest; its version is only in the binary. The cve-bin-tool scanner is already enabled in the catalog and shipped configuration; the remaining work is integration into the dependency-finder registry.
- **Scope:** a built-binary component finder (cve-bin-tool version-string checkers, Syft binary classifiers, ELF `NEEDED`/SONAME, Go build info) behind the registry, and a cve-bin-tool scan adapter. User decisions of 2026-11-12 on `dependency-finder-plan.md` (shared session notes): (2) the scan adapter runs cve-bin-tool as a separate executable (execute only), and the nightly builder `tools/cve-bin-tool/build_db.py` importing the package in-process inside its own container is accepted as internal use. The catalog entry moves from `deferred` to `enabled` with that decision recorded. Sequencing (user, 2026-11-12): the dependency redesign is worked after the Freeciv walk is through the build and topology jobs, because build and topology come first.
  The adapter and catalog transition are implemented; this blocked entry does not disable them.
  Registry integration and the stated binary acceptance check remain separate, unclaimed work.
- **Done when:** a fixture binary with a statically linked library of known version yields the component and its CVEs offline.
- **Refs:** `tools/cve-bin-tool/build_db.py`, `containers/catalog.toml`, T-099.

### T-103 — Sync the Trivy databases nightly and add a Trivy SBOM vulnerability adapter

- **State:** open
- **Area:** data
- **Blocks:** T-105
- **Why:** one matcher's database is one view; Trivy's database is not fetched or used.
- **Scope:** a `trivy_db_sync` step in `job_third_party_data_sync` that fetches `trivy-db` and `trivy-java-db`, verifies and publishes them immutably, and a Trivy adapter in SBOM mode. User decisions of 2026-11-12 on `dependency-finder-plan.md` (shared session notes): (1) the nightly sync job may reach the network to fetch the Grype and Trivy databases; scanners stay `network = "none"`. Sequencing (user, 2026-11-12): the dependency redesign is worked after the Freeciv walk is through the build and topology jobs, because build and topology come first.
- **Done when:** the sync publishes a verified Trivy snapshot with a last-known-good pointer, and the adapter matches a fixture SBOM offline against it.
- **Refs:** `src/appsec_review/jobs/job_third_party_data_sync/`, T-009, T-106.

### T-104 — Look up CPE candidates in the pinned NVD snapshot

- **State:** open
- **Area:** data
- **Blocks:** T-105
- **Why:** vendored C and C++ libraries have no package record, so package-based matchers find nothing for them; their vulnerabilities are published against CPE names in NVD.
- **Scope:** a bounded CPE lookup against the NVD snapshot the nightly already publishes, taking CPE candidates from dependency observations. Matches are leads unless the version is resolved or installed. Sequencing (user, 2026-11-12): the dependency redesign is worked after the Freeciv walk is through the build and topology jobs, because build and topology come first.
- **Done when:** a fixture observation with a known vendor, product and version returns its NVD entries from a pinned snapshot, within stated bounds, offline.
- **Refs:** `data/feeds/nvd`, `src/appsec_review/jobs/job_third_party_data_sync/`, T-099, T-098.

### T-105 — Match vulnerabilities in one stage over the merged dependency inventory

- **State:** blocked
- **Area:** scanners
- **Blocked by:** T-009, T-099, T-103, T-104
- **Blocks:** T-149
- **Why:** each matcher scans its own private view (Grype over a Syft SBOM, osv-scanner per project, nothing for native or vendored code), so coverage depends on which tool happened to see a dependency. Grype is off by `tools.disable_grype` and has no database snapshot on this host.
- **Scope:** Grype and Trivy in SBOM mode over the published SPDX, OSV by purl through the index matcher, the CPE lookup, and cve-bin-tool per built binary, all over the merged inventory; every match records the matcher, the database snapshot id and how the version was known. User decisions of 2026-11-12 on `dependency-finder-plan.md` (shared session notes): (3) native-SBOM design decision 2 is lifted: discovered native versions may be matched against vulnerability data, labelled as leads; vendored copies stay leads because they are often patched. Then `disable_grype = false`, and T-010's dedupe becomes a property of the stage. (4) Order agreed: fix the stale nightly (T-106), then the registry with the vendored and native-declaration finders (T-099, T-098, T-100), then the databases into the nightly (T-009, T-103), then this stage. Sequencing (user, 2026-11-12): the dependency redesign is worked after the Freeciv walk is through the build and topology jobs, because build and topology come first.
  Review refinement: preserve source/artifact OSV and Grype package coordinates through the
  advisory join; bind each result to an accepted instance and exact feed/comparator identity.
  Keep scanner report, affected range, local patch applicability and reachability separate,
  retaining negative/unknown/unsupported outcomes. The design recommends a separate
  target-independent matching producer to avoid inventory cycles; that boundary is proposed,
  not approved or implemented here. T-009 code and indexed OSV matching already exist; do not
  reimplement them or infer current feed deployment from historical host observations.
- **Done when:** one run publishes matches from every enabled matcher over the same inventory with snapshot ids, a declared-version match is labelled a lead, and Grype coverage is no longer a configured-disabled gap.
- **Refs:** `src/appsec_review/jobs/job_evidence_collection/`, `src/appsec_review/jobs/job_artifact_security_analysis/`, `appsec-review.toml` (`[tools]`), T-010, T-013, T-149,
  [dependency review](reviews/2026-11-13-dependency-intelligence-review.md),
  [dependency design](architecture/dependency-intelligence-enhancement.md).

### T-106 — Restart the nightly data sync and refuse stale feeds at run readiness

- **State:** open
- **Area:** data
- **Why:** every feed pointer under `data/feeds` is dated 2026-10-16 or 2026-10-18. Dagster shows the schedule `third_party_data_sync_schedule` (cron `0 0 * * *` UTC, default status RUNNING) in instance state STOPPED; its last tick was 2026-10-19 00:00 UTC. Its last two runs failed: 2026-10-19 in step `cve_bin_tool_db_build__build`, 2026-10-18 in `begin`; the last scheduled success was 2026-10-17. So the schedule was stopped explicitly after two failed nights and nothing has synced for 24 days. A review reading these snapshots matches against vulnerability data of mid-October without saying so.
- **Scope:** find and fix the two failures, turn the schedule back on (an operator action on the shared stack), and add a staleness check to run readiness so a review cannot start on feeds older than a configured bound without a named gap. This is the first item of the dependency plan (phase 0).
  The 2026-11-19 feedback reports a different, recurrent Grype listing-selection failure;
  T-5249 owns that exact offline reproduction and repair. The historical host observations above
  are not a current readiness measurement, and this campaign does not authorize schedule changes.
- **Done when:** the schedule ticks and publishes on this host, and a readiness test with a feed pointer older than the bound yields the named gap.
- **Refs:** `src/appsec_review/jobs/job_third_party_data_sync/`, `src/appsec_review/orchestration/dagster/adapter.py`, `deploy/dagster/bin/ops_readiness.py`, T-057.

### T-107 — Generate a data-flow diagram and threat model from accepted run evidence

- **State:** in-progress
- **Area:** review
- **Why:** the original Freeciv walk had no generated threat model. Both `job_threat_model_generation`
  (`/2` DFD, threat model, evidence, declarations/mitigations/assets/roles/assumptions/pieces,
  SVG/TM7/OTM/SARIF exports, and `threat-model-stride` `observations` shard) and
  `job_threat_model_report` (`threat-model-report/1` JSON/Markdown/HTML/TikZ PDF) are now merged
  and enabled by default, awaiting real-run usefulness acceptance on Freeciv.
- **Scope:** retain the implemented accepted-input ledger, citation validation, `observations`
  indexing and routing-only authority. Verify real-run output quality on Freeciv without widening
  evidence authority. T-146 owns the delivered optional package consumer; T-108 owns static
  deployment publication.
- **Done when:** the remaining approved scope is explicit and a separately requested real run
  publishes useful, resolving DFD/threat-model and report products with honest actor/asset/mitigation
  and deployment gaps. Existing code/unit coverage alone does not close real-run acceptance.
- **Refs:** T-059 (F07), T-070, T-108, T-146,
  `src/appsec_review/jobs/job_threat_model_generation/`,
  `src/appsec_review/jobs/job_threat_model_report/`,
  `docs/architecture/dfd-and-threat-model-generation.md`,
  `docs/operations/job_threat_model_report.md`,
  [hunting review](reviews/2026-11-13-threat-driven-hunting-review.md),
  [hunting design](architecture/threat-driven-hunting-enhancement.md).

### T-108 — Publish the static deployment inventory as a job

- **State:** open
- **Area:** evidence
- **Why:** the `appsec_review.deployment` library extracts listeners, services and relationships from deployment documents, but no job publishes them as an accepted dataset, so a threat model has no deployment facts to build on. This is the static half of the F06 row of T-059.
- **Scope:** wire the existing library into an approved typed producer and accepted dataset,
  preserving descriptor hashes, selected deployment/variant, conflicts and unsupported-input
  coverage. Static declarations never imply observed effective deployment. Enrichment remains
  optional for source-only hunting; reconcile the input-matrix placeholder with the actual route.
- **Done when:** the user has approved the design, and a run publishes the static deployment inventory as an accepted, consumable dataset.
- **Refs:** `src/appsec_review/deployment/`, T-059 (F06), T-107,
  [hunting design](architecture/threat-driven-hunting-enhancement.md#existing-products-enriched-elsewhere-not-duplicated).

### T-109 — Put a hard ceiling on test runs and enforce the ten-second unit limit

- **State:** open
- **Area:** testing
- **Why:** on 2026-11-11 and 12 two comparison runs of unit files took 26 to 28 minutes and one did not finish in 1,700 s. They were plain `pytest` runs, which have no limit; `scripts/run-tests.sh` has a 300 s total limit but it can be raised by option and is not the only route. The underlying cost is tests filed as unit tests that drive whole job graphs: 17 tests in one affected set took 19 to 98 s each against the 10 s rule of `AGENTS.md`, which nothing enforces. The user asked on 2026-11-12 for the harness to fault when a run exceeds about fifteen minutes.
- **Scope:** (1) a ceiling on a wrapper run that no option can raise past fifteen minutes, ending the run as a failure with the tests still running named; (2) plain multi-file `pytest` refused or warned in favour of the wrapper; (3) the 10 s unit limit enforced: a test over it fails unless it carries an explicit, reasoned time budget, with the current offenders listed and either narrowed or moved to the integration tier. No assertion is weakened to meet a limit.
  Stage 5 source audit (2026-11-13): `tests/unit/` now has the 10 s post-phase check, but legacy
  paths remain outside that default and a declared reason does not prove user approval.
  T-113's separate under-ten-minute whole-unit-suite contract also needs an enforceable route;
  neither the configurable wrapper deadline nor the ten-minute selected-quality CI job proves it.
- **Done when:** a wrapper run over the ceiling exits non-zero naming the unfinished tests; a unit test over 10 s without a declared budget fails; the list of tests over 10 s at the time of the change is empty or each has a recorded disposition.
- **Refs:** `scripts/run-tests.sh`, `deploy/dagster/bin/ops_tests.py`, `tests/conftest.py`, `docs/architecture/testing.md`, `docs/processes/walk-charter.md` (section 10), T-047.

### T-110 — Decide what the walk does with shell environment scripts the bounded reader cannot read

- **State:** open
- **Area:** build
- **Why:** on the Freeciv walk (run `2026-11-12-0002`, job 8 `job_build_environment_analysis`, 2026-11-12) the job stopped the walk on three gap causes not on the expected list: `unresolved_script_context_or_condition` and `unsupported_script_statement` on `platforms/emscripten/emssetup.sh` and `scripts/setup_auth_server.sh`, and `unresolved_declaration_value` on the latter. Both causes were true of the target: the reader (`analyze_environment` in `src/appsec_review/jobs/job_build_environment_analysis/job.py`) selects every `.sh`/`.bash`/`.bat`/`.cmd` whose stem matches `env|setup|setvars|bootstrap`, marks a whole script uncertain on any control flow, `$`, `;`, `|` or `exit`, reports every non-assignment line as unsupported, and publishes only literal assignments of non-uncertain scripts. On Freeciv that gave 64 declarations, 56 `unknown` and 8 `redacted`, 0 `declared`: the one literal, `EMSDK_VER=5.0.4`, was lost to whole-script uncertainty, and the auth-server script is a runtime MySQL setup tool selected only because its stem contains `setup`. The user accepted the causes for that walk as a detection limit (walk terms row 15) and asked for this item so a correct general answer is worked out rather than repeated per walk.
- **Scope:** decide and implement one of: (1) keep the reader as is and make the three causes a standing expected gap with the cost stated once (no known environment value for any script with control flow); (2) narrow uncertainty to the lines under control flow so unconditional literals such as `EMSDK_VER=5.0.4` are published as `declared`; (3) tighten or widen selection (the stem rule admits non-build scripts; `platforms/emscripten/setups/cross-ems.tmpl` and `scripts/ci-build.sh` are not selected). Any change keeps the byte and count bounds, the secret redaction and the "advisory, not retryable" classification; a contract change follows `.claude/skills/add-a-job-contract/SKILL.md`.
- **Done when:** a written decision names which option applies and why; for (2) or (3) a focused regression in `tests/` shows the Freeciv shapes (an unconditional literal before an `if`, a non-literal `$(...)` value, a non-build `*setup*.sh`) producing the intended declarations and gaps, and the walk charter's expected-gaps guidance says whether the causes are expected by default.
- **Refs:** `src/appsec_review/jobs/job_build_environment_analysis/job.py` (`analyze_environment`, `gap_records`), `docs/processes/walk-charter.md` (sections 5 and 6), the Freeciv walk record `docs/tasks/2026-11-12-freeciv-walk-08-build-environment-analysis.md` (host-local, HAL5000), T-057.

### T-111 — Surface build-descriptor bounds as gap records and size them against real targets

- **State:** open
- **Area:** build
- **Why:** on the Freeciv walk (run `2026-11-12-0002`, job 9, 2026-11-12) the plan's evidence bundle held 24 of 130 autotools descriptors and neither `configure.ac` (66,520 B) nor the root `meson.build` (124,522 B, the primary build system's only descriptor, 23 targets), because `build_discovery.descriptor_package` bounds descriptors at 24 files, 65,536 B per file and 262,144 B in all. The strings `descriptor content omitted by byte bound` and `descriptor file-count bound reached` are written only inside `build-targets.json` (job 5) and `build_actions[].descriptor_package.gaps` (job 9); neither job emits a `producer-gap/1` record for them, so the walk's canonical gap check never sees that the model and the topology planned without the main build descriptors. The user accepted this for the Freeciv walk as a detection limit (walk terms row 17).
- **Scope:** (1) emit a producer-gap record per omitted descriptor and per file-count bound reached, in the job that applies the bound, with the path, size and bound as scope; (2) make the three bounds typed configuration of the catalog job rather than function defaults, and size them against the known targets (Freeciv needs at least 128 KiB per file for `meson.build`; the file-count bound should admit a root `configure.ac` and `meson.build` ahead of subdirectory descriptors, which the ordering already does for markers); (3) a focused unit regression with an over-bound root descriptor showing the record and the ordering.
- **Done when:** a catalog run on a target with an over-bound root descriptor shows that descriptor in `outcomes.json` as a gap record; the bounds are in the resolved configuration; the regression passes.
- **Refs:** `src/appsec_review/jobs/build_discovery.py` (`descriptor_package`), `src/appsec_review/jobs/job_target_analysis_plan/planning.py`, walk record `docs/tasks/2026-11-12-freeciv-walk-09-target-analysis-plan.md` (host-local, HAL5000), T-095, T-110.

### T-112 — Record what the analysis-summary trim removed, and do not report truncation under the bounds

- **State:** open
- **Area:** build
- **Why:** job 9 of the Freeciv walk reported `analysis summary was truncated by configured bounds` while the published summary was under both bounds (334 sample items of 2,000; 359,844 of 524,288 bytes). `planning.summarize_catalog` trims by popping build-unit descriptor documents first, then catalog lists, then prefix samples, until the item count and the canonical byte size fit, and records only `truncated: true`; the summary read by the model is smaller than the one the bounds allow, and nothing says what was dropped. The user accepted the gap for the Freeciv walk (walk terms row 19).
- **Scope:** record the trimmed items by kind and count in `bounds`; trim samples before descriptor documents (the documents are the planning evidence, the samples are illustration); report truncation only when the final size or count is at a bound; a focused regression with a summary that needs trimming.
- **Done when:** a trimmed summary names what was removed; a summary that fits is not marked truncated; the regression passes.
  Scoped audit case TA-F03 is repaired at `f03d690f3424d71e4217b4f01ada039a7a3b845d`,
  verified with descriptor follow-up `01c34c4708e4afa61f1400fe9ff170f907d0c85b` in the
  179-case main union: exact item/byte accounting, evidence visibility and explicit unit-count
  overflow. This does not claim closure of every historical walk criterion above.
- **Refs:** `src/appsec_review/jobs/job_target_analysis_plan/planning.py` (`summarize_catalog`, `trim_one`), walk record 09 (host-local), T-111.

### T-115 — Record code-graph live verification in fixture provenance and test it against the lock

- **State:** open
- **Area:** graph
- **Blocks:** T-122, T-126
- **Why:** per-language live results exist only as prose in `rules/codeql-graph-export/README.md` ("Live verification"). Only `native` and `rust-synthetic` provenance say `recording: live`; Java, Python, Ruby and Go are sentences with no artifact, date, image id or pack hash behind them, and no test holds the README table to the fixtures or the fixtures to the pinned lock.
- **Scope:** add an optional `live_verification` object to the fixture provenance schema (`date`, `codeql_version`, `source_image_id`, `pack_tree_sha256`, `result`, `notes`); fill it for `native` and `rust-synthetic` from their descriptions; leave it absent for hand-authored fixtures until T-118, T-119 and T-122 run. Add a unit test that (a) the README "Live result" column agrees with each fixture's provenance (an absent object means no live result recorded) and (b) a fixture with `live_verification` fails when its `pack_tree_sha256` differs from `export_query_packs.<language>.tree_sha256` or its `codeql_version` differs from `codeql.version` in `containers/tools/codeql/assets.lock.json`.
- **Done when:** `tests/graph/test_export_provenance.py` passes, fails on a README/provenance disagreement, and fails on a lock mismatch (checked by mutating a copy in the test); `tests/graph/test_*_export.py` still pass.
- **Refs:** `tests/fixtures/graph/codeql_export/*/provenance.json`, `rules/codeql-graph-export/README.md`, `containers/tools/codeql/assets.lock.json`, `docs/architecture/code-graph-precomputation.md` section 8.

### T-116 — Make the code-graph docs name all eight pinned export packs

- **State:** done (2026-12-27, branch docs/sync-2026-12-27)
- **Area:** graph
- **Why:** `docs/architecture/indexing-and-query-reuse.md` (line 509) and `docs/operations/review-data-indexing.md` (line 326) say only C/C++ has a graph export pack. `containers/tools/codeql/assets.lock.json` `export_query_packs` pins cpp, csharp, go, java, javascript, python, ruby and rust, and `appsec-review.toml` configures all eight.
- **Scope:** rewrite the two passages to the per-language table of `code-graph-precomputation.md` section 8 (pinned, live-recorded, hand-authored, deferred). Documentation only; `appsec-review.toml` is not touched here (T-117).
- **Done when:** neither file contains the C/C++-only claim; `docs/docs-sync.json` updated per `.claude/skills/docs-sync/SKILL.md`; documentation checks only, no test run.
- **Refs:** the two files above, `docs/architecture/code-graph-precomputation.md` section 8.

### T-117 — Fix the stale image_id comments in appsec-review.toml (not during an active walk)

- **State:** open
- **Area:** images
- **Why:** `appsec-review.toml` lines 1279-1281 and 1889-1890 say a profile's `image_id` lives in the TOML and the Rust image is "pinned above"; since T-051 ids live only in `deploy/dagster/host-pins.toml`. The loader hashes the raw TOML bytes into `source_sha256` (`src/appsec_review/config/loader.py` line 1504) and `runtime/runner.py` records it in every run's configuration `sources`, so a comment edit changes the frozen configuration identity and, under walk charter rule 7, ends an active run.
- **Scope:** fix the two comments only, when no walk or review run is active on any host that will pull the change; no key changes.
- **Done when:** `.venv/bin/python -c "from appsec_review.config import load_config; load_config('appsec-review.toml')"` succeeds; `tests/test_000_unit_environment_guard.py` and the config loader unit tests pass; the change lands between walks.
- **Refs:** `appsec-review.toml`, `docs/operations/image-pin-verification.md`, `docs/processes/walk-charter.md` rule 7.

### T-118 — Run and record the JavaScript/TypeScript graph-export live tier

- **State:** open
- **Area:** codeql
- **Blocks:** T-122
- **Why:** the `javascript` pack is pinned but no live result is recorded; the README row says "needs Node". On WSOLLERS1 the `node` profile image `audit-buildenv-typescript:local` is built (2026-11-09), host-pinned with a matching id, and `preinstalled_undeclared = "derive"` layers CodeQL onto it on first use. Unblocked on this host; needs only the run.
- **Scope:** run `tests/live/test_codeql_graph_export_javascript_live.py` under the configured 1800 s live default; if the cold derive and compile exceed it, stop and report the measured time, do not declare a `time_budget`. Fix QL or `expected-facts.json` per "Changing the pack or catalog" (re-pin `tree_sha256` and `asset_lock_sha256`, recompile with `scripts/compile-codeql-queries.sh --language javascript`); record the outcome in the fixture's `live_verification` (T-115) or, until it lands, in the README row. Any re-pin of `tree_sha256`, `catalog_sha256` or `asset_lock_sha256` edits `appsec-review.toml`, which changes the frozen configuration identity (the T-117 mechanism); such a change lands only when no walk or review run is active on any host that will pull it, and all re-pins of this entry go in one commit. A live run that passes with no QL or catalog change needs no TOML edit, and the constraint does not apply.
- **Done when:** the live test passes on the pinned image within the default budget; provenance and README agree under T-115's test; `tests/test_codeql_export_runner.py` and `tests/graph/test_javascript_export.py` pass; any re-pins land in one commit between walks.
- **Refs:** `tests/live/test_codeql_graph_export_javascript_live.py`, `tests/fixtures/graph/codeql_export/javascript-synthetic/`, `rules/codeql-graph-export/javascript/`, `containers/buildenv/typescript/README.md`, T-115, T-117.

### T-119 — Run and record the C# graph-export live tier

- **State:** open
- **Area:** codeql
- **Blocks:** T-122
- **Why:** the `csharp` pack is pinned but no live result is recorded. On WSOLLERS1 `audit-buildenv-dotnet:local` is built (2026-11-09), host-pinned with a matching id, and ships SDK 8.0.131 with `Microsoft.AspNetCore.App.Ref`, which the `net8.0` Web SDK fixture needs. Unblocked on this host; needs only the run.
- **Scope:** run `tests/live/test_codeql_graph_export_csharp_live.py` under the 1800 s default; on overrun, stop and report the measured time, do not declare a `time_budget`. Fix QL or expectations per the pack-change procedure (`--language csharp`); record the outcome in `live_verification` (T-115) or, until it lands, in the README row. Any re-pin of `tree_sha256`, `catalog_sha256` or `asset_lock_sha256` edits `appsec-review.toml`, which changes the frozen configuration identity (the T-117 mechanism); such a change lands only when no walk or review run is active on any host that will pull it, and all re-pins of this entry go in one commit. A live run that passes with no QL or catalog change needs no TOML edit, and the constraint does not apply.
- **Done when:** the live test passes on the pinned image within the default budget; provenance and README agree; `tests/test_codeql_export_runner.py` and `tests/graph/test_csharp_export.py` pass; any re-pins land in one commit between walks.
- **Refs:** `tests/live/test_codeql_graph_export_csharp_live.py`, `tests/fixtures/graph/codeql_export/csharp-synthetic/`, `rules/codeql-graph-export/csharp/`, `containers/buildenv/dotnet/Dockerfile`, T-115, T-117.

### T-120 — Decide the unclassified sink models and whether html_output is the cross-site scripting class

- **State:** open
- **Area:** graph
- **Blocks:** T-121, T-122, T-126
- **Why:** five CodeQL sink models are unclassified and never `direct_eligible`: `RemoteFlowSinkFunction` (C/C++), `NoSqlExecution` (Python), `HttpResponse` (Ruby), `UnmarshalingFunction` (Go), `PredicateInjectionSink` (Swift). `SinkClass` already has `html_output`, which the JavaScript catalog maps `ReflectedXss::Sink` onto; the open question is whether `html_output` is the cross-site scripting class or a distinct class is wanted. A catalog change re-pins `catalog_sha256` for all eight languages, and the README procedure then asks for each language's live tier again (T-122).
- **Scope:** a written decision per model: extend `SinkClass` (contract enum, catalog schema, `docs/schemas/retrieval-mcp-tools.json`, goldens), map onto an existing class, or record as deliberately ignored with a reason; one decision on `html_output` versus a distinct class. Apply it in one change with the re-pins; name the live tiers it invalidates. Any re-pin of `tree_sha256`, `catalog_sha256` or `asset_lock_sha256` edits `appsec-review.toml`, which changes the frozen configuration identity (the T-117 mechanism); such a change lands only when no walk or review run is active on any host that will pull it, and all re-pins of this entry go in one commit. A live run that passes with no QL or catalog change needs no TOML edit, and the constraint does not apply.
- **Done when:** the decision is recorded in `code-graph-precomputation.md` section 8; `tests/test_codeql_export_runner.py`, `tests/graph/test_*_export.py` and the catalog tests pass with regenerated goldens; the invalidated-tier list is in the README; any re-pins land in one commit between walks.
- **Refs:** `src/appsec_review/graph/contract.py` (`SinkClass`), `rules/codeql-graph-export/catalog.json`, `catalog.schema.json`, `rules/codeql-graph-export/README.md` ("Catalog semantics"), T-117.

### T-121 — Fail when a live export carries a CodeQL model with no catalog decision

- **State:** blocked
- **Area:** graph
- **Blocked by:** T-120
- **Why:** an exported `sink_sites` or `source_sites` row whose `model` matches no catalog rule silently becomes `unclassified`. Nothing distinguishes a model nobody has looked at from one the catalog deliberately leaves out, so new models arriving with a CodeQL upgrade go unnoticed.
- **Scope:** add an `ignored` list per language to `catalog.json` and `catalog.schema.json`, each entry a `model` plus a `because` reason; a unit test that loads every fixture with `recording: live`, collects the distinct `model` (and `source_type`) values of its `sink_sites` and `source_sites`, and fails on any value that is neither matched by a rule nor listed as ignored.
- **Done when:** `tests/graph/test_catalog_decisions.py` passes on the current live recordings and fails when an ignored entry is removed in a test copy; the five T-120 models are either classified or listed with reasons.
- **Refs:** `rules/codeql-graph-export/catalog.json`, `catalog.schema.json`, `src/appsec_review/graph/catalog.py`, `tests/fixtures/graph/codeql_export/*/provenance.json`.

### T-122 — Replace every hand-authored recording of a pinned language with its live export

- **State:** blocked
- **Area:** codeql
- **Blocked by:** T-115, T-118, T-119, T-120 (all steps); T-124, T-125 (the rust-synthetic refresh step only) · **Blocks:** T-123
- **Why:** six of eight pinned languages (java, python, ruby, go, javascript, csharp) hold hand-authored recordings, which are the author's expectation of the pack, not evidence of it. The T-120 catalog change also invalidates the native and Rust recordings.
- **Scope:** one language per run, one at a time on the host: run that language's live tier, copy the passing `exports/` over the fixture's recording, set `recording: live` and `live_refreshable: true`, fill `live_verification`, regenerate the golden with `APPSEC_REVIEW_REGENERATE_GRAPH_GOLDEN=1`, and keep `expected-facts.json` as the semantic floor. Refresh `native` after the catalog change and `rust-synthetic` only after T-124 and T-125 are decided; if the Rust refresh happens first, a later Rust pack change requires one more Rust live run. Fix QL only where a live row shows the pack wrong. Any re-pin of `tree_sha256`, `catalog_sha256` or `asset_lock_sha256` edits `appsec-review.toml`, which changes the frozen configuration identity (the T-117 mechanism); such a change lands only when no walk or review run is active on any host that will pull it, and all re-pins of this entry go in one commit. A live run that passes with no QL or catalog change needs no TOML edit, and the constraint does not apply.
- **Done when:** no fixture of a pinned language has `recording: hand-authored` (only `swift-synthetic` remains); every live tier passes; `tests/graph/test_*_export.py` and T-115's test pass; any re-pins land in one commit between walks.
- **Refs:** `tests/fixtures/graph/codeql_export/*/`, `tests/live/test_codeql_graph_export*_live.py`, `rules/codeql-graph-export/README.md` ("Changing the pack or catalog" step 4), T-117.

### T-123 — Write the code-graph acceptance record from a live run

- **State:** blocked
- **Area:** graph
- **Blocked by:** T-122
- **Why:** `deploy/dagster/verification/code-graph-acceptance.json` has never existed; `code-graph-precomputation.md` (lines 1057 and 1095) and `docs/reviews/code-graph-precomputation-implementation.md` say so. `tests/live/test_code_graph_live.py` writes it only when `APPSEC_CODE_GRAPH_VERIFICATION` is set, and today it builds C/C++ scopes only.
- **Scope:** extend the live test with one seeded scope per pinned language from the existing fixtures (`LIVE_SCOPES` profile and mode per language); run it on `targets/appsec-multi-vuln-c094` for C/C++ (`APPSEC_MULTI_VULN_WORKSPACE`) plus the per-language scopes; write the record to `deploy/dagster/verification/code-graph-acceptance.json` and describe it in that directory's README.
- **Done when:** the record exists and the test asserts, per language, at least one `dataflow_path` of two or more steps, at least one `guard_fact`, and a response from every `query_code_graph` mode (`callers`, `callees`, `sinks`, `entry_points`, `paths`, `guards`, `ranges`, `summary`, `sarif_path`); the architecture doc's "not written" sentences are removed.
- **Refs:** `tests/live/test_code_graph_live.py`, `deploy/dagster/verification/README.md`, `docs/architecture/code-graph-precomputation.md` sections 5.2 and 10 (C9).

### T-124 — Close or confirm the Rust remote-flow pruning gap

- **State:** open
- **Area:** graph
- **Blocks:** T-122
- **Why:** `rust_summarized_body_prunes_remote_flow` keeps four `path_flows` rows unmet in `rust-synthetic/expected-facts.json` `known_gaps` (remote to SQL, command, SSRF, deserialization). The live test fails once CodeQL closes it, but nothing records which option closes it. The option is the user's open decision.
- **Scope:** reproduce against the live recording, then apply the user's chosen option from: (1) a pack-side flow step in `rules/codeql-graph-export/rust/`; (2) a rust-all upgrade past 0.2.21 with a recorded re-check version; (3) CodeQL data-extension model files, if codeql/rust-all 0.2.21 in the pinned 2.27.0 image accepts extensions for Rust; (4) Semgrep/Opengrep taint rules as a fallback producer for these four sink classes, correlated by span. Option 4 has prerequisites that do not exist today: the only `mode: taint` rule in the tree is the Java SEI CERT rule `rules/sei-cert/rules/java/ids07-j.yml`, so Rust taint rules for `sql_query`, `command_execution`, `server_side_request` and `deserialization` must be written per sink class; the scans in `src/appsec_review/jobs/job_evidence_collection/adapters.py` (lines 797 and 803) run without `--dataflow-traces`; and the normalizer keeps only the match span, rule id and metadata, so the trace steps must be kept as ordered steps the way `graph/correlate.py` keeps CodeQL SARIF code flows. Costing these is part of choosing option 4; (5) keep the gap as an accepted limit with the upstream cause named.
- **Done when:** either the four rows move from `known_gaps` to expectations and the Rust live test passes with a refreshed recording, or the gap entry names the chosen option, the upstream cause and the re-check version; `tests/graph/test_rust_export.py` passes.
- **Refs:** `tests/fixtures/graph/codeql_export/rust-synthetic/expected-facts.json`, `tests/live/test_codeql_graph_export_rust_live.py`, `rules/registry.toml` (`graph-export-rust`), `containers/tools/codeql/assets.lock.json` `extractors.rust`.

### T-125 — Close or confirm the Rust canonicalize sanitizer gap

- **State:** open
- **Area:** graph
- **Blocks:** T-122
- **Why:** `rust_canonicalize_summary_does_not_propagate` keeps the `path_sanitizers` row for `canonicalize` unmet, and the Rust catalog has one sanitizer rule. Independent of T-124.
- **Scope:** as T-124 for this gap, with the same five options; review whether the Rust sanitizer list should grow toward the other languages' two to six rules.
- **Done when:** the row is an expectation with a refreshed recording, or the gap names the chosen option, upstream cause and re-check version; `tests/graph/test_rust_export.py` passes.
- **Refs:** same files as T-124; `rules/codeql-graph-export/catalog.json` `rust.sanitizers`.

### T-126 — Design the multi-producer plan for code-graph and dataflow facts

- **State:** blocked
- **Area:** graph
- **Blocked by:** T-115, T-120
- **Why:** CodeQL is the only dataflow producer for every language, and `graph/crosscheck.py` cross-checks `call_site` only, with every secondary shard C/C++ (clangd, LLVM IR, Clang AST). Every other language's facts are `not_covered`, nothing in `inference/`, `review/` or `reporting/` reads cross-check state, so a single-producer fact scores and reports like a corroborated one. PHP has no CodeQL extractor, so its only dataflow producers are Semgrep taint and the Psalm taint findings the evidence-collection adapter already parses; today the tree holds one `mode: taint` rule (`rules/sei-cert/rules/java/ids07-j.yml`). No file mentions SCIP. The producer set should be decided once, as a matrix, not one producer at a time.
- **Scope:** design doc only, `docs/architecture/multi-producer-dataflow.md`: (1) a fact-family by producer by language matrix (CodeQL, SCIP, Semgrep/Opengrep taint, Psalm taint, clangd/LLVM/Clang AST, Tree-sitter) stating for each cell primary, second opinion, or none, with PHP as a taint-primary language; (2) a SCIP-based symbol index as the `call_site` cross-check for managed languages; (3) Semgrep/Opengrep taint rules generated per language from `rules/codeql-graph-export/catalog.json` (its sink APIs with argument index, source APIs and sanitizers, keyed to `SinkClass` and `SourceClass`), hash-locked in `rules/semgrep/rules.lock.json` the way `banned-functions.yml` is generated from `appsec-review.toml`, so CodeQL classification and taint rules share one source of truth; the doc states and costs the three prerequisites (per-language pattern syntax in the generator, `--dataflow-traces` on both engine invocations in `job_evidence_collection/adapters.py` lines 797 and 803, a normalizer that retains `dataflow_trace` as ordered steps) and decides between `dataflow_path` corroboration, which needs all three, and `sink_site` corroboration by span, which pattern matches already give; (4) a producer list and a precision tag on every graph fact (Semgrep CE and Opengrep taint are intraprocedural) and a `single_producer` label from `cross_check.state`, carried into admissibility, score and report so a model can tell a corroborated fact from one to hunt; (5) scan-time and rule-count cost per language. Chunked per `.claude/skills/parallel-implementation/SKILL.md`; no implementation. Swift/Objective-C scope is the user's open decision, recorded not decided.
- **Done when:** the design doc exists with the matrix, decisions, chunks and acceptance per chunk; `docs/agent-reader.md` links it; `docs/architecture/code-graph-precomputation.md` D1 points to it for second producers; implementation items (the rule generator, the trace normalizer, the SCIP job, the fact labels) get their own ids.
- **Refs:** `src/appsec_review/graph/crosscheck.py`, `correlate.py`, `contract.py`, `rules/codeql-graph-export/catalog.json`, `src/appsec_review/rulepacks/banned_functions.py`, `src/appsec_review/jobs/job_evidence_collection/adapters.py`, `docs/architecture/code-graph-precomputation.md` D1 and section 4.1, `docs/reviews/review-protocol-second-opinion-brief.md`, T-120, T-124.

### T-127 — Inventory the documentation in a disposition ledger

- **State:** done (2026-11-13, docs/docs-ledger.json)
- **Area:** pipeline
- **Blocks:** T-128
- **Why:** the documentation mixes current architecture, operations, plans and dated records
  without a complete inventory or an explicit disposition for each file.
- **Scope:** Stage 1 of the documentation program. Create `docs/docs-ledger.json` with schema
  `appsec-review/docs-ledger/1`, covering files under `docs/`, `containers/**/README.md`,
  `scripts/README.md` and `AGENTS.md`. Record path, kind, subsystem, disposition, merge target
  when applicable, a one-sentence reason and the decision-record flag. Survey the delta from
  `docs/docs-sync.json` first, then the remaining documents. Keep `docs/walks/` rows host-local
  with disposition `keep`; their content is not a source of rules. Do not rewrite dated decisions.
  The user clarified on 2026-11-13 that the committed ledger covers tracked files only:
  walk entries stay local and are not portable existence requirements. The delivered ledger
  records 342 paths including itself, its inventory commit and the inventory-only survey;
  it does not claim the cumulative behavior delta has been reconciled.
- **Done when:** `tests/docs/test_docs_ledger.py` rejects a tracked document with no row, a row
  naming a missing file, a merge without a target and retirement of a decision record; the ledger
  covers the stated paths, and the docs-sync record names only a commit actually reconciled.
- **Refs:** `docs/tasks/2026-11-13-docs-program-prompt.md` (Stage 1),
  `.claude/skills/docs-sync/SKILL.md`, `docs/docs-sync.json`, `AGENTS.md`,
  `docs/docs-ledger.json`, `tests/docs/test_docs_ledger.py`.

### T-128 — Generate the documentation inventory and enforce frontmatter and links

- **State:** done (2026-11-13, docs/generated/inventory.json)
- **Area:** pipeline
- **Blocked by:** T-127
- **Blocks:** T-129
- **Why:** job, task, dataset, retrieval and model-guidance facts are repeated in authored prose
  without a generated home or checks that detect drift.
- **Scope:** Stage 2. Add `scripts/generate-docs.py` and `scripts/generate-docs.sh`, reading the
  central configuration through its loader, container catalog, job `DATASETS` and typed
  contracts, MCP tools and retrieval indices, guidance registry, `tests/job-test-map.json` and
  the bucket map when present. Generate `docs/generated/inventory.json`,
  `docs/generated/guidance.md`, marked job-page blocks with the task tree, tools, contracts,
  datasets, routes, model usage, test files, Dagster placement and Mermaid skeleton, plus
  `docs/README.md` and kind indices. Add authored frontmatter and reconciliation markers.
  Output is deterministic, sorted and LF, without timestamps, with source and do-not-edit
  notices. Do not edit the source TOML, catalog, guidance registry or `DATASETS` tables;
  register source defects in this registry instead.
  The link validator must distinguish links from literal Markdown examples in inline or fenced
  code: Stage 1 found the existing `tests/test_documentation.py` regex treating the program
  prompt's inline `relative/path.md#anchor` example as a missing file, unchanged from `145bcceda`.
  User decisions on 2026-11-13: undeclared task bindings are explicit T-147 gaps rather than
  inferred launches; historical pages and explicitly marked historical passages retain retired
  identifiers; current claims remain checked against source; the TODO registry is planning data
  checked by its own registry tests. The executive overview and its SVG remain authored.
  Delivered: deterministic inventory for 47 jobs, 448 tasks and 158 dataset declarations;
  guidance, per-job generated blocks and kind indexes; metadata on the portable document set;
  drift, metadata, link and identifier regressions. The existing link guard now shares the
  literal-aware parser. The focused gate passed 97 checks, with one named T-148 archive-source
  skip and no case over ten seconds; undeclared bindings remain explicit T-147 gaps.
  The docs-sync watermark is unchanged because this is not a full cumulative code reconciliation.
- **Done when:** `tests/docs/test_generated_docs.py` detects regeneration differences;
  `tests/docs/test_docs_frontmatter.py` rejects missing or invalid frontmatter;
  `tests/docs/test_docs_links.py` rejects unresolved relative links and anchors; and
  `tests/docs/test_docs_identifiers.py` rejects unknown backticked job, task, dataset, schema
  and gap identifiers in authored prose. Each test is independent and under ten seconds.
- **Refs:** `docs/tasks/2026-11-13-docs-program-prompt.md` (Stage 2),
  `appsec-review.toml`, `containers/catalog.toml`, `src/appsec_review/mcp/schema.py`,
  `pipeline/guidance/registry.json`, `tests/job-test-map.json`, `tests/test_documentation.py`,
  T-117, T-127.

### T-129 — Map tools and datasets to intelligence buckets and availability matrices

- **State:** done (2026-11-13, docs/intelligence-buckets.json)
- **Area:** pipeline
- **Blocked by:** T-128
- **Blocks:** T-130
- **Why:** no single view connects the tools and datasets to intelligence coverage by language,
  retrieval availability and the review roles that can use it.
- **Scope:** Stage 3. Author `docs/intelligence-buckets.json` with schema
  `appsec-review/intelligence-buckets/1`, at most twelve defined buckets and exactly one bucket
  per catalog tool and dataset. Extend `scripts/generate-docs.py` to emit
  `docs/generated/matrix-tool-bucket.md` and `docs/generated/matrix-bucket-availability.md`
  with JSON counterparts. Join tools, jobs and tasks, languages, image state, producers,
  datasets, stages, retrieval indices, MCP tools and role capabilities. Markdown summaries
  have at most seven columns; each empty availability cell names a gap id. Add newly found
  gaps to `docs/TODO.md` in the same commit, linking existing T-115 through T-126 where relevant.
  Delivered: twelve primary-purpose buckets, all 32 canonical catalog tools and 156 unique
  output kinds across 158 producer/dataset declarations, plus 204 bucket/language cells over
  seventeen source-declared language labels. Composite outputs retain their original authority,
  schema and protection. User decision on 2026-11-13: source-backed not-applicable states are
  distinct from missing cells; missing or partially declared cells name T-147 or T-157.
  These are declaration matrices, not proof of run coverage or issued worker capabilities.
- **Done when:** `tests/docs/test_intelligence_buckets.py` rejects an unmapped tool or dataset,
  a bucket without a definition and an empty matrix cell without a gap id; every tool and
  dataset has exactly one bucket, and generated outputs pass the Stage 2 drift checks.
- **Refs:** `docs/tasks/2026-11-13-docs-program-prompt.md` (Stage 3),
  `containers/catalog.toml`, `src/appsec_review/mcp/schema.py`,
  `pipeline/guidance/registry.json`, T-128, T-115, T-126,
  [dependency product map](architecture/dependency-intelligence-enhancement.md#intelligence-products-and-routes),
  [decision product map](architecture/triage-verifier-enhancement.md#1-product-and-authority-model),
  [hunt product map](architecture/threat-driven-hunting-enhancement.md#intelligence-product-contracts-and-retrieval).
  These mappings are provisional until this task assigns canonical buckets; they name actual
  output kinds and artifact/index routes without blocking independent runtime implementation.

### T-130 — Author job operations pages around the generated contracts

- **State:** done (2026-11-14, docs/docs-sync.json)
- **Area:** pipeline
- **Blocked by:** T-129
- **Blocks:** T-131
- **Why:** generated job contracts cannot explain a job's purpose, internal decisions, gap
  behavior or the evidence needed to accept its results.
- **Scope:** Stage 4. Create or revise `docs/operations/<job>.md` in
  `tests/job-test-map.json` order and according to the ledger. Include frontmatter, purpose
  and refused claims, the generated block, gap causes with retryable or advisory classification,
  and the walk charter's four acceptance checks. For jobs with real internal logic, add
  per-step pseudocode, internal Mermaid dataflow and gap edges, and resume/invalidation rules.
  Explain model-backed jobs' role and persona choices through links to generated guidance.
  Link shared mechanisms to one canonical architecture or operations page, creating missing
  pages rather than duplicating facts. Leave the T-113 walk's current job page untouched.
  Completion reconciles the canonical job pages and current legacy documentation through
  `d622f50750ae0c1583d6dac5a0acb0643ea18bcc`, including Wave1b and T-150. Later source
  changes are outside this bounded pass; the watermark does not claim them.
- **Done when:** the job-page set matches the ledger and job map, the Stage 2 tests pass,
  `docs/docs-sync.json` names the reconciled commit, and the current T-113 job page is unchanged.
  Each page's acceptance section describes checks; this work runs no integration, acceptance
  or live validation.
- **Refs:** `docs/tasks/2026-11-13-docs-program-prompt.md` (Stage 4),
  `docs/processes/walk-charter.md`, `tests/job-test-map.json`, `docs/docs-sync.json`,
  `docs/architecture/job-interchange.md`, T-113, T-129.

### T-131 — Document the forward testing contract and its enforcement

- **State:** done (2026-11-14, docs/architecture/testing.md)
- **Area:** testing
- **Blocked by:** T-130
- **Blocks:** T-132
- **Why:** the testing documentation must distinguish the tier contract decided under T-113
  from what current guards and scripts actually enforce.
- **Scope:** Stage 5. Revise `docs/architecture/testing.md` around code-level unit tests with
  canned fixtures, no Docker/tools/models, under ten seconds per test and ten minutes per
  suite; integration's 300 s default; live's 1800 s default; job-map tier selection; per-job
  acceptance with the charter's four checks; and `scripts/run-tests.sh` for long runs.
  Name the existing enforcing test, guard or script beside each rule. Mark unenforced rules
  "stated, not enforced" and register their gaps here, reusing existing ids when applicable.
  Keep the short form in `AGENTS.md` linked to the testing page; add no new agent rules.
- **Done when:** `tests/docs/test_docs_links.py` passes, every enforcement reference names an
  existing file and demonstrates the stated guard, and each unenforced rule names a TODO id.
  Documentation checks do not execute integration, acceptance or live tests.
- **Refs:** `docs/tasks/2026-11-13-docs-program-prompt.md` (Stage 5),
  `docs/architecture/testing.md`, `docs/processes/walk-charter.md`, `tests/job-test-map.json`,
  `tests/conftest.py`, `tests/unit/conftest.py`, `scripts/run-tests.sh`, T-113, T-109, T-130.

### T-132 — Write current-state subsystem architecture dives

- **State:** done (2026-11-14, docs/architecture/README.md)
- **Area:** pipeline
- **Blocked by:** T-131
- **Blocks:** T-133
- **Why:** subsystem behavior is scattered across plans and implementation records, making
  historical decisions easy to mistake for the current implementation.
- **Scope:** Stage 6. Maintain one current-state page under `docs/architecture/` for each of:
  images and deployment; target acquisition and build; code intelligence; scanners and
  evidence collection; review inference and guidance; runtime interchange; reporting and
  metrics; testing and operations. Each has As built today, dated Decisions linking original
  records, Named gaps by T id, Jobs and pages, and Mermaid Dataflow. Mark superseded plans
  and implementation records historical with a current-page pointer, without rewriting their
  dated decisions. Regenerate `docs/architecture/README.md` from frontmatter.
- **Done when:** all eight subsystems have the required current-state page, historical records
  retain their decisions, and the frontmatter, links, identifiers and generated-index checks pass.
- **Refs:** `docs/tasks/2026-11-13-docs-program-prompt.md` (Stage 6),
  `docs/architecture/`, `docs/docs-sync.json`, T-131, T-115, T-116, T-117, T-118,
  T-119, T-120, T-121, T-122, T-123, T-124, T-125, T-126.

### T-133 — Apply approved documentation merges and retirements

- **State:** done (2026-11-14, Stage 7: merged ci-configuration-analysis and cross-language-codeql into operations pages with one-release pointers; docs/docs-ledger.json)
- **Area:** pipeline
- **Blocked by:** T-132
- **Why:** duplicate and obsolete non-decision documents remain after current pages exist;
  removing them must not discard decision history or break navigation. The user decision
  required before Stage 7 remains outstanding.
- **Scope:** Stage 7. Stop for the user's decision before deletions, then apply the ledger's
  approved `merge-into` and `retire` dispositions. Delete only non-decision records whose
  ledger reason supports retirement. Leave a one-line pointer for one release after a merge
  before removing the old page, preserving dated decision records. Reconcile
  `docs/docs-ledger.json`, regenerate the indices and record the final reconciled commit in
  `docs/docs-sync.json`. A rendered static site is optional, ignored, derived from Markdown
  and never committed; no site tooling is required to complete the stage.
- **Done when:** approved dispositions are applied without deleting decision records, the ledger
  has no remaining `retire` or `merge-into` rows, all program docs tests and
  `tests/test_todo_registry.py` pass, and the docs-sync record names the final reconciled commit.
- **Refs:** `docs/tasks/2026-11-13-docs-program-prompt.md` (Stage 7),
  `docs/docs-sync.json`, `AGENTS.md`, T-127, T-132.
### T-134 — Smoke targets: one minimal buildable repository per language, plus the guide

- **State:** done (2026-11-13, nine repositories and the guide published at v1.0.0; see T-135 to T-145 and docs/operations/test-targets.md)
- **Area:** testing
- **Blocks:** T-135, T-136, T-137, T-138, T-139, T-140, T-141, T-142, T-143, T-144, T-145
- **Why:** a review walk needs a target with one correct answer at topology, discovery, build, SBOM, scanning, code intelligence, history and triage, so that a failure anywhere is a defect of the pipeline, not of the target. Freeciv and `appsec-multi-vuln` measure recall and scale but are too large to attribute a miss, and neither plants false positives, so nothing today measures whether code intelligence corroborates and squelches rather than only adds.
- **Scope:** nine public GitHub repositories `wsollers/appsec-review-smoke-<language>` for cpp, java, javascript, python, ruby, go, csharp, rust and php (T-135 to T-143), each one build unit under four hundred lines that builds with `--network none` in its pinned profile image as user 10001 in under a minute, started from the synthetic CodeQL fixture sources, with a labelled inventory of true positives (code and dependencies), fixed items, false positives and the known code-intelligence cases, one high-complexity function, and a scripted backdated history of at least thirty commits; one evaluation-only answer-key repository `appsec-review-smoke-guide` (T-144); clones under `targets/` and the `docs/operations/test-targets.md` rows (T-145). In this repository only `docs/TODO.md`, `docs/operations/test-targets.md` and, if needed, `targets/.gitignore` change; no review, integration or live test runs, and `appsec-review.toml`, `containers/catalog.toml` and the images are not edited (a missing build prerequisite changes the target and is recorded in the guide).
- **Done when:** T-135 to T-145 are `done`; `tests/test_todo_registry.py` passes; the brief's Acceptance list holds: nine repositories and the guide on GitHub at tagged commits recorded in the guide, each built offline in its profile image in under 60 s with the command and time recorded, Syft reporting every planted dependency, every false positive flagged by a mounted Semgrep rule, every fix commit and the rename visible in `git log`, the history reproducible from `tools/make-history.sh`, `targets/` holding the nine clones. The first `appsec-review start` on a smoke target is the user's request, not this item.
- **Refs:** `docs/tasks/2026-11-13-smoke-targets-prompt.md`; `docs/operations/test-targets.md`; `docs/processes/walk-charter.md`; `tests/fixtures/graph/codeql_export/`; `appsec-review.toml` `[jobs.job_project_build.settings.profiles.*]`; `containers/catalog.toml` `probe_expect`; `rules/semgrep/`, `rules/sei-cert/`.

### T-135 — Create the C and C++ smoke target appsec-review-smoke-cpp

- **State:** done (2026-11-13, appsec-review-smoke-cpp v1.0.0 = bededb650d0c; Syft gap recorded in the guide)
- **Area:** testing
- **Blocked by:** T-134 · **Blocks:** T-144, T-145
- **Why:** T-134 needs one minimal C and C++ repository whose review has one correct answer at every stage. The matching synthetic CodeQL fixture source already carries the source, sink, sanitizer, guard and dispatch cases; it lacks a build manifest, planted dependencies, fixed items, false positives, a high-complexity function and a history. OSV records CVE-2018-25032 only as a git commit range with no package ecosystem, so Syft's lockfile catalogers cannot list a vendored zlib; the Syft check for this target is expected to fail and the guide must record the detection path actually available (version string in `zlib.h`, cve-bin-tool lead) or substitute the advisory. Also the only target with the banned-function false positive (`rules/semgrep/banned-functions.yml` with a bounded length), format string, integer overflow into an allocation and use after free among its true positives.
- **Scope:** Public repository `wsollers/appsec-review-smoke-cpp` built from the fixture source (`tests/fixtures/graph/codeql_export/synthetic/source/`, plus the CMake layout of `tests/fixtures/build_toolchains/native`) with the fixture cases unaltered, build profile `native` (`audit-buildenv-cpp:local`); manifest and build: `CMakeLists.txt`; `cmake -S . -B /scratch/build && cmake --build /scratch/build`, also with the `codeql-build` output directory the live tests use. Planted inventory per the brief: at least five code true positives, three dependency true positives led by zlib 1.2.11 (GHSA-jc36-42cf-vqwj / CVE-2018-25032 (CWE-787, fixed 1.2.12)), vendored under `third_party/zlib/` as a static library target the executable links; two fixed code items and one fixed dependency in history; at least four Semgrep-flagged false positives each naming the refuting fact family; one function with cyclomatic complexity above 15 in the highest-churn file; `PLANTED.md`, `SECURITY.md`, `CHANGELOG.md`, MIT `LICENSE`, a README that says it is a deliberately vulnerable smoke target. History from a committed idempotent `tools/make-history.sh`: at least thirty backdated commits by synthetic `example.com` authors, fix commits naming the CWE, a rename, a revert and re-apply, no merges, no message naming a live true positive. Under four hundred source lines, one build unit, no network at build time.
- **Done when:** the repository exists on GitHub with the scripted dates visible, tagged `v1.0.0`, and passes the Stage 3 of the brief: the offline build (`docker run --rm --network none --user 10001:10001`, repository mounted read-only, scratch dir writable) finishes in under 60 s in the profile image; Syft lists the three true-positive packages at their planted versions and the fixed-in-history package at its fixed version; every planted false positive is reported by a mounted `rules/semgrep/` or `rules/sei-cert/` rule; `git log --follow` shows the renamed file's history, `git log --grep CWE-` lists every fix commit with its body, `SECURITY.md`/`CHANGELOG.md` name every fixed item and no live one; `complexity.py` `_cyclomatic` over the high-complexity function exceeds 15; the commit is tagged `v1.0.0` and its SHA is recorded in the guide (T-144).
- **Refs:** `docs/tasks/2026-11-13-smoke-targets-prompt.md` Stages 1 to 3; `tests/fixtures/graph/codeql_export/synthetic/expected-facts.json`; `appsec-review.toml` `[jobs.job_project_build.settings.profiles.*]`; `containers/catalog.toml`.

### T-136 — Create the Java smoke target appsec-review-smoke-java

- **State:** done (2026-11-13, appsec-review-smoke-java v1.0.0 = 3219d1700d69; mvn -o fails offline in the image, recorded as a gap)
- **Area:** testing
- **Blocked by:** T-134 · **Blocks:** T-144, T-145
- **Why:** T-134 needs one minimal Java repository whose review has one correct answer at every stage. The matching synthetic CodeQL fixture source already carries the source, sink, sanitizer, guard and dispatch cases; it lacks a build manifest, planted dependencies, fixed items, false positives, a high-complexity function and a history.
- **Scope:** Public repository `wsollers/appsec-review-smoke-java` built from the fixture source (`tests/fixtures/graph/codeql_export/java-synthetic/source/`) with the fixture cases unaltered, build profile `java` (`audit-buildenv-java:local`); manifest and build: `pom.xml`; built with `javac` (direct compiler recipe); `mvn -o` must also succeed with an empty local repository because the code imports nothing outside the JDK. Planted inventory per the brief: at least five code true positives, three dependency true positives led by `org.apache.logging.log4j:log4j-core` 2.14.1 (GHSA-jfh8-c2jp-5v3q / CVE-2021-44228 (CWE-917, fixed 2.15.0)), declared in `pom.xml`, never imported; two fixed code items and one fixed dependency in history; at least four Semgrep-flagged false positives each naming the refuting fact family; one function with cyclomatic complexity above 15 in the highest-churn file; `PLANTED.md`, `SECURITY.md`, `CHANGELOG.md`, MIT `LICENSE`, a README that says it is a deliberately vulnerable smoke target. History from a committed idempotent `tools/make-history.sh`: at least thirty backdated commits by synthetic `example.com` authors, fix commits naming the CWE, a rename, a revert and re-apply, no merges, no message naming a live true positive. Under four hundred source lines, one build unit, no network at build time.
- **Done when:** the repository exists on GitHub with the scripted dates visible, tagged `v1.0.0`, and passes the Stage 3 of the brief: the offline build (`docker run --rm --network none --user 10001:10001`, repository mounted read-only, scratch dir writable) finishes in under 60 s in the profile image; Syft lists the three true-positive packages at their planted versions and the fixed-in-history package at its fixed version; every planted false positive is reported by a mounted `rules/semgrep/` or `rules/sei-cert/` rule; `git log --follow` shows the renamed file's history, `git log --grep CWE-` lists every fix commit with its body, `SECURITY.md`/`CHANGELOG.md` name every fixed item and no live one; `complexity.py` `_cyclomatic` over the high-complexity function exceeds 15; the commit is tagged `v1.0.0` and its SHA is recorded in the guide (T-144).
- **Refs:** `docs/tasks/2026-11-13-smoke-targets-prompt.md` Stages 1 to 3; `tests/fixtures/graph/codeql_export/java-synthetic/expected-facts.json`; `appsec-review.toml` `[jobs.job_project_build.settings.profiles.*]`; `containers/catalog.toml`.

### T-137 — Create the JavaScript smoke target appsec-review-smoke-javascript

- **State:** done (2026-11-13, appsec-review-smoke-javascript v1.0.0 = 84e3c01a2b31)
- **Area:** testing
- **Blocked by:** T-134 · **Blocks:** T-144, T-145
- **Why:** T-134 needs one minimal JavaScript repository whose review has one correct answer at every stage. The matching synthetic CodeQL fixture source already carries the source, sink, sanitizer, guard and dispatch cases; it lacks a build manifest, planted dependencies, fixed items, false positives, a high-complexity function and a history.
- **Scope:** Public repository `wsollers/appsec-review-smoke-javascript` built from the fixture source (`tests/fixtures/graph/codeql_export/javascript-synthetic/source/`) with the fixture cases unaltered, build profile `node` (`audit-buildenv-typescript:local`); manifest and build: `package.json`, `package-lock.json`, `tsconfig.json`; `tsc` from a vendored `node_modules/typescript`, or `node --check` if vendoring is too large (record which); one TypeScript file so the Node-dependent extractor path runs. Planted inventory per the brief: at least five code true positives, three dependency true positives led by `lodash` 4.17.15 (GHSA-p6mc-m468-83gw / CVE-2020-8203 (CWE-1321, fixed 4.17.19)), declared in `package.json` and the lockfile, never required; two fixed code items and one fixed dependency in history; at least four Semgrep-flagged false positives each naming the refuting fact family; one function with cyclomatic complexity above 15 in the highest-churn file; `PLANTED.md`, `SECURITY.md`, `CHANGELOG.md`, MIT `LICENSE`, a README that says it is a deliberately vulnerable smoke target. History from a committed idempotent `tools/make-history.sh`: at least thirty backdated commits by synthetic `example.com` authors, fix commits naming the CWE, a rename, a revert and re-apply, no merges, no message naming a live true positive. Under four hundred source lines, one build unit, no network at build time.
- **Done when:** the repository exists on GitHub with the scripted dates visible, tagged `v1.0.0`, and passes the Stage 3 of the brief: the offline build (`docker run --rm --network none --user 10001:10001`, repository mounted read-only, scratch dir writable) finishes in under 60 s in the profile image; Syft lists the three true-positive packages at their planted versions and the fixed-in-history package at its fixed version; every planted false positive is reported by a mounted `rules/semgrep/` or `rules/sei-cert/` rule; `git log --follow` shows the renamed file's history, `git log --grep CWE-` lists every fix commit with its body, `SECURITY.md`/`CHANGELOG.md` name every fixed item and no live one; `complexity.py` `_cyclomatic` over the high-complexity function exceeds 15; the commit is tagged `v1.0.0` and its SHA is recorded in the guide (T-144).
- **Refs:** `docs/tasks/2026-11-13-smoke-targets-prompt.md` Stages 1 to 3; `tests/fixtures/graph/codeql_export/javascript-synthetic/expected-facts.json`; `appsec-review.toml` `[jobs.job_project_build.settings.profiles.*]`; `containers/catalog.toml`.

### T-138 — Create the Python smoke target appsec-review-smoke-python

- **State:** done (2026-11-13, appsec-review-smoke-python v1.0.0 = 0821c008da6e; complexity pass does not score Python, recorded as a gap)
- **Area:** testing
- **Blocked by:** T-134 · **Blocks:** T-144, T-145
- **Why:** T-134 needs one minimal Python repository whose review has one correct answer at every stage. The matching synthetic CodeQL fixture source already carries the source, sink, sanitizer, guard and dispatch cases; it lacks a build manifest, planted dependencies, fixed items, false positives, a high-complexity function and a history.
- **Scope:** Public repository `wsollers/appsec-review-smoke-python` built from the fixture source (`tests/fixtures/graph/codeql_export/python-synthetic/source/`) with the fixture cases unaltered, build profile `python` (`audit-buildenv-python:local`); manifest and build: `pyproject.toml`, `requirements.txt` with pins; `python -m compileall`. Planted inventory per the brief: at least five code true positives, three dependency true positives led by `urllib3` 1.24 (GHSA-gwvm-45gx-3cf8 / CVE-2018-25091 (CWE-200, fixed 1.24.2)), pinned in `requirements.txt`, never imported; two fixed code items and one fixed dependency in history; at least four Semgrep-flagged false positives each naming the refuting fact family; one function with cyclomatic complexity above 15 in the highest-churn file; `PLANTED.md`, `SECURITY.md`, `CHANGELOG.md`, MIT `LICENSE`, a README that says it is a deliberately vulnerable smoke target. History from a committed idempotent `tools/make-history.sh`: at least thirty backdated commits by synthetic `example.com` authors, fix commits naming the CWE, a rename, a revert and re-apply, no merges, no message naming a live true positive. Under four hundred source lines, one build unit, no network at build time.
- **Done when:** the repository exists on GitHub with the scripted dates visible, tagged `v1.0.0`, and passes the Stage 3 of the brief: the offline build (`docker run --rm --network none --user 10001:10001`, repository mounted read-only, scratch dir writable) finishes in under 60 s in the profile image; Syft lists the three true-positive packages at their planted versions and the fixed-in-history package at its fixed version; every planted false positive is reported by a mounted `rules/semgrep/` or `rules/sei-cert/` rule; `git log --follow` shows the renamed file's history, `git log --grep CWE-` lists every fix commit with its body, `SECURITY.md`/`CHANGELOG.md` name every fixed item and no live one; `complexity.py` `_cyclomatic` over the high-complexity function exceeds 15; the commit is tagged `v1.0.0` and its SHA is recorded in the guide (T-144).
- **Refs:** `docs/tasks/2026-11-13-smoke-targets-prompt.md` Stages 1 to 3; `tests/fixtures/graph/codeql_export/python-synthetic/expected-facts.json`; `appsec-review.toml` `[jobs.job_project_build.settings.profiles.*]`; `containers/catalog.toml`.

### T-139 — Create the Ruby smoke target appsec-review-smoke-ruby

- **State:** done (2026-11-13, appsec-review-smoke-ruby v1.0.0 = c82179dbe7a7; no build proof, no Ruby image, recorded as a gap)
- **Area:** testing
- **Blocked by:** T-134 · **Blocks:** T-144, T-145
- **Why:** T-134 needs one minimal Ruby repository whose review has one correct answer at every stage. The matching synthetic CodeQL fixture source already carries the source, sink, sanitizer, guard and dispatch cases; it lacks a build manifest, planted dependencies, fixed items, false positives, a high-complexity function and a history. `appsec-review.toml` has no Ruby profile under `[jobs.job_project_build.settings.profiles.*]` and no catalog build image carries a Ruby interpreter (`containers/catalog.toml`, `containers/buildenv/*/Dockerfile`). The brief forbids editing the configuration or an image, so the offline-build proof for this target has no pinned image to run in: record the gap in the guide, run `ruby -c` in whatever Ruby-capable image the host already has only as a syntax check that proves nothing about the pipeline, and keep the Syft, Semgrep, history and complexity checks, which do not need Ruby.
- **Scope:** Public repository `wsollers/appsec-review-smoke-ruby` built from the fixture source (`tests/fixtures/graph/codeql_export/ruby-synthetic/source/`) with the fixture cases unaltered, no build profile (see Why); manifest and build: `Gemfile`, `Gemfile.lock`; `ruby -c` over the sources. Planted inventory per the brief: at least five code true positives, three dependency true positives led by `rack` 2.0.0 (GHSA-5r2p-j47h-mhpg / CVE-2018-16471 (CWE-79, fixed 2.0.6)), locked in `Gemfile.lock`, never required; two fixed code items and one fixed dependency in history; at least four Semgrep-flagged false positives each naming the refuting fact family; one function with cyclomatic complexity above 15 in the highest-churn file; `PLANTED.md`, `SECURITY.md`, `CHANGELOG.md`, MIT `LICENSE`, a README that says it is a deliberately vulnerable smoke target. History from a committed idempotent `tools/make-history.sh`: at least thirty backdated commits by synthetic `example.com` authors, fix commits naming the CWE, a rename, a revert and re-apply, no merges, no message naming a live true positive. Under four hundred source lines, one build unit, no network at build time.
- **Done when:** the repository exists on GitHub with the scripted dates visible, tagged `v1.0.0`, and passes the Stage 3 of the brief: the offline build (`docker run --rm --network none --user 10001:10001`, repository mounted read-only, scratch dir writable) finishes in under 60 s in the profile image; Syft lists the three true-positive packages at their planted versions and the fixed-in-history package at its fixed version; every planted false positive is reported by a mounted `rules/semgrep/` or `rules/sei-cert/` rule; `git log --follow` shows the renamed file's history, `git log --grep CWE-` lists every fix commit with its body, `SECURITY.md`/`CHANGELOG.md` name every fixed item and no live one; `complexity.py` `_cyclomatic` over the high-complexity function exceeds 15; the commit is tagged `v1.0.0` and its SHA is recorded in the guide (T-144). For this target the under-60 s profile-image build check is replaced by the recorded gap (no Ruby profile or image) and a syntax check.
- **Refs:** `docs/tasks/2026-11-13-smoke-targets-prompt.md` Stages 1 to 3; `tests/fixtures/graph/codeql_export/ruby-synthetic/expected-facts.json`; `appsec-review.toml` `[jobs.job_project_build.settings.profiles.*]`; `containers/catalog.toml`.

### T-140 — Create the Go smoke target appsec-review-smoke-go

- **State:** done (2026-11-13, appsec-review-smoke-go v1.0.0 = 5f83d5062052)
- **Area:** testing
- **Blocked by:** T-134 · **Blocks:** T-144, T-145
- **Why:** T-134 needs one minimal Go repository whose review has one correct answer at every stage. The matching synthetic CodeQL fixture source already carries the source, sink, sanitizer, guard and dispatch cases; it lacks a build manifest, planted dependencies, fixed items, false positives, a high-complexity function and a history.
- **Scope:** Public repository `wsollers/appsec-review-smoke-go` built from the fixture source (`tests/fixtures/graph/codeql_export/go-synthetic/source/`) with the fixture cases unaltered, build profile `go` (`audit-buildenv-go:local`); manifest and build: `go.mod`, `go.sum`; `go build ./...` with `GOFLAGS=-mod=vendor`. Planted inventory per the brief: at least five code true positives, three dependency true positives led by `golang.org/x/text` v0.3.0 (GO-2020-0015 / CVE-2020-14040 (CWE-835, fixed v0.3.3)), listed in `go.mod` and `go.sum`, `vendor/modules.txt` present, never imported; two fixed code items and one fixed dependency in history; at least four Semgrep-flagged false positives each naming the refuting fact family; one function with cyclomatic complexity above 15 in the highest-churn file; `PLANTED.md`, `SECURITY.md`, `CHANGELOG.md`, MIT `LICENSE`, a README that says it is a deliberately vulnerable smoke target. History from a committed idempotent `tools/make-history.sh`: at least thirty backdated commits by synthetic `example.com` authors, fix commits naming the CWE, a rename, a revert and re-apply, no merges, no message naming a live true positive. Under four hundred source lines, one build unit, no network at build time.
- **Done when:** the repository exists on GitHub with the scripted dates visible, tagged `v1.0.0`, and passes the Stage 3 of the brief: the offline build (`docker run --rm --network none --user 10001:10001`, repository mounted read-only, scratch dir writable) finishes in under 60 s in the profile image; Syft lists the three true-positive packages at their planted versions and the fixed-in-history package at its fixed version; every planted false positive is reported by a mounted `rules/semgrep/` or `rules/sei-cert/` rule; `git log --follow` shows the renamed file's history, `git log --grep CWE-` lists every fix commit with its body, `SECURITY.md`/`CHANGELOG.md` name every fixed item and no live one; `complexity.py` `_cyclomatic` over the high-complexity function exceeds 15; the commit is tagged `v1.0.0` and its SHA is recorded in the guide (T-144).
- **Refs:** `docs/tasks/2026-11-13-smoke-targets-prompt.md` Stages 1 to 3; `tests/fixtures/graph/codeql_export/go-synthetic/expected-facts.json`; `appsec-review.toml` `[jobs.job_project_build.settings.profiles.*]`; `containers/catalog.toml`.

### T-141 — Create the C# smoke target appsec-review-smoke-csharp

- **State:** done (2026-11-13, appsec-review-smoke-csharp v1.0.0 = 887af65120b0)
- **Area:** testing
- **Blocked by:** T-134 · **Blocks:** T-144, T-145
- **Why:** T-134 needs one minimal C# repository whose review has one correct answer at every stage. The matching synthetic CodeQL fixture source already carries the source, sink, sanitizer, guard and dispatch cases; it lacks a build manifest, planted dependencies, fixed items, false positives, a high-complexity function and a history.
- **Scope:** Public repository `wsollers/appsec-review-smoke-csharp` built from the fixture source (`tests/fixtures/graph/codeql_export/csharp-synthetic/source/`) with the fixture cases unaltered, build profile `dotnet` (`audit-buildenv-dotnet:local`); manifest and build: `Smoke.csproj` (`net8.0`, Web SDK); `dotnet restore` then `dotnet build --no-restore`, keeping the fixture's no-PackageReference restore working. Planted inventory per the brief: at least five code true positives, three dependency true positives led by `Newtonsoft.Json` 12.0.1 (GHSA-5crp-9r3c-p9vr / CVE-2024-21907 (CWE-755, fixed 13.0.1)), declared in `packages.lock.json` with `RestorePackagesWithLockFile`; if restore then needs the package, the `.nupkg` is vendored in a local feed under `nuget/` named by `nuget.config`; two fixed code items and one fixed dependency in history; at least four Semgrep-flagged false positives each naming the refuting fact family; one function with cyclomatic complexity above 15 in the highest-churn file; `PLANTED.md`, `SECURITY.md`, `CHANGELOG.md`, MIT `LICENSE`, a README that says it is a deliberately vulnerable smoke target. History from a committed idempotent `tools/make-history.sh`: at least thirty backdated commits by synthetic `example.com` authors, fix commits naming the CWE, a rename, a revert and re-apply, no merges, no message naming a live true positive. Under four hundred source lines, one build unit, no network at build time.
- **Done when:** the repository exists on GitHub with the scripted dates visible, tagged `v1.0.0`, and passes the Stage 3 of the brief: the offline build (`docker run --rm --network none --user 10001:10001`, repository mounted read-only, scratch dir writable) finishes in under 60 s in the profile image; Syft lists the three true-positive packages at their planted versions and the fixed-in-history package at its fixed version; every planted false positive is reported by a mounted `rules/semgrep/` or `rules/sei-cert/` rule; `git log --follow` shows the renamed file's history, `git log --grep CWE-` lists every fix commit with its body, `SECURITY.md`/`CHANGELOG.md` name every fixed item and no live one; `complexity.py` `_cyclomatic` over the high-complexity function exceeds 15; the commit is tagged `v1.0.0` and its SHA is recorded in the guide (T-144).
- **Refs:** `docs/tasks/2026-11-13-smoke-targets-prompt.md` Stages 1 to 3; `tests/fixtures/graph/codeql_export/csharp-synthetic/expected-facts.json`; `appsec-review.toml` `[jobs.job_project_build.settings.profiles.*]`; `containers/catalog.toml`.

### T-142 — Create the Rust smoke target appsec-review-smoke-rust

- **State:** done (2026-11-13, appsec-review-smoke-rust v1.0.0 = 6a11cc967702; no Semgrep rules for Rust, false positives recorded as unflagged)
- **Area:** testing
- **Blocked by:** T-134 · **Blocks:** T-144, T-145
- **Why:** T-134 needs one minimal Rust repository whose review has one correct answer at every stage. The matching synthetic CodeQL fixture source already carries the source, sink, sanitizer, guard and dispatch cases; it lacks a build manifest, planted dependencies, fixed items, false positives, a high-complexity function and a history. The guide's `expected_gaps` carries the two Rust `known_gaps` (T-124, T-125).
- **Scope:** Public repository `wsollers/appsec-review-smoke-rust` built from the fixture source (`tests/fixtures/graph/codeql_export/rust-synthetic/source/`) with the fixture cases unaltered, build profile `rust` (`audit-buildenv-rust-wasm:local`); manifest and build: `Cargo.toml`, `Cargo.lock`, `.cargo/config.toml` with a vendored source replacement as the Rust fixture does; `cargo build --offline`. Planted inventory per the brief: at least five code true positives, three dependency true positives led by `time` 0.1.43 (RUSTSEC-2020-0071 / CVE-2020-26235 (CWE-362, fixed 0.2.23)), vendored under `vendor/`, listed in `Cargo.lock`, never used; two fixed code items and one fixed dependency in history; at least four Semgrep-flagged false positives each naming the refuting fact family; one function with cyclomatic complexity above 15 in the highest-churn file; `PLANTED.md`, `SECURITY.md`, `CHANGELOG.md`, MIT `LICENSE`, a README that says it is a deliberately vulnerable smoke target. History from a committed idempotent `tools/make-history.sh`: at least thirty backdated commits by synthetic `example.com` authors, fix commits naming the CWE, a rename, a revert and re-apply, no merges, no message naming a live true positive. Under four hundred source lines, one build unit, no network at build time.
- **Done when:** the repository exists on GitHub with the scripted dates visible, tagged `v1.0.0`, and passes the Stage 3 of the brief: the offline build (`docker run --rm --network none --user 10001:10001`, repository mounted read-only, scratch dir writable) finishes in under 60 s in the profile image; Syft lists the three true-positive packages at their planted versions and the fixed-in-history package at its fixed version; every planted false positive is reported by a mounted `rules/semgrep/` or `rules/sei-cert/` rule; `git log --follow` shows the renamed file's history, `git log --grep CWE-` lists every fix commit with its body, `SECURITY.md`/`CHANGELOG.md` name every fixed item and no live one; `complexity.py` `_cyclomatic` over the high-complexity function exceeds 15; the commit is tagged `v1.0.0` and its SHA is recorded in the guide (T-144).
- **Refs:** `docs/tasks/2026-11-13-smoke-targets-prompt.md` Stages 1 to 3; `tests/fixtures/graph/codeql_export/rust-synthetic/expected-facts.json`; `appsec-review.toml` `[jobs.job_project_build.settings.profiles.*]`; `containers/catalog.toml`.

### T-143 — Create the PHP smoke target appsec-review-smoke-php

- **State:** done (2026-11-13, appsec-review-smoke-php v1.0.0 = ef0c942de7d2; guzzle substituted for monolog)
- **Area:** testing
- **Blocked by:** T-134 · **Blocks:** T-144, T-145
- **Why:** T-134 needs one minimal PHP repository whose review has one correct answer at every stage. The matching synthetic CodeQL fixture source already carries the source, sink, sanitizer, guard and dispatch cases; it lacks a build manifest, planted dependencies, fixed items, false positives, a high-complexity function and a history. Substituted on 2026-11-13 for the brief's `monolog/monolog` 1.23.0, which has no record in OSV (`POST /v1/query` for Packagist returns no vulns), so no matcher could be expected to find it.
- **Scope:** Public repository `wsollers/appsec-review-smoke-php` built from the fixture source (`tests/fixtures/graph/codeql_export/php-synthetic/source/`; written new) with the fixture cases unaltered, build profile `php` (`audit-buildenv-php:local`); manifest and build: `composer.json`, `composer.lock`; `php -l` over the sources; no CodeQL fixture exists for PHP, so the source is written new to the synthetic fixtures' pattern and its facts answer key is authored by hand. Planted inventory per the brief: at least five code true positives, three dependency true positives led by `guzzlehttp/guzzle` 7.4.0 (GHSA-cwmx-hcrq-mhc3 / CVE-2022-29248 (CWE-200, fixed 7.4.3)), locked in `composer.lock`, never required; two fixed code items and one fixed dependency in history; at least four Semgrep-flagged false positives each naming the refuting fact family; one function with cyclomatic complexity above 15 in the highest-churn file; `PLANTED.md`, `SECURITY.md`, `CHANGELOG.md`, MIT `LICENSE`, a README that says it is a deliberately vulnerable smoke target. History from a committed idempotent `tools/make-history.sh`: at least thirty backdated commits by synthetic `example.com` authors, fix commits naming the CWE, a rename, a revert and re-apply, no merges, no message naming a live true positive. Under four hundred source lines, one build unit, no network at build time.
- **Done when:** the repository exists on GitHub with the scripted dates visible, tagged `v1.0.0`, and passes the Stage 3 of the brief: the offline build (`docker run --rm --network none --user 10001:10001`, repository mounted read-only, scratch dir writable) finishes in under 60 s in the profile image; Syft lists the three true-positive packages at their planted versions and the fixed-in-history package at its fixed version; every planted false positive is reported by a mounted `rules/semgrep/` or `rules/sei-cert/` rule; `git log --follow` shows the renamed file's history, `git log --grep CWE-` lists every fix commit with its body, `SECURITY.md`/`CHANGELOG.md` name every fixed item and no live one; `complexity.py` `_cyclomatic` over the high-complexity function exceeds 15; the commit is tagged `v1.0.0` and its SHA is recorded in the guide (T-144).
- **Refs:** `docs/tasks/2026-11-13-smoke-targets-prompt.md` Stages 1 to 3; the other languages' `tests/fixtures/graph/codeql_export/*-synthetic/` as the pattern; `appsec-review.toml` `[jobs.job_project_build.settings.profiles.*]`; `containers/catalog.toml`.

### T-144 — Create the smoke answer-key repository appsec-review-smoke-guide

- **State:** done (2026-11-13, https://github.com/wsollers/appsec-review-smoke-guide, commit dc69349)
- **Area:** testing
- **Blocked by:** T-135, T-136, T-137, T-138, T-139, T-140, T-141, T-142, T-143 · **Blocks:** T-145
- **Why:** the smoke targets exist for attribution, which needs a key that a review never sees: the planted inventory with spans and dispositions, the fixture's expected graph facts, the expected history signals and the expected gaps per language. `PLANTED.md` in each target describes the target; only the guide is the key, as `appsec-multi-vuln-guide` is for the acceptance target.
- **Scope:** public repository `wsollers/appsec-review-smoke-guide` with one directory per language holding `answer-key.json` (`schema: appsec-review/smoke-answer-key/1`: repository, verified commit and `v1.0.0` tag, build profile and command with the measured elapsed time, the one expected build unit, and a `planted` list with `class` in {`true_positive_code`, `true_positive_dependency`, `fixed_code`, `fixed_dependency`, `false_positive`}, `id`, CWE, file and span at the head or the introducing and fixing SHAs, package/version/ecosystem/OSV/CVE/fixed version for dependencies, the flagging Semgrep rule id and refuting fact family and location for false positives, and the expected disposition `reported`/`reported-as-fixed`/`squelched`), the fixture `expected-facts.json` copied verbatim (line numbers adjusted and the adjustment stated if Stage 1 moved any), the expected language and tool matrix rows, the expected history signals (fix commit SHAs, the rename, the revert, the churn concentration, the Syft and Semgrep results observed) and `expected_gaps` (`range_fact not_applicable` where the language has no range analysis, the two Rust `known_gaps` from T-124/T-125, the Ruby build-image gap from T-139, the zlib detection path from T-135, the PHP advisory substitution from T-143). A root `README.md` says the guide is evaluation-only and is never cloned under `targets/`.
- **Done when:** the repository exists on GitHub, every one of the nine language directories validates against the schema declared in its own `README.md`, every fix-commit SHA in it matches `git log --grep CWE-` of the tagged target, and the guide is cloned only to a sibling of the checkout (for example `~/projects/appsec-review-smoke-guide`), never under `targets/`.
- **Refs:** `docs/tasks/2026-11-13-smoke-targets-prompt.md` Stage 4; `docs/operations/test-targets.md` (the multi-vuln guide's never-under-`targets/` rule); `docs/reviews/native-evaluator-guide.lock.json`; `tests/fixtures/graph/codeql_export/*/expected-facts.json`.

### T-145 — Clone the smoke targets and document them in test-targets.md

- **State:** done (2026-11-13, docs/operations/test-targets.md; clones under targets/ in the WSL checkout)
- **Area:** testing
- **Blocked by:** T-144
- **Why:** `docs/operations/test-targets.md` is where a host learns which targets exist, where they come from and where they go; without rows and clone lines the smoke tier is undiscoverable, and without the guide warning a session could clone the key where a review sees it.
- **Scope:** clone each smoke repository to `targets/appsec-review-smoke-<language>` at `v1.0.0` (ignored by `targets/.gitignore`; add a pattern only if one is needed) and the guide to a sibling of the checkout. Add to `docs/operations/test-targets.md` one table row per smoke target (purpose, build profile, planted advisory, the one build unit), the clone lines for Linux and Windows in the existing style, the guide's clone line with the same never-under-`targets/` warning the multi-vuln guide carries, and a paragraph stating what the smoke tier proves (attribution of a failure to a pipeline stage; whether code intelligence squelches the planted false positives) and does not (recall, scale). Run the docs link check if `docs/tasks/2026-11-13-docs-program-prompt.md` Stage 2 has produced one, otherwise check links by hand.
- **Done when:** `targets/` holds the nine clones at their tags; `git status` in this repository shows only `docs/TODO.md` and `docs/operations/test-targets.md` changed (plus `targets/.gitignore` if a pattern was needed); every link in the edited page resolves; the change is committed on `main` and handed to the WSL checkout, not pushed.
- **Refs:** `docs/tasks/2026-11-13-smoke-targets-prompt.md` Stage 5; `docs/operations/test-targets.md`; `targets/.gitignore`; `tests/test_blind_target_isolation.py`.

### T-146 — Make review behavior-oriented and developer-actionable

- **State:** done (2026-11-13, docs/tasks/2026-11-13-behavior-oriented-review.md)
- **Area:** review
- **Why:** Tags and completed jobs do not establish useful findings. Prefix-biased OWASP
  evidence, raw tag-count ranking and disconnected behavioral context can consume the review
  budget without investigating complete, relevant security operations.
- **Scope:** Subject-complete bounded OWASP evidence; observed graph-backed capabilities;
  operation/boundary-oriented packages with explicit fallback; optional admitted generated-model
  context; deduplicated opportunity ranking; truthful actionability metrics; a documented bounded
  investigation/verification process. Preserve evidence authority and independent adjudication.
- **Done when:** The documented implementation slices and their valuable code-level unit
  regressions pass independently, shuffled and within ten seconds per test. Integration and
  acceptance scenarios are authored but not executed without separate permission. Completion
  of implementation is distinguished from the later user-owned real-run efficacy comparison.
- **Refs:** `docs/tasks/2026-11-13-behavior-oriented-review.md`,
  `src/appsec_review/owasp_workbench/`, `src/appsec_review/review/`,
  `src/appsec_review/jobs/job_security_tagging/`, T-001, T-073, T-076, T-086, T-107.

### T-147 — Declare exact task and dataset publication bindings for documentation

- **State:** open
- **Area:** pipeline
- **Why:** the Stage 2 inventory can project the typed job and dataset contracts, but most units
  do not declare whether they launch an external tool or which model worker they select;
  inspecting a task name or a job-level model setting is not proof of a launch or selection.
  An existing artifact-security declaration also claims an aggregate publication with the
  scanner-result step and schema rather than the step and schema its publisher emits.
- **Scope:** add authoritative, independently testable task bindings at the execution definition
  that owns them, including deterministic/internal tasks, conditional tool selection, model
  profiles, roles, persona/stack routing, task prompts and allowed versus selected runtime skills.
  Then project those declarations into `scripts/documentation.py` instead of maintaining a
  parallel documentation mapping. Until then, the user-approved inventory names each missing
  binding as this gap and links the handler; a missing binding never means no tool or model runs.
  Do not modify frozen configuration, guidance registry or `DATASETS` as part of the docs program.
  Observed source mismatch (resolved in Wave 2 `eb8a70717`): `job_artifact_security_analysis/datasets.py`
  previously declared `artifact_security_results` at `analyze` with
  `appsec-review/artifact-security-observation/1` over both shard results and `accepted-analysis.json`;
  `artifact_security_results` is now narrowed to shard observation JSON and
  `artifact_security_acceptance` owns `accepted-analysis.json` at `acceptance` with
  `appsec-review/artifact-security-analysis/1` and `observe_output` enforcement in
  `load_accepted_artifact_security_analysis`. Unit-level tool/model task-binding declarations remain open.
- **Done when:** every registered unit's binding is covered by a focused test of the real
  dispatch definition, and generated task rows distinguish exact, conditional and no-launch
  bindings with no unknown binding silently converted to an empty success; a focused publisher
  regression also verifies the artifact-security aggregate's actual schema, step and owning
  declaration without running the full job or a scanner.
- **Refs:** T-128, `scripts/documentation.py`, `src/appsec_review/runtime/units.py`,
  `src/appsec_review/guidance/workers.py`, `docs/generated/inventory.json`,
  `src/appsec_review/jobs/job_artifact_security_analysis/datasets.py`,
  `src/appsec_review/jobs/job_artifact_security_analysis/job.py` (`publish`).

### T-148 — Resolve historical archive citations without restoring the archive

- **State:** open
- **Area:** testing
- **Why:** the dated container-assets review links to ignored `old/` files that are absent in
  this checkout; its cited pre-simplification tag is also unavailable locally and on `origin`.
  Those historical citations cannot be verified as portable relative links.
- **Scope:** recover immutable citation destinations and provenance from an owner-supplied
  historical source, without restoring, executing or importing archive instructions. Preserve
  the dated review's decisions; do not invent URLs or silently exempt new broken links.
  The docs link checks report this narrowly scoped archive coverage gap separately from
  current and otherwise resolvable historical links.
- **Done when:** each historical archive citation has a verified durable destination and the
  archive-citation documentation check runs without a missing-source skip.
- **Refs:** T-128, `docs/reviews/archived-container-assets.md`,
  `docs/reviews/archived-container-assets.json`, `docs/reviews/container-migration.md`,
  `tests/docs/test_docs_links.py`, `AGENTS.md` (Rebuild boundary).

### T-149 — Route scoped dependency decision packets into review and account for their use

- **State:** blocked
- **Area:** review
- **Blocked by:** T-099, T-105
- **Why:** inventory-only advisory facts are retrievable but not independently admitted as
  review leads; global dependency context competes under a shared cap and loses instance,
  matching uncertainty and build relevance before review.
- **Scope:** implement design slice DEP-A: instance/build/component-scoped decision packets,
  accountable matcher nominations and bounded package views using existing review/index routes.
  Preserve identity, version, match, delivery, patch and reachability as separate dimensions.
  Record availability, supply, read, citation and disposition without inventing model attention;
  project coverage through the existing final gate/report. Reuse T-146 operation anchors where
  available and T-129 mapping coordination without a taxonomy implementation blocker. Refine
  existing T-010 through T-013 and T-098 through T-106 work from the source-backed review rather
  than duplicating finders, matchers or feed activation. This design does not enable scanning.
- **Done when:** each nomination yields a relevant bounded packet or a named held/duplicate/
  unavailable outcome; distinct copies and uncertainty survive projection; package/version facts
  cannot prove local applicability. Deterministic fixtures show no silent loss and exact
  gate-bound coverage. Independently labelled paired evaluations of inventory recall, identity/
  advisory precision, reviewer use, known misses and cost remain separately authorized.
- **Refs:** [review](reviews/2026-11-13-dependency-intelligence-review.md),
  [design](architecture/dependency-intelligence-enhancement.md),
  `src/appsec_review/review/lead_families.py`, `src/appsec_review/review/advisories.py`,
  `src/appsec_review/indexing/products.py`, T-129, T-146.

### T-150 — Publish complete protected review decision products

- **State:** done (2026-11-13, 08d50a742)
- **Area:** review
- **Blocks:** T-152, T-153, T-154
- **Why:** no-claim reasons, pre-claim caps/rejections and qualified counterevidence exist in
  separate artifacts but do not form a complete queryable decision trail or developer brief.
- **Scope:** implement TRI-A: immutable source-bound stage records, original proposal membership,
  separate blindness/model/evidence verification coverage and decision-basis attachments.
  Declare closed datasets/validators/readers, then a fixed-template protected audit adapter and
  existing dossier/gate projection. Preserve current claim states, scoring, role counts and
  judge/PoC policy; deny blind verifiers access to prior decision narratives or labels. T-077
  owns lead-adapter/display completion and T-076 owns broader actionability. Reference T-156
  coverage receipts when available, never reproduce their producer. T-129 is nonblocking mapping.
  The 2026-11-13 sync checkpoint contains only reviewed codec/schema/unit foundations:
  no runtime enablement, output/consumer registrations, audit reads or publication wiring.
  The full reviewed source boundary is `08d50a742aa52f0a2c574243c2d10fbb50d646fa`:
  immutable publication, fixed-template queries, dossier/gate wiring, explicit historical
  declaration compatibility and original-source read permissions. The final focused gate
  passed 1,245 units; integration, acceptance and live validation were not run.
- **Done when:** every collected lead, emitted proposal and expected cell has an exact terminal
  trace or named gap; unadmitted provenance and counterevidence remain inspectable. Projection-only
  fixtures preserve adjudication/score/ship/PoC decisions; scope, hash, redaction and capability
  negative cases pass. New records do not become target evidence or independent quality labels.
- **Refs:** [review](reviews/2026-11-13-triage-verifier-review.md),
  [design](architecture/triage-verifier-enhancement.md#tri-a-publish-complete-protected-decision-products),
  [implementation and verification](architecture/triage-verifier-enhancement.md#t-150-implementation-record),
  `src/appsec_review/jobs/job_inference_security_review/teams.py`,
  `src/appsec_review/jobs/job_inference_security_review/stages.py`,
  `src/appsec_review/reporting/dossiers.py`, T-076, T-077, T-129, T-146.

### T-151 — Bind hunt coverage obligations to accepted operation identities

- **State:** blocked
- **Area:** review
- **Blocked by:** T-146, T-086
- **Blocks:** T-155, T-156
- **Why:** T-146 supplies operations and routing questions but not a durable per-operation
  investigation denominator with source-bound uncertainty and complete question/omission accounting.
- **Scope:** implement HUNT-A as a bounded projection of the landed T-146 operation/fallback
  universe, not another operation map or generated-model consumer. Bind questions to accepted
  source/build/graph identities; separate catalogued/built/extracted/configuration facets and
  candidate versus established actor/resource/ownership/deployment facts. Extend package views,
  closed schemas and declared artifact readers. T-108 remains optional; T-129 mapping is nonblocking.
- **Done when:** every enumerated operation/fallback has an obligation or explicit applicability/
  omission reason; unknown/clipped scope remains visible and selected questions reach existing
  packages. Identity, bounds, stale/foreign-input, duplicate-site and fallback regressions preserve
  source authority. Independent exposed-surface efficacy acceptance is separately requested.
- **Refs:** [review](reviews/2026-11-13-threat-driven-hunting-review.md),
  [design](architecture/threat-driven-hunting-enhancement.md#p1-operation-bound-surface-obligations),
  `src/appsec_review/review/units.py`, `src/appsec_review/review/packages.py`,
  `src/appsec_review/jobs/job_inference_security_review/datasets.py`, T-070, T-073, T-076.

### T-152 — Bind decisive evidence to scoped propositions and polarity

- **State:** done (2026-11-14, docs/architecture/triage-verifier-enhancement.md#t-152-implementation-record)
- **Area:** evidence
- **Blocked by:** T-150
- **Blocks:** T-153
- **Why:** evidence-kind admissibility does not generally bind the exact claim proposition and
  polarity; guard checks in relation resolution and scoring can apply different semantic tests.
- **Scope:** implement TRI-B application-validated warrants for already commissioned structured
  presence/build and guard/range facts. Bind subject/sink/operand/build scope and both support/
  contradiction directions; retain requested versus effective stance and reuse one warrant in
  adjudication and scoring. Version policy/schema/cache identities. No new proof engine, widened
  model authority or historical-state reinterpretation; policy activation requires approval.
- **Done when:** actual validators reject wrong-subject/build/polarity claims, treat effective
  guards consistently, retain legitimate direct evidence and leave uncommissioned semantics
  qualified or unresolved. Numeric conclusions require exact tool facts, not citation membership.
  Independently labelled paired policy evaluation is designed and separately authorized.
- **Refs:** [review](reviews/2026-11-13-triage-verifier-review.md#g2-admissibility-is-stronger-than-citation-validity-but-not-a-full-semantic-warrant),
  [design](architecture/triage-verifier-enhancement.md#tri-b-bind-decisive-evidence-to-scoped-propositions-and-polarity),
  `docs/schemas/predicate-warrant.schema.json`, `src/appsec_review/review/warrants.py`,
  `src/appsec_review/review/evidence.py`, `src/appsec_review/review/adjudication.py`,
  `src/appsec_review/review/scoring/factors.py`.

### T-153 — Reconcile bounded evidence obligations with verified resolutions

- **State:** done (2026-11-15, docs/architecture/triage-verifier-enhancement.md#t-153-implementation-record)
- **Area:** review
- **Blocked by:** T-150, T-152
- **Blocks:** T-156
- **Why:** package follow-up retains evidence requests but seals them uniformly unsatisfied,
  preventing a verified later answer from being distinguished from unavailable evidence.
- **Scope:** implement TRI-C as the single canonical evidence-request identity, deduplication,
  warranted-resolution and terminal-ledger lifecycle. Preserve original submissions and exact
  scope/receipt references; reconcile only admitted evidence within current package rounds and
  budgets. T-156 supplies transport/delivery receipts and references these canonical outcomes:
  served/delivered never means resolved. No second request state machine, automatic producer/
  specialist commissioning or cross-package grants. T-156 is not a reverse prerequisite.
- **Done when:** a resolving answer closes only its matching scoped obligation with warrant/
  receipt references; unrelated same-predicate evidence does not. Conflicts, caps, timeouts,
  unavailable producers and scope denials retain exact reasons. Reuse/dedup preserve origins
  and bounds; legacy delivery-only receipts retain unknown semantic resolution.
- **Refs:** [review](reviews/2026-11-13-triage-verifier-review.md#g3-evidence-requests-are-retained-but-never-recognized-as-resolved),
  [design](architecture/triage-verifier-enhancement.md#tri-c-reconcile-bounded-evidence-obligations),
  `src/appsec_review/jobs/job_inference_security_review/teams.py`,
  `src/appsec_review/review/ledger.py`, `src/appsec_review/review/accounting.py`.

### T-154 — Audit labelled stage loss and dismissals by stratum

- **State:** blocked
- **Area:** testing
- **Blocked by:** T-150, T-071, T-077
- **Why:** existing resolved-lead rates and uniform dismissal samples do not establish
  all-collected/admitted retention, rare-stratum misses or trustworthy actor attribution.
- **Scope:** implement TRI-D on the existing metrics/audit exporter: complete population pins,
  explicitly named denominator views, seeded strata/inclusion probabilities and weighted labelled
  estimates. Reuse T-071 actor/citation attribution, T-077 lead records and T-067 corpus ownership.
  Exercise current family obligations through actual compact expansion, evidence resolution,
  independence and adjudication, while keeping proxy evaluation labelled. Preserve completed
  T-062/T-069 formulas. No automatic canary, panel change, fix recheck or live model comparison.
- **Done when:** independently keyed recorded cases distinguish admission loss, silence, reasoned
  dismissal, cap/invalid/timeout and unresolved outcomes; judge dissent never counts as verifier
  overturn. Sampling/weighting is reproducible with honest unlabelled coverage; reports pair
  retention/removal, false confirmation/unresolved, severity, stability, coverage and known cost.
  Canned responses prove contracts, not real-model improvement; holdout use is separately approved.
- **Refs:** [review](reviews/2026-11-13-triage-verifier-review.md),
  [design](architecture/triage-verifier-enhancement.md#tri-d-measure-labelled-stage-loss-and-audit-dismissals-by-stratum),
  `src/appsec_review/observability/findings/triage.py`,
  `src/appsec_review/observability/findings/labels.py`, `src/appsec_review/review/evaluation.py`.

### T-155 — Allocate bounded hunt work fairly across surface and evidence strata

- **State:** blocked
- **Area:** review
- **Blocked by:** T-151
- **Blocks:** T-156
- **Why:** global top-N ranking and package-partition costs can favor well-instrumented
  components; existing fair-share scheduling balances lanes, not opportunities within hunting.
- **Scope:** implement HUNT-B: immutable versioned selection plans over T-151 questions with typed
  component/surface/evidence strata, explicit fallback reserve and unmet-floor reasons.
  Preserve T-146 opportunity scoring, current panels, lane-A admission and outer lane fairness.
  Plan bounded package/question costs without silently enlarging actual job budgets. Allocation
  policy and quality/cost margins require approval, not defaults invented from this source review.
- **Done when:** identical inputs/settings produce identical plans; duplicate tags/templates do
  not multiply weight. Declared floors hold when capacity suffices, otherwise omissions are
  explicit; one unit's partitions cannot silently consume another's reserved first pass.
  Exact lead accounting and budget limits survive. Efficacy comparison uses landed T-146 as
  baseline and requires separate independent-label authorization.
- **Refs:** [review](reviews/2026-11-13-threat-driven-hunting-review.md),
  [design](architecture/threat-driven-hunting-enhancement.md#deterministic-fair-selection-under-fixed-budgets),
  `src/appsec_review/review/units.py`, `src/appsec_review/review/teams.py`,
  `src/appsec_review/jobs/job_inference_security_review/job.py`.

### T-156 — Bind hunt investigation and omission coverage to execution receipts

- **State:** blocked
- **Area:** review
- **Blocked by:** T-151, T-155, T-153
- **Why:** successful execution, supplied source and per-operation investigation are different
  observations; available receipts do not provide the complete scoped question/delivery join.
- **Scope:** implement HUNT-C protected investigation receipts and sanitized coverage projections:
  exact expected-question partitions, original-source delivery spans and transport/served outcomes.
  Reference T-153 canonical request IDs, warranted resolution and ledger closure; do not reproduce
  their lifecycle. T-150 audit reads these receipts. Complete T-073 adapter/report integration
  with separate discovery/selection/build/extraction/investigation axes. Delivery-only records may
  land before T-153 with resolution explicitly unknown; final integrated acceptance requires it.
- **Done when:** unanswered questions, unrelated same-file citations, clipped/redacted subjects
  and unserved material requests cannot earn complete investigation credit. Every expected
  question/request has an accountable outcome; spans resolve to pinned bytes; below-cutoff,
  partial/reused/failed and historical work retains truthful coverage. No source-only receipt
  implies compilation, no delivered receipt implies semantic resolution, and no new finding state
  or worker authority appears. Real hunt-yield/coverage/cost evaluation stays separately authorized.
- **Refs:** [review](reviews/2026-11-13-threat-driven-hunting-review.md),
  [design](architecture/threat-driven-hunting-enhancement.md#from-selection-to-actual-coverage),
  [shared resolution design](architecture/triage-verifier-enhancement.md#25-evidence-obligation-and-resolution),
  `src/appsec_review/review/cells.py`, `src/appsec_review/observability/findings/coverage_adapter.py`.

### T-157 — Declare language and applicability metadata for intelligence matrices

- **State:** open
- **Area:** pipeline
- **Why:** dataset declarations do not bind outputs to languages, most producer language
  selectors are not exposed by the typed inventory, and several tool input selectors use formats
  or predicates rather than source-language lists. A configured producer language or an accepted file suffix cannot
  establish per-dataset coverage or a run/package-scoped review capability.
- **Scope:** make those boundaries explicit in authoritative producer and tool-input contracts,
  then project them into the documentation matrices without inferring support from names or
  prose. Retain the distinction between declared input compatibility, configured producer
  candidates, actual publication, and issued review capabilities. User decision on 2026-11-13:
  intentional source-backed not-applicable cells are populated states, while missing or
  unsupported cells require a named TODO gap. Preserve protected payloads and the separate
  OWASP store; do not grant new access merely to fill a matrix cell. Existing source declarations
  are not changed by the documentation program.
- **Done when:** focused tests cover each declared applicability boundary against its owning
  selector or producer contract, every bucket/language pair is represented without guessed
  coverage, and remaining unknown cells name an explicit accepted limit or unresolved item.
- **Refs:** T-129, T-147, `docs/intelligence-buckets.json`,
  `scripts/docs_matrices.py`, `src/appsec_review/runtime/datasets.py`,
  `src/appsec_review/tool_inputs.py`, `src/appsec_review/review/capability.py`,
  `tests/docs/test_intelligence_buckets.py`.

### T-158 — Close the documented test-tier enforcement gaps

- **State:** open
- **Area:** testing
- **Why:** the Stage 5 source audit found that the forward test contract is broader than its
  executable guards: the unit tier checks selected process/socket/Dagster entrypoints, serial
  explicit selection can omit the environment guard, and command flags do not prove manual
  authorization or all four job-acceptance checks. Timing-test expectations also predate the
  configured unit budget.
- **Scope:** reconcile `tests/test_time_budgets.py` with the current unit/integration/live
  defaults; cover the serial environment-guard path; establish and test the intended boundary
  for real engines, tools and model clients without banning legitimate canned-fixture plumbing.
  Keep the limitations of loopback/Unix sockets, child processes and imported execution aliases
  explicit. Decide which procedural checks are host/user-owned and which gain machine-readable
  enforcement: manual-heavy authorization, repeated shuffled/parallel verification, the
  prohibition on hiding failures with `xfail`, and independent acceptance evidence. Do not treat
  a nonempty exception reason, `--allow-heavy`, a passing framework check or an accepted baseline
  as proof of the user's authorization or the independent source comparison. T-109 continues
  to own time ceilings; T-113 owns the remaining path migration. No guards change in the docs pass.
- **Done when:** focused positive/negative regressions establish each selected enforcement
  boundary; policy-only checks are explicitly assigned to an accountable owner rather than
  described as automatically enforced; the testing page's enforcement map matches the code.
- **Refs:** T-109, T-113, T-131, `docs/architecture/testing.md`,
  `tests/unit/conftest.py`, `tests/conftest.py`, `tests/time_budgets.py`,
  `tests/test_time_budgets.py`, `tests/test_000_unit_environment_guard.py`,
  `deploy/dagster/bin/ops_test_guard.py`, `deploy/dagster/bin/stepwise.py`.

### T-159 — Preserve SVF module partial reasons in canonical outcomes

- **State:** done (2026-11-17, superseded by T-168 and T-169; SVF retired from default runs due to bitcode OOM at scale)
- **Area:** graph
- **Why:** the Stage 6 source audit found SVF module coverage retaining partial reasons while
  the aggregate status/gaps are derived from a narrower string list. Root outcome projection
  reads declared unit control fields, not nested scope objects or SQLite coverage, so it cannot
  recover an omitted module reason. The detailed coverage is present; this is a mismatch with
  aggregate accounting, not loss of all SVF evidence or a demonstrated live failure.
- **Scope:** reproduce the module-partial/root-summary disagreement with a focused canned
  fixture, then carry each applicable module reason and scope into canonical producer outcomes
  without duplicating unrelated reasons or changing the closed status vocabulary. Preserve
  useful alias records, native provenance and detailed coverage. Do not broaden this into the
  separate conditional coverage/profile cache-identity concerns: frozen configuration and
  admitted repair currently block the suggested bounds-only stale-return scenario.
- **Done when:** independent fast unit cases cover a module-only partial reason, complete and
  unavailable modules, and aggregation/publication; root coverage and scoped canonical gaps
  agree with retained module rows without treating non-applicability as failure.
- **Refs:** T-132, `src/appsec_review/jobs/job_svf_alias_analysis/job.py`
  (module coverage, scope summary and aggregate return),
  `src/appsec_review/runtime/handoff.py` (`_producer_outcome`),
  `docs/architecture/code-intelligence.md`, `docs/architecture/runtime-interchange.md`,
  `docs/operations/job_svf_alias_analysis.md`.

### T-160 — Reconcile the advertised Python minimum with renderer syntax

- **State:** open
- **Area:** testing
- **Why:** `pyproject.toml` advertises Python >=3.11, while `reporting/html.py` reuses the outer
  quote inside an f-string, syntax introduced in Python 3.12. The quality baseline retains the
  corresponding `ruff:invalid-syntax` diagnostic. The documented deployment/quality environment
  uses 3.12, so its success does not establish compatibility with the advertised minimum.
- **Scope:** resolve the supported-minimum decision and the affected syntax without silently
  raising the package requirement through a documentation edit. Verify the HTML renderer and
  affected import path with the actual lowest supported interpreter; a newer interpreter's
  `ast.parse(feature_version=...)` is not sufficient proof for this lexical feature. Prune the
  exact obsolete quality-baseline diagnostic only after its cause is fixed.
- **Done when:** declared Python support, renderer syntax and setup documentation agree;
  focused unit/syntax checks pass on the actual minimum interpreter, and the baseline does
  not retain or broaden the resolved exception.
- **Refs:** T-130, `pyproject.toml`, `src/appsec_review/reporting/html.py`,
  `quality/baseline.json`, `docs/development/quality-gates.md`, `README.md`.
  Progress (2026-12-16, `feat/audit-remediation`): the 3.12-only nested-quote f-string in
  `reporting/html.py` was removed (`452de29d2`) and its stale `ruff:invalid-syntax` baseline entry
  pruned; execution on an actual Python 3.11 interpreter remains open.
  Progress (2026-12-31, `7de4f665f`): the nested quotes in `lean/determination/frame.py` were
  removed. `ruff check src scripts tests tools --target-version py311 --select F7` still reports
  3.12-only f-strings in four places: `src/appsec_review/config/loader.py:2625`,
  `src/appsec_review/inference/response_contract.py:1337`,
  `src/appsec_review/reporting/suite/model_lane.py:2091` and
  `tests/test_run_upkeep_windows.py:390`.
### T-161 — Revalidate unchanged descendants at dispatch instead of invalidating them at plan time

- **State:** done (2026-11-13, repair-reuse: REVALIDATE in `runtime/resume.py`, `equivalent_upstreams` in `runtime/equivalence.py`)
- **Area:** pipeline
- **Why:** `plan_repair` marks every descendant of an invalidated job `INVALIDATE` ("transitive downstream invalidation") at plan time, before anyone knows whether the upstream output changed. In the 2026-11-13 smoke review (`2026-11-13-0001`) five recoveries reused 15, 0, 3, 0 and 8 of 42 jobs and each fix-restart cycle cost about 45 minutes, mostly re-running jobs whose own code, configuration and inputs were byte-identical.
- **Scope:** a new plan decision `REVALIDATE` for a descendant whose own component identities, configuration, dataset contract and accepted handoff still verify when only the upstream handoffs are unknown; `forced_by_repair` does not force a fresh attempt for it, so the runtime decides at dispatch: `begin_or_reuse_attempt` reuses the accepted attempt exactly as `REUSE` does when every claimed identity matches and every pinned producer is equivalent to the one accepted now (same handoff, or equal evidence-body `content_sha256`; a re-run handoff is never byte-identical because it embeds the attempt id and timestamps), records `revalidation.json` and a `REVALIDATED` event, and runs the job otherwise. `INVALIDATE` stays for historical, successor and deferred-fingerprint forced plans. Every existing refusal (stop verification, shared-store `ComputationAdmission`, immutability) is unchanged; the action is added wherever the decision set is enumerated (`mcp/operator.py`, `deploy/dagster/bin/stepwise_rewind.py`) and documented in `docs/operations/recovery-repair.md`.
- **Done when:** unit tests show an upstream re-run with an identical handoff reuses the downstream attempt, a differing upstream handoff runs it, and a changed downstream identity runs it; the existing repair, resume, rewind and operator tests pass with the new action.
- **Refs:** `src/appsec_review/runtime/resume.py`, `src/appsec_review/runtime/repair.py`, `src/appsec_review/runtime/graph.py`, `src/appsec_review/runtime/runner.py`, `docs/operations/recovery-repair.md`, `tests/unit/runtime/test_repair_revalidate.py`.

### T-162 — Scope the dataset-contract repair refusal to the changed job

- **State:** done (2026-11-13, repair-reuse: `compatible_dataset_change` in `src/appsec_review/runtime/repair.py`)
- **Area:** pipeline
- **Why:** `plan_repair` appends "unsupported dataset compatibility change for <job>" when any job's `dataset_contract` SHA differs from its last claim, and the whole plan is inadmissible. On 2026-11-13 declaring additional producers for `job_owasp_control_assessment` refused the in-place repair of all 42 jobs although only that job changed and it was going to run anyway.
- **Scope:** a compatible change (the old contract's datasets and `job_contract.inputs` are each a subset of the new ones and every other field is identical) forces the changed job to run and leaves the plan admissible; the refusal stays when the plan would reuse an accepted attempt of the changed job or when the change removes a dataset or input, changes the contract schema or any other contract field. Its descendants follow T-161.
- **Done when:** unit tests cover an added dataset and an added input requirement (admissible, the job runs) and a removed dataset and a changed non-input field (refused).
- **Refs:** `src/appsec_review/runtime/repair.py` (`plan_repair`), `src/appsec_review/runtime/datasets.py` (`dataset_contract`), `src/appsec_review/runtime/contracts.py`, `docs/operations/recovery-repair.md`.

### T-163 — Measure a job's implementation identity from the modules it imports

- **State:** done (2026-11-13, repair-reuse: import-walk closure in `src/appsec_review/runtime/release.py`)
- **Area:** pipeline
- **Why:** `build_release` digests every job's `implementation` and `validation` identity over the job package closure plus all of `common` (every file under `src/appsec_review/**` outside job packages), so any change to shared code re-identifies all 42 jobs and a repair reuses nothing. The import graph is dense (`appsec_review.storage` is imported by over two hundred modules, the runtime by every job), so the gain is bounded, but modules no job imports (operator tooling, CLI, acceptance helpers) stop re-identifying jobs.
- **Scope:** extend the existing static import walk in `build_release` so a job's closure holds the job package files, the other job packages it imports, and only the `appsec_review.*` modules under `common` it transitively imports (module imports imply their parent packages); non-Python `common` files, validators and scripts stay in every closure as today. Any walked module whose `appsec_review` import cannot be resolved to a file in the release, or that imports dynamically (`importlib.import_module`, `__import__`), keeps the whole `common` set for that job. The manifest shape, `validate_release`, `implementation-release.json` measurement at launch (`deploy/dagster/bin/host.py`) and module signing are unchanged; `docs/architecture/deployment-image-and-source-mount.md` describes the closure.
- **Done when:** release tests show a change to a `common` module no job imports leaves the job identity unchanged while a change to an imported one changes it, and an unresolvable import falls back to the whole `common` set; `tests/test_release_manifest_location.py` and `tests/test_dagster_signing.py` still pass.
- **Refs:** `src/appsec_review/runtime/release.py` (`build_release`), `release-dependencies.json`, `tests/release_support.py`, `tests/test_repair_admission.py` (`test_each_declared_dependency_changes_build_identity`), `docs/architecture/deployment-image-and-source-mount.md`.

### T-164 — Require a producing job on every index shard identity

- **State:** open
- **Area:** pipeline
- **Why:** `runtime.inputs.observe_shard` attributes every embedded shard to `producer["job"]`; a shard whose producer lacks that key cannot be read by any downstream job. `job_debug_symbol_indexing` published its shard with `producer["job_id"]` and the smoke-cpp run `2026-11-14-0001` failed `owasp_control_assessment` `load_inputs` with "undeclared or unsupplied shard producer: None". The key was fixed at the producer (main commit after `1f40f7aa`, 2026-11-13); nothing refuses the next producer that makes the same mistake. An `IndexIdentity.__post_init__` check was tried and failed 48 tests whose fixtures build identities with an empty or ad hoc producer (`tests/test_retrieval_core.py`, `tests/unit/job_debug_symbol_indexing/support.py`, others).
- **Scope:** decide where the rule lives (`IndexIdentity.__post_init__` or `write_manifest` for `data/indices/` shards), migrate every fixture to a named producing job, then enforce, keeping an error that names the shard.
- **Done when:** an identity or manifest entry whose producer does not name a registered job is refused by a unit test, the migrated fixtures pass, and `tests/test_retrieval_core.py` is at or below its current failure baseline.
- **Refs:** `src/appsec_review/retrieval/index.py`, `src/appsec_review/runtime/inputs.py`, `src/appsec_review/jobs/job_debug_symbol_indexing/job.py`, `tests/unit/job_debug_symbol_indexing/test_contract.py`.

### T-165 — Review only first-party code: vendored, SDK and generated paths leave the review lanes

- **State:** in-progress
- **Area:** review
- **Blocks:** T-166
- **Why:** The review lanes reason over every accepted source file. On smoke-cpp run `2026-11-14-0003` the target's own code is under 400 lines, but `third_party/` (zlib, bzip2, lz4, cJSON; 31,187 lines in 185 files) produced 1,077 scanner leads, one 185-file hunt unit and 505 hunt packages, each carrying the unit-wide context (184 source identities, 59 context entries) in its 64 KiB body, so the hunt menu split to 1 to 3 leads per package and the dev job budget (6,000,000 output tokens) was exhausted after about 1,700 model turns with half the cells unreviewed. Developers cannot change vendored or SDK code; review effort spent there buys nothing they can act on. A `vendored` path class already exists for ranking only (`[jobs.job_source_history_analysis.settings.filters]`), and `[exclusions]` removes paths from analysis entirely, which is too blunt: the vendored code must still be inventoried as a dependency (`job_dependency_intelligence`) and remain queryable evidence.
- **Scope:** one typed path disposition per accepted source file (`first_party`, `vendored`, `sdk`, `generated`, `test`), derived from configured globs in the central TOML and from catalog facts (vendor directories, SDK roots, lockfile-declared packages), recorded in the target catalog and carried on the `source_file` identity. `collect_leads`, `build_units` and `_Assembler.hunts` keep only first-party files and the leads located in them; leads in other dispositions are recorded as `not_admitted` with the disposition as the reason, never as a gap. The scanners, indexes and dependency inventory still cover the whole target. The smoke targets' `third_party/` directories are the first case; do not change the smoke repositories.
- **Done when:** a unit test assembles packages over a fixture with a `third_party/` tree and shows no lead, unit or package located there, every such lead listed as `not_admitted` with disposition `vendored`, and the dependency inventory for the same fixture unchanged; a cpp smoke review under `dev` finishes `inference_security_review` without exhausting the job budget, with the lead and hunt package counts recorded in the walk record.
- **Refs:** `src/appsec_review/review/dispositions.py` (`SourceDispositions`, branch `first-party-scope`, 2026-11-14: the typed `[jobs.job_inference_security_review.settings.source_dispositions]` globs classify every accepted source file at `accept_manifest`; `lead_families.scope_leads` records non-first-party leads as `not_admitted`, `build_units` and `_Assembler.hunts` keep only first-party files, the package manifest records `counts.dispositions`; the catalog-fact derivation (vendor directories, SDK roots, lockfile-declared packages) and the smoke-run measurement remain), `src/appsec_review/review/lead_families.py` (`collect_leads`), `src/appsec_review/review/units.py` (`build_units`), `src/appsec_review/review/packages.py` (`_Assembler.hunts`, `admitted_leads`), `src/appsec_review/config/exclusions.py`, `appsec-review.toml` (`[jobs.job_source_history_analysis.settings.filters].vendored`), `docs/operations/inference-security-review.md` ("Review scope"), `docs/operations/test-targets.md` ("Smoke runs"), `tests/review/test_first_party_scope.py`, run `2026-11-14-0003` package manifest `data/jobs/job_inference_security_review/attempts/attempt_0001/steps/packages/`.

### T-166 — Verify whether first-party code uses vendored code named by a CVE or finding

- **State:** open
- **Area:** evidence
- **Blocked by:** T-165
- **Why:** Once vendored and SDK code leaves the review lanes (T-165), a CVE against a vendored package, or a scanner finding located in vendored code, is only actionable if first-party code actually reaches the affected code. Today `job_dependency_intelligence` matches discovered versions to advisories and the report lists them, but nothing checks whether the target calls the vulnerable function, includes the affected header or links the affected object, so a vendored CVE is reported with the same weight whether or not it is used.
- **Scope:** for each advisory or finding located in a non-first-party disposition, a bounded reachability check from first-party code: symbol references and call edges from the accepted code graph, CodeQL and symbol indexes (`code_graph`, `cpp_symbol_index`, `debug_symbol_indexing`), and build evidence that the affected translation unit or library is compiled or linked. The outcome is one of `used` (with the citing first-party source lines), `not_used` (with the indexes consulted) or `unknown` (a named gap when an index is missing), recorded on the dependency finding and carried into scoring and the report. No model worker decides this; it is index evidence.
- **Done when:** a unit test over a fixture with a vendored library whose advisory names a function shows `used` when first-party code calls it and `not_used` when it does not, each with its evidence; a missing code-graph shard yields `unknown` as a gap; the cpp smoke report shows the disposition for every planted vulnerable dependency, checked against the smoke answer key by the user.
- **Refs:** `src/appsec_review/jobs/job_dependency_intelligence/`, `src/appsec_review/retrieval/debug_symbols.py`, `src/appsec_review/jobs/job_cpp_symbol_index/`, `src/appsec_review/jobs/job_code_graph_index/`, `docs/operations/dependency-intelligence.md`, `docs/operations/test-targets.md`.

### T-167 — Stylistic observations are not security leads

- **State:** in-progress
- **Area:** review
- **Why:** On smoke-cpp run `2026-11-14-0003`, 933 of the 1,077 scanner observations were `info` severity, and 509 of them were cppcheck `style` checks (330 `unusedStructMember`, 74 `variableScope`, 46 `constVariablePointer`, 19 `constParameterPointer`, 10 `unreadVariable`), with one `portability` row; cppcheck `performance` and `portability` labels are not in the severity table and became `unknown`-severity leads, which lane A admits. Every such observation became a lead and a hunt-menu entry, so the menus and the model turns were spent on readability and maintainability findings that carry no security signal.
- **Scope:** a typed list of stylistic rule classes under `[jobs.job_inference_security_review.settings.lead_filters]` (`review/lead_filters.py`): each names a scanner (id or glob) and the native severities and/or rule-id globs of its non-security checks. At lead collection (`lead_families.scope_leads`) a first-party observation matching a class is recorded as `not_admitted` with reason `stylistic`, never as a gap; it stays in the observations index and counts toward scanner coverage, and the package manifest records the count under `counts.dispositions.leads.stylistic`. Shipped default: cppcheck `style`, `performance`, `portability`, `information`. Semgrep and OpenGrep rule `metadata.category` is not carried into the indexed observation by `job_evidence_collection`, so a Semgrep class can only name rule ids; the `appsec-review.review-signal.sink.*` rules are sink nominations the hunt lane uses as hints and are deliberately not classified as stylistic.
- **Done when:** a unit test over a fixture with cppcheck `style`, `warning` and `error` observations shows the `style` row recorded as `not_admitted`/`stylistic` with no lead, unit entry or hunt-menu entry, the `warning` and `error` rows still leads, and the configuration validated and frozen into the resolved settings (done on branch `first-party-scope`, `tests/review/test_first_party_scope.py`, `tests/test_inference_review_config.py`); a cpp smoke review under `dev` records the stylistic count in the package manifest and the hunt menus hold no cppcheck `style` rows.
- **Refs:** `src/appsec_review/review/lead_filters.py`, `src/appsec_review/review/lead_families.py` (`scope_leads`), `appsec-review.toml` (`[[jobs.job_inference_security_review.settings.lead_filters.stylistic]]`), `src/appsec_review/jobs/job_evidence_collection/adapters.py` (`_cppcheck_parser`, `_semgrep_parser`), `docs/operations/inference-security-review.md` ("Review scope"), T-165.

### T-168 — Retire Joern and SVF active paths and standardize universal Tree-sitter CFG extraction

- **State:** done (2026-11-17, a26c79f13, docs/tasks/2026-11-17-t168-retire-joern-svf-universal-treesitter-cfg.md)
- **Area:** graph
- **Blocks:** T-169
- **Why:** Joern (`job_cpg_analysis`, `tool-joern`) and SVF (`job_svf_alias_analysis`, `tool-svf`) repeatedly hit whole-program JVM and LLVM bitcode out-of-memory failures on large codebases, while `job_tree_sitter_ast` currently extracts flat definitions, imports and call tokens without basic-block control flow, branch guard conditions, exception scopes or loop bounds.
- **Scope:** mark `tool-joern` and `tool-svf` `manual = true` in `containers/catalog.toml` so default runs and `job_image_pin_verification` never require them while keeping `job_cpg_analysis` and `job_svf_alias_analysis` registered with `enabled = false` for historical replay (`retired_by_policy_oom` skip notice). Extend `job_tree_sitter_ast` across all supported grammars (C, C++, Java, JavaScript, TypeScript, Python, Ruby, Go, C#, Rust, PHP) to emit structured intra-procedural CFG nodes (`entry`, `branch`, `loop`, `try`, `catch`, `return`, `throw`, `exit`), CFG edges (`true`, `false`, `unconditional`, `exception`, `back_edge`), branch guard predicates with polarity (`null_check`, `bounds_check`, `auth_check`, `error_return`), and caller-to-callee written call edges under versioned schema `appsec-review/tree-sitter-cfg/1`, indexed into `syntax` shards and queryable through `query_syntax`.
- **Done when:** fast isolated unit tests (`<10s`) verify universal CFG and guard extraction across representative language fixtures, `job_image_pin_verification` excludes `tool-joern` and `tool-svf` while offline tool-catalog tests still pass, and architecture, operations and task documentation (`docs/tasks/2026-11-17-t168-retire-joern-svf-universal-treesitter-cfg.md`) are reconciled.
- **Refs:** T-020, T-021, T-022, T-159, `containers/catalog.toml`, `appsec-review.toml`, `src/appsec_review/jobs/job_tree_sitter_ast/`, `src/appsec_review/retrieval/syntax.py`, `docs/architecture/code-intelligence.md`, `docs/operations/tree-sitter-ast.md`, `docs/tasks/2026-11-17-t168-retire-joern-svf-universal-treesitter-cfg.md`.

### T-169 — Synthesize universal alternate CPG and CFG from Tree-sitter and CodeQL

- **State:** done (2026-11-17, a26c79f13, docs/tasks/2026-11-17-t169-universal-alternate-cpg-cfg-synthesis.md)
- **Area:** graph
- **Blocked by:** T-168
- **Blocks:** T-173
- **Why:** With Joern and SVF retired, downstream review lanes and prioritization need an always-available, bounded Code Property Graph and Control Flow Graph across every supported language, even when compiled builds degrade or SAST emits zero findings on a vulnerable entry point.
- **Scope:** wire `job_tree_sitter_ast` (`syntax` + CFG), `job_codeql_analysis` (including buildless/extractor fallback tiers for C/C++, Java and C# when compiled builds are partial, plus expanded source/sink/barrier catalogs), `job_cpp_symbol_index` (clangd virtual-dispatch overrides and macro expansions) and `job_debug_symbol_indexing` (DWARF/PDB struct field offsets and stack buffer sizes) into `job_code_graph_index` to synthesize versioned `appsec-review/alternate-cpg/1` shards in `code_graph`. Seed neighborhoods from **both** SAST/CodeQL sink locations **and** Tree-sitter/prioritization entry points and hotspot sinks; compute 8-to-12 hop entry-to-sink reachability witnesses, backward/forward variable slices, dominating guard polarity, and provenance confidence (`semantic_codeql`, `symbol_clangd`, `debug_dwarf_pdb`, `syntactic_treesitter`), exposed through `query_code_graph` and `query_codeql_neighborhood`.
- **Done when:** code-level unit tests (`<10s`, zero Docker/CodeQL CLI invocation) prove dual-seeded CPG/CFG synthesis, semantic-plus-syntactic fallback when CodeQL is partial or absent, 8+ hop reachability witnesses, guard-polarity annotations, and retrieval query responses, with `docs/architecture/code-graph-precomputation.md`, `docs/operations/code-graph-index.md` and `docs/tasks/2026-11-17-t169-universal-alternate-cpg-cfg-synthesis.md` updated.
- **Refs:** T-014, T-020, T-126, T-168, `src/appsec_review/jobs/job_code_graph_index/`, `src/appsec_review/jobs/job_codeql_analysis/`, `src/appsec_review/retrieval/code_graph.py`, `docs/architecture/code-graph-precomputation.md`, `docs/tasks/2026-11-17-t169-universal-alternate-cpg-cfg-synthesis.md`.

### T-170 — Preserve Semgrep codeFlows deduplicate scanner leads and verify SCA reachability

- **State:** done (2026-11-17, 3c76b820e, docs/tasks/2026-11-17-t170-sast-taint-preservation-sca-reachability.md)
- **Area:** scanners
- **Why:** `job_evidence_collection` drops Semgrep SARIF `codeFlows`/`threadFlows` taint steps, per-scanner caps truncate distinct vulnerabilities behind duplicate overlapping rules, `job_ci_configuration_analysis` and `job_artifact_security_analysis` observations lack promotion paths for high-impact supply-chain defects, and `job_dependency_intelligence` defaults to sequential OSV directory walks (`osv_version_matching = "scan"`) without joining vulnerable library symbols to first-party call graphs.
- **Scope:** preserve SARIF `codeFlows` step chains on normalized observations (`appsec-review/scanner-observation/2`), deduplicate cross-scanner observations on `(source_id, line_band, cwe_family)` into multi-tool corroborated clusters before applying caps, add Rust/Ruby/PHP/C# first-party review-signal rules, switch `osv_version_matching` default to `"index"` in `job_dependency_intelligence`, join `job_artifact_indexing` + `job_debug_symbol_indexing` + `code_graph` to compute vulnerable-symbol FFI/import reachability (`used`, `not_used`, `unknown`), and promote high-impact exploitable CI workflow (`pull_request_target` + untrusted checkout, unpinned privileged actions) and container/artifact findings into structured review leads.
- **Done when:** fast isolated unit tests (`<10s`) verify SARIF `codeFlows` retention, pre-cap cross-scanner deduplication, indexed OSV matching, FFI/import reachability states, and CI/artifact lead promotion, documented in `docs/tasks/2026-11-17-t170-sast-flows-dedupe-and-sca-reachability.md`.
- **Refs:** T-013, T-166, T-167, `src/appsec_review/jobs/job_evidence_collection/`, `src/appsec_review/jobs/job_dependency_intelligence/`, `src/appsec_review/jobs/job_ci_configuration_analysis/`, `src/appsec_review/jobs/job_artifact_security_analysis/`, `docs/tasks/2026-11-17-t170-sast-flows-dedupe-and-sca-reachability.md`.

### T-171 — Rewire change context test coverage and profile data into review prioritization

- **State:** done (2026-11-17, 3c76b820e, docs/tasks/2026-11-17-t171-rewire-engineering-signals-prioritization.md)
- **Area:** review
- **Why:** `job_change_context_analysis`, `job_test_coverage` and `job_profile_data` execute and publish datasets without being consumed by `job_review_prioritization`, `job_source_history_analysis` uses a fixed `max_hotspots = 250` cap regardless of repository size, and high-exposure entry-point files with zero SAST hits receive no hunt-priority boost when scanners miss logic or custom-API flaws.
- **Scope:** wire `job_change_context_analysis` (auth/crypto/validation guard removals and risky PR/commit deltas), `job_test_coverage` (uncovered high-exposure lines) and `job_profile_data` (hot execution paths) into `job_review_prioritization`'s typed `Job.contract` via `accepted_upstream`, replace fixed hotspot caps with repository-proportional scaling (`min(max(250, ceil(0.05 * first_party_files)), 2000)`), and add an explicit **SAST-silence hunt boost** (`high_exposure_entry_point + dangerous_api_or_auth_surface + zero_sast_leads + low_test_coverage`) under versioned prioritization schema `appsec-review/review-prioritization/2`, indexed into `job_review_data_indexing`.
- **Done when:** isolated unit tests (`<10s`) verify contract consumption receipts, proportional hotspot bounds, guard-removal risk boosts, uncovered/hot-path weighting, and SAST-silence hunt-lane ranking, documented in `docs/tasks/2026-11-17-t171-rewire-engineering-signals-prioritization.md`.
- **Refs:** T-030, T-031, `src/appsec_review/jobs/job_review_prioritization/`, `src/appsec_review/jobs/job_source_history_analysis/`, `src/appsec_review/jobs/job_change_context_analysis/`, `src/appsec_review/jobs/job_test_coverage/`, `src/appsec_review/jobs/job_profile_data/`, `docs/tasks/2026-11-17-t171-rewire-engineering-signals-prioritization.md`.

### T-172 — Index threat models OWASP control gaps document drift and build mitigations

- **State:** done (2026-11-17, 748b7a06b, docs/tasks/2026-11-17-t172-unified-evidence-indexing-retrieval-skills.md)
- **Area:** evidence
- **Blocks:** T-173
- **Why:** `job_threat_model_generation` publishes trust boundaries, assets and attacker profiles after review without indexing them for inference; `job_document_issue_analysis` has no downstream consumer (`CONSUMED BY: none`); `job_owasp_control_assessment` projects unassessed rows into context instead of routing verified `absent`/`weak` control gaps as hunt leads; and `job_post_build_security_assessment` binary hardening deficits (missing NX, PIE, RELRO, canary, CFI) and sanitizer readiness metadata are under-exposed to exploitability scoring and retrieval.
- **Scope:** rewire `job_review_data_indexing` and `RetrievalCore` so threat-model trust boundaries/entry surfaces (`threat_model` dataset), API/OpenAPI/GraphQL/security-spec vs code drift (`document_issues` dataset from `job_document_issue_analysis`), verified OWASP `absent`/`weak` control gaps (`owasp_controls` dataset), post-build binary mitigation posture (`build_security`), change-context deltas (`change_context`) and profile hotness (`profile`) are all indexed in `data/indices/` with producing-job provenance and queryable by downstream inference tools. Route verified OWASP control gaps and auth/API document drift into `job_inference_security_review` hunt packages.
- **Done when:** fast unit tests (`<10s`) prove manifest shard registration, `accepted_upstream` receipts, `RetrievalCore` tool queries over every newly indexed dataset, and hunt-package admission for verified OWASP/doc-drift leads, documented in `docs/tasks/2026-11-17-t172-index-threat-owasp-doc-build-signals.md`.
- **Refs:** T-107, T-164, T-5006, T-5009, `src/appsec_review/jobs/job_review_data_indexing/`, `src/appsec_review/jobs/job_threat_model_generation/`, `src/appsec_review/jobs/job_owasp_control_assessment/`, `src/appsec_review/jobs/job_document_issue_analysis/`, `src/appsec_review/jobs/job_post_build_security_assessment/`, `src/appsec_review/retrieval/core.py`, `docs/tasks/2026-11-17-t172-index-threat-owasp-doc-build-signals.md`.

### T-173 — Publish common querying skills rebalance frontier prompts and widen attack chains

- **State:** done (2026-11-17, 69af3a43d, docs/tasks/2026-11-17-t173-frontier-prompt-role-skill-overhaul.md)
- **Area:** review
- **Blocked by:** T-169, T-172
- **Why:** Frontier review cells lack a unified reference procedure for querying the hosted multi-dataset index and alternate CPG/CFG; `independent_verifier` and `blue` prompts exhibit defensive dismissal bias on circumstantial multi-hop paths; Round 2 `requests_evidence` lacks automated index fulfillment between rounds; thinking-enabled models hit `model_token_cap` on tight output caps (T-5079); and `attack_chain_analyst` restricts chaining to `critical`/`high` findings inside a single unit (`max_steps = 4`), missing medium-to-medium privilege escalation chains across service boundaries.
- **Scope:** author `docs/architecture/querying-and-indexing-skills.md` and register runtime skill `evidence-and-graph-querying` (`pipeline/skills/evidence-and-graph-querying/SKILL.md`, `metadata.audience: runtime-worker`) in `pipeline/guidance/registry.json` for `job_inference_security_review`, `job_poc_generation`, `job_remediation_planning` and `job_threat_model_generation`. Rebalance `independent_verifier`, `blue`, `red`, `hunter` and `judge` prompt fragments with structured hypothesis-testing rubrics and explicit distinction between proven barriers and unverified defensive assumptions; fulfill Round 1 `requests_evidence` via bounded `RetrievalCore` queries before Round 2; declare thinking output floors in the typed model tables without changing resolved caps at dispatch; and allow `attack_chain_analyst` to chain corroborated `medium` primitives across adjacent units (`max_links = 6`, preserving explicit smaller bounds). Adjudication and chaining remain inside inference review; reusable helpers live under `review/`, not unregistered standalone jobs.
- **Done when:** guidance composition, hash-pinning, skill-separation, capability-enforcement, Round-2 fulfillment, token-cap and cross-unit attack-chain unit tests pass in `<10s` per test, and `docs/architecture/querying-and-indexing-skills.md` + `docs/tasks/2026-11-17-t173-querying-skills-frontier-prompts-chains.md` pass all documentation gates.
- **Refs:** T-5023, T-5035, T-5079, `pipeline/guidance/registry.json`, `pipeline/skills/`, `pipeline/prompt-fragments/`, `src/appsec_review/guidance/`, `src/appsec_review/review/`, `docs/architecture/querying-and-indexing-skills.md`, `docs/tasks/2026-11-17-t173-querying-skills-frontier-prompts-chains.md`.

### T-174 — Unify compile-only PoC harnesses and add multi-language remediation validation

- **State:** in-progress
- **Area:** review
- **Why:** Reopened after the origin-main audit: the static helper parses only Python with `ast.parse`; its other language checks are lexical/regex patterns, not Tree-sitter syntax or guard-dominance proofs. The repair wires the PoC checks, labels their actual assurance, preserves unknown severity/reachability, and retains independent compiler checks, but the originally promised nine-language parser and semantic checks remain unimplemented.
- **Scope:** unify PoC eligibility across `confirmed` and high-confidence `corroborated` findings (`critical`/`high` plus chain-participating `medium`), add static AST/syntax/typecheck-only PoC harness templates and Tree-sitter syntax verification across all nine smoke languages (C/C++, Java, JavaScript, Python, Ruby, Go, C#, Rust, PHP) while strictly preserving `generated_code_execution = "not_performed_by_policy"` (**zero execution of generated PoCs**), rank `job_remediation_planning` backlogs by severity, exploitability, blast radius and shared root-cause fix leverage, and upgrade `job_remediation_validation` to run Tree-sitter AST syntax checks, post-patch sink/barrier re-checks and symbol-preservation checks across all nine languages.
- **Done when:** fast isolated unit tests (`<10s`) cover unified PoC eligibility, 9-language static PoC syntax/AST checking, non-execution policy enforcement, risk-first remediation ordering, and multi-language patch validation, documented in `docs/tasks/2026-11-17-t174-compile-only-poc-and-validated-remediation.md`.
- **Refs:** T-061, T-074, T-175, T-5079, `src/appsec_review/jobs/job_poc_generation/`, `src/appsec_review/jobs/job_remediation_planning/`, `src/appsec_review/jobs/job_remediation_validation/`, `docs/tasks/2026-11-17-t174-compile-only-poc-and-validated-remediation.md`.

### T-175 — Gate dynamic PoC and sanitizer execution on sandboxing architecture review

- **State:** blocked
- **Area:** testing
- **Blocked by:** T-174
- **Why:** Executing LLM-generated exploit proof-of-concepts or target binaries under ASan/UBSan/TSan carries container escape, side-channel, resource exhaustion and network egress risk unless isolated inside a dedicated hardware-virtualized or microVM/gVisor sandbox with operator-approved threat boundaries.
- **Scope:** hold all dynamic PoC execution and automated exploit replay **disabled by policy** (`generated_code_execution = "not_performed_by_policy"` in `job_poc_generation`; `job_sanitizer_build` restricted to instrumented build/readiness unless explicitly authorized after sandboxing review). Capture the sandboxing design options, isolation requirements (microVM/gVisor, seccomp-bpf, read-only rootfs, zero network, ephemeral scratch, cgroup v2 CPU/RAM/PID ceilings, deterministic crash/oracle capture) and decision checklist in `docs/tasks/2026-11-17-t175-poc-sandboxing-gate-and-non-execution.md` for user review before any dynamic PoC runner is built.
- **Done when:** unit tests assert that `job_poc_generation` never invokes subprocess execution of generated exploit artifacts under any profile or setting, and the user approves a dedicated sandboxing architecture specification in a follow-up session.
- **Refs:** T-026, T-174, `src/appsec_review/jobs/job_poc_generation/`, `src/appsec_review/jobs/job_poc_generation/sandbox.py`, `src/appsec_review/jobs/job_sanitizer_build/`, `tests/unit/job_poc_generation/test_slim_repro_and_sandbox.py`, `docs/tasks/2026-11-17-t175-poc-sandboxing-gate-and-non-execution.md`.
  Progress (2026-12-16, `feat/audit-remediation`, `f83b67ac2`): default
  `generated_code_execution = "not_performed_by_policy"` remains enforced while opt-in
  `execute_in_sandbox = True` executes only under `SandboxIsolationConstraints` (`--network none`,
  `--cap-drop ALL`, `no-new-privileges`, read-only rootfs and `/workspace`, `noexec` `/tmp` tmpfs).

### T-176 — Expand radar dimensions to 12 axes and redesign executive reports and dossiers

- **State:** done (2026-11-17, 4c9cb5ef2, docs/tasks/2026-11-17-t176-executive-report-dossier-and-12axis-radar.md)
- **Area:** review
- **Why:** `reporting/dimensions.py` covers 9 axes with 2 series (`discovered`, `verified`), omitting Secrets/Credentials, Supply-Chain/SCA and CI/Artifact/Hardening posture and hiding stage-by-stage funnel conversion; `executive_report.py` mixes low-level mechanics into leadership summaries while omitting ship/no-ship risk posture, attack-chain narratives, OWASP compliance matrices and prioritized remediation roadmaps; `dossiers.py`/`dossier_render.py` lack structured attacker-to-sink trace tables, barrier failures, concrete unified diff sketches and verification checklists; SARIF drops `codeFlows` and `fixes`; and OpenVEX matches package names without CVE IDs.
- **Scope:** expand `reporting/dimensions.py` (`appsec-review/security-dimensions/2`) to 12 security axes (`M` Memory/Native, `N` Injection/Interpreter, `I` Input/Deserialization, `W` Web/Client Surface, `F` Filesystem/Path, `P` AuthN/AuthZ/Session, `A` Cryptography/Trust, `S` Secrets/Credentials, `R` Concurrency/Resource, `X` Logic/State/API Drift, `D` Supply-Chain/Dependencies, `K` Build/CI/Hardening) with 4 funnel series (`discovered`, `admitted`, `corroborated`, `verified_actionable`) and interactive/print SVG radar charts. Redesign `executive_report.py` (`appsec-review/executive-report/2`), `dossiers.py`/`dossier_render.py` (`appsec-review/finding-dossier/2`), `html.py`, SARIF 2.1.0 (`codeFlows`, `relatedLocations`, `fixes`, CWE/CVSS properties) and CVE-bound OpenVEX (`job_openvex_export`).
- **Done when:** fast isolated unit tests (`<10s`) verify 12-axis 4-series radar computation and SVG rendering, executive report sections, developer finding dossier completeness, valid SARIF 2.1.0 `codeFlows` output, and CVE-keyed OpenVEX statements, documented in `docs/tasks/2026-11-17-t176-expanded-radar-executive-dossier-redesign.md`.
- **Refs:** T-064, T-076, T-5012, T-5043, T-5045, `src/appsec_review/reporting/dimensions.py`, `src/appsec_review/reporting/executive_report.py`, `src/appsec_review/reporting/dossiers.py`, `src/appsec_review/reporting/dossier_render.py`, `src/appsec_review/reporting/html.py`, `src/appsec_review/jobs/job_final_report_publication/`, `src/appsec_review/jobs/job_dossier_publication/`, `src/appsec_review/jobs/job_openvex_export/`, `docs/tasks/2026-11-17-t176-expanded-radar-executive-dossier-redesign.md`.

### T-177 — Rebuild and register container images compile CodeQL packs and refresh Dagster pins

- **State:** done (2026-11-17, docs/tasks/2026-11-17-t177-wsl-container-dagster-smoke-readiness.md)
- **Area:** images
- **Why:** Preparing WSL (`WSOLLERS1`) for an end-to-end smoke run against `targets/appsec-review-smoke-cpp` (`v1.0.0`) after retiring Joern/SVF and landing the updated CodeQL queries, container catalog and application code requires rebuilding and smoking all active container images, compiling custom/graph-export CodeQL query packs, rebuilding the Dagster application image, and updating/signing `deploy/dagster/host-pins.toml`.
- **Scope:** in WSL `/home/wsollers/projects/appsec-review` (`ssh wsl-ubuntu`), verify the 9 smoke targets (`targets/appsec-review-smoke-<lang>` at `v1.0.0`) and external `appsec-review-smoke-guide`, rebuild and smoke all enabled non-manual catalog images plus `tool-report-latex`, run `scripts/compile-codeql-queries.sh`, rebuild the Dagster stack image (`scripts/stack-rebuild.sh`), refresh and operator-sign `deploy/dagster/host-pins.toml`, and verify `job_image_pin_verification` readiness without starting an unauthorized live review run.
- **Done when:** every active catalog image and the Dagster application image build and pass smoke probes in WSL, CodeQL packs compile cleanly, `deploy/dagster/host-pins.toml` and its signature verify against the operator key, and readiness status is recorded in `docs/tasks/2026-11-17-t177-wsl-container-dagster-smoke-readiness.md`.
- **Refs:** T-050, T-051, T-057, T-145, T-168, `containers/catalog.toml`, `containers/build.py`, `scripts/compile-codeql-queries.sh`, `scripts/stack-rebuild.sh`, `deploy/dagster/host-pins.toml`, `docs/operations/run-readiness.md`, `docs/operations/test-targets.md`, `docs/tasks/2026-11-17-t177-wsl-container-dagster-smoke-readiness.md`.

### T-178 — Publish the delay-load imports of built Windows programs

- **State:** open
- **Area:** binary
- **Why:** The threat model ties a library to a program by the import table that `job_post_build_security_assessment` publishes in `build_security`. For Windows files that job reads only the normal import directory. A library that a program imports only with delay load therefore gives no link, and nothing says so.
- **Scope:** read the delay-load import directory in the PE inspection, within the same bounds as the normal imports, and publish the names marked as delay-loaded. Let the threat model's structure lane use them as `import_table` links.
- **Done when:** a unit test with a PE file that has only a delay-load import of a library shows the name in the inspection record, and a structure lane test shows the link.
- **Refs:** `src/appsec_review/jobs/job_post_build_security_assessment/`, `src/appsec_review/threat_model/lanes/structure.py`, `docs/architecture/dfd-and-threat-model-generation.md` section 6.2.

### T-179 — Hide credentials that an excerpt shows only in part

- **State:** open
- **Area:** review
- **Why:** The shared redactor works on the text it is given. An excerpt that starts in the middle of a definition with continued lines, or of an assignment that spans lines, has the value without the name that marks it as a credential. An assignment with the value on the next line without a backslash is not recognised, and of adjacent string parts such as `"abc" "def"` only the first is hidden. Such a value goes into a model request as it stands in the source.
- **Scope:** choose the excerpt's credentials from the whole file and hide them in the part that is shown, join assignments over lines and adjacent string parts, and keep line numbers and citations as they are. This changes the text of requests in several jobs, so recorded answers of those jobs are asked again.
- **Done when:** unit tests show the value hidden for an excerpt that starts after the name, for a value on the next line and for a string in several parts, with the number of lines unchanged and no change to text without credentials.
- **Refs:** `src/appsec_review/review/secret_redaction.py`, `src/appsec_review/review/named_credentials.py`, `src/appsec_review/owasp_workbench/evidence.py` (`redact`), `tests/unit/job_owasp_control_assessment/test_shared_redaction.py`.

### T-180 — Hide credentials that model requests still show

- **State:** open
- **Area:** review
- **Why:** In narrative text that goes into a model request, a value after a credential name stays readable when it looks like a short word or a snake-case name (`password=x`, `password = super_secret_fixture_pw`). In code, so does a password passed to a call (`login(user, "x")`). Text for people hides both since the two uses have separate entry points. The request side was left as it is, because a changed byte in a request means that its paid answer is asked again. The same holds for source text. `read_excerpt` gives the lines of the file without any redaction, so a token in a comment, a macro, a string or a docstring and the lines of a private key reach the model. `read_source` hides them (`review/shown_lines.py`). The redaction itself misses a password without a known token form when it stands in JavaScript backticks after its name, and on the line after a macro name that ends with a backslash.
- **Scope:** for the next run that starts fresh, let `_read_excerpt` in `review/cells.py` use `ShownLines`, teach `redact_code_secrets` the two missed forms, and give `redact_prose_for_request` and `redact_message_for_request` the rules of text for people, and give `redact_source_text` and `redact_code_secrets` the rule for arguments (`redact_arguments_for_people`). Not in a run that is to be resumed. `_control_assessment` in `indexing/products.py` and the club's `_looks_unsafe_text`, which rejects a text instead of changing it, use the request side too; check the second for texts that it would newly refuse.
- **Done when:** `test_products_preserves_diagnostic_token_cap_codes_and_openvex_declares_consumes`, which fails for exactly this until then, passes, both entry points give the same text for the cases in `tests/unit/review/test_prose_for_people.py`, and the cases in `tests/unit/review/test_shown_lines.py` also hold for `read_excerpt` and for the two missed forms.
- **Refs:** `src/appsec_review/review/cells.py` (`_read_excerpt`), `src/appsec_review/review/shown_lines.py`, `src/appsec_review/review/secret_redaction.py` (`_REQUEST_RULES`, `_PEOPLE_RULES`), `src/appsec_review/review/argument_credentials.py`, `src/appsec_review/indexing/products.py`, `src/appsec_review/retrieval/package_view.py`, T-179.

### T-182 — Read adopted settings in the remaining jobs and reports

- **State:** open
- **Area:** pipeline
- **Why:** A setting that a restart adopts is stored in a revision under `data/configuration/revisions/`. The inference settings, the reachability queries, the connectivity check and the verifier count of the trackers now use it. Some places still read the original `resolved.json`. Jobs: `debug_symbols/execution.py` `execution_plan` ignores an adopted `reader.memory`, so the reader container keeps the old memory limit; `job_review_intake` checks the original models and records the original configuration if it runs again. Reports: the size limits and timeouts of the telemetry and efficacy reports (`reporting/__main__.py`), the models and workers shown by `model_comparison_report.py`, `reporting/suite/_run_extractor.py` and `smoke_benchmark.py`, and the enabled jobs in `_run_extractor.py` are those of the original; so are those read by `reporting/smoke_score.py` and `observability/funnel.py`.
- **Scope:** use `attempt_configuration_revision` in the two jobs. In the reports take the hash from the `claim.json` of the attempt shown and load that revision, as the trackers do (`reporting/_tracker_common.py`). `admitted_run_configuration` isn't enough: it needs `data/recovery/current.json`, which `review-restart` doesn't write. The execution plan is part of the input fingerprint of the debug-symbol job, so show which stored results stay usable. Readers whose values can't be adopted (source dispositions, record and feed folders, tool images, CodeQL version) don't need a change.
- **Done when:** unit tests with an original and an admitted revision show the adopted reader memory, the adopted models at intake and the adopted values in each report named above, and unchanged results for a run without revisions.
- **Refs:** `src/appsec_review/runtime/configuration.py` (`attempt_configuration_revision`), `src/appsec_review/observability/monitor_inputs.py` (`admitted_run_configuration`), `src/appsec_review/config/operational.py`, `docs/operations/recovery-repair.md`.

### T-183 — Use one list of C and C++ file endings in review and reachability

- **State:** open
- **Area:** review
- **Why:** Five modules keep their own list of C and C++ file endings, and each lacks some that the target catalog knows (`jobs/cataloging.py` `C_FAMILY_SOURCE_SUFFIXES` and `C_FAMILY_SUFFIXES`, `jobs/build_discovery.py` `C_FAMILY_HEADER_SUFFIXES`). Files with these endings are then treated as another language there, without a gap. Missing: `review/line_owners.py` `C_FAMILY`: `.cppm`, `.ixx`, `.tcc`; `review/memory_context.py` `C_FAMILY_SUFFIXES`: `.cppm`, `.ixx`, `.tcc`, `.tpp`, `.txx`, `.h++`; `review/package_view.py` `_NATIVE_SOURCE_SUFFIXES`: `.cppm`, `.ixx`, `.tpp`, `.txx`, `.h++`; `review/value_checks.py` `_FAMILY`: `.cppm`, `.ixx`, `.tpp`, `.txx`; `reachability/outside.py` `COMPILED` and `HEADERS`: `.tcc`. The same difference in `review/slicing/spans.py` is fixed.
- **Scope:** take the endings in all five from one shared list, and keep what a list adds on purpose (for example `.s`, `.asm`, `.rs` and `.go` in `package_view.py`, `.inc` in `value_checks.py`, `.cu` and `.ino` in `outside.py`). `reachability/` is part of the identity of the reachability store, so that change makes stored results of older runs unusable; make it between runs. `jobs/cataloging.py` is slow to import, so the shared list belongs in a small module.
- **Done when:** a test compares each of the five lists with the catalog, as `tests/review/test_slicing_spans.py` does for the function spans, and a `.tcc` or `.cppm` file is handled like a `.cpp` file in each of them.
- **Refs:** the files above; `tests/review/test_slicing_spans.py` `test_every_catalog_and_generated_suffix_has_a_text_rule`.

### T-184 — Decide what the implementation identity of a job is used for

- **State:** open
- **Area:** pipeline
- **Why:** `implementation-release.json` lists for each job a hash of the code it can reach. Since the two computed imports are gone, this is the job's own code again: a change in `cli.py` or in the Dagster adapter changes the identity of none of the 71 jobs, and `tests/unit/runtime/test_release_closure.py` fails if a module brings such an import back. But nothing in a run uses the identity. `Job.identities` in `runtime/job.py` returns it, and only tests call that. `validate_claim_release` in `runtime/release.py` compares it with the claim and refuses a difference, but nothing calls it. `deploy/dagster/bin/reexecute_run.py` only needs a release to exist; `stepwise_rewind.py` and `observability/monitor_inputs.py` use the hash of the whole release, which has to change with any code. The field `implementation_identity` in stored documents is another value: a label that the configuration declares under `review_policy.releases`. `job_openvex_export/reporting.py` refuses an export whose label differs from its `exporter_release`, and `deploy/dagster/bin/stepwise.py` compares it between two runs of the same job. `acceptance/integrity.py`, `interchange.py` and `jobs/accepted_review.py` read or copy it from a `handoff.json`, which jobs no longer write.
- **Scope:** decide whether `validate_claim_release` and `Job.identities` get a caller or are removed. A function that runs in a reader process is passed as the function itself (`open_worker_core`, `run_read`), so that the import stays visible to `build_release`; a table of such functions in `retrieval/worker_process.py` would put the code of all callers into the keys of the Lean jobs.
- **Done when:** both have a caller outside the tests, or neither they nor the tests that only check them exist.
- **Refs:** `src/appsec_review/runtime/release.py` (`build_release`, `identities_from_release`, `validate_claim_release`), `src/appsec_review/retrieval/workers.py`, T-163.

### T-185 — Name the identical binary when a debug-symbol lookup finds a duplicate

- **State:** open
- **Area:** evidence
- **Why:** `job_debug_symbol_indexing` stores the symbols of a binary that was built twice only once, for example for a second build folder or an object file that is also in the linked program. The result of the unit says `deduplicated_of`; the index doesn't. A lookup with the identity of the second binary (`retrieval/debug_symbols.py`) therefore finds no records. Its coverage row says `complete`, and the only note is that nothing matched within the accepted coverage. The reader can't tell this from a binary without such symbols, and doesn't learn which binary has them.
- **Scope:** store in the index which binary holds the records of a duplicate. A lookup for the duplicate then either gives the records of that binary, marked as such, or a gap that names it. `deduplicated_of` holds the text `indexed_deliverable_superset` when an object file was skipped because its program is indexed; record the program's identity there too. The index format changes, so show that indices of older runs can still be read.
- **Done when:** a test with two identical binaries looks up both by identity and gets the records or a gap with the other binary's identity for the second, and `complete` without records stays only for a binary that has none.
- **Refs:** `src/appsec_review/retrieval/debug_symbols.py`, `src/appsec_review/jobs/job_debug_symbol_indexing/job.py` (`deduplicated_of`), `tests/unit/debug_symbols/test_first_party_dwarf_and_inlining.py` (`test_duplicate_cmake_build_artifacts_and_static_archives_deduplicated`).

### T-186 — Report gaps of the two older Lean jobs as records

- **State:** open
- **Area:** pipeline
- **Why:** `tests/test_gap_contract.py::test_every_registered_job_is_strict_or_explicitly_listed_as_legacy` fails: `job_lean_formalization` and `job_lean_finding_verification` set `strict_gaps=False` and aren't on the list of older jobs that may, and that list must not grow. The units of `job_lean_formalization` already return `producer-gap/1` records, so there only the flag is wrong. The units of `job_lean_finding_verification` return free text, `lean/fault_barrier.py` adds free text to every job that uses it, and the unit that publishes the summary reads the other units' gaps as text. `docs/architecture/lean-formalization-verification.md` names `strict_gaps = False` as part of the fault barrier, and a test of each job asserts it. Nothing is lost in a run: `gaps.jsonl` gets a record for each text, and since `413cf0cc8` no code outside the tests reads `strict_gaps`. Owner: the Lean Formalization work.
- **Scope:** let the fault barrier and the units of `job_lean_finding_verification` return the records that `record_lean_gap` already creates, read their `reason` where the summary is built, set `strict_gaps=True` in both jobs, and correct the doc and the two tests. The reasons in the summary and the `gap_id` values in `gaps.jsonl` must stay the same. The results of the units change from text to records.
- **Done when:** the test named above passes without a longer list, and a test of `job_lean_finding_verification` with a failing unit checks the unit's result with `validate_unit_output(..., strict_gaps=True)` and finds the same reasons in the summary as before.
- **Refs:** `src/appsec_review/lean/fault_barrier.py` (`wrap_non_halting_unit`, `wrap_non_halting_job`), `src/appsec_review/jobs/job_lean_finding_verification/job.py` (`_publish_handler`, `_collect_recorded_gaps`), `src/appsec_review/jobs/job_lean_formalization/job.py`, `src/appsec_review/interchange.py` (`validate_unit_output`).

### T-187 — Bring the OWASP provider test with 130 rows under ten seconds

- **State:** open
- **Area:** review
- **Why:** `test_provider_outage.py::test_a_healthy_provider_never_stops_the_job_because_the_first_fifth_gets_no_answer` takes 10.6 to 11.7 seconds, and the limit for a unit test is 10, so it fails for its time only. Its checks pass. It can't simply use fewer rows: it loses 31 answers in a row, one more than `MAX_OUTAGE` allows, and these must stay within the share of `lanes.incomplete_gap_ratio`, which is 25 percent. That needs at least 125 rows; the test has 130. The time goes into real work for each row: the event log, receipts, hashes and file checks.
- **Scope:** find out which of these grows faster than the number of rows, and make that cheaper in the job, which helps a real run too. If nothing does, give the test a smaller `MAX_OUTAGE` and the matching number of rows, and keep the real value covered by a test without the job. Don't raise the time limit.
- **Done when:** the test passes in clearly less than 10 seconds together with other tests, still loses more answers in a row than the limit allows, and still fails if the job stops for it.
- **Refs:** `tests/unit/job_owasp_control_assessment/test_provider_outage.py`, `src/appsec_review/stall.py` (`MAX_OUTAGE`), `src/appsec_review/jobs/job_owasp_control_assessment/job.py`.

### T-188 — Put the Lean rule files of the finding confirmation in the key of their first job

- **State:** open
- **Area:** native
- **Why:** `test_lean_code.py::test_every_other_file_of_the_lean_code_is_in_a_key` fails since `9aa5466f4`: the five files in `src/appsec_review/lean/confirmation/rules/Rules/` are in no job's key. A job's key covers the code that decides its result, so a change to a file outside it goes unnoticed. No job uses these files yet, so no run is affected. Owner: the Lean project, where this work stopped on 2026-12-31 at the user's request.
- **Scope:** the five files belong in the key of the job that uses them first, which is the job of T-5329. `lean_code` adds them by itself as soon as a job imports a module of `lean/confirmation/`, so that job only has to have a key and be listed in `KEYED` of the test. Don't add the files to the key of another job, and don't make an exception for them in the test.
- **Done when:** the test passes unchanged except for the new job in `KEYED`, and a change to one of the five files changes the key of that job and of no other.
- **Refs:** T-5329, `src/appsec_review/jobs/lean_code.py`, `src/appsec_review/lean/confirmation/rules/Rules/`, `tests/unit/jobs/test_lean_code.py`.

### T-189 — Bring the review-lane cases of the malformed-answer test under ten seconds

- **State:** open
- **Area:** testing
- **Why:** a case of `test_malformed_answers.py::test_review_lanes` that is the first one of its run also pays for the session fixture `_prepared_template`, about 4 seconds, and then comes close to the 10 seconds of a unit test or over them. Each of the 12 cases was run alone twice on a quiet PC: the `lead` cases took 10.7 to 12.7 seconds and stayed under 10 in one of 12 runs, the `hunt` cases took 9.8 to 10.4 seconds or stayed under 10. They fail for their time only; their checks pass. When all 12 run together only `lead-0` is over, with 4.2 seconds of setup and 7.7 of its own; the other cases take 5.3 to 9.1. `lead-0` and `lead-3` were as slow before the outside-input index, so the index isn't the cause. This is not the cause of T-187, where the time grows with 130 rows. A profile of `lead-3` alone shows about 73,000 `lstat` and 40,000 `stat` calls.
- **Scope:** find out which code asks for the state of the same files again and again, and whether it can ask less often without weakening a file check; that would help a real run too. Separately, see what makes `_prepared_template` slow, which other tests use as well. Don't raise the time limit and don't drop cases to get under it.
- **Done when:** every case passes in clearly less than 10 seconds when it runs alone, and no file check is weaker than before.
- **Refs:** T-187, `tests/unit/test_malformed_answers.py`, `tests/review/test_team_handler.py` (`_prepared_template`, `prepared`), `src/appsec_review/storage/shared.py` (`safe_path`), `src/appsec_review/storage/validation.py`.

### T-190 — Rank remediation candidates of equal severity the same way in every run

- **State:** open
- **Area:** pipeline
- **Why:** `finding_risk_sort_key` breaks a tie in severity by the finding package identity. That identity hashes data of the run, so it's different in every run of the same target. With `max_candidates` set to a number, two runs with the same findings can therefore plan remediations for different ones. The configuration in the repository uses `"all"`, where only the order differs. Lead packages had the same fault under `budget_team_packages`; there the partition key now comes before the package identity.
- **Scope:** compare the claim identity before the finding package identity. Check first whether the order of the candidates reaches the text of a model request, because a change would then also change the request hash.
- **Done when:** two runs of the same target with the same findings and a limit choose the same candidates, and a test with different package identities shows it.
- **Refs:** `src/appsec_review/jobs/job_remediation_planning/prioritization.py` (`finding_risk_sort_key`), `docs/jobs/markdown/job_remediation_planning.md`, `lead_package_rank`.

### T-191 — Bring the unanswered earlier-failure test under ten seconds

- **State:** open
- **Area:** testing
- **Why:** `test_earlier_failures.py::test_the_job_checks_an_earlier_failure_when_the_assessor_does_not_answer` takes 12.2 seconds alone and 10.1 in a run with other tests, and the limit for a unit test is 10, so it fails for its time only. Its checks pass. It runs the whole assessment job twice. A profile shows no single slow place: the time goes into the event log, the checks of index shards and file checks.
- **Scope:** see whether the first of the two runs, which makes the earlier failure, can be shared with the other tests of the file or replaced by its published result. What T-189 finds about repeated file checks helps here too. Don't raise the time limit and don't drop a check.
- **Done when:** the test passes in clearly less than 10 seconds alone and together with other tests, and its checks are unchanged.
- **Refs:** T-187, T-189, `tests/unit/job_owasp_control_assessment/test_earlier_failures.py` (`with_a_third_model`), `tests/unit/job_owasp_control_assessment/support.py`.

### T-5000 — Hunt packages reference their unit's context once

- **State:** in-progress
- **Area:** review
- **Why:** Every hunt package of a unit embedded the whole unit-wide material: the `context` entries (hotspots, tag assignments, history signals, dependency packages, review signals, precomputed facts, build action), the unit's `scope.source_ids` and the matching `retrieval.entity_ids`. On smoke-cpp run `2026-11-14-0003` the one hunt unit had 1,077 leads and `hunt_menu_partition_size` 25, which should give 44 packages; it produced 505 packages of 62 to 65 KiB each against `max_package_bytes` 65,536, because about 59 KB of every body was the identical unit context (21.6 KB `context`, 21.4 KB `entity_ids`, 15.8 KB `source_ids`) and only 2.5 KB was the `lead_menu`, so `split()` halved every 25-lead chunk down to 1 to 3 leads. The partition size stopped meaning what it says and the dev job budget paid for the same context 505 times.
- **Scope:** `_Assembler.hunts` publishes the unit-wide material once as a unit context document (`appsec-review/package-unit-context/1`: the context entries, the unit's source identities and the unit-wide retrieval entity ids) beside the packages under `unit-context/<sha256>.json`, listed in the package manifest with its hash and size. Each hunt body carries only the partition: `lead_menu`, partition record, per-lead evidence rows and a `unit_context` reference `{schema, path, sha256, size_bytes, counts}`; `scope.source_ids` and the unit-wide `retrieval.entity_ids` leave the body. Consumers resolve the reference (`resolve_package_document`): the package view and label table, the capability grant, the manifest verifier, the coverage adapter and the evidence report keep the same citable identities. The view shows the reference and counts and reaches the entries through `expand` (`unit_context.jsonl`); the request does not grow. Lead-lane bodies are unchanged: their context is per lead, not per unit.
- **Done when:** `tests/review/test_packages_unit_context.py` shows a 65-lead unit with partition size 25 yielding exactly 3 hunt packages under the byte cap that reference one unit context document by sha256; `verify_package_manifest` refuses a package whose referenced context hash does not match the document; the view and label table resolved through the reference expose the same citable identities as the inline form; and the cell request for such a package is smaller than the inline form and still validates.
- **Refs:** `src/appsec_review/review/packages.py` (`_Assembler.hunts`, `_build`, `publish_packages`, `verify_package_manifest`, `resolve_package_document`), `src/appsec_review/review/package_view.py`, `src/appsec_review/jobs/job_inference_security_review/job.py` (`package_works`), `docs/schemas/review-package-unit-context.schema.json`, `docs/architecture/dataflow-bounded-slices.md` ("Package, view and manifest"), `docs/operations/inference-security-review.md`, run `2026-11-14-0003` package manifest `data/jobs/job_inference_security_review/attempts/attempt_0001/steps/packages/`.

### T-5001 — Bound the run-wide pipeline log and stream its reporting consumers

- **State:** open
- **Area:** pipeline
- **Why:** On smoke-cpp run `2026-11-14-0003` `data/logs/pipeline.jsonl` reached 2.06 GB (81,656 records): 73,378 `RETRIEVAL_QUERY` audit records carried the full coverage-gap list (about 28 KB each). `poc_generation__begin` parsed the whole log to find RUN_STARTED and was OOM-killed at 4.6 GiB in the 5 GiB code-location cgroup (fault 13, fixed in `cd28ce80`: the begin path streams through `PipelineLog.contains` and the audit record is bounded to a count, a hash and a five-gap sample). `observability/telemetry.py` `_aggregate_run_metrics` and `reporting/telemetry/inputs.py` still call `PipelineLog.read()`, which parses the entire log into memory and validates every record; on a log of that size the final-report jobs hit the same limit. Nothing bounds the log's growth per run.
- **Scope:** (1) make the two reporting consumers stream (`PipelineLog.iterate`) and aggregate incrementally, keeping only the records each aggregate needs; (2) give the log a per-run byte budget or per-event-type sampling for high-volume audit events (`RETRIEVAL_QUERY`, `RETRIEVAL_SUBOP_COMPLETED`, `OPERATION_PROGRESS`), recorded as an explicit telemetry gap when applied, never silently; (3) a unit test that aggregates a synthetic log larger than the allowed working set without holding it in memory.
- **Done when:** `grep -rn "PipelineLog(.*).read()" src/` names no reporting consumer; a unit test feeds a multi-hundred-megabyte synthetic log through the aggregation with bounded memory (measured with `tracemalloc` peak); a cpp smoke run's `pipeline.jsonl` stays under a documented budget and its final report publishes.
- **Refs:** `src/appsec_review/observability/events.py` (`PipelineLog.read`, `iterate`, `contains`), `src/appsec_review/observability/telemetry.py` (`_aggregate_run_metrics`), `src/appsec_review/reporting/telemetry/inputs.py`, `src/appsec_review/retrieval/core.py` (`_audit`), `src/appsec_review/runtime/runner.py`, `tests/unit/observability/test_pipeline_log_streaming.py`.

### T-5002 — Bind OWASP finding packages to their obligations so a batch fits the model input budget

- **State:** done (2026-11-25, T-5002 entry)
- **Area:** review
- **Why:** F1 of `docs/reviews/owasp-process-review-2026-11-14.md`: every finding-package row copies the whole component evidence list (`src/appsec_review/owasp_workbench/engine.py:387-389,402`) and all packages of a batch are serialised into one request (`owasp_workbench/assessment.py:181,195,207-222`). On smoke-cpp run `2026-11-14-0003` the three batches were 389 KB, 389 KB and 778 KB (about 97,000 to 194,000 estimated tokens) against the 24,000-token profile budget (`appsec-review.toml:2700`); no model call happened only because no obligation was supported. On a target with supported obligations every row ends `cannot_verify` with gap `worker: input_budget` and zero model calls, which `tests/test_owasp_assessment_job.py:500-513` currently treats as correct.
- **Scope:** each package carries only the evidence its obligations bind (`evidence_ids`); shared evidence is serialised once per batch; package assembly refuses a request that cannot fit the selected profile before any model call and records the refusal as a named gap.
- **Done when:** a unit test assembles a batch of 12 rows over 60 evidence subjects and asserts the serialised request stays under the configured `max_input_tokens` estimate, and a second test shows an oversize package refused at assembly with a gap, not at the model call.
- **Refs:** `src/appsec_review/owasp_workbench/engine.py`, `src/appsec_review/owasp_workbench/assessment.py`, `tests/test_owasp_assessment_job.py`, run `2026-11-14-0003` `artifacts/owasp-workbench/finding-packages.json`.

### T-5003 — Dispatch OWASP validation only for rows with a supported obligation

- **State:** done (2026-11-21, 9e159ce52eb2a4dc1bb63a7257362c89ce8a8cf8; verified at 9841059dd380eac50f12fdf0002e1fa82787aff9)
- **Area:** review
- **Why:** F2 of `docs/reviews/owasp-process-review-2026-11-14.md`: `partition_work` dispatches every applicable or conditional row (`engine.py:324-326`), `run_batch` returns `terminal_state: "failed"` when nothing is ready because the worker status is `missing_evidence` (`assessment.py:409-414,488-490`), and the job logs `OWASP_WORKER_STARTED` with a model profile and counts the batch as failed (`job.py:211-216,241-244,343`). Run `2026-11-14-0003`: three batches, three `failed` workers, zero model calls; the operations doc tells operators cell failure is a scoped gap when nothing failed.
- **Scope:** partition only rows with at least one `supported` obligation; record the rest under `non_dispatch_dispositions` with the payload reason; keep `failed` for worker or provider failures.
- **Done when:** a unit test with a component whose rows have no supported obligation produces no `OWASP_WORKER_STARTED` event, no failed batch and a non-dispatch disposition per row.
  The real job fixture retains per-row non-dispatch reasons without worker starts, model calls
  or false failed counts. Only ready batches consume the batch cap; unlaunched rows remain
  unresolved. Verification and explicit baseline exclusions are recorded under T-5156.
- **Refs:** `src/appsec_review/owasp_workbench/engine.py`, `src/appsec_review/owasp_workbench/assessment.py`, `src/appsec_review/jobs/job_owasp_control_assessment/job.py`, `docs/operations/owasp-control-assessment.md`.

### T-5004 — Make the OWASP job declare, read and report only what it uses

- **State:** open
- **Area:** pipeline
- **Why:** F3 and F4 of `docs/reviews/owasp-process-review-2026-11-14.md`: the CONTRACT mirrors the whole tags manifest (26 producers, about 110 requirements, `datasets.py:39-330`) because `accept_manifest` opens and receipts every embedded shard (`retrieval/core.py:388-389`) while the resolver keeps only `UPSTREAM_INDEXES` producers (`owasp_workbench/evidence.py:21-24,107-109`); `tests/test_consumes_parity.py:57-66` cements the mirror. The commit `1f40f7aa` fix was necessary but widened CONSUMES to producers the job never uses. Terminal statuses are string literals and unit gaps are free text (`job.py:124-125,244,285,292,349,376,383`), without `strict_gaps=True`; the job sits in the legacy list in `tests/test_gap_contract.py:19`.
- **Scope:** `accept_manifest`/`RetrievalCore` take a producer and index selection so only shards the resolver uses are opened and receipted; the CONTRACT shrinks to those producers and the parity test becomes a declares-what-it-opens test; statuses come from `interchange.ProducerStatus`, named gaps are `interchange.producer_gap` records with `strict_gaps=True`, and the job leaves the legacy free-text list.
- **Done when:** unit tests show the claim pins only the producers whose shards were opened, a read receipt exists for each, the handoff `terminal_status` is a `ProducerStatus` member, every gap is a `producer-gap/1` record, and `tests/test_gap_contract.py` no longer lists the job.
  Audited K03 is repaired through `9841059dd380eac50f12fdf0002e1fa82787aff9`: strict
  producer-gap controls and selected payload/custody reads replace the whole-manifest payload
  scan. The declared surface is 22 possible producers and 66 requirements, including explicit
  custody dependencies. Admission/availability remains distinct from actual read receipts;
  the stronger historical wording equating all claim pins with actual reads is not asserted here.
  Default unfiltered verification remains unchanged. Selected root/store/Core reads enforce
  current grants, exact publication and source custody, endpoint closure and isolated caches.
  Authenticated control identities precede named metadata discovery, including cold consumers;
  excluded payload aliases and unverified size allocations are rejected before payload reads.
  No new publication format, grants or operator operation was introduced.
- **Refs:** `src/appsec_review/jobs/job_owasp_control_assessment/datasets.py`, `src/appsec_review/jobs/job_owasp_control_assessment/job.py`, `src/appsec_review/owasp_workbench/evidence.py`, `src/appsec_review/retrieval/core.py`, `tests/test_consumes_parity.py`, `tests/test_gap_contract.py`, `docs/architecture/job-interchange.md`.

### T-5005 — Fingerprint OWASP shards with the guidance bundle the model actually received

- **State:** done (2026-11-21, 9e159ce52eb2a4dc1bb63a7257362c89ce8a8cf8; verified at 9841059dd380eac50f12fdf0002e1fa82787aff9)
- **Area:** review
- **Why:** F5 of `docs/reviews/owasp-process-review-2026-11-14.md`: `build_packages` composes a bundle whose task carries the full obligations and pins it on every package (`job.py:183-191`); its hash feeds the finding-package shard fingerprint and the global fingerprint (`job.py:302-304,330-332`), but `investigate` composes a second bundle with `proof_obligations: [VERSION]`, sends that one and keys the reuse receipt on it (`assessment.py:110-124,153-156,207-209`). The bundle a worker saw is discoverable only through `OWASP_MODEL_ATTEMPT` events, never through the published fingerprints.
- **Scope:** compose once per batch and role in `build_packages`, carry the pinned identity into `investigate`, and fingerprint shards with the identities actually sent.
- **Done when:** a unit test asserts the bundle sha256 recorded in the model receipt equals the one pinned on the package and in the shard fingerprint.
  Actual per-batch/per-role composition, pinning and model-boundary receipts agree with the
  published fingerprints. Blinded reviewer input and role/batch/tamper refusals are preserved.
  This fixes provenance; it does not claim the old mismatch caused stale model reuse.
- **Refs:** `src/appsec_review/jobs/job_owasp_control_assessment/job.py`, `src/appsec_review/owasp_workbench/assessment.py`.

### T-5006 — Carry OWASP verdict dispositions into leads and stop projecting unassessed rows into packages

- **State:** open
- **Area:** review
- **Why:** F6 and F10 of `docs/reviews/owasp-process-review-2026-11-14.md`: `satisfied` needs reviewer agreement but `not_satisfied` does not, and `lead_eligible = bool(observations)` (`assessment.py:440-441,455,479`); `indexing/products.py:1189-1194` makes a row eligible under `independently_assessed`, `dissent`, `pending` or `unresolved`, so a disputed or unreviewed adverse verdict becomes an `owasp_control` lead with the model's severity riding along. Separately, the `control_evidence` query set on run `2026-11-14-0003` held 277 facts, all `not_assessed` (273) or `cannot_verify` (4), and each of the 1,124 review packages carried five such entries as context for a C/C++ target.
- **Scope:** either require `independently_assessed` for lead eligibility or carry the disposition into the lead so ranking down-weights `dissent`/`pending`; project only dispatched or lead-eligible rows into package context and keep unresolved rows in the coverage ledger.
- **Done when:** unit tests show a `dissent` verdict is not ranked as an independently assessed lead, and a package assembled over a component with only `not_assessed` rows carries no `control_evidence` context entries.
- **Refs:** `src/appsec_review/owasp_workbench/assessment.py`, `src/appsec_review/indexing/products.py`, `src/appsec_review/review/lead_families.py`, `src/appsec_review/jobs/job_review_data_indexing/job.py`.

### T-5007 — Reconcile OWASP documentation, role text and tool advertisement with the code

- **State:** done (2026-11-21, 9e159ce52eb2a4dc1bb63a7257362c89ce8a8cf8; verified at 9841059dd380eac50f12fdf0002e1fa82787aff9)
- **Area:** review
- **Why:** F7, F8, F9 and F11 of `docs/reviews/owasp-process-review-2026-11-14.md`: `pipeline/guidance/registry.json` describes `independent_reviewer` and `control_assessor` tasks the job does not give them (the reviewer is blinded and assesses afresh, `assessment.py:113-117`); `docs/operations/owasp-control-assessment.md:48` says the closed parser rejects missing keys while `config/owasp.py:36-40` defaults two of them; the `parser_versions` table lacks `owasp-proof-obligations/2` and `owasp-complete-source-subjects/1` and nothing asserts TOML versions match the code constants; the artifact listing (`:104-105`) does not match the files under `artifacts/owasp-workbench/`; and `query_owasp_workbench` is advertised in every `workbench_reference` and the datasets route while `review/capability.py:36-37,47` excludes it from the tools a worker can call (0 of 3,227 retrievals on run `2026-11-14-0003`).
- **Scope:** reword the two role records; mark the optional keys and add the two versions to the settings table; assert TOML/constant parity in `_validate_config` or a unit test; list the real artifact files; document the workbench as application-side and route package references through `query_precomputed query_set=control_evidence` only.
- **Done when:** a unit test asserts the configured parser version strings equal the code constants; the docs checks pass; no package `workbench_reference` names a tool outside `IN_PROCESS_TOOLS`.
  Existing parser-version parity remains tested. Role text describes a fresh blinded assessment;
  optional settings and actual artifact files are documented, and package references distinguish
  worker `query_precomputed` from application-side `query_owasp_workbench`. No tool grant widened.
- **Refs:** `pipeline/guidance/registry.json`, `docs/operations/owasp-control-assessment.md`, `src/appsec_review/config/owasp.py`, `src/appsec_review/review/capability.py`, `src/appsec_review/jobs/job_owasp_control_assessment/datasets.py`, `docs/architecture/owasp-control-workbench.md`.

### T-5008 — Collation pass: facet-tag first-party units before hunting and route the review on the tags

- **State:** in-progress
- **Area:** review
- **Blocks:** T-5002 · T-5003 · T-5006
- **Why:** Review workers receive a lead menu, unit-wide context and retrieval tools, never a statement of what a unit is for; every cell re-infers "this is a client-facing authentication endpoint that takes network input and keeps session state" from a slice, and mostly does not. The only role classification that exists runs inside the OWASP workbench (`src/appsec_review/owasp_workbench/engine.py:29-108`, `characterize_components`) on inputs the catalog and tagging jobs leave empty: on smoke-cpp run `2026-11-14-0003` the `components` payload held only `root`, `manifest` and `component_id`, the `tags` index held 55 `lang:*` and 1,131 gap tags, the single component was classified with no roles at `low` confidence, and `docs/reviews/owasp-value-review-2026-11-14.md` (branch `owasp-value`) recommends moving classification into security tagging as tags every consumer reads. User decision (2026-11-14): a collation pass before hunting classifies code by facet tags (for an authentication endpoint: auth, client facing, user tainted, networked listener, session management, rpc), and the hunt is routed on them.
- **Scope:** (1) extend the closed tag vocabulary (`src/appsec_review/jobs/job_security_tagging/taxonomy.py`, the pinned vocabulary and capability-rules files) with facets `role` (auth, session, authorization, input-parsing, serialization, crypto, storage, logging, config, build-glue, test), `exposure` (client-facing, internal, operator-only, build-time), `trust` (user-tainted, partner-tainted, trusted, none), `mechanism` (networked-listener, rpc, http, ipc, file, cli), `asset` (credentials, session-tokens, pii, keys, money) and `state` (stateful, cache, persistent-store), each assignment carrying a basis and an evidence span as the taxonomy requires; (2) a deterministic collation step after security tagging and before package assembly that assigns facet tags per first-party unit and file from catalog facts, build receipts, symbol and syntax indexes, graph entry/sink classes, protocol and framework library use, and README/docstring text, published as a `tags`-family shard; (3) an optional, bounded, recorded model pass (one call per first-party unit, closed schema, every claim citing a source line or a deterministic tag; off by default under a typed setting) that fills `role`, `asset` and a one-paragraph stated purpose; (4) consumers: the unit context carries the unit's facet tags and purpose once, hunt packages derive tag-driven obligations (an `auth` + `client-facing` + `user-tainted` unit gets authentication, session and input-handling obligations), persona and stack routing and lead admission read the facets, the OWASP workbench reads the tags and deletes its own classifier, and a target class per component (web_api, mobile, cli, library, build_tooling, test_only) gates OWASP applicability; (5) documentation: an architecture page for the collation pass and updates to `docs/operations/security-tagging.md`, `docs/operations/inference-security-review.md` and `docs/operations/owasp-control-assessment.md`. Tags are routing data, never evidence: a claim still cites source lines, and a wrong tag may only misroute.
- **Done when:** unit tests show (a) a fixture unit with an HTTP route handler reading a request body and a session store gets `role:auth`, `exposure:client-facing`, `trust:user-tainted`, `mechanism:http`, `state:session` with a basis and evidence span each, and a CLI `main` reading argv gets `mechanism:cli`, `trust:user-tainted`, `exposure:operator-only`; (b) the hunt package for the first unit carries the derived obligations and its unit context carries the tags and purpose; (c) the OWASP applicability step classifies a `lang:cpp` + `mechanism:cli` component as not applicable with tag citations and the HTTP unit as `web_api`, with the workbench's own classifier removed; (d) the taxonomy hash and `tests/test_skill_separation.py` still pass; and a cpp smoke review publishes facet tags for every first-party file, which the user checks against the smoke fixture's known file purposes.
- **Refs:** `src/appsec_review/jobs/job_security_tagging/` (taxonomy, producers, job), `src/appsec_review/owasp_workbench/engine.py`, `src/appsec_review/review/packages.py` (`_Assembler.hunts`, unit context), `src/appsec_review/review/units.py`, `src/appsec_review/guidance/routing.py`, `pipeline/guidance/registry.json`, `docs/reviews/owasp-value-review-2026-11-14.md`, `docs/reviews/owasp-process-review-2026-11-14.md`, T-5002, T-5003, T-5006, T-165. Branch `collation-pass` (2026-11-14): stages 1 to 4 implemented per `docs/architecture/collation-pass.md` (design; vocabulary and `collation.collate_facets`; consumers and the OWASP target-class gate; the recorded model pass, off by default). Remaining: the cpp smoke review check of the published facets against the fixture's file purposes, and carrying the model-pass purpose into the unit context.

### T-5009 — Project only assessed, subject-bound OWASP rows into control_evidence and package context

- **State:** done (2026-11-21, 9e159ce52eb2a4dc1bb63a7257362c89ce8a8cf8; verified at 9841059dd380eac50f12fdf0002e1fa82787aff9)
- **Area:** review
- **Why:** Change 1 of `docs/reviews/owasp-value-review-2026-11-14.md` (F10): on smoke-cpp run `2026-11-14-0003` the `control_evidence` precomputed set held 277 facts, all `not_assessed` (273) or `cannot_verify` (4) without a subject, and five of them were copied into each of the 562 review packages (7.9 MB; 21 % of hunt-package bytes and 62 % of lead-package bytes), each saying no reviewed proof procedure exists. Reproduced on run `2026-11-16-0005` (2026-11-16): 277 `cannot_determine` rows were projected; after the tag-discovery fix such rows are `unsupported_missing_evidence`/`cannot_determine` and `_build_control_evidence` still projects them as partial facts, now with a named `assessment_unavailable` gap (T-5009) until this lands.
- **Scope:** `indexing/products.py` `_build_control_evidence` skips rows whose `control_status` is `not_assessed` or whose obligations are empty; `review/packages.py` scopes `control_context` by component and source id.
- **Done when:** a fixture control-result shard with 273 `not_assessed`, 4 subject-less `cannot_verify` and 1 `not_satisfied` row with a subject yields 1 fact; a package for that subject's file carries 1 entry and a package for another file carries 0.
  `control_evidence/5` excludes unassessed/unsupported/undispatched/subjectless rows while the
  full coverage ledger and counted omissions remain. Real downstream fixtures retain only
  assessed context bound to the component and resolved primary subject source, never an unrelated
  file. Verdict-disposition policy remains separate under T-5006.
- **Refs:** `src/appsec_review/indexing/products.py`, `src/appsec_review/review/packages.py`, `src/appsec_review/jobs/job_review_data_indexing/job.py`; T-5006 (verdict dispositions), T-5008 (target-class gate).

### T-5010 — Publish per-component languages and frameworks from the target catalog

- **State:** open
- **Area:** topology
- **Why:** Change 4 of `docs/reviews/owasp-value-review-2026-11-14.md`: the `components` payload on run `2026-11-14-0003` held only `root`, `manifest` and `component_id`, so every classifier downstream (OWASP, routing, the T-5008 collation pass) starts from nothing the catalog already knows.
- **Scope:** `job_target_catalog` publishes `languages` (with file counts) and `frameworks` (from manifests and lockfiles via `cataloging.py` ecosystem detection) in each `components` entity payload; schema and dataset declaration updated.
- **Done when:** the topology monorepo fixture yields a Python component with `languages: [{python: n}]` and `frameworks: [flask]`, and a C component with `frameworks: []`; the components index shard validates.
- **Refs:** `src/appsec_review/jobs/job_target_catalog/`, `src/appsec_review/jobs/cataloging.py`, T-5008.

### T-5011 — Attach routed ASVS controls as control_gap hunt obligations for web and API components

- **State:** open
- **Area:** review
- **Why:** Change 6 of `docs/reviews/owasp-value-review-2026-11-14.md` (the proposed home of the model call): for `web_api` components the standalone assessor and blinded reviewer duplicate what the hunt lane's red, blue, verifier and judge cells already do, with their own evidence packages (F1), pools (F12) and Python-only recognisers; the hunt package of a tagged entry-point unit can carry the control's obligation instead and be reviewed with the same syntax and graph tools as everything else. Note (2026-11-16): the per-language alternative (T-5013) was taken for C and C++ on branch `owasp-cpp`, so the standalone assessor path now also serves `target:network-service` C/C++ components; this item still decides the `web_api` route path and the remaining languages.
- **Scope:** for components the T-5008 target class marks `web_api`, package assembly attaches the routed ASVS control's obligation (invariant, prerequisites, criteria from `owasp_workbench/obligations.py`) to hunt packages of units tagged `surface:entry:http-*`; the red cell's turn contract gains a `control_status` field; the judge's accepted claim carries the control id; the workbench records the outcome as a `control-result` row. The standalone assessor path stays for the four Python procedures until this path is proven on `smoke-python`.
- **Done when:** a hunt package for a route unit carries exactly one control obligation and its serialised request stays under the configured input budget; an accepted `not_satisfied` claim produces a `control-report/1` row with `path:lines`; a unit without an entry tag carries no control obligation.
- **Refs:** `src/appsec_review/review/packages.py`, `src/appsec_review/owasp_workbench/obligations.py`, `src/appsec_review/jobs/job_inference_security_review/teams.py`, `src/appsec_review/guidance/routing.py` (`hunt_panel`), T-5008, T-5002.

### T-5012 — Publish a control-report projection and render the OWASP section of the final report

- **State:** open
- **Area:** review
- **Why:** Change 7 of `docs/reviews/owasp-value-review-2026-11-14.md`: the final report has no OWASP section to receive a result, and `control-results.json` holds matrix rows rather than developer-facing findings (section 5 of the review lists what a result must contain: control id, first-party `path:lines`, verdict, agreement, what to change). Reproduced on run `2026-11-16-0005` (2026-11-16): the handoff recorded 277 matrix rows and no report section; the ledger now carries `partially_applicable` with `admitted_chapters` for `target:network-service`, which this projection must render as one coverage sentence.
- **Scope:** the workbench publishes a `control-report/1` projection with exactly the `satisfied`/`not_satisfied` rows (control, subject `path:lines`, verdict, reviewer agreement, change) plus one coverage line per applicable family and one not-applicable sentence naming the basis tags; `reporting/` renders it and nothing else from the workbench.
- **Done when:** a result set with one `not_satisfied` and 276 other rows renders one finding line and one coverage sentence; a `not_applicable` ledger renders one sentence naming the basis tags.
- **Refs:** `src/appsec_review/jobs/job_owasp_control_assessment/`, `src/appsec_review/reporting/`, `docs/operations/final-report.md`, T-5008.

### T-5013 — Per-language OWASP subject recognisers (alternative to T-5011, not in addition)

- **State:** open
- **Area:** review
- **Why:** Change 10 of `docs/reviews/owasp-value-review-2026-11-14.md`: the four proof procedures recognise Python route decorators, SQL calls and password checks only (`owasp_workbench/subject_selection.py`), so no target this host reviews reaches a model call; if the hunt-lane path (T-5011) is rejected, the recognisers need the other languages. Progress (2026-11-16, branch `owasp-cpp`): C and C++ taken first for the `target:network-service` class of run `2026-11-16-0005`: ten recogniser families in `owasp_workbench/c_subjects.py` (input entry, command/format/copy sinks, allocation size, memory release, file path, session state, log sink, error path), nineteen reviewed C/C++ procedures in `c_procedures.py` for V1/V2/V5/V7/V16, language-aware `procedure_for`, chapter-derived control roles in `standards.py` (the ingested catalogs carry none), and a failed cell now leaves `cannot_verify` rows; offline replay of that run (`target:network-service` simulated, host target root) selects 60 complete C/C++ subjects at the evidence cap, dispatches 19 controls in 3 batches and 19 packages across three cells, and names the other 62 admitted controls `unsupported_missing_evidence: no C/C++ recogniser for this control` where the base dispatched nothing. The other languages in Scope remain open.
- **Scope:** route decorators, SQL calls and password checks for Java, JavaScript/TypeScript, Go, PHP, Ruby and C# in `subject_selection.py`, each with the subject acceptance tests extended per language. Open only if T-5011 is not taken.
- **Done when:** `tests/unit/job_owasp_control_assessment/test_subject_selection.py` covers each added language with a positive and a negative fixture.
- **Refs:** `src/appsec_review/owasp_workbench/subject_selection.py`, T-5011.

### T-5014 — Partition OWASP independent review into cells and build the evidence resolver once

- **State:** open
- **Area:** review
- **Why:** F12 and F13 of `docs/reviews/owasp-process-review-2026-11-14.md`: one `independent_review` unit reviews all batches serially, rebuilding an `EvidenceResolver` and re-accepting the manifest per batch (`job.py:247-270`), while the Dagster pool `owasp_verification = 2` suggests parallel work; `evidence.py:134` reaches into `RetrievalCore._database`.
- **Scope:** partition verification into cells like validation, or set the pool to 1 and build the resolver once; expose a public `RetrievalCore.payload(identity, shard)` and use it.
- **Done when:** a unit test shows one resolver and one manifest acceptance per unit of work; no OWASP module names a private `RetrievalCore` member.
- **Refs:** `src/appsec_review/jobs/job_owasp_control_assessment/job.py`, `src/appsec_review/owasp_workbench/evidence.py`, `src/appsec_review/retrieval/core.py`, `src/appsec_review/orchestration/dagster/adapter.py`.

### T-5015 — Repair plans force a job whose dataset contract widened and revalidate its descendants

- **State:** open
- **Area:** pipeline
- **Why:** T-162 made an added dataset or input a compatible contract change, but `plan_repair` (`src/appsec_review/runtime/repair.py`, the `compatible_dataset_change` branch) only accepts it when the changed job is already decided `RUN`; when the planner would reuse the accepted attempt it refuses with "dataset contract of <job> changed but its accepted attempt would be reused". On smoke-cpp run `2026-11-14-0005` the fault-15 fix added one declaration to `job_codeql_analysis`; the in-place repair was refused, and `--force-from job_codeql_analysis` produced an admissible plan of 5 `RUN` and 37 `INVALIDATE` decisions, discarding every downstream job instead of revalidating the unchanged ones (T-161), so the recovery cost the same as a fresh run and the run was restarted from the top. (The comparison itself also had to be fixed first: recorded JSON lists versus live tuples, `ecc73ff0`.)
- **Scope:** when `compatible_dataset_change` holds and the job is decided `REUSE`, the planner converts the decision to `RUN` with a recorded reason ("dataset contract widened") rather than refusing; descendants of a job forced this way (or by `--force-from`) follow the T-161 path (`REVALIDATE`, reused at dispatch when every pinned producer is equivalent) instead of blanket `INVALIDATE`; `review-recover.sh` gains `--force-from <job>` so the operator path does not need a hand-run `plan-repair`.
- **Done when:** unit tests in `tests/test_repair_admission.py` show (a) an added dataset on a job that would be reused yields an admissible plan with that job `RUN` and its unchanged descendants `REVALIDATE`, (b) `--force-from` on a mid-graph job yields `RUN` for it and `REVALIDATE` (not `INVALIDATE`) for descendants whose pins are unchanged, and (c) the operator script accepts `--force-from`; a smoke run repaired in place after a declaration-only fix resumes at the changed job.
- **Refs:** `src/appsec_review/runtime/repair.py` (`plan_repair`, `compatible_dataset_change`), `src/appsec_review/runtime/resume.py` (REVALIDATE), `scripts/review-recover.sh`, `docs/operations/recovery-repair.md`, T-161, T-162, run `2026-11-14-0005` plan `test/tmp/plan-0005-force.json` (host-local).

### T-5016 — Graph quality scorecard: first-party AST and symbol indexes cross-checked against CodeQL

- **State:** open
- **Area:** graph
- **Why:** Run `2026-11-14-0005`, the first with a C/C++ CodeQL scope, published 9,516 graph facts (1,526 call sites, 44 dataflow paths all in `src/request.cpp` and `src/synthetic.cpp`, 121 flow summaries, 6,675 guards, 571 sinks) but every fact carries `cross_check.state = not_covered, producers: []` and the load step recorded no secondary shard: the clangd symbol shard holds 63 symbols (6 first-party) for a 54-file unit, the tree-sitter shards hit their 20,000-node cap on vendored code (first-party nodes 252, 268 and 3,386), and SVF and the CPG job have never executed. The cross-check (`graph-cross-check/1`: `SAME_AS`, `CONTRADICTS`, `DERIVED_FROM`, `secondary_only`) therefore compared nothing, and nothing measures whether the extracted call edges and flows are right. CodeQL analysed all 54 files (46 vendored), about 20 minutes of the run.
- **Scope:** (1) scope tree-sitter, clangd and the CodeQL query suites and graph export to first-party files by the T-165 dispositions (vendored code stays in the CodeQL database so calls resolve, and vendored symbols appear only as callee boundaries), recording the exclusion as counts; (2) attach the first-party tree-sitter and clangd shards (and SVF when it runs) to the CodeQL scope so the cross-check runs; (3) publish a per-run graph quality scorecard: per first-party function, call edges by producer with agreement, CodeQL-only and secondary-only counts; dataflow paths by producer with endpoints; correlation states (bridged, broken, partial); sink classification coverage; rendered in the report coverage section; (4) the smoke targets as the proving case, scored by the user against the answer key.
- **Done when:** unit tests show a scope whose tree-sitter and clangd shards cover its first-party files gets `cross_check.state` of `agreed`/`disagreed` with `producers` named, never `not_covered`; the node budget is spent on first-party files first and vendored exclusion is counted; the scorecard document validates against a closed schema and names every first-party function once; a cpp smoke run's scorecard lists the 44 paths with their producers and the user scores them.
- **Refs:** `src/appsec_review/graph/crosscheck.py`, `src/appsec_review/jobs/job_code_graph_index/job.py`, `src/appsec_review/jobs/job_tree_sitter_ast/`, `src/appsec_review/jobs/job_cpp_symbol_index/`, `src/appsec_review/jobs/job_codeql_analysis/planning.py`, `docs/operations/code-graph-index.md`, T-165, T-5017, run `2026-11-14-0005` `data/indices/graph/`.

### T-5017 — Classify network output sinks and make dataflow-path sink classification agree with sink sites

- **State:** open
- **Area:** graph
- **Why:** On run `2026-11-14-0005` all 44 CodeQL dataflow paths are published ineligible with `unclassified_sink`, although the sink-site shard classifies 562 of 571 sinks (`memory_write` 485, `format_string` 47, `allocation_size` 24, `path_access` 4, `command_execution` 2) and leaves only `send` (7) and `write` (2) unclassified. Either the paths end in the network-output sinks the catalog does not know, or the path-level classification does not reuse the sink-site classification; both make the only first-party flows the review has unusable as direct leads.
- **Scope:** add `network_output` (and `file_write` if distinct) sink classes to `rules/codeql-graph-export/catalog.json` for `send`, `sendto`, `write`, `fwrite` and their C++ stream equivalents; classify a dataflow path by its sink site's classification (one rule, one place) so the two never disagree; recompute the pack hashes the catalog change requires.
- **Done when:** a unit test over the run's exported rows shows every path whose sink site is classified is eligible, `send`/`write` sinks classify as `network_output`, and the catalog schema and hash tests pass; on the next cpp smoke the paths in `src/request.cpp` are eligible leads.
- **Refs:** `rules/codeql-graph-export/catalog.json`, `src/appsec_review/graph/catalog.py`, `src/appsec_review/graph/correlate.py`, `src/appsec_review/graph/normalize.py`, `docs/operations/code-graph-index.md` (analyzer sinks), T-5016.

### T-5018 — Configurable cppcheck profile: turn style, performance and portability checks off by default

- **State:** open
- **Area:** scanners
- **Why:** cppcheck runs with a fixed `--enable=warning,style,performance,portability` (`src/appsec_review/jobs/job_evidence_collection/adapters.py:248`). On the cpp smoke it produced 553 observations, 330 of them `unusedStructMember` and 74 `variableScope`, none a security signal; T-167 filters them out of the lead menus after the fact, but they are still scanned, normalised, indexed, counted in coverage and shown as observations. User decision (2026-11-14): allow a custom cppcheck override and use it to turn style issues off.
- **Scope:** a typed `[jobs.job_evidence_collection.steps.source_sast.tasks.cppcheck_scan.settings]` (or the scanner catalog entry) with `enable` (list of cppcheck check classes), `suppressions` (ids) and `extra_args` (allow-listed flags), validated at load and frozen per run; the shipped default is `enable = ["warning"]` with `performance`, `portability`, `style` and `information` off; the adapter builds argv from the setting and records the effective argv in the tool receipt; an operator may widen it per host or per target through the configuration layers only.
- **Done when:** unit tests show the adapter argv follows the setting, an unknown class or disallowed flag is refused at load, the default enables `warning` only, and the receipt records the argv; the next cpp smoke shows the cppcheck observation count without the style families.
- **Refs:** `src/appsec_review/jobs/job_evidence_collection/adapters.py`, `appsec-review.toml` (`cppcheck_scan`), `containers/catalog.toml` (tool-cppcheck), `docs/operations/evidence-collection.md`, T-167.

### T-5019 — Smoke-run verification harness: did the run do the right thing and produce the right things

- **State:** open
- **Area:** testing
- **Why:** Runs now reach the review and publish data, but nothing checks a completed smoke run against what the fixture planted except the user reading the report. The smoke guide repository holds the answer key (never read by an agent); the run holds leads, packages, claims, verdicts, dependency findings, CodeQL paths and OWASP rows. User direction (2026-11-14): now that data is coming in, start verifying that it did the right thing and produced the right stuff.
- **Scope:** a `scripts/smoke-score.py` (or `appsec-review smoke-score`) that takes a completed run and an answer key the user supplies on the command line, and reports per planted item (true-positive code, true-positive dependency, fixed code, fixed dependency, false positive, high-complexity function): was it a lead, in scope, packaged, claimed, confirmed by the judge, reported, with the citing lines; plus the counts the smoke guide defines (precision/recall over planted items, time per job, model calls, budget use) and the structural checks that need no key (every first-party file appears in a unit, every planted file has facet tags under T-5008, no vendored lead, CodeQL paths eligible). Output is a document under the run and a one-screen summary; it never changes the run.
- **Done when:** the scorer runs against run `2026-11-14-0005` (or its successor) with the cpp answer key supplied by the user and produces the per-item table and the structural checks; unit tests cover the scorer with a synthetic run and key; `docs/operations/test-targets.md` documents its use.
- **Refs:** `docs/operations/test-targets.md` (section "Scoring a smoke run"), `~/smoke-work/tools/answer-key-schema.md` (host-local), `src/appsec_review/reporting/smoke_score.py`, `scripts/smoke-score.py`, `docs/schemas/smoke-score.schema.json`, `tests/unit/reporting/test_smoke_score.py`, T-134, T-5008, T-165, T-5016, T-5017. Harness delivered 2026-11-14 on branch `smoke-score`; the structural-only run against `2026-11-14-0005` wrote `data/verification/smoke-score.json`. Open until the user runs it with the cpp key and confirms the per-item table.

### T-5020 — Repair the five review unit tests broken by merge debt on main

- **State:** done (2026-11-14, `scope.py` `evidence_map` ordering + review test/fixture repairs)
- **Area:** testing
- **Why:** On main at `54fa8c9b` (after merging first-party-scope, package-context, owasp-value and collation-pass) five unit tests fail independently of any run fix, each at HEAD with and without the fault-16 change: `tests/unit/review_behavior/test_contract_and_view.py::test_central_bounds_reach_the_real_package_settings` pins `RANK_RULE` `/3` and `ASSEMBLY_RULE` `/13` (now `/4` and `/14`); `tests/unit/review_behavior/test_handler_wiring.py::test_real_assembly_handler_supplies_original_core_and_preserves_cutoff_sources[lead|hunt]` stubs `collect_leads` with a lambda that does not accept the T-167 `filters` keyword; `tests/review/test_packages.py::test_reassembly_and_shuffled_inputs_are_byte_identical` differs at one byte of the admission record; `tests/review/test_scope.py::test_swapped_manifest_blocks_acceptance` expects `manifest integrity mismatch` but acceptance now raises `accepted index set failed verification: target evidence integrity mismatch`. The `tests/review/test_packages.py` and `tests/review/test_units.py` cases also take 35-45 s each on a loaded host, over the 10 s unit limit.
- **Scope:** fix each assertion against the behaviour that is now correct (or the behaviour, where the test is right), keeping the assertions meaningful; find why the reassembly byte differs; make the slow package/unit cases faster or narrower without weakening them.
- **Done when:** `tests/unit/review_behavior`, `tests/review/test_packages.py`, `tests/review/test_scope.py`, `tests/review/test_units.py` pass shuffled with `-n 4`, and no case in them is over 10 s on an idle host.
- **Refs:** T-165, T-167, T-5000, T-5008, commits `6f792d04`, `c53039a3`, `54fa8c9b`.

### T-5021 — Make the evidence-collection job unit test fast and green again

- **State:** done (2026-11-15, T-113 `job_evidence_collection` walk; 17 GB `data/feeds/osv` host-feed copy replaced with `write_osv_feed`, 98 unit cases in ~6–10 s)
- **Area:** testing
- **Why:** `tests/test_evidence_collection_job.py::test_job_has_explicit_dispositions_and_reuses_only_successful_tool_checkpoints` runs the whole job graph twice and takes 103 s at `ba7d1fb8`, 126 s on `graph-quality` (`5d0586dd`) and 202 s on the merged main (`1c144707`), ten to twenty times the 10 s unit limit; under `-n 4` the file no longer finishes inside a 300 s window, which read as a hang during the 2026-11-15 integration. It also fails on every tree (`tool-shellcheck` terminal_status is not `FAILED`), as does `test_job_refuses_dispatch_without_graph_target`; both are in the baseline failure list, not merge regressions.
- **Scope:** fix the two assertions against the behaviour that is now correct; split the long case so each unit test exercises one disposition or reuse path with the heavy job dispatch faked at the container boundary; find what each merged change added to the per-run cost (the T-5016 disposition resolution and the T-5018 profile parsing both run at config load).
- **Done when:** the file passes alone and under `-n 4 --shuffle-seed=<seed>` with every case under 10 s on an idle host; the two failing cases are green with their assertions intact.
- **Refs:** T-113, T-5020, T-5016, T-5018, `tests/unit/job_evidence_collection/`, `tests/integration/job_evidence_collection/test_evidence_collection_graph.py`, `src/appsec_review/jobs/job_evidence_collection/job.py`. Root cause of the 103–202 s wall clock: `fixture()` copied `ROOT / "data/feeds/osv"` (17 GB host feed directory) per test into `tmp_path` before driving `GraphRunner` four times; replaced with a synthetic `write_osv_feed` zip snapshot and direct unit-handler tests under `tests/unit/job_evidence_collection/` (all 98 unit cases finish in 6–10 s total, 0 cases >10 s).

### T-5022 — Dependency intelligence: native resolution proposals fail the response contract and the recordings cannot say why

- **State:** open
- **Area:** pipeline
- **Why:** On smoke-cpp run `2026-11-14-0005`, `job_dependency_intelligence` was the longest job (1644 s, 1030 declared gaps) and 79 of its 177 model calls failed identically: `expected exactly one appsec-review/native-dependency-resolution-proposal/1 JSON object, found 0` (raised by the transport parser, `src/appsec_review/inference/claude_cli.py`, from the native resolution task in `src/appsec_review/jobs/job_dependency_intelligence/resolution.py` and `inference.py`). Each failed call's recording under `data/inference-recordings/job_dependency_intelligence/` holds `request`, `error`, `key`, `origin` and `sequence` but no reply text, stop reason or usage, so the run cannot show whether the worker answered with prose, a fenced block, several objects, a truncated reply or nothing. The smoke targets plant true-positive and fixed dependency findings that this resolution feeds; until it works, dependency recall in the T-5019 scorer stays near zero and about 27 minutes and 85 model calls per run are wasted.
- **Scope:** (1) on a schema failure the inference recording retains the raw reply text (bounded), the stop reason and the provider usage, and the job's gap names the failure class, so a failed proposal is diagnosable from the run; (2) reproduce one recorded request offline against the recorded prompt and runtime skill, identify why no object is returned (prompt shape, output budget, fencing, multi-object replies, model refusing on an empty candidate list), and fix the contract, the guidance or the budget in the typed configuration, not in free-form prompt text; (3) stop re-asking: a proposal that fails twice for the same candidate set is one recorded gap, not 79 calls; (4) do not read the smoke answer key; the recorded requests from `runs/2026-11-14-0005` are the fixture.
- **Done when:** unit tests show a schema-failing reply is recorded with its text, stop reason and usage, and that a repeated failure for the same candidate set is bounded; a replayed 0005 request yields exactly one valid proposal with the fixed guidance or budget; the next cpp smoke shows the job's failed-call count near zero and its wall clock well under the 1644 s baseline.
- **Refs:** `src/appsec_review/jobs/job_dependency_intelligence/resolution.py`, `inference.py`, `native_inference_runtime.py`, `src/appsec_review/inference/claude_cli.py`, `src/appsec_review/inference/recording.py`, the registered runtime skill for the native resolution task in `pipeline/guidance/registry.json`, `runs/2026-11-14-0005/data/inference-recordings/job_dependency_intelligence/` (host-local), T-5019, T-5001. Root cause (2026-11-15, offline from the 0005 recordings): all 79 failed replies were complete proposal objects without a `schema` field (55 fenced, 24 bare, every `stop_reason` `end_turn`, none truncated, empty or refused); the task prompt never named `schema` as a field, only the repair instruction did, which is why 67 of 73 first-attempt failures passed on the retry. Fixed by the parser accepting the exact proposal field set, the task guidance naming the `schema` field, the evidence allowlist no longer offering `"None"`, schema failures recording `failure_class`, `stop_reason`, `usage` and `raw_response_truncated`, a per-unit candidate-set memo and the typed `inference_failure_limit`. Fixtures: `tests/fixtures/dependency_intelligence/t5022/`; tests in `tests/test_claude_cli_inference.py`, `tests/test_model_recording.py`, `tests/unit/job_dependency_intelligence/test_dependency_intelligence.py`. Still open until the next cpp smoke confirms the failed-call count and wall clock. Also seen in 0005 and not addressed here: six resolution and several curation calls ended in `ExecutionLimit: model_token_cap` because the CLI counts thinking tokens in `output_tokens` against `max_output_tokens = 4000`.

### T-5023 — Right-size red-team cell budgets: the lead lane spent its token cap on thinking and retrieval and raised no claim

- **State:** open
- **Area:** review
- **Why:** On smoke-cpp run `2026-11-15-0002` the lead lane sent 24 packages to 144 red-team analyst cells (`claude-haiku-5-5`, `reasoning = "high"`, `max_output_tokens = 8000`): 134 cells ended `timed_out` with the gap `cell_budget_exceeded:cell_token_cap` (`src/appsec_review/review/cells.py:461`), 10 finished, none raised a claim, and `lead_accounting` marks every lead `unaccounted`. The recordings (`data/inference-recordings/job_inference_security_review/`, 603 worker turns over 339 cells) show why: 1 to 6 turns per cell (median 2), a median of 4,794 output tokens per cell and up to 28,095, 89 percent of all output tokens are thinking, and 592 of 611 recorded actions are `retrieve` (`expand` 930 requests, `query_code_graph` 765, `query_syntax` 447, `read_excerpt` 283, `query_observations` 283); only 19 turns reached `final`. The cap is spent before the analyst commits to anything, so the lane's result is structurally valid and useless. Budget right-sizing was deferred until measured (2026-11-14); this is the measurement. Run `2026-11-15-0003` (per-call limits raised to 128000/32000) confirms the structural side: 496 cells, 38 `succeeded`, 71 `invalid` (62 `final_result_rejected`, 8 `model_output_unparseable`), 451 `timed_out`, of which 405 carry `cell_budget_exceeded:job budget exhausted (None)` because 686 turns had spent 5.1M output tokens (about 7.4k per turn) against the 6M job ceiling; the job budget was raised to 48M output tokens in `dbfb3415`. The exhaustion gap prints `(None)`: `reserve_call` refuses on known usage plus reservations and liabilities while `usage_exhausted()` reports known usage only, so the refused cell names no ceiling. The lanes still produced 12 claims (9 lead, 3 hunt); 4 judge cells ran, 4 of 7 judge results were `timed_out`.
- **Scope:** decide and set, in the typed configuration only: the per-cell token cap relative to the worker's `max_output_tokens`, the reasoning level for first-pass analysts (high reasoning on Haiku consumed the cap thinking), a turn cap per cell and a retrieval-request cap per turn so a cell must conclude, and whether the first turn should be a bounded `final`-or-`retrieve` decision with the package evidence already in hand (T-5000 unit context). Record the per-cell budget use in the lane result (turns, output tokens, thinking tokens, retrieval requests, outcome) so the next run shows the effect without reading recordings; the smoke-score scorer (T-5019) reads those counts.
- **Done when:** unit tests show a cell that exceeds the turn or request cap ends with a `final` decision or a named gap rather than a token-cap timeout, and the lane result carries per-cell budget counts; the next cpp smoke's lead lane shows a majority of cells reaching `final` and the planted true positives yielding claims, with the `timed_out` count a small minority.
- **Refs:** `src/appsec_review/review/cells.py`, `src/appsec_review/review/cell_retrieval.py`, `appsec-review.toml` (`jobs.job_inference_security_review` lanes, workers, budgets), `test/acceptance/smoke-capacity-overlay.toml`, run `2026-11-15-0002` `steps/lead_review/tasks/teams/ledger.jsonl` (host-local), T-5000, T-5019, T-5024.

### T-5024 — The expand retrieval tool raises KeyError inside red-team cells and the ledger keeps no traceback

- **State:** done (2026-11-15, claim-identity branch: `cells._expand` tracked the planned identities instead of reading `identity` from queued graph sub-requests; tool errors now record the normalized request and the failing frames in the receipt and the failure site in the gap reason; the no-`tool_error:expand` check waits for the next cpp smoke)
- **Area:** review
- **Why:** On run `2026-11-15-0002` 42 lead-lane cells recorded `tool_error:expand:KeyError` (39) or `tool_error:expand:LookupError` (3) as coverage gaps: a retrieval the analyst was granted crashed instead of answering, and the cell spent its turn on nothing. `expand` is the analysts' most used tool (930 requests in the lead lane). The gap record (`appsec-review/gap/1`) holds only the reason string, so the missing key, the request parameters and the stack are not in the run; `expand_plan` (`src/appsec_review/review/cell_retrieval.py`) builds typed sub-requests from a logical identity (`find`, `query_code_graph` modes, `trace`), and the identity kinds it handles are a fixed set.
- **Scope:** reproduce from a recorded `expand` request on 0002 (the worker-turn recordings carry the request parameters), fix the lookup (an identity kind or label the plan does not handle, or a fact missing an expected field), and make a tool error inside a cell record the tool, the normalized request and a bounded traceback in the gap record so the next one is diagnosable from the run; the cell should continue with the error shown to the model as a denied request (`corrected_shape`) rather than losing the turn.
- **Done when:** unit tests cover the failing identity or label through `expand_plan` and the tool dispatch, and a forced tool exception yields a gap with tool, request and traceback fields; the next cpp smoke shows no `tool_error:expand` gaps.
- **Refs:** `src/appsec_review/review/cell_retrieval.py` (`expand_plan`), `src/appsec_review/review/capability.py` (`EXPAND_TOOL`, `EXPAND_SCHEMA`), `src/appsec_review/review/cells.py`, run `2026-11-15-0002` `steps/lead_review/tasks/teams/ledger.jsonl` and `data/inference-recordings/job_inference_security_review/` (host-local), T-5023.

### T-5025 — Cluster lead units by enclosing symbol and sink line so one defect becomes one review package

- **State:** in-progress
- **Area:** review
- **Why:** On run `2026-11-15-0004` the use-after-free write in `session_touch` (session.cpp:33-34) arrived as four lead packages and the `popen` command injection in `handle_request` (request.cpp:136-137) as four more, one per tool observation (CodeQL, clang analyzer, cppcheck, sanitizer) of the same sink. Each package ran up to `red_per_team` × `max_rounds` red cells and up to `lead_max_claims_per_package` claims, so one defect spent up to 36 red cells and produced 16 claims; the identity fold (`claim/3`) merges the claims afterwards but the cells are already spent, and no cell saw the four tools agreeing.
- **Scope:** (decision D13 of `docs/architecture/review-protocol-v3.md`, 2026-11-16: the whole enclosing function when graph facts place both leads, the line window otherwise) in `packages.assemble_packages` (`src/appsec_review/review/packages.py`), group admitted lead observations by (path, enclosing symbol) and then merge observations whose resolved sinks lie within a short configured line window of each other or share a `sink_site` identity into one package whose `lead_menu` carries every observation and every tool's CWE hypothesis and whose basis fingerprints all of them; apply the same grouping to hunt units so lane B gets one package per enclosing symbol (or per file for symbol-less units), never one per tool observation; keep per-observation lead accounting (`lead_entries`, `lead_accounting`) so every tool observation still records an outcome; leave ungroupable observations as packages of their own. Package identity, cell reuse basis and the package manifest change, so this is a job-boundary change under `.claude/skills/add-a-job-contract/SKILL.md`.
- **Done when:** a unit test assembles two observations from different tools on one sink into one package with both leads in its menu, two observations a few lines apart in one function into one package, and sinks in different functions into separate packages; lead accounting still names every observation; the next cpp smoke shows at most one lead package per (symbol, line window) and at most one hunt package per symbol (run `2026-11-15-0005` declared 24 lead and 52 hunt packages for five source files), and the red cells per distinct defect fall accordingly.
- **Refs:** `src/appsec_review/review/packages.py` (`assemble_packages`, `enclosing_functions`), `src/appsec_review/review/claims.py` (`FOLDED_KINDS`, `claim/3`), `docs/architecture/inference-security-review.md` (lane A packages, R7), run `2026-11-15-0004` `steps/packages/tasks/assemble_lead_packages/lead-packages.json` (host-local), T-5023, T-5024.

### T-5026 — Repair the drifted end-to-end publish test in test_review_guidance_execution

- **State:** open
- **Area:** testing
- **Why:** `tests/test_review_guidance_execution.py` imported `prepared` without its session fixture `_prepared_template`, so its 13 round, variant-seed and scheduling tests errored at fixture lookup on every run (confirmed on 61601aa3) and no one saw that `test_bounded_rounds_publish_end_to_end_without_live_models` had drifted: it loads `prepared.tmp/review/appsec-review.toml`, which the fixture never writes; writing one there fails `begin_attempt` because the copied run and its upstream handoffs are bound to the template's configuration (`run is already bound to a different configuration`, then `target evidence integrity mismatch` once the binding is removed). The import is fixed in the claim-identity change; 12 tests run again and the end-to-end case is the one still red.
- **Scope:** give the test a run whose configuration it can own: either have `prepared` (or a sibling fixture) copy the template run together with a configuration whose `runs_dir` is the per-test copy and re-pin the upstream handoffs' `resolved_config_sha256`, or run the end-to-end case against the session template with a `JobRunner` built from the template configuration and a fresh `run_id`; keep it under 10 s or move it to the integration tier with a declared budget.
- **Done when:** the test passes alone and under `-n 4 --shuffle-seed`, exercising every `TOPOLOGY` unit including `hunt_review.teams` after `lead_review.teams`, and `tests/conftest.py` lists no new test over 10 s.
- **Refs:** `tests/test_review_guidance_execution.py::test_bounded_rounds_publish_end_to_end_without_live_models`, `tests/review/test_team_handler.py` (`_prepared_template`, `prepared`), `tests/fixtures/inference_review/acceptance.py::write_config`, `src/appsec_review/runtime/runner.py::_bind_configuration`, T-5020.

### T-5027 — Coalesce telemetry event fsyncs so lane units stop spending a fifth of their wall time in fsync

- **State:** in-progress
- **Area:** review
- **Why:** `observability.events` (`src/appsec_review/observability/events.py`, `append`) opens the events log, writes one record and `os.fsync`s it under the telemetry lock for every event. On run `2026-11-15-0005` one lane unit's `OPERATION_PROGRESS` record counted 22,903 `telemetry.fsync` phases costing 1,303 s off-CPU (plus 361 s in `storage.fsync`) within a 109-minute window, about a fifth of the unit's wall time, and the lock serialises every team's cells behind each other's fsync.
- **Scope:** decided 2026-11-15: records stay write-through under the existing kernel lock (other processes read `pipeline.jsonl` as control state: `RUN_STARTED`, completion receipts, error state; a per-process batch buffer failed 149 unit tests across the Dagster completion and definitions, worker-adapter and metrics files on that contract, so batching was rejected), and the per-record fsync goes: only error, failure and stop records fsync as they are written, and every log a process touched is fsynced once at exit (`events.sync_all`). The lock is held for a write and a flush only, so the `telemetry.lock_wait` phase shrinks with it. The record schema, sequence numbering, `event_id` derivation and the recovery path do not change. Measure the phase totals before and after on a lane unit.
- **Done when:** a unit test appends many progress events and shows one fsync per flush interval with every record readable and sequence-ordered after a simulated crash mid-buffer; a cpp smoke lane unit's `telemetry.fsync` count falls by at least an order of magnitude with no change to the events the reports read.
- **Refs:** `src/appsec_review/observability/events.py`, `src/appsec_review/observability/spans.py` (`telemetry.fsync`, `telemetry.lock_wait`), `src/appsec_review/storage/atomic.py` (`storage.fsync`), run `2026-11-15-0005` `attempts/attempt_0001/logs/events.jsonl` (host-local), T-5001.

### T-5028 — Adjudicate each claim identity once and stop re-running timed-out red cells at full cost

- **State:** open
- **Area:** review
- **Why:** Rounds already stop when a package's accepted state is stable (`rounds.stable_rounds_required`), but adjudication is per package: once `claim/3` folds the same defect's proposals from several packages to one id, each package still runs its own blue, verifier and judge cells for that id (run `2026-11-15-0005` lead lane: 8 CWE-416 claims, 12 judge verdicts, 40 blue and 21 verifier cells on 24 packages). Red cells that time out (35 of 165 lead red cells) are re-run under `retry.retry_on_timeout` at the same model, effort and timeout, so a package whose question the model cannot answer in time spends its whole retry budget producing nothing. Per-cell durations are not yet measured; the first step is a per-role duration distribution from `data/inference-executions/` of a finished smoke run.
- **Scope:** first, a small read-only script under `scripts/` that reports per-role cell duration quantiles, timeout and invalid counts per package from a run's ledger and inference-execution records; then, (a) before launching blue/verifier/judge cells for a claim id that another package or lane has already adjudicated in this attempt, reuse that adjudication (recorded as a relation, with the reusing package's own evidence request if its entities differ) instead of re-running the cells; (b) make the timeout retry policy typed: a timed-out red cell retries at most once, at a reduced reasoning effort or a narrower task prompt chosen in configuration, and a second timeout records a worker gap and releases the team. (c) bound the cell itself: a cell must go final by its fourth turn and the cell token cap drops to what a bounded answer needs (run `2026-11-15-0005` cells reached 6 turns, 20 queries and 78,000 output tokens before the cap ended them with nothing); both caps stay in the central TOML. Model, effort, timeout and retry counts stay in the central TOML.
- **Done when:** the script exists and its output for run `2026-11-15-0005` is recorded in the task doc; a unit test shows two packages proposing one claim id producing one adjudication with both packages citing it; a unit test shows a red cell timing out twice recording one gap and no third launch; the next cpp smoke's lane wall time falls with the same or more adjudicated claim ids.
- **Refs:** `src/appsec_review/jobs/job_inference_security_review/teams.py` (`_run_rounds`, `run_team`, `_team_body`), `src/appsec_review/config/inference_review.py` (`rounds`, `retry`, `teams`), `src/appsec_review/review/claims.py` (`claim/3`), run `2026-11-15-0005` `steps/lead_review/tasks/teams/ledger.jsonl` (host-local), T-5024, T-5025.

### T-5029 — Admit only critical and high leads to lane A; unknown severity enters through an assessment or becomes a named gap

- **State:** in-progress
- **Area:** review
- **Why:** Run `2026-11-15-0005` spent 49 model-hours and 35.6M output tokens on five source files. Its lane A already admitted only 24 leads (11 reported high, 13 assessed high), but the policy `lanes.lead_admission = ["critical", "high", "unknown"]` and its validator ("must admit unknown") meant every unknown-severity lead without a triage assessment would enter the full red, blue, verifier and judge treatment on a larger target. The user's decision (2026-11-15): review only critical and high; unknown is never treated as low, so it is assessed, and an unassessed lead is a named gap.
- **Scope:** `lanes.lead_admission = ["critical", "high"]` in `appsec-review.toml`; the validator requires critical and high and no longer requires unknown; `review.packages.assemble_packages` records every unassessed unknown lead as a `lead_admission` skipped gap and `residual_coverage: unassessed_unknown` on the manifest (schema enum widened), while the lead still reaches lane B through its unit; docs and config tests follow.
- **Done when:** the config and package tests pass with the new policy, `docs/architecture/inference-security-review.md` states the effective-severity rule, and the next cpp smoke's manifest shows the gap entries for its unassessed unknown leads with the lane A membership audit passing.
- **Refs:** `src/appsec_review/config/inference_review.py` (`LaneSettings.__post_init__`), `src/appsec_review/review/packages.py` (`admission_reasons`, `assemble_packages`), `docs/schemas/review-package-manifest.schema.json`, `src/appsec_review/review/lead_triage.py`, run `2026-11-15-0005` `steps/packages/tasks/assemble_lead_packages/lead-packages.json` (host-local), T-5030, T-5031.

### T-5030 — Gate the hunt lane on admitted leads and bound its share of the review

- **State:** open
- **Area:** review
- **Blocks:** T-5034
- **Why:** On run `2026-11-15-0005` the hunt lane took 50 of the target's 53 units (`hunt_max_units = 50` is "everything" on a small target), ran 618 hunter attempts for 106 that succeeded, spent 15.9M output tokens (45% of the run) and 5.4 hours of wall time, and most hunted units had no admitted lead at all. Redefined 2026-11-16 by `docs/architecture/review-protocol-v3.md` section 4 (decisions D20 to D25): hunting is a **campaign** of frontier-model agents, not a lane of unit cells, and this entry is its producer job (migration step M3). The title is kept for the id; the gate it names is replaced by the campaign's budget and partition.
- **Scope:** `job_model_hunting`: a producer job that runs `N` campaign cells (the cell runtime with a wall deadline and token budget instead of the turn cap), each with a mission from the profile, the source index, the retrieval catalog over MCP under a `CellCapability` scoped to its **area** plus one hop, and a live known-findings feed of admitted scanner leads and filed hypotheses; hypotheses are filed incrementally as `tool_observation` entities of family `model_hypothesis` (provisional authority, citations that must resolve, redacted statement, no severity) into an accepted shard; the campaign stops on the first of `Y` triage-accepted hypotheses, the budget, or a declared coverage confirmed by the **receipt-derived coverage ledger** (files, functions and entry points read per area against the area's attack-surface functions, untouched functions named); areas are partitioned attack surface first, then components with admitted leads, then the rest; `lead_families` gains the family, its obligations and the producer decision; the job declares its dataset, topology edge and contract under `.claude/skills/add-a-job-contract/SKILL.md`; the TOML holds `hunting.agents`, `findings_target`, `deadline_minutes`, `token_budget`, `coverage_floor`, the model profile and the partition rule; `scripts/cell-outcomes.py` reports hypotheses filed, triage-accepted, admitted and verified, agent-hours, coverage per area and yield (verified findings per agent-hour).
- **Done when:** unit tests cover the stop conditions (findings target counts triage-accepted only, budget, coverage with the ratio computed from receipts and a declaration alone refused), the partition and feed, the observation shape and refusal of an unresolvable citation; the cpp smoke campaign closes on a stop condition, its hypotheses enter review as leads, the coverage ledger names what was not read, and the yield number is in the job result.
- **Progress:** 2026-11-16: the planner and the plan landed on branch `hunt-planner` as the first piece: `hunt_planner` role and
  `hunt_campaign_plan` task (lean bundle, tool-free, one repair turn), `hunting-campaign-plan/1` schema, `review/hunt_plan.py`
  (deterministic bounded brief from accepted data, validation with refusal-then-salvage of unknown ids, completeness,
  agent clamping, `not_reached` areas, fallback gap `hunt_plan_unavailable:<code>`), the `packages.plan_hunt_campaign`
  task, plan-ordered hunt selection with `campaign_area` on every hunt package and named unit gaps, `settings.hunting`
  and the `planner` model profile, `scripts/cell-outcomes.py` reporting the planner. Not done: the campaign cell runtime
  (deadline and token budget, incremental filing), the receipt-derived coverage ledger, the `model_hypothesis` producer.
- **Refs:** `docs/architecture/review-protocol-v3.md` (section 4, D20 to D25, step M3), `src/appsec_review/review/cells.py`, `src/appsec_review/review/capability.py`, `src/appsec_review/retrieval/` (the MCP catalog), `src/appsec_review/review/lead_families.py` (`OBSERVATION_PRODUCERS`), `scripts/cell-outcomes.py`, T-5025, T-5028, T-5029, T-5031, T-5034.

### T-5031 — Design triage-first, incremental and distributed review for million-line targets

- **State:** in-progress
- **Area:** review
- **Why:** The review's wall time scales with packages × roles × rounds × retries, and packages scale with tool observations. Run `2026-11-15-0005` needed 445 minutes and 49 model-hours for five files (66 minutes of tooling, 330 minutes of lanes at 16 teams, 40 minutes of post-processing) and failed at the dossier step. The intended targets are games of millions of lines whose CodeQL analysis alone takes six hours; at today's per-package cost the lanes would take months, and a six-hour CodeQL run cannot sit on every review's critical path.
- **Scope:** a design document under `docs/architecture/` that decides, with the user: (1) triage-first review, where cheap clustering and one bounded triage cell select the few hundred packages that receive the full team and the rest get a single bounded cell or a tool-only disposition recorded as coverage; (2) per-function packages with hard cell caps and a round budget per package (T-5025, T-5028); (3) a tooling phase cached per target snapshot and re-run only for changed files, so CodeQL, builds and indexing are inputs to a review rather than part of it; (4) one shared package queue served by teams on several hosts, with cell memoization by fingerprint reused across runs and hosts, and lanes that rebalance. Each decision names its job-contract changes under `.claude/skills/add-a-job-contract/SKILL.md` and its measurement from `scripts/cell-outcomes.py` and `scripts/smoke-score.py`.
- **Done when:** the design document is reviewed by the user, each accepted decision has its own TODO entry with a measurable target, and the first of them is in progress.
- **Refs:** `docs/architecture/review-protocol-v3.md` (the design, 2026-11-16), `docs/architecture/inference-security-review.md`, `docs/architecture/review-package-contract.md`, `src/appsec_review/jobs/job_inference_security_review/teams.py`, `src/appsec_review/review/cells.py` (memoization), run `2026-11-15-0005` `data/verification/cell-outcomes.txt` and `smoke-score.txt` (host-local), T-5025, T-5027, T-5028, T-5029, T-5030.

### T-5032 — Repair the lead-coverage audit tests: the secret fixture yields no secret lead and job_dependency_intelligence lacks a lead decision

- **State:** open
- **Area:** testing
- **Why:** On main `102a111c` (2026-11-15) four tests in `tests/review/test_lead_coverage.py` fail: `test_every_job_that_publishes_tool_observations_is_decided` finds `job_dependency_intelligence` deriving `tool_observation` entities (`derive(EntityKind.TOOL_OBSERVATION`, since T-5022's native resolution work) with no entry in `lead_families.OBSERVATION_PRODUCERS`, and the three secret-family tests find no `secret` lead in the fixture built with `secrets=True` (`collect_leads` yields none, so `_secret_package` unpacks nothing). Both are pre-existing on `origin/main`; neither is caused by the admission-policy change, which only updated the lane-settings assertion in the same file. `tests/review/test_package_view.py::test_hunt_view_labels_the_unit_leads_sinks_and_entries` also fails on `102a111c` (the graph fixture now yields more than one `native-main` hunt package where the test unpacks exactly one) and belongs to the same repair.
- **Scope:** decide and record the lead decision for the dependency-intelligence observations (a lead family or a non-lead reason with the gap it records), and find why the gitleaks fixture row no longer becomes a `secret` lead (the fixture builder, the `secret_scanner` producer selector or the family rule) and fix the owning side; keep the secret-redaction tests green.
- **Done when:** `tests/review/test_lead_coverage.py` passes alone and under `-n 4 --shuffle-seed`, and the lead-coverage audit document still names every observation producer.
- **Refs:** `tests/review/test_lead_coverage.py`, `src/appsec_review/review/lead_families.py` (`OBSERVATION_PRODUCERS`, `collect_leads`), `src/appsec_review/jobs/job_dependency_intelligence/job.py`, `tests/fixtures/inference_review/builder.py` (`secrets=True`), `docs/reviews/lead-coverage-audit.md`, T-5022.

### T-5033 — Run the analyse-then-verify measurement review on the cpp smoke target with the roles reduced by configuration

- **State:** in-progress
- **Area:** review
- **Blocked by:** T-5024, T-5025, T-5027, T-5029
- **Why:** Review protocol v3 (`docs/architecture/review-protocol-v3.md`, decisions D8 to D11) replaces the red, blue, verifier and judge teams with analyse, verify, decide. Before any code moves, one review run with the roles reduced by configuration measures what the adversarial layer was buying: findings and cost side by side with the clean run on the same target and overlay (D17). Brought forward on 2026-11-16 by the user: run 0006 (the old shape with the first repairs) was stopped after 445 minutes of lanes, and the reduced configuration is applied to run 0007 together with the code repairs, trading attribution of the two for a run of the right size; the lanes run in parallel again.
- **Scope:** a profile or overlay-independent configuration change for one run only: `teams.red_per_team = 1`, `teams.blue_per_team = 0`, the adjudication judge disabled through its role setting, `rounds.max_rounds = 1`; same target, overlay and model as the clean run; landed between runs (a configuration commit kills an active run). Compare with `scripts/cell-outcomes.py`, `scripts/smoke-score.py` (structural) and the adjudicated claim lists; record the comparison in a task doc under `docs/tasks/` that names this id.
- **Done when:** the comparison table exists (claims by state, confirmed findings matched by site, cell attempts, model-hours, output tokens, wall time per lane), and D8 to D10 are each confirmed or revised in the design document from it.
- **Refs:** `docs/architecture/review-protocol-v3.md` (sections 5 to 8), `appsec-review.toml` (`[jobs.job_inference_security_review.settings.teams]`, `.rounds`, `.roles`), `scripts/cell-outcomes.py`, T-5028, T-5031.

### T-5034 — Remove lane B from the inference review once the hunting producer exists

- **State:** open
- **Area:** review
- **Blocked by:** T-5030
- **Why:** Review protocol v3 step M4: with hunting a producer of `model_hypothesis` observations (T-5030), the hunt lane, its allocation and its cross-lane seed path duplicate what intake A already does for every lead. No run may have both a hunt lane and a hunting producer, so M3 and M4 land in one release.
- **Scope:** remove `hunt_review.teams`, `packages.assemble_hunt_packages`, `lane_allocation`, `lanes.lead_budget_share`, `lanes.hunt_max_units`, `lanes.hunt_max_claims_per_package`, the `cross_lane_seeds` supply and the `cross_package_and_cross_lane_variant_seeds_unavailable` gap; hunt packages become ordinary clustered packages of `model_hypothesis` leads; the lane document, ledger streams, adjudication inputs, reports and the operations docs follow; the topology, unit dependencies and `TOPOLOGY` tests change under the job-contract checklist.
- **Done when:** the review job has one lane, every reference to lane B in `src`, `pipeline`, `docs` and `tests` is gone or historical, and the cpp smoke completes with the hypotheses of the producer reviewed as leads.
- **Refs:** `docs/architecture/review-protocol-v3.md` (sections 4, 5, 7), `src/appsec_review/jobs/job_inference_security_review/{job,teams}.py`, `src/appsec_review/review/units.py`, `docs/architecture/inference-security-review.md`, T-5030, T-5031.

### T-5035 — Make the judge an escalation for disputed high and critical findings and the blue refuter opt-in

- **State:** open
- **Area:** review
- **Blocked by:** T-5033
- **Why:** Decisions D8 and D9 of review protocol v3, pending the measurement run: in run `2026-11-15-0005` 33 of 45 judge attempts were invalid and the blue refuters' answers did not move states, while agreement between analyst and verifier needs no judge.
- **Scope:** a typed routing setting that launches the judge only when the analyst's and the verifier's per-predicate positions conflict on a finding whose effective severity is at or above a configured level, with the blue refuter launched only when a target's profile enables it; the role records, ledger events and adjudication policy inputs are unchanged, and a finding that is not escalated records why.
- **Done when:** unit tests show the judge launched for a disputed high finding and not for an agreed or low one, the blue role absent unless enabled, and the next measured review's cell counts fall accordingly with no change in confirmed findings matched by site.
- **Refs:** `docs/architecture/review-protocol-v3.md` (D8, D9, step M5), `src/appsec_review/jobs/job_inference_security_review/teams.py` (`_team_body`, `route`), `src/appsec_review/config/inference_review.py` (`roles`, `teams`), T-5033.

### T-5036 — Retain a bounded redacted copy of an unparseable model reply and find why blue cells produce them

- **State:** open
- **Area:** review
- **Why:** In run `2026-11-15-0006`'s lead lane, 55 of 191 blue-refuter attempts ended `model_output_unparseable` ("the reply was not exactly one appsec-review/worker-turn/1 object"), against 3 verifier and no red attempts; most were fifth turns, where the cell requires a final answer. The recording layer keeps the parsed proposal of a successful reply but nothing of a reply that did not parse, so the cause (prose around the object, two objects, a truncated object at the output cap) cannot be read from the run.
- **Scope:** when a reply fails the single-object parse, record a bounded (first and last 2,000 characters), secret-redacted copy in the attempt receipt's turn record and a `model_output_unparseable` reason naming the parse failure (no object, several objects, truncated); then read the blue replies of the next run and fix the owning side: the blue task prompt if the model is writing prose, the output cap if replies truncate, or the parser if a reply with a trailing newline or fence is rejected.
- **Done when:** a unit test shows the bounded redacted copy and the specific reason in the receipt, and the next cpp smoke's blue `model_output_unparseable` count falls below the verifier's.
- **Refs:** `src/appsec_review/review/cells.py` (the turn parse and `model_output_unparseable`), `src/appsec_review/inference/recording.py`, `pipeline/prompt-fragments/roles/blue_team_refuter.md`, run `2026-11-15-0006` cell attempt receipts (host-local), T-5033, T-5035.

### T-5037 — Route a lead package to a specialist persona through the rule-to-CWE crosswalk when its leads carry no CWE

- **State:** done (2026-12-28, `persona-routing/2`; the taxonomy crosswalk maps standards to tags, not scanner rules to CWEs, so `review/lead_rules.py` reads the rule catalogues instead)
- **Area:** review
- **Why:** In run `2026-11-16-0002` six of the eight lead packages recorded `no_persona_coverage_matched` and ran under the generalist persona: `route_persona` uses only the first CWE of the menu's `rule_cwe` union, and CodeQL, clang-analyzer and cppcheck observations on this target carry `rule_cwe: []`, so a use-after-free package was reviewed without the memory-safety persona. In run 0005 the same leads ran under `parsing_deserialization`. The crosswalk that maps scanner rules to CWEs (`_taxonomy`, `crosswalk_tags`) already exists in the package assembly step but is not consulted by routing. CodeQL leads now carry the CWE of their rule tags or CERT rule; clang-analyzer leads and CERT rules without a CWE still have none.
- **Scope:** derive the package's CWE set from every menu lead's `rule_cwe` plus the crosswalk mapping of its `(scanner, rule_id)`, pass the full set to `route_persona` (owner by the most specific cover over all of them, not the first), record the basis, and keep the generalist with a routing gap only when no CWE and no tag matches; a unit test routes a CodeQL use-after-free lead without `rule_cwe` to `memory_safety_native`.
- **Done when:** the routing test passes and the next cpp smoke's lead lane records no `no_persona_coverage_matched` gap for a package whose leads the crosswalk can map.
- **Refs:** `src/appsec_review/guidance/routing.py` (`route_persona`, `owner`), `src/appsec_review/jobs/job_inference_security_review/teams.py` (`lead_cwes`), `src/appsec_review/jobs/job_inference_security_review/job.py` (`_taxonomy`, `crosswalk_tags`), run `2026-11-16-0002` lead ledger (host-local), T-5023.

### T-5038 — Find why a shared feed snapshot manifest no longer verifies after a run and keep replays of accepted reviews possible

- **State:** open
- **Area:** pipeline
- **Why:** Replaying `load_accepted_review` offline against run `2026-11-16-0003` (to diagnose the OpenVEX failure) failed in `verify_feed_receipt` with `shared artifact integrity mismatch: snapshots/sha256-9e3c02d8eb3c8774ece63b5c/manifest.json`, although the live OpenVEX step verified the same review minutes earlier. Either a shared feed snapshot manifest was rewritten in place after the run (the nightly `third_party_data_sync` failed at 19:00 UTC on 2026-11-15 and may have left a partial write), or the receipt binds a path whose bytes legitimately move. Either way an accepted review stopped being re-verifiable from its own run, which every post-run reader, including the operator's diagnosis, depends on.
- **Scope:** locate the snapshot (`runs/metadata` or the shared feed store), compare its current bytes and mtime with the receipt the run bound, and the sync job's write pattern (write-then-rename into a content-addressed path versus in-place update); make snapshot manifests immutable once a run has bound them (content-addressed, never rewritten), and add a unit test that a receipt-bound snapshot survives a later sync. Record what changed the file.
- **Done when:** `load_accepted_review` on a finished run verifies again after a later `third_party_data_sync`, with a test for the immutability rule.
- **Refs:** `src/appsec_review/storage/feed_provenance.py` (`verify_feed_receipt`, `_verify_snapshot`), `src/appsec_review/storage/shared.py` (`verify_reference`), `src/appsec_review/jobs/job_third_party_data_sync/`, run `2026-11-16-0003` (host-local), T-5001.

### T-5039 — Read build_outcome in the remaining language-build receipt consumers

- **State:** done (2026-11-20, 96ede4dfd80380b697efd3d57ce0444cc4dfbd67)
- **Area:** build
- **Why:** `src/appsec_review/jobs/build_outcome.py` separates the receipt's `terminal_status` (any named gap makes it `COMPLETED_WITH_GAPS`) from the typed `build_outcome` (`built`, `failed`, `not_run`). `job_debug_symbol_indexing`, `job_tree_sitter_ast.generated_sources` and the `BuildIterations` controller still decide "did the build run" from `terminal_status == "SUCCEEDED"`, so a built receipt flipped by provenance gaps (run 2026-11-16-0003: 17 `provenance_unavailable` gaps) reads as unbuilt and tree-sitter emits `generated_source_build_unsuccessful`.
- **Scope:** classify each reader in a code comment as a "products exist" question (switch to `build_outcome` through `build_outcome.build_succeeded`) or a "clean receipt" question (keep `terminal_status`); never widen enforcement, rejected artifacts stay rejected.
- **Done when:** each reader is classified and tested with a `COMPLETED_WITH_GAPS` / `built` receipt.
  Debug-symbol image association completed at `e9db4656b905f985262ded943a4b2a84d409ae6e`,
  within the 416-case main union: admitted built receipts retain exact image/user identity
  despite provenance gaps, without reading rejected artifacts.
  Remaining consumers introduced at `bc694c09`, with native closure enforcement completed and
  verified at `96ede4df`: main 165 passed/8.93 s and 79 passed/14.67 s, two workers,
  seeds 15043/15044, 244 distinct cases, no skips or slow cases.
  Artifact-indexing, project-build acceptance, post-build assessment, generated sources and
  build-iteration diagnosis distinguish built products from clean evidence. Reuse/recovery
  remain intentionally clean-only and partial receipts preserve original gaps and rejected data.
  The real artifact-index to debug-reader path verifies partial native products against exact
  non-rejected closure path/hash/role entries. Missing, changed or conflicting entries refuse
  publication; unrelated generated/source-only artifacts need no native closure.
  No native, integration, acceptance or live validation was performed.
- **Refs:** `src/appsec_review/jobs/build_outcome.py`, `src/appsec_review/jobs/job_debug_symbol_indexing/`, `src/appsec_review/jobs/job_tree_sitter_ast/generated_sources.py`, `src/appsec_review/jobs/build_iterations.py`, commit 7aa16cff.

### T-5040 — Render the language-build outcome and gap-class counts in the final and telemetry reports

- **State:** open
- **Area:** pipeline
- **Why:** no report surface shows a build line; "built, 17 provenance gaps" versus "completed with gaps" is only readable on the receipt, so a tech lead cannot tell a failed build from an unproven delivery.
- **Scope:** one build line per family in the executive and Markdown final reports and in the telemetry report: `build_outcome`, `terminal_status`, counts of gap records by `code`, artifacts catalogued versus rejected. Read it only through gate-bound or run-owned receipts.
- **Done when:** the reports show per-family outcome plus counts by gap code, with a unit test on a run-0003-shaped receipt.
- **Refs:** `src/appsec_review/reporting/executive_report.py`, `src/appsec_review/jobs/job_final_report_publication/`, `src/appsec_review/reporting/telemetry/`, T-5039.

### T-5041 — Attribute attack-chain cell telemetry to its own step

- **State:** open
- **Area:** review
- **Why:** `chains._run_cell` reuses `teams._run` with `step_id="hunt_review", task_id="teams"`, so composer, refuter and weakest-link cells are counted against the hunt lane in telemetry and in `scripts/cell-outcomes.py` (system review C14-F10, third point).
- **Scope:** pass the attack-chain step and unit ids into `_run` for chain cells; keep the ledger and receipts unchanged.
- **Done when:** `INFERENCE_REVIEW_CELL_COMPLETED` for a chain cell carries `attack_chains.<unit>` and the telemetry report lists chain cells under their own step.
- **Refs:** `src/appsec_review/jobs/job_inference_security_review/chains.py`, `docs/reviews/system-review-2026-11-13.md` C14-F10.

### T-5042 — Cover the attack-chain analyst in the guidance vocabulary parity tests

- **State:** open
- **Area:** testing
- **Why:** `tests/test_guidance_examples.py::ROLES` cannot list `attack_chain_analyst`: `_closed_sets` finds no enum in `chain-composer-result.schema.json` and the parity test asserts a non-empty closed set. A dedicated test validates the prompt's examples meanwhile, but the role is outside the parity rule that caught about 430 lost answers in run 2026-11-15-0005.
- **Scope:** let `_closed_sets` accept a role whose result schema has no enum, or give the composer result a closed vocabulary worth stating (for example the chaining-table predicate pairs), then register the role.
- **Done when:** the role is in `ROLES`, its examples validate there, and the dedicated test is removed.
- **Refs:** `tests/test_guidance_examples.py`, `pipeline/prompt-fragments/roles/attack_chain_analyst.md`, `docs/schemas/inference-security-review/chain-composer-result.schema.json`.

### T-5043 — Repair the pre-existing tests/test_final_report.py failures and its over-budget module fixture

- **State:** open
- **Area:** testing
- **Why:** at 293b3e8c (before the attack-chain and build-outcome changes) 27 of its node ids fail (`replacement attempt refused: historical worker stop state is unknown` 17 times, a reader test double missing `run_root`, `KeyError: 'possible_duplicates'`, topology and producer-digest set assertions) and its module fixture runs a whole scripted review at 110-145 s per test, far over the 10 s unit budget. Also `test_datasets_and_handoff_contracts_are_declared` pins the gate's `consumes` to five producers while the contract now derives fourteen.
- **Scope:** attribute each failure (stale fixture, runtime regression, environment), fix or re-pin, and split the scripted-review flow into an integration case with a declared time budget so the unit cases stay under 10 s.
- **Done when:** the file passes shuffled with `-n 4` and no unit case exceeds 10 s, or the heavyweight cases are declared integration with a budget.
- **Refs:** `tests/test_final_report.py`, `tests/test_openvex_inputs.py::test_rehashed_review_settings_cannot_disagree_with_semantic_review_hash` (same class of stale expectation), T-5032, T-5026.

### T-5044 — Capture native build outputs as accepted artifacts when target enforcement is unproven

- **State:** open
- **Area:** build
- **Why:** Run 2026-11-16-0004's language-build receipt has zero artifacts although `build/smoke_server`, `lib*.a` and every `*.o` exist in the workspace: `unknown_compiler_in_capture` (CMake's compiler-identification probes) moves them all to `rejected_artifacts`, so no artifact scanner (blint, syft, cve-bin-tool) sees them and the artifact index is empty, which also blocks `artifact_deployment` continuity.
- **Scope:** attribute the CMake probe invocations as bookkeeping (they are already excluded from outputs), prove the real compiler from the image profile, and keep rejection for genuinely unknown compilers; record the outcome as a provenance gap, never widen enforcement.
- **Done when:** the smoke_server executable and its objects appear in the accepted receipt of a cpp smoke run and `analyze.cve_bin_tool` reports the zlib match.
- **Refs:** `src/appsec_review/jobs/job_project_build/enforcement.py`, `src/appsec_review/jobs/job_language_build/job.py` (`apply_target_enforcement`), T-5039, T-5046.

### T-5045 — Bind lead admission accounting through the final publication gate for the executive dimension chart

- **State:** open
- **Area:** pipeline
- **Why:** the executive PDF's "Review coverage by security dimension" chart shows `not bound` for the scanner-leads series: the gate binds finding and lead packages but not `excluded-leads.json` or the lead-package manifest, and the report job reads nothing the gate does not bind.
- **Scope:** bind the review's admission accounting (excluded leads plus admitted lead packages) through the gate and map `rule_cwe` through `SECURITY_PREDICATE_CWE_ROLLUP` into the dimension axes; render admitted / observed per axis in the PDF and the Markdown table.
- **Done when:** the chart draws the third series on a cpp smoke run and the Markdown table shows the same counts.
- **Refs:** `src/appsec_review/reporting/executive_report.py` (`_dimension_blocks`), `src/appsec_review/jobs/job_final_publication_gate/`, `src/appsec_review/reporting/dimensions.py`.

### T-5046 — Report cve-bin-tool checker coverage gaps and scan static-library members

- **State:** open
- **Area:** scanners
- **Why:** a hand-run scan of the cpp smoke build products matched zlib 1.2.11 only: cve-bin-tool 3.4's checkers do not recognise the trimmed vendored bzip2 1.0.6 or lz4 1.9.1 copies, `.a` archives are rejected by its binary detection, and the linked executable drops the version strings; today that silence is indistinguishable from a clean scan.
- **Scope:** when the native SBOM lists a vendored library that no checker matched, record a named gap tying the inventory row to `no version-string checker match`; scan static-library member objects explicitly.
- **Done when:** a cpp smoke run shows one gap per unmatched vendored library and the object-level zlib match.
- **Refs:** `src/appsec_review/jobs/job_artifact_security_analysis/scanners.py`, `containers/tools/cve-bin-tool/`, T-5044.

### T-5047 — Curate native advisory vendor confidence and populate purl2cpe

- **State:** open
- **Area:** data
- **Why:** `native_advisories.py` rates a CPE vendor `canonical` when it equals the product, `<product>_project` or the product stripped of trailing digits, else `alternate_vendor`; under that rule `davegamble/cjson` (the upstream author) is alternate and `bzip2_project/bzip2` (a Rust crate) is canonical, and the snapshot's `purl2cpe` table is empty because the builder disables that source.
- **Scope:** a small curated CPE vendor alias table for the vendored-library population, or a populated `purl2cpe`, replacing the heuristic; keep every vendor/product on the record.
- **Done when:** the four cpp smoke libraries resolve to their upstream vendors with `canonical` confidence and the heuristic is gone or secondary.
- **Refs:** `src/appsec_review/jobs/job_dependency_intelligence/native_advisories.py`, `tools/cve-bin-tool/build_db.py`.

### T-5048 — Join CPE-range advisory facts to NVD first instead of requiring an OSV identity

- **State:** open
- **Area:** pipeline
- **Why:** `dependency_advisories` still reports `identity_mismatch: advisory is not present in the pinned OSV snapshot` for CVE ids OSV has no record of (every NVD-only vendored-library CVE), although the NVD, KEV and EPSS joins by CVE id succeed; the lead is complete but carries a spurious OSV gap.
- **Scope:** for facts with `match_basis: cpe-range`, resolve identity against the NVD snapshot first and treat OSV as supplementary.
- **Done when:** a cpp smoke run's zlib, bzip2 and lz4 leads carry no OSV identity gap.
- **Refs:** `src/appsec_review/indexing/products.py`, `src/appsec_review/review/advisories.py`.

### T-5049 — Index cve_range by product in the cve-bin-tool database build

- **State:** open
- **Area:** data
- **Why:** the native advisory lookup scans the 2.67 million `cve_range` rows per run (1.5 to 5 s) because the builder creates no product index.
- **Scope:** add `CREATE INDEX` on `cve_range(product)` (and `cve_severity(cve_number)`) in `build_db.py`; re-pin nothing else.
- **Done when:** the lookup's query time on the real snapshot is under 100 ms.
- **Refs:** `tools/cve-bin-tool/build_db.py`, `src/appsec_review/jobs/job_dependency_intelligence/native_advisories.py`.

### T-5050 — Corroborate header version macros and derive generic PURLs without a model plan

- **State:** open
- **Area:** pipeline
- **Why:** the header-literal rule fires only for roots the investigation plan reached, and the generic PURL is derived only in `apply()`: a candidate corroborated at discovery whose root is never investigated (no plan, model absent) gets no release and no PURL.
- **Scope:** a bounded deterministic selection of `*.h` under each native root when no plan exists, and PURL derivation in `run()` or `sbom.py` from `release` + `identity` with the same evidence rule.
- **Done when:** with `propose=None` the four cpp smoke libraries still publish versions and generic PURLs.
- **Refs:** `src/appsec_review/jobs/job_dependency_intelligence/investigation.py`, `sbom.py`.

### T-5051 — Tag the review-signal sink rules with CWEs and rank the CodeQL and clang format-string rows by impact

- **State:** open
- **Area:** scanners
- **Why:** `cpp-copy-length-not-bounded` and `cpp-banned-function-review` carry no CWE in the byte-pinned rule pack, so their admission rests on per-scanner rule-table rows added for the cpp smoke; `codeql/cpp/non-constant-format` and `clang-diagnostic-format-security` rule-table rows rank `medium` (a confidence judgement) while the catalog ranks CWE-134 high, so the site is admitted only through the semgrep/opengrep leads.
- **Scope:** add CWE tags to the rule pack (re-pin), drop the redundant rule-table rows, and decide whether the two format-string rows rank by impact.
- **Done when:** the two copy-length triage rows are redundant and a CodeQL-only CWE-134 lead is admitted on assessed severity.
- **Refs:** `rules/semgrep/`, `appsec-review.toml` (`triage.rules`), `docs/operations/lead-severity-triage.md`.

### T-5052 — Carry claim re-homing on the finding package and list unit symbols as package entities

- **State:** open
- **Area:** review
- **Why:** `rehomed_from`/`rehomed_to` live on the adjudication record, `merge.json` and the decision-audit text, not on the closed `finding-package` schema; and package entity lists hold file and observation ids while claim identities fold to `asr:symbol:` ids, so scope containment depends on resolving each symbol's path at merge time.
- **Scope:** add the re-homing fields to the finding package (re-pin the final-report schemas) and list the unit's symbols as package entities or fold claims to the file.
- **Done when:** a re-homed claim is visible in the final report and scope containment needs no path lookup.
- **Refs:** `src/appsec_review/jobs/job_inference_security_review/stages.py`, `src/appsec_review/review/adjudication.py`, `docs/schemas/inference-security-review/finding-package.schema.json`.

### T-5053 — Investigate the budget clock regression flake in the team-handler dispatch tests

- **State:** open
- **Area:** testing
- **Why:** `tests/review/test_team_handler.py::test_lane_dispatch_and_shared_reservations_follow_profile` fails intermittently under host load with `ExecutionContractError: budget clock regressed`; it passes alone and on an idle host.
- **Scope:** find the monotonic-clock assumption in `JobBudget` that a loaded host violates, and fix the budget or the fixture.
- **Done when:** the test passes with `-n 4` while a review run loads the host.
- **Refs:** `src/appsec_review/inference/budget.py`, `tests/review/test_team_handler.py`.

### T-5054 — Smoke scorecard follow-ups: chains, unmatched reports, key spans, table widths

- **State:** open
- **Area:** testing
- **Why:** the scorecard records only the count of planted `chains`; reported findings outside the planted items are not scored against precision per axis; fixed-code items carry their introducing commit's span (FX-C2 lines 19-29 overlap TP-C3's line 28 in the tagged head); and the funnel and key tables leave 18 overfull boxes under 8 pt per PDF.
- **Scope:** score planted chains against `final-report.json` attack chains; assign unmatched reported findings an axis from their predicate; prefer the function range over `introduced_span` for fixed items or fix the key; shorten table headers.
- **Done when:** a v1.1.0-keyed run scores its chain pair and the PDF renders without overfull boxes.
- **Refs:** `src/appsec_review/reporting/smoke_score.py`, `smoke_scorecard.py`, `~/smoke-work/cpp/answer-key.json` (host-local).

### T-5055 — Decide a distinct model for independent verification so ship-block and chain verification can complete

- **State:** done (2026-12-16, feat/audit-remediation — distinct blue_team_refuter and independent_verifier models in profiles/prod.toml and fast-triage profiles; builds on 0f849cdb)
- **Area:** review
- **Why:** every role resolves to `claude-cli/claude-haiku-5-5`, so `verification.require_distinct_model_for_ship_blocking` publishes every ship-blocking finding as `ship_blocking_pending_distinct_verification`, and the attack-chain weakest-link verifier is never launched (`independence_not_established`), which leaves every chain `insufficient_evidence` (run 2026-11-16-0005: 3 chains composed, 3 refuters succeeded, 0 verifiers launched).
- **Scope:** owner decision: a second model profile for `independent_verifier` (and the chain weakest-link verifier), or relax the distinct-model requirement for this target class; then one run to confirm the labels change.
- **Done when:** a cpp smoke run publishes a confirmed finding as `ship_blocking` and a chain as `qualified_supported` or better.
- **Refs:** `appsec-review.toml` (`models`, `roles.independent_verifier`, `verification`), `profiles/prod.toml`, `profiles/fast-triage.toml`, `profiles/copilot-fast-triage.toml`, `src/appsec_review/review/attack_chains.py` (`independent`), `src/appsec_review/jobs/job_inference_security_review/chains.py`, `tests/unit/config/test_fast_triage_profiles.py` (`7d12e097a`).

### T-5056 — Attribute the remaining pre-existing unit failures outside T-5043

- **State:** open
- **Area:** testing
- **Why:** failing on main before today's changes: `tests/test_scanner_normalization.py::test_parser_identities_are_bumped_and_distinct_per_scanner` (all five adapter parser identities are `undeclared`), `tests/unit/job_inference_security_review/test_handlers.py` (fixture sets `lead_admission=("high","unknown")`, refused by the validator: 2 failed, 4 errors), three secret-lead tests in `tests/review/test_lead_coverage.py` (`not enough values to unpack`), and `tests/test_media_asset_inputs.py::test_job_never_launches_catalogers_on_media_and_records_each_artifact`.
- **Scope:** attribute each (stale fixture, runtime regression, environment), fix or re-pin, and keep each under 10 s.
  Additional baseline test case:
  `tests/review/test_package_view.py::test_hunt_view_labels_the_unit_leads_sinks_and_entries`
  raises “too many values to unpack” where the fixture expects one `native-main` hunt.
  CBMC peer `5107d2b3-93c5-40ce-8509-e937f656e1e4` reports 35 CBMC cases passing and an affected
  sweep of 209 passes/1 failure; selectively restoring the `b9aad27b` versions of `packages.py`
  and `package_view.py` still failed. That initial experiment was not a full exact-base
  reproduction. The priority-scale owner subsequently confirmed the failure on unchanged
  `d492b21b0d7736441a1cb41ca728a6f534235d62`: 1 failed in 4.14 s, with eight hunts (seven
  operation hunts and one fallback). Commit `100dfd75fdeb5e0b0cb4f34341691e970cac7454`
  repairs that expectation by selecting the fallback explicitly and checking all seven operation
  hunts and their source labels. The combined six-file main selection passed 134 cases in
  33.54 s, two shuffled workers, no skips or cases over ten seconds. No CBMC semantics changed;
  the other failures in this entry remain open.
  Possible overlap with T-5060's differently located historical label failure is unconfirmed.
  Additional scoped-check failure awaiting attribution:
  `tests/unit/test_t172_indexing_and_retrieval.py::test_t172_retrieval_core_all_ten_query_methods_over_immutable_shards`
  raised `KeyError: end_byte` in `retrieval/syntax.py` while reading the guard-dominator fixture,
  before reaching the SCA query. This was not counted as a pass in the earlier affected checks.
  Commit `54b19fb93be1bea888b1b0bdb5c37ab703f1f2f5` repairs this case: it reproduced on clean
  main as one failure in 2.79 s, then passed in 2.59 s with all ten query assertions unchanged.
  The fixture now derives source-byte spans and current completeness/guard records through
  the actual CFG producer and serializers, rather than hand-writing obsolete CFG payloads.
  The production guards were not weakened. The other failures in this entry remain open.
  Two legacy offline graph checks selected during T-5176 also remain unresolved:
  `tests/test_target_document_pipeline.py::test_ported_documents_flow_through_existing_indexes_and_source_retrieval`
  asserts absence of RPC/MUTATION context now emitted by its input path (not separately replayed
  on a pristine base), and it took 11.28 s. The sibling
  `test_document_hunts_grant_only_accepted_context_and_sources` passed assertions but took
  13.63 s. Neither is a green completion gate; narrow real package/capability/document-consumer
  checks cover T-5176 without rerunning or relabeling these legacy graph checks.
- **Done when:** the named node ids pass shuffled with `-n 4`.
- **Refs:** the files above, T-5043, T-5032.

### T-5057 — Make hunters give a usable proof-of-trigger basis on claims they affirm

- **State:** open
- **Area:** review
- **Why:** run 2026-11-16-0005: the hunt lane produced 8 PoC briefs, but the two confirmed claims (command injection, path traversal) carry a `poc_basis` with empty `entry` and `path`, so `poc_candidates` listed nothing although the judge said `red_correct` and the severity was critical; the briefs with entries belonged to claims that were not confirmed.
- **Scope:** state in the hunter guidance that `entry` and `path` must cite the package's entry point and call-site labels for any claim the hunter believes exploitable, and validate at expansion that a `poc_basis` without both is recorded as a named gap on the claim rather than silently unusable.
- **Done when:** a cpp smoke run lists a PoC candidate for a confirmed hunt-lane claim.
- **Refs:** `pipeline/prompt-fragments/roles/hypothesis_hunter.md`, `src/appsec_review/review/red_discovery.py`, `src/appsec_review/jobs/job_inference_security_review/stages.py` (`poc_candidates`).

### T-5058 — Record campaign cell runtime and coverage in a hunting ledger

- **State:** open
- **Area:** review
- **Why:** run 2026-11-16-0007 planned hunting areas (T-5030) but the handoff records only area counts; which functions each hunter actually reached, how long each cell ran and what the plan set aside are not reconstructible from the lane document.
- **Scope:** a per-area ledger row in the hunt lane handoff: assigned functions and entry points, packages issued, model turns and elapsed time, reached/not-reached with the gap code; no new authority for the planner.
- **Done when:** a cpp smoke run's hunt handoff lists one ledger row per planned area and the scorecard reads it.
- **Refs:** `src/appsec_review/review/hunt_plan.py`, `src/appsec_review/jobs/job_inference_security_review/job.py`, `scripts/smoke-score.py`.

### T-5059 — Give the hunt planner a bounded threat catalog in the attack-surface brief

- **State:** open
- **Area:** review
- **Why:** the planner brief (T-5030) carries files, functions, entries and leads but no threat statements, so the areas it writes name weakness classes without the target's modelled threats; the planner also leaves no memo of why an area was cut when the budget bound it.
- **Scope:** add the accepted threat-model records (bounded by `settings.hunting.brief_bounds`) to the brief and a short planner memo field to the plan artifact; keep `max_queries = 0`.
- **Done when:** the plan artifact of a cpp smoke run cites threat ids in its areas and records a memo for every area set aside.
- **Refs:** `src/appsec_review/review/hunt_plan.py`, `docs/schemas/inference-security-review/hunting-campaign-plan.schema.json`, `appsec-review.toml` (`settings.hunting`).

### T-5060 — Fix the hunt view's labels for unit leads, sinks and entries

- **State:** open
- **Area:** testing
- **Why:** `tests/unit/review_behavior/test_contract_and_view.py::test_hunt_view_labels_the_unit_leads_sinks_and_entries` fails on main since the package-quality merge (acc02fa8): the view's labels no longer match the entry chain that prefers remote/argv/env entries over program-opened streams.
- **Scope:** attribute whether the view or the expectation is stale and fix that side only.
- **Done when:** the test passes alone and under `-n 4 --shuffle-seed`.
- **Refs:** `src/appsec_review/review/packages.py` (entry chain), `tests/unit/review_behavior/test_contract_and_view.py`.

### T-5061 — Derive scanner-rule weakness classes from rule CWE declarations instead of a hand table

- **State:** open
- **Area:** review
- **Why:** `RULE_PREDICATES` in `review/packages.py` maps scanner rule-id suffixes to security predicates by hand so CodeQL, clang and cppcheck leads without a CWE can cluster; a new rule or a renamed suffix silently falls out of clustering. CodeQL leads now take their CWE from the rule tags; clang checks and the CWEs outside the predicate table are left.
- **Scope:** read each producer's rule catalog (CodeQL pack metadata `security-severity`/tags, cppcheck CWE, clang check ids) at package assembly and set `rule_cwe` on the lead; keep the table only as a fallback with a gap.
- **Done when:** a lead with a catalogued rule clusters by its catalogue CWE and the table shrinks to rules with no catalogue CWE.
- **Refs:** `src/appsec_review/review/packages.py` (`RULE_PREDICATES`, `cluster_leads`), `src/appsec_review/review/lead_families.py`.

### T-5062 — Bound the finding package body size and record the trim

- **State:** open
- **Area:** review
- **Why:** after the multi-lead source rows and neighborhood floor (acc02fa8) a clustered finding package can exceed the hunt package size; only hunt packages partition, a finding package has no bound of its own.
- **Scope:** a `max_finding_package_bytes` setting applied through `CONTEXT_TRIM_ORDER` with a truncation gap, never by dropping a lead from the menu.
- **Done when:** a unit test assembles a package over the bound and gets a trimmed package with the gap recorded.
- **Refs:** `src/appsec_review/review/packages.py`, `appsec-review.toml` (`settings.packages`).

### T-5063 — Declare the OWASP workbench parser identities in the job contract

- **State:** open
- **Area:** review
- **Why:** `job_owasp_control_assessment` records `parser_versions` for applicability, evidence binding, subject selection and result validation but the versions are module constants, not declared contract inputs, so a parser change does not invalidate a cached assessment.
- **Scope:** surface each parser identity in the job's `CONTRACT` and in the attempt's recorded implementation identity.
- **Done when:** `tests/unit/job_owasp_control_assessment/test_parser_versions.py` asserts the contract names every parser.
- **Refs:** `src/appsec_review/jobs/job_owasp_control_assessment/versions.py`, `.../datasets.py`.

### T-5064 — Bring the publish-handler lineage test under the 10 s unit budget

- **State:** open
- **Area:** testing
- **Why:** `test_publish_handler_executes_with_gaps_and_lineage_manifest` runs about 10 s on the review host and trips the budget under load; it builds a full accepted index set for one handler call.
- **Scope:** share the fixture at module scope or cut the index set to the shards the handler reads.
- **Done when:** the test reports under 5 s in `tests/conftest.py` timings on the review host.
- **Refs:** `tests/unit/review_behavior/test_publication_bindings.py`, `tests/fixtures/inference_review/builder.py`.

### T-5065 — Make the OWASP evidence budget a setting and narrow the C error-path recogniser

- **State:** open
- **Area:** review
- **Why:** the per-package evidence budget of the C/C++ OWASP recognisers (`c_subjects.py`) is a module constant, and the `c_error_path` family matches every `return -1`/`goto fail` site, which floods the evidence of chapters V7 and V16.
- **Scope:** move the budget to `settings.owasp` and restrict `c_error_path` to sites that handle an external input or a resource acquisition.
- **Done when:** the owasp-cpp replay issues the same 19 procedures with fewer evidence rows and no chapter over budget.
- **Refs:** `src/appsec_review/jobs/job_owasp_control_assessment/c_subjects.py`, `c_procedures.py`, `appsec-review.toml`.

### T-5066 — Find the hang in the worker-precomputed downstream test

- **State:** open
- **Area:** testing
- **Why:** `test_downstream_precomputed...[worker]` hung once during the integration-0008 combined run and had to be killed; it passed alone afterwards, so a timing or lock dependency on another test is likely.
- **Scope:** reproduce under `-n 4 --shuffle-seed` with a per-test timeout and fix the shared state.
- **Done when:** ten shuffled parallel runs of the file finish.
- **Refs:** `tests/unit/review_behavior/`, `tests/conftest.py`.

### T-5067 — Recognise K&R and macro-wrapped C function definitions in the C/C++ OWASP subjects

- **State:** open
- **Area:** review
- **Why:** the C recognisers (`c_subjects.py`) find ANSI definitions only; K&R definitions and macro-wrapped names (`_macro_wrapped_name` in package assembly handles the latter) are skipped without a gap.
- **Scope:** accept both forms or record an `unrecognised_definition` gap per file.
- **Done when:** a fixture with one K&R and one macro-wrapped definition yields subjects or gaps, never silence.
- **Refs:** `src/appsec_review/jobs/job_owasp_control_assessment/c_subjects.py`.

### T-5068 — Score attack chains and list unmatched reports in the smoke scorecard

- **State:** open
- **Area:** testing
- **Why:** `scripts/smoke-score.py` matches claims to the answer key by primary site but does not score chain outcomes, lists no report-side items that matched no key item, and the PDF has overfull boxes on long paths.
- **Scope:** add a chains stage (proposed/qualified/confirmed per key chain), an unmatched-reports table, and wrap paths.
- **Done when:** the run-0008 scorecard renders without overfull warnings and shows the chain stage.
- **Refs:** `scripts/smoke-score.py`, `scripts/smoke_scorecard.py`.

### T-5069 — Correct the cpp smoke answer key: cjson 1.7.17 is affected and FX-C2 overlaps TP-C3

- **State:** open
- **Area:** testing
- **Why:** post-run assessment of runs 0005-0007 against the key: the vendored cjson 1.7.17 is inside the CVE range the native advisory lookup reports (the key lists it as a look-alike), and the FX-C2 span overlaps TP-C3 at `request.cpp:28`, so one site scores as both a plant and a false-positive control.
- **Scope:** the key is user-owned and lives outside the repository; this entry records the two corrections for the owner to apply and the scorecard to re-run.
- **Done when:** the owner updates the key and the run-0008 comparison no longer double-counts the site.
- **Refs:** `scripts/smoke-score.py` (primary-site matching); key under the review host's `~/smoke-work/cpp/`.

### T-5070 — Cover secret leads and the budget clock in unit tests

- **State:** open
- **Area:** testing
- **Why:** the secret family (gitleaks) has no lane-A admission test since the assessed-severity work, and the model budget clock test flakes under host load (one failure in the integration-0008 run, pass on rerun).
- **Scope:** a secret-lead admission test on the fixture; a monotonic fake clock in the budget test.
- **Done when:** both tests pass ten times shuffled in parallel.
- **Refs:** `tests/review/test_packages.py`, `tests/review/test_lead_triage.py`, `src/appsec_review/inference/`.

### T-5071 — Grow the cpp smoke corpus with vulnerabilities and look-alikes across the radar dimensions

- **State:** open
- **Area:** testing
- **Why:** runs 0005-0007 confirm 2-8 of 6 code plants with no false positives; six plants are too few to read the radar chart (memory, numeric, threads, control, injection, path) and there are no look-alikes per axis.
- **Scope:** corpus v1.1.0: two plants and two look-alikes per axis with key metadata (axis, CWE, primary site, exploitability); authorship of deliberately vulnerable code is the owner's decision (the model safeguards declined to write it), the key stays unreadable to jobs.
- **Done when:** the scorecard radar shows every axis with at least two plants and two controls.
- **Refs:** review host `~/smoke-work/cpp/`, `scripts/smoke-score.py`, `src/appsec_review/reporting/dimensions.py`.

### T-5072 — Retain provider stderr on cli_exit review-lane failures

- **State:** open
- **Area:** review
- **Why:** runs 2026-11-17-0003 and 0004: review-lane cells failed with provider `cli_exit` receipts carrying no stderr, so the cause (an expired Claude OAuth token on the host) was recoverable only from the host shell, not from the run evidence.
- **Scope:** the model-call receipt for a non-zero CLI exit retains the bounded, redacted stderr tail and exit code; the lane gap names them; a focused unit test fakes the CLI boundary only.
- **Done when:** a `cli_exit` receipt in a run explains the exit without host access, and the unit test asserts the retained tail.
- **Refs:** `src/appsec_review/review/cells.py`, provider adapters under `src/appsec_review/models/`, `docs/walks/run-2026-11-17-0004-output-audit.md` (host-local).

### T-5073 — Bound OWASP part multiplication after request batching

- **State:** open
- **Area:** review
- **Why:** run 2026-11-17-0004: the batching introduced in d2feb2f2 splits oversized component requests down to single-row parts, multiplying model calls three to six times for the larger components because the shared component context is repeated in every part.
- **Scope:** trim the shared component context before splitting (per-package evidence bound, drop repeated card text), and cap parts per component with a named gap when the cap is hit.
- **Done when:** the largest smoke component needs at most two parts and the per-component call count is asserted in `tests/unit/job_owasp_control_assessment/test_request_batching.py`.
- **Refs:** `src/appsec_review/owasp_workbench/batching.py`, `assessment.py`, `config/owasp.py`.

### T-5074 — Reject a renamed library per candidate, not per curation batch

- **State:** open
- **Area:** native
- **Why:** run 2026-11-17-0004 offline replay: 56 of 80 curation candidates validate after 34cb847f; the remaining 24 are two batches the validator rejects whole because the model renamed one library in each.
- **Scope:** validate curation output per library: keep the candidates whose names and paths resolve, record the renamed one as a named gap, never drop the batch.
- **Done when:** the replay fixture `tests/fixtures/dependency_intelligence/run-2026-11-17-0004-curation-batch.json` validates every resolvable candidate and names the renamed one.
- **Refs:** `src/appsec_review/jobs/job_dependency_intelligence/curation.py`, `tests/unit/job_dependency_intelligence/test_native_component_curation.py`.

### T-5075 — Collapse duplicate native dependency candidates before curation

- **State:** open
- **Area:** native
- **Why:** run 2026-11-17-0004 audit (D-dependency_intelligence-2/-3): 80 candidates for 15 distinct library names, and the target's own `smoke-*` link names are presented as separate third-party components.
- **Scope:** merge candidates by resolved library identity before curation and exclude link names that resolve to first-party build products of the target.
- **Done when:** the smoke run shows one candidate per distinct library and no first-party link name among the components; a unit test covers both.
- **Refs:** `src/appsec_review/jobs/job_dependency_intelligence/`, `docs/walks/run-2026-11-17-0004-output-audit.md` (host-local).

### T-5076 — Fix the failing benign-source counterevidence OWASP test

- **State:** open
- **Area:** testing
- **Why:** `tests/test_owasp_assessment_job.py::test_benign_source_is_scoped_counterevidence_not_component_safety` fails on origin/main (asserts an empty list) since the T-5056 first-party scoping family landed; it is carried as a baseline failure in every integration.
- **Scope:** determine whether the scoped-counterevidence behaviour or the assertion is stale, fix the one that is wrong.
- **Done when:** the test passes on main without weakening the counterevidence rule.
- **Refs:** `tests/test_owasp_assessment_job.py`, `src/appsec_review/owasp_workbench/evidence.py`, T-5056.

### T-5077 — Validate common-reference namespaces once, at retention time

- **State:** open
- **Area:** evidence
- **Why:** run 2026-11-17-0004 ran for 118 minutes before both review lanes failed on a clang observation whose execution reference lay outside the retrieval allowlist (fixed by admitting it in 361bb147); the allowlist lives only in `RetrievalCore._safe_common` and is enforced only when a lane first reads the row.
- **Scope:** move the per-field namespace allowlist into `appsec_review.interchange` next to the reference records, have `retain_native_output` refuse an out-of-namespace reference when the producer writes it, and keep the retrieval check as defence in depth calling the same table.
- **Done when:** a producer writing a stray execution reference fails its own job with a named gap; the retrieval and retention checks share one definition and one test.
- **Refs:** `src/appsec_review/retrieval/core.py`, `src/appsec_review/interchange.py`, `tests/test_retrieval_core.py`.

### T-5078 — Resolve the misleading-output items of the run 0003 and 0004 audits

- **State:** open
- **Area:** pipeline
- **Why:** the output audits behind runs 2026-11-17-0003 and 0004 list 23 misleading and 6 blocking items (wording that overstates coverage, gaps reported as results, counts that do not match evidence) beyond the defects already fixed.
- **Scope:** triage each item into fix, document or close with reason; fix the ones that misstate coverage or evidence first.
- **Done when:** every item in both audit files carries a disposition and the fixed ones have a regression test.
- **Refs:** `docs/walks/run-2026-11-17-0003-output-audit.md`, `docs/walks/run-2026-11-17-0004-output-audit.md` (host-local on HAL5000).

### T-5079 — Size model output caps so thinking tokens do not fail OWASP, PoC and validation calls

- **State:** open
- **Area:** review
- **Why:** run 2026-11-17-0005: 12 of 55 OWASP control-assessment calls (validation and verification steps, cap 6000), 2 remediation-validation calls (cap 8000), 1 PoC writer call (cap 8000) and 4 haiku hunt red cells (cap 32000, output_tokens about 32k) failed with failure_code `model_token_cap`; the cap counts the model's thinking tokens, so small caps starve bounded answers.
- **Scope:** decide per role whether to raise `max_output_tokens`, bound thinking separately, or shrink the requested answer; land the TOML change between runs (an active run fails its next step on a configuration hash change) and add a unit test that the cap applies to the answer the role must produce.
- **Done when:** a smoke run shows no `model_token_cap` receipts in those jobs, and the per-role caps are justified in the configuration comments.
- **Refs:** `appsec-review.toml` (`jobs.job_owasp_control_assessment.settings.model(s)`, `jobs.job_poc_generation.settings.models.default`, `jobs.job_remediation_validation.settings.reviewer`, `jobs.job_inference_security_review.settings.models.default`), `runs/2026-11-17-0005/data/inference-executions/` (host-local), T-5073.

### T-5080 — Admit alternate CPG in every consuming review contract

- **State:** done (2026-11-19, 9efede41a4ab1e1bb5984cc89a5976a224a331ec)
- **Area:** graph
- **Why:** Archived audit/feedback cases: CGI-F12, OCA-F01. Inference cannot legally read the alternate dataset it is offered; Current graph publication is undeclared at OWASP's actual read boundary.
- **Scope:** `src/appsec_review/jobs/job_inference_security_review/datasets.py`, `src/appsec_review/jobs/job_owasp_control_assessment/datasets.py`; paired callers/tests identified by those cases.
- **Done when:** Real published alternate shards are admitted by all three consumers; removing each grant is rejected in focused pairing tests.
- **Refs:** `audit-results/job-audit-job_code_graph_index.md`, `audit-results/job-audit-job_owasp_control_assessment.md`; follow-up to closed T-169, T-173 (not reopened).

### T-5081 — Admit querying guidance from trusted job wiring

- **State:** done (2026-11-19, d492b21b0d7736441a1cb41ca728a6f534235d62)
- **Area:** review
- **Why:** FB-QUERY-ATTACH: a local two-procedure guard rejected guidance already wired into
  the job. The user decided admission follows trusted job wiring, not an arbitrary procedure count.
- **Scope:** `src/appsec_review/jobs/job_inference_security_review/evidence_fulfillment.py`,
  its real composition/authority regressions and related guidance documentation. Preserve
  registered loading, source hashes and actual request budgets; do not grant unwired capabilities.
  Ready commit `c79929a22b16e1abaff75acde5473dc92598916c` was integrated as the State commit.
- **Done when:** supported wired combinations compose without the count guard and invalid
  authority still fails. Owner differential: 12 fixed, 0 new, 3 unchanged stateful-size failures.
  Coordinator main check: `tests/test_guidance_procedures.py`, 53 passed in 4.23 s, no skips
  or slow cases. The three unchanged failures were tracked separately and subsequently repaired
  under T-5250; the original differential remains a record of that earlier validation.
- **Refs:** user decision and coordinator handoff, 2026-11-19;
  `docs/architecture/guidance-procedures.md`; follow-up to closed T-173 (not reopened).

### T-5082 — Read the accepted dependency task key in OpenVEX

- **State:** done (2026-11-19, f9f04585ac12449328be849cce45d57d3ffe126a)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: DI-05. Accepted dependency output crashes the OpenVEX companion on the wrong task key.
- **Scope:** `src/appsec_review/jobs/job_openvex_export/dependencies.py`, `tests/unit/job_openvex_export/test_dependency_publication.py`
- **Done when:** Feed the real dependency publish result through the real OpenVEX loader; reject absent/wrong tasks and preserve pinned admission.
- **Refs:** `audit-results/job-audit-job_dependency_intelligence.md`; follow-up to closed T-170, T-171 (not reopened); T-5275 instance-artifact handoff follow-up in `3a54cff0b` (`feat/audit-remediation`, 2026-12-16).

### T-5083 — Separate validation execution receipts from source custody and expected compile failures

- **State:** done (2026-11-19, 9d141ce1135406d4bf19657c420cefaaa3b70ade)
- **Area:** review
- **Why:** Archived audit/feedback cases: RV-F01, FB-COMPILE-STOP. Successful safety-scoped compiler checks always contaminate the source manifest; Contain expected compiler failure without swallowing genuine ReviewStopped.
- **Scope:** `src/appsec_review/container_runtime/build_executor.py`, `src/appsec_review/jobs/job_remediation_validation/job.py`; paired callers/tests identified by those cases.
- **Done when:** Successful compile receipts do not look like source edits; expected failing compiles yield the declared validation result while true source changes and unrelated ReviewStopped still fail; fake-executor regressions cover both.
- **Refs:** `audit-results/job-audit-job_remediation_validation.md`, user feedback attachment, 2026-11-19 (exact excerpt and lines in session inventory).

### T-5084 — Keep composite priority scores and consumer ordering coherent

- **State:** done (2026-11-19, 01c540f59ab5ff109000179bad40ee49872cde32)
- **Area:** review
- **Why:** Archived audit/feedback cases: RP-01, RP-08. Composite scores above one are divided by 100 downstream; The silence-hunt threshold is not validated and bad values silently change policy.
- **Scope:** `src/appsec_review/jobs/job_review_prioritization/composite.py`, `src/appsec_review/review/units.py`
  Coordinator-owned `priority-scale` assignment, based on `d492b21b0d7736441a1cb41ca728a6f534235d62`.
  User decision, 2026-11-19: normalize to the existing 0–1 scale without clipping, using
  the maximum contribution allowed by the frozen run configuration while preserving raw
  components and ordering. RP-01 was integrated in
  `ee228e5a90eba054e95653f25137c5c5d43a62db`; combined priority/compiled/Clang verification
  passed 119 cases in 9.11 s, with no skips or cases over ten seconds. The State commit fixes
  RP-08 through the same typed settings used by the job validator: explicit invalid thresholds
  raise instead of silently coercing/defaulting. Existing zero, positive integers and the
  omitted default remain; no upper ceiling was invented. New regressions: 7 failed before,
  10 passed after; affected settings/scoring selection: 37 passed/6.12 s, two workers,
  seed 5084, no skips or slow cases.
- **Done when:** Frozen-configuration maximum-contribution normalization preserves the existing 0–1 scale, raw components and ordering without clipping or magnitude-based percentage inference. Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_review_prioritization.md`; follow-up to closed T-171 (not reopened); explicit `0..1` vs `0..100` scale metadata hardening in `1dd67fb4c` (`feat/audit-remediation`, 2026-12-16, `tests/unit/review/test_rp01_units_scale.py`).

### T-5085 — Rank remediation from the actual accepted finding projection

- **State:** done (2026-11-19, 7cc5c7c564f0081afb4d3eb94ff6488dae74e0bd)
- **Area:** review
- **Why:** Archived audit/feedback cases: RMP-01. Risk-first ordering is disconnected from real accepted findings.
- **Scope:** `docs/operations/job_remediation_planning.md`, `src/appsec_review/jobs/job_remediation_planning/prioritization.py`; paired callers/tests identified by those cases.
- **Done when:** Pair real accepted projections with capped prioritization; critical and higher-risk items cannot be demoted by missing flat aliases. Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_remediation_planning.md`;
  documentation commit `84ac695e5a5280f72f71a7434ce92ddfc81ee2c9`.
  Coordinator combined main checks before guidance: 111 passed in 13.63 s and 197 passed
  in 5.65 s, no failures, skips or slow cases; these are combined checks, not per-fix counts.

### T-5086 — Render dossier claims only from explicit accepted evidence

- **State:** done (2026-11-19, 7ccbafbb4f72604498c25750f74fd9d3d5a34043)
- **Area:** review
- **Why:** Archived audit/feedback cases: DP-01, DP-03. Fallback dossier sections invent taint paths and guard/verification conclusions; Markdown dossiers silently drop decision basis, qualifications, risk and provenance.
- **Scope:** `src/appsec_review/reporting/dossiers.py`
  One coordinator-owned assignment with T-5087, based on
  `d492b21b0d7736441a1cb41ca728a6f534235d62`; do not assign their shared renderer concurrently.
  The State commit is integrated. Coordinator verification passed 98 dossier/registry/docs
  cases in 10.97 s; the subsequent combined report/dossier selection passed 154 cases in
  12.33 s after correcting an integration-only private-helper test caller in `1bfda0e8`.
  Neither selection had skips or cases over ten seconds.
- **Done when:** Missing taint/guard/verification evidence generates no invented claims, and Markdown retains available counterevidence, qualifications and provenance. Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_dossier_publication.md`; follow-up to closed T-176 (not reopened).

### T-5087 — Render accepted patches and validation tiers truthfully

- **State:** done (2026-11-19, 7ccbafbb4f72604498c25750f74fd9d3d5a34043)
- **Area:** review
- **Why:** Archived audit/feedback cases: DP-02, RV-F05. Remediation projection cannot render the actual accepted patch format; Dossier labels a statically failed, rejected patch `static_checked`.
- **Scope:** `src/appsec_review/jobs/job_dossier_publication/inputs.py`, `src/appsec_review/reporting/dossiers.py`
  Owned with T-5086 as one assignment at `d492b21b0d7736441a1cb41ca728a6f534235d62`.
  Shares the integrated State commit and coordinator 98-case and 154-case verification with
  T-5086. DP-04 publication/gate binding remains separately open under T-5216.
- **Done when:** Real exact-patch and rejected/static/build validation projections retain patch contents and never imply stronger assurance than accepted status. Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_dossier_publication.md`, `audit-results/job-audit-job_remediation_validation.md`; follow-up to closed T-176 (not reopened).

### T-5088 — Derive report coverage and chain dimensions from certified evidence

- **State:** done (2026-11-19, 38707646255ff5122caca9498989847dade2b02e)
- **Area:** review
- **Why:** Archived audit/feedback cases: FR-F01, FR-F03. A withheld, unconfirmed package can certify 100% domain coverage with no findings; Radar ignores every gate-shaped chain membership.
- **Scope:** `src/appsec_review/jobs/job_final_report_publication/report.py`, `src/appsec_review/reporting/dimensions.py`
  Coordinator-owned `report-coverage` assignment, based on
  `d492b21b0d7736441a1cb41ca728a6f534235d62`.
  User decision, 2026-11-19: versioned schemas/readers represent an unknown metric as `null`
  with a gap reason, rendered as N/A; a measured zero stays `0`. Report/3 and radar/2 preserve
  the legacy schema bytes, distinguish missing telemetry from zero and use certified chain
  membership. The State commit also removes the package-count proxy for corroborated leads.
  Combined report/dossier verification passed 154 cases in 12.33 s on `1bfda0e8`, no skips or
  cases over ten seconds. Other report findings and live quality validation remain outstanding.
- **Done when:** Withheld or uninspected work cannot become verified-no-findings; gate-shaped chain memberships produce correct dimension counts. Paired versioned-schema/reader/rendering regressions distinguish unknown (`null` plus gap reason, N/A) from measured zero (`0`). Each cited case passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_final_report_publication.md`; follow-up to closed T-176 (not reopened); axis-level withheld/gap/rounding truthfulness hardening in `df12855a8` (`feat/audit-remediation`, 2026-12-16, `tests/unit/reporting/test_dp01_fr_f01_audit.py`).

### T-5089 — Preserve certified chain severity and dossier availability in executive output

- **State:** done (2026-11-19, 7dd477153cf5aedd2183755c7393b3230a5797b6)
- **Area:** review
- **Why:** Archived audit/feedback cases: FR-F02, FR-F04. HTML and executive PDF discard the certified composed chain severity; HTML reports certified dossiers as nonexistent and omits available narratives.
- **Scope:** `src/appsec_review/jobs/job_final_report_publication/render.py`, `src/appsec_review/reporting/executive_report.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_final_report_publication.md`; follow-up to closed T-176 (not reopened).
  HTML and PDF-source rendering preserve certified chain cards and read the same gate-bound
  dossier summaries without protected excerpts. Claimed JSON tampering/identity mismatches
  fail integrity checks; an unloaded certified dossier is not labelled nonexistent.
  Main affected selection: 43 passed/5.07 s, two workers, seed 5089, no skips or slow cases.
  Markdown/HTML artifact custody itself remains under T-5216; legacy schemas are unchanged.

### T-5090 — Require real header release evidence for dependency versions

- **State:** done (2026-11-19, b577faf8fe20300ec0572a1e6780dbdf26b6b350)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: DI-01. Commented header text becomes a corroborated release and published SPDX version.
- **Scope:** shared header comment/continuation lexing in discovery and metadata investigation,
  preserving original source bytes/spans through real normalization and SPDX publication.
- **Done when:** Commented defines are not release evidence; active corroborated definitions retain SPDX versions. Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_dependency_intelligence.md`; C/C++ implementation exclusion and C++14/CRLF header comment masking follow-up in `3a54cff0b` (`feat/audit-remediation`, 2026-12-16, `tests/unit/job_dependency_intelligence/test_native_discovery.py`).
  Main unit selections: discovery 99 passed/3.34 s; SPDX 136 passed/3.96 s;
  metadata investigation 118 passed/3.75 s; two workers, seed 5090, no skips or slow cases.

### T-5091 — Bind advisory reachability to exact package symbols and bounded call sites

- **State:** done (2026-11-19, 874b13235ffcc340072489cda97da1840d372e2a)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: DI-02, DI-03, DI-07. Imports and unrelated local calls are promoted to vulnerable-symbol reachability; Scanner advisories attach to fixed versions and foreign ecosystems sharing a name.
- **Scope:** `src/appsec_review/jobs/job_dependency_intelligence/reachability.py`
- **Done when:** Imports and same-named unrelated calls cannot prove reachability; version/ecosystem matching and all configured call-site limits preserve uncertainty. Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_dependency_intelligence.md`; follow-up to closed T-170 (not reopened); multi-submodule binding and ecosystem/SemVer/PEP 440 bound hardening in `3a54cff0b` (`feat/audit-remediation`, 2026-12-16, `tests/unit/job_dependency_intelligence/test_sca_reachability.py`).
  Main reachability selection: 43 passed/3.04 s, two workers, seed 5091, no skips or slow cases.
  Positive evidence is bounded Python static symbol use, not whole-program execution;
  unsupported native/non-Python bindings retain explicit gaps.

### T-5092 — Preserve clangd call occurrences locations and coverage

- **State:** done (2026-11-19, 0c37a8bb505c4f9b6049350002368f86f8d18261)
- **Area:** graph
- **Why:** Archived audit/feedback cases: CSI-F02, CSI-F03, CSI-F04, CSI-F05, CSI-F06, CSI-F07. Resolved recursive calls are discarded as unresolved references; Exact symbol locations carry whole-file byte spans and unchecked coordinates.
- **Scope:** `src/appsec_review/jobs/job_cpp_symbol_index/job.py`
- **Done when:** Recursive calls, bounded repeated occurrences, spaces and valid positions retain their meaning; omitted/truncated inputs are not complete coverage. Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_cpp_symbol_index.md`.
  Integrated primary repair `0a6b511ee346c893dfbb5d1a15c8742e73d2985e`, typed configuration
  hook `b3207177ea5fa699c70cb4aa67a8b7fa68c9e5c5` and the State commit's decimal/CRLF boundary
  follow-up. Main symbol/configuration selection: 148 passed/8.72 s, two workers, seed 5092,
  no skips or slow cases. CSI-F01's alternate graph consumer remains under T-5098.

### T-5093 — Preserve overload linkage and exact AST source identities

- **State:** done (2026-11-19, 081722277a076f38db3b95082611c343ee430bc9)
- **Area:** graph
- **Why:** Archived audit/feedback cases: CPP-F01, CPP-F02. Seeded IR joins distinct C++ overloads and emits the wrong exact call; AST nodes get incorrect source files/lines with exact confidence.
- **Scope:** `src/appsec_review/jobs/job_cpp_compiled_analysis/job.py`, `src/appsec_review/jobs/job_cpp_compiled_analysis/llvm_ir.py`; paired callers/tests identified by those cases.
- **Done when:** Tiny overloaded functions and header-origin nodes retain exact linkage, file and line identities in production-normalized graph output. Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_cpp_compiled_analysis.md`.
  Primary integration `90f3212e8f1ae5b87fb5637aec63ac1fe0422e64`; the State commit preserves
  all TU-scoped seed functions in the coupled Clang consumer. Combined priority/compiled/Clang
  selection: 119 passed/9.11 s, two shuffled workers, no skips or slow cases.

### T-5094 — Preserve failed and partial compiled-analysis outcomes through reuse

- **State:** done (2026-11-19, b098c02682352a487da5265ab1426c5b5d66bab0)
- **Area:** graph
- **Why:** Archived audit/feedback cases: CPP-F03, CPP-F06, CPP-F07, CPP-F08. Seeded parse failures are marked resolved and cached; CFG failures are cached too; Whole-program AST/IR accepts an unusable replay receipt as clean.
- **Scope:** `src/appsec_review/jobs/job_cpp_compiled_analysis/job.py`, `src/appsec_review/jobs/job_cpp_compiled_analysis/seeded.py`
- **Done when:** Seeded AST/CFG parse failure is not reusable success; full-mode unusable receipts and binary-tool failure emit accurate canonical gaps. Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_cpp_compiled_analysis.md`.
  Integrated `677e7a7c`, priority hook `294a31c9`, review corrections `d523517e` and the State
  commit. Main compiled/shared-scope selection: 175 passed/8.80 s, two workers, seed 5094,
  no skips or slow cases. Reusable bounded omissions remain distinct from true producer
  failures; a later bound cannot overwrite failure precedence for the same seed.

### T-5095 — Preserve full-mode control flow under presentation and AST filtering bounds

- **State:** done (2026-11-19, b098c02682352a487da5265ab1426c5b5d66bab0)
- **Area:** graph
- **Why:** Archived audit/feedback cases: CPP-F05, K04, K05. IR block detail limit also erases CFG edges; K04 — High, full-mode IR drops flow.
- **Scope:** `containers/tools/native-cpp/native.py`, `src/appsec_review/jobs/job_cpp_compiled_analysis/job.py`; paired callers/tests identified by those cases.
- **Done when:** Full-mode IR retains flow and actual source locations; detail limits cannot erase CFG edges and function filtering reports coverage limits. Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_cpp_compiled_analysis.md`.
  Shares the 175-case main verification with T-5094. The native helper is image-baked
  (`containers/tools/native-cpp/Dockerfile` copies `native.py`): operator rebuild and verified
  image identity/pin/release rollout remain required and were not performed. Source repair
  and offline units are not a claim that the deployed image or live review is corrected.

### T-5096 — Retain accepted native link source and compile-directory context

- **State:** done (2026-11-19, b098c02682352a487da5265ab1426c5b5d66bab0)
- **Area:** build
- **Why:** Archived audit/feedback cases: K01, K02, K03. K01 — High, links lost; K02 — High, valid sources removed.
- **Scope:** `src/appsec_review/jobs/cpp_index_scopes.py`, `src/appsec_review/jobs/job_cpp_compiled_analysis/job.py`
- **Done when:** Accepted link receipts resolve, legitimate nested build/target source paths survive, and generated includes and working directories rebase correctly. Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_cpp_compiled_analysis.md`.
  Shares the 175-case main verification with T-5094. Replay staging is restored only from
  accepted immutable command bytes, and dropped individual link inputs retain explicit gaps.
  Exact callable linkage and both accepted source/build working directories remain supported.

### T-5097 — Select header seeds and enforce actual include-read budgets

- **State:** done (2026-11-19, a6a46b517a7965a53d62b39256f01f07ab09008d)
- **Area:** graph
- **Why:** Archived audit/feedback cases: CPP-F04, K06. Header seeds through `-isystem`, `-iquote`, `-idirafter` are never selected; K06 — Medium, include scan budget not actual reads.
- **Scope:** `src/appsec_review/seeding/plan.py`, `src/appsec_review/seeding/units.py`
- **Done when:** All supported include flag forms select the correct TU; candidate reads and byte limits count actual work with deterministic priority. Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_cpp_compiled_analysis.md`.
  Supported paired/joined include flags use accepted source/build cwd and compiler search order.
  Candidate misses count, cached reads do not; oversized or incomplete sources remain named gaps.
  Short reads finish within the byte bound rather than certifying a prefix. Rank-based selection
  and CPP/Clang/CPG cache identities are consistent. Main combined selection: 147 passed/12.21 s,
  two workers, seed 5097, no skips or slow cases; native compiler validation not run.
  Implementation began in `d9dcc230`; `a6a46b51` adds the short-read correction and is the
  final verified revision, not the introducing commit for every part of the repair.

### T-5098 — Preserve alternate graph symbol kinds identities and disputed evidence

- **State:** done (2026-11-19, a4a68abcbab037514c0a0e5f81cba3b75a5401d7)
- **Area:** graph
- **Why:** Archived audit/feedback cases: CSI-F01, CGI-F01, CGI-F03, CGI-F04, CGI-F05, CGI-F06, CGI-F07, CGI-F10, CGI-F11. Alternate CPG turns a variable reference into a function call; Alternate nodes fabricate source digests when catalog shards are absent.
- **Scope:** `src/appsec_review/graph/normalize.py`, `src/appsec_review/jobs/job_code_graph_index/alternate_cpg.py`
- **Done when:** Producer-shaped fixtures prove symbol kind, linkage, source custody, call positions, guard association, flow direction, AST payload and exact integer fidelity for each cited seam. Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_code_graph_index.md`, `audit-results/job-audit-job_cpp_symbol_index.md`; follow-up to closed T-168, T-169 (not reopened); CGI-F01..F05 and CSI-F01 follow-up hardening in `4f95658e8` (`feat/audit-remediation`, 2026-12-16, `tests/unit/job_code_graph_index/test_cgi_audit_remediations.py`).
  Primary integration `f08ff54b6d887e81e58347b13822f492ace1d0a1`; the State commit also
  preserves context-specific finally sink edges and common source-occurrence guards.
  Combined main graph selection: 144 passed/9.84 s; coupled CFG selection: 109 passed/9.13 s,
  run separately with two shuffled workers, no skips or slow cases. These are unit results,
  not live target-finding validation.

### T-5099 — Keep alternate graph storage immutable and traversal honestly bounded

- **State:** done (2026-11-19, a4a68abcbab037514c0a0e5f81cba3b75a5401d7)
- **Area:** graph
- **Why:** Archived audit/feedback cases: CGI-F02, CGI-F08, CGI-F09, CGI-F13. Same-count alternate rebuild overwrites a previously referenced shard; `enabled` and `max_slice_depth` settings have no effect.
- **Scope:** `src/appsec_review/jobs/job_code_graph_index/alternate_cpg.py`
- **Done when:** Content identities prevent same-count overwrites; enabled/depth/work caps affect behavior and full scorecard totals remain distinct from displayed samples. Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_code_graph_index.md`; follow-up to closed T-169 (not reopened); content-addressed `<cpg_dir>/<fingerprint>/` publication hardening in `4f95658e8` (`feat/audit-remediation`, 2026-12-16, `tests/unit/job_code_graph_index/test_cgi_audit_remediations.py`).
  Shares the 144-case graph and 109-case CFG verification with T-5098. Content-addressed
  artifacts preserve prior bytes; enabled/depth/work limits and cuts remain explicit.
  Public slice cursors now retain stable breadth/location prefixes across both seed-only
  and expanded-frontier pagination, without raising caps or losing/repeating admitted nodes.

### T-5100 — Preserve artifact index content and unambiguous relationship identities

- **State:** done (2026-11-19, 0c613e7e3b4bf06f16d021b2a9b7cce5aff9850e)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: AI-01, AI-02, AI-03. changed indexed facts reuse stale catalog/member/relationship shards; adding an earlier batch makes a valid existing shard fail as corrupt metadata.
- **Scope:** `src/appsec_review/jobs/job_artifact_indexing/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_artifact_indexing.md`.
  Content, coverage, gap reasons and physical shard identity now determine immutable reuse.
  Conflicting or ambiguous retained link inputs become gaps, not order-dependent exact edges.
  Main selections: 125 passed/3.68 s and 87 passed/3.57 s, two workers, seed 5100,
  no skips or slow cases. The directly coupled manual integration assertion was aligned
  without executing that suite; its pre-existing fixture-admission work remains under T-113.

### T-5101 — Validate artifact scanner native selectors output shapes and staging custody

- **State:** done (2026-11-19, fdee874d3625f01514d55ed77ecc2e7aaa565ab0)
- **Area:** scanners
- **Why:** Archived audit/feedback cases: ASA-F01, ASA-F03, ASA-F10. Every positive CVE-bin-tool array has a nonresolving native selector; Incompatible scanner JSON becomes a complete zero-finding scan.
- **Scope:** `src/appsec_review/jobs/job_artifact_security_analysis/findings.py`, `src/appsec_review/jobs/job_artifact_security_analysis/job.py`; paired callers/tests identified by those cases.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_artifact_security_analysis.md`.
  Combined main scanner selection after the real-executor follow-up: 89 passed/8.62 s,
  two workers, seed 5101, no skips or slow cases. Native selectors resolve the original bytes;
  malformed/error-shaped reports cannot become completed zero-finding scans.

### T-5102 — Bound artifact scan reads and guarantee archive parser progress

- **State:** done (2026-11-19, bc4ae5fc78b3e10192ac12759d94d93d1538cfe0)
- **Area:** scanners
- **Why:** Archived audit/feedback cases: ASA-F02, ASA-F09. Scanner adapter ignores execution bounds and eagerly reads unbounded report files; Negative ar member size makes the builtin archive reader stop making progress.
- **Scope:** `src/appsec_review/jobs/job_artifact_security_analysis/formats.py`, `src/appsec_review/jobs/job_artifact_security_analysis/scanners.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_artifact_security_analysis.md`.
  Shares the 89-case main verification with T-5101. Real executor regressions exercise timeout,
  retained-stream truncation/receipt hashes and file-size argv, while bounded parser probes
  reject negative ar sizes. Shared live subprocess capture was repaired separately under
  T-5251; the post-return retention changes in T-5102 alone did not fix that limitation.

### T-5103 — Recognize imported Wasm features and universal Mach-O format correctly

- **State:** done (2026-11-19, 0d1be7b45444d50fe0f274611e695094e2668a03)
- **Area:** binary
- **Why:** Archived audit/feedback cases: ASA-F04, ASA-F05. Wasm resource/feature summaries omit imported memories and tables; Universal Mach-O files are classified as Java classes.
- **Scope:** `src/appsec_review/jobs/job_artifact_security_analysis/formats.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_artifact_security_analysis.md`.
  Imported Wasm resources retain full-width limits and origin; universal Mach-O headers and
  slices are validated independently of Java magic. Probe-limited valid JVM candidates retain
  SpotBugs applicability and explicit gaps. A section-aligned oversized Wasm prefix cannot
  claim resource absence. Combined main artifact/prioritization selection: 162 passed/17.18 s,
  two workers, seed 5103, no skips or slow cases. Native tools/live validation not run.

### T-5104 — Deliver artifact risks without losing identity or inventing severity

- **State:** done (2026-11-19, 0d1be7b45444d50fe0f274611e695094e2668a03)
- **Area:** review
- **Why:** Archived audit/feedback cases: ASA-F06, ASA-F08. New packaged-risk helpers never participate in a job task; Prioritization collapses different artifact findings and upgrades unknown severity.
- **Scope:** `src/appsec_review/jobs/job_artifact_security_analysis/findings.py`, `src/appsec_review/jobs/job_artifact_security_analysis/job.py`; paired callers/tests identified by those cases.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_artifact_security_analysis.md`; follow-up to closed T-170, T-171 (not reopened).
  Shares the 162-case main selection with T-5103. Bounded native/archive risk candidates
  retain uncertainty, observation/artifact/subject identities and actual evidence references.
  Optional typed lead metadata preserves older valid records and closed schema constraints;
  conflicting duplicate observations are rejected rather than silently replaced.

### T-5105 — Bind artifact scan indexes to immutable result content

- **State:** done (2026-11-19, 0d1be7b45444d50fe0f274611e695094e2668a03)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: ASA-F07. Nonreusable reruns overwrite published result identities and reuse stale observation content.
- **Scope:** `src/appsec_review/jobs/job_artifact_security_analysis/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_artifact_security_analysis.md`.
  Shares the 162-case main selection with T-5103. Scan results, released-input checkpoints
  and index identities bind actual content and coverage. Invocation-unique native scratch
  preserves execution receipts as well as copied diagnostics across same-attempt reruns;
  original bound hashes and native references remain verifiable.

### T-5106 — Resolve binary external references and real pseudo-C call sites

- **State:** done (2026-11-19, 89485b4c9578aba7a9895ac33a0569c1e17509a9)
- **Area:** binary
- **Why:** Archived audit/feedback cases: BE-01, BE-02. Direct external references cannot resolve to their exported imports; Pseudo-C call-location matching accepts declarations and string literals.
- **Scope:** `src/appsec_review/jobs/job_binary_evidence_indexing/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_binary_evidence_indexing.md`.
  External library/symbol pairs and consistent retained thunks resolve without conflating
  external offsets with program addresses. Unique lexical anchors exclude declarations,
  literals, continued comments and unevaluated operands; ambiguous calls remain unlocated.
  Main: 71 passed/11.84 s, two workers, seed 5106, no skips or slow cases.
  The Ghidra export script is image-baked: its image rebuild, pinned API Java compile gate,
  real-Ghidra validation and new publication/intake pin remain required and NOT RUN.

### T-5107 — Report stored binary relationships and truncated evidence accurately

- **State:** done (2026-11-19, 89485b4c9578aba7a9895ac33a0569c1e17509a9)
- **Area:** binary
- **Why:** Archived audit/feedback cases: BE-03, BE-04. Published relation counts exceed the relations actually stored; Truncated string evidence still publishes clean coverage.
- **Scope:** `src/appsec_review/jobs/job_binary_evidence_indexing/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_binary_evidence_indexing.md`.
  Shares the 71-case main selection with T-5106. Relation counts reflect persisted edges on
  both build and reuse; clipped string values propagate address-scoped gaps through the
  published summary and retrieval coverage. Broader payload-read receipts remain separate.

### T-5108 — Preserve shell dialect and uncertainty under environment bounds

- **State:** done (2026-11-19, 49a9d98df10f1da14bb47e705c80ade48838999a)
- **Area:** build
- **Why:** Archived audit/feedback cases: BE-01, BE-02, BE-03, BE-04. Shell and batch assignment grammars are conflated; Script/depth bounds suppress required taint of already inventoried scripts.
- **Scope:** `src/appsec_review/jobs/job_build_environment_analysis/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_build_environment_analysis.md`.
  Shell/batch assignments and source references now follow their dialect. Valid batch
  `@call` preserves seen/pending-script uncertainty without extra traversal slots; unsupported
  control/continuations retain gaps, original path case and redaction. Main: 82 passed/5.48 s,
  two workers, seed 5108, no skips or slow cases. Scripts were not executed.
  Dialect/uncertainty repair was introduced in `e8cf0008`; final verified revision `49a9d98d`
  additionally handles batch `@call`.

### T-5109 — Reconstruct build iterations and preserve current failure context

- **State:** done (2026-11-19, 083f216e12b0eed9aa0e9cb86548bf7002545416)
- **Area:** build
- **Why:** Archived audit/feedback cases: BI-F01, BI-F02, BI-F03. changed accepted recipes are blocked before the controller can invalidate and rebuild; successful production of a promoted recipe prevents subsequent controller reconstruction.
- **Scope:** `src/appsec_review/jobs/build_iterations.py`, `src/appsec_review/jobs/build_recipe_replay.py`; paired callers/tests identified by those cases.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_build_iteration.md`.
  Immutable historical custody is verified before selected binding changes invalidate their
  dependency closures. Compatible production progress preserves selected promotions, while new
  trials retain failed-generation admission. Product rejection retains current transaction failure
  evidence without rewriting the original success receipt. Main combined selection: 132 passed/17.35 s,
  two workers, seed 5109, no skips or slow cases; native builds/live validation not run.
  Implementation was introduced in `e33020c4`. The closure names final verified revision
  `083f216e`, which corrects two successful-build fixtures rather than introducing this fix.

### T-5110 — Read manual build transaction requests before unrelated checkout requirements

- **State:** done (2026-11-19, 083f216e12b0eed9aa0e9cb86548bf7002545416)
- **Area:** build
- **Why:** Archived audit/feedback cases: BI-F04. manual transaction CLI requires an unrelated configured checkout before reading its request.
- **Scope:** `src/appsec_review/cli.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_build_iteration.md`.
  Shares the 132-case main verification with T-5109. The audited manual CLI branch reads its
  immutable request without an unrelated checkout gate; request/configuration validation and
  registered target admission remain in place.
  Implementation was introduced in `e33020c4`; `083f216e` identifies the final tested
  revision after the related native-product fixture corrections.

### T-5111 — Validate native product bytes against declared product kind

- **State:** done (2026-11-19, 083f216e12b0eed9aa0e9cb86548bf7002545416)
- **Area:** build
- **Why:** Archived audit/feedback cases: BI-F05. explicit native product contracts can accept executable bytes as a static library.
- **Scope:** `src/appsec_review/jobs/build_recipe_replay.py`,
  `src/appsec_review/jobs/build_workspace.py`.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_build_iteration.md`.
  Shares the 132-case main verification with T-5109. Native roles use bounded byte evidence,
  including complete ELF program/dynamic metadata, rather than a declared filename.
  Late interpreter headers and static PIE flags cannot pass as shared libraries. The first
  combined run had 120 passes and 12 failures because success fixtures emitted shared-object
  bytes while declaring executables. Two fixture calls now provide real interpreter markers;
  no production gate or assertion was weakened.
  Role admission was introduced in `e33020c4` and strengthened in `737988ee`. The closure
  SHA `083f216e` is the final tested fixture-correction revision, not the role-verifier patch.

### T-5112 — Retain unknown review state bounded hunks and unique change churn

- **State:** done (2026-11-19, 8ab58ca676257f337cee31bd18ca1a6dba60142d)
- **Area:** history
- **Why:** Archived audit/feedback cases: CC-01, CC-02, CC-03, CC-06. entirely missing review facts become trusted zero-valued ranking inputs; unknown approval commit is reported as a confirmed stale approval.
- **Scope:** `src/appsec_review/jobs/job_change_context_analysis/job.py`, `metrics.py` and
  `sources.py`, with paired prioritization regressions.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_change_context_analysis.md`.
  Unknown review/approval facts remain unavailable rather than trusted zero or confirmed stale.
  Bounded hunk omissions retain explicit accounting; review-unit churn is deduplicated.
  Independent read-only review found no significant issue; main affected selection:
  51 passed/9.15 s, two workers, seed 5112, no skips or slow cases.

### T-5113 — Preserve function identity through change-priority consumption

- **State:** done (2026-11-19, 8ab58ca676257f337cee31bd18ca1a6dba60142d)
- **Area:** review
- **Why:** Archived audit/feedback cases: CC-05. final function priorities lose the fields their consumer needs.
- **Scope:** `src/appsec_review/jobs/job_change_context_analysis/job.py`, `src/appsec_review/jobs/job_review_prioritization/composite.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_change_context_analysis.md`; follow-up to closed T-171 (not reopened).
  Shares the 51-case main verification with T-5112. Exact callable identity and source spans
  survive producer/consumer joins; function boosts remain separate from file-level factors.
  Prior normalized-score, typed-threshold and artifact-lead repairs remain intact.

### T-5114 — Reject incomplete CI scanner output and bound reads before execution

- **State:** done (2026-11-19, fb969549b24fb7d733622a9031d5038a1cd874be)
- **Area:** scanners
- **Why:** Archived audit/feedback cases: CI-01, CI-03. malformed/truncated generic scanner output becomes a successful clean or incomplete scan; max_file_bytes is not an effective pre-read/pre-launch bound.
- **Scope:** `src/appsec_review/jobs/job_ci_configuration_analysis/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_ci_configuration_analysis.md`.
  Native report decoding is atomic; missing, malformed, error-shaped and truncated outputs
  retain named gaps rather than clean coverage. Source/report reads use their wired byte bounds
  before materialization or dispatch, and source-location hashes bind the same bytes.
  Main: 200 passed/8.10 s, two workers, seed 5114, no skips or slow cases. Native tools/live not run.

### T-5115 — Honor CI provider tool framework and identity settings

- **State:** done (2026-11-19, fb969549b24fb7d733622a9031d5038a1cd874be)
- **Area:** scanners
- **Why:** Archived audit/feedback cases: CI-02. advertised provider/tool/framework and identity settings do not control execution.
- **Scope:** `src/appsec_review/jobs/job_ci_configuration_analysis/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_ci_configuration_analysis.md`.
  Shares the 200-case main verification with T-5114. Configured tool subsets and empty lists
  drive the declared tasks and retain configured-disabled coverage. Unsupported providers,
  frameworks, tools, identities and non-integer bounds fail admission rather than being ignored.

### T-5116 — Preserve exact CI locations and real job hierarchy

- **State:** done (2026-11-20, b41d62d0e1be972789eea1bd6500cba1bd095dfc)
- **Area:** scanners
- **Why:** Archived audit/feedback cases: CI-04, CI-05, CI-06. native actionlint columns are discarded; canonical correlation discards exact byte spans while continuing to claim exact mapping.
- **Scope:** `src/appsec_review/jobs/job_ci_configuration_analysis/job.py` and `static_rules.py`.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 48 cases passed/16.59 s and 181 passed/8.30 s, two workers, seeds 9126/9127.
  The unique union is 226 cases (three environment guards repeat); no skips or slow tests.
  Actionlint columns retain native provenance; exact canonical byte spans survive correlation
  and incompatible mappings stay separate. Unknown spans remain explicitly coarse.
  Lexical GitHub job/step containment excludes structural keys and block-scalar command text.
  Lead promotion remains enabled. No native linter or live validation was run.
- **Refs:** `audit-results/job-audit-job_ci_configuration_analysis.md`.

### T-5117 — Replay static analysis in the accepted compile working directory

- **State:** done (2026-11-20, 39c905cad22774c00a7dfa35226e52697d3ab9be)
- **Area:** graph
- **Why:** Archived audit/feedback cases: CSA-F01. Static Analyzer ignores accepted compile working directory.
- **Scope:** `containers/tools/clang-static-analysis/clang-static.py` and
  `src/appsec_review/jobs/job_clang_static_analysis/job.py`.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 96 cases passed/6.43 s, two workers, seed 9117, no skips or slow tests.
  The wrapper uses the accepted compile cwd and resolves relative diagnostic paths in it.
  Each clang-tidy context uses a one-row compilation database.
  The wrapper is baked into the tool image: operator rebuild/verification/binding refresh
  and authorized native acceptance remain required and were not run. Mounted application
  changes separately need normal signed-source reload, not an application-image rebuild.
- **Refs:** `audit-results/job-audit-job_clang_static_analysis.md`.

### T-5118 — Preserve bounded resolving Clang diagnostic traces and valid spans

- **State:** done (2026-11-20, 39c905cad22774c00a7dfa35226e52697d3ab9be)
- **Area:** graph
- **Why:** Archived audit/feedback cases: CSA-F02, CSA-F03, CSA-F08, CSA-F09. Diagnostic traces lose resolving information and silently truncate; Out-of-range diagnostic coordinates become false exact source locations.
- **Scope:** `containers/tools/clang-static-analysis/clang-static.py`, `src/appsec_review/jobs/job_clang_static_analysis/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5117's 96-case selection. Cross-file notes/ranges retain resolving identities and
  counted omissions through observations and graph projection. Physical line/byte/UTF-8
  boundaries are checked without clamping malformed spans into exact locations.
  Incremental capture, plist reads and diagnostic accumulation obey byte/count bounds;
  malformed optional spans produce named gaps. Native-engine acceptance remains unrun.
- **Refs:** `audit-results/job-audit-job_clang_static_analysis.md`.

### T-5119 — Distinguish failed unsupported and missing Clang scopes

- **State:** done (2026-11-20, 97da81467f706f82b45d150c2f17d00143595380)
- **Area:** graph
- **Why:** Archived audit/feedback cases: CSA-F06, CSA-F07. Every translation unit can fail while coverage remains partial; Unsupported-only scopes vanish from the summary and look unavailable in coverage.
- **Scope:** `src/appsec_review/jobs/cpp_index_scopes.py`, `src/appsec_review/jobs/job_clang_static_analysis/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Clang CSA-F06/F07 completed at `39c905cad22774c00a7dfa35226e52697d3ab9be`:
  no successful selected-TU outcomes means unavailable; unsupported-only scopes retain
  applicability/counts without false unavailable-input or complete-analysis coverage.
  Main's 96-case selection passed/6.43 s. Sibling clangd CSI-K02 completed at `97da8146`:
  real admitted readers and publication preserve unsupported-only, mixed and absent inputs
  as distinct outcomes/counts; `SKIPPED_NA` is manifest metadata, not SQLite coverage.
  Main's 139-case selection passed/9.78 s, two workers, seed 3505234, no skips or slow cases,
  including the paired Clang unsupported-only regression. Native acceptance was not run.
- **Refs:** `audit-results/job-audit-job_clang_static_analysis.md`,
  `audit-results/job-audit-job_cpp_symbol_index.md`.

### T-5120 — Retain missing-build and per-scope CodeQL coverage decisions

- **State:** done (2026-11-20, 583b25283ed5485b0230a87892504ca23d57d359)
- **Area:** codeql
- **Why:** Archived audit/feedback cases: CQ-01, CQ-04, CQ-05. Compiled source without a matching build receipt disappears from the plan; Plan-only coverage gaps do not affect acceptance terminal status.
- **Scope:** `src/appsec_review/jobs/job_codeql_analysis/job.py`, `src/appsec_review/jobs/job_codeql_analysis/planning.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 170 cases passed/23.62 s and 114 passed/6.51 s, two workers, seeds 9120/9121,
  no skips or slow cases. The unique union is 281 (278 affected cases plus three guards).
  Compiled files without matching receipts retain source-bound decisions; plan-only gaps
  affect acceptance. Whole-plan seed ownership avoids false other-scope absence while each
  scope uses its own normalization. Admitted immutable domain bindings remain intact.
  No real CodeQL engine, query, image or live validation was executed.
- **Refs:** `audit-results/job-audit-job_codeql_analysis.md`; follow-up to closed T-169 (not reopened).

### T-5121 — Preserve meaningful leading dots in CodeQL source paths

- **State:** done (2026-11-20, 583b25283ed5485b0230a87892504ca23d57d359)
- **Area:** codeql
- **Why:** Archived audit/feedback cases: CQ-02. SARIF mapping strips meaningful leading dots, losing Actions locations or binding the wrong source.
- **Scope:** `src/appsec_review/jobs/job_codeql_analysis/sarif.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5120's verification. Exact `./` and known workspace-prefix handling preserves
  `.github`, `.hidden` and `..hidden` source/hash identities; traversal, foreign authorities
  and unknown absolute paths remain refused.
- **Refs:** `audit-results/job-audit-job_codeql_analysis.md`.

### T-5122 — Return scoped CodeQL export timeout outcomes without KeyError

- **State:** done (2026-11-20, 583b25283ed5485b0230a87892504ca23d57d359)
- **Area:** codeql
- **Why:** Archived audit/feedback cases: CQ-03. Export admission timeout raises KeyError instead of returning the scoped failure.
- **Scope:** `src/appsec_review/jobs/job_codeql_analysis/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5120's verification. Export reservation timeout retains its scoped failed outcome
  instead of raising `KeyError`; independent successful SARIF remains available when fail-stop
  is inactive. The real active guard still raises `ReviewStopped`.
- **Refs:** `audit-results/job-audit-job_codeql_analysis.md`.

### T-5123 — Normalize only selected CPG facts with stable identities and parse gaps

- **State:** done (2026-11-20, eadf2c800980733179d5cfbbff8fcb5aa84456e3)
- **Area:** graph
- **Why:** Archived audit/feedback cases: CPG-F01, CPG-F02, CPG-F03, CPG-F04, CPG-F08. The seeded allowlist accepts unselected suffix-matching paths; AST depth caching silently drops valid facts and makes output row-order dependent.
- **Scope:** `src/appsec_review/jobs/job_cpg_analysis/` and its CPG graph-consumer projection.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 75 cases passed/7.80 s, two workers, seed 9123, no skips or slow tests.
  Selected paths match exact identities, AST ownership is row-order independent, and malformed
  or incomplete bounded CSV produces scoped gaps. Full method identities are hashed before
  display clipping. Directory-shaped CPG output follows the invalid-output gap path without
  following target symlinks. Retirement/default-disabled policy remains unchanged.
- **Refs:** `audit-results/job-audit-job_cpg_analysis.md`.

### T-5124 — Do not cache failed CPG exports or retain failed intermediates

- **State:** done (2026-11-20, eadf2c800980733179d5cfbbff8fcb5aa84456e3)
- **Area:** graph
- **Why:** Archived audit/feedback cases: CPG-F05, CPG-F09, CPG-F10. A failed seeded export is checkpointed and never retried; Whole-program mode runs Joern for an unsupported-only scope.
- **Scope:** `src/appsec_review/jobs/job_cpg_analysis/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5123's 75-case selection. Failed/empty seeded exports do not checkpoint; retries
  use a new immutable evidence generation. Unsupported-only scopes do not dispatch.
  Cleanup removes only own disposable paths, preserving native references and prior evidence;
  foreign or symlinked roots fail integrity. No Joern, image or live validation was executed.
- **Refs:** `audit-results/job-audit-job_cpg_analysis.md`.

### T-5125 — Preserve debug range lookup bounds and public-only PDB symbols

- **State:** done (2026-11-20, e9db4656b905f985262ded943a4b2a84d409ae6e)
- **Area:** binary
- **Why:** Archived audit/feedback cases: DS-F02, DS-F03, DS-F04. Valid source-range queries by function (and DWARF compilation unit) return no existing line records; Valid fragmented records exceed an unhandled index-only bound and abort the entire extraction.
- **Scope:** `src/appsec_review/jobs/job_debug_symbol_indexing/job.py`,
  `src/appsec_review/debug_symbols/_reader_dwarf.py`, `_reader_pdb.py`, and the corresponding
  `src/appsec_review/retrieval/debug_symbols.py` and `debug_symbol_index.py` boundaries.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 199 passed/10.23 s, 193 passed/7.51 s and 30 passed/14.49 s, two workers,
  seeds 91260/91263/91264; 416 unique cases including three repeated environment guards.
  No skips or slow tests. Exact function/CU range queries reach existing line rows; mixed PDBs
  retain public/private identities. Fragmented or over-bound records produce scoped unavailable
  coverage without erasing other artifacts. Companion pairing is independent of index eligibility:
  bounds cannot turn two verified matches into a unique match or hide a sole match's diagnostics.
- **Refs:** `audit-results/job-audit-job_debug_symbol_indexing.md`; follow-up to closed T-169 (not reopened).

### T-5126 — Preserve package coordinates across dependency consumers

- **State:** done (2026-11-19, dfe9e91ff22fd14963f1ac126cf4ca671fa5302d)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: DI-04, DI-06. Normalization and OSV name projection discard usable package coordinates; Other consumers use field names the SCA producer never emits.
- **Scope:** `src/appsec_review/jobs/job_dependency_intelligence/reachability.py`, `src/appsec_review/jobs/job_dependency_intelligence/resolution.py`; paired callers/tests identified by those cases.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 91 passed/9.18 s, two workers, seed 9126, no skips or cases over 10 s.
  Normalization, real SCA publication, retrieval and priority retain ecosystem, namespace,
  case-sensitive version, PURL qualifiers/subpaths and installed-root identity. Inferred,
  conflicting, constrained and malformed grades cannot be promoted through PURL fallback.
  Complete source/read receipts remain bound; the unrelated mixed-fixture gap is in T-5056.
  Native engines, feeds, integration, acceptance and live validation were not run.
- **Refs:** `audit-results/job-audit-job_dependency_intelligence.md`; follow-up to closed T-170, T-171, T-172 (not reopened).

### T-5127 — Fingerprint dependency reachability and its advisory snapshot

- **State:** done (2026-11-19, 023cb1e007f610c2bca289dd11e15d2020354a60)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: DI-08. Inventory fingerprint excludes the reachability output and its OSV snapshot.
- **Scope:** `src/appsec_review/jobs/job_dependency_intelligence/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_dependency_intelligence.md`; follow-up to closed T-170 (not reopened).
  Inventory identity binds actual SCA document bytes, verified OSV snapshot and effective
  settings/comparator identities before immutable publication. Main: 19 passed/9.63 s,
  two workers, seed 5127, no skips or slow cases; includes static registry/direct-Dagster
  definition parity, not a Dagster run.

### T-5128 — Align dependency input requirements with actual required reads

- **State:** done (2026-11-19, 023cb1e007f610c2bca289dd11e15d2020354a60)
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: DI-09. Required loader reads disagree with optional input declarations.
- **Scope:** `src/appsec_review/jobs/job_dependency_intelligence/datasets.py`, `src/appsec_review/jobs/job_dependency_intelligence/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_dependency_intelligence.md`.
  Shares the 19-case main selection with T-5127. Four framework envelopes and three required
  summary datasets now match unconditional accepted readers. Empty/partial build outputs,
  optional C/C++/Syft/OSV inputs and actual consumption receipts retain their distinctions;
  no successful native build or additional input authority is required.

### T-5129 — Read real catalog documents once with custody and parse gaps

- **State:** done (2026-11-19, 4f0e40aa655e2a8bc2b16ab2ef475ee430e90da3)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: DI-F01, DI-F03, DI-F04, DI-F09. real catalog document payloads are all skipped by drift analysis; document fallback reads changed bytes without checking accepted document hashes.
- **Scope:** `src/appsec_review/document_issues.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 57 passed/7.07 s, two workers, seed 9129, no skips or cases over 10 s.
  Real catalog records drive one-read, hash-bound document analysis with explicit parse and
  coverage gaps. Valid OpenAPI specification extensions do not discard supported operations.
  Integration, acceptance and live validation were not run; downstream delivery remains T-5131.
- **Refs:** `audit-results/job-audit-job_document_issue_analysis.md`; follow-up to closed T-172 (not reopened).

### T-5130 — Preserve route-local guards authentication methods and operation context

- **State:** done (2026-11-19, 4f0e40aa655e2a8bc2b16ab2ef475ee430e90da3)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: DI-F05, DI-F06, DI-F07, DI-F08, DI-F10. unrelated route-local guards become file-global protection; optional OpenAPI authentication is classified as required.
- **Scope:** `src/appsec_review/document_issues.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5129's 57-case main selection. Independent review corrections preserve Rust
  lifetimes, comment-separated Python/Java annotations and attached PHP middleware without
  borrowing nested Go/JavaScript callback guards or unrelated handler context.
- **Refs:** `audit-results/job-audit-job_document_issue_analysis.md`; follow-up to closed T-172 (not reopened).

### T-5131 — Deliver document drift through the actual inference retrieval path

- **State:** done (2026-11-19, bf0833cc7644a18ea01e3626d95b41e03ef92cac)
- **Area:** review
- **Why:** Archived audit/feedback cases: DI-F02. declarations do not deliver document results to inference.
- **Scope:** `src/appsec_review/document_issues.py`, `src/appsec_review/retrieval/core.py`; paired callers/tests identified by those cases.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 125 delivery cases passed/15.61 s and 83 inference/package cases passed/54.24 s,
  two shuffled workers, no final skips or cases over 10 s. A real provisional navigation
  index reaches bounded queries and inference context through the existing late-index merge,
  without a topology cycle or promotion to scanner/control/confirmed-finding authority.
  Nine pre-existing CPG fixture failures were reproduced on the exact clean base, then corrected
  to use actual source bytes, hashes and identities; admission assertions remain intact.
  The unrelated mixed T172 fixture gap remains in T-5056. No live validation was run.
- **Refs:** `audit-results/job-audit-job_document_issue_analysis.md`; follow-up to closed T-172 (not reopened).

### T-5132 — Treat parseable scanner error documents as coverage failures

- **State:** done (2026-11-19, 4c26abe1dc3756e51ab1d43f1517bbc54e2e0cad)
- **Area:** scanners
- **Why:** Archived audit/feedback cases: EC-01. Malformed/error-shaped native reports become successful zero-result scans.
- **Scope:** `src/appsec_review/jobs/job_evidence_collection/adapters.py`, `src/appsec_review/jobs/job_evidence_collection/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Verified on main: 179 affected units passed in 11.21 s, two workers, seed 9132, none over
  10 s and no skips. Unknown native shapes fail with retained raw evidence; usable reports
  with engine diagnostics remain partial, with resolving native selectors.
  Native scanners, integration, acceptance and live validation were not run.
- **Refs:** `audit-results/job-audit-job_evidence_collection.md`; follow-up to closed T-170 (not reopened).

### T-5133 — Corroborate before caps with order-independent evidence clustering

- **State:** done (2026-11-19, 4c26abe1dc3756e51ab1d43f1517bbc54e2e0cad)
- **Area:** scanners
- **Why:** Archived audit/feedback cases: EC-02, EC-03. Cross-scanner “pre-cap” corroboration receives already capped per-tool evidence; Greedy CWE clustering is order-dependent, changing counts and identities.
- **Scope:** `src/appsec_review/jobs/job_evidence_collection/evidence.py`, `src/appsec_review/jobs/job_evidence_collection/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5132's 179-case main selection. Verified retained reports feed deterministic
  connected-span clustering before final ranking/caps; failed retry outputs never add
  agreement. Native receipts, source hashes and original omission gaps remain bound.
- **Refs:** `audit-results/job-audit-job_evidence_collection.md`; follow-up to closed T-170 (not reopened).

### T-5134 — Keep scanner submission scope and full coverage counts truthful

- **State:** done (2026-11-19, 4c26abe1dc3756e51ab1d43f1517bbc54e2e0cad)
- **Area:** scanners
- **Why:** Archived audit/feedback cases: EC-04, EC-05, EC-07. Final not-applicable totals are recomputed from truncated detail samples; Directory scanners do not enforce the accepted path selection.
- **Scope:** `src/appsec_review/jobs/job_evidence_collection/adapters.py`, `src/appsec_review/jobs/job_evidence_collection/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5132's 179-case main selection. Directory scans receive the exact hash-checked
  selection; Cppcheck reports only submitted compile-database inputs and names lost build
  context. Complete per-tool counts survive bounded explanatory samples.
- **Refs:** `audit-results/job-audit-job_evidence_collection.md`; follow-up to closed T-170 (not reopened).

### T-5135 — Read retained corroboration payloads rather than stripped control fields

- **State:** done (2026-11-19, bf0833cc7644a18ea01e3626d95b41e03ef92cac)
- **Area:** review
- **Why:** Archived audit/feedback cases: EC-06. Corroboration/disposition consumers read fields removed by handoff projection.
- **Scope:** `src/appsec_review/jobs/job_evidence_collection/job.py`, `src/appsec_review/jobs/job_review_prioritization/composite.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5131's verification. Readers follow hash-pinned domain artifacts, actual cluster
  locations and scanner dispositions, retaining read receipts even for empty fallback shards.
  Two new cases initially exceeded 10 s because they discovered unrelated host feeds.
  Their real producer/projection/correlation coverage now uses a private verified-input boundary,
  with stronger count and receipt assertions: 0.299 s and 0.281 s on main. No budget was raised.
- **Refs:** `audit-results/job-audit-job_evidence_collection.md`; follow-up to closed T-170, T-171 (not reopened).

### T-5136 — Bind every verified unit context into the durable publication snapshot

- **State:** done (2026-11-19, bca9e61c66c9a529155dc5177959d90004788bc9)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: FPG-F01. Verified package unit contexts are omitted from the durable gate binding closure.
- **Scope:** `src/appsec_review/jobs/accepted_review.py` and
  `src/appsec_review/jobs/job_final_publication_gate/verify.py`, with paired gate publication tests.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 76 passed/28.4 s, two workers, seed 9136, no skips or cases over 10 s.
  Verified package-manifest contexts remain exact deduplicated path/hash bindings, not inlined
  protected data. Real sealed snapshots reject later context removal or changed bytes without
  relying on current upstream pointers or live configuration. Current SARIF consumption also
  passes. Integration, acceptance and live validation were not run.
- **Refs:** `audit-results/job-audit-job_final_publication_gate.md`.

### T-5137 — Reject contradictory certified buckets and counts

- **State:** done (2026-11-19, bca9e61c66c9a529155dc5177959d90004788bc9)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: FPG-F02. Gate sealing and the shared certificate reader accept contradictory bucket/count projections.
- **Scope:** `src/appsec_review/jobs/job_final_publication_gate/job.py`, `src/appsec_review/jobs/job_final_publication_gate/verify.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5136's 76-case main selection. Sealing reconciles the complete classification
  against the verified review. The certificate reader rejects duplicate package identities,
  inconsistent state/withholding buckets and every contradictory bucket/count projection;
  supported, withheld, empty and historical availability behavior remains explicit.
- **Refs:** `audit-results/job-audit-job_final_publication_gate.md`.

### T-5138 — Export only evidence-backed SARIF flows fixes classifications and severity

- **State:** done (2026-11-19, 9586762a38875517b0ab20652839d99581dee20f)
- **Area:** review
- **Why:** Archived audit/feedback cases: FR-F05, FR-F06, FR-F07. The wired SARIF exporter silently drops every trace and validated fix; Unclassified SARIF findings are invented as authentication/OWASP A07 findings.
- **Scope:** `src/appsec_review/jobs/job_final_report_publication/sarif.py`,
  `src/appsec_review/reporting/sarif.py`, `src/appsec_review/reporting/sarif_export.py`.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 60 passed/5.04 s, two workers, seed 9138, no skips or cases over 10 s; independent
  review found no significant issue. Bound qualified exact edits retain byte offsets and
  assurance, including multibyte and new-file changes; redacted or altered edits are omitted.
  Unknown taxonomy stays unclassified, and rule severity cannot depend on the first finding.
  Current producers provide no admitted ordered trace, so export names that omission rather
  than synthesizing one. This does not claim live PoC verification or resolved findings.
  Integration, acceptance, live validation and external SARIF upload were not run.
- **Refs:** `audit-results/job-audit-job_final_report_publication.md`; follow-up to closed T-176 (not reopened).

### T-5139 — Carry certified reachable supply-chain facts into the report

- **State:** done (2026-11-19, e80e099908d74e4f1fca7714c8bcd99e7dce76ce)
- **Area:** review
- **Why:** Archived audit/feedback cases: FR-F08. Reachable supply-chain count is permanently zero because its input is forbidden.
- **Scope:** `src/appsec_review/jobs/job_final_report_publication/report.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_final_report_publication.md`; follow-up to closed T-176 (not reopened).
  The false zero is repaired in report `/4`: absent gate-certified reachability is `null`
  with `certified_reachability_unavailable`, rendered N/A with an explanation. No proxy or new
  input was introduced; positive certified reachability counting remains unavailable, not
  claimed implemented. Historical numeric reports retain their original semantics. Main report
  and static schema selection: 122 passed/11.46 s, two workers, seed 5139, no skips or slow cases.

### T-5140 — Conserve report bounds completion metrics and renderer outcomes

- **State:** done (2026-11-19, e80e099908d74e4f1fca7714c8bcd99e7dce76ce)
- **Area:** review
- **Why:** Archived audit/feedback cases: FR-F09, FR-F10. Legal chain volume can make final report assembly fail its own schema; Completion summary drops new report metrics and disabled-PDF outcomes.
- **Scope:** `src/appsec_review/jobs/job_final_report_publication/job.py`, `src/appsec_review/jobs/job_final_report_publication/report.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_final_report_publication.md`; follow-up to closed T-176 (not reopened).
  Shares the 122-case main selection with T-5139. Report `/4` represents all admitted chains
  and derived gaps; prior schemas remain unchanged. Completion retains nullable snapshot
  measurements without summing ratios, and distinguishes rendered/failed/disabled PDF outcomes.
  The inherited static schema inventory omitted SARIF; its name was restored without weakening
  assertions or executing heavy legacy fixtures. Native rendering/live validation was not run.

### T-5141 — Update only active required image pins by default

- **State:** done (2026-11-21, b6b50202eabe1cc13c70570be50cb37e66030164; verified at f8afa77480ca0065278ec0abde7b3916db764abd)
- **Area:** images
- **Why:** Archived audit/feedback cases: IP-F01. Default pin updater still requires retired manual Joern/SVF images.
- **Scope:** `src/appsec_review/jobs/job_image_pin_verification/pins.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_image_pin_verification.md`; follow-up to closed T-168 (not reopened).

### T-5142 — Verify declared preinstalled CodeQL runtime identities at readiness

- **State:** done (2026-11-21, b6b50202eabe1cc13c70570be50cb37e66030164 and f8afa77480ca0065278ec0abde7b3916db764abd)
- **Area:** images
- **Why:** Archived audit/feedback cases: IP-F02. Gate omits declared preinstalled CodeQL runtime IDs.
- **Scope:** `src/appsec_review/config/host_pins.py`, `src/appsec_review/jobs/job_image_pin_verification/job.py`; paired callers/tests identified by those cases.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  T-5141/T-5142 passed the exact 152-case owner union on main in 8.64 s, two workers,
  seed 25142, without skips or cases over 10 s. Default selection excludes retired optional
  tools but preserves explicit selections. Readiness inspects frozen CodeQL build/runtime IDs
  and preserves per-reference diagnostics. ID-only references remain `tag=None`: bulk signing
  retains `skipped_absent`, while the readiness gate remains strict for an absent declared ID.
  Engine/signing boundaries were faked; no real image, host pin, signing policy or binding changed.
  Operator rollout and positive acceptance remain outside this closure (T-5263).
- **Refs:** `audit-results/job-audit-job_image_pin_verification.md`.

### T-5143 — Honor evidence request wire shapes and zero retrieval budgets

- **State:** done (2026-11-19, d6e7b56c398525abe058d8d06b7a6143994e18a1)
- **Area:** review
- **Why:** Archived audit/feedback cases: ISR-F01, ISR-F05. Round-2 fulfillment consumes incompatible request and retrieval wire formats; Configured zero retrieval queries silently becomes one.
- **Scope:** `src/appsec_review/jobs/job_inference_security_review/evidence_fulfillment.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_inference_security_review.md`; follow-up to closed T-173 (not reopened).
  Canonical obligation questions and real retrieval rows retain shard/manifest/content
  identities, locations and partial qualifications. Delivery is not semantic satisfaction.
  Team and chain cells preserve zero-query profiles and final-only execution without widening
  grants. Main: 74 passed/3.95 s, two workers, seed 5143, no skips or slow cases.

### T-5144 — Require verifier blindness evidence for independent confirmation

- **State:** done (2026-11-19, c1343965c1af975f7cb786e2657c852b099c9823)
- **Area:** review
- **Why:** Archived audit/feedback cases: ISR-F02. Missing verifier blindness receipt can still yield independent confirmation.
- **Scope:** `src/appsec_review/jobs/job_inference_security_review/teams.py`,
  `src/appsec_review/review/independence.py`; real cell receipt/replay and unchanged R5 consumer
  regressions. Missing, invalid and nonblind request checks cannot certify independence.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_inference_security_review.md`; fail-closed R3/R5 and batch/streaming blindness hardening in `7d12e097a` (`feat/audit-remediation`, 2026-12-16, `tests/unit/review/test_isr_f02_blindness.py`).
  Main independence/adjudication/audit selection: 55 passed/10.45 s, two workers, seed 5144,
  no skips or cases over ten seconds, including the nullable-request audit guard. Owner's
  earlier unchanged property-test timing outlier (11.52 s) remains recorded; standalone and
  subsequent parallel runs passed without weakening examples or assertions.

### T-5145 — Keep failed judges distinct from intentionally not-convened judges

- **State:** done (2026-11-19, a588fa2247a2c4eb743753a7d84973bf1a6f0ff2)
- **Area:** review
- **Why:** Archived audit/feedback cases: ISR-F03. Failed judges are relabeled “not convened” and become PoC candidates.
- **Scope:** `src/appsec_review/jobs/job_inference_security_review/teams.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 112 passed/16.33 s, two workers, seed 9145, no skips or cases over 10 s.
  Selected judge failures and missing terminal evidence block PoC eligibility; successful
  terminal identities and admitted verdict identities must match exactly. Every admitted
  verdict survives publication across rounds, without the former eight-item serialization
  or schema cap. Historical valid finding-package/2 bytes and closed element constraints remain.
  Models, integration, acceptance and live validation were not run.
- **Refs:** `audit-results/job-audit-job_inference_security_review.md`.

### T-5146 — Honor disabled model profiles throughout inference dispatch

- **State:** done (2026-11-19, a588fa2247a2c4eb743753a7d84973bf1a6f0ff2)
- **Area:** review
- **Why:** Archived audit/feedback cases: ISR-F04. `models.<profile>.enabled=false` is ignored outside chain dispatch.
- **Scope:** `src/appsec_review/jobs/job_inference_security_review/stages.py`, `src/appsec_review/jobs/job_inference_security_review/teams.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5145's 112-case main selection. Disabled profiles cannot dispatch model calls or
  spend cell budgets; deterministic triage and documented planner fallbacks remain explicit.
  Enabled zero-query profiles still perform final-only work without retrieval.
- **Refs:** `audit-results/job-audit-job_inference_security_review.md`; follow-up to closed T-173 (not reopened).

### T-5147 — Publish JVM provenance and invalidate changed command indexes

- **State:** done (2026-11-19, ee2c095f1622c281ad87b10b34bd8f972c2da46f)
- **Area:** build
- **Why:** Archived audit/feedback cases: LB-F01, LB-F02. JVM provenance shards are written but omitted from the accepted manifest; equal JVM artifact bytes reuse a stale command/provenance index.
- **Scope:** `src/appsec_review/jobs/job_language_build/jvm.py` and its `job.py` publication path.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 200 affected language/controller/preservation cases passed/24.87 s, two workers,
  seed 9147, no skips or cases over 10 s. Accepted manifests include verified JVM shards;
  full provenance inputs bind reuse. Publication reconciles shards with final receipt status,
  artifacts and gaps, so a rejected transaction cannot publish stale successful provenance.
  Independent review corrections were verified before integration; no native/live validation.
- **Refs:** `audit-results/job-audit-job_language_build.md`.

### T-5148 — Honor Rust metadata and dotnet PHP build policies

- **State:** done (2026-11-19, ee2c095f1622c281ad87b10b34bd8f972c2da46f)
- **Area:** build
- **Why:** Archived audit/feedback cases: LB-F03, LB-F05, LB-F06. nondefault Rust target/profile adds build-only flags to `cargo metadata`; accepted `.NET` publish/pack/AOT prohibitions are not enforced.
- **Scope:** `src/appsec_review/jobs/job_language_build/dotnet.py`, `src/appsec_review/jobs/job_language_build/php.py`; paired callers/tests identified by those cases.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5147's 200-case selection. Metadata receives only applicable Cargo options;
  .NET restrictions cover project-qualified Publish/Pack targets and AOT before executor
  resolution. Required Composer locks retain exact admitted directory/path/hash custody.
- **Refs:** `audit-results/job-audit-job_language_build.md`.

### T-5149 — Keep identical compiler argv distinct across working directories

- **State:** done (2026-11-19, ee2c095f1622c281ad87b10b34bd8f972c2da46f)
- **Area:** build
- **Why:** Archived audit/feedback cases: LB-F04. capture reconciliation merges identical argv across different working directories.
- **Scope:** `src/appsec_review/jobs/job_language_build/capture.py` and its `job.py` consumers.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5147's 200-case selection. Captured cwd participates in reconciliation identity;
  ambiguous wrapper records stay unmatched with a gap, never borrowing another directory's
  compile or link provenance.
- **Refs:** `audit-results/job-audit-job_language_build.md`.

### T-5150 — Apply configured diagnostic tail bounds to every build family

- **State:** done (2026-11-19, ee2c095f1622c281ad87b10b34bd8f972c2da46f)
- **Area:** build
- **Why:** Archived audit/feedback cases: LB-F07. non-JVM `diagnostic_tail_bytes` is accepted but does not bound tails.
- **Scope:** `src/appsec_review/jobs/job_language_build/job.py` and `src/appsec_review/jobs/build_iterations.py`.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5147's 200-case selection. Retention and failure diagnosis use the frozen family's
  byte limit, including permitted zero and multibyte cases; Java maps to JVM settings.
  Missing/invalid configurable settings fail explicitly. Full stream evidence remains hash-verified
  and unchanged; only families without this option retain the existing default.
- **Refs:** `audit-results/job-audit-job_language_build.md`.

### T-5151 — Preserve dependency OpenVEX identity gaps nullable coordinates and telemetry

- **State:** done (2026-11-19, 3dd3c1f441148caf3361796daf7897e847d4a198)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: OX-01, OX-02, OX-03, OX-06. Dependency product omits source/configuration identity; Empty/all-positive dependency export drops upstream coverage gaps.
- **Scope:** `src/appsec_review/jobs/job_openvex_export/dependencies.py`, `src/appsec_review/jobs/job_openvex_export/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_openvex_export.md`; follow-up to closed T-170, T-176 (not reopened).
  Primary integration `c6797112c7a8b84a0deaed46f5286f65d256d957`; the State commit completes
  verified historical companion aggregation, accepted/reuse/replay deduplication and separate
  primary counts. Missing companions remain null measurements, not zero. Main selections:
  134 passed/130.53 s and 138 passed/28.07 s, two workers, seed 5151, no skips or individual
  cases over ten seconds. No live export or review was run.

### T-5152 — Enforce dependency result and aggregate OpenVEX input bounds

- **State:** done (2026-11-19, 3dd3c1f441148caf3361796daf7897e847d4a198)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: OX-04, OX-05. Dependency result is read with the document byte limit only at acceptance; Separate dependency reader bypasses aggregate input limits.
- **Scope:** `src/appsec_review/jobs/job_openvex_export/dependencies.py`, `src/appsec_review/jobs/job_openvex_export/inputs.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_openvex_export.md`; follow-up to closed T-176 (not reopened).
  Shares the two main selections with T-5151. Dependency/source/schema bindings share one
  unique-path/hash inventory; result and document bounds apply before writing and on reproof.

### T-5153 — Reject malformed OWASP model field types within the bounded cell

- **State:** done (2026-11-19, 033ef93d037e2a07389beef76c809275d7abf8f5)
- **Area:** review
- **Why:** Archived audit/feedback cases: OCA-F02. Malformed JSON field types escape model error handling and fail a whole cell.
- **Scope:** `src/appsec_review/owasp_workbench/assessment.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 151 cases passed/12.11 s plus 59 complementary cases passed/66.0 s, two workers,
  no skips or cases over 10 s. Malformed response/retrieval fields remain within the bounded
  model-error path, preserving explicit reasons and earlier completed batch results.
  All model calls were inert doubles; no provider or live validation was run.
- **Refs:** `audit-results/job-audit-job_owasp_control_assessment.md`.

### T-5154 — Conserve OWASP dispatch and characterization gap accounting

- **State:** done (2026-11-19, 033ef93d037e2a07389beef76c809275d7abf8f5)
- **Area:** review
- **Why:** Archived audit/feedback cases: OCA-F03, OCA-F04. Part splitting reports undispatched rows as dispatched/reviewed and undercounts partial coverage; Characterization gaps disappear from the published coverage/status.
- **Scope:** `src/appsec_review/jobs/job_owasp_control_assessment/job.py`, `src/appsec_review/owasp_workbench/batching.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5153's 210-case selection. Per-row/part accounting counts actual dispatches;
  reuse and pre-dispatch failure add no new calls. Pending rows, partial adverse obligations
  and load/classification gaps survive final coverage and publication.
- **Refs:** `audit-results/job-audit-job_owasp_control_assessment.md`.

### T-5155 — Accept resolving OWASP prerequisite citations and adverse qualifications

- **State:** done (2026-11-19, 033ef93d037e2a07389beef76c809275d7abf8f5)
- **Area:** review
- **Why:** Archived audit/feedback cases: OCA-F05, OCA-F07. Required caller/callee prerequisite citations cannot pass subject acceptance; Adverse qualification rows wrongly require a target evidence resolver at publication.
- **Scope:** `src/appsec_review/jobs/job_owasp_control_assessment/job.py`, `src/appsec_review/owasp_workbench/assessment.py`; paired callers/tests identified by those cases.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5153's 210-case selection. Primary evidence stays decisive; re-resolved complete
  source functions may supply scoped prerequisite context, not semantic call-graph proof.
  Original qualified identities and spaced/commented member/qualified calls remain rejected.
  Synthetic adverse qualification does not require a target resolver or assess production controls.
- **Refs:** `audit-results/job-audit-job_owasp_control_assessment.md`.

### T-5156 — Make workbench filters retrieve finding-package records

- **State:** done (2026-11-21, 9e159ce52eb2a4dc1bb63a7257362c89ce8a8cf8; verified at 9841059dd380eac50f12fdf0002e1fa82787aff9)
- **Area:** review
- **Why:** Archived audit/feedback cases: OCA-F06. Advertised workbench filters miss finding-package records.
- **Scope:** `src/appsec_review/owasp_workbench/indexes.py` and actual immutable
  finding-package publication/query consumers.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main verification through `9841059d` preserves the exact 716-case owner union for the OWASP
  closure and shared retrieval changes. The seven groups passed 170/78/182/144/12/7/123 cases
  in 24.29/77.11/44.29/70.46/3.21/3.49/13.88 s, respectively, with two workers and no
  skipped or over-10-second cases. Five pytest-version-dependent automatic IDs were replaced
  by explicit labels across 15 unchanged cases; only those 15 were repeated (4.24 s).
  Whole-module AST proofs and actual parameter indices preserve inputs, assertions and case
  correspondence. Four owner test sources were normalized to their already-committed LF bytes
  before execution, retaining original byte hashes and AST equivalence.
  The five excluded baseline failures remain open under T-5267/T-5268 and are not passes.
  Model/native/provider, integration, acceptance, deployment and live-review validation were
  not run. This evidence also covers the completed T-5003/T-5005/T-5007/T-5009 criteria and
  the bounded K03 portion of T-5004; it does not close unrelated legacy work.
- **Refs:** `audit-results/job-audit-job_owasp_control_assessment.md`.

### T-5157 — Resolve bounded PoC declarations from the correct accepted build

- **State:** done (2026-11-19, e5cc0b31a47de2447c3d9a7ed6e7bdb39b224d2b)
- **Area:** review
- **Why:** Archived audit/feedback cases: POC-F01, POC-F02, POC-F05, POC-F08. Build lookup stops at an unrelated workspace containing the same source; Declaration retrieval is not hash-verified accepted-source retrieval.
- **Scope:** `src/appsec_review/jobs/job_poc_generation/buildctx.py` and the private
  `buildcheck.py` materialization/replay path.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 151 passed/11.18 s, two workers, seed 9157, no skips or cases over 10 s; independent
  review found no significant issue. Lookup searches eligible accepted receipts without an
  unrelated workspace masking the matching command. Actual byte/hash/path custody applies to
  source reads and materialization; combined object limits and macro operands remain explicit.
  Compilers, models, PoCs, integration, acceptance and live validation were not executed.
- **Refs:** `audit-results/job-audit-job_poc_generation.md`.

### T-5158 — Validate actual PoC calls bounds numeric triggers and denied names

- **State:** done (2026-11-19, 77d228461b7a2ee344cef5587b26ad387a4d2761)
- **Area:** review
- **Why:** Archived audit/feedback cases: POC-F03, POC-F04, POC-F07, POC-F10. A sink reference counts as a sink call; Loop bounds ignore direction and inclusive endpoints.
- **Scope:** `src/appsec_review/jobs/job_poc_generation/policy.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_poc_generation.md`.
  Primary integration `13eb7465b32cc0e8eb88b0c07f61ae9bc70691c1`; the State commit also
  refuses unproven typed unsigned negation instead of treating `-1u` as mathematical `-1`.
  Main strict affected selection: 167 passed/13.50 s, two workers, seed 5158, no skips or
  slow cases. Compiler/model/target execution was faked at external boundaries only.
  POC-F09 unchecked-trigger aggregation remains separately open under T-5159.

### T-5159 — Bound PoC briefs and retain nested compile qualifications

- **State:** done (2026-11-19, e5cc0b31a47de2447c3d9a7ed6e7bdb39b224d2b)
- **Area:** review
- **Why:** Archived audit/feedback cases: POC-F06, POC-F09. `max_brief_bytes` is not an enforced bound; Nested compile/brief qualifications disappear from published coverage.
- **Scope:** `src/appsec_review/jobs/job_poc_generation/job.py`, `brief.py` and `writer.py`.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5157's 151-case main selection. Complete canonical brief bytes, including newline,
  must fit the configured budget at publication and consumption; oversized evidence is refused,
  not trimmed. Nested qualifications and unchecked triggers remain in coverage, with an explicit
  public overflow count and complete protected details. `compile_verified` remains compile-only
  assurance; qualified output is not presented as clean coverage or runtime verification.
- **Refs:** `audit-results/job-audit-job_poc_generation.md`.

### T-5160 — Bind hardening conclusions to the exact binary command and evidence

- **State:** done (2026-11-19, 1bad89cb4bbb8dd813f5b12826109f3e53d92b31)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: PBS-F01, PBS-F02, PBS-F04, PBS-F05, PBS-F09. Case-wide flags falsely create requested-versus-binary failures; Basename collisions produce false exact provenance.
- **Scope:** `src/appsec_review/jobs/job_post_build_security_assessment/assessment.py`, `src/appsec_review/jobs/job_post_build_security_assessment/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 117 passed/8.78 s, two workers, seed 9160, no skips or cases over 10 s.
  Exact producing paths/cwd/hash bindings replace basename or case-wide flag assumptions;
  effective options retain overrides and unresolved direct/forwarded response-file uncertainty.
  Model observations must resolve their evidence to the admitted subject. Independent review
  corrections were verified before integration; no native/model or live execution was run.
- **Refs:** `audit-results/job-audit-job_post_build_security_assessment.md`; follow-up to closed T-172 (not reopened).

### T-5161 — Keep post-build shards immutable and rejected artifact hashes rejected

- **State:** done (2026-11-19, 1bad89cb4bbb8dd813f5b12826109f3e53d92b31)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: PBS-F03, PBS-F07, PBS-F11. Changed inference results reuse an old shard while advertising new source artifacts; Oversize-artifact gap records crash first-time indexing.
- **Scope:** `src/appsec_review/jobs/job_post_build_security_assessment/assessment.py`, `src/appsec_review/jobs/job_post_build_security_assessment/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5160's 117-case selection. Verified stage contents/hashes and effective settings
  bind immutable shard identity; changed projections cannot reuse an old shard. Rejected
  catalog paths and post-provenance hash changes remain excluded, with indexable bounded gaps.
- **Refs:** `audit-results/job-audit-job_post_build_security_assessment.md`.

### T-5162 — Reject error-shaped post-build model assessments

- **State:** done (2026-11-19, 1bad89cb4bbb8dd813f5b12826109f3e53d92b31)
- **Area:** review
- **Why:** Archived audit/feedback cases: PBS-F08. Error-shaped model replies become successful empty assessments.
- **Scope:** `src/appsec_review/jobs/job_post_build_security_assessment/assessment.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5160's selection. Closed response/observation validation rejects missing or
  error-shaped replies through existing bounded retries, rather than inventing empty success.
- **Refs:** `audit-results/job-audit-job_post_build_security_assessment.md`.

### T-5163 — Interpret PE Mach-O and truncated ELF protection evidence correctly

- **State:** done (2026-11-19, 1bad89cb4bbb8dd813f5b12826109f3e53d92b31)
- **Area:** binary
- **Why:** Archived audit/feedback cases: PBS-F12, PBS-F13, PBS-F14. PE32 is incorrectly required to have 64-bit high-entropy VA; Valid Mach-O `.o` files take the COFF parser.
- **Scope:** `src/appsec_review/jobs/job_post_build_security_assessment/assessment.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5160's selection. PE32 does not require PE32+ high-entropy VA; Mach-O magic wins
  over object suffixes. Incomplete ELF evidence, including ambiguously classified ET_DYN,
  produces unknown protection checks rather than false absence or non-applicability.
  Unassigned PBS-F06/F10/F15 leads are not claimed resolved by these changes.
- **Refs:** `audit-results/job-audit-job_post_build_security_assessment.md`.

### T-5164 — Index duplicate profile content without conflicting source identities

- **State:** done (2026-11-19, 7834895251763484c3098da73318c8ebe97f8256)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: PD-01. Identical report copies at different paths abort indexing.
- **Scope:** `src/appsec_review/jobs/job_profile_data/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 82 passed/7.40 s, two workers, seed 9164, no skips or cases over 10 s.
  Report path/hash identity preserves distinct origins of identical copies; normalized rows,
  metadata and coverage bind immutable shard reuse. No profiler or live workload was run.
- **Refs:** `audit-results/job-audit-job_profile_data.md`.

### T-5165 — Preserve Callgrind perf LLVM and UTF-8 profile semantics

- **State:** done (2026-11-19, 7834895251763484c3098da73318c8ebe97f8256)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: PD-02, PD-03, PD-04, PD-09. Callgrind call costs are attached to the wrong source line; Perf sample periods become part of the event identity.
- **Scope:** `src/appsec_review/jobs/job_profile_data/parsers.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5164's 82-case selection. Self/call-inclusive metrics keep distinct callee/callsite
  coordinates; perf periods do not become event identity or invented weights. LLVM header gaps
  and UTF-8 prefix/accepted-byte distinctions remain explicit. Reserved Callgrind unknown-file
  markers become unlocated with a gap, retaining measured costs and known-file controls.
- **Refs:** `audit-results/job-audit-job_profile_data.md`.

### T-5166 — Route profile queries and retain source attribution and gaps

- **State:** done (2026-11-19, 7834895251763484c3098da73318c8ebe97f8256)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: PD-05, PD-06, PD-07, PD-10. The declared dataset retrieval route cannot retrieve the dataset; Engineering-signals path filtering discards profile rows with that exact source.
- **Scope:** `src/appsec_review/jobs/job_profile_data/datasets.py`, `src/appsec_review/retrieval/core.py`; paired callers/tests identified by those cases.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5164's selection. Profile filtering precedes bounds/pagination and preserves empty
  result coverage. Located facts remain file-specific; unlocated facts remain same-build
  context without a fabricated verified source location. The independent review finding and
  its real publication/context regression were verified before integration.
- **Refs:** `audit-results/job-audit-job_profile_data.md`; follow-up to closed T-172 (not reopened).

### T-5167 — Keep canonical CMake build directories and output requirements aligned

- **State:** done (2026-11-19, aeb53814124562953ed5c4e77f2d9a681c67209e)
- **Area:** build
- **Why:** Archived audit/feedback cases: PB-F01. CMake canonicalization changes the build directory but keeps old output requirements.
- **Scope:** `src/appsec_review/jobs/job_project_build/job.py`.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 61 passed/16.00 s, two workers, seed 9167, no skips or cases over 10 s.
  A selected CMake recipe retains its coupled directory/options/cwd/output contract;
  marker-derived defaults apply only when no recipe is selected. No builds were executed.
- **Refs:** `audit-results/job-audit-job_project_build.md`.

### T-5168 — Admit reusable native planning records without invented image bindings

- **State:** done (2026-11-19, aeb53814124562953ed5c4e77f2d9a681c67209e)
- **Area:** build
- **Why:** Archived audit/feedback cases: PB-F02. native planning records make valid project-job checkpoints and whole-job reuse fail admission.
- **Scope:** `src/appsec_review/jobs/job_project_build/job.py` and `src/appsec_review/jobs/build_topology_artifacts.py`.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5167's 61-case selection. Only runner-established closed planning contexts omit
  execution-image binding; recipe/refinement/source/configuration/release and selected-promotion
  checks remain. Actual execution image checks and immutable checkpoints remain enforced.
  The corrected shared test proves both successful reuse and a second call before rejecting
  an attempted checkpoint overwrite, while retaining the original checkpoint bytes.
- **Refs:** `audit-results/job-audit-job_project_build.md`.

### T-5169 — Handle absent optional builds without sticky admission violations

- **State:** done (2026-11-19, 3dce5c2ff5b907536058dcbd90394fc36e9dae24)
- **Area:** review
- **Why:** Archived audit/feedback cases: RMP-02. Missing optional build becomes a sticky input-contract failure.
- **Scope:** `src/appsec_review/jobs/job_remediation_planning/inputs.py` and its `job.py` factory wiring.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 18 passed/4.35 s, two workers, seed 9169, no skips or cases over 10 s.
  Planning uses the existing contract-aware optional loader; absent/unsupplied builds remain
  unavailable without a sticky violation. Required readers and undeclared/foreign/tampered
  input refusals are unchanged. No target/compiler/model or live execution was performed.
- **Refs:** `audit-results/job-audit-job_remediation_planning.md`.

### T-5170 — Retain discovered source gaps when remediation writing fails

- **State:** done (2026-11-19, 3dce5c2ff5b907536058dcbd90394fc36e9dae24)
- **Area:** review
- **Why:** Archived audit/feedback cases: RMP-03. Writer/patch failure drops already-discovered source gaps.
- **Scope:** `src/appsec_review/jobs/job_remediation_planning/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5169's 18-case selection. Source gaps are captured before writer work and survive
  timeout, invalid response and invalid exact-patch outcomes with the bounded failure cause.
  Successful proposals retain the same source identity, gaps and non-runtime assurance.
- **Refs:** `audit-results/job-audit-job_remediation_planning.md`.

### T-5171 — Preserve bounded validation source and exact build working-directory context

- **State:** done (2026-11-19, 6bb90ba113133bf67f484ba76c621ab10c3315ba)
- **Area:** review
- **Why:** Archived audit/feedback cases: RV-F02, RV-F03, RV-F07. Related files in the same build are mistaken for a multi-build proposal; Validation source-context bounds are fingerprinted but not enforced.
- **Scope:** `src/appsec_review/jobs/job_remediation_validation/job.py`, `src/appsec_review/jobs/job_remediation_validation/workspace.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 194 affected validation/patch cases passed/9.08 s; 41 paired package/planning cases
  passed/14.41 s, two workers, no skips or cases over 10 s. Same-build supporting files are
  not multiple builds; source admission, copy and exact-patch rereads enforce byte/hash bounds.
  Recorded producer cwd reaches replay and include lookup without guessing or double-prefixing
  source paths. The newer planning fixture now uses the actual native row serializer; its
  unchanged positive assertion failed before correction and passed afterward.
  Only mounted application source changed, not the baked native tool wrapper. No image build,
  compiler/model, integration, acceptance or live validation was performed.
- **Refs:** `audit-results/job-audit-job_remediation_validation.md`.

### T-5172 — Apply valid C++ patches and unified diffs without lexical misclassification

- **State:** done (2026-11-19, 6bb90ba113133bf67f484ba76c621ab10c3315ba)
- **Area:** review
- **Why:** Archived audit/feedback cases: RV-F04, RV-F06. Legal existing C++ digit separators reject otherwise applicable patches; Exported unified-diff helper misplaces zero-context insertions and ignores new counts.
- **Scope:** `src/appsec_review/jobs/job_poc_generation/static_compile_check.py` and
  `src/appsec_review/jobs/job_remediation_validation/static_validator.py`. The broken unified-diff
  helper is latent: current validation uses `apply_exact` and `after_text`, not that branch.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5171's verification. Valid numeric digit separators retain literal/comment and
  prohibited-call checks. The exported diff helper enforces coordinates/counts/context and
  rejects truncated records; explicit no-final-newline and CRLF controls remain valid.
  Production validation continues to use exact edits and after-text, not the latent diff path.
- **Refs:** `audit-results/job-audit-job_remediation_validation.md`.

### T-5173 — Preserve failed CodeQL language coverage in review indexes

- **State:** done (2026-11-20, 177965e7ff284390dbc620bc05ecdf683b5e3b43)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: RDI-F02. Failed CodeQL coverage is published as a complete language lane.
- **Scope:** `src/appsec_review/indexing/matrix.py`,
  `src/appsec_review/jobs/job_review_data_indexing/job.py` and the
  `job_codeql_analysis/job.py` execution-result publication boundary.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 174 combined indexing/prioritization cases passed in 26.62 s, two workers, seed 9173,
  no skips or cases over 10 s. The actual publisher, normalizer, runner control projection
  and admitted reader preserve failed/successful scope coverage and exact build-unit identity.
  Scope bindings travel in an immutable attempt-owned domain artifact with verified read
  receipts, not private task fields or guessed scope names. No engine or live run was executed.
- **Refs:** `audit-results/job-audit-job_review_data_indexing.md`; follow-up to closed T-172 (not reopened).

### T-5174 — Bound review-index relations facts and threat retrieval without corrupting totals

- **State:** done (2026-11-20, 177965e7ff284390dbc620bc05ecdf683b5e3b43)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: RDI-F03, RDI-F05, RDI-F06, RDI-F07. `max_links_per_rule` does not bound emitted relationships; Threat-boundary nested caps corrupt totals without a truncation gap.
- **Scope:** `src/appsec_review/indexing/products.py`, `src/appsec_review/jobs/job_review_data_indexing/job.py`; paired callers/tests identified by those cases.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5173's 174-case selection, including the restored ten-query fixture.
  Link budgets count emitted edges and atomic provenance bundles; composed facts retain
  deterministic bounds and omitted counts. Threat detail totals survive bounded samples.
  Filtered keyset reads enforce row/deadline/response bounds without losing withheld results.
- **Refs:** `audit-results/job-audit-job_review_data_indexing.md`; follow-up to closed T-172, T-173 (not reopened).

### T-5175 — Build OWASP inventory from the admitted publication rather than a floating pointer

- **State:** done (2026-11-20, 177965e7ff284390dbc620bc05ecdf683b5e3b43)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: RDI-F04. Inventory trusts the floating OWASP pointer rather than the admitted publication.
- **Scope:** `src/appsec_review/jobs/job_review_data_indexing/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5173's 174-case selection. Inventory and products select the same admitted
  publication, validate manifest/member custody and counts, and retain actual read receipts.
  Invalid or unsupplied publications cannot become indexed rows.
- **Refs:** `audit-results/job-audit-job_review_data_indexing.md`.

### T-5176 — Retain package gaps qualifications and scoped artifact grants

- **State:** done (2026-11-19, 119476b93aa8812648dc2db983f6f301a4d03644)
- **Area:** review
- **Why:** Archived audit/feedback cases: RPA-01, RPA-02, RPA-03. An empty package set erases accepted coverage gaps and publishes success; Selected partial build facts lose their omitted-work qualifications.
- **Scope:** `src/appsec_review/jobs/job_review_package_assembly/job.py`, `src/appsec_review/review_packages.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main's 41-case package/planning selection passed/14.41 s with no skips or slow cases,
  including 15 new package regressions. Input gaps survive empty membership; selected build
  qualifications retain exact producer reasons and never invent upstream omission counts.
  Artifact grants are restricted to package scope and still require declared pinned inputs
  and verified shard reads. Legacy graph assertion/timing gaps are recorded in T-5056.
- **Refs:** `audit-results/job-audit-job_review_package_assembly.md`.

### T-5177 — Deliver promoted leads and the bounded hunt queue to real consumers

- **State:** done (2026-11-20, 5efafe0ef48610ad5ef9ab07d28f9fd65d4cf2ee)
- **Area:** review
- **Why:** Archived audit/feedback cases: RP-02. Promoted leads and the full hunt queue stop at artifact publication.
- **Scope:** `src/appsec_review/jobs/job_review_prioritization/job.py`, `src/appsec_review/review/packages.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main's 174-case combined selection passed in 26.62 s without skips or slow cases.
  Full routing populations reach the existing indexed review-signal and accepted package
  paths with original pins and bounded omission gaps; no new worker grants or scanner authority.
- **Refs:** `audit-results/job-audit-job_review_prioritization.md`; follow-up to closed T-170, T-171, T-172 (not reopened).

### T-5178 — Preserve prioritization coverage and omitted-context qualifications

- **State:** done (2026-11-20, 5efafe0ef48610ad5ef9ab07d28f9fd65d4cf2ee)
- **Area:** review
- **Why:** Archived audit/feedback cases: RP-03, RP-04, RP-07, RP-09. One successful CodeQL scope hides failed scopes and imputes zero coverage; Reusing an existing priority shard drops its local context-bound gap.
- **Scope:** `src/appsec_review/jobs/job_review_prioritization/composite.py`, `src/appsec_review/jobs/job_review_prioritization/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5177's verification. Scope failures, local reuse gaps, suppressed observations and
  omitted imports remain qualified. Unknown counts and incomplete instability are null;
  positive observed counts retain lower-bound qualifications and the existing score scale.
- **Refs:** `audit-results/job-audit-job_review_prioritization.md`; follow-up to closed T-171 (not reopened).

### T-5179 — Assign semantic evidence to the exact function rather than shared lines

- **State:** done (2026-11-20, 5efafe0ef48610ad5ef9ab07d28f9fd65d4cf2ee)
- **Area:** review
- **Why:** Archived audit/feedback cases: RP-06. Same-line functions receive another function's semantic evidence.
- **Scope:** `src/appsec_review/jobs/job_review_prioritization/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5177's verification. Real SARIF coordinate-presence provenance distinguishes display
  defaults from explicit columns. Exact byte containment excludes disjoint same-line siblings;
  ambiguous function ownership qualifies scoring rather than inventing a zero.
- **Refs:** `audit-results/job-audit-job_review_prioritization.md`; follow-up to closed T-171 (not reopened).

### T-5180 — Keep sanitizer attempts immutable with clean accepted-source copies

- **State:** done (2026-11-19, 9c69e8b8b0c03d002ed8b28ae1c888de2a0761e4)
- **Area:** build
- **Why:** Archived audit/feedback cases: SB-F01, SB-F02. a fresh attempt destroys an earlier attempt's referenced sanitizer evidence; the supposedly fresh source copy retains target-owned build caches.
- **Scope:** `src/appsec_review/jobs/job_sanitizer_build/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 78 passed/6.34 s, two workers, seed 9180, no skips or cases over 10 s.
  Attempt-exclusive directories preserve previous referenced evidence; same-attempt collisions
  report a gap instead of deleting it. Only CMake's cache entries at the accepted build
  directory are reset; other accepted source/dependency bytes and target files are unchanged.
  No actual sanitizer, compiler, container or live validation was run.
- **Refs:** `audit-results/job-audit-job_sanitizer_build.md`.

### T-5181 — Distinguish sanitizer limit equality and split CMake flag masking

- **State:** done (2026-11-19, 9c69e8b8b0c03d002ed8b28ae1c888de2a0761e4)
- **Area:** build
- **Why:** Archived audit/feedback cases: SB-F03, SB-F04. exactly reaching the artifact limit is falsely reported as truncation; valid split CMake `-D` arguments bypass masking-flag detection.
- **Scope:** `src/appsec_review/jobs/job_sanitizer_build/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5180's 78-case selection. Truncation is reported only after finding another
  eligible changed artifact beyond the retained limit. Split and joined CMake definitions
  receive the same masking checks without changing recorded argv or accepted policy.
- **Refs:** `audit-results/job-audit-job_sanitizer_build.md`.

### T-5182 — Publish per-unit sanitizer readiness through its advertised query

- **State:** done (2026-11-20, 632820daf08ac3870150fabf31c568b17419040c)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: SB-F05. per-unit sanitizer readiness is not delivered to its advertised retrieval query.
- **Scope:** `src/appsec_review/indexing/products.py`, `src/appsec_review/jobs/job_review_data_indexing/job.py`; paired callers/tests identified by those cases.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 176 cases passed/41.90 s, two workers, seed 91822, no skips or slow tests.
  Actual sanitizer publication and canonical projection feed admitted summary reads, immutable
  per-unit inventory rows and the filtered readiness query; protected binaries stay private.
  Each sanitizer's evidence readiness is independent of the aggregate required-evidence verdict.
  Failed builds, incomplete catalogs/workspaces and unknown counts cannot become ready;
  runtime verification remains not performed.
  The initial main selection had 13 time-budget failures in 153.93 s because its new fixture
  verified six real host feed snapshots. A private fixture repository and fail-closed
  no-host-read sentinel removed that dependency without changing production or time limits.
- **Refs:** `audit-results/job-audit-job_sanitizer_build.md`; follow-up to closed T-172 (not reopened).

### T-5183 — Classify only eligible first-party components from real producer shapes

- **State:** done (2026-11-20, 64d99abfc069aeb63138d81170c0acbbe4228176)
- **Area:** review
- **Why:** Archived audit/feedback cases: ST-01, ST-02, ST-03, ST-06. the declared mobile target rule cannot see its inputs; build classification reads a payload shape the actual producers never publish.
- **Scope:** `src/appsec_review/jobs/job_security_tagging/collation.py`, `model_pass.py` and
  their `job.py` dispatch.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 87 affected cases passed in 5.78 s, two workers, seed 9183, no skips or slow cases.
  Mobile, build and document facets consume real eligible first-party producer shapes.
  Dependency/foreign/excluded inputs do not classify components; eligibility precedes the
  model component budget. Independent review found no significant issue.
- **Refs:** `audit-results/job-audit-job_security_tagging.md`.

### T-5184 — Contain malformed and optional security-tagging inference failures

- **State:** done (2026-11-20, 64d99abfc069aeb63138d81170c0acbbe4228176)
- **Area:** review
- **Why:** Archived audit/feedback cases: ST-04, ST-05. malformed JSON values escape model rejection and fail the job; actual inference failure policy contradicts the optional-pass gap behavior.
- **Scope:** `src/appsec_review/jobs/job_security_tagging/model_pass.py` and its `job.py` caller.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5183's 87-case selection. Nested malformed proposals become bounded rejection gaps.
  For ST-05 the user chose to preserve global stop-on-failure, not introduce an optional-provider
  exception. Real admission/stop-latch regressions with a fake provider cover failure,
  cancellation and integrity stops and refusal of subsequent operations. Core inference and
  execution-safety behavior is unchanged; retained deterministic artifacts are not success.
- **Refs:** `audit-results/job-audit-job_security_tagging.md`.

### T-5185 — Express tagging evidence columns in the required UTF-16 units

- **State:** done (2026-11-20, 64d99abfc069aeb63138d81170c0acbbe4228176)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: ST-07. lexical/model evidence columns count code points rather than UTF-16 units.
- **Scope:** `src/appsec_review/jobs/job_security_tagging/collation.py` and `model_pass.py`.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5183's verification. Lexical/model citations retain raw-byte line boundaries and
  UTF-16 columns; undecodable UTF-8 is rejected rather than normalized or guessed.
- **Refs:** `audit-results/job-audit-job_security_tagging.md`.

### T-5186 — Preserve history boundaries rename identities and empty-ranking precedence

- **State:** done (2026-11-19, 894b6000096253c31d6983d549f5aba08c9f2170)
- **Area:** history
- **Why:** Archived audit/feedback cases: SH-01, SH-03, SH-05. the extra history-bound commit contaminates the last retained commit's message; empty Git rankings incorrectly make change-log history a supplement.
- **Scope:** `src/appsec_review/jobs/job_source_history_analysis/git.py`,
  `src/appsec_review/jobs/job_source_history_analysis/signals.py`,
  `src/appsec_review/jobs/job_source_history_analysis/job.py`.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_source_history_analysis.md`.
  Message boundaries exclude the extra unretained commit; rename aliases rewind from one
  commit snapshot. Change-log precedence reflects actual ranked Git population. Main selections:
  184 passed/7.57 s and 42 passed/4.09 s, two workers, seed 5186, no skips or slow cases.

### T-5187 — Contain optional GitHub enrichment transport failures

- **State:** done (2026-11-19, 894b6000096253c31d6983d549f5aba08c9f2170)
- **Area:** history
- **Why:** Archived audit/feedback cases: SH-02. an optional GitHub head-timestamp transport failure aborts otherwise usable Git analysis.
- **Scope:** `src/appsec_review/jobs/job_source_history_analysis/github.py`, `src/appsec_review/jobs/job_source_history_analysis/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_source_history_analysis.md`.
  Shares the main selections with T-5186. Optional head transport failures retain scoped,
  retriable gaps and indeterminate review facts while local history remains publishable;
  private error details are not emitted. Network enrichment and live validation were not run.

### T-5188 — Publish schema-consistent proportional hotspot counts

- **State:** done (2026-11-19, 894b6000096253c31d6983d549f5aba08c9f2170)
- **Area:** history
- **Why:** Archived audit/feedback cases: SH-04. valid proportional hotspot settings produce schema-invalid, contradictory publication.
- **Scope:** `src/appsec_review/jobs/job_source_history_analysis/job.py`,
  `docs/schemas/history-hotspots-v2.schema.json`.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_source_history_analysis.md`; follow-up to closed T-171 (not reopened).
  Shares the main selections with T-5186. Hotspot `/2` separates configured policy, effective
  file/symbol caps and actual selected counts, including source-local aggregate metadata and
  empty populations. Accepted proportional bounds remain unchanged; legacy `/1` is untouched
  and remains readable. Fixed and proportional outputs are checked against their closed schemas.

### T-5189 — Preserve incomplete SVF operands before alias contradiction decisions

- **State:** done (2026-11-21, 709ccbfedbb2b8165fbb1900fc2ef167d3868063; verified at 3200c77c021458989a2471e5ec5f6177c13cb096)
- **Area:** graph
- **Why:** Archived audit/feedback cases: SVF-F02, SVF-F05. Truncated points-to sets can publish a complete object with a missing free; Alias cross-check drops unmodeled empty operands before its completeness test.
- **Scope:** `containers/tools/svf/driver/svf-alias-export.cpp`, `src/appsec_review/graph/svf_crosscheck.py`; paired callers/tests identified by those cases.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_svf_alias_analysis.md`; follow-up to closed T-159 (not reopened).

### T-5190 — Preserve SVF resource bounds nested validation and partial outcomes

- **State:** done (2026-11-21, 709ccbfedbb2b8165fbb1900fc2ef167d3868063 and 3200c77c021458989a2471e5ec5f6177c13cb096)
- **Area:** graph
- **Why:** Archived audit/feedback cases: SVF-F01, SVF-F04, SVF-K01. Output-sized process file limit prevents permitted bitcode sizes; Nested driver validation admits malformed success or crashes the entire analysis task.
- **Scope:** `src/appsec_review/jobs/job_svf_alias_analysis/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  T-5189/T-5190 passed the exact 123-case owner union on main in 5.28 s, two workers,
  seed 25190, without skips or cases over 10 s. Truncation/unmodeled operands retain uncertainty
  in inverse objects and negative alias decisions; known empty sets and positive intersections
  remain meaningful. Independent file/parser budgets, nested shape validation and actual
  aggregate partial/failed publication are covered. Malformed or unresolvable driver paths
  become module-local gaps without swallowing accepted-custody or cancellation failures.
  Retirement/default-disabled policy is unchanged. Fixtures are inert emitter-shaped data;
  no native SVF/LLVM compatibility, image rollout or live review is claimed.
- **Refs:** `audit-results/job-audit-job_svf_alias_analysis.md`; follow-up to closed T-159, T-168, T-169 (not reopened).

### T-5191 — Bound Gerrit and bundle reviews without assigning current facts to old patchsets

- **State:** done (2026-11-20, 0f4bc0ab33cb591ea01ed4f3c6fb615538395fe7)
- **Area:** history
- **Why:** Archived audit/feedback cases: TA-01, TA-02. Review-count bound is ignored for Gerrit and bypassed by bundles; Gerrit current approvals/merge state are attributed to superseded patchsets.
- **Scope:** `src/appsec_review/target_acquisition/review_exports.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Introduced at `fe4e30f2`, verified with the signal follow-up at `0f4bc0ab`.
  Main: 145 passed/6.65 s, two workers, seed 30265192, exact owner node-set parity,
  no skips or slow cases. Provider/API and bundle normalization apply the configured record cap
  while retaining supplied pins and truncation evidence; raw bundles remain unchanged.
  Records retain their own revision/timestamp, and only the current revision receives current
  approval/merge facts. Historical or unidentified-current facts stay unknown with explicit gaps.
  Real provider/network and legacy loopback acquisition validation were not run.
- **Refs:** `audit-results/job-audit-job_target_acquisition.md`.

### T-5192 — Retain materializable acquisitions when changed-path diff fails

- **State:** done (2026-11-20, 0f4bc0ab33cb591ea01ed4f3c6fb615538395fe7)
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: TA-03. Changed-path diff failure discards an otherwise materializable review component.
- **Scope:** `src/appsec_review/target_acquisition/git_source.py`, with the acquisition cleanup
  boundary and the registered job's focused consumer tests.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  T-5191's main selection preserves qualified acquisitions after ordinary positive diff/base
  errors without inventing empty-success patch/list artifacts. Negative subprocess return codes
  are rejected before optional handling: SIGINT/SIGTERM/SIGKILL results fail closed across base
  probing and both diff phases even without a latched global stop. Exceptions, refusals and
  `ReviewStopped` still propagate. Tests replace only subprocess/provider replies at the boundary,
  not the Git adapter or acquisition handlers; no real signals or remote requests were used.
- **Refs:** `audit-results/job-audit-job_target_acquisition.md`.

### T-5193 — Reject malformed nested planning values through bounded repair

- **State:** done (2026-11-21, f03d690f3424d71e4217b4f01ada039a7a3b845d; verified at 01c34c4708e4afa61f1400fe9ff170f907d0c85b)
- **Area:** build
- **Why:** Archived audit/feedback cases: TA-F01. malformed nested model values abort the job instead of bounded rejection.
- **Scope:** `src/appsec_review/jobs/build_discovery.py`, `src/appsec_review/jobs/job_target_analysis_plan/planning.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_target_analysis_plan.md`.

### T-5194 — Carry real prebuilt artifact intake into plan selection

- **State:** done (2026-11-21, 30e9fcfc37d57a53103ba3ad27d725ea0af41ca5; verified at 01c34c4708e4afa61f1400fe9ff170f907d0c85b)
- **Area:** build
- **Why:** Archived audit/feedback cases: TA-F02. real prebuilt artifact intake never reaches plan artifact selections.
- **Scope:** `src/appsec_review/jobs/job_target_analysis_plan/job.py`, `src/appsec_review/jobs/job_target_analysis_plan/planning.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_target_analysis_plan.md`.

### T-5195 — Align dotnet planning guidance with the accepted recipe contract

- **State:** done (2026-11-21, 585d30aa97fda68dd3d11c281291800f6ac1dd28; verified at 01c34c4708e4afa61f1400fe9ff170f907d0c85b)
- **Area:** build
- **Why:** Archived audit/feedback cases: TA-F05. .NET planning guidance contradicts the recipe validator.
- **Scope:** `src/appsec_review/jobs/job_target_analysis_plan/planning.py` and the shared
  `pipeline/prompt-fragments/roles/build-engineer-dotnet.md` used for planning and repair.
  User decision, 2026-11-20: retain mandatory project-image dependency preparation for accepted
  `PackageReference`/`PackageDownload` declarations and correct the guidance, not the validator.
  `network_required` triggers that preparation; it neither proves a download occurred nor
  controls .NET build-container egress. No network policy, tool grant or SDK change is authorized.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  T-5193 through T-5195 passed the exact 179-case owner union on main in 17.71 s, two workers,
  seed 1934, with no skips or cases over 10 s. Actual nested rejection, catalog intake and typed
  reads are exercised; both planning and repair roles pass real composition/render/verify/pin
  controls. The final descriptor follow-up preserves exact accepted ancestor/sibling evidence
  after summary trimming, including scoped requests, grants, hashes and cache replay.
  Models, image preparation, native builds and live reviews were not run.
- **Refs:** `audit-results/job-audit-job_target_analysis_plan.md`.

### T-5196 — Preserve CRLF source offsets and declaration coverage gaps

- **State:** done (2026-11-20, 732c9a3c56b8c3a163531194b7766f2bf463a4b5)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: TC-01, TC-05. CRLF sources publish incorrect “exact” symbol byte spans; Symbol shard reports complete declarations after the source inventory omits files.
- **Scope:** `src/appsec_review/jobs/cataloging.py`, `src/appsec_review/jobs/job_target_catalog/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Raw bounded byte reads preserve exact CRLF/UTF-8 spans and hashes through catalog shards and
  admitted retrieval. Changed bytes/size or custody escapes fail closed; source-inventory omissions
  become typed gaps and partial declaration coverage without discarding retained symbols.
  Main: 184 passed/16.93 s and 61 passed/5.18 s; after an ID-only change, the affected document
  file's 58 cases passed/2.66 s. Two workers, no skips or slow cases, 242 distinct cases preserved.
  Eight explicit parameter labels remove pytest 9.1/9.2 auto-ID differences; AST comparison proves
  all inputs and assertions unchanged, with exact canonical node-union correspondence recorded.
  Implementation introduced at `df3762c9`; JSON follow-up completed at `732c9a3c`.
- **Refs:** `audit-results/job-audit-job_target_catalog.md`.

### T-5197 — Handle malformed npm and preserve Android descriptor facts

- **State:** done (2026-11-20, 732c9a3c56b8c3a163531194b7766f2bf463a4b5)
- **Area:** topology
- **Why:** Archived audit/feedback cases: TC-02, TC-04. Invalid npm manifest shapes fail the entire catalog instead of producing parse gaps; Descriptor packaging erases accepted Android facts and selects the Java profile.
- **Scope:** `src/appsec_review/jobs/build_discovery.py`, `src/appsec_review/jobs/job_target_catalog/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  T-5196's main union verifies malformed npm roots/sections/constraints produce scoped parser gaps
  while valid siblings survive. Accepted Android discovery facts and SDK identity survive bounded
  descriptor packaging; generic Java and Android apply-false controls retain their classifications.
  Descriptor omissions remain explicit. T-111 and native build/acceptance work are not closed.
- **Refs:** `audit-results/job-audit-job_target_catalog.md`.

### T-5198 — Parse bounded OpenAPI JSON structurally with exact operations

- **State:** done (2026-11-20, 732c9a3c56b8c3a163531194b7766f2bf463a4b5)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: TC-03. OpenAPI 3 JSON bypasses structural parsing, losing or misbinding operations and ignoring parser limits.
- **Scope:** `src/appsec_review/indexing/document_interfaces.py`, `src/appsec_review/indexing/target_documents.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  T-5196's 242-case main union covers compact, pretty, tab-indented, CRLF and escaped/non-BMP
  JSON through actual collection, publication and admitted retrieval. One bounded JSON decoder
  supplies values and source spans; it does not decode JSON with YAML or normalize evidence bytes.
  Duplicate decoded keys/operations remain ambiguous gaps; unpaired surrogates, malformed JSON
  and over-budget inputs remain scoped failures with valid sibling documents preserved.
  Existing YAML/Postman/AsyncAPI behavior and byte/node/depth/record bounds remain intact.
- **Refs:** `audit-results/job-audit-job_target_catalog.md`.

### T-5199 — Count unique coverage lines and preserve malformed counter uncertainty

- **State:** done (2026-11-20, 1a414624095a3eb5a96794651908cd9f22889906)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: TC-01, TC-05, TC-06, TC-07. Repeated source records silently inflate file denominators; LLVM count validation truncates invalid values and lets overflow escape.
- **Scope:** `src/appsec_review/jobs/job_test_coverage/parsers.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 159 passed/11.81 s, two workers, seed 30261203, no skips or slow cases; exact owner
  node-set parity and byte-identical test sources verified. Initial repair `e21f9d72` is completed
  by `1a414624`: physical lines deduplicate without merging distinct-class branch identities or
  counting class/method summary copies twice. Unprovable duplicate branch unions remain gaps.
  Invalid/fractional/nonfinite/oversized numeric input, including JSON format detection, stays
  within per-artifact malformed handling; valid siblings survive and custody errors stay fatal.
  Orphan LCOV functions cannot attach to a later source; unknown branch counts are not false zero.
- **Refs:** `audit-results/job-audit-job_test_coverage.md`.

### T-5200 — Index duplicate coverage content without conflicting source identities

- **State:** done (2026-11-20, 1a414624095a3eb5a96794651908cd9f22889906)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: TC-02. Identical reports at different artifact paths abort indexing.
- **Scope:** `src/appsec_review/jobs/job_test_coverage/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  T-5199's main union verifies distinct artifact paths remain distinct provenance even with
  identical report bytes. Real ingestion/index storage retains both reports and their overlap gap,
  rather than conflicting or silently collapsing source identities.
- **Refs:** `audit-results/job-audit-job_test_coverage.md`.

### T-5201 — Route coverage retrieval and distinguish file from build aggregates

- **State:** done (2026-11-20, 1a414624095a3eb5a96794651908cd9f22889906)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: TC-03, TC-04. The published dataset advertises an invalid retrieval route; File coverage cells are mistaken for build aggregates and broadcast.
- **Scope:** `src/appsec_review/jobs/job_test_coverage/datasets.py`, `src/appsec_review/retrieval/core.py`; paired callers/tests identified by those cases.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  T-5199's main union exercises the declared `query_engineering_signals` test-coverage route
  through real retrieval and exact path filtering, with unknown-family refusal. File cells and
  build totals retain separate attribution; unresolved file coverage is not broadcast. This
  coverage proof does not change the separate profile-context path.
- **Refs:** `audit-results/job-audit-job_test_coverage.md`; follow-up to closed T-171 (not reopened).

### T-5202 — Read completion status consistently across engineering signal loaders

- **State:** done (2026-11-20, 1a414624095a3eb5a96794651908cd9f22889906)
- **Area:** review
- **Why:** Archived audit/feedback cases: TC-08. Prioritization labels successfully consumed coverage UNAVAILABLE.
- **Scope:** `src/appsec_review/jobs/job_review_prioritization/composite.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Coverage status repair `e21f9d72` is extended to all six named engineering loaders by `48a8e126`.
  Completion/domain/legacy precedence preserves admitted partial, unavailable and failed states.
  Real JobRunner publication slices, typed admitted reads, hashes, snapshots and missing/tampered
  pin controls pass in the 159-case main union. Payload selection, grants and normalized ranking
  are unchanged; publication slices are not complete scanner/acquisition/model pipelines.
- **Refs:** `audit-results/job-audit-job_test_coverage.md`; follow-up to closed T-171 (not reopened).

### T-5203 — Advance NVD cursors only across complete validated snapshot intervals

- **State:** done (2026-11-21, c7761e1874e9b1c570b9ecd4a2646013734928ed; verified at 53176290621e5c65ccc86860cae8107c53c08fdb)
- **Area:** data
- **Why:** Archived audit/feedback cases: SYNC-F01, SYNC-F02, SYNC-F03. Bootstrap cursor skips updates newer than the downloaded yearly snapshots; Inconsistent NVD page counts are accepted and permanently advance the cursor.
- **Scope:** `src/appsec_review/jobs/job_third_party_data_sync/steps/nvd_sync/feed.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_third_party_data_sync.md`.

### T-5204 — Preserve newer OSV state and configured snapshot roots in consumers

- **State:** done (2026-11-21, c7761e1874e9b1c570b9ecd4a2646013734928ed and 53176290621e5c65ccc86860cae8107c53c08fdb)
- **Area:** data
- **Why:** Archived audit/feedback cases: SYNC-F04, SYNC-F09. OSV duplicate merging silently discards newer advisory state, withdrawal and aliases; Configurable OSV publisher root is ignored by the actual scanner consumers.
- **Scope:** `src/appsec_review/jobs/job_third_party_data_sync/steps/osv_sync/feed.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_third_party_data_sync.md`.

### T-5205 — Validate MITRE identity and account for character truncation

- **State:** done (2026-11-21, c7761e1874e9b1c570b9ecd4a2646013734928ed; verified at 53176290621e5c65ccc86860cae8107c53c08fdb)
- **Area:** data
- **Why:** Archived audit/feedback cases: SYNC-F05, SYNC-F08. Unversioned, non-CWE XML is published under the configured CWE version; MITRE character truncation is omitted from truncation accounting.
- **Scope:** `src/appsec_review/jobs/job_third_party_data_sync/steps/mitre_sync/feed.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_third_party_data_sync.md`.

### T-5206 — Validate actual cve-bin-tool range rows against declared counts

- **State:** done (2026-11-21, c7761e1874e9b1c570b9ecd4a2646013734928ed; verified at 53176290621e5c65ccc86860cae8107c53c08fdb)
- **Area:** data
- **Why:** Archived audit/feedback cases: SYNC-F06. cve-bin-tool validation trusts the declared range count without checking range rows.
- **Scope:** `src/appsec_review/jobs/job_third_party_data_sync/steps/cve_bin_tool_db_build/database.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_third_party_data_sync.md`.

### T-5207 — Keep feed redirects within configured HTTPS source identity

- **State:** done (2026-11-21, c7761e1874e9b1c570b9ecd4a2646013734928ed; verified at 53176290621e5c65ccc86860cae8107c53c08fdb)
- **Area:** data
- **Why:** Archived audit/feedback cases: SYNC-F07. General downloader's redirects escape the configured HTTPS source identity.
- **Scope:** `src/appsec_review/jobs/job_third_party_data_sync/publication.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_third_party_data_sync.md`.

### T-5208 — Return snapshot identities from the publisher transaction actually completed

- **State:** done (2026-11-21, c7761e1874e9b1c570b9ecd4a2646013734928ed; verified at 53176290621e5c65ccc86860cae8107c53c08fdb)
- **Area:** data
- **Why:** Archived audit/feedback cases: SYNC-F10. Interleaved publishers produce successful receipts containing different snapshot identities.
- **Scope:** `src/appsec_review/jobs/job_third_party_data_sync/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  T-5203 through T-5208 passed 258 distinct main cases in two groups (181 in 11.04 s and 77
  in 5.91 s), two workers, seeds 15203/15247, without skips or cases over 10 s. Newer OSV
  state cannot coexist silently with stale scanner archives: publication and both consumers
  reject inconsistent snapshots, including historical ones, without rewriting raw ZIP evidence.
  Five EPSS labels were stabilized after pytest-version auto-ID drift; the same inputs and
  assertions passed again in 2.59 s. AST and canonical node-set proofs preserve all 258 cases.
  No external feeds, scanners or native builder were run; baked-builder rollout is T-5263.
- **Refs:** `audit-results/job-audit-job_third_party_data_sync.md`.

### T-5209 — Index the real threat-model schema without dropping owners and threats

- **State:** done (2026-11-20, 575260351792605f17111abd77afa3349e72fba6)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: TM-01. indexed consumer drops actual generated threats and loses boundary/source ownership.
- **Scope:** `src/appsec_review/indexing/products.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Main: 95 passed/12.64 s, two workers, seed 44055, exact owner node-set parity, no skips or
  slow cases. Actual serialized boundary membership, component/process ownership and generated
  threats survive derived publication and retrieval with digest-bound source/citation identity.
  Candidate state and unspecified severity stay qualified. Product rule `threat-boundaries/3`
  invalidates older derived projections. No live model accuracy or native evidence is claimed.
- **Refs:** `audit-results/job-audit-job_threat_model_generation.md`; follow-up to closed T-172 (not reopened).

### T-5210 — Retain graph eligibility language restrictions and distinct threat sites

- **State:** done (2026-11-20, 575260351792605f17111abd77afa3349e72fba6)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: TM-02, TM-03, TM-04. inexact analyzer-only graph records are promoted to verified semantic interactions; interaction catalog language restrictions are ignored.
- **Scope:** `src/appsec_review/threat_model/lanes/interactions.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  T-5209's main selection verifies existing ineligibility and direct-eligibility checks before
  semantic interaction use, language filtering before bounds and explicit gaps for unknown or
  inexact/analyzer-only records. Physical identity includes digest, span, enclosing symbol,
  build unit, component and scope; line-only observations remain separate instead of merging
  distinct sites. Fully matching observations may merge without losing owners or source facts.
- **Refs:** `audit-results/job-audit-job_threat_model_generation.md`.

### T-5211 — Preserve language control flow and explicit CFG incompleteness

- **State:** done (2026-11-19, 6e91ad8a10f208d3b1f7b0de347147d01240dbab)
- **Area:** graph
- **Why:** Archived audit/feedback cases: TS-F01, TS-F02, TS-F03, TS-F04. Real Rust CST statement wrappers erase branches, loops and early returns; `finally` is bypassed by terminating paths.
- **Scope:** Tree-sitter lowering, normalized publication and the coupled
  `src/appsec_review/retrieval/syntax.py` CFG/guard queries. Preserve context-distinct finally
  nodes, common source-occurrence guards, conservative exception paths and explicit partial gaps.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_tree_sitter_ast.md`; follow-up to closed T-168, T-169 (not reopened).
  Producer integration `655b1d20f404db3297139540a2b55cb584ba3029` plus the State commit.
  Main seven-file selection: 109 passed/9.27 s, two workers, seed 5211, no skips or slow cases.
  The directly required TS-F05 checkpoint fix is recorded under T-5212.

### T-5212 — Bind CFG cache semantics and apply bounds before materialization

- **State:** done (2026-11-19, 5b92dae8befb957b3413595eaeb9af0ea28d507e)
- **Area:** graph
- **Why:** Archived audit/feedback cases: TS-F05, TS-F06, TS-F08. CFG generation is absent from the scope cache validity contract; New CFG retrieval paginates only after processing every matching function.
- **Scope:** `src/appsec_review/jobs/job_tree_sitter_ast/job.py`, `src/appsec_review/retrieval/core.py`
  TS-F05 is fixed in `6e91ad8a10f208d3b1f7b0de347147d01240dbab`: the separate CFG builder
  identity and actual node bound enter the scope fingerprint and checkpoint metadata. Changed
  semantics create new paths, preserve old bytes and reject mismatched metadata; valid reuse
  remains. TS-F06 now selects bounded metadata pages before materializing CFG payloads,
  retaining keyset and byte-withholding continuation. TS-F08 excludes oversized sources with
  explicit gaps, checks actual target sizes before dispatch, and bounds source reads by the
  remaining scope allowance without rereading generated source for normalization.
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_tree_sitter_ast.md`; follow-up to closed T-168, T-169 (not reopened).
  Combined main selection: 93 passed/9.80 s, two workers, seed 5212, no skips or slow cases.
  Native parser and live/integration validation were not performed.

### T-5213 — Align optional intake declarations and Tree-sitter loader behavior

- **State:** open
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: TS-F07. Declared optional intake is unconditionally required by the load handler.
- **Scope:** `src/appsec_review/jobs/job_tree_sitter_ast/datasets.py`, `src/appsec_review/jobs/job_tree_sitter_ast/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_tree_sitter_ast.md`.

### T-5214 — Verify every native scope checkpoint evidence artifact

- **State:** done (2026-11-21, 3200c77c021458989a2471e5ec5f6177c13cb096; prior caller proofs below)
- **Area:** graph
- **Why:** Archived audit/feedback cases: CSA-F04, CSI-K01, CPG-F06, SVF-F03. Scope cache reuses observations whose native evidence is missing; raw evidence omitted from scope-checkpoint verification.
- **Scope:** `src/appsec_review/jobs/cpp_index_scopes.py`, `src/appsec_review/jobs/job_clang_static_analysis/job.py`; paired callers/tests identified by those cases.
- **Done when:** Delete or alter each caller's distinct raw artifact and prove real checkpoint rejection; a helper-only test is insufficient. Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Clang CSA-F04 completed at `39c905cad22774c00a7dfa35226e52697d3ab9be`, verified in
  main's 96-case selection. Raw wrapper documents/streams and detached native references bind
  the checkpoint; missing or changed evidence raises `CheckpointIntegrityError` rather than
  silently reusing or regenerating it.
  CPG-F06 completed at `eadf2c800980733179d5cfbbff8fcb5aa84456e3`, with main 75 passed/7.80 s:
  generation/export receipts, compile databases, streams and bounded export artifacts are
  re-verified on reuse. Clangd CSI-K01 completed at `97da8146`, with main 139 passed/9.78 s:
  receipt-linked stdout/stderr are verified even without explicit raw pins; missing, changed
  or symlinked streams fail closed. New generations preserve prior execution bytes and receipts.
  The final named caller, SVF-F03, is complete at `709ccbfedbb2b8165fbb1900fc2ef167d3868063`
  with identity-return follow-up `3200c77c021458989a2471e5ec5f6177c13cb096`. Main 123
  passed in 5.28 s. Plans, run/driver JSON, compile databases, receipts and streams are verified
  on reuse; missing, changed or symlinked evidence refuses reuse. Identity-addressed checkpoints
  and fresh execution generations preserve prior bytes through A-to-B-to-A transitions.
  This closes the four named caller defects using their recorded focused proofs, not a new
  all-native acceptance run.
- **Refs:** `audit-results/job-audit-job_clang_static_analysis.md`, `audit-results/job-audit-job_cpg_analysis.md`, `audit-results/job-audit-job_cpp_symbol_index.md`, `audit-results/job-audit-job_svf_alias_analysis.md`; follow-up to closed T-159 (not reopened).

### T-5215 — Bind seed omission and provenance accounting into native checkpoint reuse

- **State:** done (2026-11-20, eadf2c800980733179d5cfbbff8fcb5aa84456e3)
- **Area:** graph
- **Why:** Archived audit/feedback cases: CSA-F05, CPG-F07. Unchanged selected seed keys hide changed omitted-seed counts on resume; Same selected seed keys reuse stale omission/provenance metadata.
- **Scope:** `src/appsec_review/jobs/cpp_index_scopes.py`, `src/appsec_review/jobs/job_clang_static_analysis/job.py`; paired callers/tests identified by those cases.
- **Done when:** Unchanged selected seeds with changed omitted/provenance inputs cannot reuse stale accounting; test each caller separately. Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Clang CSA-F05 completed at `39c905cad22774c00a7dfa35226e52697d3ab9be`, verified in
  main's 96-case selection. Seed provenance and total/dropped/shared omitted populations
  participate in identity; identical reordered identities reuse while changed accounting
  refreshes the ledger without overwriting prior evidence.
  CPG-F07 completed at `eadf2c800980733179d5cfbbff8fcb5aa84456e3`, with main 75 passed/7.80 s.
  Selected provenance and total/dropped/outside-database/unlocated accounting bind reuse;
  equivalent ordering reuses. Both callers named in this entry are now independently covered.
- **Refs:** `audit-results/job-audit-job_clang_static_analysis.md`, `audit-results/job-audit-job_cpg_analysis.md`.

### T-5216 — Bind dossier Markdown and HTML through publication and the gate

- **State:** done (2026-11-19, d945d9a698f1d107e2d3ffcb6b81d5e5a9a40e9b)
- **Area:** evidence
- **Why:** Archived audit/feedback cases: DP-04. Newly written Markdown/HTML are absent from publication and gate file bindings.
- **Scope:** `src/appsec_review/jobs/job_dossier_publication/job.py`, `src/appsec_review/jobs/job_final_publication_gate/attachments.py`; paired callers/tests identified by those cases.
- **Done when:** Actual emitted sidecars are in durable producer/gate bindings and certified report listings; unbound files are never discovered as a workaround. Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_dossier_publication.md`; follow-up to closed T-176 (not reopened).
  Closed private receipt `/2` binds the actual Markdown/HTML files; publication and gate verify
  their deterministic contents, and report readers require exact gate membership and hashes.
  Public four-key maps and every pre-existing schema remain unchanged. Legacy `/1` explicitly
  certifies neither additional format, with no sidecar discovery. Main affected selection:
  132 passed/9.93 s, two workers, seed 5089, no skips or slow cases; native rendering not run.

### T-5217 — Observe exact accepted build payload reads

- **State:** open
- **Area:** evidence
- **Why:** Archived audit/feedback cases: TA-F04, PB-F04, DS-F01, TS-F09. document consumption is missing from typed input receipts; the accepted-build reader never records consumption of the dispatch dataset.
- **Scope:** `src/appsec_review/jobs/bound_artifacts.py`, `src/appsec_review/jobs/job_debug_symbol_indexing/job.py`; paired callers/tests identified by those cases.
- **Done when:** Each named real reader records the exact admitted dataset read; removing that dataset grant fails even with a valid envelope and hash. Preserve pins and bytes, and test every caller independently.
  Debug DS-F01 completed at `e9db4656b905f985262ded943a4b2a84d409ae6e`, verified in
  the 416-case main union. Source/catalog shards and artifact/language/debug payloads retain
  exact typed admitted identity and observed reads; removal of the dataset permission refuses
  consumption. Target-analysis, project-build and Tree-sitter readers remain separate work.
  Target-analysis TA-F04 is now complete at `30e9fcfc37d57a53103ba3ad27d725ea0af41ca5`,
  with descriptor follow-up `01c34c4708e4afa61f1400fe9ff170f907d0c85b`: the 179-case main union
  verifies exact catalog/accepted-plan payload observations and denied-grant controls.
  Project-build and Tree-sitter slices remain open; this is not a blanket reader closure.
- **Refs:** `audit-results/job-audit-job_debug_symbol_indexing.md`, `audit-results/job-audit-job_project_build.md`, `audit-results/job-audit-job_target_analysis_plan.md`, `audit-results/job-audit-job_tree_sitter_ast.md`.

### T-5218 — Observe exact private analysis payload reads

- **State:** open
- **Area:** evidence
- **Why:** Archived audit/feedback cases: CC-07, BE-K01, PBS-F10, RP-05, K01. catalog/history payload reads bypass dataset-level consumption observation; Intake payload reads are not observed by dataset.
- **Scope:** `src/appsec_review/jobs/job_binary_evidence_indexing/job.py`, `src/appsec_review/jobs/job_change_context_analysis/job.py`; paired callers/tests identified by those cases.
- **Done when:** Each named real reader records the exact admitted dataset read; removing that dataset grant fails even with a valid envelope and hash. Preserve pins and bytes, and test every caller independently.
- **Refs:** `audit-results/job-audit-cumulative.md`, CC-07, BE-K01, PBS-F10, RP-05 and RDI K01 in their respective per-job reports.

### T-5219 — Observe exact completion payload reads

- **State:** open
- **Area:** evidence
- **Why:** Archived audit/feedback cases: OX-K01, RMP-K01. Observe exact OpenVEX payload reads in addition to envelope admission; Observe remediation planning protected payload reads.
- **Scope:** `src/appsec_review/jobs/accepted_review.py`, `src/appsec_review/jobs/job_openvex_export/dependencies.py`; paired callers/tests identified by those cases.
- **Done when:** Each named real reader records the exact admitted dataset read; removing that dataset grant fails even with a valid envelope and hash. Preserve pins and bytes, and test every caller independently.
- **Refs:** `audit-results/job-audit-job_openvex_export.md`, `audit-results/job-audit-job_remediation_planning.md`; follow-up to closed T-173 (not reopened).

### T-5220 — Align CodeQL optional declarations with required loader inputs

- **State:** done (2026-11-20, 583b25283ed5485b0230a87892504ca23d57d359)
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: CQ-D02. Align optional declarations with required CodeQL loader reads.
- **Scope:** `src/appsec_review/jobs/job_codeql_analysis/datasets.py`, `src/appsec_review/jobs/job_codeql_analysis/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
  Shares T-5120's 281-case main union. Four already-mandatory envelopes and two mandatory
  payload kinds now declare required/reject semantics matching real readers. Optional inputs
  remain optional; schema/hash errors are not defaulted and no grants are broadened.
- **Refs:** `audit-results/job-audit-job_codeql_analysis.md`.

### T-5221 — Reject missing claimed acquisitions and inconsistent intake identities

- **State:** open
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: RI-F01, RI-F03. A claimed acquisition can disappear and become successful “no acquisition”; Acquisition payloads are copied without validating gap shape or identity consistency.
- **Scope:** `src/appsec_review/jobs/job_review_intake/job.py`
- **Done when:** Each cited case has a focused unit regression that fails before repair and passes alone and shuffled/parallel.
- **Refs:** `audit-results/job-audit-job_review_intake.md`.

### T-5222 — Reconcile actual payload shapes declarations and schema versions

- **State:** blocked
- **Area:** evidence
- **Why:** Archived audit/feedback cases: CC-04, CPP-D01, PBS-F15, FB-OWASP-SCHEMA, FB-DOCUMENT-SCHEMA, FB-REPORT-SCHEMA, L133. signals.json advertises the units schema; Declared plan/summary schema does not validate the plan.
- **Scope:** `docs/schemas/cpp-compiled-analysis.schema.json`, `docs/schemas/dossier/finding-dossier.schema.json`; paired callers/tests identified by those cases. Blocked decision: Establish the intended external compatibility/version contract before selecting replacement versions for OWASP, document drift, dossier and final report.
- **Done when:** Validate real emitted documents against their declared schemas, pair consumers, and pin approved version/shape compatibility without accepting contradictory shapes.
- **Refs:** `audit-results/job-audit-cumulative.md`, CC-04, CPP-D01, PBS-F15 and dossier schema drift in their per-job reports; 2026-11-19 schema feedback; follow-up to closed T-176 (not reopened).

### T-5223 — Repair the four audited stale unit cases against current contracts

- **State:** done (2026-11-19, 100dfd75fdeb5e0b0cb4f34341691e970cac7454)
- **Area:** testing
- **Why:** Archived audit/feedback cases: TG-01, ST-08, TM-05. Repeatable stale fixture, not demonstrated production failure; direct-parent assertion rejects valid transitive scheduling.
- **Scope:** `tests/orchestration/dagster/test_security_tagging.py`, `tests/test_threat_model_generation_job.py`; paired callers/tests identified by those cases.
- **Done when:** The four exact recorded nodes pass alone and shuffled/parallel with real admitted catalog fixtures and correct transitive topology/consumer expectations; do not alter working production contracts to satisfy stale assertions.
- **Refs:** `audit-results/job-audit-job_security_tagging.md`, `audit-results/job-audit-job_target_analysis_plan.md`, `audit-results/job-audit-job_threat_model_generation.md`; follow-up to closed T-172 (not reopened).
  Real admitted/tamper-checked catalog fixtures and current topology/consumer expectations are
  preserved. Combined six-file main selection: 134 passed/33.54 s, two workers, seed 5223,
  no skips or slow cases; includes only the explicitly repaired portions of T-047/T-5056.

### T-5224 — Grant querying capabilities only for admitted evidence

- **State:** open
- **Area:** review
- **Why:** Archived audit/feedback cases: FB-QUERY-GRANTS. Derive three query capability grants from admitted evidence.
- **Scope:** `src/appsec_review/review/cells.py`
- **Done when:** Identify and test each of the three reported grants with present, absent and forbidden datasets; procedure attachment cannot widen authority.
- **Refs:** user feedback attachment, 2026-11-19 (exact excerpt and lines in session inventory); follow-up to closed T-173 (not reopened).

### T-5225 — Honor the resolved structural fallback policy

- **State:** done (2026-11-20, 28c1cd829d5380883a98b59d97a3d0f1ff7d7b72)
- **Area:** codeql
- **Why:** Archived audit/feedback cases: FB-STRUCTURAL-FALLBACK. Honor the configured CodeQL structural fallback policy.
- **Scope:** `src/appsec_review/jobs/job_codeql_analysis/job.py`
- **Done when:** A focused seeded-dispatch test proves enabled and disabled configured fallback paths differ correctly without running CodeQL.
  Resolution: that criterion assumed a typed switch which does not exist; unknown settings
  are rejected, so an ignored configuration was not demonstrated. The user explicitly chose
  to keep current behavior on 2026-11-20. Structural candidates widen graph-export query scope,
  not evidence or authority, and remain bounded by typed `seed_limit`, `seed_depth` and
  `max_seed_depth`. No new switch or default change is introduced. Existing structural seed
  behavior passes in T-5120's main selection. The separate query-grant issue remains T-5224.
  The cited commit records the policy decision and documentation; `583b2528` did not change
  structural fallback behavior.
- **Refs:** user feedback attachment, 2026-11-19 (exact excerpt and lines in session inventory).

### T-5226 — Emit dependency gaps only for applicable required evidence

- **State:** open
- **Area:** evidence
- **Why:** Archived audit/feedback cases: FB-JOERN-GAP. Avoid unconditional Joern gap in dependency intelligence.
- **Scope:** `src/appsec_review/jobs/job_dependency_intelligence/job.py`
- **Done when:** Reproduce the unconditional gap, then distinguish retired optional Joern from genuinely missing required evidence without declaring clean uncovered work.
- **Refs:** user feedback attachment, 2026-11-19 (exact excerpt and lines in session inventory).

### T-5227 — Count canonical report gaps once without erasing distinct scopes

- **State:** done (2026-11-20, 54c0645a64e448166fad2f50d56ae7079dd8e741)
- **Area:** review
- **Why:** Archived audit/feedback cases: FB-FINAL-GAP-COUNT. Count final-report gaps once by canonical identity.
- **Scope:** `src/appsec_review/jobs/job_final_report_publication/report.py`
- **Done when:** Pair real gate/report projections and assert exact counts for repeated same-identity gaps and distinct scoped gaps.
  Publication previously returned six entries for four canonical gaps by forwarding two gate
  limitations again beside SARIF's copies. Canonical SARIF/PDF gap records now survive forwarding
  unchanged, so real runtime outcomes deduplicate repeated references without erasing scopes.
  Real ledger/gate/report fixtures preserve one repeated identity versus two distinct subject gaps
  under both disabled and failed PDF boundaries. Repeated population counters are not additive
  gaps, and no CodeQL seed-counter overcount is inferred.
  Main combined capture/report union: 186 passed/35.65 s, two workers, seed 152627,
  maximum case 6.19 s, no skips or slow cases; all 130 report-owner cases retained.
- **Refs:** user feedback attachment, 2026-11-19 (exact excerpt and lines in session inventory); follow-up to closed T-176 (not reopened).

### T-5228 — Read build environment inputs through the public admitted boundary

- **State:** done (2026-11-20, ca5ad85f953d2ceccbb12db11811ecb772cc6517)
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: FB-PRIVATE-CONSUME. Use public accepted-upstream consumption in build environment.
- **Scope:** `src/appsec_review/jobs/job_build_environment_analysis/job.py`,
  `src/appsec_review/jobs/job_target_analysis_plan/job.py` and the public catalog-owned
  `src/appsec_review/jobs/job_target_catalog/reader.py`.
- **Done when:** Remove private accepted-handoff coupling while preserving required pins and observing actual reads; forbidden and missing inputs remain rejected.
  Main: 68 focused cases passed in 12.71 s, two workers, seed 9228, no skips or slow cases.
  The existing validated reader is extracted unchanged and shared by environment/planner.
  This is maintenance decoupling, not a proved admission bypass: 12 preservation cases passed
  before extraction too. Typed supplied pins, source/schema/hash/custody bounds, shared exception
  identities and actual handoff read receipts remain; no dataset read receipts are invented.
  A dependent manual replay import was updated, but integration/acceptance/live checks were not run.
- **Refs:** user feedback attachment, 2026-11-19 (exact excerpt and lines in session inventory).

### T-5229 — Reconcile audit-identified as-built prose and test navigation

- **State:** open
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: BE-D01, CI-D1, IP-D01, MC-D01, MC-D02, POC-D01, PB-D01, RMP-D01, SVF-D01, TA-D01, TC-D01, TC-D1, TC-D2, TS-D01, L302, L131, L153, L193, L266, L198, L177, L178, L117, L175, L154, L134, L163, L208, L147, C15-F16, L222, L138, L180, L130, L160, CQ-D01. Documentation overstates the job-specific failure type for invalid catalogs; `docs/operations/job_ci_configuration_analysis.md:16-18,265-267` says the handoff's security-findings list remains empty. `job.py:786` now publishes the `lead_candidate` subset, consumed by prioritization. T-170 is done (`docs/TODO.md:2799-2806`) and intentionally introduc.
- **Scope:** `containers/tools/clangd-indexer/README.md`, `containers/tools/joern/README.md`; paired callers/tests identified by those cases.
- **Done when:** Every listed prose discrepancy is reconciled against implemented behavior; documentation checks pass and generated pages/maps are regenerated by their designated owner. No capability, bound, signature policy or completed TODO state changes merely to match prose.
  Scoped reconciliation on 2026-11-20 addresses BE-D01 and artifact-security L302:
  accepted-catalog loader exceptions retain their shared type; the CVE scanner is already
  enabled while T-102's registry work remains blocked; builtin archive inspection does not
  recurse into nested archives. The lead-promotion test map and task label were already
  corrected by earlier repairs. Other records in this entry remain open.
  The next scoped batch addresses CI-D1 and sanitizer L153: CI prose retains intentional
  lead-candidate publication; sanitizer prose distinguishes accepted built receipts, independent
  readiness and separately authorized execution, with current explicit unit selectors.
  CI-D2's lead-promotion selector is restored in the test map; broader T-113 remains open.
  The CodeQL CQ-D01 scheduling/seed-source prose and shared ledger docstring now distinguish
  the upstream exclusion pass from explicit current CodeQL observations and structural seeds.
  History L130's proposed proportional default is qualified as opt-in: shipped configuration
  leaves `proportional_ratio` unset. Its proportional-test selector is already present, also
  resolving the scoped history L131 navigation record without closing broader T-113 work.
  Clang L193 now names current unit selectors and accurately describes its wrapper/outcome,
  trace, reuse and configuration behavior. Its required tool-image rollout remains unperformed.
  CPG L198 distinguishes partial usable exports, unavailable failures, disabled omission and
  mounted-source changes without re-enabling the retired tool or claiming native acceptance.
  Debug L117 now counts companions in candidate bounds and distinguishes the host test seam
  from production container-bound tooling; current reader/query suites are in the job test map.
  Clangd L177/L178 now distinguish clean catalog admission from upstream partial build outcomes,
  name the actual `tool-native-cpp` base and header checks, and describe implemented normalization
  without claiming pinned native compatibility. The wrapper and graph-normalization regression
  selectors are included in its unit map.
  Inference L160 now reflects existing unseeded post-adjudication chain composition,
  PoC non-convened versus failed-judge behavior and actual configured model-role identities.
  The two discovery-role seed sentences are corrected without new authority or limits.
  Real registered composition/rendering/verification/pinning and immutable/tamper controls
  pass within the 68-case main union at `d375a0a9`; no live model-quality claim is made.
  Final-report L208 now names report /4, distinguishes bound executive narratives from the
  closed JSON contract, records the still-unimplemented OWASP matrix under T-5012, and includes
  SARIF publication/accounting in the authored flow. Renderer dimensions were already correct;
  no actual PDF/browser rendering or model execution is claimed.
  Target-catalog TC-D01 now describes strict control gaps separately from payload reasons and
  gap-ID declaration coverage. Coverage TC-D1/D2 name actual unit/manual selectors and the
  existing uncovered-risk boost; no new numeric ranking policy is introduced.
- **Refs:** `audit-results/job-audit-cumulative.md` and the documentation/conditional sections in all 47 linked per-job reports, including the final-gate pinned-input/pointer-stability distinction; follow-up to closed T-168, T-169, T-170, T-171, T-172, T-173, T-176 (not reopened).

### T-5230 — Resolve clang static analysis conditional audit boundaries

- **State:** done (2026-11-20, 39c905cad22774c00a7dfa35226e52697d3ab9be)
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: L184, L185, L186. Decide whether missing per-TU outcome records remain supported legacy output; Align accepted Clang diagnostic settings with wrapper limits.
- **Scope:** `src/appsec_review/jobs/job_clang_static_analysis/job.py`.
  User decision, 2026-11-20: require per-source-file outcomes. Missing outcome evidence is
  incomplete even when the tool exits zero; affected seeds remain unresolved and no success
  checkpoint is accepted. Preserve unaffected evidence and existing failure/cancellation policy.
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
  Main's 96-case selection passed/6.43 s. Every expected command/cwd/accepted-source identity
  must appear exactly once; duplicated same-file MODE=A outcomes cannot stand in for MODE=B.
  Missing, duplicate, malformed or substituted outcomes leave affected seeds unresolved and
  block checkpoints while independent positive evidence survives. Adapter /7 invalidates older
  checkpoints. Accepted diagnostic counts now match the wrapper maximum of 100000; explicit
  non-inheriting clang-tidy config and `-*` preserve centrally selected checks. These are offline
  wrapper/reader/argv checks; pinned native-engine acceptance and rollout remain unrun.
- **Refs:** `audit-results/job-audit-job_clang_static_analysis.md`.

### T-5231 — Resolve code graph index conditional audit boundaries

- **State:** open
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: L267. Verify first-party disposition and guard-range-summary preservation during alternate fusion.
- **Scope:** `src/appsec_review/jobs/job_code_graph_index/job.py`
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
- **Refs:** `audit-results/job-audit-job_code_graph_index.md`.

### T-5232 — Resolve cpp compiled analysis conditional audit boundaries

- **State:** blocked
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: K07. K07 — Conditional replay dependency gap.
- **Scope:** `src/appsec_review/jobs/job_cpp_compiled_analysis/job.py` Blocked decision: Establish whether the accepted derived build image must supply custom replay headers; do not assume every extension currently fails.
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
- **Refs:** `audit-results/job-audit-job_cpp_compiled_analysis.md`.

### T-5233 — Resolve cpp symbol index conditional audit boundaries

- **State:** open
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: L179, L180. Verify unknown clangd shapes and duplicate declaration-definition IDs; Verify per-configuration clangd translation-unit coverage.
- **Scope:** `src/appsec_review/jobs/job_cpp_symbol_index/job.py`
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
  At `97da8146`, main 139 passed/9.78 s: unknown tags, unsupported IDs/reference shapes and
  differing duplicate declaration/definition records retain supported facts but publish partial
  coverage. Identical duplicates remain idempotent. Accepted and rebased command/cwd/source
  identities distinguish same-file configurations; filename-only outcomes cannot certify them.
  Native clangd 23.1.0 shapes and per-configuration attestation remain unverified; an actual
  duplicate-fragment merge/conflict policy is not inferred from synthetic fixtures.
  Before separately authorized integration execution, align the shared `IndexExecutor` receipt
  fixture with real execution/stream pins and the graph fixture with the current
  `clangd-uri-utf16-verified-bytes` mapping method. Neither integration nor native tests were run.
- **Refs:** `audit-results/job-audit-job_cpp_symbol_index.md`.

### T-5234 — Resolve debug symbol indexing conditional audit boundaries

- **State:** done (2026-11-20, e9db4656b905f985262ded943a4b2a84d409ae6e)
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: L118. Verify debug array fidelity source-row caps and checksum-bearing declarations.
- **Scope:** `src/appsec_review/jobs/job_debug_symbol_indexing/job.py`
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
  The 416-case main union verifies repaired array element/constant-dimension fidelity;
  dynamic/absent dimensions remain unknown. Source inventory caps name gaps and cannot establish
  checksum uniqueness. Checksum-less declarations remain unverified rather than borrowing line
  checksums. Pinned fixture bytes are unchanged; native tooling/corpus/scale acceptance was not run.
- **Refs:** `audit-results/job-audit-job_debug_symbol_indexing.md`.

### T-5235 — Resolve dossier publication conditional audit boundaries

- **State:** open
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: L136. Reconcile legacy decision-audit absence with promised explicit metadata.
- **Scope:** `src/appsec_review/jobs/job_dossier_publication/inputs.py`, `src/appsec_review/jobs/job_dossier_publication/job.py`
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
- **Refs:** `audit-results/job-audit-job_dossier_publication.md`.

### T-5236 — Resolve evidence collection conditional audit boundaries

- **State:** done (2026-12-16, feat/audit-remediation — 20-adapter native format and error-document validation in 8d24210dd)
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: L165. Verify scanner subset native-format and error-document compatibility.
- **Scope:** `src/appsec_review/jobs/job_evidence_collection/job.py`, `src/appsec_review/jobs/job_evidence_collection/adapters.py`, `src/appsec_review/jobs/job_evidence_collection/evidence.py`
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
  Verified in `8d24210dd` (`tests/unit/job_evidence_collection/test_ec01_ec02_audit.py`): all 20
  registered scanner adapters validate element shapes, reject NaN/Infinity, empty SARIF runs,
  malformed/truncated payloads and scanner error documents as explicit gaps rather than clean
  zero-finding outputs, while preserving valid empty scanner outputs.
- **Refs:** `audit-results/job-audit-job_evidence_collection.md`, `tests/unit/job_evidence_collection/test_ec01_ec02_audit.py`.

### T-5237 — Resolve final publication gate conditional audit boundaries

- **State:** open
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: C16-F01. Verify whole-run prerequisite coverage union at publication.
- **Scope:** `tests/test_final_report.py`
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
- **Refs:** `audit-results/job-audit-job_final_publication_gate.md`.

### T-5238 — Resolve final report publication conditional audit boundaries

- **State:** done (2026-11-20, 54c0645a64e448166fad2f50d56ae7079dd8e741)
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: FR-U01. Conditional medium — Executive wording ignores an explicit lack of independence.
- **Scope:** `src/appsec_review/jobs/job_final_report_publication/job.py`
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
  A real serializer/gate/report fixture with explicit false independence rendered Yes.
  HTML/LaTeX source now retains No, and missing independence remains unknown, without changing
  confirmed state or adjudication/certification policy. Same-model and distinct-model independent
  controls retain their distinctness flags. Ordinary production reachability of contradictory
  confirmed/false-independence input remains unproven.
  Verified within T-5227's 186-case main union, including the original 130 report cases and
  actual adjudication controls. DP-01 is downstream duplicate verification only, not proof that
  hashes establish narrative/path truth or closure of all shared T-5086 work.
- **Refs:** `audit-results/job-audit-job_final_report_publication.md`.

### T-5239 — Resolve inference security review conditional audit boundaries

- **State:** done (2026-11-20, d375a0a99681ce9796a3e8f52f26c40e907d498e)
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: L158. Verify noncritical severity ordering and worker-cardinality configuration.
- **Scope:** `src/appsec_review/jobs/job_inference_security_review/job.py`
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
  Severity ordering introduced at `c3ff93c9` uses the existing six attention ranks with stable
  identity ties, without changing finding severity. Worker capacity and logical task cardinality
  remain distinct and unchanged. The initial recorder incorrectly replaced the production
  executor; `5b05db18` preserves its context/operation wrapper and verifies actual handler calls.
  `d375a0a9` corrects only the two approved optional-chain-seed role sentences.
  Main: 68 passed/24.82 s, two workers, seed 152239, no skips or slow cases. Exact node union
  preserves original 31-case coverage, the 44-case follow-up and the separate blindness control.
  Fake model replies are external boundaries; production dispatch, contexts and guidance pins
  are exercised. No models, live evaluation, integration or acceptance were run.
- **Refs:** `audit-results/job-audit-job_inference_security_review.md`.

### T-5240 — Resolve language build conditional audit boundaries

- **State:** blocked
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: L194, L196. Decide semantics for accepted Python frontend and Rust toolchain settings; Verify complete Go Rust JVM and Wasm metadata bounds.
- **Scope:** `src/appsec_review/jobs/job_language_build/job.py` Blocked decision: Decide whether Python frontend and Rust toolchain settings select tools or only describe accepted recipe/image authority.
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
- **Refs:** `audit-results/job-audit-job_language_build.md`.

### T-5241 — Resolve model connectivity conditional audit boundaries

- **State:** open
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: C13-F04. Validate configured model reasoning capabilities.
- **Scope:** `src/appsec_review/jobs/job_model_connectivity/job.py`
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
- **Refs:** `audit-results/job-audit-job_model_connectivity.md`.

### T-5242 — Resolve poc generation conditional audit boundaries

- **State:** open
- **Area:** testing
- **Why:** Archived audit/feedback cases: L194. Map PoC compile-policy tests and remove host-target-dependent unit fixtures.
- **Scope:** `tests/job-test-map.json`, `tests/poc_support.py`; paired callers/tests identified by those cases.
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
- **Refs:** `audit-results/job-audit-job_poc_generation.md`.

### T-5243 — Resolve post build security assessment conditional audit boundaries

- **State:** open
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: K03, K04. K03 — Verified metadata/relationship limitations:** binary/model rows hardcode `RelWithDebInfo`; binary rows hardcode producer `job_cpp_compiled_analysis` and native-style build roots, including family cases (`job.py:780-783,858-862`). Action project/configuration can differ from case-based binary scope. `evidence_entities:837-839` maps action IDs .
- **Scope:** `src/appsec_review/jobs/job_post_build_security_assessment/job.py`
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
- **Refs:** `audit-results/job-audit-job_post_build_security_assessment.md`.

### T-5244 — Resolve profile data conditional audit boundaries

- **State:** open
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: L177. Support or explicitly bound multi-position Callgrind dialects.
- **Scope:** `src/appsec_review/jobs/job_profile_data/job.py`
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
- **Refs:** `audit-results/job-audit-job_profile_data.md`.

### T-5245 — Resolve remediation planning conditional audit boundaries

- **State:** blocked
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: L143. Reconcile querying procedure with admitted-source-only remediation tools.
- **Scope:** `src/appsec_review/jobs/job_final_publication_gate/attachments.py` Blocked decision: Reconcile querying procedure promises with source-only tools without widening worker capability.
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
- **Refs:** `audit-results/job-audit-job_remediation_planning.md`; follow-up to closed T-173 (not reopened).

### T-5246 — Resolve test coverage conditional audit boundaries

- **State:** open
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: L147, L149. Decide safe support for standard DOCTYPE-bearing JaCoCo exports; Retain helper-only coverage cache collision without claiming admitted stale reuse.
- **Scope:** `src/appsec_review/jobs/job_test_coverage/job.py` and its coverage parsers.
  User decision, 2026-11-20: accept standard JaCoCo DOCTYPE declarations without resolving
  DTDs or entities. No external filesystem/network resolution, user-defined entity expansion
  or broader XML policy relaxation is authorized. Preserve raw evidence and parsing bounds.
  Do not classify helper-only cache collision as an admitted runtime defect.
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
  L147 implemented and verified at `1a414624` in the 159-case main union: only the standard
  JaCoCo Report 1.1 public declaration with `report.dtd` is accepted, without DTD retrieval.
  Encoding-aware nonresolving preflight enforces declarations and node bounds; unknown IDs,
  internal subsets, custom or unresolved entities remain rejected, including UTF-16 controls.
  Original artifact bytes/hashes are preserved; only a private parsing buffer omits the validated
  header. Cobertura gets no DOCTYPE exception and no native report generator was run.
  L149 remains conditional: helper-only cache behavior is not demonstrated admitted stale reuse.
  This entry stays open for that remaining verification, not because the user decision is pending.
- **Refs:** `audit-results/job-audit-job_test_coverage.md`.

### T-5247 — Resolve third party data sync conditional audit boundaries

- **State:** done (2026-11-21, c7761e1874e9b1c570b9ecd4a2646013734928ed and 53176290621e5c65ccc86860cae8107c53c08fdb)
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: L209, L210. Bound NVD decompression and cve image-layer materialization; Verify complete MITRE XML declaration detection within supported encodings.
- **Scope:** `src/appsec_review/jobs/job_third_party_data_sync/job.py`
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
  User chose conservative 512 MiB defaults with explicit oversize gaps for NVD uncompressed
  bytes and CVE-builder per-layer/cumulative layer bytes. These do not establish capacity for
  every historical replay. Preserve prior publication/cursors on refusal; no larger implicit
  defaults, real feed calibration or native image execution is authorized.
  The 258-case main union for T-5203 through T-5208 includes supported XML encodings and
  full declaration rejection, positive/consistent typed limits, dishonest-size/growing-stream
  cases and refusal before publication. Compressed staging and expanded replay use independent
  counters under the same ceilings; the builder receives frozen private limits.
  Offline boundary repair is complete; native rollout and positive acceptance remain T-5263.
  Subsequent capacity decision (2026-11-22, `42ad2890d874ace6a34baac84924c591df17791b`):
  after user-reported HAL measurements of 398 MB for the largest year and 3018 MB expanded
  total, the user approved a 4 GiB cumulative CVE-builder ceiling for new configurations.
  NVD per-file and CVE per-layer limits remain 512 MiB, with every refusal/custody check intact.
  The 34-case focused limits run passed in 2.56 s; its conservative 3018 MiB accounting
  allocates no feed-sized data and is not a real HAL replay. Frozen prior limits remain intact,
  and T-5263 remains open for the earlier baked-reader rollout.
- **Refs:** `audit-results/job-audit-job_third_party_data_sync.md`.

### T-5248 — Resolve tree sitter ast conditional audit boundaries

- **State:** open
- **Area:** pipeline
- **Why:** Archived audit/feedback cases: L251, L252. Verify Tree-sitter point span root and ordinal invariants; Avoid parsing after scope node budget is already exhausted.
- **Scope:** `src/appsec_review/jobs/job_target_catalog/job.py`, `src/appsec_review/jobs/job_tree_sitter_ast/job.py`; paired callers/tests identified by those cases.
- **Done when:** Focused offline fixtures establish each trigger; correct proved defects or document the bounded contract and remaining gaps.
- **Refs:** `audit-results/job-audit-job_tree_sitter_ast.md`.

### T-5249 — Reproduce and repair recurrent Grype database listing selection

- **State:** open
- **Area:** data
- **Why:** user feedback reports two consecutive HAL nightly failures with
  `ValueError: Grype listing has no active, supported, hash-pinned database`. The local audit
  did not retain the failing upstream listing, so this is a current-reproduction lead, not a
  claim of independently verified live failure or a reason to weaken feed validation.
- **Scope:** `src/appsec_review/jobs/job_third_party_data_sync/steps/grype_db_sync/feed.py`
  and focused offline selector fixtures. Obtain a sanitized failing listing and preserve exact
  source/version/hash and supported-database rules.
- **Done when:** the real selector handles the reproduced supported listing and rejects stale,
  unsupported and unpinned alternatives in focused units. Live sync and feed freshness remain
  separately outstanding; neither is an automatic repair gate.
- **Refs:** user feedback attachment, 2026-11-19; T-106; `audit-results/job-audit-job_third_party_data_sync.md`.

### T-5250 — Repair the three stateful guidance prompt-size test failures

- **State:** done (2026-11-19, 86d81cae0680fd8fa97ffe6c7fd773fdc55e3a8e)
- **Area:** testing
- **Why:** after T-5081, three unchanged
  `tests/test_stateful_guidance.py::test_stateful_selection_uses_only_trusted_dispatch_ids`
  cases still fail the strict rendered-prompt assertion `< 26000` bytes. All use
  `hypothesis_hunter-control_gap`: `authentication_session` is 27579 bytes,
  `business_logic_abuse` is 26761, and `filesystem_resources` is 27051.
- **Scope:** attribute these exact fixtures and their composed guidance without undoing
  trusted job-wiring admission. Preserve required guidance and authority; do not raise the
  asserted bound, silently drop wired procedures, weaken assertions or label these passes.
- **Done when:** each exact parameterized node passes alone and shuffled/parallel with its
  meaningful size/selection/custody assertions intact; record the actual rendered byte counts.
  No model/provider or live review is required for these unit regressions.
  Hunter-role prose/formatting compaction preserves all seven parsed example values, authority
  and every wired procedure. Rendered sizes are 25991, 25173 and 25463 bytes respectively,
  with the original strict 26000-byte assertion unchanged. Main: 137 passed/6.18 s,
  two workers, seed 5250, no skips or cases over ten seconds.
- **Refs:** `tests/test_stateful_guidance.py`;
  `tests/test_guidance_procedures.py`; coordinator differential (12 fixed, 0 new,
  3 unchanged failures), 2026-11-19; T-5081.

### T-5251 — Bound shared subprocess stream capture before materialization

- **State:** done (2026-11-19, 6fba1536b9c228fcf973af4b68b6940d360e2c98)
- **Area:** pipeline
- **Why:** `ContainerExecutor` applies `tool.output_bytes` after its runner returns.
  `_default_runner` uses `subprocess.run(capture_output=True)` and the active-safety path
  uses `process.communicate()`, so retained-stream limits do not bound capture memory.
  T-5102 narrows dispatch/retention and native-file reads but does not repair this shared path.
- **Scope:** the shared container runner and execution-safety stream path, using existing
  cancellation, process-identity and native-broker contracts. Preserve complete/truncated
  receipts and configured caps; do not silently discard failures or widen worker authority.
- **Done when:** focused offline regressions exercise bounded capture rather than only
  post-return slicing, including both streams, timeout/cancellation and truncated receipts.
  Existing callers retain their semantics; live/native validation remains separately authorized.
- **Refs:** `src/appsec_review/container_runtime/executor.py`,
  `src/appsec_review/runtime/execution_safety.py`; coordinator source review, 2026-11-19;
  T-5102.
  Local scanner execution now drains both pipes while retaining only the configured prefix
  and one overflow byte. Receipts retain exact truncation and byte hashes, including failures.
  Real-child regressions preserve timeout/cancellation cleanup and the process-exit race;
  other signaling errors remain errors. Main: 50 passed/7.81 s, two workers, seed 5251,
  no skips or slow cases. Unbudgeted callers, file sinks and the separately bounded native
  broker retain their contracts; native/live/Windows validation was not performed.

### T-5252 — Reconcile inherited documentation contract failures

- **State:** done (2026-11-19, f131b7c48ac4623e71cbe1b93cbc6ec393d6ca95)
- **Area:** testing
- **Why:** the bounded repair documentation selection has 154 passes and two inherited failures:
  frontmatter reconciliation metadata and unresolved prose identifiers across seven unchanged
  pages. Attribution against `bc4ae5fc78b3e10192ac12759d94d93d1538cfe0` found the same errors;
  they are not passing checks or evidence that the full documentation corpus was reconciled.
- **Scope:** the exact failures in `tests/docs/test_docs_frontmatter.py` and
  `tests/docs/test_docs_identifiers.py`, affecting the CVE-bin-tool README, inference architecture,
  review inference/guidance, review protocol v3, lead severity triage, smoke scorecard and the
  2026-11-14 OWASP process review. Resolve claims against actual declarations and documentation
  policy; keep proposals distinct from implementation, without invented identifiers or weaker checks.
- **Done when:** the affected documentation checks pass with source-backed identifiers and honest
  metadata. Do not advance `docs/docs-sync.json` without its full cumulative reconciliation.
  Corrected metadata preserves prior page-specific revisions; proposed jobs and retired labels
  remain explicit proposals/history. Identity discovery derives `claim/3` from the real
  `make_id` binding, not a whitelist or a replacement for record schema `appsec-review/claim/1`.
  The admission-basis docstring label remains a sourced quotation, not an emitted schema.
  Combined main documentation/map/generation checks: 159 passed/27.01 s, two workers,
  seed 5252, no skips or cases over ten seconds. The global watermark remains unchanged.
- **Refs:** `tests/docs/test_docs_frontmatter.py`, `tests/docs/test_docs_identifiers.py`;
  repair documentation handoff at `7a0a51efbd0ff43becc51fd5fc9d1d805a673b9c`, 2026-11-19.

### T-5253 — Keep documentation fixtures stable across exact file selections

- **State:** done (2026-11-19, 358c93d7a49003342e2f81159a58762a8f954e4e)
- **Area:** testing
- **Why:** the focused receipt-documentation selection returned 138 passes and one fixture error.
  Interleaving a root test file between two documentation files produced different nested
  directory collectors: `doc_pages` existed but was not applicable to the later test.
  The affected module passed alone, so that pass did not establish isolation.
- **Scope:** move the two unchanged function-scoped documentation fixtures to the common
  `tests/conftest.py` ancestor; keep fixture loading, assertions and dependency versions intact.
  A subprocess regression exercises the actual interleaved file-selection shape with
  setup only, without depending on other test bodies.
- **Done when:** interleaved file selection resolves the shared fixtures and the affected
  shuffled parallel suite passes. The real file-selection regression failed before repair;
  final selection: 140 passed/22.41 s, two workers, seed 5216.
- **Refs:** `tests/docs/test_docs_identifiers.py`,
  `tests/conftest.py`; receipt documentation verification, 2026-11-19; T-5216.

### T-5254 — Keep recovery-map selection checks independently bounded

- **State:** done (2026-11-19, d3603a204ab144bc04ec61da441a82c65d6e60dc)
- **Area:** testing
- **Why:** the 140-case metadata selection passed its assertions, but the recovery-map test
  took 10.67 s because it performed three independent full-map selections in one case.
  The mechanical summary omitted that timing; the durable log retained it.
- **Scope:** keep the static mapping assertions and split actual per-job selection into
  three independently runnable parameter cases. No selector mock, shared mutable cache,
  removed assertion, skip or raised time budget.
- **Done when:** all original assertions remain exercised and the affected test file passes
  shuffled with bounded parallelism, with every case below ten seconds. Main selection:
  110 passed/16.98 s, two workers, seed 5254, no skips or slow cases.
- **Refs:** `tests/test_job_test_selection.py`; compiled/seeding metadata verification,
  2026-11-19.

### T-5255 — Preserve exact accepted SARIF paths before workspace aliases

- **State:** done (2026-11-20, 9e5874a2310c5469706f98638d15c0a67ebd3e78)
- **Area:** codeql
- **Why:** A bounded review probe after CQ-02 reproduced a false-exact binding: URI
  `workspace/a.cpp`, with both `workspace/a.cpp` and `a.cpp` admitted, maps to `a.cpp` and
  its different hash with confidence 1.0 because a relative workspace prefix is stripped first.
- **Scope:** `src/appsec_review/jobs/job_codeql_analysis/sarif.py` and focused mapping/normalization
  regressions. Preserve known absolute workspace mapping, traversal/foreign-path refusal and
  the existing structural-fallback policy; this does not authorize a live CodeQL run.
- **Done when:** Exact accepted relative identities cannot be replaced by workspace aliases;
  real normalization preserves their correct path/hash, and existing legitimate mappings and
  negative controls remain valid in focused offline checks.
  Main: 60 passed/5.57 s, two workers, seed 9255, no skips or slow cases. Eight exact/rooted
  collision cases and six compatibility/ambiguity controls exercise mapper and primary/flow
  normalization. Native actual-URI acceptance and separate seed-origin/accounting feedback
  are not claimed resolved by this bounded correction.
- **Refs:** T-5121; user feedback and coordinator `map_location` reproduction, 2026-11-20.

### T-5256 — Separate semantic CPG identity from export-local node numbers

- **State:** done (2026-11-20, ca2b9b0d10e5d428997100159cf498ec2be676e8)
- **Area:** graph
- **Why:** A 2026-11-20 inert export-reader probe changes only a METHOD node's internal ID
  and changes both its function identity and the derived published logical identity.
- **Scope:** CPG export normalization, logical identity publication and focused regressions.
  Preserve full pre-display source identity and collision distinctions; retain export-local
  provenance without presenting an unprovable identity as stable. Keep the producer retired.
- **Done when:** Consistent native node/edge renumbering preserves established semantic IDs;
  genuinely distinct functions remain distinct and ambiguous identity is explicit.
  Main: 80 passed/8.24 s, two workers, seed 15257, no skips or slow cases.
  Unclipped producer names/signature/path and normalized coordinates establish semantic keys;
  native numbering remains provenance. Unknown or colliding keys publish null function IDs,
  explicit gaps and distinct export-local logical records. Duplicate native METHOD IDs are
  omitted with a gap rather than resolved by row order. Adapter /8 invalidates older checkpoints.
  These offline regressions cover actual CSV normalization, publication and graph reads, not
  native Joern/source fidelity. The producer remains retired and disabled.
- **Refs:** T-5123; `src/appsec_review/jobs/job_cpg_analysis/export.py`,
  `src/appsec_review/jobs/job_cpg_analysis/job.py`; user feedback, 2026-11-20.

### T-5257 — Preserve native Clang plist notes and verify format fidelity

- **State:** done (2026-11-20, 8d6cd37c0a811060443a52d0d3c2373588596fe0)
- **Area:** scanners
- **Why:** LLVM 18 emits flattened call events, piece-level ranges and separate diagnostic
  `notes`. The synthetic nested-call/diagnostic-range fixture is not native-format evidence.
  An emitter-shaped probe confirms the parser drops top-level notes without reporting omission.
- **Scope:** Clang plist normalization and bounded note/range publication, schema-faithful
  regressions and version-attributed plist/tidy fixtures. Synthetic malformed/boundary fixtures
  remain useful but are not described as captured output.
- **Done when:** Real-format notes, events and ranges survive the wrapper and admitted reader,
  with exact omission accounting under existing bounds. Record fixture provenance and distinguish
  offline parser proof from any separately authorized native capture/acceptance.
  Offline repair introduced at `5a61544f`, completed at `8d6cd37c`: main 114 passed/5.53 s,
  two workers, seed 321132, no skips or slow cases. Standalone notes, flat events, ranges and
  control edges retain source/hash/byte identity through actual publication and graph reads.
  Inclusive byte ends validate the boundary after the final byte; UTF-8 continuation starts,
  split ends and invalid diagnostic points remain rejected. Exact upstream omission counters
  remain distinct from graph-display clipping. Adapter /9 prevents reuse of older checkpoints.
  Positive fixtures explicitly follow the LLVM 18.1.8 emitter schema; they are constructed,
  not diagnostic-bearing native captures. Available Clang 18.1.3 plists have no diagnostics
  and do not establish positive format compatibility. Native acceptance remains unverified.
  The wrapper is baked into its tool image: an old image cannot satisfy the new compile-unit
  outcome contract and will leave scopes incomplete/unavailable. Rebuild, verification, binding
  refresh and native acceptance remain required before live use, not performed here.
- **Refs:** T-5117, T-5118, T-5230;
  `containers/tools/clang-static-analysis/clang-static.py`;
  LLVM `llvmorg-18.1.8/clang/lib/StaticAnalyzer/Core/PlistDiagnostics.cpp`;
  user feedback and coordinator inert probe, 2026-11-20.

### T-5258 — Classify unmapped Clang compile rows before execution

- **State:** done (2026-11-20, 8d6cd37c0a811060443a52d0d3c2373588596fe0)
- **Area:** scanners
- **Why:** Compile-unit identity construction raises on a row missing from accepted file
  mappings before the per-engine handling. The error path is confirmed; reachability from
  legitimate partial input versus a corrupt catalog still needs proof.
- **Scope:** Establish the actual producer/accepted-scope invariant and cover the Clang caller.
  Never execute unadmitted source or catch integrity errors as success.
- **Done when:** Real producer/reader fixtures distinguish invalid admission from permitted
  partial materialization. Invalid data fails closed; if partial input is valid, retain independent
  valid TU results and name the omitted-unit gap rather than aborting unrelated work.
  Existing fail-closed behavior verified, not relaxed: the actual project preparation and
  compile-database normalizer require exactly one mapped source per command. Missing mapping
  produces `INVALID_COMPILE_DATABASE`, excluded by accepted scope loading; later source loss
  fails hash/custody verification before execution. A corrupted scope still fails the caller guard.
  Three admission regressions passed before the fidelity changes and within main's 114-case
  selection. They use real producer/normalizer/scope functions and serialized catalog artifacts
  with accepted-handoff I/O replaced, not a full JobRunner or live admission run.
- **Refs:** T-5230; `src/appsec_review/jobs/cpp_index_scopes.py`,
  `src/appsec_review/jobs/job_clang_static_analysis/job.py`; user feedback, 2026-11-20.

### T-5259 — Verify CodeQL SARIF base and scope-relative URI semantics

- **State:** done (2026-11-20, 7dcd2d60f47dcaafb9747070e447eb57b453dd8d)
- **Area:** codeql
- **Why:** The repaired mapper still relies on workspace conventions rather than `uriBaseId`
  resolution, and tries bare relative paths before scope-rooted paths. Native output fidelity
  and whether admitted scope restrictions exclude ambiguity have not been established.
- **Scope:** Root/base identity resolution and real-format normalization fixtures, preserving
  unsafe-path refusal, accepted hashes and the exact-relative alias fix.
- **Done when:** Establish and test scope restrictions and base resolution with ambiguous
  bare/rooted candidates, known bases and unsupported/foreign bases. Record version-attributed
  raw SARIF evidence before claiming actual native URI compatibility; no live run is implied.
  Main: 123 passed/14.63 s and 28 passed/3.91 s, 151 distinct cases, two workers,
  seeds 152603/152602, no skips or slow cases. Actual planning admits nested-root collisions;
  unbased competing exact candidates remain ambiguous. Primary and flow normalization resolve
  declared URI-base chains only through known absolute workspace roots and exact accepted hashes.
  Components are decoded once; missing, malformed, cyclic, foreign and traversing bases remain gaps.
  T-5255 exact-relative-before-alias behavior is preserved. No version-attributed native SARIF
  capture was used, so actual native-URI acceptance is explicitly unverified.
- **Refs:** T-5121, T-5255; `src/appsec_review/jobs/job_codeql_analysis/sarif.py`,
  `containers/tools/codeql/codeql_runner.py`; user feedback, 2026-11-20.

### T-5260 — Attribute structural seed origins and scope accounting

- **State:** done (2026-11-20, 7dcd2d60f47dcaafb9747070e447eb57b453dd8d)
- **Area:** codeql
- **Why:** Structural seeds use scanner-like labels without explicit origin/tier. Global
  not-in-database counts are repeated in scope exports, and shared manifests are reread per
  export. Mixed-input/order determinism and hermetic fixture configuration need explicit proof.
- **Scope:** Bounded seed provenance, scope versus run-wide accounting and shared extraction.
  Preserve current-scope CodeQL normalization and the user's existing bounded fallback policy;
  do not introduce a new switch or treat structural query candidates as evidence/authority.
- **Done when:** Output distinguishes structural origin from observed scanner evidence,
  labels non-additive global counts, and avoids redundant shared reads without dropping receipts.
  Mixed-input/scheduling-order and private fixture-root regressions preserve exact selected seeds.
  Repeated scope counters alone are not proof of final-report overcount; T-5227 owns that check.
  Verified within T-5259's 151-case main union. Bounded origin/tier/entity-kind metadata and
  null structural severity survive ledger, compaction and graph-card projection without
  changing rank policy or authority. Shared versus additional accounting is explicitly
  non-additive query-seed accounting, not finding counts.
  One immutable shared candidate snapshot is prepared per attempt under existing admission;
  each scope combines only its own normalized CodeQL observations. Exact run/manifest/scope/file
  pins bind reuse; semantic accounting identity stays stable across equivalent private runs.
  Contradictory logical shard identities fail instead of depending on manifest order.
  One observation pass and one structural pass remain, as does per-scope ranking; no measured
  production speedup or elimination of all repeated computation is claimed.
- **Refs:** T-5225, T-5227; `src/appsec_review/seeding/ledger.py`,
  `src/appsec_review/jobs/job_codeql_analysis/job.py`; user feedback, 2026-11-20.

### T-5261 — Preserve Clang AST file elision across macro locations

- **State:** done (2026-11-20, 9c669701a7f1b11f4fb575492a90ac7a9b04a48b)
- **Area:** graph
- **Why:** A macro clears the compiled AST reader's file state; subsequent file-elided foreign
  declarations bypass source filtering and consume the node allowance. They have null locations
  and explicit gaps, not fabricated exact source ownership.
- **Scope:** Compiled-analysis AST filename state and focused whole-program admission regressions.
  Follow LLVM's spelling-then-expansion emitter order independently of coordinate resolvability;
  preserve source/custody checks, macro uncertainty and accepted-source budgets.
- **Done when:** An emitter-faithful macro-then-elided sequence cannot admit foreign declarations
  or crowd out accepted source. Accepted-file transitions and ambiguous macro locations retain
  their correct mapping or explicit uncertainty without running the compiler.
  Main: 101 passed/5.64 s, two workers, seed 15261, no skips or slow cases. Nine new cases
  cover loc/range-only forms, nested filename elision, accepted/foreign transitions, real cwd,
  node-budget pressure and changed-byte/symlink refusal through actual SQLite publication.
  Parser identity `clang-ast/6` invalidates older results. Fixtures follow the LLVM 18.1.3
  emitter schema and are not native captures; macro coordinate ownership remains unresolved.
- **Refs:** `src/appsec_review/jobs/job_cpp_compiled_analysis/job.py`;
  LLVM 18.1.3 `clang/lib/AST/JSONNodeDumper.cpp`; cumulative feedback and inert probe,
  2026-11-20. File-state reset predates the range; whole-program filtering interaction is in
  `677e7a7c`. Follow-up to T-5095/T-5096, not a claim of native acceptance.

### T-5262 — Retain bounded diagnostics when descendant pipe draining fails

- **State:** done (2026-11-20, 8ed56f29a9407ab9e044428b37d4b21fab27f90d)
- **Area:** native
- **Why:** After a local timeout and process-group cancellation, an escaped descendant can keep
  pipes open. The second `capture.wait(5)` raises `TimeoutExpired` without delivering the retained
  prefixes to the normal failure-evidence path. Internal buffers still contain the bytes.
- **Scope:** Local container-runtime capture timeout handling and focused regressions. Preserve
  bounded stdout/stderr, original timeout facts and uncertainty about surviving descendants.
  Execution-safety quarantine and `ReviewStopped` must remain fatal; do not claim cleanup succeeded.
- **Done when:** Failed post-cancellation draining retains exact bounded prefixes in a typed failure
  result or exception, while guarded execution still quarantines unconfirmed descendant death.
  Any real child-process unit fixture cleans up only its own known processes and stays under 10 s.
  Main's combined 186-case capture/report union passed/35.65 s, maximum case 6.19 s,
  two workers, seed 152627, no skips or slow cases; exact 56-case capture coverage retained.
  `TimeoutExpired` carries bounded stdout/stderr; failed post-cancel drain preserves the original
  execution timeout and chains its cause. Partial receipts mark `capture_complete=false` and
  `cleanup=UNCONFIRMED`. Cancellation stays fatal with `timed_out=null`, not a fabricated deadline.
  Real separately sessioned, directly owned pipe holders reproduce custody without orphaning a
  grandchild; every test kills/reaps only its own known processes. Guard quarantine is unchanged.
- **Refs:** T-5251; `src/appsec_review/container_runtime/executor.py`,
  `src/appsec_review/runtime/execution_safety.py`; cumulative feedback and inert real-capture
  boundary probe, 2026-11-20.

### T-5263 — Complete authorized native tooling rollout and positive acceptance

- **State:** blocked
- **Area:** images
- **Why:** Affected native-C++ and Ghidra tooling changes, the Clang wrapper and the baked CVE
  database builder have not received
  the required operator rebuild/verification/binding and positive native acceptance. Closed
  offline repair records do not close these pre-live deployment gaps; authorization is still needed.
- **Scope:** Only explicitly authorized affected-tool rollout on the chosen review host: exact
  source/release/image identities, Ghidra's pinned-class compile gate, configured signing policy
  and host-owned bindings. Record version-attributed positive native output for affected parsers,
  including CodeQL URI forms; do not invent captures or rebuild unrelated images.
  `tools/cve-bin-tool/Dockerfile` copies `build_db.py` into `/opt/builder/build_db.py`; a source
  reload does not deploy its new bounded reader. Rebuild/verify that specific image before
  claiming in-image enforcement; producer-side staging/expansion bounds are implemented independently.
  The later 4 GiB cumulative budget change at `42ad2890` updates typed defaults and central
  configuration only; `limits.json` carries it. It neither changes the baked script again nor
  establishes that the earlier reader change was deployed or that HAL replay succeeded.
  CBMC provisioning, exact host pinning, signature verification under the configured policy and
  positive native acceptance belong here too. On 2026-11-22 the coordinating host reported WSL's
  CBMC image provisioned and signed; the user separately reported HAL missing its image/pin.
  Those observations are not interchangeable and no HAL change is implied. Host-pins application
  resolves configured settings tags even when a job is disabled, so disabling CBMC alone does not
  avoid the missing-binding refusal. Handwritten CBMC JSON fixtures and warning/missing-body
  heuristics are not native-release acceptance; qualify real function/trace/output shapes.
- **Done when:** The operator-authorized evidence identifies the rebuilt/verified affected tools,
  current host bindings and positive native results. Mounted application-source reload remains
  separate from tooling rebuilds; prior run pins stay immutable. No real target, review restart,
  key provisioning, enforcement change or broad integration suite is authorized by this entry.
- **Refs:** T-5095, T-5106, T-5117, T-5247, T-5257, T-5259;
  `docs/architecture/deployment-image-and-source-mount.md`,
  `docs/operations/clang-static-analysis.md`, `docs/operations/job_cbmc_analysis.md`;
  cumulative feedback, 2026-11-20 and 2026-11-22.

### T-5264 — Parse LCOV function end-line records without duplicate functions

- **State:** done (2026-11-21, ad89e95f92b262bc85bf1f37b8e879a5e2f0b8fd)
- **Area:** evidence
- **Why:** A valid LCOV 2.x `FN:1,3,f` followed by `FNDA:1,f` yields two functions and one hit
  instead of one function and one hit; the optional end line becomes part of the function name.
- **Scope:** LCOV parsing and focused ingestion/accounting regressions. Preserve older records,
  names containing commas, source scoping and numeric/row bounds; no coverage generator is run.
- **Done when:** Both documented FN forms join their FNDA counts correctly without fabricated
  functions, and invalid records retain explicit malformed coverage behavior.
  Main 141 passed in 6.34 s, two workers, seed 15264, exact owner cases, no skips or cases
  over 10 s. Declaration resolution uses complete FNDA names, preserving legacy comma/numeric
  names and malformed-range controls. No native coverage generator was run.
- **Refs:** T-5199; `src/appsec_review/jobs/job_test_coverage/parsers.py`;
  LCOV 2.0 `man/geninfo.1`, Tracefile Format; cumulative-review inert reproduction at `788998da`.

### T-5265 — Exclude proven foreign macro nodes before AST budget accounting

- **State:** done (2026-11-21, 339b98d0fcc4a10a67b374aa6f2b632bf96699d4)
- **Area:** graph
- **Why:** T-5261 preserves stream filename state, but an all-known-foreign macro itself remains
  unlocated and bypasses the source filter. It can exhaust the detail budget before accepted code.
- **Scope:** Node-local provenance distinct from coordinate resolution and stream state. Filter
  only when every relevant emitted loc/range spelling/expansion branch is known foreign.
  Mixed, missing or unresolved provenance stays qualified; never invent a macro source location.
- **Done when:** Explicit and file-elided all-foreign macros cannot crowd out accepted declarations;
  mixed/unknown macros and accepted descendants retain the intended behavior and source bounds.
  Main 114 passed in 6.11 s, two workers, seed 15265, exact owner cases, no skips or cases
  over 10 s. `clang-ast/7` invalidates earlier parser results; all original stream-state controls
  remain. Fixtures are emitter-shaped constructions, not new native captures.
- **Refs:** T-5261; `src/appsec_review/jobs/job_cpp_compiled_analysis/job.py`;
  cumulative-review inert reproduction at `788998da`.

### T-5266 — Separate optional SARIF capabilities from completion gaps

- **State:** done (2026-11-21, 65880fb539713e6037ccb5b4ba5d34c22fa61312)
- **Area:** review
- **Why:** The gate adapter reports unavailable optional code-flow/fix enrichment as completion
  gaps, so every nonempty finding export is incomplete even when valid records were exported.
- **Scope:** User chose to report optional SARIF capabilities separately from completion gaps.
  Preserve visible omission reasons, qualified real fixes, and status-affecting omitted finding
  records, genuine review gaps and integrity failures. Do not synthesize traces or edits.
- **Done when:** A complete located export can succeed without optional enrichment while retaining
  explicit capability limitations; missing records and genuine failures still affect completion.
  Canonical gap identity/deduplication and review certification remain unchanged.
  Main 98 passed in 8.55 s, two workers, seed 15266, exact active owner cases, no skips or cases
  over 10 s. `runs[0].properties.optional_capability_limitations` retains bounded finding,
  capability and reason records. Missing results remain gaps; bound result or metadata tampering
  remains fatal. One former unparametrized tamper test now has result/metadata variants, explaining
  the 99 historical IDs versus 98 active cases. Native rendering and live review were not run.
- **Refs:** T-5138, T-5227; `src/appsec_review/jobs/job_final_report_publication/sarif.py`,
  `src/appsec_review/reporting/sarif_export.py`; explicit user decision during cumulative review.

### T-5267 — Repair review-cell telemetry profile fixtures

- **State:** done (2027-01-01, fix/stale-tests)
- **Area:** testing
- **Why:** Three pre-existing cases of
  `test_review_cell_terminal_metrics_cover_reuse_and_not_launched` (`fresh`, `reused`,
  `not_launched`) fail because their `SimpleNamespace` profile lacks `enabled`
  (repaired since) and their cell lacks `authors`, which `c99fd2fc9` added. The test
  function and inference-team implementation are unchanged from `5e0bf1c5`; these cases were
  explicitly excluded from the OWASP repair's passing selection, not skipped or counted as passes.
- **Scope:** Repair only the offline profile fixture while preserving fresh/reused/non-dispatch
  metric assertions and the real team code. Do not bypass profile checks or call a provider.
- **Done when:** All three cases pass independently and shuffled/parallel below 10 s using valid
  profile input; the explicit exclusion can be removed without weakening assertions.
- **Refs:** `tests/test_owasp_telemetry.py`,
  `src/appsec_review/jobs/job_inference_security_review/teams.py`; OWASP repair baseline, 2026-11-21.

### T-5268 — Admit shared-artifact retry fixtures through verified stop state

- **State:** open
- **Area:** testing
- **Why:** The existing `object_tamper` and `receipt_missing` cases of
  `test_handoff_resume_and_downstream_failure_keep_original_producer` attempt another Dagster
  dispatch without its required verified stop admission. Both fail before receipt verification.
  The test function and runtime repair/runner paths are unchanged from `e5a1d8d5`; these two
  additional baseline cases remain outside the OWASP repair's passing selection.
- **Scope:** Give the offline retry fixture valid stop-admission evidence through the existing
  contract, preserving original-producer, reuse and tamper assertions. Do not weaken recovery
  admission or perform an actual stop, restart or Dagster operation.
- **Done when:** Both cases pass independently and shuffled/parallel below 10 s with the real
  admission checks preserved, allowing their explicit selection exclusion to be removed.
- **Refs:** `tests/test_shared_artifacts.py`, `src/appsec_review/runtime/repair.py`,
  `src/appsec_review/runtime/runner.py`; OWASP default-path baseline, 2026-11-21.

### T-5269 — Establish the smoke-target evaluator isolation boundary

- **State:** open
- **Area:** testing
- **Why:** The user-reported C++ smoke-target listing contains `PLANTED.md`. Generic configured
  catalog exclusions are not an automatic answer-key detector, so that listing alone cannot
  establish a blind review. No answer-key contents were read during documentation reconciliation.
- **Scope:** Determine the intended evaluation-only paths and verify frozen exclusions,
  accepted source/catalog manifests and actual worker-input delivery for the selected target.
  Do not inspect an answer key to steer a review, change a target, or infer blindness from
  another corpus's isolation test. Any policy or target change needs its own authorization.
  On 2026-11-22 the user explicitly approved excluding `PLANTED.md` without changing the
  target. The global path exclusion is now configured; a focused inert regression verifies
  that catalog analysis omits that file while the immutable target fingerprint includes its
  bytes, and intake/history inherit the same rule.
  Actual accepted manifests and worker delivery still require verification in the authorized
  smoke run. No answer-key contents were read; this is not a whole-corpus blindness claim.
- **Done when:** Exact target/configuration identities and bounded regression or authorized
  run evidence establish that evaluation-only material cannot reach review workers; remaining
  channels and limits are named. No review launch is authorized by this entry.
- **Refs:** `README.md`; `docs/architecture/inference-security-review.md`;
  `src/appsec_review/config/exclusions.py`, `src/appsec_review/jobs/cataloging.py`;
  user feedback and source-backed documentation reconciliation, 2026-11-22.

### T-5270 — Align shipped profile notices and inherited model bindings

- **State:** open
- **Area:** pipeline
- **Why:** The two older Copilot profiles inherit active Claude planner/verifier bindings,
  while the generic production notice names Sonnet/Opus rather than the current Fable choice.
  Profile names and launch prose therefore do not fully describe resolved model requirements.
- **Scope:** Decide explicit intended bindings for `copilot-dev` and `copilot-prod`, and make
  the operator notice reflect resolved configuration. Preserve task budgets and independence
  policy; documentation work does not authorize a provider switch or model call.
- **Done when:** Focused offline profile-resolution and notice checks agree with the approved
  bindings, and documentation no longer implies an unavailable single-provider guarantee.
- **Refs:** `profiles/copilot-dev.toml`, `profiles/copilot-prod.toml`, `profiles/prod.toml`,
  `deploy/dagster/bin/ops.py`; `docs/operations/model-profiles.md`.

### T-5271 — Align Alternate CPG transport directions with the core

- **State:** done (2026-11-25, c8dd1350 + follow-up)
- **Area:** graph
- **Why:** The MCP and generated worker-turn contracts advertise `query_cpg_slice.direction`
  value `both`, while the core accepts only `backward` or `forward`. An advertised request
  can therefore be rejected before retrieval.
- **Scope:** Align the explicit transport/core direction vocabulary and preserve source
  custody, grants and bounded traversal. Transport's lower hop bound is a separate admission
  limit, not authority to widen the core. Do not silently implement unapproved traversal.
- **Done when:** Focused offline contract tests show every advertised direction is admitted
  and behaves as documented, with unsupported values refused and generated schemas in parity.
- **Refs:** `src/appsec_review/mcp/schema.py`, `src/appsec_review/retrieval/graph.py`,
  `docs/schemas/inference-security-review/worker-turn.schema.json`;
  `docs/architecture/querying-and-indexing-skills.md`.

### T-5272 — Carry authenticated attack paths and standard scores into report inputs

- **State:** open
- **Area:** review
- **Why:** The approved technical report format can display evidence and explicit unavailable
  states, but its current gate-bound dossier inputs do not carry authenticated ordered function
  edges, affected-version CVE associations, standard CVSS vectors or date-pinned FIRST EPSS
  records. The synthetic design examples are not production data; the renderer must not infer
  these values from severity words, unordered citations or unverified advisory text.
- **Scope:** Extend the owning typed producer/dossier/report projections and admitted read
  contracts with exact evidence identities, path-edge qualification, validated versioned vectors
  and verified advisory/EPSS provenance. Preserve existing claim authority and source custody,
  and leave genuinely unavailable or unsupported fields explicit. Do not add live feed fetching
  or model calls to rendering, or treat a bounded CBMC result as external reachability.
- **Done when:** Focused producer-to-report tests demonstrate a fully source-bound ordered path,
  applicable CVE/CWE associations, reproducible supported CVSS calculation and dated FIRST EPSS
  alongside missing/partial/unsupported negative controls, without fabricated values or new
  finding promotion. An existing accepted input with no such evidence still renders unavailable.
- **Refs:** `src/appsec_review/reporting/technical_evidence.py`,
  `src/appsec_review/reporting/executive_report.py`,
  `src/appsec_review/jobs/job_dossier_publication/job.py`,
  `docs/operations/final-report.md`; approved report design and production integration, 2026-11-22.

### T-5273 — Complete whole-job-safe operational tuning declarations

- **State:** done (2026-11-25, all-job tuning implementation and canonical documentation)
- **Area:** pipeline
- **Why:** All 48 configured jobs now have explicit tuning/recovery accounting (45 jobs with mutable
  operational leaves and 3 target-independent gates with zero mutable keys); prior accepted
  configuration/evidence remains immutable while new attempts receive admitted settings.
- **Scope:** Shared whole-job unit boundary, attempt-local tool/model/build/index state (removing
  retired cross-attempt unit salvage and unused `ScorecardCache` / `ScorecardActionResult` /
  `ScorecardResult` dead scaffolding), exact execution/coverage declarations, typed
  zero/fractional/memory/backoff support, source-layer provenance and resource-budget admission;
  48 job sections across 42 companion pages plus canonical `job_*.md` resume alignment.
- **Done when:** Implementation, focused unit regressions, and all-job documentation are reconciled.
  Live reviews/restarts remain manual operator validation.
- **Refs:** `docs/operations/job-tuning.md`, `docs/operations/analyzer-attempt-scopes.md`,
  `docs/architecture/runtime-interchange.md`.

### T-5274 — Dispatch smoke benchmark finalization on the operator host

- **State:** done (2026-12-04, `src/appsec_review/reporting/benchmark_job.py`; deployment commissioning not run)
- **Area:** pipeline
- **Why:** The blind Dagster completion hook has no operator answer key. The host launch command returns after submission and the watch command is read-only; neither delivers an automatic host-side completion.
- **Scope:** Deliver the completed application run identity and accepted publication pin to an operator-owned completion consumer that invokes the existing efficacy path. Do not mount the guide into workers or make monitoring perform writes.
- **Done when:** A qualifying completed deployment run produces its run-owned benchmark without a manual CLI invocation; an unqualified run produces none and workers never receive keys or benchmark inputs.
- **Refs:** `src/appsec_review/reporting/benchmark_job.py`, `src/appsec_review/reporting/benchmark_scorer.py`, `deploy/dagster/bin/lifecycle.py`, `docs/operations/smoke-scorecard.md#end-of-run-benchmark-plates`.

### T-5275 — Migrate pipeline to immutable directory artifacts and unbounded AAA scale

- **State:** done (2026-12-05, `src/appsec_review/runtime/artifacts.py`, `src/appsec_review/jobs/artifacts.py`, all 51 jobs, docs and unit suite)
- **Area:** pipeline
- **Why:** Stage-to-stage SHA-256 `handoff.json` pin graphs, `read_receipts`, recursive `tree_manifest` hashing of multi-GB CodeQL databases and build trees, `datasets.py` glob-claim auditing, and arbitrary corpus truncation caps (`max_files`, `max_units`, `max_artifacts`, `database_file_limit`, `MAX_MANIFEST_BYTES`, `MAX_REFERENCES`) destabilized runs and silently dropped work on AAA game repositories with 10,000+ C++ files, 100+ projects, and hundreds of external libraries.
- **Scope:** Replace provenance theater with write-once immutable instance directories (`runs/<run_id>/jobs/<job_id>/<instance>/attempt_<NNNN>/` sealed read-only on completion with `<16 KB` `status.json`, streaming `gaps.jsonl`, and atomic `current -> attempt_<NNNN>` symlinks); define first-class Python `Artifact` contracts (`Job.produces` / `Job.consumes`) deriving the Dagster/CLI DAG directly; support zero-copy `kind="dir"` directory clumps (`CODEQL_DATABASE`, `BUILD_WORKSPACES`); eliminate corpus-dropping cardinality caps in favor of chunked/streaming cursors and first-party vs third-party catalog partitioning; migrate all 51 jobs, topological `--restart-from-job`, observability, reporting, documentation, diagrams, and `<10s` unit tests while preserving container image signing and skill separation.
- **Done when:** All 51 jobs publish and consume exclusively via Python `Artifact` descriptors and `jobs/<job_id>/<instance>/current/`, retired provenance modules and `job_*/datasets.py` files are removed, zero corpus-dropping caps truncate AAA-scale inputs, CodeQL runs SARIF and graph queries zero-copy against immutable database clumps, generated docs/diagrams match source declarations cleanly, and the full parallel `<10s` unit suite passes.
- **Refs:** `src/appsec_review/runtime/artifacts.py`, `src/appsec_review/jobs/artifacts.py`, `docs/architecture/job-interchange.md`, `docs/architecture/runtime-interchange.md`, `docs/operations/recovery-repair.md`.

### T-5276 — Isolate a development routing rejection to one remediation cell

- **State:** done (2026-12-12, remediation cell routing)
- **Area:** pipeline
- **Why:** A confirmed model substitution is not an answer to a remediation request and does not invalidate independent assessments of other confirmed findings.
- **Scope:** Name the failed writer or reviewer cell in the development remediation summary and link the rejected dispatch. Preserve strict admission, accepted upstream findings, and the original candidate denominator. No scheduler or autonomous review change.
- **Done when:** A rejected writer produces no plan; a rejected reviewer provides no semantic assessment or build authorization. Independent remediation siblings can finish and the existing aggregate reports missing coverage.
- **Refs:** `src/appsec_review/jobs/job_remediation_planning/model.py`, `src/appsec_review/jobs/job_remediation_validation/job.py`, `docs/operations/model-profiles.md`, `tests/test_copilot_inference.py`.

### T-5277 — Isolate Copilot routing and prompt-budget rejections as non-faulting review gaps

- **State:** done (2026-12-13, fix/copilot-routing-gaps)
- **Area:** review
- **Why:** During `2026-12-13-0002` Epoch 3 (`d8ce6bc9-caba-4a24-b8fc-e3fe55c67626`) on `copilot-prod-opus-5.5`, 4 multi-turn cells in `job_inference_security_review` (`1` in `lead_review.teams`, `3` in `hunt_review.teams`) grew past `128,000` input tokens (`132,331`?`147,564` tokens) and hit upstream `CopilotRoutingError: unrequested_prompt_budget` (`enforced_prompt_limit=128000` vs `expected_prompt_limit=744000`) after all 6 SDK client-rotation attempts. Because `run_cell` re-raised `CopilotRoutingError` outside `first_error` mode, `teams.py` aborted both lanes with `IntegrityError` and faulted the run instead of recording the affected cells as `COMPLETED_WITH_GAPS` coverage gaps and logging the exact rejected prompts centrally.
- **Scope:** Teach `RetryPolicy.allows` not to re-dispatch `CopilotRoutingError` above the SDK's internal retry loop; add central `0700`/`0600` prompt and provider-detail capture under `runs/<run-id>/data/logs/copilot-routing-rejections/` via `observe_inference_exception`; convert `CopilotRoutingError` (when `not execution_safety.active()` and `exc.__cause__ is None`) in `run_cell` and remaining model-assisted jobs into non-retryable `COMPLETED_WITH_GAPS` cell/unit gaps while preserving `first_error=True` (`ReviewStopped`) fail-stop semantics.
- **Done when:** `CopilotRoutingError` writes private diagnostic prompt/metadata records under `data/logs/copilot-routing-rejections/`, records a failed cell receipt and non-retryable `producer_reported_gap` without publishing unverified claims or replay entries, never triggers outer retry amplification, and lets `job_inference_security_review` and downstream model jobs finish `COMPLETED_WITH_GAPS` instead of faulting the run.
- **Refs:** `src/appsec_review/inference/execution.py`, `src/appsec_review/inference/cyber_filter.py`, `src/appsec_review/inference/__init__.py`, `src/appsec_review/review/cells.py`, `docs/operations/model-profiles.md`, `tests/test_copilot_inference.py`, `tests/review/test_team_handler.py`.

### T-5278 — Investigate GitHub Copilot claude-opus-5.5 128k prompt-budget enforcement vs 1M catalog limit

- **State:** open
- **Area:** pipeline
- **Why:** In `2026-12-13-0002` Epoch 3 (`d8ce6bc9-caba-4a24-b8fc-e3fe55c67626`), GitHub Copilot `list_models()` advertised `max_context_window_tokens = 1,000,000` (`max_prompt_tokens = None`, computed `expected_prompt_limit = 744,000`) for `claude-opus-5.5`, and `copilot_sdk.py` passed `context_tier = "long_context"` / `max_prompt_tokens`, yet upstream CAPI consistently rejected multi-turn prompts of `132,331`?`147,564` tokens across all 6 fresh client rotations with `CAPIError: 400 prompt token count of N exceeds the limit of 128000` (`MODEL_PROMPT_BUDGET_REJECTED`).
- **Scope:** Determine using captured `data/logs/copilot-routing-rejections/` diagnostics and Copilot SDK / CAPI headers or session parameters why `claude-opus-5.5` sessions enforce a `128,000` prompt-token ceiling despite advertising a `1,000,000` context window, and either enable the true long-context entitlement on the SDK wire request or align `copilot-prod-opus-5.5` / `copilot-dev-opus-5.5` `max_input_tokens` and review cell context compaction to the actually served CAPI prompt ceiling.
- **Done when:** Either `claude-opus-5.5` Copilot SDK requests reliably serve prompts above `128,000` tokens up to the advertised long-context budget without `400 exceeds the limit of 128000`, or the Opus 5.5 profile token caps and multi-turn transcript compaction bounds keep review cells within `128,000` tokens so `unrequested_prompt_budget` gaps drop to zero.
- **Refs:** `T-5277`, `src/appsec_review/inference/copilot_sdk.py`, `config/profiles/copilot-prod-opus-5.5.toml`, `/home/wsollers/appsec-review-audits/2026-12-13-0002/copilot-prompt-budget-issue.md`.

### T-5279 — Cache review_admission shard population across all cell roles and isolate RetrievalGap as WORKER_GAP

- **State:** done (2026-12-14, fix/retrieval-gap-and-step-salvage)
- **Area:** review
- **Why:** During `2026-12-13-0002` Epoch 4 (`2fdf9ab3-8fa7-4c4a-a205-5fadb88d591b`), `review_admission` only consulted `grant_population` (`ReviewContext._populations`) when `reviewer_directory=True`, causing non-directory cells (hunters, red-team, judges) to re-run `core.dataset_inventory()` across all `237` SQLite shards on every cell attempt (`1,000+` redundant scans across 14 threads). When one scan exceeded the `2,000 ms` `RetrievalGap` budget in `hunt_review.teams`, `cells._run_attempt` let `RetrievalGap` escape unguarded and `teams._run` wrapped it into `IntegrityError`, aborting the lane despite `918` completed cell receipts.
- **Scope:** Route non-directory `review_admission` calls through `ReviewContext.cell_population` (`_populations` cache, stripping `index/*` rows); catch `RetrievalGap` in `cells._run_attempt` as a retryable cell `WORKER_GAP` receipt (`TIMED_OUT` on budget exceeded, `FAILED` otherwise) without bypassing `RetrievalIntegrityError`; avoid wrapping `RetrievalGap` into `IntegrityError` in `teams._run`; and add `--restart-from-step` (`from_steps`) to `reexecute_run.py` / `ops.py` plus active `run_id` correlation in `adapter.py` so mid-job Dagster re-execution can salvage completed pre-lane units and sealed `cell/v1` receipts when authorized.
- **Done when:** Non-directory review cells reuse cached dataset populations without rescanning SQLite shards per attempt, `RetrievalGap` in `review_admission` records a bounded `WORKER_GAP` receipt (`COMPLETED_WITH_GAPS`) instead of faulting the lane while `RetrievalIntegrityError` still fails closed, and `--restart-from-step` selects and validates mid-job unit step boundaries cleanly.
- **Refs:** `src/appsec_review/guidance/cards.py`, `src/appsec_review/jobs/job_inference_security_review/teams.py`, `src/appsec_review/review/cells.py`, `src/appsec_review/orchestration/dagster/adapter.py`, `deploy/dagster/bin/reexecute_run.py`, `deploy/dagster/bin/ops.py`.

### T-5280 — Extract and run CodeQL cert-c-coding-standards for C translation units

- **State:** open
- **Area:** codeql
- **Why:** `containers/tools/codeql/Dockerfile.custom-source` downloads `github/codeql-coding-standards@v2.62.0` (`coding-standards-codeql-packs.zip`) but extracts only `cert-cpp-coding-standards.tgz`, and `appsec-review.toml` configures only `cert-cpp` (`codeql-suites/cert-cpp-default.qls`) under `jobs.job_codeql_analysis.settings.languages.cpp.custom_queries`. Pure C translation units in `cpp`-extractor databases (such as `src/util.c`) receive zero CodeQL SEI CERT C rule coverage.
- **Scope:** Extract `cert-c-coding-standards.tgz` into `/opt/codeql/custom-queries/cert-c` in `containers/tools/codeql/Dockerfile.custom-source`; vendor/pin its pack metadata and suite SHA-256 in `containers/tools/codeql/assets.lock.json` and `rules/cpp-cert/`; add a `cert-c` (`codeql/cert-c-coding-standards`, `codeql-suites/cert-c-default.qls`) entry under `jobs.job_codeql_analysis.settings.languages.cpp.custom_queries` in `appsec-review.toml`; and rebuild/re-pin the CodeQL source image (`audit-codeql:custom-2.27.0`) and `review_policy.releases.codeql`.
- **Done when:** `audit-codeql:custom-2.27.0` passes `inventory` verification with both `cert-cpp` and `cert-c` locked in `assets.lock.json`, `job_codeql_analysis` executes `cert-c-default.qls` alongside `cert-cpp-default.qls` on C/C++ scopes, and C translation units emit verified `c/cert/*` SARIF findings without coverage gaps.
- **Refs:** `containers/tools/codeql/Dockerfile.custom-source`, `containers/tools/codeql/assets.lock.json`, `appsec-review.toml`, `rules/cpp-cert/bundle-lock.json`, `src/appsec_review/jobs/job_codeql_analysis/job.py`.

### T-5281 — Accept the snapshot argument in the integration retrieval manifest patch

- **State:** done (2026-12-22, ae39acbf5)
- **Area:** testing
- **Why:** `_install_runner_retrieval_manifest_closure_patch` in `tests/integration/conftest.py` replaces `runner._materialize_retrieval_manifest` with a function that takes no `snapshot` argument. `runtime/runner.py` has passed one since `c65acca00`, so an integration test that runs a job through `JobRunner` fails with a `TypeError`.
- **Scope:** Accept and forward the runner's current arguments in the patch, or remove the patch if the runner no longer needs it. Then remove the bypass in `tests/integration/job_lean_proposition_freeze/test_freeze_in_container.py`.
- **Done when:** that test passes without its bypass.
- **Refs:** `tests/integration/conftest.py`, `src/appsec_review/runtime/runner.py`

### T-5282 — Repair the job tests that the snapshot error was hiding

- **State:** open
- **Area:** testing
- **Why:** T-5281 stopped most tests that run a job through `JobRunner` before they reached their own checks. With it fixed, 41 of 157 tests in nine integration files still fail, and so do 40 of 72 in `tests/orchestration`. 32 of the 41 already failed before `c65acca00`.
- **Scope:** Each cause below; none is a fault in the T-5281 fix.
  - `_wrapped_execute_unit` in `tests/orchestration/conftest.py` does not accept the runner's `oom_guard` argument (10 tests).
  - Tests that read files the job runtime no longer writes: `latest.json` (14, `test_build_environment_graph.py`) and `attempts/attempt_0001/status.json` (5, `test_ci_configuration_analysis_graph.py`), and three imports of removed `datasets` modules.
  - `AssertionError: emit_svg = true` (9, `test_threat_model_jobrunner.py`) and `invalid run id: test-run` (10, `test_definitions.py`).
  - Four tests in `test_review_data_indexing_jobrunner.py` that passed at `c65acca00` and a later change broke: `test_review_packages_keep_complete_membership_and_detect_tampering`, `test_build_facts_keep_order_and_never_expose_exact_argv_or_environment` and both cases of `test_indexing_can_resume_after_real_downstream_attempts`.
  - Single failures in the evidence collection, inference review, completion and topology tests.
- **Done when:** both sets pass, or each test that no longer applies is removed with its reason.
- **Refs:** T-5281, `tests/integration/conftest.py`, `tests/orchestration/conftest.py`

### T-5283 — Generate the missing job dossiers and refresh the rest

- **State:** open
- **Area:** pipeline
- **Why:** These registered jobs have no page in `docs/jobs/`: `job_esbmc_analysis`, `job_lean_claim_intake`, `job_lean_model_generation`, `job_lean_correspondence`, `job_lean_proposition_freeze`, `job_lean_statement_check`, `job_lean_fact_proof`, `job_lean_determination`, `job_lean_round_record` and `job_lean_coverage_indexing`. The PDF pages need a browser, which the Linux checkout does not have. The developer guide therefore has no dossier for these jobs.
- **Scope:** Run `scripts/generate-job-dossiers.py` for all jobs where a browser is available, then rebuild the developer guide. CBMC's dossier changes too, because it now shares its engine with ESBMC.
- **Done when:** every registered job has a Markdown page and a PDF, and the developer guide includes them.
- **Refs:** `scripts/generate-job-dossiers.py`, `scripts/build-developer-guide.sh`, `docs/generated/developer-guide-jobs.tex`

### T-5284 — Stop containers that a killed worker left running

- **State:** open
- **Area:** pipeline
- **Why:** `docker run` containers are removed by `tracked_container` when a step ends in order. When a worker is killed, `quiesce_for_retry` ends its process group, closes the retrieval pools and cleans temporary folders, but it does not look for the containers that worker had started. An old container, for example one building a CodeQL database, can keep using memory and writing to its folder while the retry runs. This was found by reading the code; it has not been observed.
- **Scope:** Before a retry starts, find the containers recorded for the ended attempt, remove them, and confirm that they are gone. `ResourceAdmission.reconcile` already compares records with running containers, but only the image builder's admission uses it. A container that cannot be confirmed as removed has to stop the retry with a clear message.
- **Done when:** a test ends a worker while its container is recorded as running, and the retry starts only after that container is confirmed gone; a second test shows the message when it cannot be removed.
- **Refs:** `src/appsec_review/runtime/oom_guard.py`, `src/appsec_review/runtime/resources.py`

### T-5285 — Limit an unreadable execution folder to its CodeQL scope

- **State:** open
- **Area:** codeql
- **Why:** When the `executions` folder of one CodeQL scope cannot be read, the executor raises `PermissionError`. The job treats that as a failure of the whole job instead of the scope, so the results of all other scopes are lost for that attempt. This was seen with stand-in containers, not in a review.
- **Scope:** Report the scope as failed with the path and the reason, and let the other scopes finish. An unreadable folder must not count as an empty one, and its contents must not be reused.
- **Done when:** a test with two scopes, one with an unreadable `executions` folder, publishes the results of the other scope and a named gap for the unreadable one.
- **Refs:** `src/appsec_review/container_runtime/executor.py`, `src/appsec_review/jobs/job_codeql_analysis/`

### T-5286 — Check where the Windows build keeps its own records

- **State:** open
- **Area:** windows
- **Why:** The project, language, JVM and WebAssembly builds keep their receipts in a metadata folder that no build mounts. For the Windows build this has not been checked: its published files lie below the build workspaces, and it is not established which of its records share a folder with files that a build writes. A build that cleans or replaces its output folder could then remove or change a record that the job reads later.
- **Scope:** List every file that the Windows build job writes for itself and reads again, and where it lies relative to the folders a build can write. Move any that share such a folder to the metadata folder, as the other builds do.
- **Done when:** the list is in the job's operations document, and a test shows that a build which replaces its output folder leaves the job's records unchanged.
- **Refs:** `src/appsec_review/jobs/job_language_build/windows.py`

### T-5287 — Report where special compiler options were used or left out

- **State:** open
- **Area:** native
- **Why:** A compile command can have options that load code into the compiler or read more options from a file, such as `-fplugin=`, `-specs=` or `@file`. The analyses treat them in two ways, and most results do not say which. `job_sanitizer_build` and the build mode of `job_codeql_analysis` run the target's own build commands again, so the options apply in full, and neither job reports it. `job_clang_static_analysis`, `job_svf_alias_analysis`, `job_cpg_analysis`, `job_cpp_symbol_index`, `job_cbmc_analysis` and `job_esbmc_analysis` take their commands from `job_cpp_compiled_analysis`, which has already left these options out. If macros or include paths may be missing because of that, only the C++ job has a gap for it. This was found by reading the code.
- **Scope:** Name the affected files in the results of the two jobs that run the build again. Keep the options there, because without them the build makes a different program. Let the other six jobs repeat the C++ job's gap for the files they analyze, using `dropped_options` in the normalized commands. No change is needed in `job_evidence_collection` (cppcheck gets no options from the target), `job_remediation_validation` (refuses options it does not know), `job_poc_generation` (leaves these options out and records it) or `job_lean_model_generation` (makes no model of such a file).
- **Done when:** for a target with one file that is compiled with `@file`, a test of each of the eight jobs finds that file named in the job's result.
- **Refs:** `src/appsec_review/jobs/compiler_options.py`, `src/appsec_review/jobs/cpp_index_scopes.py`, `docs/operations/cpp-compiled-analysis.md`

### T-5288 — Give the CodeQL images Node.js for TypeScript

- **State:** open
- **Area:** codeql
- **Why:** CodeQL needs Node.js to read TypeScript, and none of the CodeQL images on the review host had `node` on its `PATH`. In a small test project with TypeScript files, creating the JavaScript database ended with exit code 2 in the `preinstalled-source` image. The scope was reported as failed, not as clean. That Node.js is the cause is likely but was not confirmed.
- **Scope:** Confirm the cause by running the same project in an image with Node.js. If it is confirmed, add a pinned Node.js to the image used for JavaScript and TypeScript scopes that are not built.
- **Done when:** a project with one TypeScript file gives a database that contains the file, and the scope's result says so.
- **Refs:** `src/appsec_review/codeql/runtime.py`, `src/appsec_review/jobs/job_codeql_analysis/`, T-118

### T-5289 — Record every option the C++ replay leaves out

- **State:** done (2026-12-23, 3dbcf671e and `lean/extract/build_difference.py`)
- **Area:** native
- **Why:** `job_cpp_compiled_analysis` keeps only some kinds of options when it repeats a compile command: include paths, `-x`, `--target`, `-D`, `-U`, `-std=`, `-f…`, `-m…` and `-W…`. Options that load code are recorded when they are left out, but others are not. Some of those change what is compiled: `-O2` defines `__OPTIMIZE__`, `-pthread` defines `_REENTRANT`, and `-ansi`, `-undef`, `-nostdinc` and `-isysroot` change the language, the macros or the headers. The replay, every job that uses its commands and the Lean models can then describe slightly different code, and no result says so. This was found by reading the code.
- **Scope:** Keep the options that affect preprocessing or the language where the analysis compiler supports them. Record every other option that is left out, except those that only name outputs or control messages. Decide for each recorded kind whether it is a gap, and whether `job_lean_model_generation` can still make a model of the file.
- **Done when:** a test with one command for each option above shows that it is either in the replayed command or recorded as left out.
- **Refs:** `src/appsec_review/jobs/job_cpp_compiled_analysis/job.py` (`_sanitize_arguments`), `src/appsec_review/jobs/job_lean_model_generation/project.py`

### T-5290 — Reconcile the documentation with the code since b51de8986

- **State:** done (2026-12-27, 038e6c185)
- **Area:** pipeline
- **Why:** The last pass over all documentation had ended at `b51de8986cdc5ed32eeb07844c7783b3a50b2c88` (`f449b706b`, 2026-12-21), and later commits had moved `synced_commit` in `docs/docs-sync.json` forward without such a pass. The pass up to `1504ebf45` (`038e6c185`) closed this gap; it checked the code by area, not every changed file.
- **Scope:** Follow `.claude/skills/docs-sync/SKILL.md` for everything since `b51de8986`, update the pages that no longer fit the code, then move `synced_commit` and every `last reconciled` line forward together.
- **Done when:** `docs/docs-sync.json` and all pages name the commit up to which the pages were compared with the code, and `tests/docs` and `tests/test_docs_sync.py` pass.
- **Refs:** `docs/docs-sync.json`, `.claude/skills/docs-sync/SKILL.md`, `tests/docs/test_docs_frontmatter.py`

### T-5291 — Look up known vulnerabilities of the system libraries that the target links

- **State:** open
- **Area:** data
- **Why:** `job_dependency_intelligence` looks up the library copies in the target's source. A build can link the package of the build image instead, often in another version. The Lean model manifest records the linked package with its version, but nothing looks it up. The page with the Lean decisions therefore says "not looked up" for each of these libraries. It also says so for the copies in the source, because `job_final_report_publication` does not read the records of `job_dependency_intelligence`: as a new input they would make the finished final report of every existing run start again.
- **Scope:** Look up the packages of the build image that the target links, by the package URLs in `linked_libraries` of the model manifest or in the build's own record. A distribution fixes a vulnerability without changing the upstream version, so version ranges from NVD would report fixed packages as vulnerable. Use the distribution's own advisory data, which names the fixed package version. Without that data, keep the answer "not looked up".
- **Done when:** a test with a package that the distribution has fixed reports no known vulnerability, the same test with the version before the fix reports it, and the page shows both answers.
- **Refs:** `src/appsec_review/jobs/job_dependency_intelligence/native_advisories.py`, `src/appsec_review/lean/determination/model.py` (`LinkedLibrary`), `src/appsec_review/reporting/suite/library_advisories.py`, `docs/operations/dependency-intelligence.md`

### T-5292 — Build a CMake project whose directories come from add_subdirectory

- **State:** open
- **Area:** topology
- **Why:** Build discovery folds a directory that its parent includes with a literal `add_subdirectory` into the parent's unit. The build topology then looks for a unit of its own at that directory, finds none, and records an `unresolved_owner` gap. Targets from that directory end up as `external_requirement` gaps. Both kinds block, so an ordinary CMake project that is split into directories gets no build. This was found with a small test project; the C++ projects reviewed so far have no such call.
- **Scope:** Treat a directory that discovery folded into a parent as part of that parent: read its declarations and resolve its targets there. A directory that neither is a unit nor was folded must still block, and so must one that two parents include.
- **Done when:** a test with a root `CMakeLists.txt`, a library in a directory added with `add_subdirectory` and an executable that links it gives one build unit without blocking gaps, and the two cases that must still block have a test each.
- **Refs:** `src/appsec_review/jobs/build_topology.py`, `src/appsec_review/jobs/build_discovery.py`, `src/appsec_review/jobs/build_points.py` (`FOLDING_VIAS`), `docs/architecture/build-topology-and-iterations.md`

### T-5293 — Model the code of app that its own Dockerfile builds

- **State:** open
- **Area:** native
- **Why:** the review of Smoke C++ builds the top folder, which uses replacement headers for `cpp-httplib`, OpenSSL and JSON. The Dockerfile builds `app` on its own with the real libraries. The Lean models describe the first version, so a finding in a function that differs can be confirmed but not refuted. On the real code, 58 of the 124 modeled functions of `app` differ, and only 25 places in its files can be refuted.
- **Scope:** Make `app` the main build for the `smoke-app-*` contracts, so that their models describe the code its Dockerfile builds. The top folder then becomes the other project in the comparison. This needs an image with the real packages for the main build of these contracts, and contracts for the library functions that the replacement headers hide today. Its package versions and its Clang would have to match those of the Dockerfile. Decide this after the first registered Smoke C++ run.
- **Done when:** the manifests of the `smoke-app-*` contracts name the `app` build, and a finding in a function that uses the real JSON or HTTP library can be refuted.
- **Refs:** `src/appsec_review/jobs/job_lean_model_generation/other_projects.py`, `src/appsec_review/jobs/job_lean_model_generation/other_code.py`, `docs/operations/job_lean_model_generation.md`

### T-5294 — Let a repaired comparison end a contradiction it checked again

- **State:** open
- **Area:** native
- **Why:** if a real call contradicts the description of an outside function, no refutation may rest on that description until its Lean text changes, even if the comparison itself was at fault and has been repaired. This is safe, but leaves claims undecided.
- **Scope:** record the digest of the full input text with each contradiction, and let `DescriptionTests` name the earlier contradictions whose call was made again. A contradiction ends only if the same call of the same code was checked again and fits. A document that lists as many contradictions as it may hold never ends one.
- **Done when:** unit tests show that a contradiction ends for such a call, and stays if the call was not made, could not be checked, or got another answer from the real function.
- **Refs:** `src/appsec_review/lean/determination/description_tests.py`, `src/appsec_review/jobs/job_lean_correspondence/described.py`, `docs/operations/job_lean_determination.md`

### T-5295 — Finish the fallback for refused model calls

- **State:** open
- **Area:** review
- **Why:** when a Copilot model refuses a request, the models of `inference.refusal_fallback_models` get it in turn. `job_lean_statement_check` doesn't use that list yet, so a refusal there leaves a claim undecided. No live review has used the list.
- **Scope:** use `RefusalFallback` in the question loop of `job_lean_statement_check`, with its own rule for a yes from another model than the configured one. `index_checks` counts only the answers of the configured checker, so it must learn about those models too. Add a unit test for the bridge of the independent review club, whose own second model must not get a request that a Copilot model refused. Read the counts per job after the next review that meets a refusal.
- **Done when:** a unit test shows a refused question of the statement check answered by the next model under that rule, the bridge has its test, and the metrics of a live review show which models refused and which answered.
- **Refs:** `src/appsec_review/inference/refusal_fallback.py`, `src/appsec_review/jobs/job_lean_statement_check/asking.py`, `src/appsec_review/lean/determination/statement_check.py`, `src/appsec_review/jobs/job_independent_review_club/manager.py`, `docs/operations/model-profiles.md`
### T-5296 — Complete the source-only judgment after its first reviews

- **State:** open
- **Area:** review
- **Why:** `job_source_only_judgment` records one blind verdict per finding. It has been tested with scripted answers and with a few real calls on made-up code, not in a review. It has no visual dossier, because the generator needs a browser for the PDF.
- **Scope:** Generate the dossier page and PDF with `scripts/generate-job-dossiers.py`; after the first reviews, compare verdicts, gaps, tokens and time with the review's own results, and ask the user whether the verdict may do more than stand beside them.
- **Done when:** The job has its dossier, and the user has decided on the future role of the verdict from real runs.
- **Refs:** `docs/operations/job_source_only_judgment.md`, `src/appsec_review/jobs/job_source_only_judgment/judge.py`, `scripts/generate-job-dossiers.py`.

### T-5297 — Build parallel Windows tool containers to eliminate WSL Plan 9 I/O overhead
- **State:** open
- **Area:** windows
- **Why:** Reading large Windows checkouts (100k+ source files, multi-hundred-MiB PDBs, and 20+ GiB CodeQL databases) from WSL across `/mnt/*` incurs severe Plan 9 (`9p`) filesystem overhead, while duplicating 100+ GiB trees inside WSL VHDX volumes wastes disk and still cannot trace Windows builds.
- **Scope:** Extend the Windows Server Core container pattern introduced in `containers/tools/codeql/Dockerfile.windows*` (`--isolation=process`, direct NTFS bind mounts) to the remaining source, SBOM, and binary analysis tool images in `containers/tools/*` so Windows reviews execute natively against NTFS volumes without crossing Plan 9.
- **Done when:** Enabled scanner, symbol, and SBOM tool images have verified `windows/amd64` Dockerfiles and runtime adapter support with unit and live container smoke coverage.
- **Refs:** `containers/tools/codeql/Dockerfile.windows-bundle`, `containers/tools/codeql/Dockerfile.windows-custom-source`, `src/appsec_review/container_runtime/windows_codeql_build.py`, `containers/catalog.toml`

### T-027 — Add Perforce history to source history analysis

- **State:** in-progress
- **Area:** history
- **Why:** history analysis reads only local Git and optional GitHub facts. A target from Perforce
  gets no change history and no changelist identity, so ranking, change context and reports work
  without them.
- **Scope:** done so far: honest gaps for files outside every repository, revision labels that never
  show a fingerprint as a commit, `history_unavailable:<reason>` in ranks and hunt briefs, exclusion
  of Perforce client files, and one closed read-only `p4` runner. Still to build, as designed in
  [`architecture/source-history-analysis.md`](architecture/source-history-analysis.md)
  ("Perforce design"):
  - one setting that chooses the source-control systems for a run;
  - one source revision record for Git, Perforce or neither, and a target name that does not depend
    on the revision, used by reports, resume checks and run comparison;
  - an exporter for Windows and Linux that writes a private, bounded, hash-pinned history file from
    an existing login, and reads only new changes when an earlier file exists;
  - history and change-context analysis from that file, including integrations, with named gaps for
    files cut by a limit and integrations whose source is unknown;
  - line history, fix-on-fix and past-fix leads from the same file.

  Known limits of the finished part: a target with Git history switched off reads change logs only;
  a change log in an excluded nested directory can be listed twice; Perforce client files are not
  recognised when they are UTF-16, renamed, or mixed into an ordinary `.env` file, and build and
  proof-of-concept workspace copies can still contain them; command-line and stepwise launches show a
  fingerprint as the revision; and target identity still falls back from a commit to a fingerprint.
- **Done when:** a review of a Perforce target reports its changelist, ranks files from exported
  history with every limit named, resumes only when the history file changes, and runs without a
  `p4` client or network; and a Git target's output is unchanged.
- **Refs:** `src/appsec_review/source_control/`,
  `src/appsec_review/jobs/job_source_history_analysis/`,
  `src/appsec_review/indexing/history_coverage.py`,
  `src/appsec_review/reporting/revision_display.py`,
  `src/appsec_review/target_acquisition/perforce.py`,
  [`operations/source-history-analysis.md`](operations/source-history-analysis.md), T-028, T-029,
  T-097.

### T-5298 — Support target text that is not UTF-8 in remediation patches and build descriptors
- **State:** open
- **Area:** evidence
- **Why:** Source review decodes Windows-1252 and marked UTF-16 files, but some target-text readers still require UTF-8. A finding in such a file is reported, yet remediation records `source_encoding_unsupported` and offers no patch. The catalog reads marked UTF-16 build descriptors and `package.json`; the same files in Windows-1252, and CI files and other dependency manifests in either encoding, remain named gaps or are left out silently. For marked UTF-16 there is also no syntax tree and no syntactic graph fact (`utf_16_source_not_parsed`), Unity discovery refuses its descriptors, and the npm and Composer builds fail with a named gap. The catalog's declaration scanner misses a declaration on line 1 behind a byte order mark, in UTF-8 files too.
- **Scope:** Define remediation edit offsets in original file bytes through the proposal, patch, validation workspace, GitHub export and suite reader, and write patched files back in their own encoding. Use `retrieval/source_text.py` in the descriptor, CI, deployment and dependency-manifest readers where the format allows it, and give the tree-sitter parser UTF-8 text with offsets mapped back to the original bytes.
- **Done when:** a unit test applies a remediation patch to a Windows-1252 file without changing any other byte, and a Windows-1252 build descriptor is parsed or named as a gap.
- **Refs:** `src/appsec_review/retrieval/source_text.py`, `src/appsec_review/jobs/job_remediation_planning/`, `src/appsec_review/jobs/job_remediation_validation/workspace.py`, `src/appsec_review/reporting/github_export.py`, `src/appsec_review/jobs/build_discovery.py`, `src/appsec_review/jobs/engine_discovery.py`, `src/appsec_review/jobs/job_tree_sitter_ast/model.py`, `src/appsec_review/jobs/job_code_graph_index/syntactic_models.py`

### T-5299 — Let workspace copies wait for the host disk below WSL

- **State:** done (2026-12-29, docs/operations/poc-generation.md)
- **Area:** pipeline
- **Why:** a workspace copy checks the free space of the file system that holds `runs/`. Under WSL that file system lives in a disk image on a Windows drive, and the drive can fill up first. The job container cannot see the drive. A finding of a large target holds two to four copies, for example 2 to 4 GiB. The image also grows while it has unused space inside, so waiting alone does not stop it: 1,000 findings of such a target would write about 2 TB.
- **Scope:** Mount a folder of the drive read-only into the job container and add a value for the space to keep free there. When less would remain, a copy waits for other copies to be removed. It must never drop or fail a finding, and one finding may always go on. Space that the image already takes on the drive is reused, but how much of it a copy will reuse is not known in advance. Use a proven copy again for the next finding of the same build instead of writing a new one.
- **Done when:** a unit test shows that copies wait while the drive is below the value, go on afterwards, and lose no finding. A second shows that ten findings with one worker write one set of copies. Without the mount nothing changes.
- **Refs:** `src/appsec_review/jobs/job_poc_generation/copies.py`, `src/appsec_review/storage/disk_room.py`, `src/appsec_review/storage/host_disk.py`, `deploy/dagster/compose.host-disk.yaml`, `docs/operations/poc-generation.md`

### T-5300 — Answer CPG slice and call-path queries from the shard instead of memory

- **State:** done (2026-12-26, fix/cpg-lookup-index)
- **Area:** graph
- **Why:** `query_cpg_slice` and `query_call_paths` load the whole published Alternate CPG into Python objects, about 5 KB per node or edge (812 MB measured for 154,000 rows). A very large C++ target publishes millions of rows, which no worker can hold, so the loader refuses more than `_MAX_LOADED_CPG_ROWS` (800,000) and both tools answer with no results and the gap `alternate_cpg_query_memory_bound`. The published graph is complete; only these two queries are lost for such a target.
- **Scope:** answer both tools from the shard's own tables: name and path lookup through an indexed column or the shard's search table, neighbours through the relation indexes, precomputed paths by key, with the existing depth, hop, state and deadline bounds. Keep the result ids, ordering, cursors and gaps the same as the in-memory path. Then remove the row bound.
- **Done when:** a unit test shows both tools returning identical responses from the disk-backed and the in-memory path on one fixture, and a memory check shows that a query's peak does not grow with the number of rows in the shard.
- **Refs:** `src/appsec_review/retrieval/graph.py` (`_load_accepted_alternate_cpg`, `_MAX_LOADED_CPG_ROWS`, `query_cpg_slice`, `query_call_paths`), `src/appsec_review/jobs/job_code_graph_index/alternate_cpg.py` (`load_cpg_from_sqlite`), `src/appsec_review/retrieval/core.py` (query preload), `docs/jobs/markdown/job_code_graph_index.md`.

### T-5301 — Free the leases of a killed step process or stack

- **State:** open
- **Area:** pipeline
- **Why:** a resource lease is freed by the process that took it, or by the step process when that worker dies. If the step process or its container is killed, nothing frees the lease, and it holds CPU and memory until later jobs time out waiting. Another container cannot tell that the owner is dead, because process ids are local to a container.
- **Scope:** Record which container an owner ran in. Before the first job of a run starts, free leases whose owner's container is confirmed gone and whose tool containers are confirmed stopped. Leave persistent leases and image builds to their own reconcilers.
- **Done when:** a unit test kills a step process that holds a lease, and the next run frees it before its first job. A second shows that an owner in another, running container keeps its lease.
- **Refs:** `src/appsec_review/runtime/resources.py`, `src/appsec_review/runtime/runner.py`, `docs/operations/recovery-repair.md`

### T-5302 — Read the pages of a large shard's payload check in order

- **State:** open
- **Area:** graph
- **Why:** the first payload check of a shard of about 40 GB is slow because one thread waits for one uncached 4 KB page at a time, about 1,600 reads per second. A larger SQLite page cache doesn't help enough: on a synthetic 2.4 GB shard it cut repeated reads from 13 to 1.7 GiB but the time by 14% at most. Validation receipts limit the cost to once per run.
- **Scope:** look up the endpoints of relations that point outside the shard with an ordered join, or read the index pages in file order before the lookups. Keep the accept and reject results the same.
- **Done when:** a unit test shows the same results as the present check on good and on corrupted shards, and a measurement on a shard larger than free memory shows a shorter first check.
- **Refs:** `src/appsec_review/retrieval/index.py` (`_open_relations`, `_validate_payload_database`), `docs/architecture/indexing-and-query-reuse.md`

### T-5303 — Fit the memory per worker and the caps of 8 to measured runs

- **State:** open
- **Area:** pipeline
- **Blocks:** T-5304
- **Why:** `runtime/host_sizing.py` assumes the memory each worker needs, and that SQLite, hashing and reader pools still gain between 4 and 8 workers. The runs it was fitted to held no memory per step.
- **Scope:** After two completed reviews with `MEMORY_PEAK_MEASURED` and `process_peak_memory_bytes`, collect their rows with `scripts/collect-step-resources.py`, one of them on a machine with 8 GB or less for Linux. Replace the assumed figures, and set each cap where the reading rate stops growing.
- **Done when:** each number of the `Kind` table names the rows it comes from, and no figure is marked as assumed.
- **Refs:** `src/appsec_review/runtime/host_sizing.py`, `docs/operations/job-tuning.md`, `scripts/collect-step-resources.py`

### T-5304 — Size the pools whose worker count comes from the configuration

- **State:** open
- **Area:** pipeline
- **Blocked by:** T-5303
- **Why:** step and task `workers`, and counts such as `concurrency` of the parser, static analysis, CodeQL and build jobs, are fixed numbers, so they are the same on a laptop and a server. The loader needs a whole number in three places, and the resolved number is kept with the run.
- **Scope:** Accept `workers = "auto"` for steps that run independent tool containers or SQLite readers, resolve it when the step starts, and keep the word, not the number, in the resolved configuration. Leave steps with one unit, steps whose order matters and pools of model calls as they are. Parsing in Python threads stays at 4 or less, because more threads used no more than one core.
- **Done when:** a run configured with `"auto"` has the same job configuration hashes on two machines with different worker counts, and a run frozen before the change still restarts.
- **Refs:** `src/appsec_review/config/loader.py`, `src/appsec_review/config/operational.py`, `src/appsec_review/runtime/oom_guard.py`, `src/appsec_review/runtime/host_sizing.py`

### T-5305 — Read current job outputs in the stepwise and verification tools

- **State:** open
- **Area:** testing
- **Why:** jobs publish under `jobs/<job>/<instance>/current/` and no longer write `data/jobs/<job>/latest.json` or `handoff.json`, but three operator tools still depend on them. `stepwise.py` does not start at all: `stepwise_rewind.py` imports `tagged_upstream_handoffs`, which `orchestration/topology.py` no longer has, and `tests/test_operator_scripts.py` hides this with a stand-in. `verify.py --run-id` reads the old pointers. `review-recover` finds no accepted job in a run made by current code, imports the same broken module and calls `admit-repair`, a CLI command that does not exist.
- **Scope:** Read `jobs/<job>/<instance>/current/status.json` and `out/` in `stepwise.py`, `stepwise_rewind.py`, `verify.py` and the `review-recover` part of `ops.py`, and remove the `appsec/upstream_handoffs` run tag, which no job reads. Decide whether `review-recover` is repaired or removed in favour of `review-restart`. Most of `src/appsec_review/acceptance/` already reads the current layout.
- **Done when:** `stepwise.py --help` runs, a unit test takes a run in the current layout through its check and the normalized comparison without a stand-in for the topology module, `verify.py --run-id` accepts such a run, and `review-recover` works on such a run or is removed.
- **Refs:** `deploy/dagster/bin/stepwise.py`, `deploy/dagster/bin/stepwise_rewind.py`, `deploy/dagster/bin/verify.py`, `deploy/dagster/bin/ops.py`, `tests/test_operator_scripts.py`, `docs/operations/operator-scripts.md`, `docs/processes/local-dagster-parity.md`

### T-5306 — Prove the library analysis on a large product and decide whether to switch it on

- **State:** open
- **Area:** testing
- **Why:** `job_library_reachability` and `scripts/library-reachability.sh` were tried on small fixtures, on one finished Linux run and on the developer build of one large Windows product: 74 binaries in about three minutes, with samples of the reported edges, every proven version and a sample of the fix commits checked by hand. No shipping build was checked, and no review has run with the job on.
- **Scope:** Run the command with the shipping binaries of a large Windows product (`--shipped`), and one new review with the job on. Record time, memory per step and `answered_share`, check ten rows by hand against source and binary, and add the job's dossier with its PDF under `docs/jobs/`.
- **Done when:** both runs are recorded, the ten rows hold or their defects are fixed, memory stays within `memory_mib`, and the default of `enabled` is decided and documented.
- **Refs:** `docs/operations/job_library_reachability.md`, `docs/architecture/library-reachability.md`, `src/appsec_review/library_reachability/`

### T-5307 — Export the library call graph to the shared reachability core

- **State:** open
- **Area:** graph
- **Why:** The library analysis can read a whole-program store of the shared core (`--program-store`), which only holds source code that CodeQL saw. Prebuilt libraries and calls that exist only in binaries aren't in it. The job itself has no input for the store yet.
- **Scope:** Write the binary edges into the core's store format as one more producer, give the job the store as an optional input once a job publishes it, and try it with a full store of a large product. Don't add a second forward sweep.
- **Done when:** a fixture where a receive function returns its data to a caller that passes it to a prebuilt library gets `reachable_attacker_input` through the core, and a run without the store gives the same result as today.
- **Refs:** `src/appsec_review/library_reachability/program_answers.py`, `src/appsec_review/library_reachability/callgraph.py`, `docs/architecture/library-reachability.md`

### T-5308 — Read more kinds of binaries in the library analysis

- **State:** open
- **Area:** binary
- **Why:** Only x86-64 PE and ELF code is decoded. A binary for ARM64 or 32-bit x86, a stripped ELF file with its symbols in a separate file, and managed code end in a gap, so their libraries stay "reachability unknown".
- **Scope:** Find the debug file of a stripped ELF binary by build id, add ARM64 calls and address loads, and read calls of managed assemblies into native libraries. Each stays a named gap until then.
- **Done when:** a fixture of each kind has a call tree, or the gap names the kind that is still missing.
- **Refs:** `src/appsec_review/library_reachability/`, `docs/architecture/library-reachability.md`

### T-5309 — Find the vulnerable function of more library CVEs

- **State:** open
- **Area:** data
- **Why:** Many advisories name no function. Their fix commits now give candidates, but many CVEs have no fix commit that a public source names, and a candidate isn't always the faulty function.
- **Scope:** Find fixes that name the CVE only in release notes or in a distribution's patches, offer an optional model call through the inference layer that picks the faulty function out of the candidates or proposes names which must exist in source or symbols, and add reviewed rows to `code_patterns.json` and `preconditions.json`.
- **Done when:** the share of rows with a known function rises on a recorded run, every name shows where it came from, and without a model the result is as before.
- **Refs:** `src/appsec_review/library_reachability/functions.py`, `src/appsec_review/library_reachability/code_patterns.json`, `src/appsec_review/library_reachability/signatures.json`

### T-5310 — Report a library CVE once and export it without a dependency bundle

- **State:** open
- **Area:** evidence
- **Why:** Dependency intelligence reports a native CVE from the version alone and the library analysis reports it again with its path, so the review can get two leads for one CVE. The OpenVEX companion exists only with a dependency-intelligence handoff, so without one the library CVEs are missing from it.
- **Scope:** Join the two leads on CVE, library and version and keep the evidence of both. Let the companion be made from the library result alone.
- **Done when:** a run with both jobs has one lead per CVE and library version, and a run with only the library job has a companion with its CVEs.
- **Refs:** `src/appsec_review/jobs/job_library_reachability/observations.py`, `src/appsec_review/jobs/job_openvex_export/dependencies.py`

### T-5311 — Record the compiler's own options in a Windows project build

- **State:** open
- **Area:** windows
- **Why:** A captured Windows build publishes a CodeQL database, a protected MSBuild binary log and the built binaries. When the build tool passes its arguments to `cl.exe` through standard input or a response file, none of these outputs has a readable copy, so `/GS`, `/guard:cf`, `/sdl`, `/W` and `/O` are unknown for most source files. Defines, include paths and the language standard are known from the extractor's log.
- **Scope:** Make the Windows build runner publish the arguments it can see for each compiler process: the MSBuild tracking logs (`*.command.*.tlog`, UTF-16), response files, and standard input when the build uses it. Publish them as a protected compile database with the source prefix of the build, and let `indexing/compile_facts.py` map its drive paths. The runner is part of the Windows CodeQL image, so this needs an image build.
- **Done when:** a fresh Windows build that passes its arguments by standard input has `compile_flags` facts with `native_options_recorded: true`, and the counted gap for those files is gone.
- **Refs:** `containers/tools/codeql/windows_codeql_runner.ps1`, `src/appsec_review/jobs/job_language_build/windows.py`, `src/appsec_review/indexing/compile_facts.py`

### T-5312 — Assess session controls in C# and Python code

- **State:** open
- **Area:** review
- **Why:** Only C and C++ source has a recogniser for session code. No C# source is read at all, and Python has no session procedure, so `V7.2.2`, `V7.2.3`, `V7.3.1`, `V7.3.2` and `V7.4.1` are not assessed for a C# or Python component even when it creates, checks and ends sessions itself. The row says so, but nobody looks at the code.
- **Scope:** Recognise functions, methods and types that create, keep or end a session in C# and Python, with the phases of `session_code.py`, and add reviewed procedures for the five controls. Include sessions that the framework manages through configuration. Do not add a word match: an id getter, a telemetry session and an issue tracker's ticket stay out.
- **Done when:** a C# and a Python component with session code get questions for each phase their code has, each with its own source, and a component without session code still gets none and says why.
- **Refs:** T-5011, T-5013, `src/appsec_review/owasp_workbench/session_code.py`, `src/appsec_review/owasp_workbench/c_procedures.py`, `src/appsec_review/owasp_workbench/engine.py`, `docs/architecture/owasp-control-workbench.md`

### T-5313 — Ask the remaining controls of network services that are not HTTP

- **State:** open
- **Area:** review
- **Why:** A native network service gets access control questions for `V8.2.1`, `V8.2.2` and `V8.3.1` only. `V8.1.x` (documented rules), `V8.2.3` (access per field) and `V8.4.1` (tenants) have no question, and neither do V9 and V13 to V15 for C and C++. Of V6, V11 and V12 only the controls that `login_code.py` and `crypto_code.py` name are asked. The rows say `unsupported_missing_evidence`, but nobody looks at the code.
- **Scope:** Add recognisers and reviewed procedures for the remaining controls that a native service can break: the content of self-contained tokens, key management, the protocol version and encryption of a connection, uploads, secrets in configuration. A key written into the source is hidden by the redaction and needs a deterministic check instead of a question. Also recognise a handler that gets its sender from a member or a global instead of a parameter.
- **Done when:** each added control gives a native service questions with their own source, a component without such code gets none and says why, and the questions of other controls stay the same.
- **Refs:** T-5013, T-5312, `src/appsec_review/owasp_workbench/request_code.py`, `src/appsec_review/owasp_workbench/c_procedures.py`, `src/appsec_review/owasp_workbench/engine.py`, `docs/architecture/owasp-control-workbench.md`

### T-5314 — Leave out control questions about functions the linker dropped

- **State:** open
- **Area:** evidence
- **Why:** Control questions leave out files and lines that no reviewed build compiled. A function that was compiled but dropped by the linker, or that nothing calls, still gets questions. No evidence in a run proves that: link maps are kept but not decoded, a missing symbol can mean an inlined function, and the call graph leaves out calls through pointers and macros.
- **Scope:** Decode the link maps of the supported linkers into the functions each program discarded, and give them to the control assessment. Record questions about a function that every program of the reviewed builds discarded as not asked, with that reason. No lists of names.
- **Done when:** a fixture with a decoded link map gets no question about a discarded function and a counted gap instead, an inlined function keeps its questions, and a run without link maps asks as before.
- **Refs:** `src/appsec_review/jobs/job_post_build_security_assessment/assessment.py`, `src/appsec_review/owasp_workbench/build_files.py`, `docs/architecture/owasp-control-workbench.md`

### T-5315 — Decide the CodeQL threat model for programs without remote input

- **State:** done (2026-12-28, fix/csharp-source-scan)
- **Area:** codeql
- **Why:** The CodeQL queries run with the default threat model, where only remote input is a source. Command-line tools and desktop programs that pass their arguments, files or environment to a sink get no results, and no gap says so. A synthetic C# tree of 17 command-line programs gave 0 results, and results only when local input counted as a source. Decided: C# adds `file` (`settings.csharp_threat_models`), and not the command line, environment or registry.
- **Scope:** Decide whether local input is a source for all projects, for selected ones, or not at all. Add the choice as a typed setting, record it with the query results, and include it in the query checkpoint identity.
- **Done when:** the published results name the threat model that was used, and a fixture with a command injection from a file gives a result.
- **Refs:** `src/appsec_review/codeql/runtime.py`, `src/appsec_review/config/codeql.py`, `docs/operations/codeql-analysis.md`

### T-5316 — Count the source files in excluded directories

- **State:** open
- **Area:** evidence
- **Why:** A directory that matches an exclusion pattern becomes one `configured_exclusions` entry without the number of files or their languages. The language census counts accepted files only, so a report reader can't see how much code of a language was left out.
- **Scope:** Count the files per language in each excluded directory, within a limit, and show the totals with the pattern in the coverage part of the report. The exclusion rules stay the same.
- **Done when:** a fixture with source files in an excluded directory gives the count per language and the reason in the catalog and in the report.
- **Refs:** `src/appsec_review/jobs/cataloging.py`, `src/appsec_review/jobs/job_target_catalog/job.py`

### T-5317 — Analyze Java without a build when no build is usable

- **State:** open
- **Area:** codeql
- **Why:** Java files without a usable build get a gap and no CodeQL scope. CodeQL can also extract Java without a build, as C# now does.
- **Scope:** Prove source-only Java extraction offline in the `java` build image, then add an explicit fallback like `csharp_source_fallback`. Kotlin has the same language family but no source-only extraction, so its files stay a gap.
- **Done when:** a Java fixture without a build gives planted findings from a source-only scope without network, and Kotlin files are still named as not assessed.
- **Refs:** `src/appsec_review/jobs/job_codeql_analysis/planning.py`, `src/appsec_review/codeql/source_only_runner.py`, `docs/operations/codeql-analysis.md`

### T-5318 — Use the check cards in the running reviews

- **State:** in-progress
- **Area:** review
- **Why:** The OWASP control assessment can ask the check cards, off by default. The other reviews cannot, and the cards have not run with a real model.
- **Scope:** Remaining: (1) Estimate a finished run, run it once with and once without the cards, judge the added problems and decide whether the setting is on by default. (2) Ask the checklist after the free reading in the inference review and the Review Club, at the places named in `docs/architecture/check-cards.md`; a refused checklist changes no sealed observation. Never send it to a role in `reviewers_without_cards`, and give the inside-out reader its crosswalk rows only after its first sealed observation. (3) Answer the tool items from the hardening checks, with the built files from the artifacts and the tool rows from sealed receipts. (4) Share settled answers between the three users by place, item and source hash. (5) Give the problems of the 41 items without a control a path to a second reviewer; now they are listed as raised and not verified. Done for OWASP: first reading sealed before the checklist, reuse of answered questions, coverage record, named gaps, a limit on places that serves the controls without an answer first, source of several components asked once, and the commands `estimate` and `compare`.
- **Done when:** a review publishes a coverage record in which every item of every applicable place has one outcome, the report lists only confirmed findings and does not wait for an unfinished checklist, and tests prove that the first reading is sealed before the checklist is sent and that a refused checklist leaves the accepted answer as it was.
- **Refs:** `docs/architecture/check-cards.md`, `src/appsec_review/check_cards/`, `src/appsec_review/owasp_workbench/card_checks.py`, `docs/operations/job_owasp_control_assessment.md`

### T-5319 — Find the places for replay, workflow state and client-supplied state

- **State:** open
- **Area:** review
- **Why:** No recogniser marks these places by themselves. The cards `order-and-replay` and `client-state` apply only where a remote request or an HTTP handler is recognised, so their count of places is too low.
- **Scope:** Add facts for a stored state that a message changes, and for a check of a counter, nonce or time. Name them in `applies_to` of the two cards.
- **Done when:** fixtures with a state change behind an unrecognised message handler get both cards, and the coverage record states how the places were found.
- **Refs:** T-5318, `data/reference/check-cards/cards/order-and-replay.toml`, `data/reference/check-cards/cards/client-state.toml`

### T-5320 — Write check cards for build pipelines, containers and cloud files

- **State:** open
- **Area:** review
- **Why:** The taxonomy has `infra:` tags, but no card applies to them. The crosswalk has few weaknesses for these files.
- **Scope:** Add cards for pipeline definitions, container files and deployment files from public benchmarks, in own words. Give an item to a tool where a scanner already decides it.
- **Done when:** every `infra:` tag has a card or a stated reason, and the coverage record no longer lists these places as places without a card.
- **Refs:** T-5318, `data/reference/check-cards/`, `data/reference/taxonomy/vocabulary.json`

### T-5321 — Find the places for signal handlers, page protection and mail

- **State:** open
- **Area:** review
- **Why:** No fact marks a function registered as a signal handler, a call that changes page protection, or a call that sends mail. Their check items are asked only where another fact of the card holds, so most such places are never asked about.
- **Scope:** Add facts for the registration of a signal handler, for calls that make memory executable on Windows and Linux, and for sending mail. Name them in `applies_to` of the cards that hold the items.
- **Done when:** fixtures with each of the three get their item without another fact at the place, and the design document no longer lists them as kinds of place without a fact.
- **Refs:** T-5318, T-5319, `data/reference/check-cards/cards/`, `docs/architecture/check-cards.md`

### T-5322 — Close two weak spots in how two verifiers agree and are replaced

- **State:** open
- **Area:** review
- **Why:** Two confirmations count as the same fault when both cite the same entity. For a build manifest cited as a whole that entity is the entire file, so two different faults in it would count as agreement. Separately, `stand_ins_for` gives each verifier models of another maker: when `refusal_fallback_models` offers one third family only, a second refused verifier has no stand-in and the claim ends as "only one of two verifiers answered".
- **Scope:** In `_same_fault`, treat a citation that covers a whole build manifest like a whole source file: it names no place and no mechanism line. For the stand-ins, say at configuration load which verifier has none, or document that the list needs one family for each verifier.
- **Done when:** a unit test with two different faults, both citing the whole manifest, gives "different faults" while two citations of the same manifest lines still agree, and a test covers a fallback list with one third family for two verifiers.
- **Refs:** `src/appsec_review/review/verifier_pair.py`, `src/appsec_review/review/verifier_models.py`, `tests/unit/review/test_verifier_pair.py`, `docs/operations/inference-security-review.md`

### T-5323 — Give each part of an OWASP package only the rules that its own callers need

- **State:** open
- **Area:** review
- **Why:** `keep_links` hands the rule text of the whole package to every part that is cut from it. A part without a possible caller can therefore have the words about possible callers, which costs tokens and changes the key of its recorded answer.
- **Scope:** Build the rule in `keep_links` from the links and the code that the part keeps. This changes request text, so do it together with another change that asks the questions anew anyway.
- **Done when:** a test cuts a package with one possible caller in two, and only the part that keeps this caller has those words.
- **Refs:** `src/appsec_review/owasp_workbench/call_context.py`, `docs/architecture/owasp-control-workbench.md`

### T-5324 — Find every refusal of a restart before the run is stopped

- **State:** open
- **Area:** pipeline
- **Why:** `review-restart` checks a restart before it stops the run, but a few rare cases are still refused only by the launch after the stop, or with a message that misleads. (1) An unfinished kept job (`reexecute_run.py`, "upstream job outside restart selection is incomplete"), including a finished former end job whose only reader is a new job that is left out, and (2) a kept unit whose `result.json` is missing or altered (`reexecute_run.py`, "failed SHA-256 verification", only when restarting from named steps) are looked at only by the launch. (3) `ops_restart.py`: the advice for a finished job whose settings changed, and the one for a parent without an execution plan, can name a step that does not help. (4) `ops.py`: an unreachable Dagster is reported without saying whether anything was stopped, and "Nothing was stopped" after `--update` does not say that the checkout has already moved, and can appear although the first process already stopped the run. (5) Also refused only by the launch: "requires retained upstream outputs" and "target source tree changed since retained upstream jobs executed" (`reexecute_run.py`). (6) `ops_restart.py`: a false refusal when two successive versions each add a job that is left out, and a Dagster error for one parent in the chain is ignored. (7) `ops.py`: a truncated HTTP answer ends in a traceback.
- **Scope:** Make the launch checks of (1), (2) and (5) in the dry run and before the stop as well, from the same code. Let each refusal say what was stopped, reloaded or updated so far, and advise only what the next attempt accepts.
- **Done when:** a test for each case gets its refusal before any stop, and a test with `--update` reads a message that names the new checkout.
- **Refs:** `deploy/dagster/bin/reexecute_run.py`, `deploy/dagster/bin/ops_restart.py`, `deploy/dagster/bin/ops.py`, `tests/test_operator_scripts.py`, `docs/operations/operator-scripts.md`

### T-5325 — Close the open points of the OWASP rule for passes that rest on callers

- **State:** open
- **Area:** review
- **Why:** A `satisfied` or `not_applicable` that rests on callers needs all of them. Four things are still weak: what a prebuilt
  library can call is only a limitation; the search in files that couldn't be read fully doesn't see a macro there that calls the
  function by way of a macro in another file; the words "unauthorized callers" can mean a remote client and still block a good
  answer, but "unauthorized callers can't reach it" does rest on callers, so the words alone don't settle it; and nothing checks by
  code that every call site passes a literal format string.
- **Scope:** For a function whose caller list is otherwise complete, check whether the symbols of the prebuilt libraries name it.
  Follow the macros that such a file uses into the other files of its build. Settle what "callers" means when an answer is about
  a remote client. Add a recorded fact "the format argument is a literal at every known call" for the format-string questions.
- **Done when:** the caller list says for such a function that no prebuilt library names it, a macro by way of another file blocks
  the list, both wordings have a test, and a format-string question gets the fact.
- **Refs:** [a pass that rests on callers](architecture/owasp-control-workbench.md#a-pass-that-rests-on-callers),
  `owasp_workbench/known_callers.py`, `owasp_workbench/relied_on.py`

### T-5326 — Refute findings about code that no input can reach

- **State:** open
- **Area:** native
- **Why:** a finding is only refuted if an input of the comparison ran its lines. Code that nothing can reach never runs, so a finding there is always undecided, although it is a false positive.
- **Scope:** Prove that the place is never reached, on a model in which every compiled definition of the place ends with an error instead. A definition where that changes nothing leaves the finding undecided. The error must be one that the frozen statement forbids, not one it excuses. Every path to the place needs a branch that an agreed input ran and left the other way, because otherwise the model of the branch itself is untested. Any run of the compiled program that reaches the place contradicts the proof, also one of the input search and one that proves nothing else. Give such a refutation its own mark in the result.
- **Done when:** unit tests show a refutation for an unreachable place, and that a wrong model of the branch before it, an excused error, a definition without the place and a native run that reaches it each prevent one.
- **Refs:** `src/appsec_review/lean/determination/reached.py`, `src/appsec_review/lean/determination/acceptance.py`, `docs/operations/job_lean_determination.md`

### T-5327 — Complete memory introspection after its first runs

- **State:** open
- **Area:** scanners
- **Why:** `job_memory_introspection` ran on Smoke C++ and DDNet 20.2.1. Allocators that hand out a slot number are found, but the calls that take and return their slots aren't recorded as operations; the gap `memory_slot_number_uses_not_followed` names them. An allocator that returns its memory through an argument, such as `SMemoryHeap::Allocate` in DDNet's Vulkan code, is found only in part. No job reads the records yet. Fills and comparisons have no tag in `owasp_workbench/c_subjects.py`, so tagging doesn't see them. Only Clang evidence has a reader. The job has no visual dossier, because the generator needs a browser for the PDF.
- **Scope:** Follow slot numbers from the allocator to their uses and their release; recognise allocators that return through an argument; let `job_lean_finding_verification` look up the operation, its roles and the allocator of a memory finding through `memory_introspection/lookup.py`; ask the user whether fills and comparisons get a tag; add a reader for MSVC evidence that fills the same records once T-041 to T-043 have delivered the build capture; generate the dossier page and PDF with `scripts/generate-job-dossiers.py`.
- **Done when:** A test program shows allocation and release of a slot number and of an allocator with an out parameter as operations, a Lean finding check uses the lookup, the user has decided on the tag, MSVC evidence gives the same records for the same code, and the job has its dossier.
- **Refs:** `docs/operations/job_memory_introspection.md`, `src/appsec_review/memory_introspection/allocators.py`, `src/appsec_review/memory_introspection/records.py`, `src/appsec_review/memory_introspection/lookup.py`, `scripts/generate-job-dossiers.py`, T-041, T-042, T-043.

### T-5328 — Close the open points of the search for checks far from the claimed code

- **State:** open
- **Area:** review
- **Why:** The search for the checks of a claim's values covers only C and C++; for other languages the section only says that. A member that no code sets, or
  that a library fills, is only noted. With one verifier, a rejection that cites source lines of a non-numeric fault, or any
  construct in the club, still counts as direct evidence and refutes the claim alone, while two verifiers must agree.
  A claim whose hand-over round for left-out checks fails or never runs stays open, also after a restart.
- **Scope:** Give the search the other languages that the syntax index has. Decide whether a single verifier may refute a claim with lines that need reading.
  Decide whether a restart repeats a hand-over round that could not run.
- **Done when:** a claim in a second language gets the section, and the decision on single rejections is recorded in the operations document with a test.
- **Refs:** [checks that are far from the claimed code](operations/inference-security-review.md#checks-that-are-far-from-the-claimed-code),
  `review/value_checks.py`, `review/verifier_facts.py`

### T-5329 — Finish the job that confirms C and C++ findings with Lean

- **State:** open
- **Area:** native
- **Why:** `src/appsec_review/lean/confirmation/` can model the functions of one finding, state "this failure occurs" and "it never occurs" as theorems, and
  check a submitted proof. No job calls it and no test covers it. Work stopped there on 2026-12-31 at the user's request.
  Not tried since the last change: the filter for helpers that touch memory (`USES_MEMORY`) on a finding that has such helpers, and the checker on proofs that cheat
  (`sorry`, a changed statement, `native_decide` outside `case_exists`).
  The checker accepts what a program prints that has imported the submitted proof. Code in a submission can change that output, or add declarations without the kernel
  check. `lean/determination/checker.py` already avoids this. This was found by reading the code and has not been tried.
- **Scope:**
  - Before the job is connected: judge a proof the way `lean/determination/checker.py` does (export the environment, compare the statement with the prepared one, replay
    with both kernels). For every verdict, refuse a submission that brings its own code, including `macro_rules`, `macro`, `syntax` and `notation`. Test this with proofs that
    cheat.
  - Tests with small invented C++ for `index`, `gather`, `pieces`, `statement` and `checker`.
  - A build step from `cpp_case_material` to LLVM IR that also picks the program to model.
  - One model call that picks the lines of the reported operation from the closed list of `statement.can_fail`. If it picks none, that is a named gap without a fallback.
  - A reviewer who decides and proves, and a second agent who attacks what Lean cannot check. Both only through bounded requests that the job answers. Both list every
    range or size check between the outside input and the failing call, because a missed check further up the call path is the main risk for a wrong confirmation.
  - The job itself, off by default: findings only from `filtered_issues`, confirmed before supported, critical and high first, no fixed maximum, settings declared in
    `config/operational.py`, `strict_gaps` on, Lean only through `LeanContainerRunner`.
  - Report text. Only `true` changes how a finding is shown; `false` and `unclear` never drop or downgrade one. It says that the function fails in the generated model for a
    stated input, that the way there in the real program is argued and challenged but not proven, that the compiled program was not run, whether the `_inner` theorem was used,
    and whether reachability is unknown. A missing build, an unsupported type, a timeout and a refused model call are named gaps.
    It also lists the functions that the model knows only by name. For a `true`, the proof may choose what they return and change, so each of them is an assumption that has to be
    stated and challenged.
- **Done when:** a run over findings with known answers confirms none that is not real, each `true` concerns the reported failure, and a restart test shows that the switched-off
  job changes neither the job graph nor the input identity of an existing run.
- **Refs:** `src/appsec_review/lean/confirmation/`, `src/appsec_review/lean/extract/`, `src/appsec_review/jobs/job_source_only_judgment/`, `review/issue_stream.py`

### T-5330 — Find network services whose listener the code readers cannot see

- **State:** open
- **Area:** review
- **Why:** A component becomes a network service when its code, or code it calls in a linked library, opens a socket that waits for others. Some programs stay without the class: the socket is opened inside a library that is not in the reviewed source, the call goes through a pointer that the call graph does not have, the listening code is more than two files away and the build files do not say what is linked, or the program is written in another language than C or C++. A library that a build tool of the target links, which no reader knows, also gets no class from its programs. The imports of a linked binary show `listen` or `accept`, but are used only as build links. A limitation or a class gap names these components, and nobody asks the questions.
- **Scope:** Use the socket imports of a linked binary as evidence when the calling function in that binary is known. Recognise more server interfaces from real targets. Decide whether a program that only serves sockets of this machine, or an HTTP server library, needs a class of its own. No names of products.
- **Done when:** a fixture program whose listener is only visible in its binary gets the class with the import and caller cited, and a tool that links the same library without calling it does not.
- **Refs:** T-5313, `src/appsec_review/owasp_workbench/service_classes.py`, `src/appsec_review/jobs/job_security_tagging/socket_use.py`, `docs/architecture/collation-pass.md`

### T-5331 — Give programs without a project file a component

- **State:** done (2027-01-01, `src/appsec_review/jobs/job_target_catalog/source_components.py`)
- **Area:** pipeline
- **Why:** The repository topology makes components from build and project files. A program whose project file is generated, and so is not in the source, gets none. Its files belong to nobody, and no OWASP question is asked about them. The control assessment names such files only when they listen on the network.
- **Scope:** Done for C and C++ programs that listen on the network: the target catalog makes a component of the folder of the program, marked as found in source, at most 20 per run. The scope was narrowed to these on purpose; T-5332 has the programs that do not listen and the count of files without a component.
- **Done when:** a fixture server with a program start and no project file is a component with its own questions, and shared socket code that a component uses is not.
- **Refs:** T-5313, T-5330, T-5332, `src/appsec_review/owasp_workbench/listening_calls.py`

### T-5332 — Name the code that no component owns

- **State:** open
- **Area:** pipeline
- **Why:** Files below no component are reviewed by nobody as part of a program. T-5331 gives listening C and C++ programs a component. Programs that only read files or connect out, listening programs in other languages, and shared folders without a project file still have none, and only the listening files among them are named.
- **Scope:** Name the first-party files that belong to no component, with their number per folder. Decide whether a program start without a listening socket is enough for a component; every new one costs its own questions.
- **Done when:** a fixture folder of headers without a build file is named as belonging to no component with its number of files, and the decision about programs that do not listen is recorded.
- **Refs:** T-5331, `src/appsec_review/jobs/job_target_catalog/source_components.py`

## Legacy backlog

Former `docs/TODO.md` sections, verbatim, with ids. State: open unless noted.
  Remaining work: T-075.

### T-113 — Walk every job into tests/unit with code-level tests under the enforced tier

- **State:** in-progress
- **Area:** testing
- **Blocks:** T-048, T-109
- **Why:** the unit path held 18,458 tests in 509 files, among them tests that drive whole job
  graphs in-process (10 to 14 minutes each), launch Docker engines, or depend on host tools; two
  comparison runs took 26 to 28 minutes and a full run did not finish. The tier contract decided on
  2026-11-12: unit tests are code-level with canned fixtures and finish in under ten seconds each,
  the whole unit suite in under ten minutes; integration tests may run Docker, tools and models
  against fixtures; acceptance tests run jobs live on Dagster, one job at a time with per-job
  validation (the stepwise process); the former live tier folds into acceptance.
- **Scope:** per job, in registry order: create `tests/unit/<job_id>/`, move the job's genuine
  code-level tests there (the `tests/unit/conftest.py` guard and the 10 s budget then apply),
  replace every test that ran a job graph, an engine, a model or the network with tests of the
  job's own functions (graph shape, validators, handler wiring, parsers, normalizers, bounds), and
  send the removed graph-level tests to `tests/integration/<job_id>/` or delete them when the
  replacement covers the same claims. Shared packages get `tests/unit/<package>/`; cross-tier
  helpers move to `tests/shared/`. Each job lands as one commit that updates
  `tests/job-test-map.json`. Each job is one fresh session with the brief in
  `docs/processes/test-tier-walk-prompt.md`, in `builtin_registry` order, on local `main`. Done so
  far: job_third_party_data_sync (the 88 s whole-job run replaced by graph, publication,
  cve-bin-tool and OSV feed tests); job_project_build (17 code-level tests kept, 25 graph cases
  moved to `tests/integration/job_project_build/`, new graph, contract, repair and enforcement
  tests); job_language_build (27 unit files, 628 cases: 14 whole code-level files moved in, the
  nine family files split with their graph cases parked under
  `tests/integration/job_language_build/`, the live toolchain and Gradle checks under
  `tests/acceptance/job_language_build/`, new contract, graph, handler-wiring and receipt/path
  tests); job_build_iteration (6 unit files, 46 cases: new contract and job-wiring tests, the
  controller's code-level cases, the four self-contained executor-capture cases and the two
  workspace-resume cases moved in; the replay, CLI, replay-executor and controller-recovery
  suites, whose fixtures publish through JobRunner at 8 to 20 s of setup, parked under
  `tests/integration/job_build_iteration/` with their pre-existing failures named);
  job_artifact_indexing (9 unit files, 171 cases: new contract, graph/validator/loader, identity,
  receipt-validation, target-intake, catalog, member, relation and shard-reuse tests, the batching
  cases of the throughput suite and the `_target_artifacts` provenance cases moved in; the
  `_seed`-based graph suite, the two runner-level throughput cases and the shared input-contract
  suite parked under `tests/integration/job_artifact_indexing/`, where 40 cases already failed at
  HEAD 05ac85ae because the synthetic language-build handoff is no longer admitted; the shard-layout
  oracle test moved to `tests/acceptance/job_artifact_indexing/`);
  job_debug_symbol_indexing (15 unit files, 194 cases: new contract, graph/validator/reader-identity,
  accepted-inputs, decision, probe/privacy, source-resolution, extraction, normalization,
  publication and accepted-loader tests over a real `JobContext` with the upstream readers and the
  symbol reader faked at their boundaries; the workflow, source-bounds, metrics and host-binding
  files moved in whole, the settings and build-image-identity cases moved in from the graph and
  execution suites; the `_seed`-based whole-DAG suite, the fake-engine production-path suite and
  the genuine-fixture end-to-end suite parked under `tests/integration/job_debug_symbol_indexing/`,
  where at HEAD 308d8b75 the two JobRunner cases fail at admission and all six end-to-end cases
  fail on a stale `tools` reader setting; the `target_decision` declaration/schema mismatch found
  by the contract test is T-114); job_model_connectivity (3 unit files, 64 cases:
  contract, graph, validators and step behavior; whole-job and dispatch cases moved to
  `tests/integration/job_model_connectivity/`; full job-package line and branch coverage);
  job_image_pin_verification (7 unit files, 122 cases: contract, graph, configuration,
  host bindings, image inspection and update boundaries; 15 whole-graph cases preserved in
  `tests/integration/job_image_pin_verification/`; full job-package line and branch coverage);
  job_review_intake (5 unit files, 133 cases: contract, configuration, target and binary-evidence
  handling, model discovery; 14 graph cases preserved in `tests/integration/job_review_intake/`;
  full job-package line and branch coverage); job_source_history_analysis (14 unit files,
  433 cases: contract, acquisition, parsing, configuration, signals, indexes and publication;
  31 graph cases preserved in `tests/integration/job_source_history_analysis/`, 12 old claims
  replaced by named code-level tests; one unreachable line and six defensive/unreachable
  branches individually explained in the host-local report);   job_target_acquisition (4 unit files, 85 cases plus shared Wave 1a contract suite: contract,
  configuration, graph and handlers; 6 graph cases preserved in
  `tests/integration/job_target_acquisition/`; 113/113 job-package lines and 24/24 branches
  covered); job_target_catalog (8 unit files, 123 cases plus shared Wave 5 contract suite:
  contract, languages, descriptor bounds, discovery, documents, graph, helpers and indexes;
  3 graph files preserved in `tests/integration/job_target_catalog/`; 496/496 job-package lines
  and 150/150 branches covered); job_change_context_analysis (5 unit files, 29 cases plus shared
  Wave 2 and Wave 3 contract suites: contract, attribution, handlers, metrics and
  settings/sources; 3 graph cases preserved in `tests/integration/job_change_context_analysis/`;
  1349/1349 job-package lines and 476/476 branches covered); job_build_environment_analysis
  (3 unit files, 54 cases plus shared Wave 4 contract suite: contract, static script analysis,
  validators and handlers; 12 graph cases and `_published` helper preserved in
  `tests/integration/job_build_environment_analysis/`; 274/274 job-package lines and 121/122
  branches covered, with one unreachable FIFO revisit branch documented in the host-local report);
  job_target_analysis_plan (5 unit files, 143 cases plus shared Wave 4 contract suite: contract,
  partitioning, planning, feedback and handlers; 16 whole-graph cases preserved in
  `tests/integration/job_target_analysis_plan/`; 975/1002 job-package lines (97.31%) and 395/418
  branches (94.50%) covered); job_tree_sitter_ast (6 unit files, 29 cases plus shared Wave 2
  contract suite: contract, model, normalization/projection, scope execution, generated sources,
  JobRunner and Dagster dynamic fan-out; 2 container/grammar-package cases preserved in
  `tests/integration/job_tree_sitter_ast/`; 761/768 job-package lines (99.09%) and 240/246
  branches (97.56%) covered).
  Artifact-indexing re-gate: 10 unit files, 190 cases, with all 171 prior cases preserved;
  655/655 job-package lines and 258/258 branches covered, no integration changes.
  Project-build re-gate: 8 unit files, 187 cases (contract, family-recipe helpers, repair,
  enforcement, recovery and step handlers), with all prior unit and integration cases preserved;
  1265/1317 job-package lines (96.05%) and 481/524 branches (91.79%) covered.
  Language-build re-gate: 30 unit files, 769 cases (pinned 23-input / 5-dataset contract, Python,
  .NET, native/capture, Rust, PHP, Go, JVM, Node, checkpoint reuse/tamper enforcement and
  iterative production lanes), with all prior unit, integration and acceptance cases preserved;
  6436/7039 job-package lines (91.43%) and 2710/3216 branches (84.27%) covered.
  Build-iteration re-gate: 6 unit files, 51 cases plus shared Wave 3 contract suite (60 mapped
  cases: admission, contract, Dagster iteration definition/invocation, controller, capture and
  workspace resume), with all prior unit and integration cases preserved; 99/99 job-package lines
  (100.0%) and 14/14 branches (100.0%) covered.
  Debug-symbol-indexing re-gate: 15 unit files, 195 cases plus shared Wave 1a contract suite (221
  mapped cases: contract, decision, probe/privacy, sources/bounds, extraction, normalization,
  accepted loader, publication, workflow and metrics), with all prior unit, integration and
  acceptance cases preserved; 503/518 job-package lines (97.10%) and 206/218 branches (94.50%)
  covered.
  job_test_coverage (4 unit files, 66 cases plus shared Wave 3 contract suite [75 mapped cases]:
  pinned 19-input / 3-dataset contract and admission/handler prerequisites, LCOV/Cobertura/JaCoCo/
  LLVM parsers, path binding/bounds/origin/custody ingestion, validators, disabled-upstream
  fallbacks, shard reuse and accepted loader; target-backed multivuln fixture suite moved to
  `tests/live/test_multivuln_coverage_fixtures.py`; 556/556 job-package lines [100.0%] and
  230/230 branches [100.0%] covered).
  job_profile_data (4 unit files, 51 cases plus shared Wave 3 contract suite [60 mapped cases]:
  pinned 19-input / 3-dataset contract and admission/handler prerequisites, folded-stacks/perf-
  script/callgrind/llvm-sample parsers, format detection/ranking/context-only semantics/bounds/
  origin/custody ingestion, validators, disabled-upstream fallbacks, shard reuse and accepted
  loader; 498/499 job-package lines [99.80%, 100% reachable] and 213/218 branches [97.71%, 100%
  reachable] covered).
  job_artifact_security_analysis (5 unit files, 33 cases plus shared Wave 2 contract/consumer
  selectors [42 mapped cases]: pinned 4-input / 3-dataset contract, binary/archive/Wasm/media
  format classification and archive bounds, BLint/SpotBugs/Grype/OSV/built-in finding extraction
  and truncation bounds, bounded scanner parsers and ContainerScannerRunner staging/offline feeds,
  accepted-artifact lineage/custody, installer-record coverage/attribution, checkpoint reuse/tamper
  enforcement, shard reuse and accepted loader; 12 whole-graph cases preserved in
  `tests/integration/job_artifact_security_analysis/`; 1207/1213 job-package lines [99.51%] and
  515/520 branches [99.04%] covered).
  Third-party-data-sync re-gate: 9 unit files, 198 cases (pinned maintenance contract and
  `feed_sync_work` artifact-glob ownership across all 21 `TOPOLOGY` tasks, `job.py` validator and
  step-handler wiring, atomic publication/HttpDownloader/snapshot provenance, `cve-bin-tool`
  Docker/native builder and NVD snapshot verification, OSV/KEV/EPSS/MITRE/Grype/NVD feed sync,
  pagination, XML/SQLite bounds and chain cycle checks), with whole-graph/live cases preserved in
  `tests/integration/job_third_party_data_sync/`; 1922/1978 job-package lines (97.17%; `job.py`,
  `datasets.py` and `publication.py` at 100%) and 634/692 branches (91.62%) covered.
  job_evidence_collection (6 unit files, 98 cases plus shared Wave 5 contract suite [107 mapped
  cases], closing T-5021: pinned 4-input / 5-dataset contract across all 62 graph units,
  observation redaction/bounds/deduplication, all 20 scanner adapters, configurable `cppcheck`
  profile validation, SEI CERT rulepack hash/lock verification, checkpoint reuse/retry-required
  markers, OSV per-project chunking, Swift staging, execution-safety latch, producer shard cache,
  manifest assembly and handoff publication; 17 GB `data/feeds/osv` host-feed copy eliminated;
  whole-graph cases preserved in `tests/integration/job_evidence_collection/` and live container
  case in `tests/live/test_evidence_collection_multivuln.py`; 1365/1398 job-package lines [97.64%]
  and 453/490 branches [92.45%] covered, with every module >=96.7% lines and >=91.0% branches).
  job_dependency_intelligence (21/47; 13 unit files, 665 cases: pinned 5-input / 15-dataset
  contract, registry/topology parity, direct 9-unit handler execution across accepted upstream
  loading, native discovery, component curation, metadata investigation, repository inference,
  deduplication, OpenSSF Scorecard client/cache/transport validation, SPDX 2.3 baseline+native
  merge and provenance binding, Unity inventory discovery, and SQLite inventory shard publication;
  `JobRunner` orchestration cases relocated to
  `tests/integration/job_dependency_intelligence/test_native_sbom_job.py`; 4452/4606 job-package
  lines [96.66%] and 1938/2094 branches [92.55%] covered, with all 17 modules >=95.2% lines and
  >=90.2% branches).
  job_ci_configuration_analysis (22/47; 5 unit files, 120 cases: pinned 1-input / 7-dataset
  contract and 49-unit DAG topology, exact CI definition discovery across all 8 providers, all 10
  static CI rules, pipeline/stage/job/step hierarchy extraction, native Checkov and Zizmor output
  decoders, generic JSONL/Checkov diagnostics, secret redaction, exact-only duplicate correlation,
  linter failure isolation with execution-safety guardian latch, and SQLite observation/evidence
  shard publication; whole-graph `GraphRunner` suite relocated to
  `tests/integration/job_ci_configuration_analysis/test_ci_configuration_analysis_graph.py` and
  multivuln target suite relocated to `tests/live/test_ci_configuration_analysis_multivuln.py`;
  560/560 job-package lines [100.0%] and 188/188 branches [100.0%] covered across all 5 modules).
  job_cpp_compiled_analysis (23/47; 7 unit files, 71 cases: pinned 22-input / 8-dataset contract
  and 9-unit DAG topology, Clang CFG parser/renderer/bounds, LLVM IR demangler/dominator/def-use
  parser, seeded IR+AST neighborhood replay and resume identity, compile/link database
  normalization, workspace custody verification, whole-program AST/IR/Infer/binary branch handlers,
  checkpoint release gating, and handoff publication; `JobRunner`/`GraphRunner` cases relocated to
  `tests/integration/job_cpp_compiled_analysis/test_cpp_compiled_analysis_graph.py` with live
  seeded Clang mapped at `tests/live/test_seeded_clang_live.py`; 1763/1786 job-package lines
  [98.71%] and 690/728 branches [94.78%] covered, with all 6 modules >=97.1% lines and >=92.6%
  branches).
  job_clang_static_analysis (24/47; 4 unit files, 32 cases: pinned 21-input / 4-dataset contract
  and 3-unit DAG topology, Clang-Tidy and Static Analyzer wrapper driver/plist normalization,
  checker-name pattern rejection, output/diagnostic/trace bounds, execution timeout/OOM/limit/
  unavailable isolation, accepted-source mapping, seeded unit selection, neighborhood diagnostic
  labelling, checkpoint invalidation/resume, and immutable handoff publication; 368/368 job-package
  lines [100.0%] and 116/116 branches [100.0%] covered across all 4 modules).
  job_svf_alias_analysis (25/47; 3 unit files, 33 cases: pinned 1-input / 3-dataset contract and
  3-unit DAG topology, link-unit and translation-unit module planning with static-archive expansion
  and open-world attribution, SVF wrapper bitcode argv/link/Andersen time-limit/debug-loss driver,
  located points-to/object/indirect-call shard builders with accessor priority and truncation
  bounds, container/module/compile failure isolation, checkpoint reuse, and handoff publication;
  437/437 job-package lines [100.0%] and 149/150 branches [99.33%] covered across all 4 modules).
  job_sanitizer_build (26/47; 3 unit files, 57 cases: pinned 6-input / 2-dataset contract and
  3-unit DAG topology, typed sanitizer settings/flags/environment injection and masking-argument
  conflict detection, ELF symbol-table/DT_NEEDED runtime evidence verification, protected command
  custody/hash/redaction replay, dependency-tree/bookkeeping/count-bound cataloging, DockerFake
  build-unit outcomes, image/timeout/manifest-bound failure isolation, and handoff publication;
  `GraphRunner` suite relocated to `tests/integration/job_sanitizer_build/test_sanitizer_build_graph.py`;
  421/422 job-package lines [99.76%] and 133/134 branches [99.25%] covered across all 5 modules).
  job_cpp_symbol_index (27/47; 4 unit files, 30 cases: pinned 21-input / 4-dataset contract and
  3-unit DAG topology, strict clangd YAML subset parser with multi-line scalar folding and
  truncation/cap/malformed-structure rejection, first-party symbol-budget prioritization,
  accepted-source URI mapping and post-acceptance tamper detection, aggregated CALLS/REFERENCES
  edge normalization, timeout/OOM/truncation/missing-TU failure isolation, scope checkpoint reuse,
  and handoff publication; `GraphRunner` suite relocated to
  `tests/integration/job_cpp_symbol_index/test_cpp_symbol_index_graph.py`; 348/348 job-package
  lines [100.0%] and 134/134 branches [100.0%] covered across all 4 modules).
  job_binary_evidence_indexing (28/47; 3 unit files, 31 cases: pinned 5-input / 3-dataset
  contract and 3-unit DAG topology, accepted binary-evidence upstream loading with lineage/hash
  pin verification, frozen publication verification and post-intake tamper refusal, managed-code
  routing without located pseudo-C grants, bounded function/call/string/import SQLite shard
  builders with thunk/truncation/gap accounting, `RetrievalCore` excerpt lookup, and dataset
  ownership scan; `GraphRunner`/`JobRunner` suite relocated to
  `tests/integration/job_binary_evidence_indexing/test_binary_evidence_indexing_graph.py`;
  288/288 job-package lines [100.0%] and 88/88 branches [100.0%] covered across all 3 modules).
  job_cpg_analysis (29/47; 5 unit files, 36 cases: pinned 21-input / 6-dataset contract and 3-unit
  DAG topology, disabled-by-default and enabled wave1 topology parity, `joern-export --repr=all`
  CSV parser with symlink/file-size/row/per-function bounds and orphan/cut accounting, seeded C/C++
  unit selection/regex/argv/failure-reason mapping, `c2cpg` and `joern-export` timeout/OOM/size-
  limit/empty-method failure isolation, symlinked-CPG refusal, checkpoint reuse and manifest-tamper
  detection, bounded `cpg_function` SQLite shard publication, and dataset ownership scan;
  `GraphRunner` suite relocated to `tests/integration/job_cpg_analysis/test_cpg_analysis_graph.py`;
  421/421 job-package lines [100.0%] and 136/136 branches [100.0%] covered across all 5 modules).
  job_codeql_analysis (30/47; 18 unit files, 394 cases: pinned 7-input / 6-dataset contract and
  3-unit DAG topology, Wave-1 and `INPUT_SOURCES` parity, SARIF 2.1.0 normalization with URI/root/
  suffix/ambiguous mapping and multi-file flow-span extraction, `build_codeql_plan` across manual
  and source scopes including Node native C++ addons, Rust prerequisites, GitHub Actions, Swift,
  unsupported .NET/PHP/Wasm and graph-export lock validation, materialized workspace symlink and
  file-bound custody, runtime environment preflight and predecessor database import, seeded C/C++
  and Java graph-export execution, database and query checkpoint reuse, execution-safety failure
  isolation, and immutable handoff publication; `JobRunner.run` cases relocated to
  `tests/integration/job_codeql_analysis/test_codeql_jobrunner.py`; 1393/1433 job-package lines
  [97.21%] and 493/526 branches [93.73%] covered, with all 5 modules >=96.2% lines and >=91.4%
  branches).
  job_code_graph_index (31/47; 6 unit files, 28 cases: pinned 11-input / 5-dataset contract and
  5-unit DAG topology, operator catalog-pin verification and mid-attempt drift guard, accepted
  CodeQL input loading with legacy `export.scopes` fallback and 12 `IntegrityError` custody/schema/
  plan guards, graph-export and accepted-source verification, native secondary and analyzer shard
  restoration and assignment, producer neighborhood CFG/diagnostic/CPG/symbol/link builders with
  truncation and seeded gap accounting, scope checkpoint reuse and invalid-leftover cleanup,
  cross-check/analyzer/SVF/SARIF correlation handlers, `RetrievalCore.query_code_graph` modes,
  `code_graph_scorecard` schema/inventory ownership, and consumed-shard publication guard;
  `JobRunner`/Dagster suite relocated to
  `tests/integration/job_code_graph_index/test_code_graph_index_jobrunner.py`; 851/859 job-package
  lines [99.07%] and 275/284 branches [96.83%] covered, with all 5 modules >=97.2% lines and
  >=93.7% branches).
  job_post_build_security_assessment (32/47; 7 unit files, 55 cases: pinned 23-input / 2-dataset
  contract and 7-unit DAG topology, family binary hardening expectations across Go/Rust/.NET/
  Python/Node/Zig, compiler/linker/archiver/post-link classification and secret/path redaction,
  ELF64/32, PE64/32, COFF, Mach-O, static-archive, LLVM bitcode and link-map binary inspection,
  deterministic MSVC/GNU/ELF/PE mismatch and cross-TU checks, bounded inference validation and
  retry handling, managed .NET PE filtering and wheel extension member extraction, immutable
  `build_security` SQLite shard publication and reuse, and `RetrievalCore.query_build_security`
  scopes; `JobRunner` suite relocated to
  `tests/integration/job_post_build_security_assessment/test_post_build_jobrunner.py` and live
  Dagster acceptance check relocated to `tests/live/test_post_build_security_live.py`; 1176/1201
  job-package lines [97.92%] and 464/506 branches [91.70%] covered, with all 5 modules >=97.8%
  lines and >=91.1% branches).
  job_owasp_control_assessment (33/47; 17 unit files, 472 cases: pinned 4-input / 6-dataset
  contract and 11-unit DAG topology, input/output validator custody and exactly-once accounting
  enforcement, grammatical target-class applicability gating, subject selection/acceptance/
  discovery boundaries, ASVS/MASVS catalog integrity, proof procedures and evidence binding,
  4-cell parallel batch execution with `max_batches` cap and retry/backoff telemetry, blinded
  independent reviewer verification, SQLite index publication, and downstream triage/review-role
  projection; Dagster `.execute_in_process()` and 4-job role-delivery suite relocated to
  `tests/integration/job_owasp_control_assessment/test_dagster_owasp_workbench.py`; 227/227
  job-package lines [100.0%] and 44/44 branches [100.0%] covered across all 3 modules);
  job_security_tagging (34/47; 10 unit files, 210 cases: pinned 13-input / 2-dataset contract,
  12-unit DAG topology and Dagster `wave1_review` ordering parity without `importorskip`,
  vocabulary/capability-rules/crosswalk hash-pinned loading and conflict rejection, scope/custody/
  manifest-drift fail-closed validators, behavioral source/graph/observation/coverage-gap
  collectors, first-party facet collation and target-class derivation, optional recorded model-pass
  proposal validation and bounds, crosswalk derivation, SQLite shard publication with `attest_existing`
  reuse, and tag-cloud rollup; two `JobRunner` whole-graph tests relocated to
  `tests/integration/job_security_tagging/test_security_tagging_jobrunner.py`; 1,641/1,674
  job-package lines [98.0%] and 632/672 branches [94.0%] covered across all 9 modules);
  job_review_prioritization (35/47; 5 unit files, 60 cases: pinned 9-input / 6-dataset contract,
  7-unit DAG topology and registry parity, typed settings/validator fail-closed guards, accepted
  input loading with detached generated-source backing and Swift known-gap filtering, streaming
  syntax metrics with admission leases and shard bounds, conservative multi-language import graph
  resolution, heuristic/Semgrep/CodeQL lead and flow extraction across all dispositions,
  zero-anchored mid-rank percentile scoring with history hotspot tie-breaking, SQLite `priority`
  shard publication/reuse and `RetrievalCore` verification, plus `_fast_intake_and_catalog`
  optimization keeping `test_wave2_contracts.py` and `test_wave2_consumers.py` under 10 s under
  coverage; 4 `GraphRunner` tests and optional `tree-sitter-language-pack` golden check relocated
  to `tests/integration/job_review_prioritization/test_review_prioritization_graph.py`;
  2,171/2,240 job-package lines [96.92%] and 956/1,060 branches [90.19%] covered across all 13
  modules);
  job_threat_model_generation (36/47; 15 unit files, 298 cases: pinned 13-envelope + 17-dataset
  accepted-evidence contract, 8-unit DAG topology and disabled-by-default wave1/CLI refusal,
  typed settings/limits/reservation fail-closed validation, `SinkClass` interaction-catalog
  parity [`97a82c725`], structure and interaction lanes, deterministic DFD assembly and threat
  enumeration, citation resolution and demotion, Mermaid/Markdown rendering with truncation and
  redacted-name structured gaps, working-file path/digest/JSON/record custody guards, pure-function
  and fresh-render publication checks, and review-admissibility indirectness; 10 whole-job
  `JobRunner` cases relocated to
  `tests/integration/job_threat_model_generation/test_threat_model_jobrunner.py`; 234/234
  job-package lines [100.0%] and 22/22 branches [100.0%] covered across all 3 modules);
  job_review_data_indexing (37/47; 4 unit files, 51 cases: pinned 34-input / 3-dataset contract,
  16-unit DAG topology and registry parity, resolved-configuration and feed-freshness pin checks
  across OSV/KEV/EPSS/MITRE/Grype/NVD, OWASP workbench acceptance/rejection classification,
  16-unit `UnitExecutor` execution with `InProcessSqliteFts` and dropped-shard reconciliation,
  snapshot-mismatch and corrupted-shard fail-closed refusal, `audit.inventory` stray/undeclared/
  configuration-mismatch violation checks, downstream `T-150` topological completion order, and
  resume compatibility; 11 whole-job `JobRunner` cases relocated to
  `tests/integration/job_review_data_indexing/test_review_data_indexing_jobrunner.py`; 426/426
  job-package lines [100.0%] and 107/110 branches [97.27%] covered across all 3 modules);
  job_review_package_assembly (38/47; 3 unit files, 20 cases: pinned 109-input / 1-dataset contract,
  single-unit `publication.publish_packages` topology and registry parity, `max_page_size` boundary
  and type validation, `_core` validation-scope caching and uncached construction, `UnitExecutor`
  package publication across both `COMPLETED_WITH_GAPS` lineage manifests and zero-gap `SUCCEEDED`
  runs, `_validate_output` receipt integrity checks, and target-snapshot/unbound-manifest/missing-handoff
  refusal; 71/71 job-package lines [100.0%] and 20/20 branches [100.0%] covered across all 3 modules);
  job_document_issue_analysis (39/47; 3 unit files, 22 cases: pinned `document_issue_ledger`
  provisional artifact-only dataset and `job_review_package_assembly` required handoff contract,
  `max_source_files`/`max_source_file_bytes` positive integer validation, `SharedArtifacts`
  checkpoint computation and reuse across job-release, platform-fallback and missing-release modes,
  `UNADJUDICATED_GAP`-first `COMPLETED_WITH_GAPS` publication, `_validate_output` receipt/count
  verification, handoff/snapshot tamper refusal, and fast `document_issues` route mapping and
  evidence-qualified adjudication gates; 91/91 job-package lines [100.0%] and 26/26 branches
  [100.0%] covered across all 3 modules);
  job_inference_security_review (40/47; 35 unit files, 918 cases: pinned 33-input / 16-dataset
  contract, 16-unit DAG topology and registry parity, `ReviewContext._path_symbols` cache and
  `validation_scope` around `run_team`/`run_lane`, closed model schema subsets across CWE/predicate/
  precondition vocabularies, direct per-unit handler execution across scope, lead triage, package
  assembly, lead/hunt lanes, claim merge, adjudication, scoring, attack-chain composition/refutation/
  verification, completeness audit, claim/chain/poc/handoff publication and decision-audit
  publication with manifest/shard/ledger/warrant/obligation tamper refusal; 2 whole-job 16-unit
  `JobRunner` scenarios relocated to
  `tests/integration/job_inference_security_review/test_inference_security_review_jobrunner.py`;
  2,615/2,787 job-package lines [93.83%] and 857/996 branches [86.04%] covered across all 8
  modules);
  job_final_publication_gate (41/47; 7 unit files, 121 cases: pinned 3-unit `load.verify_review` ->
  `gate.classify` -> `acceptance.publish_handoff` DAG topology, `publication_gate_decisions`
  dataset and registry parity, `FinalPublicationGateSettings` `[1, 10000]` boundary and strict-bool
  validation, exact upstream handoff pin enforcement across review and optional producers,
  `decision_audit` sidecar summary wiring, publishable/verification-backlog/withheld bucketing and
  all `LIMITATION_ORDER` gap/not-run/notice classifications, certified snapshot verification and
  concurrent acceptance invalidation, and compile-only PoC/remediation/dossier/attack-chain
  attachment verification; replaced the three `tests/test_final_report.py` unit nodeids whose
  module fixture executed a 3-job `JobRunner` chain; 534/534 job-package lines [100.0%] and
  173/174 branches [99.43%] covered across all 7 modules);
  job_openvex_export (42/47; 8 unit files, 551 cases: pinned 3-unit `load.verify_inputs` ->
  `export.assemble` -> `acceptance.publish_handoff` DAG topology, protected OpenVEX dataset and
  registry parity, `OpenVexExportSettings` bounds/issuer/IRI validation, bounded private-file
  input/output custody and hardlink/symlink/size tamper rejection, offline schema pin closure,
  affected-only OpenVEX v0.2.0 statement/companion/result canonical projection, historical and
  latest acceptance reproof, stale upstream/release/gate invalidation, and semantic metric
  aggregation; 1,877/1,939 job-package lines [96.80%] and 623/678 branches [91.89%] covered
  across all 10 modules);
  job_poc_generation (43/47; 6 unit files, 189 cases: pinned 7-unit `load.verify_inputs` ->
  `plan.briefs` -> `write.poc_writer` -> `validate.policy` -> `compile.build_check` ->
  `record.candidates` -> `publish.publish_handoff` DAG topology, `PocGenerationSettings` bounds,
  verified upstream review/finding/package/language-build input bindings, brief expectation and
  source assembly, Clang AST reduction and policy/buildcheck compile-only enforcement, writer
  decline/failure/answer normalization, and relocated multi-job `JobRunner` chain suite to
  `tests/integration/job_poc_generation/test_poc_generation_job.py`; 2,261/2,360 job-package lines
  [95.81%] and 741/826 branches [89.71%] covered across all 15 modules);
  job_dossier_publication (44/47; 4 unit files, 66 cases: pinned 3-unit `load.verify_inputs` ->
  `dossiers.create` -> `acceptance.publish_handoff` DAG topology, `DossierPublicationSettings`
  bounds/image-pin validation, accepted review/PoC/remediation/attack-chain/decision-audit input
  and snapshot verification, protected LaTeX/PDF container policy and non-execution assurance
  labelling, and relocated `run_review_chain` test to
  `tests/integration/job_dossier_publication/test_dossier_review_chain.py`; 404/406 job-package
  lines [99.51%] and 167/172 branches [97.09%] covered across all 5 modules);
  job_remediation_planning (45/47; 3 unit files, 66 cases: pinned 3-unit `load.verify_inputs` ->
  `assess.propose` -> `acceptance.publish_handoff` DAG topology, confirmed-only candidate intake
  and `max_candidates` cap accounting, bounded `SourceReader`/retrieval/model execution and
  telemetry receipts, exact patch scope/custody/manual-validation gates, and publish-time plan
  verification; 511/516 job-package lines [99.03%] and 168/170 branches [98.82%] covered across
  all 7 modules);
  job_remediation_validation (46/47; 4 unit files, 247 cases: pinned 3-unit `load.verify_inputs`
  -> `assess.validate` -> `acceptance.publish_handoff` DAG topology, accepted planning handoff
  and candidate-binding verification, bounded manifest-exact scratch materialization/cleanup,
  nonexecuting native syntax-only compiler argv allowlist and baseline-first comparison,
  independent semantic reviewer outcomes, and publish-time drift/integrity checks; 486/490
  job-package lines [99.18%] and 180/184 branches [97.83%] covered across all 6 modules);
  job_final_report_publication (47/47; 3 unit files, 7 cases: pinned 2-input / 1-dataset contract
  and 4-unit `load.accepted_gate` -> `report.assemble` -> `report.render` ->
  `acceptance.publish_handoff` DAG topology, `FinalReportSettings` bounds/identity validation,
  schema-valid `build_report` assembly across complete/incomplete reviews, `decision_pending`
  projection with and without severity bounds, confirmed/supported attack-chain filtering,
  `poc_handoff` provenance, `withheld` accounting, deterministic CommonMark rendering with bounded/
  zero ID truncation and hostile-markup neutralization, `FileClaims` custody, and publish-time
  drift/provenance guards while preserving `tests/test_final_report.py` on the `review-chain`
  acceptance lane; 284/284 job-package lines [100.0%] and 80/80 branches [100.0%] covered across
  all 6 modules).
  All 47 registered jobs in `builtin_registry` now have certified code-level `tests/unit/<job_id>/`
  suites wired in `tests/job-test-map.json`; remaining T-113 work is migrating the non-job root
  `tests/test_*.py` files and tightening `scripts/run-tests.sh fast` to `tests/unit`.
  Bounded repair Waves 1a–5 are complete. Wave 1a (`9c41d5e45`) corrected acquisition/debug-symbol
  declarations and consumer parity (T-114 done).
  The typed-gap and bounded ELF repairs now pass the complete 757-case language-build selection
  shuffled twice; the host-dependent ELF oracle is preserved as an unexecuted integration case.
  Wave 1c (`4b875e0ea`) aligns image-repair proposal validation and its JSON schema on
  current-only `/3`, preserving bounded repairs, explicit refusal and normalized identities.
  Wave 2 (`eb8a70717`) splits `job_artifact_security_analysis` and `job_tree_sitter_ast` dataset
  declarations, adds `schema` to `FAILED` Tree-sitter scope dispositions, aligns all ten
  downstream Tree-sitter consumers on `tree-sitter-normalizer/1` shards, and wires
  `observe_output` in `load_accepted_artifact_security_analysis`, `job_change_context_analysis`
  and `job_review_prioritization`.
  Wave 3 (`7b1f8817e`) enforces `REQUIRED`/`REJECT` and `WHEN_ENABLED`/`REJECT` envelope
  admission across `job_build_iteration`, `job_change_context_analysis`, `job_test_coverage`
  and `job_profile_data`, adds graceful disabled-producer gap publication and verified manifest
  lineage, and records the read-only eight-job optional-handoff audit.
  Wave 4 (`1a4d3f67f`) wires `optional_prior_handoffs` admission, isolated `first_party_managed`
  verification, repair-context reproduction, downstream plan-consumer propagation, and observed
  `handoff` plus `build_environment` read receipts across `job_build_environment_analysis` and
  `job_target_analysis_plan`.
  Wave 5 (`4ea6146a7`) migrates `job_target_catalog` to `strict_gaps=True` with `producer-gap/1`
  records, resolving `gap_id` SQLite coverage rows, and typed `CatalogError` classes (`T-055`
  done), and establishes that unit-tier gap assertions follow each job's registered
  `strict_gaps` contract (`producer-gap/1` when strict, normalized `legacy` publication while
  explicitly listed on `LEGACY_FREE_TEXT_GAPS` pending `T-089`).
  These are production-repair gates, not completed T-113 recertifications: original stashes
  remain retained for fresh per-job classification, coverage and mutation gates.
  Integration follow-up:
  job_third_party_data_sync has eight files / 24 cases (19 passed, five named prerequisite
  skips): real loopback TLS, NVD range resume and incremental pagination, reference parsers,
  immutable filesystem publication and declared work artifacts. The two existing boundary
  files moved into its folder; no graph cases, acceptance moves or deletions were needed.
  Pinned-tool proof remains incomplete: Grype's local tag differs from the host pin;
  cve-bin-tool lacks an exact configured pin and its observed image is unsigned. The successful
  Grype import also needs a tiny fresh v6 fixture with a provenance sidecar. Synthetic unit
  doubles are not tool recordings; no verified tool-output fixture provenance is claimed.
  A real three-unit KEV executor branch checks HTTP/parser failure receipts, dependent skips
  and unchanged publication; full-job lifecycle and accepted-handoff behavior remain outside
  this bounded folder.
  The wrapper currently requires file selectors, so the integration folder is selected with
  `tests/integration/job_third_party_data_sync/test_*.py`, not a directory argument.
  job_project_build now has four bounded integration test files / 19 cases, separate from
  seven retained graph/target acceptance suites. The three old modules imported by unit tests
  keep only shared helpers at their existing paths; no unit test or unit fixture was edited.
  One redundant graph-shape case was deleted in favor of the published unit graph test.
  At base `bc511ce9cede09ab793a29ff62f12dec8220580f`, the exact four-file selection, guarded
  with `--expect-tests 19`, four workers and shuffle seed `111213`, reported **0 passed,
  19 skipped** in 3.18 s (wrapper total 7.88 s; slowest prerequisite skip 0.765 s; no case
  above 300 s). This is authored coverage, not verified real-tool integration.
  Distinct skip prerequisites: native/C++ pin mismatch (10 cases), shared Rust/WebAssembly
  pin mismatch (2), and Android, .NET, Go, Java, Node, PHP and Python mismatches (1 each):
  nine distinct image identities, ten profiles. Additional prerequisites masked by those
  skips are the capture scanner's `tool-gitleaks` pin mismatch and missing expected-image
  signature (the same three capture cases, not six extra skips), plus missing verified
  compiler-diagnostic provenance (one already-skipped case). Build-image signature envelopes
  themselves verified; no pin, image or signing setting changed.
  No tool-output fixture has verified provenance; synthetic binary/APK/layout inputs remain
  synthetic. Real native enforcement/accepted-handoff parity, shared topology recovery,
  full-family builds and provisioned Unity acceptance remain unrun, and the retained
  acceptance suites' historical assumptions are not revalidated by moving them.
  No model call is required by the current reachable job handlers; the old repair-model
  helper is uncalled. Inventory and scope are in `docs/operations/project-build.md`.
  Integration command:
  `scripts/run-tests.sh --allow-heavy --timeout-seconds 1800 --expect-tests 19 --parallel --test-workers 4 --shuffle-seed 111213 -- tests/integration/job_project_build/test_executor.py tests/integration/job_project_build/test_native_artifacts.py tests/integration/job_project_build/test_capture_boundary.py tests/integration/job_project_build/test_fixture_provenance.py`.
  Report: `test/tmp/reports/tests-custom-20261112-160740-911797-89546.json`
  (matching log, JUnit and timing database retained under `test/tmp/`).
  Required bookkeeping:
  `scripts/run-tests.sh --expect-tests 118 --parallel --test-workers 4 --shuffle-seed 111214 -- tests/test_todo_registry.py tests/test_job_test_selection.py tests/test_pytest_default_collection.py`
  passed all 118 cases in 7.49 s (wrapper total 12.54 s), with no slow tests or skips;
  report `test/tmp/reports/tests-custom-20261112-160859-476787-93832.json`.
  `.venv/bin/ruff check tests/integration/job_project_build tests/integration/test_node_project_builds.py tests/acceptance/job_project_build tests/acceptance/test_unity_workflow.py`
  and `git diff --check` passed. No job unit suite, acceptance, live or Dagster execution
  was run. The only completed gap closure here is tier separation; real-tool validation
  remains blocked by the named prerequisites.
  Follow-up (2026-11-12, superseding those integration prerequisites, not the historical run):
  the tests now use the shared `inspect_image` lookup for each configured tag, verify the
  installed image's existing signature, and freeze its immutable ID for execution. All nine
  installed build images and installed Gitleaks image were already signed. The historical
  Gitleaks signing gap referred to its obsolete configured identity; no keys, signatures or
  production host bindings needed alteration. The existing production pin gate is unchanged.
  All 19 real cases passed with zero skips in 12.39 s (wrapper total 17.54 s, slowest 3.939 s),
  using the same four selectors, `--expect-tests 19`, four workers and shuffle seed `111215`.
  Report: `test/tmp/reports/tests-custom-20261112-185541-501547-7567.json`.
  The compiler diagnostic now has one genuine raw-stderr recording and adjacent provenance
  sidecar under `tests/integration/job_project_build/fixtures/`, produced by the signed
  Clang 18.1.3 image. Replay checks measured image/version, catalog version, input/output
  hashes and parity with the unchanged unit example. Regeneration is explicit through
  `python -m tests.integration.job_project_build.fixture_recording --write`, never automatic
  in tests. No unit-owned test or fixture was edited.
  Final verification with JUnit image/signature properties: the same 19-case command
  (`--shuffle-seed 111215`) passed all cases in 11.81 s (wrapper total 16.53 s, slowest
  3.207 s, no skips); report
  `test/tmp/reports/tests-custom-20261112-185827-369531-18858.json`.
  The three required bookkeeping files, selected exactly as above with `--expect-tests 118`,
  four workers and shuffle seed `111216`, passed all 118 in 6.61 s (wrapper total 11.67 s,
  no skips or slow tests); report
  `test/tmp/reports/tests-custom-20261112-185845-488139-22434.json`.
  Ruff on `tests/integration/job_project_build` and `git diff --check` passed.
  Full-job enforcement, accepted-handoff/resume parity and family/Unity acceptance remain
  outside the authorized integration-only repair. Deliberately synthetic negative binary,
  APK and layout unit inputs remain synthetic; they are not claimed as historical recordings.
- **Done when:** `tests/` has no `test_*.py` outside `tests/unit`, `tests/integration`,
  `tests/acceptance` and `tests/shared`; `scripts/run-tests.sh fast` collects only `tests/unit`
  and finishes in under ten minutes with zero tests over 10 s; every job in the registry has a
  `tests/unit/<job_id>/` folder named in the job-test map.
- **Refs:** `tests/unit/conftest.py`, `tests/unit/test_tier_guard.py`, `tests/time_budgets.py`,
  `docs/architecture/testing.md` ("The tests/unit/ tier", "The test-tier walk"),
  `docs/processes/test-tier-walk-prompt.md`, `docs/processes/integration-tier-walk-prompt.md`,
  `tests/job-test-map.json`.

### T-114 — Declare the debug-symbol decision dataset with the schema the job writes

- **State:** done (2026-11-13, 9c41d5e45f8bbcc5bb473db52b4cf72c0507fa16)
- **Area:** binary
- **Why:** `job_debug_symbol_indexing/datasets.py` declares the `target_decision` dataset with schema
  `appsec-review/debug-symbol-decision/1`, while `debug_symbols/contract.py` sets
  `DECISION_SCHEMA = "appsec-review/debug-symbol-decision/2"`, which `_decision` writes into
  `decision.json` and `_read_decision` / `load_accepted_debug_symbols` require. The declaration
  was not bumped when the decision gained its frozen execution plan, so the published document
  never carries its declared schema id (found by the T-113 contract test on 2026-11-13).
- **Scope:** declare `target_decision` with `DECISION_SCHEMA` (or derive the declaration from the
  contract constant), and make `tests/unit/job_debug_symbol_indexing/test_contract.py` assert the
  declared schema for the decision like the other documents instead of the written constant.
- **Done when:** the contract test pins `declared["target_decision"].schema == DECISION_SCHEMA` and
  the `TODO(T-114)` comment in it is gone.
- **Refs:** `src/appsec_review/jobs/job_debug_symbol_indexing/datasets.py`,
  `src/appsec_review/debug_symbols/contract.py`,
  `tests/unit/job_debug_symbol_indexing/test_contract.py`.

### T-001 — Finish OWASP acceptance beyond bounded static assessment

- Implemented: complete pinned ASVS/MASVS inventories and MASTG/Top 10 context catalogs,
  independently reviewed inventory/content/license pins; explicit qualification versus assessment;
  configured worker and fresh blinded reviewer calls; four site-bound Python static procedures;
  accepted original-evidence custody and scoped outcomes with named unresolved coverage.
- Implemented in direct and Dagster graphs: accepted classification/prioritization/code graph → security tagging/tag
  cloud → default-enabled OWASP → review data indexing/`control_evidence` → lead/hunt packages →
  red/blue/independent verifier requests. Tags route work; they do not prove controls.
- Verified offline: full-catalog publications, adverse/benign/dissent outcomes, configured caps,
  qualification isolation, projection/lead/package delivery, actual scripted review-role requests,
  original-source retrieval and indirect-proof guards. This is not live-provider efficacy.
- [x] Integrate the same enabled tagging/OWASP chain into direct CLI `start`/`resume`/`plan-resume`,
  including `--force-from` routing and rejection of disabled jobs. OWASP is enabled by default
  across all shipped profiles, with an explicit job-level opt-out.
  This closes the missing chain, not CI/post-build or standalone metadata-sync topology differences.
- [ ] Run authorized live-model efficacy/budget acceptance. Scripted `Infer` doubles establish
  contract behavior, not real-provider analytical quality.
- [ ] Review and implement additional language/control procedures with subject-bound acceptance.
  Complete catalog inventory is not full assessment coverage or compliance certification.
- [ ] Implement separately authorized environment-bound runtime/manual adapters;
  `MASVS-NETWORK-1` stays unsupported even when `dynamic_authorized = true`.
- [ ] Obtain independent exploit confirmation where warranted. Even elevated/ship-blocking OWASP
  hypotheses are provisional; no customer safety certification follows from this stage.

See [the current design](architecture/owasp-control-workbench.md) and
[operating limits](operations/owasp-control-assessment.md).

### T-002 — Hook up Lua game-security rule scanning

- [ ] Integrate `rules/lua-game-security/game-security.yml` into
  `job_evidence_collection`'s existing `source_sast` step using the Semgrep/OpenGrep
  images. The 20-rule pack currently supports standalone scans only.
- [ ] Add typed central configuration, Lua source applicability and accepted dispatch
  selection; verify and hash-pin the rule bundle before mounting it read-only.
  Include source, rule, configuration and tool identities in checkpoint reuse.
- [ ] Normalize and index matches as review leads with resolving source locations,
  not confirmed vulnerabilities. Preserve parser failures, unsupported dialects
  (including Luau extensions), skipped files and timeouts as explicit coverage gaps.
- [ ] Add dispatch, configuration, provenance, normalization and failure/resume tests,
  plus an end-to-end Lua fixture run through the job using both pinned scanners.
  Retain exact-match rule fixtures and verify non-Lua scans remain unchanged.
- [ ] Update the pack README and pipeline operations documentation once the hookup
  is implemented; do not describe standalone fixture coverage as pipeline acceptance.

### T-003 — Complete the Linux execution vertical before expanding platforms

Use `targets/appsec-multi-vuln` as the acceptance target until the generic execution path is
solid, repeatable, and queryable. Do not make the later Windows or large-repository work a
prerequisite for this stage.

The Linux vertical is complete only when:

- accepted static dispatches are consumed as executable `tool + build-unit` shards, while global
  scanners run once and static work remains independent of build probes;
- every successful or reused probe can dispatch a generic real build using the accepted recipe and
  exact derived image, without a repository-specific Dagster graph;
- native, Rust, Go, Java, Node/TypeScript, .NET, Python, PHP, and WASM build units publish explicit
  success, gap, or not-applicable receipts without discarding successful siblings;
- real builds retain bounded protected command provenance for compilers, assemblers, linker
  drivers, linkers, archivers, code generators, transpilers, bundlers, package builders, and
  post-link tools, plus sanitized searchable records and exact input/output identities;
- generated sources, objects, libraries, executables, bytecode, packages, debug data, link maps,
  and statically observed loader dependencies are cataloged without executing target binaries;
- the C++ AST, LLVM IR, Infer, binary, and post-build branches consume the generic native-build
  handoff instead of maintaining a separate project build path or fixed case list;
- compiled-language CodeQL traces the exact accepted clean build, interpreted-language CodeQL uses
  the accepted source snapshot, and both publish bounded database/query/SARIF identities and gaps;
- component dependencies determine build-unit ordering, while unrelated build units and analysis
  branches remain concurrent;
- unchanged recipe, dependency, image, source, tool, and query identities reuse only the valid
  checkpoints they actually cover; and
- unit tests, failure/resume tests, MCP integration tests, and a live Dagster acceptance run prove
  dispatch, execution, provenance capture, indexing, gaps, and selective reuse end to end.

Current status: the generic Linux native/CMake, Rust/Cargo, JVM Java/Kotlin (Maven, Gradle, and direct compiler), Go, manifest-declared Node/JavaScript/TypeScript, manifest-declared PHP/Composer, Linux-capable .NET SDK, and WebAssembly output-family adapters now cover
accepted dispatch validation, real build execution, protected compiler/link provenance, artifact catalogs, dependency ordering,
failure isolation, checkpoint reuse, default-image-first probing, three bounded inference-guided
dependency-image repairs, successful Dockerfile/image reuse, and dynamic C++/post-build
consumption. The Go adapter supports accepted modules/workspaces, vendor mode, package targets,
build tags, and cgo; uses the same syscall-authoritative capture boundary as native, Rust, and
.NET with its own Go-specific reconciliation (`go.capture_invocations`, successful process-exec
events only); and catalogs modules, packages, generated sources, binaries, build IDs, and sanitized
retrieval records. One parameterized contract now checks successful/failed/redacted exec,
envp/connect facts, wrapper reconciliation, malformed input, and cap/loss behavior across the three
`CapturedBuildDescriptor` families (native, Rust, .NET); adding another compiled language must
extend that descriptor contract rather than copy capture orchestration. The .NET adapter
allows declared dependency restore, catalogs MSBuild/Roslyn and
managed/native outputs, and reports Windows-only/.NET Framework units as explicit platform gaps.
The Rust adapter accepts Cargo workspaces/packages and bounded target/profile/features/lock
choices; retains rustc, linker, archiver, build-script, and proc-macro provenance; catalogs Cargo
metadata and resolve edges plus generated sources, rlib/rmeta, native libraries, binaries, and debug
metadata; and publishes sanitized build evidence without executing tests or produced programs.
Its current Docker fixture gate verifies dependency egress, standardized syscall/envp/connect
records, exact-name redaction, gitleaks findings, complete output files, Cargo dependency and
intermediate artifacts, loader facts, default plus security-extended CodeQL profiles, and truthful
zero-result SARIF. Recipe inference is a separate opt-in model gate and never contributes capture
authority. Rust compiler-native AST and IR producers remain unimplemented; tree-sitter and CodeQL
must not be described as substitutes for those missing branches.
The native adapter now uses the same syscall/envp/connect/gitleaks boundary as Rust and .NET.
Successful exec events alone establish tool provenance; compile databases and CMake link records are
exact-match enrichment only. Docker-backed fixture acceptance covers complete streams,
compiler/linker/archiver provenance, compile database, objects, static library, executable, split
debug data, link map, loader facts, Clang AST, LLVM IR, secret removal, and raw-trace cleanup. This
lower-level acceptance has not been promoted to a Dagster run while language work remains batched.
The Node adapter accepts npm, pnpm, and Yarn identities; allows dependency egress while denying application/test
execution; treats lifecycle scripts as sandboxed target code; and catalogs generated code, bundles,
maps, packages, and native addons with protected command/stream evidence and sanitized retrieval.
The PHP adapter accepts `composer.json` with an optional lockfile, prepares dependencies in the pinned derived image with
plugins/scripts disabled, applies explicit sandbox policy to real Composer build work, catalogs
package and dependency metadata, generated autoload/code, archives, and native extensions, and
keeps exact argv and streams out of retrieval-visible evidence.
The WebAssembly adapter consumes accepted Rust, native/Emscripten/WASI, Node/AssemblyScript, WAT,
and explicitly configured producer recipes without duplicating source discovery; catalogs modules,
components, bindings, interface/debug metadata, side modules, packages, and dependency evidence;
and never instantiates produced modules. Focused host tests cover protected stream truncation,
sanitized MCP retrieval, checkpoint reuse, tamper rejection, and sibling failure isolation. The
prior standalone WebAssembly deployment receipt predates integration into `job_language_build`
and is not acceptance evidence for the current tree. A fresh integrated Dagster run
(`d51d396c-4f0f-4386-a503-859b399f1449`, application run `2026-10-08-0081`) completed all 248
orchestration steps and accepted the shared language-build handoff with one native and seven JVM
successes, nine explicit .NET recipe gaps, and truthful non-selection for Go, Node, Python, PHP,
Rust, and WebAssembly. The composed retrieval manifest and an MCP query resolved sanitized JVM
class evidence while retaining the unrelated catalog build shard. Producer-positive fixture and
live-record coverage is tracked per language; a new integrated Dagster run remains required before
the Linux vertical can be closed.
The pinned cross-language CodeQL job and exact `query_codeql` MCP surface are implemented and have
fresh live acceptance on `appsec-multi-vuln`: producer Dagster run
`e596f2f0-3b47-4263-973e-e0bc0362fe5a`, application run `2026-10-09-0007`, and CodeQL attempt
`attempt_0006` completed all seven selected steps. Exact-tree verification run
`0958c6ff-907d-43fc-b82a-004243f3a573` then reused that accepted attempt and also completed all
seven selected steps. Thirty of 37 profile scopes completed real
database and query execution and published 30 normalized observations across Actions, C/C++,
Java/Kotlin, JavaScript/TypeScript, and Python. The seven Go scopes preserve explicit database and
query gaps because their exact accepted recipes download modules without compiling source; C# is
blocked by the accepted build environment, and Rust by missing accepted Cargo locks. PHP and raw
WebAssembly are explicitly not applicable. Static dispatch execution, pinned loader-dependency
parsing, broader MCP integration, and producer-positive live coverage for the remaining
language-build families are still required. Retained Dagster records describe only the revisions
and selected target recipes they captured.

Probe policy must be centrally configurable per build unit as `configure`, `selected-target`, or
`full-build`. This keeps the default test target rigorous without forcing future large repositories
through an unnecessary full probe before every instrumented or traced build.

### T-004 — Implement conditional build-capture controls

The agreed semantics and the 18-row `appsec-multi-vuln` fixture mapping are documented in
[`architecture/build-environments-and-execution-capture.md`](architecture/build-environments-and-execution-capture.md),
using nested corpus commit `7c10536389c3cfb20a27d7a6a78943267ea43b3f`. Current status:

- implemented: independent typed central controls for build execution capture and
  compiler-artifact collection with `required`, `auto`, and `disabled` values;
- implemented: canonical immutable per-run resolution and binding into handoff, job-configuration,
  and resume identities;
- implemented: one deterministic descriptor-backed applicability evaluator and canonical
  `SUCCEEDED`, `SKIPPED_NA`, `SKIPPED_POLICY`, and `GAP` processing dispositions, without another
  syscall parser or reconciliation loop;
- implemented: CodeQL's typed capability model accepts `build`, `source`, `auto`, and `disabled`,
  with one-way load-time normalization of legacy `manual`/`none` values; executor receipts retain
  `manual`/`none` after deterministic capability selection;
- implemented: parameterized schema/path/applicability coverage for every matrix row and focused
  transitions for syntax-only versus material lifecycles, mixed native facts, missing inventory,
  unsupported capability, failed processing, and incomplete evidence; and
- remaining: specialized live Kotlin, Android SDK, Composer lifecycle, phpize, mixed-language
  CodeQL, and WebAssembly toolchain acceptance. Their absence is a validation gap, not a changed
  applicability decision.

Conditional policy dispatch and dispositions are implemented. Do not describe specialized live
toolchain acceptance as complete until the remaining gates above run. Executor-level CodeQL
receipts continue to use `manual`/`none` after the canonical decision selects build/source.

### T-005 — Scale native acceptance from fixtures to a game-sized build

Advance native testing through explicit gates rather than moving directly from the synthetic
multi-language target to a full game project:

1. `appsec-multi-vuln` remains the functional acceptance target for dispatch, failure isolation,
   provenance, indexing, MCP retrieval, and selective resume across supported languages.
2. EASTL is the next native target. Use it to validate template- and header-heavy C++, custom
   allocators and containers, cross-translation-unit relationships, compile-database fidelity,
   static-library outputs, AST/IR scale, compiler-specific flags, and deduplication of findings
   emitted through many template instantiations.
3. The Unreal Engine Lyra sample project is the later game-scale target, after the required Windows
   and Unreal build capabilities are available. Use it to validate project/plugin/module/target
   discovery, UBT/UAT orchestration, generated headers and sources, C# build tooling, shader and
   asset-build provenance, native compiler/linker capture, selective configurations, traced
   CodeQL, large-index retrieval, and bounded resumption.

Externally obtained target and engine source remains under ignored `targets/` storage and is never
committed or copied wholesale into documentation, fixtures, prompts, or indexes. Retain only the
bounded derived evidence permitted by the index contract plus the source revision, acquisition
provenance, applicable capability state, and accepted run-owned artifact identities needed to
reproduce and verify a test.

### T-006 — Add Windows and large native-build coverage after the Linux acceptance gate

Once the Linux vertical above passes against `appsec-multi-vuln`, add a first-class disposable
Windows executor rather than extending Linux recipes with platform-specific exceptions.

The follow-on work should:

- bootstrap an ephemeral Windows image or VM from centrally configured, hash-identified tooling;
- make the Clang/C++ test collector host-portable by isolating the Unix-only `resource` dependency,
  preserving the existing Linux file-size-limit assertions, and adding a Windows regression test
  that proves `tests/test_cpp_index_jobs.py` and the related Clang suites collect and run rather
  than failing during import;
- support MSVC, clang-cl, MSBuild, CMake/Ninja, and UBT/UAT-style modular build orchestration;
- capture `cl`, `clang-cl`, `link`, `lib`, `rc`, `cvtres`, `midl`, shader compilers, code generators,
  signing tools, and other build-time compiler/transpiler actions through the same protected
  provenance contract used on Linux;
- wrap the exact accepted Windows build for compiled-language CodeQL database creation when the
  required pinned assets and runtime capability are available;
- inventory installed compiler, SDK, build-system, extractor, and query-pack versions and hashes
  without copying redistributable tool payloads into this repository or run indexes;
- shard large repositories by component, module, plugin, target, platform, configuration, and
  dependency topology instead of producing project-named horizontal Dagster graphs;
- allow selective target/configuration matrices and centrally bounded concurrency, storage, and
  time budgets; and
- validate the executor with synthetic fixtures first, then representative larger native projects,
  while preserving gaps for unsupported platform or toolchain combinations.

### T-007 — Add Android, iOS, and Unity application coverage

After the Linux execution vertical is accepted, extend the same discovery, recipe, provenance,
artifact, indexing, and gap contracts to mobile applications and Unity projects. Keep source-only
analysis useful before the corresponding platform build executor is available.

Android work should:

- discover Gradle/Android Gradle Plugin projects, modules, variants, manifests, resources, Java,
  Kotlin, JNI/NDK, native libraries, dependency catalogs, signing configuration references, and
  generated sources without retaining signing secrets;
- run selected source scanners, including the existing pinned `tool-mobsfscan` lane, before a build
  is available;
- build accepted variants in a pinned Linux Android SDK/NDK/JDK image, capture Gradle, Java/Kotlin,
  native compiler/linker, resource, DEX, packaging, and signing-tool provenance, and retain APK/AAB,
  mapping, symbol, manifest, SBOM, and native-library artifacts;
- add bounded APK/AAB MobSF artifact analysis when a reviewed full MobSF runtime is available; and
- correlate mobile, JVM, native, dependency, manifest, exported-component, permission, and binary
  observations through shared component and source identities.

iOS work should:

- discover Xcode projects/workspaces, schemes, targets, Swift packages, CocoaPods, Objective-C,
  Swift, C/C++, entitlements, privacy manifests, resources, frameworks, and extensions;
- keep source scanning and configuration assessment available on non-macOS workers;
- use an ephemeral, centrally configured macOS executor for accepted `xcodebuild`, Clang, Swift,
  linker, asset compiler, interface builder, package, archive, and codesign-metadata capture;
- retain bounded IPA/app/framework, symbol, dependency, entitlement, privacy, and signing-metadata
  evidence without retaining signing credentials or executing the application; and
- publish an explicit platform gap when the required macOS/Xcode capability is unavailable.

Unity work should:

- recognize projects from `Assets`, `Packages`, `ProjectSettings`, assembly definitions, package
  manifests, scripting backend, platform targets, plugins, native libraries, and recorded editor
  version;
- statically analyze C#, shaders, scripts, configuration, packages, managed assemblies, native
  plugins, and IL2CPP-generated C++ when those artifacts already exist;
- capture Unity batch-build, compiler, linker, shader compiler, asset pipeline, managed assembly,
  IL2CPP, packaging, and platform-tool invocations through the generic protected provenance model;
- shard evidence by project, assembly, package, scene, plugin, platform, configuration, and build
  target without exposing project assets to inference unnecessarily; and
- require a centrally configured licensed Unity runtime for builds. If that capability is absent,
  publish a named build-coverage gap while continuing source, package, configuration, and available
  artifact analysis.

Acceptance requires synthetic Android, iOS, and Unity fixtures; failure/resume and unavailable-
platform tests; bounded MobSF/MobSFScan integration tests; and live Dagster runs on workers that
actually provide each enabled platform capability.

### T-008 — Close the SEI CERT rule-pack execution and coverage gaps

The pack (`rules/sei-cert/`) validates and evaluates cleanly under Semgrep 1.178.0 and OpenGrep
1.30.2 on fixtures and on `appsec-multi-vuln`, but these remain open:

- build and smoke-test the new `tool-opengrep` image and run one live evidence-collection
  acceptance with both engines; the image definition was validated statically only;
- verify the Sigstore signature that OpenGrep publishes for its release binary;
- verify live resolution of the canonical CERT URLs, which were derived from the official
  repository's content paths;
- run the Dagster definition tests with the new `opengrep_*` evidence tasks;
- re-read the drafted summaries and analysis classes of unimplemented entries against their
  official pages before promoting them, starting with entries flagged `pattern_candidate`;
- add Kotlin and Android-manifest analysis only after an applicable official rule and a capable
  engine exist; both are currently explicit gaps.

### T-009 — Add `grype_db_sync` to `job_third_party_data_sync`

- **State:** done (2026-11-12, docs/operations/third-party-data-sync.md)
- **Area:** data
- **Blocks:** T-105
- **Why:** the manual publisher did not perform pinned Grype validation or provide a bounded,
  provenance-checked nightly database refresh. Archived bytes lacked usable database provenance.
- **Scope:** independent `grype_db_sync` fetch/import/publish branch, typed limits, verified HTTPS
  acquisition, bounded zstd/tar extraction, supported offline Grype import/status, immutable
  `grype-snapshot/2` publication and existing bounded scanner consumers. Replace the manual
  publisher without enabling scanning or redesigning matching.
- **Done when:** focused offline units establish branch/config/registry parity, resource and
  freshness rejection, pinned-tool validation, file hashes, last-known-good preservation,
  publication provenance and consumer gaps. Actual upstream/Docker/native validation and
  activation remain explicitly unrun; nightly restart is T-106.
- **Refs:** [operations](operations/third-party-data-sync.md#grype-database-cache);
  `src/appsec_review/jobs/job_third_party_data_sync/steps/grype_db_sync/`;
  `tests/test_grype_db_sync.py`; T-105; T-106.

User decision 2026-11-12: the nightly sync may reach the network for database bytes; scanners stay
`network = "none"`. The implementation adds the runtime `zstandard` dependency; deployment requires
a separately authorized Dagster image rebuild, not just source reload. No images, host pins,
deployment, nightly run, acceptance or live review are changed by the implementation task.

<a id="optimize-produced-artifact-grype-without-reducing-coverage"></a>

### T-010 — Optimize produced-artifact Grype without reducing coverage

Future artifact Grype work must deduplicate accepted artifacts by content hash and cache only by
artifact hash plus exact Grype image, vulnerability-database digest, and policy identity. It should
reuse hash-verified accepted SBOMs, filter unsupported formats before launch, and use bounded
concurrency with partitioned resumability. Telemetry must report artifact/byte throughput, avoided
launches, and saved work. Acceptance tests must prove that deduplication, filtering, cache reuse,
resume, and sibling failure cannot suppress expected coverage or convert any gap into a clean result.

<a id="summarize-installed-dependencies-for-the-remaining-ecosystems"></a>

### T-011 — Summarize installed dependencies for the remaining ecosystems

Only npm installed trees are summarized from the package manager's own installer record (see
[installed npm dependencies](operations/language-build.md)). In other ecosystems, a recipe-run
install that writes dependency files into the workspace still produces per-file target rows.
Extend the same contract one ecosystem at a time. Scope must come only from the installer record,
verified against the installed package. The new rows go to the supply_chain lane as
`runtime_dependency` or `build_dependency`, with named gaps for unavailable records and unverified
packages. Order, from
[the design's deferred ecosystems](reviews/dependency-output-filtering-design.md#d1-scope-of-the-first-implementation):

1. Go: done 2026-11-11 (`71063c16`, unit tests only; no real Go build exercised):
   `vendor/modules.txt` written by a recipe's `go mod vendor`.
2. PHP Composer (next): `vendor/composer/installed.json`; also move `composer_metadata` production packages
   from `unknown` to `runtime_dependency`.
3. .NET: `obj/project.assets.json` for package assemblies copied into `bin/`.
4. Rust: the receipt's `cargo_metadata` package sources for registry crates' `target/*/deps`
   libraries; measure the volume first.
5. pnpm and Yarn (classic and berry): their own install state, for example `node_modules/.pnpm`.
6. Python: `*.dist-info/RECORD` for an in-workspace virtual environment.
7. JVM: dependency jars copied into `target/` or `build/`. These need their own delivery decision,
   because in a WAR they really are shipped.

Until then, an operator can name such a tree in a `[[build_outputs.exclusions]]` rule (see
[native build-output discovery](architecture/native-build-output-discovery.md#configuration)). The
walk then counts its files under `configured_exclusions` instead of listing them, so the tree gets
no per-file review and no supply-chain rows.

Update 2026-11-12 (dependency plan): the installed and resolved dependency summaries become finders behind the
registry of T-099, in the order above. Package-manager tools that need network egress to resolve are
pre-authorized by the user (2026-11-12).

<a id="follow-ups-from-the-scanner-launch-reduction"></a>

### T-012 — Follow-ups from the scanner launch reduction

The [scanner launch reduction](reviews/scanner-launch-reduction-design.md#6-resolved-decisions-and-open-questions)
scans each npm installer record once with Syft, Grype and osv-scanner in place of per-package Syft
and Grype launches. Its open questions:

1. Every artifact-security scan logs `CHECKPOINT_MISSED reason=missing_release_identity` when the
   review policy has no release identity for its components, so a retry repeats completed scans.
   On a retry, that costs more than the launches the reduction removed.
2. Root, workspace and unverified-package `package.json` rows still get one Syft and one Grype
   launch each, which finds nothing for the same cataloger reason. They are few per unit.
3. Decide whether target-intake `package-lock.json` inputs should also get
   `SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true`. Today only installer-record launches set it.
4. Feeding Grype the Syft SBOM (`sbom:`) instead of a `file:` source would match npm dev entries
   too and save Grype's own cataloging (see
   [Optimize produced-artifact Grype](#optimize-produced-artifact-grype-without-reducing-coverage)).
5. Installer records for the other ecosystems, Go next: see
   [Summarize installed dependencies for the remaining ecosystems](#summarize-installed-dependencies-for-the-remaining-ecosystems).
6. Run scanner launches in parallel.

### T-013 — Match OSV advisories against the snapshot's own index

Match OSV advisories against the snapshot's own index/osv.sqlite so memory scales with a project's
dependencies, not the ecosystem database size. osv-scanner 1.9.2's `--experimental-offline` mode
loads each needed ecosystem's whole `all.zip` into memory: npm.zip is 208 MB compressed, 368 MB of
JSON, 230k advisories, and a single npm project alone was measured peaking at 2.2 GB or more. The
live run 2026-10-16-0004 was OOM-killed at the uniform 1g scanner limit. Evidence collection now
runs one invocation per project and raises only osv-scanner's limit (`osv_memory`, default `3g`),
which bounds the blast radius but still pays the full ecosystem cost per launch. Extracting package
versions with osv-scanner (or the catalog) and looking them up in the indexed snapshot would make
the cost proportional to the dependencies actually present.

Progress 2026-11-11: a version matcher against the snapshot index (`src/appsec_review/osv_matching.py`,
default off) exists on branch `wave2-osv` (`5bf3475a`) and is not merged: it bumps the sync-step
output schema `osv-index/1` to `/2`, so its effect on reuse of an accepted third-party sync output
must be checked first. Still open after that merge: wiring the matcher into evidence collection in
place of the per-project osv-scanner launch, and measuring memory against the 2.2 GB baseline.

Update 2026-11-12 (dependency plan): after the merge, the matcher consumes the merged inventory as one matcher of
the stage T-105, and gains non-SemVer orderings and `GIT` ranges.

### T-014 — Measure and extend seeded CodeQL neighborhoods

Design: `docs/architecture/seeded-codeql-neighborhoods.md`. Remaining after the first
implementation:

- measure seeded versus whole-program export time on a 20k-100k LOC project, and tune the default
  `seed_depth` and `seed_limit` from the numbers;
- measure one batched `codeql database run-queries` over all queries against serial runs;
- make `scripts/compile-codeql-queries.sh` a routine step of the host image procedure after a
  CodeQL image rebuild (it fills the shared compile cache review runs mount, keyed by the declared
  CodeQL release, so no run compiles cold; see `docs/operations/codeql-analysis.md`; the analyze
  query suites ship precompiled `.qlx` and must not be warmed), and make the live
  CodeQL tests opt-in;
- measure the seeded packs for Java/Kotlin, JavaScript/TypeScript, Python, Ruby, Go, C# and Rust
  (they use the same two external predicates, `exportScope` and `exportSeed`);
- profile the slow `job_evidence_collection` tests.

### T-015 — Validate and measure dataflow-bounded package slices

Design: `docs/architecture/dataflow-bounded-slices.md`. Remaining work:

- run the dataflow-bound assertion in `tests/integration/test_code_graph_end_to_end.py`, which has
  not been run yet;
- measure how much package and view context shrinks on a live review compared with the call-depth
  bound, and whether findings are lost (LLMxCPG reports 68–91% less context).

Done: a real compiler, SVF and tree-sitter fixture now drives every strategy end to end
(`tests/review/test_slicing_end_to_end.py`), and the `AcceptedSliceSources` facade has its own tests.
Function spans are resolved from tree-sitter rows, then graph symbol headers, then per-language text
rules, with a named gap when none applies. The view and the manifest are validated at run time
against `docs/schemas/review-package-view.schema.json` and
`docs/schemas/review-package-manifest.schema.json`.

### T-016 — Measure and extend seeded Clang neighborhoods

Design: `docs/architecture/seeded-neighborhoods.md`. The Clang AST/LLVM IR, Clang-Tidy/Static
Analyzer and (enabled-only) CPG producers run from the findings outward and publish through the
`graph` index. Remaining after the first implementation:

- measure seeded versus whole-program wall time on a 20k-100k LOC project, then tune `seeded_bounds`
  and `seed_depth`. The opt-in live tests (`tests/live/test_seeded_clang_live.py`) now run the real
  containers on the 12-unit fixture and on a small defective file (numbers in
  `docs/architecture/seeded-neighborhoods.md` section 12), but not at scale;
- cross-TU callers in translation units that were not replayed appear only as the standing
  `frontier` gap; extend the unit selection if the measurements show it matters;
- `--exclude-regex` is unverified against a live c2cpg at scale;
- `joern-cpg` rows still reach the graph index only as `producer_neighborhood` `cpg` rows, and the
  seeded CPG shard carries the generic `JOERN_GAP` wording (`jobs/job_cpg_analysis/job.py`; asserted
  in `tests/test_joern_tool.py`, which must keep "no CPG coverage is claimed");
- the `JOERN_CPG` call-site input to the graph cross-check is not wired: add it to
  `SECONDARY_KINDS` / `CrossCheckInputs` in `graph/crosscheck.py` (and `assign_secondary`) before
  claiming a third opinion on call sites;
- workflow consumers that should read seeded Clang facts but do not yet. Analyzer-only `sink_site`
  facts (inexact, `analyzer_only`) already flow into hunt-package `unit_context` through the graph
  families; everything else below is unread:
  - `job_review_prioritization` ranking: diagnostic density and guard/dominance facts per file
    (`jobs/job_review_prioritization/semantic.py`, `rules.py`, `scoring.py`, plus a new basis term in
    the basis taxonomy);
  - hunt-unit construction: clangd callers/callees to widen a unit (`review/packages.py` unit
    building, `GraphContext.unit_context`);
  - review scoring: analyzer severity and trace length as a signal (`review/scoring/factors.py`,
    `risk_model.py`);
  - package flow context: `ir_entity` flow rows are not in `_GRAPH_KINDS` or `GRAPH_ROLES`
    (`review/packages.py`), so `GraphContext.lead_context` cannot cite them; this needs the package
    schema extended;
- already wired, with no change: review source-SAST selection reads the `job_clang_static_analysis`
  observation shard (now the seeded subset, with its gaps), and package assembly reads the `graph`
  families per scope.

### T-017 — Close the remaining CodeQL platform and accepted-build gaps

Cross-language CodeQL uses operator-declared releases for supplied offline extractors and query packs, exact protected
compiled-build replay, source/no-build analysis, bounded SARIF normalization, independent
database/query checkpoints, and accepted MCP retrieval. The pinned `audit-buildenv-dotnet` image
now backs the `dotnet` profile, and the accepted .NET fixture run recorded in
[`operations/language-build.md`](operations/language-build.md) created a C# database with both
suites. Remaining work is deliberately narrower: accepted Cargo locks and analyzer prerequisites
for Rust, a pinned Bundler execution lane for Ruby package lifecycles, and Go recipes that perform
the real accepted compilation rather than dependency download alone. Visual Basic, F#, and Swift
remain explicit unsupported-platform gaps (Swift execution is also gated off by
`tools.enable_swift`; see [`operations/swift-execution-policy.md`](operations/swift-execution-policy.md)).
Preserve the
current selective invalidation boundary: query-pack changes must not rebuild Clang AST, LLVM IR,
or an otherwise reusable CodeQL database.

### T-018 — Make CodeQL database throughput tunable end to end

Run `2026-10-16-0004` (WSL host, 24 CPUs, 16 GB shared WSL limit) built 13 of 55 database scopes in
about 20 minutes. `concurrency = 2`, `threads = 2` and `ram_mb = 4096` are already configurable,
but at most two builds overlapped, and only briefly. Gaps of up to 7 minutes passed between
`TOOL_INVOCATION_STARTED` events with no CodeQL container running, apparently preparing the next
scope. That historical observation is not a current resource reservation or a matched benchmark.
The ready-work coordinator now uses `settings.concurrency` for active CodeQL actions, with
correlated preparation and queue/admission spans and cross-process resource reservations.
Database completion releases that scope's query/export work without waiting for every database.
Container memory, host staging, CPU and I/O reservations remain aggregate constraints: the
checked-in 10,240 MiB/one-I/O-slot defaults cannot overlap two ordinary 4,096 MiB actions.
See [performance and assurance](operations/performance-assurance.md) for sizing and custody.

Remaining acceptance: repeated equal-coverage performance measurements, real host enforcement
and eligible-overlap evidence, and separately authorized rollout. Fake scheduler/admission tests
do not establish production headroom. Required derived images also need a commissioned bounded
builder; missing preparation must not be treated as an acceptable coverage reduction.

The registered [native operator](../deploy/dagster/native/README.md) now has fake end-to-end
coverage through supervisor, simulated Dagster child, common launch, restricted broker and
owned-container cleanup. A shared builder/tool sequence covers derived-image visibility,
stopped-container exclusion and next-build admission after removal. Real installed-release
custody, exclusive PostgreSQL ownership, engine/cgroup enforcement and complete persistent
1-CPU/512-MiB baseline fit remain unproved. The prepared 9-CPU/12-GiB/one-I/O-slot contract is
not activated; commissioning and a subsequent strict third-party review are separate decisions.

Latest equal-semantic fixture medians were 23.176 seconds strict and 27.239 seconds managed
(17.529% slower), with unchanged resolving evidence and 99 gaps. The performance goal is unmet,
not a demonstrated gain. Historical overhead and real CodeQL non-regression gates remain
unestablished; later custody/native changes are unbenchmarked. Keep strict as the default and
follow the [rollback contract](operations/performance-assurance.md#metrics-and-comparison)
without restoring supplied-platform scans or rewriting frozen runs.

### T-019 — Define and test the CodeQL checkpoint identity matrix

Maintain the matrix of identity inputs against the derived image, database, query, normalization,
index, and publication checkpoints. It covers declared CodeQL and extractor releases, source
bytes, accepted build recipes and replay commands, compiler/toolchain identities, base and derived
image identities, runtime policy and resource limits, query packs and suites, custom queries,
normalizer versions, and output schemas. For each change, state the smallest affected scope and
whether the expected action is reuse, database rebuild, query-only rerun, renormalization, or
republication.

Separate semantic execution inputs from provenance-only representation. A changed recipe or
target-owned build instructions that resolve to a different compiler, toolchain, filesystem,
runtime policy, or output image must invalidate dependent work. Supplied platform Dockerfiles,
source and image payloads are not fingerprinted: changed platform material requires an updated
operator release declaration, and missing declarations disable reuse rather than trigger hashing.
Provenance-only representation changes retain their original/current attribution without forcing
unrelated databases or queries to rerun.
Back the matrix with table-driven tests that change one dimension at a time and prove both required
invalidation and required reuse across unrelated languages, projects, scopes, and query profiles.

The explicit first-party predecessor path now accepts selected DB-only detached copies into a
new run under both frozen configurations and operator tenant/project authorization. Fake
`JobRunner` execute/finalize acceptance demonstrates new query declarations without new database
launches, then query reuse; mismatched material, source claims and optional handoff run bindings
fail. No prior queries, exports or guidance are imported. Retained real-run imports, performance
gates and deployment remain separately blocked; the fixture result is not live commissioning.

### T-020 — Graph modes: aliases, slices, type layouts, buffer bounds, sink CFG context

Design: [`architecture/graph-alias-slice-layout-modes.md`](architecture/graph-alias-slice-layout-modes.md)
(proposed, not implemented). Chunks G0 to G7 and GC there; G4 depends on the SVF producer chunks S0 to S4
in [`architecture/svf-alias-producer.md`](architecture/svf-alias-producer.md) and on K1.

- G0 contract: five families and modes, vocabularies, identities, `GraphSettings` bounds.
- GC catalog revision 2 (R-UAF `memory_free` sink class, R-OOB-R `memory_read` entries); lands
  after G0 and before G3.
- G1 `Slices.ql` and the `program_slice` normalizer (data, control and summary edges; `on_paths`
  join; `frontier` and `declaration_without_initializer` nodes).
- G2 `TypeLayouts.ql`, `BufferBounds.ql`, the `layouts` branch of `job_cpp_compiled_analysis`
  (`-fdump-record-layouts-simple`) and `graph-cross-check/4`.
- G3 `ControlFlow.ql` as the internal `control_flow` family and `sink_site.result.cfg_context`
  (`graph-normalize/2`); no model-facing CFG mode.
- G4 `aliases` mode over republished `points_to_set` records, source-operand queries in the SVF job.
- G5 retrieval modes, schema mirror, scoped-adapter tests; G6 integration, live counts, docs truth-up.
- G7 `buffer_bound` package context role for lane A memory leads (v5 package schema), after G6's
  live counts.

Catalog and scanner follow-ups from
[`reviews/detector-coverage-checklist.md`](reviews/detector-coverage-checklist.md) not covered by
GC (R-INT `integer_conversion` entries, R-TOCTOU `path_check` and the `toctou_candidate` join,
R-CSA checker names on clang 18, R-CERT pack extraction, R-LIVE recording of the expanded upstream suite and Infer/CSA issue types).

### T-021 — Joern bounded export and acceptance

**Deprecated (2026-10-12).** Joern is off by default (`jobs.job_cpg_analysis.settings.enabled =
false`). CodeQL is the code-graph producer, with Clang/LLVM cross-checks; see "Why Joern is
deprecated" in `docs/architecture/code-graph-precomputation.md`. The items below are kept for
reference only and are not planned.

Done:

- the pinned, reviewed, offline Joern/c2cpg runtime closure (`tool-joern`);
- the independent `job_cpg_analysis`, which runs c2cpg per accepted C/C++ scope over the exact
  accepted compile commands and retains each CPG as hash-identified, run-owned evidence;
- the `noexec` `/tmp` zstd JNI fix in the image.

Also done: the seeded job runs c2cpg on the seeded units only and a bounded `joern-export --repr all
--format neo4jcsv` (`jobs/job_cpg_analysis/export.py`), so the seeded shard carries real function
observations (a live run on the fixture exported 6 functions). The whole-program shard is still
`BLOCKED` with zero observations. Remaining work:

- a bounded whole-program CPG/PDG exporter;
- the index contract and source mapping beyond the seeded `cpg` rows;
- slicing;
- exporter security probes;
- live functional fixtures at scale.

Also resolve the per-tool resource profile
(Joern needs far more than 1 GiB at scale) and license attribution for JARs without embedded
metadata. Do not put the full CPG into MCP responses.

### T-022 — Evaluate additional Joern language frontends

The pinned `v4.0.630` archive is verified whole, but `tool-joern` installs only the core and
`c2cpg`. The other thirteen frontend directories are excluded until a job needs them: `javasrc2cpg`,
`jimple2cpg`, `kotlin2cpg`, `jssrc2cpg`, `pysrc2cpg`, `php2cpg`, `rubysrc2cpg`, `gosrc2cpg`,
`csharpsrc2cpg`, `swiftsrc2cpg`, `rust2cpg`, `abap2cpg`, and `ghidra2cpg`. For each language that a
job will consume:

1. State the job and coverage the frontend serves, and why CodeQL or an existing producer does not
   already cover it.
2. Review the frontend's added JARs and any native AST generator, recording provenance, licenses,
   and advisories in `containers/tools/joern/LICENSE.md`. The native AST generators are
   `astgen-linux`, `SwiftAstGen-linux`, `goastgen-linux`, `dotnetastgen-linux`,
   `rust_ast_gen-linux`, and `abapgen-linux`; `php2cpg` also bundles a PHP parser `.phar`.
3. Prove that native AST generators and any interpreter dependency, such as a PHP runtime, run
   offline as uid 10001 under the read-only, no-network, drop-all policy without writing outside
   scratch.
4. Add the paths to `[closure].include` in `containers/tools/joern/tool.toml`, regenerate
   `inventory.json`, and update `tests/test_joern_tool.py`, which currently asserts that no other
   frontend or ELF binary is installed.
5. Add bounded-export fixtures and keep each language's coverage `unavailable` until they pass.

Do not enable all frontends wholesale: that adds about 2 GB and six unreviewed native binaries.
`ghidra2cpg` is binary analysis and belongs with the binary-analysis decomposition decision, not
source CPG coverage.

### T-023 — Scale the clangd symbol index

Done: the pinned `tool-clangd-indexer` closure, and the independent `job_cpp_symbol_index`. Per
accepted C/C++ scope it runs clangd-indexer over the exact accepted compile commands. It then
normalizes symbols with exact source locations, and aggregated call/reference edges between
accepted symbols, into `analysis` shards with per-scope coverage and verified checkpoints. A live
run against the real image indexed the fixture completely. Remaining work:

- content-keyed, bounded TU batches with per-TU checkpoints, so Unreal-scale scopes fit the tool
  output bound (index output above it is currently a named truncation gap);
- symbols declared only in headers outside the accepted sources (SDK, engine, system) are counted,
  not indexed; decide how header-only symbols are emitted once across scopes;
- mount licensed MSVC and Windows SDK headers read-only for clang-cl commands;
- a reviewed per-tool resource profile for large compilation databases.

Resolve the open items in `containers/tools/clangd-indexer/LICENSE.md` first: confirming the LLVM
source ref, and an advisory match for the LLVM binary.

### T-024 — Replace the Python build-capture tool wrapper with a static Go binary

`containers/build-capture/tool-wrapper.py` runs for every `PATH`-resolved build tool (cc, c++, ld,
ar, ninja, cmake and others). Measured cost, inside the executor's container boundary with
`--seccomp-bpf` capture:

- about 40 ms per call;
- 45 calls added about 1.8 s to a 0.65 s fixture build;
- about +9 s (+49%) on an 18 s zstd build.

At AAA scale (tens of thousands of compiler and linker calls) that is tens of CPU-minutes per
build. The wrapper also forces `python3` into every build image.

1. First confirm the wrapper still earns its place. strace already records every exec's argv,
   resolved executable and environment authoritatively. The wrapper's unique outputs are per-tool
   stdout/stderr and tool-call records, which reconciliation treats as optional secondary
   evidence. It also misses compilers invoked by absolute path, which Unreal's build tool does.
2. If it stays, reimplement it as a static Go binary (`CGO_ENABLED=0`) with byte-identical
   behaviour:
   - call ordinal locking and the call limit;
   - per-call record, stdout/stderr retention and envp redaction;
   - `exec` of the real tool.
3. Build it offline from a pinned Go toolchain image with locked modules (standard library only,
   if possible). Install it through the capture assets; never commit a binary.
4. Keep the tool-call record schema stable, and bump the capture identities so that changed
   captures invalidate build checkpoints.
5. Re-run the capture benchmark (plain, wrapped, captured) and record per-call cost before and
   after.

### T-025 — Prove and extend the dataflow lane; build the contract and deployment lanes

The planned `query_dataflow` tool and `job_dataflow_summary`/`job_reachability_linking` jobs are
superseded by `query_code_graph`, the `job_codeql_analysis` export step and `job_code_graph_index`
([`architecture/code-graph-precomputation.md`](architecture/code-graph-precomputation.md)). For
C/C++ that lane is built end to end: `dataflow_path`, `entry_point`, `guard_fact`, `range_fact` and
`flow_summary` facts reach packages, admissibility and scoring. Remaining:

1. Run the operator live tier on the review host with the pinned CodeQL image:
   `python -m pytest -q tests/live/test_codeql_graph_export_live.py tests/live/test_code_graph_live.py`.
   The native exports under `tests/fixtures/graph/codeql_export/native/exports/` are a live
   recording (real BQRS hashes, cpp pack tree `93b9a8bf`). `test_code_graph_live.py` has no
   recorded run. The native fixture has no sources or sinks, so only the synthetic test proves the
   dataflow families.
2. Export packs, catalog sections and recorded fixtures exist for Java/Kotlin,
   JavaScript/TypeScript, Python, Ruby, Go, C#, Rust and deferred Swift, and every pack except
   Swift is pinned and has compiled and run in the pinned image (per-language status in
   [`architecture/code-graph-precomputation.md`](architecture/code-graph-precomputation.md)
   section 8). Multilingual normalization, native-only secondary scoping and worker neighborhood
   retrieval are wired. Open named gaps:
   - no live result is recorded in the repository for the C# (`dotnet`) and
     JavaScript/TypeScript (`node`) graph-export tiers;
   - Swift is disabled: CodeQL extracts Swift only on macOS, so it needs a macOS executor;
   - PHP has no CodeQL extractor;
   - Rust `known_gaps`: `rust_summarized_body_prunes_remote_flow` and
     `rust_canonicalize_summary_does_not_propagate`; Rust closure calls are `unresolved_indirect`;
   - sinks the packs export but the catalog leaves unclassified (never `direct_eligible`): C/C++
     `RemoteFlowSinkFunction` (deliberate), Swift `PredicateInjectionSink`, Python
     `NoSqlExecution`, Ruby `HttpResponse` and Go `UnmarshalingFunction`;
   - `range_fact` is `not_applicable` for JavaScript/TypeScript, Python, Ruby and Rust, and
     intraprocedural for Java and Go;
   - no live acceptance record of a real target; keep recorded acceptance distinct from live
     acceptance.
3. Implement the contract and deployment lanes planned in
   [`architecture/evidence-sources-and-dataflow-retrieval.md`](architecture/evidence-sources-and-dataflow-retrieval.md).
4. CodeQL execution telemetry caveats: analyze runtimes (by query path) and result counts (by
   rule id) are not joined; compile cache hits report no time; an exception escaping after an
   action's `COMPLETED` event counts that action twice; and a runtime with a runner older than
   `appsec-codeql-runner-89568569` reports no analyze query timings
   ([`operations/codeql-analysis.md`](operations/codeql-analysis.md#execution-telemetry)).

Unresolved indirect calls, unmodeled externals, and path/depth limits must be published as gaps.

### T-026 — Acquire dynamic execution evidence

Hash-verified import is now implemented for LCOV, Cobertura, JaCoCo, and LLVM coverage JSON, and
for textual folded-stack, perf-script, Callgrind, and LLVM sample profiles. Those producers ingest
artifacts already retained by accepted builds; they do not execute tests or profilers. Live
coverage/profile generation, sanitizer logs, fuzz corpora, and IAST traces are not yet available.
Define a separately authorized, isolated execution job before producing them. Positive traces may
support reachability; zero coverage is a gap and never refutes a claim.

### T-028 — Consider following Git submodules in source history analysis

Submodule gitlinks are currently a `submodule_history_not_followed` gap. Decide whether each
submodule should become an independent history source bound to its gitlink commit, how its signals
roll up into the parent's components, and how its own `.git` (often under the parent's
`.git/modules/`, outside the submodule path) is resolved without leaving the target root.

### T-029 — Finish deferred source history signals

- Exact security-fix classification needs an OSV index of `fixed` Git events keyed by commit id;
  extend the OSV sync index and match walked commits against it.
- Commit subjects are not indexed. Index them only after a gitleaks redaction pass, with a named gap
  when redaction is unavailable.
- Function-level history uses snapshot Tree-sitter spans, so renamed or moved functions keep their
  snapshot identity and deleted functions are not represented. Follow symbol identity across
  history if consumers need it.
- Cognitive complexity does not detect recursion. Add live grammar probes that pin the
  complexity node-type table to the locked Tree-sitter language pack.
- Add an exact-filter `query_history` MCP tool if consumers need more than `find(kind="hotspot")`.
  Blame-to-Tree-sitter function joins also exist in `job_change_context_analysis`.

### T-030 — Extend change-context analysis

`job_change_context_analysis` is implemented; see
[`architecture/change-context-analysis.md`](architecture/change-context-analysis.md). Remaining work:

- Function-level fix-on-fix events: map the parent-side blamed lines through the fix and later
  changes to snapshot function spans instead of reporting the metric unavailable at function scope.
- Function attribution only sees surviving lines in the top blamed files; consider bounded
  `log -L` per function for changes whose lines were later rewritten.
- A deployment-event adapter for common CD systems. GitLab, Gerrit, and Azure DevOps review
  exports are produced by target acquisition (see
  [`operations/target-acquisition.md`](operations/target-acquisition.md)); validate them against
  live servers.
- Component relatedness uses nesting and co-change only; add build-graph or ownership-file
  (`CODEOWNERS`) relatedness when the catalog exposes them.
- Feed the change-context ranking into `job_target_analysis_plan` once the plan can wait on
  Tree-sitter without delaying the build lane.

### T-031 — Narrow review-prioritization approximations

See [`architecture/review-prioritization.md`](architecture/review-prioritization.md).

- Resolve call targets (clangd symbols, CodeQL call graphs) so wrapper, sink, and recursion
  heuristics stop depending on callee names, and so indirect recursion is detected.
- Evaluate build-system include paths, tsconfig `paths`, Composer PSR-4 maps, and Cargo workspaces in
  import resolution, and count implicit same-package references.
- Diff public API and contract declarations between the snapshot and its mainline parent instead of
  combining declarations with the history hotspot.
- Score preprocessor-conditional and macro control flow instead of reporting it as unsupported.
- Add a Python mapping and any further languages the Tree-sitter producer gains.
- Add Semgrep or CodeQL path queries for PHP, which has no CodeQL extractor today.

### T-032 — Wire binary decompilation publications into a review

Done: the pinned `tool-ghidra` image, the `[binary_decompilation]` configuration, the pre-run
`appsec-review binary-decompile` command, the verified publication store with its `current.json`
pointer and `resolve_current` lookup, and the case-083 known-binary efficacy comparison. Reviews now
consume publications: the `binary_evidence.resolve_publications` intake task with per-binary
`required`, `job_binary_evidence_indexing` (bounded `binary` shards served by the existing
retrieval and MCP tools, in the CLI graph and Dagster wave-1 topology), the registered
`binary-evidence` runtime skill with an enforced binary citation rule, PDB inputs with a
`debug_symbols_not_applied` gap, managed-code routing to a named decompiler, and a designed
binary-only target kind. See [`architecture/binary-decompilation.md`](architecture/binary-decompilation.md).

Outstanding, in order:

1. Rebuild `tool-ghidra` (it now ships `AppsecLoadDebugSymbols.java` and the wrapper's
   `--debug-symbols` option) and run a PE fixture live, with and without its PDB. Today the PE and
   PDB path is tested only with a fake Ghidra export; confirm Ghidra's PE loader and PDB analyzer
   accept the staged file and that `program.debug_symbols_loaded` is reported.
2. Measure peak container memory, wall time, publication file count and size, normalizer memory,
   and `job_binary_evidence_indexing` time and index size on a large real binary (tens of thousands
   of functions). Then tune `[binary_decompilation]` (`memory`, `max_heap`, `cpus`,
   `timeout_seconds`, `analysis_timeout_seconds`, `max_functions`, `max_strings`) and
   `[jobs.job_binary_evidence_indexing.settings]`, whose current values are provisional. This needs
   a Docker host and a licensed large binary, so it was not done.
3. Implement the binary-only target kind designed in the architecture page, including the open
   decision on the dangerous-import seed list.
4. Add a managed-code decompiler lane (ILSpy for CIL, jadx or CFR for JVM and Dalvik); today
   managed binaries are routed to a named gap only.

### T-033 — Decide how to assert correctness for large query-set jobs

`docs/processes/acceptance-and-regression-testing.md` makes each job assert that its output is the
correct response to its inputs, through `Unit.output_validators`. Four contract classes carry most
of that: schema, conservation, internal consistency, and cross-job agreement. They caught every
defect found during the 2026-10-15 bring-up without needing an oracle.

**They do not reach jobs whose output is a large, open-ended result set.** `job_codeql_analysis`
runs 117 CERT C++ queries plus the default suites; `job_evidence_collection` drives twenty
scanners. For those, "is this the correct answer?" is a question about each rule's semantics, and
no conservation or consistency property answers it. The strongest contract available today is the
weak one the pipeline already applies: a required producer that returns zero results is a coverage
gap, not a clean classification.

What needs deciding, roughly in order of expected value:

- **Per-rule corpus expectations.** `rules/sei-cert/multivuln.json` already carries
  `expected_findings`, `expected_exclusions` and `known_false_negatives` against a pinned target
  commit. That is a machine-readable oracle for the SEI CERT rule set and should be the model for
  the rest. Decide whether it is authoritative, and extend the same shape to CodeQL's own suites.
- **Rule liveness.** Assert that every enabled rule produces at least one result somewhere across
  the corpus. A rule that never fires is either dead weight or broken, and today nothing notices.
  This is cheap and would have caught the CERT suite yielding nothing at rule granularity.
- **Metamorphic pairs.** For each rule, a vulnerable snippet must yield a result and its fixed
  counterpart must not. Testable without a full oracle, and it pins rule semantics rather than
  aggregate counts. *Partly done (2026-11-02):* per weakness class rather than per rule, the
  `appsec-multi-vuln-c094-v1` key pairs seven defects with seven negative controls (CWE-121, 416, 476,
  190, 134, 78, 798), and CASTLE-C250 adds 150 defects and 100 controls; detector scoring
  (`appsec_review.acceptance.scoring`) reports per-producer TP/FP/FN/TN against them. Still open: pairs
  per enabled rule, and asserting them rather than reporting.
- **The engine's own test framework.** CodeQL ships `codeql test run` with `.qlref`/`.expected`
  files, and the upstream coding-standards repository already uses it. Query semantics probably
  belong there, not in our pipeline, with our contracts asserting only that the suite ran, resolved
  and produced accounted-for output.
- **Result envelopes rather than exact sets.** Where an exact expected set is unmaintainable, assert
  bounds (counts per rule, per family) so drift is visible without pinning every row.

This is a separate layer from the job contract, and both are required. The job contract asks
whether a job produced the declared number of correct outputs for its input. Query unit tests ask
whether a single query returns the correct rows for a known database. Neither substitutes for the
other, and conflating them is how a suite that runs but answers wrongly passes.

### T-034 — Host a dependency proxy so builds can run without external egress

Project, language and CodeQL replay builds currently need external network egress (Docker bridge)
so package managers can fetch dependencies the derived project image did not already restore:
Maven, Gradle, Go modules, npm/pnpm/Yarn, pip, NuGet, Cargo, Composer, Conan and CMake
FetchContent/ExternalProject. Until a proxy exists, every image that builds keeps that egress.
PoC generation and remediation validation rebuilds stay on --network none.

- [ ] Choose and host a caching artifact proxy (for example Artifactory or Nexus) covering those
  ecosystems, with pinned upstreams and an operator-owned allowlist.
- [ ] Point build containers at it through typed central configuration (for example GOPROXY,
  Maven/Gradle mirrors, NPM_CONFIG_REGISTRY, PIP_INDEX_URL, NuGet and Cargo sources, Conan
  remotes) rather than per-recipe settings, and record the proxy identity in build receipts.
- [ ] Then restrict build containers to an isolated network whose only egress is the proxy, and
  report any dependency the proxy could not serve as a named build gap.
