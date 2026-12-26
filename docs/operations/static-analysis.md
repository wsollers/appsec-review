---
title: "Deterministic static-analysis evidence collection"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_artifact_security_analysis", "job_evidence_collection", "job_review_prioritization", "job_target_analysis_plan"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Deterministic static-analysis evidence collection

`job_evidence_collection` is the single semantic job for the accepted narrow static tools. It
requires both the accepted target catalog and accepted target-analysis plan. The catalog supplies
the bounded files, languages, manifests/projects, Dockerfiles, IaC files, workflows, and accepted
built artifacts; the plan selects scanner scopes. The job does not walk the target to decide which
scanners to run. In Dagster's `wave1_review`, it runs after `job_target_analysis_plan`.

## Capabilities and dispositions

| Capability | Tools | Applicability |
| --- | --- | --- |
| secrets | Gitleaks | Any bounded cataloged worktree; history is explicitly excluded |
| source SAST | Semgrep, Gosec, MobSFScan, ShellCheck, PHPCS, PHPStan, Psalm, Cppcheck, PMD | Cataloged source languages; Cppcheck uses a sanitized compile database or reports source-mode gaps, while PMD reports missing classpath/bytecode coverage |
| source SAST | SpotBugs | Accepted JVM bytecode only; the scanner never compiles target source |
| source SAST | OpenGrep | Cataloged C, C++, and Java files; SEI CERT, review-signal and banned-function rules, but not the Semgrep-specific security baseline |
| software inventory | Syft | Cataloged directory/manifests; directory, artifact, and OCI/archive coverage are distinct |
| vulnerability matching | OSV Scanner, Grype | Cataloged manifests/SBOM plus a verified immutable local database; Grype also requires the Syft SBOM |
| configuration | Hadolint, Checkov, Trivy, Zizmor | Explicit Dockerfiles, typed Terraform/HCL, structurally identified CloudFormation, and GitHub workflows; arbitrary YAML is excluded. `TOOL_INPUT_SUPPORT` admits the Terraform/HCL, Dockerfile and YAML/JSON formats the Checkov adapter selects structurally, so selected workflows and CloudFormation templates are launched rather than dropped as `SKIPPED_NA`; Trivy is declared and selected for Terraform/HCL and Dockerfiles only. |
| binary hardening | BLint | Accepted cataloged built binaries only |

Every enabled `kind = "tool"` entry whose tool manifest does not set `static_adapter = false` must
have exactly one adapter. The opt-out reserves tools owned by other jobs; a static catalog/adapter
mismatch fails job validation and cannot silently omit an in-scope tool. `tool-cve-bin-tool` is
enabled in the catalog following the recorded license decision, but opts out of this source-scanner
adapter set. Its produced-binary adapter belongs to `job_artifact_security_analysis` and runs
against a verified offline snapshot when `tools.enable_cve_bin_tool` is true (the shipped default).
See [artifact security](artifact-security-analysis.md) and the
[image contract](../../containers/tools/cve-bin-tool/README.md); a version match is a lead, not a finding.

The shared `[tools].disable_grype` Boolean applies to this job and produced-artifact analysis. Its
repository default is `true`: neither a process nor container is launched, and the producer emits
an explicit configured-disabled `NOT_APPLICABLE` gap. Setting it to `false` restores the normal
Syft/database prerequisite and launch contract; disabled coverage is never interpreted as clean.

## Runtime boundary

The recipe catalog supplies approved tools; frozen host bindings supply observed image IDs.
The application inspects the local image, verifies its expected immutable ID and configured
signature policy, and executes that ID. See [image-pin verification](image-pin-verification.md).
It
uses argv arrays and the central `containers/runtime-policy.toml`: no network, numeric non-root
user, read-only root and target, run-owned writable scratch, all capabilities dropped,
`no-new-privileges`, and bounded CPU, memory, PIDs, tmpfs, time, stdout, and stderr. Scanner
containers never receive the Docker socket and never execute target programs.

Scanner admission uses the central runtime policy's `admission_timeout_seconds` (3600 seconds),
separately from the unchanged per-tool `timeout_seconds` (600 seconds) passed to the scanner
process. Queuing for aggregate CPU, memory, or I/O capacity does not spend the execution budget.
The aggregate action budget remains `[review_policy.resources]`; Dagster scanner-pool concurrency
does not enlarge it. Admission is still bounded and cancellation-aware: expiration fails before
launch, and no lease is reclaimed automatically. A capacity timeout is not evidence of stale
leases. Resource events record the admission budget and queue delay, and execution receipts
record both budgets. Aggregated admission metrics preserve the queue budget; legacy events
without that field report an unknown budget, not an inferred value.
This application-side queue setting does not change tool manifests or
require unrelated tooling images to be rebuilt. It does not make a scanner that exhausts its
execution budget successful.

Each execution receipt records image tag/ID/digest, a secret-free argv identity, mounts, limits,
timestamps, exit/timeout/OOM state, truncation, and resolving raw-output/log paths. Raw output is
preserved within bounds and normalized separately. Unexpected exit, timeout, OOM, parse failure, or
missing output produces a durable producer `FAILED` disposition and gap without claiming clean
coverage. An inapplicable scope produces `NOT_APPLICABLE`; an applicable tool with an unavailable
prerequisite produces `BLOCKED`. Planned inputs outside a tool's declared support
(`appsec_review.tool_inputs`, shared with target-analysis planning) are dropped before launch and
counted as `SKIPPED_NA` in `not_applicable_inputs` rather than as gaps; for example a `.sh` file
whose shebang names `zsh` or `fish` is never handed to ShellCheck, and `Dockerfile.md` or
`dockerfile_utils.py` is never handed to Hadolint, Checkov, or Trivy. Cataloged source files that
no source analyzer supports are published as `unsupported_coverage` and one named
`unsupported-language coverage` gap. Artifact, receipt, handoff, manifest, index, and path integrity
violations remain framework failures.

An active execution-safety policy can stop at an invocation failure before its fallback gap
publishes. The [canonical job page](job_evidence_collection.md) distinguishes those exceptions,
originating scan dispositions, native-result retention and coverage-only output.

Local Linux process capture drains stdout/stderr incrementally while retaining only each bounded
prefix plus an overflow sentinel. A capture deadline also bounds descendants that keep pipes open.
If draining still fails after process-group termination, the executor preserves available prefixes
and a partial receipt with `capture_complete=false`, `cleanup=UNCONFIRMED`, then fails closed.
An untruncated prefix is not evidence of complete capture. External cancellation stays fatal and
does not become an invented execution timeout.

## Evidence and retrieval

The `appsec-review/static-tool-evidence/2` envelope contains tool/image identity, target fingerprint,
applicability, coverage scope, exclusions/gaps, hashed raw artifacts, parser identity, normalized
records, locations, and terminal status. Native rule IDs/messages are retained, severities are
normalized, and secret values are redacted before persistence with stable SHA-256 correlation IDs.
Record, field, raw-stream, and total normalized byte bounds are enforced; truncation becomes a gap.
Tool observations remain evidence/leads and the envelope deliberately contains no accepted findings.

The [interchange provenance upgrade](../architecture/job-interchange.md) introduces shared
observation metadata and native-result references for this lane while preserving scanner-specific
fields. The implementation uses evidence schema `/2` and normalizer `static-evidence/5`; an older
`/1` envelope must not be relabeled as upgraded evidence. Each reference identifies retained original bytes,
selector, parser, completeness, and available execution/retention receipts. For partitioned OSV
launches, the provenance must name the original invocation result, not only
`osv-scanner-merged.json`. Retention hashes attest application retention, not scanner origin.
Truncation, unavailable provenance, and unmapped locations remain named gaps.

When equivalent normalized observations collapse, distinct native result selectors/invocations
are merged into their common evidence references. Identical reference values are coalesced;
distinct original results are not discarded. Publication validates those selectors against detached
bytes and retains the provenance-validation receipt in the evidence envelope.

Reports still available after failure/timeout are retained within bounds as incomplete diagnostics;
no-package OSV results retain native/execution evidence too. Missing or oversized output becomes a
named `native_output_unavailable` gap rather than an invented complete report. Empty JSON is a
parser failure. Catalog-backed source bytes/hashes are checked before producing or reusing the
observation shard; out-of-catalog native source paths carry `location_unresolved` gaps.

Every producer emits an immutable SQLite shard. Retrieval fans out deterministically across shards
by target-relative path, native rule, component, package, advisory, language, and evidence ID. A
cheap final barrier verifies every shard and disposition before publishing the combined manifest.
Complete target files and raw scanner output are never placed in indexes or prompts.

## Rules, databases, CLI, and resume

The repository-authored MIT Semgrep bundle lives under `rules/semgrep/`; `rules.lock.json` pins its
SHA-256 and provenance. Semgrep runs both `security.yml` and the review-prioritization pattern pack
`review-signals.yml`, whose matches `job_review_prioritization` consumes as observed-syntax signals
(see [`review-prioritization.md`](review-prioritization.md)). Semgrep and OpenGrep also run the SEI CERT rule pack from `rules/sei-cert/`
after verifying its rule files against `pack.lock.json`; a mismatch blocks both tools with an explicit
gap. Their records carry the CERT mapping and source hash, and engine errors or skipped files become
gaps, except skip reasons that mean no rule or language applies to the target (for example
`wrong_language`, `irrelevant_rule`, `excluded_by_config`), which are `SKIPPED_NA` for that file.
Semgrep CE omits `paths.skipped` from non-verbose JSON, so every given input missing from
`paths.scanned` is recorded explicitly: `SKIPPED_NA` with "no rules for language <x>" when no
configured rule file declares that language, otherwise a gap naming the dropped files. See [`sei-cert-rule-pack.md`](sei-cert-rule-pack.md). The adapters do not install PHP dependencies or invent project security
configuration. OSV and Grype execute only with verified immutable local snapshots and never update at
scan time. OSV Scanner receives every cataloged lockfile or manifest it extracts offline, in any
project root (`Cargo.lock`, npm/yarn/pnpm locks, `go.mod`, `pom.xml` and Gradle lockfiles,
`composer.lock`, `packages.lock.json`, `Gemfile.lock`, Python requirements/Poetry/Pipfile/PDM locks,
and others in `OSV_LOCKFILE_ECOSYSTEMS`), each passed with `--lockfile`; inputs whose ecosystem the
snapshot lacks are withheld with the gap "offline OSV snapshot lacks ecosystem <X>" because
osv-scanner aborts the whole offline run for one missing ecosystem database. OSV Scanner runs once
per project: each lockfile belongs to its deepest cataloged project root (or, outside every project,
to its own directory), and a project with more than
`jobs.job_evidence_collection.settings.osv_max_lockfiles_per_invocation` lockfiles (default 50) is
split into chunks. Each launch mounts only the ecosystem databases its own lockfiles need, because
offline mode loads every mounted `all.zip` whole: npm alone is 368 MB of JSON, and one npm project
peaks above 2.2 GB. For that reason osv-scanner runs under `osv_memory` (default `3g`),
Cppcheck under `cppcheck_memory` (default `2g`), and Semgrep and OpenGrep under `sast_memory` (default
`3g` each), instead of the uniform 1g scanner limit; the receipt records the effective limit and `memory_source = "request"`. `job_artifact_security_analysis` applies its own
`osv_memory` setting and likewise mounts only the produced lockfile's ecosystem. Retries, events
(which carry `project_root`), raw artifacts and byte bounds apply per launch. A failed, timed-out or
OOM-killed project becomes a gap naming it, such as "tool-osv-scanner was OOM-killed for project
web (2 lockfile(s))", while the other projects' observations are kept: the task is `PARTIAL`, and
`FAILED` only when every launch fails. Its `scanner_output` is a merged osv-scanner-shaped document
(`osv-scanner-merged.json`) listing each successful project's bounded output. Gosec receives each
selected file's package directory, never a `.go` file. Trivy runs with `--skip-check-update` and
uses the checks embedded in the pinned binary; a checks-bundle download fallback on stderr is a
named gap. BLint is invoked with `--reports /scratch` and its report files are assembled as in
[`artifact-security-analysis.md`](artifact-security-analysis.md). A tool that exits outside its
accepted codes reports the last bounded stderr line in its gap. The data-sync pipeline publishes
OSV and Grype. Its independent `grype_db_sync` branch verifies the upstream listing/archive,
performs a bounded offline import and validation with the pinned Grype image, and publishes the
immutable `grype-snapshot/2` cache. Consumers reject stale, unvalidated or mismatched-image caches.
Neither path permits a scanner to update its database at scan time; see
[Grype database synchronization](third-party-data-sync.md#grype-database-cache).

Run the direct CLI graph and inspect planned applicability with:

```text
appsec-review start --target targets/appsec-multi-vuln
appsec-review plan-tools --run-id <run-id>
appsec-review plan-resume --run-id <run-id> --target targets/appsec-multi-vuln
appsec-review resume --run-id <run-id> --target targets/appsec-multi-vuln
```

Each applicable tool publishes an immutable task checkpoint keyed by target fingerprint, catalog
handoff, relevant cataloged file hashes, job/task settings, image ID, rules/database inputs, parser,
and validator. A failed retry reuses unrelated successful tool checkpoints and reruns the failed tool
plus index/handoff publication. The run-wide claim lock and per-tool checkpoint locks prevent
duplicate concurrent execution. Central and task events continue to use the Wave 1 logging API.

CodeQL, native/IR/CPG analysis, language builds, produced-artifact analysis, and post-build
assessment are separate jobs with their own accepted handoffs; they are not capabilities of
`job_evidence_collection`. Document conversion and report generation remain outside this job.

## Acceptance evidence

Repository reports under `deploy/dagster/verification/` are historical evidence for their recorded
runs and code state. They are useful for resolving those claims, but they do not establish that the
current checkout or deployment is healthy. Follow `deploy/dagster/README.md` to verify the live
workspace and write a fresh bounded receipt when current acceptance evidence is required. Bulk
scanner output, databases, and application run receipts remain ignored run-owned data.


## Tuning and whole-job recovery: `job_evidence_collection`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.cppcheck_max_files_per_invocation` | `160` | coverage | 1..5000 |
| `settings.cppcheck_memory` | `"2g"` | execution | 512m..64g; positive integer m/g |
| `settings.max_findings_per_scope` | `5000` | coverage | 1..1000000 |
| `settings.osv_max_lockfiles_per_invocation` | `50` | coverage | 1..500 |
| `settings.osv_memory` | `"3g"` | execution | 512m..64g; positive integer m/g |
| `settings.sast_memory` | `"3g"` | execution | 512m..64g; positive integer m/g |
| `settings.tool_retries` | `1` | execution | 0..3 |

† The [executing job/parser](../../src/appsec_review/config/evidence_collection.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.secrets.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.source_sast.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.software_inventory.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.vulnerability_matching.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.configuration.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.binary_hardening.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.evidence_publication.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
