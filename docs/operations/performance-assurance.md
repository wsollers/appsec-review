---
title: "Performance and customer-evidence assurance"
kind: "operations"
subsystem: "testing and operations"
status: "current"
jobs: ["job_project_build"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Performance and customer-evidence assurance

`[review_policy]` in the central configuration selects `strict` by default.
`first_party_managed` additionally requires an operator-approved `project_id`, membership in
`approved_first_party_projects`, an absolute matching `target_root`, and
`custody = "application_private_v1"`. These settings are frozen with the run and attempt claim.
A legacy claim cannot acquire managed trust from a subsequently changed configuration.
An accepted-attempt reuse claim carries policy only from its verified original claim, whose
run/job/attempt binding and frozen policy are checked first. Reuse does not invent a managed
grant for a legacy claim or modify the original claim/configuration.
Target-independent jobs retain an absent target root and the source identity `none`.
They consume target-bound upstream evidence only through a separately authenticated
`evidence_target_snapshot`, sealed with the managed claim and restored at execution/finalization.
This binding does not grant target filesystem access or turn a metadata-only readiness result
into target evidence.

Both modes exclude supplied platform software from customer assurance: application source,
container/tool payloads, installed CodeQL extractors, and supplied query/rule packs are not
fingerprinted. Reading their configuration or loading a rule for execution is not a payload
integrity measurement. Customer source, customer-generated databases/results, accepted evidence,
and frozen configuration/guidance retain their integrity requirements. Target-owned build/CI
files are build-chain context, not automatically shipped-runtime evidence. Directory names such
as `vendor`, `node_modules`, `build`, and `dist` do not establish platform ownership.
Job construction does not enumerate application source trees to assemble an implementation
identity; unused discovery left over from the former source-fingerprint path is removed.

## Can a development job skip provenance verification?

There is no per-job TOML opt-out. Selecting a development profile does not change these
checks, and `first_party_managed` is not an unchecked mode.

| Check | What would be lost by skipping it |
| --- | --- |
| [`seal_immutable_directory` and `promote_instance_attempt`](../../src/appsec_review/runtime/artifacts.py) | Every completed attempt under `jobs/<job-id>/<instance>/attempt_<NNNN>/` is sealed read-only (`0555` directories, `0444` files; `appsec-review/immutable-directory/1`) before `current` is atomically pointed at it with `status.json` (`appsec-review/instance-status/1`). Downstream consumers read only declared `Job.consumes` `Artifact` outputs from `current/out/<artifact_name>/`. |
| [`validate_claim_release`](../../src/appsec_review/runtime/release.py) | Release verification checks component and script identities against the pinned release. [Topological restart](../../src/appsec_review/runtime/repair.py) and `runs/<run-id>/run.json` (`appsec-review/run-metadata/1`) preserve configuration and upstream reuse boundaries. |
| [`validate_observation_provenance`](../../src/appsec_review/provenance.py) | Before publishing a validation receipt, the producer checks that each observation cites retained evidence or declares a gap, and that its selectors resolve. A well-formed JSON pointer to a nonexistent finding is not valid output. |

To inspect an attempt, open `runs/<run-id>/jobs/<job-id>/<instance>/attempt_<NNNN>/` (or the
promoted `current/` symlink), alongside `runs/<run-id>/run.json` (`appsec-review/run-metadata/1`).
In `run.json` and `current/status.json` (`appsec-review/instance-status/1`), frozen configuration
digests identify the run and job settings, `status` records the instance terminal outcome, and
`current/gaps.jsonl` plus `current/out/<artifact_name>/` carry structured gaps and declared
`Artifact` outputs (`src/appsec_review/jobs/artifacts.py`). None is a per-check verification log;
there are no requested-mode or skipped-check fields. Do not infer that a particular check ran from
`SUCCEEDED` alone.

For the contract that distinguishes a valid reference from accepted evidence, see
[job interchange](../architecture/job-interchange.md#native-result-and-common-observation).

## Diagnosing a slow dataset inventory

For the in-process `RetrievalCore.dataset_inventory` call (not the `query_dataset_inventory`
model tool), join the existing `RETRIEVAL_QUERY` or `RETRIEVAL_SUBOP_COMPLETED` record to a
`TASK_FAILED` or `JOB_FAILED` event by `inventory_request_id`. The ID identifies one execution;
`query_sha256` can be the same across calls. No paths, evidence rows or model inputs are added.

After **5 seconds**, a process-local sampler attempts one `RETRIEVAL_INVENTORY_SLOW` record in
`data/logs/pipeline.jsonl` **without waiting for the caller to return**. It watches at most 32
pending calls with one thread. Saturation, scheduling or a blocked log sink can delay or prevent a
snapshot; absence is not evidence that the call was fast. At completion, all failures and slow
calls carry `details.inventory_timing` on the existing retrieval audit. Healthy calls carry it
only when their entry number in the process is 1, 129, 257, and so on (all inventories count).
There is no event or pressure sample per shard.

In `appsec-review/inventory-timing/2`, only those numbered calls read clocks at each phase
boundary (`phase_timing: "exclusive"`). To inspect a wait below 5 seconds, compare
`inventory_timing.phases.<phase>.wall_ns` with `.thread_cpu_ns` in a sampled terminal record.
These are exclusive measured totals for shard- and validation-lock acquisition, file/path
checks, digest, SQLite, assembly, mixed selected-view validation and unaccounted work. During
the call, CPU is a lower bound through its last phase transition. This systematic sample is
not a p95 estimator; a short warm batch may contain no profiled call.

Other calls update only a phase label and shard count as work progresses. An in-flight
`current_phase` is one observation at the threshold, **not** time spent in that phase.
`phase_timing: "not_measured"` with `phases: null` means no breakdown, not zero work.
Their live `thread_cpu_ns` and `thread_cpu_lower_bound` are also null. On either kind of
call, `wall_ns` is measured elapsed time and terminal `thread_cpu_ns` is measured on the
caller. Neither is extrapolated from the sample. `shards_completed` counts
finished reads, not hits or findings. `active_inventories_at_entry` and `active_inventories_process`
include this call, at entry and when sampled respectively; neither is peak or host-wide concurrency.
Linux PSI `some` 10-second averages describe the host, not the cause of an individual wait.
Missing pressure values are unavailable. SQLite time includes its I/O; selected-view custody
and SQL validation not individually timed remain mixed. Instrumentation excludes core creation,
the final audit write and work before entering the inventory recorder.

For an on/off wall-time comparison, use the commit under test and the **recorder-free**
revision `f0352828a` in separate processes with the same fixture, concurrency, limits and
cache state. `d7d78ffa6` is recorder v1 (all calls timed every phase), not OFF. Compare
external elapsed times across repeated trials. The recorder changes neither deadline policy
nor cache admission.

## Streaming project discovery

Intake and cataloging enumerate eligible target paths with a deterministic streaming walk, not
a whole-tree filename list or a model-assisted listing task, scaling to unbounded AAA corpora
without artificial file-count, build-unit, or artifact-count truncation
caps. Filename filters select build/project markers and their build context cleanly across large
monorepos so a late `.vcxproj`, legacy `.vcproj`, lowercase `makefile`, or `GNUmakefile` is never
dropped behind asset directories. FASTBuild and Windows build-script context is retained; that does
not establish a supported FASTBuild executor. Project markers are declarations, not evidence of a
successful compilation.

Configured exclusions, symlink restrictions, path-length limits and per-file byte limits still
apply and are reported explicitly. Source/SLOC and ordinary artifact/content coverage remain
bounded and may be partial even when descriptor discovery is complete. Directory enumeration
errors fail the scan instead of silently reporting completeness. The target snapshot streams
hashes in the same deterministic order; exclusions do not narrow the snapshot's byte identity.

Both intake and the pinned catalog partition publish `appsec-review/file-discovery/1` accounting:
paths examined, descriptors matched/retained/unavailable, content files/bytes retained and content
files omitted. Run metrics resolve those counters from the authenticated catalog receipt, not
unverified event counts, and reject inconsistent accounting. Legacy receipts without this section
report discovery accounting as unavailable (`null`), never as zero discovered files.

## Delivery scope roles

Every accepted artifact row carries delivery-scope fields under scope version
`appsec-review/delivered-scope/2`, normalized by the delivery policy
`appsec-review/delivery-propagation/2` (`src/appsec_review/jobs/delivery_scope.py`). A row with any
other scope version is rejected. The role comes only from an accepted producer fact. A row with no
role defaults to `intermediate_evidence` for evidence kinds and to `build_chain` for
`package-metadata` and `resolved-dependency-metadata`. Every other row defaults to `unknown` with
the gap `<path>: delivery status is unknown (delivery_fact_unavailable)`.

| `scope_role` | `analysis_reason` | `analysis_lane` | `delivery_status` |
| --- | --- | --- | --- |
| `target_source` | `target-source-review` | target | `unknown` |
| `deliverable` | `accepted-delivery-fact` | target | `delivered` |
| `shipped_dependency` | `accepted-runtime-dependency-fact` | target | `delivered` |
| `runtime_dependency` | `accepted-runtime-dependency-review` | supply_chain | `not_established` |
| `build_chain` | `target-build-chain-review` | supply_chain | `not_established` |
| `build_dependency` | `accepted-build-dependency-review` | supply_chain | `not_established` |
| `supplied_platform` | `supplied-platform-excluded` | excluded | `not_established` |
| `intermediate_evidence` | `build-provenance-inventory` | evidence | `not_established` |
| `unknown` | `delivery-unknown-candidate-review` | target | `unknown` |

The target lane admits every analysis capability. The supply_chain lane admits only `inventory`,
`packages`, `syft`, `grype` and `osv`, plus `blint` for `runtime_dependency` rows whose kind is
`executable`, `shared-library`, `native-addon` or `native-extension` (production dependency
machine code; see [produced-artifact security analysis](artifact-security-analysis.md)). The
evidence lane admits only `inventory`. The excluded
lane admits nothing. `runtime_dependency` marks a package that npm's installer record lists outside
its dev tree, a module that a build-written Go `vendor/modules.txt` lists and the vendored tree
verifies, a verified package that a build-written Composer `vendor/composer/installed.json` lists
outside `dev-package-names`, or a `composer.lock` `packages` entry. That package belongs to the production dependency closure, but this does not prove it
ships, so it is reviewed as supply chain rather than per file (see
[installed npm dependencies](language-build.md)). Only an accepted delivery fact, such as an
`npm pack` member, makes a dependency `shipped_dependency`. In artifact security analysis, a
verified installed npm package costs no Syft or Grype launch of its own. Syft, Grype and
osv-scanner each scan the npm installer record that lists the package once, so the number of
supply-chain launches grows with installer records rather than with installed packages (see
[installed npm packages](artifact-security-analysis.md#installed-npm-packages-one-scan-per-installer-record)).

## Publication and consumption

Strict consumers deduplicate expected-digest checks, receipt closure checks and shard validation
within one operation. The context is bound to its run, target snapshot and policy; incompatible
nested contexts fail. A new independent strict operation performs its own verification.

Outcome accounting verifies each distinct evidence-reference identity once per construction,
including unit result/status receipts already verified while reading them. Artifact collection
checks each distinct run-relative path once per traversal, while still rejecting conflicting
digests, malformed or conflicting sizes, and nested invalid references in duplicate declarations.
The collection map is local to that invocation; later independent collections recheck the bytes.
Source inventory metadata remains distinct from explicit run artifacts, and no gaps are dropped.
This avoids repeating filesystem resolution for every gap's identical evidence references:
the interrupted Barracuda intake had 285,112 gaps and 570,244 path/hash occurrences in its outcomes,
but only 20 distinct lexical reference identities. Its retained cancellation stack reached
`verify_outcomes -> collect_artifacts -> reference -> safe_path`.

Publication emits child operation spans for `publication.outcomes`, `publication.outputs`,
`publication.artifacts`, `publication.verify`, and `publication.admission`, correlated under
`publication.handoff`. Artifact collection aggregates `artifact_references` (declared occurrences)
and `artifact_validations` (filesystem validation attempts for distinct paths) without per-item
events. These counters accumulate across collector invocations, not globally unique artifacts.
Focused regressions preserve every gap, exercise repeated and conflicting evidence identities,
check independent-call tamper rejection, and verify the terminal spans and exact work counters.
This repair does not itself establish a completed native SBOM review.

The subsequent catalog attempt exposed a separate memory failure: its 512,683,389-byte outcomes
artifact reached publication verification, where the finalizer was OOM-killed at the unchanged
5 GiB container limit. Canonical outcomes verification now independently reconstructs the expected
document from verified task receipts and streams its canonical SHA-256, including the wire newline.
It freshly streams the outcomes file's byte hash after reconstruction rather than relying on an
earlier scoped digest-cache hit. It compares those identities against the pinned reference, avoiding another
decoded outcomes tree and whole-document encoded copies. Noncanonical JSON retains the existing
decoded semantic check, including exact JSON number representations and legacy topology handling.
The verifier still checks every nested evidence binding, claim, coverage summary and execution
status. No persistent or cross-operation outcome trust cache is introduced.

Accepted and rejected publishers release their initial outcomes tree before independent verification;
accepted result validation also ends its payload lifetime before reconstructing outcomes. This
removes duplicate representations, not gap records. Reconstruction still uses memory proportional
to the logical outcomes; the entire finalizer is not constant-memory. Streaming-digest regressions
check exact canonical bytes and peak additional allocation below 512 KiB for a payload over 2 MiB.
Lifetime regressions check that the original trees are unreachable at the verification boundary.
The `outcomes_canonical_checks` and `outcomes_decoded_checks` counters distinguish the proof paths.
Container limits remain unchanged; completion of the restarted live review is a separate result.

That restart completed catalog publication, but later OOM-killed the target-plan graph's
`__complete` process after its handoff was accepted. The surviving metrics summary predates that
completion, and graph completion writes metrics before attempting the optional report renderer.
Interchange metrics retained every verified handoff and outcomes tree until all publication events
had been processed. It now extracts only closed-dimension accounting facts in a separate scope,
releasing each payload before verifying the next event. Coverage, unit and gap counts, retryability,
publication deduplication, durations and integrity failures retain their existing meaning. Every
distinct publication event still performs the real verification; no cross-event outcome trust cache,
gap truncation or resource-limit increase is introduced. Lifetime regressions cover two and eight
publications and check both handoff and gap-tree release, exact metrics and between-event tampering.
Publication acceptance remains distinct from Dagster graph success; the failed graph is not promoted.

Managed publication still verifies new evidence. Each completed job instance writes its declared
`Job.produces` `Artifact` outputs (`src/appsec_review/jobs/artifacts.py`) into a private
`jobs/<job-id>/<instance>/attempt_<NNNN>/out/<artifact_name>/` tree, fsyncs newly written payloads
and directory entries, seals files (`0444`) and directories (`0555`) read-only under
`appsec-review/immutable-directory/1`, writes `status.json` (`appsec-review/instance-status/1`), and
atomically promotes the `current` symlink. Directory-clump `Artifact` outputs (`kind="dir"`)—such
as `CODEQL_DATABASE` (`codeql_database`, `appsec-review/codeql-database-dir/1`), `BUILD_WORKSPACES`
(`build_workspaces`), and `SANITIZER_BUILD_WORKSPACES` (`sanitizer_build_workspaces`)—are sealed in
place without per-file directory-manifest hashing, per-job glob-claim walks, or whole-database
directory copies, and without database file-count or byte-size caps. Indexed SQLite shards
such as `SANITIZER_BUILD_INDEX` (`sanitizer_build_index`, `appsec-review/retrieval-index/2`) are
consolidated into `INDEX_MANIFEST` (`index_manifest`, `appsec-review/retrieval-manifest/2`) by
`job_review_data_indexing`. When `first_party_managed` admission is enabled, an authenticated
admission record (`appsec-review/admission/2`) is also issued outside the review run's mounts under
`runs/metadata/evidence-admission/`. The local authentication key is private to the application;
it is not target evidence and must never be exported to workers or committed.
Target-independent metadata is not managed evidence; its publication reports
`ADMISSION_NOT_APPLICABLE` and retains strict verification.

Managed consumers authenticate the record, check run/producer/target/configuration bindings and
`current/out/` output availability, and use admitted shard/receipt summaries instead of repeating
whole-payload hashes and SQLite validation. Writable accepted payloads, unavailable
outputs, authentication failures and changed bindings fail consumption. Legacy evidence without
a record remains strict; managed inventory requires explicit re-admission of legacy producers.
Within one operation, exact unchanged configuration bytes may reuse their decoded policy and
digest, and the latest exact admission bytes plus the current authentication key may reuse HMAC
validation. Each cache retains at most 1 MiB of document bytes. Current bytes, configuration pins,
private-key custody, and output availability/permissions are still checked;
returned policy and record objects cannot mutate the cached proof. Independent operations start
without either cache.
Unit execution resolves only declared `Job.consumes` `Artifact` inputs from upstream `current/out/`
instances (`resolve_artifact_inputs` in `src/appsec_review/runtime/artifacts.py`) and restores
authenticated upstream admissions before input validators and the handler read accepted evidence.
Named shard consumption carries its known content pin through provenance recording instead of
rediscovering it by hashing. A pin alone never grants managed trust. Inventory keeps one validation
scope through authenticated enumeration and artifact checks; strict mismatches remain named audit
violations.
Standalone retrieval keeps one validation scope across `INDEX_MANIFEST`
(`appsec-review/retrieval-manifest/2`) resolution and shard loading;
that scope ends with construction rather than becoming a global trust cache.
Each retrieval query also has an operation scope, so multi-depth graph traversal does not hash
the same shard again at each depth. Queries inside an authenticated producer/consumer operation
reuse that admission. A standalone query without such admission verifies the shards it opens;
a previous query's digest cache does not authorize the next query or hide an intervening mutation.

At the gather point (`job_review_data_indexing`, extended with `DOCUMENT_NAVIGATION` at
`job_document_issue_analysis`), `VALIDATION_SNAPSHOT` (`appsec-review/validation-snapshot/2`,
`src/appsec_review/storage/validation_snapshot.py`) seals a per-file validation map
(`FileValidationRecord`: path, resolved path, SHA-256, size, `mtime_ns`, `ctime_ns`, `dev`, `ino`,
`mode`) plus pre-verified shard, manifest, handoff and configuration records. Every post-gather
Python job process (`JobContext.validation_snapshot_copy()`), worker thread
(`PublicationThreadPoolExecutor` / `ValidationContext.copy()`), `RetrievalCore`, and MCP session
(`OperatorMcpAdapter` / `RetrievalMcpAdapter`) receives an independent `dict` copy over frozen
records, verifying provenance via O(1) stat-stamp checks without shared-lock contention or
first-principles re-hashing while failing closed on tampering.

The snapshot holds only the identity of each accepted handoff (job, attempt, path, SHA-256 and small
fields), not its result data. When a job needs a handoff's data, it is rebuilt from the attempt's files
and must have the recorded SHA-256; a changed or missing file is refused. Rebuilding is repeated for each
use, so that no process keeps the results of all jobs in memory.

A run that already has a `validation-snapshot/1` file can continue: the file is still read, its embedded
handoff data is skipped, and handoffs are checked in the same way. It isn't rewritten. A snapshot of any
other version, or one that can't be parsed, is not used; jobs then check the files themselves, as they
do before the snapshot exists.

Building the snapshot reads the index shards side by side
([worker count](job-tuning.md#pools-for-tools-sqlite-files-and-containers)) and doesn't hash a shard again that this job has already
verified, or that has a [receipt](../architecture/indexing-and-query-reuse.md#shard-validation-receipts) for its current file
stamp. The snapshot has the same bytes for any worker count.

Managed inventory accounts for accepted publications rather than walking arbitrary scratch.
Its report says `audit_scope = "accepted_publications"` and `scratch_audited = false`; those are
assurance limitations, not evidence that scratch is clean. Strict inventory retains customer-run
auditing and excludes application-reserved supplied CodeQL staging paths before traversal.

Catalog package publication assembles once. An authenticated projection binds the complete
package set and manifest to the accepted input manifest and assembly rule. Serialized validation
checks that projection, schemas, byte identities and membership independently, without calling
assembly. Recomputing package and manifest hashes cannot authorize changed retrieval grants,
evidence, context or coverage gaps. A missing projection requires strict re-admission.

## Operator-declared releases

Prebuilt target binaries have a distinct bounded intake-to-artifact-index-to-scanner path, including
when the language build publishes no build receipts. Target-relative paths resembling provisioned
tools remain customer content. Their delivery status is explicitly unknown unless established by
another contract; indexing them does not invent build success or prove that they are shipped.

Generated source that exists only in an accepted build workspace has a separate AST input lane.
It selects bounded source entries from verified build receipts/manifests rather than enumerating
workspace trees, applies delivery scope before reading bytes, and detaches selected customer source
into read-only run custody. Explicit generated logical paths and `source_backing` provenance
distinguish these sources from the target checkout. AST and priority locations retain that backing;
retrieval verifies its run, target, origin, canonical artifact, size and digest before resolving
lines, without falling back to a coincidentally named target file. When language builds are enabled,
AST waits for their accepted outputs; source-only graphs do not acquire a build prerequisite.
This does not infer shipping from a file's directory or generated origin, and unknown delivery
remains a named gap. Fixture and real-parser acceptance of this added lane remain separate gates.

The deployment owner assigns real opaque release IDs in `[review_policy.releases]`. A capacity
overlay may set any ID in that table for its host (`review_policy.releases.*`; every other
`review_policy` key is still refused), and the overlay's layer hash covers it. Do not derive IDs
from installed files, source trees, Dockerfiles or tool manifests. The loader applies one default,
and only when no layer declares the ID: `build_toolchain` becomes the image ID that the host pins
bind to `[jobs.job_project_build.settings.profiles.native]`, so it changes when that image is
rebuilt and re-pinned. That is the host's pinned observation, already frozen in the resolved
configuration, not a fingerprint of an installed payload. `platform` and `validation` have no
derived default and are declared; with no native build profile configured, `build_toolchain` stays
missing. A declared value in the base file or the overlay always wins. The resolved configuration
records each ID under `configuration_release_sources` as `declared` (with its layer), `derived`
(from the host-pins layer, with the setting and image tag) or `undeclared` (with the reason).
Changing supplied software without changing its declaration is a platform release-management
risk, not a customer review check.

A missing required ID never enables fallback hashing. What it does depends on the consumer:

| Consumer | Required IDs | Effect of a missing ID |
|---|---|---|
| Build iterations (`jobs/build_iterations.py`, every language-build unit) | `platform`, `build_toolchain`, `validation` | No build is dispatched: the unit gets a `BLOCKED` receipt naming `missing release evidence: <ids>`, and its dependents are blocked. The literal value `undeclared` counts as missing. |
| Recipe replay (`jobs/build_recipe_replay.py`) | `job_project_build` when declared, otherwise `platform`; and `validation` | The replay is refused with `missing_release_identity`. |
| Derived dependency images (`container_runtime/project_images.py`) | `platform`, `build_toolchain` | No image reuse: the image is built again and the manifest records `missing_release_identity`. |
| Project probes, accepted image repairs, isolated language-build checkpoints | `platform`, `build_toolchain`, `validation` | No reuse: `CHECKPOINT_MISSED` with `missing_release_identity`, then the ordinary bounded path. |
| CodeQL database checkpoints | `platform`, `build_toolchain`, `codeql`, `codeql_runner`, `extractor_<language>` | No CodeQL reuse: the lookup is a miss with `missing_release_identity` and the database is created again; a selected predecessor database is refused. |

| Component key | Responsibility |
|---|---|
| `platform`, `validation` | Application implementation and evidence validation contracts |
| Job ID, when assigned | Job-specific implementation overriding the general platform declaration |
| `build_toolchain`, `codeql`, `codeql_runner` | Build environment, CodeQL distribution, supplied runner |
| `extractor_<language>` | Installed extractor used to create a customer database |
| `query_<language>_<query_id>` | Independently reusable query profile |
| `export_<language>` | Supplied graph export pack and runner contract |
| `graph_catalog`, `graph_columns`, `graph_normalizer` | Graph classification, column contract and normalization |
| `codeql_normalizer` | SARIF observation normalization, separate from database/query production |
| `jvm_instrumentation`, `wasm_instrumentation` | Supplied language-family instrumentation contracts |
| Tool ID and `rules_<tool-id>` | Static scanner adapter/runtime and supplied rule bundle |
| `target_documents`, `feed_publisher` | Target-document parsing and reference-feed publication |

Derived dependency-image reuse requires `platform` and `build_toolchain`. Image manifests and
tags are run-private, and recipe identity includes only those relevant declarations, target
dependency hashes and effective recipe settings. Generated platform Dockerfiles are not hashed;
`dockerfile_sha256` is null. Availability of an unchanged baseline image is not a cache hit or a
saved build. CPP checkpoints require `platform`, `validation` and the applicable `tool-native-cpp`
or `tool-infer` declaration. Artifact scanner checkpoints require `platform`, `validation` and
their tool declaration (built-in inspectors require only the first two).
Project probes, accepted image repairs and language-build checkpoints require `platform`,
`build_toolchain` and `validation`. Their cache namespaces are run-private; matching recipes alone
do not authorize reuse across runs or targets. Probe keys also bind capture mode, limits and
applicability, and target intake integrity is checked before an early probe hit. Missing declarations
emit `CHECKPOINT_MISSED` with `missing_release_identity` and execute the ordinary bounded path,
subject to the separate builder prerequisite below. That holds for these checkpoints only: the
build-iteration controller that dispatches language-build units refuses to dispatch when one of
the three is missing (see the table above). Language-build keys bind relevant releases;
unrelated query-pack declarations do not invalidate these build checkpoints.
CodeQL also supports explicit [preinstalled runtime declarations](codeql-analysis.md#explicit-preinstalled-runtimes)
binding source image, accepted build image, effective user, CodeQL/runner releases and inspected
runtime image ID. This is distinct no-build provenance, not reuse of a historical derived-image
manifest. An environment named by a declaration must match exactly one declaration for the
effective user or fail. An environment no declaration names follows
`preinstalled_undeclared`: `"fail"` (default) refuses it, `"derive"` (shipped) uses bounded
preparation. An absent mapping preserves bounded preparation.
An explicitly declared runtime whose image is absent refuses; `"derive"` does not repair or
override that declaration. An ID-only daemon match establishes local presence, not how the
runtime was built or whether its separate release/signature requirements have been met.
An explicit ordinary-only `runner_source = "application"` mounts the fixed current platform
wrapper read-only rather than mislabeling an older wrapper inside the image. Its declared release
and source mode participate in provenance and identity; there is no arbitrary host-path option
or native mount-grant exemption. Execution reservations, protected target/build inputs and
cleanup remain unchanged.
SARIF observation publication binds `codeql_normalizer` as well as its normalizer schema;
changing that declaration selects a new observation shard without invalidating databases or
queries. Normalization still computes and independently validates its output rather than treating
an existing shard as permission to skip computation.
Document-issue ledger reuse requires its job-specific release (or `platform` fallback) and
`validation`. Its material key binds those declarations, schema, accepted inputs and settings;
missing declarations skip lookup and report `missing_release_identity`. New computation still
publishes an attributed receipt, and eligible reuse still verifies target-source resolution.
Release selectivity at the identity level does not establish cross-run reuse. A run's configuration
and releases remain immutable; a query-release change requires a new run, whose run-private
database cache is distinct. The CodeQL query compile cache is the one cross-run exception: it is
shared by runs with the same user and declared CodeQL release, and holds only compiled
repository-owned QL ([cache](codeql-analysis.md#query-precompilation)). The opt-in predecessor path below supports query-release-only changes
through a new frozen run. Fake-tool acceptance covers destination `JobRunner` execution and
finalization, accepted import provenance, zero new DB launches, fresh queries under the new
declaration and subsequent query reuse in both modes. Real retained-data import and production
performance remain unverified and require separate authorization. Changing an in-memory policy
inside an existing run is not a valid way to demonstrate that gate.

## Scheduling and limits

CodeQL topology is `plan.inventory` -> `execution.scopes` -> `acceptance.publish_handoff`.
Within `execution.scopes`, a completed database makes its queries and export ready immediately;
normalization follows each query. Resource eligibility still limits when ready work can execute.

Host-metadata leases account for configured CPU, container memory including its 1024 MiB
overhead, staging memory and I/O slots. They record process-start identity and tracked containers.
An unconfirmed container death or failed cleanup retains a quarantined reservation. Reconciliation
requires explicit confirmation, not PID absence alone. Operational producer/admission failures
remain named scope gaps; integrity and configuration failures remain fatal.

Review publication contexts also bind generic scanner, build, capture-secret-scan and CodeQL
inventory execution to the same host ledger. Reservations include preparation and close-out.
Nested launches cannot exceed or outlive the enclosing reservation; concurrent nested launches
serialize rather than each spending its parent's allocation. Platform-maintenance calls outside
review contexts are separate operator work and are not a claim of whole-host accounting.

The image-builder client is selected only by frozen `review_policy.image_builder` configuration,
with an explicit operator `project_id`. Without it, and without native execution, a required
image miss is built with the local `docker buildx` client outside resource admission. Under
native execution without a builder it remains `derived_image_preparation_unavailable` before
staging or daemon mutation. An eligible declared
prepared image or valid uncustomized baseline remains usable; a baseline never substitutes for
required dependencies. Project dependency/repair Dockerfiles and offline CodeQL layering retain
their required semantics through the configured backend rather than an unbounded Docker client.

The Linux Unix-socket protocol is `appsec-review/bounded-image-builder/1`. It requires an
operator-private endpoint and authenticated peer UID, a bounded JSON request/response exchange,
and fresh request nonces. Each build binds tenant, project, run, target snapshot, recipe, declared
builder release, private context and output tag. The service must implement `prepare`, `start`,
`status`, `cancel` and `cleanup`; each response repeats the binding and stable worker ID/start
token. In the default `resource_mode = "bounded"`, before target staging, `prepare`
must report private custody and positive, enforced CPU
quota/period and memory ceilings for both worker and fixed host overhead. It must not execute
target instructions until `start`. Image input aliases and output tags are namespace-private;
the service must not pull images or expose a Docker control socket to target build instructions.

The explicitly approved alternative is `resource_mode = "concurrency_only"` in **both**
`[review_policy.image_builder]` and `[image_builder_service]`, with `max_concurrency = 1`.
It removes builder-specific CPU/RAM caps for both worker and host helper groups; it does
not change scanner, Dagster, native-execution or aggregate host limits. Kernel proof
requires those builder groups to have `cpu.max = max` and `memory.max = max`, records
inherited ancestor limits separately, and still proves effective zero swap. Receipts
declare the mode and null builder CPU/RAM ceilings, never pretend bounded enforcement.
The client rejects a receipt from the other policy. Deadlines, bounded protocol/output,
authenticated run grants, durable sole-slot admission, cancellation, independent cleanup,
private custody and builder/native engine interlock remain unchanged. An uncertain worker
continues occupying the sole slot across restart.

Default concurrency-only build admission reserves the action budget remaining after the persistent
host reservation, including staging, rather than advertising a small bounded worker.
These are scheduling reservations, **not usage guarantees or kernel CPU/RAM caps**.
The persistent lifetime reservation is not dropped or exempted: an eight-CPU CodeQL
action still cannot coexist with a one-CPU persistent service inside an eight-CPU
action budget. Retire that independently verified lifetime before such actions, or
obtain an explicitly approved satisfiable lifecycle arrangement; raising budgets or
silently freeing reservations is not a remedy.

The explicitly commissioned alternative `lifetime_domain = "engine"` retains a real
persistent control lease in a separate root-controlled ledger inside the existing
2-CPU/2-GiB engine envelope, alongside a counted baseline for all existing engine
consumers. The client and service must both select it; the service additionally
requires exact typed `engine_domain` and dedicated `docker_helper_scope` declarations.
One build reserves the whole action budget including staging. A subsequent 8-CPU action
does not delete, migrate or borrow the control lease: that lease remains counted until
independently verified actual shutdown, and the baseline remains reserved afterwards.
This intentionally replaces retire-before-CodeQL only in the new explicit mode.
Unknown/non-engine consumers and insufficient engine memory headroom fail closed.
Application/controller work stays separately capped and accounted in the service
domain. See `deploy/dagster/native/README.md` for the separation and commissioning gates.
Offline policy/admission tests do not certify physical coexistence or service capacity.

**TODO (deferred, not verified):** measure workloads and tune per-build CPU/RAM caps.
One unbounded build can exhaust available memory or contend with services; concurrency
one alone is not protection against OOM. Host ceilings are inherited ceilings, not
proof that a builder has unlimited host capacity. This policy does not itself commission
an engine, BuildKit image, Skopeo, private service/grants or isolated package egress.

The shared host ledger reserves worker plus host CPU/RAM and staging memory before preparation,
tracks build intent before contacting the service, and limits aggregate concurrent builds.
Client exit, timeout or launcher death cannot release a build reservation. Only independently
confirmed `CLEANED`, `work_stopped=true` and `context_released=true` release it. Unknown/rebound
workers retain quarantined reservations, including after owner exit; reconciliation additionally
requires explicit confirmation for every recorded build. Required output images must survive
worker cleanup. A successful terminal names its immutable output image ID; both resolvers compare
local image inspection with that ID before publication, and cache receipt verification requires
the same ID. A stale tag or a success response without a result ID is not accepted.
Bounded diagnostics and preparation/execution/cleanup receipts are retained under
`data/orchestration/image-builds/`; private contexts stay under metadata
`bounded-image-contexts/<namespace>/<build-id>/`. Cache reuse verifies the successful run-bound
receipt and declared releases without hashing supplied platform payloads.

Example contract (not enabled by default):

```toml
[review_policy]
project_id = "operator-project"

[review_policy.image_builder]
endpoint = "/run/user/1000/appsec-builder/control.sock"
tenant_id = "operator-tenant"
release_id = "commissioned-builder-release"
resource_mode = "bounded"
cpu = 1
host_cpu = 1
memory_mb = 4096
host_overhead_mb = 512
max_concurrency = 1
cleanup_timeout_seconds = 60
```

The backend implementation is available as
`python -m appsec_review.container_runtime.image_builder_service --config <operator-TOML>`.
It is **not commissioned or enabled by this change**. The typed service configuration is separate
from frozen client policy: `[image_builder_service]` defines private endpoint/journal paths,
declared worker/Docker/Skopeo releases and immutable worker image, native daemon/cgroup paths and
bounded execution settings. `[[image_builder_service.grants]]` authorizes an exact UID,
tenant/project/run, target snapshot, namespace and client/service context root.
`[[image_builder_service.images]]` allowlists local aliases, immutable image IDs and operator
release declarations. Neither target instructions nor request fields can create those grants.
Project-to-CodeQL layering and project repairs may also consume exact immutable outputs from
earlier successful builds recorded in the private service journal. These require confirmed
cleanup, released contexts, matching tenant/project/run/namespace and service release, and bound
worker/result proof. Dockerfile alias validation and OCI input staging use the same authorized
input map. Unknown, cross-run, failed, quarantined or legacy outputs without that proof are not
authorized; newly built images do not require editing the frozen static allowlist.

`[image_builder_service.admission]` requires the shared `metadata_root`, its non-root `uid`/`gid`
and a fixed `lease_id`. The supplied `--reserve-lifetime` command records the service's persistent
host reservation in the action admission ledger by default (or the explicitly selected
root-controlled engine-domain ledger) before startup; normal service startup verifies
that real reservation and each client's matching active build reservation. `--reconcile-admission`
uses the private service journal to match the complete build binding, endpoint, worker generation
and service contract before clearing abandoned client leases. Missing, unknown or rebound work,
and unrelated quarantine reasons, remain reserved. `--release-lifetime` requires independently
verified end of the reserved daemon/service work; stopping only the client or service process is
not sufficient. The operator helper preserves the non-root ledger ownership rather than replacing
it with root-owned files.

The persistent reservation is one CPU and 512 MiB, even while idle. In bounded mode,
active clients conservatively
retain their existing worker-plus-host reservation as well: an ordinary build therefore reserves
three CPUs and 5,632 MiB in total including staging, although its worker/host execution caps remain
one CPU/4,096 MiB and one CPU/512 MiB. This deliberate extra reservation reduces available
headroom; it does not increase any execution limit or exempt idle daemon costs.

The service persists intent and request identity before external effects, keeps uncertain work
admitted across restart, and reconciles abandoned owners independently. Its worker uses locally
installed images through OCI layouts and verifies a freshly exported/loaded output identity.
An allowlisted base cannot authorize an implicit remote `FROM`, `COPY --from` or external
Dockerfile frontend. Package-network recipes additionally require an operator-provisioned
isolated egress proxy/network; they cannot gain Docker control access. Unsupported or ambiguous
recipe syntax fails explicitly, never by substituting a base image.

This driver requires native, verifiable Linux daemon/process/cgroup topology, a sandboxed
rootless BuildKit worker and independently capped host overhead in bounded mode
(explicit uncapped-group proof in concurrency-only mode). Translated Docker Desktop
context mappings are rejected. Existing Docker availability or CPU affinity does not satisfy
these prerequisites. Operator config, socket parents and journals require private custody.
Client and service must share the exact mount, PID and user namespaces, and authorized
`client_context_root` must equal `service_context_root`. This is native same-namespace support,
not compatibility with the existing containerized `/opt/app` client and WSL/native translated
paths. The explicit [native operator](../../deploy/dagster/native/README.md) implements the
same-namespace restricted-broker path; translated mappings remain unsupported. Deployment still
requires a separately approved arrangement satisfying these restrictions. Native fake-service
acceptance cannot clear that gate, and simply removing the checks is not an acceptable mapping.
The driver also permits only its worker/proxy on the configured engine during a build and loads
the resulting image into that engine. Client result inspection and later execution must see that
same immutable image. An ordinary review container overlapping a build on that engine is
rejected, not implicitly exempted. Any future higher-I/O or parallel deployment must preserve
builder/executor engine exclusivity or obtain separately validated integration; raising budgets
alone does not establish a compatible topology or safe scheduling.
No service, daemon, network, proxy, image or cgroup is provisioned by configuration loading.
Fixture evidence cannot establish real enforcement, isolation or cleanup; provisioning and
real-backend acceptance still require separate authorization and evidence.
Until then, equal-coverage and next-run gates involving required derived builds remain **blocked**;
named preparation gaps do not satisfy those gates or authorize reduced target coverage.

The checked-in `[review_policy.resources]` defaults (`cpu = 12`, `memory_mb = 16384`,
`io_slots = 6`, `staging_memory_mb = 512`) size host-governor admission for multi-action overlap
(for example two ordinary 4096 MiB CodeQL actions requiring 11264 MiB including container overhead
and staging, or parallel static scanners), while staging resource lease files lock-free via
`.tmp -> os.replace` (`runtime/resources.py`) and scheduling ready intra-job units concurrently in
`UnitExecutor` (`runtime/units.py`). Complete
backend/cleanup/reconciliation commissioning remains a rollout gate; fixture admission does not
establish available production capacity.

A capacity overlay may set `review_policy.resources.*` for one host. The checked-in
[`test/acceptance/prod-capacity-overlay.toml`](../../test/acceptance/prod-capacity-overlay.toml)
sets `io_slots` and the Dagster `scanner` pool to 4. The checked-in value of both is now 6, so this
overlay lowers them. The admission ledger is shared across runs on the host and
admits against the lowest limit among active leases, so one run with the overlay holds
a concurrent run without it to four slots. A scanner's admission wait has its own limit
(`admission_timeout_seconds = 3600` in `containers/runtime-policy.toml`) and does not count against
the tool's `timeout_seconds`;
an admission timeout is a named gap. With the image builder service enabled, overlap with a build on
the same engine is still rejected regardless of `io_slots`, and a native operator contract must
declare the same budget.
Persistent service/daemon overhead also consumes the aggregate budget while the service is idle.
[`test/acceptance/smoke-capacity-overlay.toml`](../../test/acceptance/smoke-capacity-overlay.toml)
takes the same `io_slots` and `scanner` values and raises `review_teams` to 8 for smoke-target
reviews on the 24-CPU review host; the same shared-ledger rule applies to it.
The checked-in budget is 12 CPUs, so an eight-CPU export-compilation action still fits beside one CPU
held for that lifetime. On a host whose configuration sets the budget to eight CPUs it doesn't fit,
and the action cannot be admitted while the service remains alive.
An admission timeout is missing coverage, not successful compiled analysis or an equal-coverage
performance result. The operator must resolve this configuration conflict before rollout using
separately authorized capacity or a verified lifecycle arrangement that actually stops the
reserved service/daemon work before those actions. The code does not silently reduce the profile,
exempt service overhead or increase production limits; process exit alone cannot release an
uncertain daemon reservation.
Feasibility must include the compiled action's 9,728 MiB runtime/staging peak plus the persistent
baseline and any separately charged proxy/daemon costs. A permanently infeasible request must
fail explicitly rather than enter an indefinite scheduling wait. A smaller synthetic
commissioning workload fitting the envelope does not establish compiled-review readiness.

## Explicit predecessor database reuse

`review_policy.predecessor_databases` is an opt-in, DB-only import from a completed
`job_codeql_analysis` run in the same operator-owned run store (`src/appsec_review/codeql/predecessor.py`,
schema `appsec-review/codeql-predecessor-import/1`). `locate_predecessor_databases` resolves
`CODEQL_DATABASE` (`codeql_database`, `kind="dir"`, `appsec-review/codeql-database-dir/1`) directory
clumps under `jobs/job_codeql_analysis/<instance>/current/out/codeql_database`. Both frozen
configurations must authorize
the same tenant and approved first-party project, assurance mode and target snapshot. Current
scope material, execution limits, environment and required component release declarations must
produce the same database identity. A missing declaration or incompatible selected scope fails
before scheduling; it never silently substitutes a fresh database build.

Configure `review_policy.store_authorization` with `tenant_id` and absolute `runs_root` in both
runs. In the new run, `predecessor_databases` requires the prior `run_id`, exact
`handoff_sha256` and an explicit `scope_ids` array, with a 4 MiB aggregate metadata bound and a
600-second operation timeout (artificial per-database file and byte caps are retired for AAA scale).
Metadata bounds must fit the configured staging-memory reservation with parsing overhead. This is
not a global or cross-tenant database cache.

The ready coordinator verifies the source run's frozen configuration, accepted summary and
selected `CODEQL_DATABASE` clumps. A shared CPU, staging-memory and I/O reservation covers import.
Detached, read-only copies are staged before publication under current-run scope paths; compatible
existing destinations are recopied, not trusted as potentially writable hardlinks. Copy failures
remove staging. A retry verifies the source and every destination again; an incomplete selected
checkpoint cannot trigger a fresh producer. The `CODEQL_PREDECESSOR_IMPORT` artifact
(`appsec-review/codeql-predecessor-import/1`) binds both configurations, source summary,
project/tenant, target and selected material identities, and is retained in the new result.

No prior queries, SARIF, exports, guidance or platform payloads are imported. Queries execute
under the new frozen declarations and keep their independent query checkpoint identities.
The `codeql.predecessor_import` span records actual verification/copy work and its reservation.
Code and fixtures do not authorize importing retained real-run data or demonstrate production
import performance; real-operation acceptance remains separate.

## Metrics and comparison

The existing pipeline log receives correlated operation start/completion records, bounded work
counters and process resource observations. Parallel tool invocations use `tool_invocation_id`;
run, job and attempt identity remain part of correlation. Counter updates are synchronized.
Log append reads a bounded tail rather than reparsing its complete history.
`event_count` and `event_counts` both describe deduplicated records; `raw_event_count` and
`raw_event_counts` describe the input log before lifecycle deduplication. Missing or conflicting
lifecycle terminals make accounting explicitly partial, rather than creating zero-duration work
or pairing ambiguous parallel starts and completions by arrival order.

Process CPU/I/O spans are inclusive and must not be added across overlaps. Unavailable child CPU,
physical I/O, peak RSS, model tokens or cost stay null with an explanation, not zero. Work counters
describe instrumented boundaries, not an inferred whole-host total.
`platform_work` distinguishes explicitly recorded zeros from absent instrumentation: absent
platform hash/scan counters are null with `platform_counters_not_emitted`, not assumed zero.
This is separate from the unconditional exclusion policy and from fixture deny-guard evidence.
CodeQL target staging, zero-copy read-only database mounting (`database_source` via
`_stage_readonly_database_mounts`, recording `database_storage = "readonly-clump-bind"` without
whole-database directory copies) and export preparation have separate correlated preparation spans
before execution. Their counters record only small metadata wrapper copies; heavy `src.zip` and
`db-<lang>/default/*` relation directories are bind-mounted read-only from the scope's immutable
`CODEQL_DATABASE` (`codeql_database`) clump, and supplied export packs are neither walked nor
fingerprinted.
Preparation records bind the exact `scope_id`, query profile where applicable and
`tool_invocation_id`. Nested preparation inherits its action's `resource_lease_id`, linking the
work to eligibility/admission/release records without relying on concurrent log order.
Aggregated `resource_spans` retain these links and each span's work counters.
Spans also carry thread-scoped CPU/off-CPU time, context switches, block operations, syscall
counts, sampled thread states, closed-vocabulary sub-phase timings and periodic
`OPERATION_PROGRESS` records (see
[telemetry architecture](../architecture/telemetry.md#operation-spans-progress-and-phases)).
All of these attach to an active operation span, so the operation-telemetry comparison, which
replaces `operation_span`, disables them too: they are inside its measured overhead and its 5%
threshold. Their designed budget is one `getrusage` and one thread-clock read per span boundary,
two clock reads per phase, at most 32 × 2 small `/proc` reads per second for sampling and at most
one progress record per span per minute. That budget is a design bound, not a measured result;
the earlier 4.290% comparison below predates this instrumentation and has not been remeasured.
The performance acceptance comparison accelerates the cadences to a 1.0 s progress interval and a
0.1 s sample interval (from the 60 s / 1 s defaults) so heartbeats and sampling run inside its
few-second workload, and records them as `sampling_intervals_seconds` in
`telemetry-comparison.json`. It also checks the run-metrics/7 `operation_progress`,
`operation_hotspots` and span `phases`/`expected`/`thread_states`/`progress_count` shapes, and that
the sections are empty when the instrumentation is disabled.
`resource_admissions` retains per-lease queue delay and scope/profile for admission and timeout;
an action that times out before admission has no execution span. Missing legacy fields stay null.
Shared-object streaming publication also records its actual copied byte/object counts. These are
logical copy counts, not physical storage I/O or a count of successfully admitted outputs.
`custody_alias_objects` counts completed alias replacements using that publication's freshly
detached copy. It is separate from copied bytes/objects and never counts reuse of a producer inode.

The three-repeat warm trace fixture compares prior per-open strict target-shard verification
with operation-scoped verification while requiring identical results and gaps. Both measured
batches reduced hashed objects from 16 to 8 and bytes from 917,504 to 458,752. The initial medians
were 40.14 ms versus 42.43 ms; after removing redundant canonical-root resolution they were
44.29 ms versus 43.49 ms. Individual samples and both batches remain in the validation evidence.
These small, noisy component measurements do not establish the 50% lifecycle-overhead target,
the CodeQL non-regression gate, or a production speedup.

Historical stage intervals are not matched benchmark trials or function attribution.
The retained package task was 1,836,099 ms and scanner-correlation transformation was 91,406 ms.
Do not infer speedup by adding overlapping intervals or treating logical hardlink bytes as disk
occupancy. Controlled comparisons must state workload, coverage, resource limits, cache state,
repetitions and unmeasured dimensions. No end-to-end production performance claim follows from
fixture results.

The latest six-graph intake/catalog/index/package fixture preserved all package membership,
resolving evidence and 99 coverage gaps. Three alternating samples per mode gave medians of
23.176 seconds strict and 27.239 seconds managed: managed was 17.529% slower, so the fixture's
50%-reduction flag was false. Exact-byte admission metadata reuse passed causal regressions,
but does not establish a lifecycle speedup. Handoff-publication medians remained 1.467 seconds
strict versus 3.701 seconds managed; these inclusive spans do not isolate copy time.
Grouped fresh-inode detachment removed five redundant copies totaling 540,672 bytes per managed
trial: 112 logical copies and five custody aliases remain, versus strict's 21 copies.
Copies cannot be removed solely
because a file is read-only or has one link: those facts do not exclude surviving writable handles.

A separate earlier six-graph telemetry comparison measured 4.290% overhead, meeting its fixture
5% flag on that earlier source state. Neither measurement establishes the historical
validation/accounting/package-overhead target or equal-coverage fresh-CodeQL non-regression.
Those gates remain unestablished, not passed and not failed historical comparisons. Stores were
fresh, host filesystem caches uncontrolled, FTS disabled and all tool/model work synthetic.

Rollback selects strict customer-evidence assurance and, if necessary, conservative scheduling.
It must never restore supplied-platform payload fingerprints or silently truncate package counts.
Apply that selection only to subsequent runs using explicit versioned configuration/code; never
rewrite an existing run's frozen policy or topology. Managed-admitted evidence needs strict
re-admission before strict reuse, or recomputation if verification cannot establish correctness.
Retain original receipts and logs. Native rollback stops new admission and only exact owned
processes; independently confirm descendants/container removal before releasing reservations.
Unknown work stays quarantined, and stopping the app does not release the persistent engine
baseline. An isolated native instance must not alter the existing Compose deployment on rollback.

The next-run performance goal remains unmet: the latest comparable fixture did not demonstrate
the requested reduction, and historical overhead and real equal-coverage CodeQL gates remain
unestablished. Later custody durability and native integration corrections have not been
remeasured. Passing fake lifecycle tests does not waive those gates or authorize a new review.
