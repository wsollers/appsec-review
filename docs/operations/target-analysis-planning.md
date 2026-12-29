---
title: "Target analysis planning operations"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_build_environment_analysis", "job_build_iteration", "job_language_build", "job_project_build", "job_target_analysis_plan", "job_target_catalog"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Target analysis planning operations

The planner runs after `job_target_catalog` and the enabled `job_build_environment_analysis`
producer in both `wave1_review` and `project_build_review`. Disabling the environment producer
transparently preserves the catalog dependency; an expected current producer is never optional.
Its accepted artifact is:

`runs/<run-id>/jobs/job_target_analysis_plan/default/current/out/analysis_plan_documents/accepted-analysis-plan.json`

Inspect `scanner_selections`, `scanner_non_selections`, `build_topology.executable_graph`,
`contradictions`, and
`coverage_gaps` together. A skipped or unavailable family is not evidence that the target is clean.
Mandatory baseline scanners remain selected whenever they have applicable catalog inputs;
otherwise their non-selection is explicit.

Model settings and worker count are centralized under `[jobs.job_target_analysis_plan.settings.model]`
in `appsec-review.toml`. Build-recipe inference is partitioned by language family, build system,
and deterministically required image profile, then executed through the configured bounded worker
pool. Every request composes the DevOps Engineer persona with a language-specialized Build Engineer
role and only the build units in that partition. Each request includes an image-profile allowlist;
each unit carries its required profile and a validator-derived command policy. Android applications
therefore remain Java-family work while requiring the Android execution image before the model
proposes a recipe.
For `native` C/C++ units, the pinned `audit-buildenv-cpp` image owns `CC=clang` and
`CXX=clang++`; the unit command policy publishes `image_environment` and `preferred_compilers`,
omits `gcc`/`g++` from `allowed_executables`, and normalizes/rejects `CC`, `CXX`, toolchain
redirection environment keys, and CMake/Make compiler-driver overrides so target host notes do
not produce `uncontrolled_compiler_resolution_or_override` blockers.
For .NET planning and image repair, accepted `PackageReference` or `PackageDownload` declarations
require `network_required=true` under the existing validator policy. The flag selects project-image
NuGet preparation; it is not evidence that a download occurred and does not control build-container
egress. The pinned SDK alone does not require dependency preparation or an additional SDK package.
The shipped configuration sets `provider = "claude-cli"`, which runs the operator-authenticated
Claude CLI (`inference/claude_cli.py`) with `--safe-mode --tools ""` and removes
`ANTHROPIC_API_KEY` and `ANTHROPIC_AUTH_TOKEN` from the child environment. Its input is the bounded
request assembled by the application. `provider = "anthropic-api"` selects the alternative
Anthropic Messages transport, which requires `ANTHROPIC_API_KEY`. The runtime stores exact guidance
and model identity beneath
`runs/<run-id>/data/guidance/<sha256>/`, and logs only hashes, identity, counts, duration, retries,
status, and token counts in the central log. Planning's recording boundary withholds sensitive
proposals and raw provider envelopes before recording. Repairs receive sanitized bounded errors,
not rejected raw output. The static environment and evidence boundaries redact credentials before
new artifacts or model context; sensitive additive evidence is withheld, not silently rewritten.

Recognized model-output errors, call timeouts, budget exhaustion and explicit abstentions produce
named gaps. When the model call of one group fails outright, that group becomes a
`planning_group_failed` gap and the other groups continue. A Copilot routing error, an active
cancellation and other unexpected errors propagate rather than being converted to success.
Nested proposal JSON types are checked against the published schema before recipe normalization;
malformed identities, profiles or argv values spend the same bounded repair budget, not an
uncaught type-error abort. Descriptor-backed recipe corrections still precede semantic validation.
For proposal/3, the single inference dispatch strips rejected messages, raw/rejected output and
exception chains before diagnostic retention. A recognized rejection is recorded and spends the
same finite call budget; the admission permit's final cancellation check still runs before repair.
Unexpected failures remain fatal, and global cancellation, orchestration deadlines and provider
teardown failures cannot become repair signals. Other response protocols retain their behavior.
A framework integrity failure—changed catalog bytes, escaped paths,
corrupt manifests, invalid baseline suppression, or an unverified index—fails the job and stops
downstream publication. Resume the same run after correcting the integrity problem; immutable
catalog and plan identities allow unaffected accepted jobs to be reused.

The accepted plan is directly retrievable from the `analysis` index through the bounded MCP tools.
No new glob, regex, SQL, shell, or filesystem endpoint is needed.
Typed consumers of `load_accepted_plan` record both the admitted handoff read and the exact
`analysis_plan_documents` payload read. A handoff grant alone does not grant payload consumption;
these observations retain the accepted artifact path/hash and do not imply citation.
The shared accepted-catalog reader likewise observes the catalog document and six child documents
as `catalog_documents`, against the consumer's declared input and admitted pin.

Prebuilt scanner inputs come from the accepted repository partition's `target_artifacts`, not
discovered build-unit records. Each planner projection uses the exact target-relative path and
hash for applicability while retaining the unchanged run-owned record under `intake`, including
its source identity and `target-artifact-intake/1` schema. These are intake candidates, not produced
build outputs or proven shipped artifacts. Projecting their metadata does not read binary payloads
or record `target_artifact_inputs` as consumed. Binary execution/analysis remains downstream.

The model sees only a bounded catalog summary (`appsec-review/target-analysis-summary/1`, written
as `catalog-summary.json` beside the accepted plan). Its bounds are integers in
`[jobs.job_target_analysis_plan.settings]`; a truncated summary is a named gap:

| Key | Default | Meaning |
| --- | --- | --- |
| `summary_max_items` | 10000 | maximum summarized catalog items; at least 1 |
| `summary_max_bytes` | 4194304 | maximum summary bytes; at least 1024 |
| `summary_sample_per_prefix` | 100 | sampled files per path prefix; 1 to `summary_max_items` |

`items_emitted` counts all retained summary records (including build units), not only sampled
files. Build-unit detail that the accepted catalog retains is shed before any illustrative record:
the descriptor package's repeated copy of its unit, then the largest descriptor documents and the
nested lists of build points (each list becomes a `<key>_count`), then the build points themselves.
One common per-unit byte ceiling applies, so small units stay whole. A reduced unit carries its counts
in `detail_omitted`, and `bounds.build_unit_detail_omitted` totals them. If identities alone still
exceed the bound, illustrative records are trimmed and counted in `bounds.omitted_records`. A bound
smaller than the required build-unit identities is rejected explicitly. The byte count describes the
final serialized summary. Trimming never mutates the accepted catalog; omitted descriptor documents
remain eligible for the existing bounded evidence inventory and request loop, whose omitted count
still names unavailable visibility.

Each planning request is also bounded by `max_request_bytes` and the model's input limit. A group of
several units over the bound is split. A single unit over it, or a request that outgrows it after an evidence
round, sheds the same detail in the same order from the model's copy, and each shed document is offered back
in `evidence_inventory`. If the provider rejects a prompt as too long, planning sheds more detail using the
reported token counts and retries, at most three times, before recording a `model_token_cap` gap. Validation always uses the
complete catalog unit. A group whose call fails outright becomes a `planning_group_failed` gap naming
its units; the other groups' accepted recipes are still published.

## Build-topology interpretation

**Source-integrated:** the accepted plan now carries
`build_topology.executable_graph` (`appsec-review/build-topology/2`). Its source/status boundary
and historical discovery evidence, including the initial Windows/canonical WSL source publication,
are recorded in the
[topology and bounded-iteration architecture](../architecture/build-topology-and-iterations.md).
Source integration is not deployment or a newly completed target review.

Keep three graphs distinct: `orchestration/topology.py` orders review jobs; the executable target
graph describes build ownership/product prerequisites; requests, receipts and selected recipe
revisions describe build attempts. Container-image packaging order is separate again.

The deterministic compiler in `jobs/build_topology.py` accounts for each catalog build unit as
`independent`, `contained`, `unsupported`, or `unresolved`. Literal CMake subdirectory/target/link
declarations and recursive Make `$(MAKE) -C` declarations can resolve ownership and cross-owner
edges; accepted driver/default-goal evidence is required. An Autotools fragment without its own
configure authority is not silently made standalone. Packaging markers identify drivers, not
every prerequisite. Contained children are represented without duplicating their owning build.

Edges use exact producer/consumer IDs and typed `requires_product` or `order_only` semantics.
Ambiguity, cycles, unsupported dynamic/conditional/included declarations, unresolved products and
external requirements are gaps, not invented ordering. The actual worker request keeps empty
component/scanner allowlists and requires an empty component proposal list. The bounded helper/API
contract retains nonempty proposals grounded in exact accepted component ownership and applicable
scanner paths, accepted component build systems and compiler-derived dependency relationships.
Foreign identities, another component's scope, non-derivable dependencies and cycles are rejected.
Explicit request allowlists constrain both new responses and complete-cache reads; the whole
catalog is not implicit authority to exceed them. Compatible component proposals can add advisory
scanner annotations but cannot alter ownership or the canonical build graph. Empty, all, subset
and reordered proposals/hints still use the same whole-bundle deterministic compiler, never model
native proof or scheduling authority. Every nonempty graph also records
`incomplete_dependency_discovery`; an absent edge is not proof of independence.

Acceptance recompiles the graph from the exact catalog/accepted declarations and rejects a
different graph. Old graphless plans require replanning. The source fingerprint, recipe revisions,
markers, descriptor evidence, ownership and variant/product identities remain resolving inputs;
a model cannot replace them with a plausible-looking graph.

Immutable observed variant fields are `configuration`, `target_arch`, `execution_role`, `linkage`, `toolchain`, and
`abi`. Explicit `[jobs.job_project_build.settings.variants.<unit-id-or-family>]` entries may
supply facts not contradicted by accepted descriptors. Missing ABI/architecture facts stay
unknown; no filename, directory name, or default host guess resolves them. Product-dependent
readiness requires compatible resolved facts and verified producer bytes/interfaces, and unknown
variant fields prevent successful-node checkpoint reuse. These observations are separate from
selection intent and the exact recipe-bound refinement. Do not edit accepted graph bytes to
choose Windows/Linux x64 or a declared Android/iOS target. Preserve 32-bit declarations for
audit without selecting/building them; unknown SDK, deployment, device and hardware-generation
axes remain unknown.

Model/catalog-summary bounds control inference input, not compiler visibility into the reviewed
repository. They are not a reason to omit source files needed by a build.
Production materializes the complete target into one run-owned shared target/install generation;
it does not copy only the descriptors shown to inference.

## Proposal/3 evidence and immutable cache

The only response actions are `need_evidence` and `final`. Evidence requests name accepted
inventory paths and exact raw hashes, not commands. Each group receives a byte-bounded additional
inventory view with an explicit omitted count. UTF-8 evidence is additive, hash-verified and
scoped to the selected units' roots and their exact previously accepted descriptor documents,
including ancestor or sibling descriptors removed from the summary by byte trimming. Other units'
descriptors and merely catalogued out-of-root files are not admitted. Eligible omitted descriptors
count toward inventory omissions under the unchanged request-byte bound; both new reads and cache
replay enforce this scope as well as the explicit path grant. Unsupported encodings, sensitive content and missing source
custody cannot silently become proof. A final response accounts for every scoped unit with one
validated recipe or an explicit abstention. Hints name existing compiler fact IDs and never
change graph bytes. Summary trimming cannot replace the accepted whole evidence bundle.

`[jobs.job_target_analysis_plan.settings.feedback]` ships with at most 20,000 deterministic scopes,
2,048 units/scope, 16 calls/scope including repairs, 10 evidence rounds, 64 documents/request,
16 MiB/document, 64 MiB additive evidence/scope, 8 MiB/request, 4 MiB/response and an 1,800-second
internal scope deadline. The model worker pool is separately bounded. Calls, request/response/
evidence bytes, rounds, cache hits and elapsed scope time are recorded in accepted feedback
metadata; these are not compiler timings.
The model `retries` setting and the response-repair attempts can tighten the whole conversation
further: the call limit is the smaller of `feedback.max_calls` and the larger of `1 + retries` and
`1 +` the repair attempts. A granted response repair, or a retry after the provider rejects a prompt
as too long, can extend that limit. Calls to refusal fallback models do not use it up; the accepted
feedback metadata records them as `refusal_fallback`. Per-call timeout
also respects the configured model timeout and the remaining internal scope deadline.

Initial scopes are bounded by both unit count and the actual serialized, sanitized request
bytes, including guidance, allowlists and additional inventory. An oversized multi-unit scope
is deterministically bisected before inference; no units or evidence are dropped to make it fit.
The scope-count limit applies to the resulting partitions. A singleton over the request bound first
sheds detail from the model's copy, as described above. If it still does not fit, no call is made and
the gap `feedback_request_byte_bound` is recorded. Family,
build-system and image-profile isolation, whole-bundle compilation and configured worker/call
limits are unchanged.

Only complete, validated non-abstained finals are immutable cache entries beneath
the attempt's `out/planning_feedback_cache/`. Keys include source, whole bundle, environment, profiles, rules,
prompt/guidance/model identities and bounds. Invalid, exhausted or partial results cannot be
complete-success cache hits. Availability follows the
[environment lifecycle](build-environment-analysis.md), including stale optional prior evidence.

The target catalog and its child documents are each read up to 512 MiB. Plan documents are capped by
`proposal_bounds.max_artifact_bytes` (256 MiB shipped); topology evidence inputs and the canonical
graph are capped at 16 MiB. An accepted-refinement document over 32 MiB is stored in 16 MiB parts, up
to 256 MiB in total. The accepted-refinements index has a 32 MiB
pre-read/post-length bound, and canonical replacement is size-checked under
its lock. A refused replacement preserves the previous accepted pointer.

### R8 authoring, not a measured result

`test_actual_catalog_offline_feedback_replay` in
`tests/integration/test_build_topology_r8_feedback_replay.py` is an
explicitly selected **manual external-capture integration replay, authored NOT RUN**. Its
location under `tests/integration/` excludes it from implicit unit collection; it is not skipped
or replaced with a small synthetic
catalog. It pins the accepted full catalog/handoff/partition and all referenced intake documents,
295 units, the exact source SHA and each checkout's pytest root/config/package/venv binding.
It uses the real planner, publication, accepted reader and project selection/preflight with
scripted model and fake executor/image boundaries. The upstream retrieval manifest is an
explicit empty fixture boundary; only captured descriptor bytes are staged, not the full target.
These limitations remain recorded and cannot establish live or whole-target acceptance.

The genuine baseline is original `acf973f8a0d7ca78548ad619ba4b5691c5b93678`, never V1 or
a feature-disabled proxy. Its reader has no 16 MiB limit; neither its future outcome nor the
candidate's is measured here. Separate baseline environment/driver/import admission is required.
The provisional 120-second whole-feedback budget and all produced document sizes must be
measured in that future replay, not inferred from pytest or compiler timings. Missing or
mismatched actual capture bindings fail; synthetic input is not an R8 substitute.

The separate neutral **unit-level full-295 R8 driver proposal** is a session artifact, not this
manual integration-marked test or a recorded outcome. It must use each source's own root,
configuration, installed package, conftest/autouse fixtures and actual accepted intake. Loading an
external test with `-p` alone does not establish those fixtures: the telemetry fixture explicitly
returns for external paths. The proposal does not authorize baseline setup, collection or execution.
Its feedback script must be independent of compiler answers, report nonzero eligible calls and
measure full publication/read/recipe-selection/image-family preflight. Missing actual compiler or
image metadata must remain a named block, not be replaced with a fake successful build.

Graph/1 accepted publications remain available for indexing and audit. Executable consumption,
cache/recovery/replay and refinement publication require a fresh accepted graph/2 plan from source;
neither an old success label nor changing a schema string is a migration.

## Image preparation and bounded production iterations

Steps, settings, recipe validation, image capability and recovery are summarized in
[`project-build.md`](project-build.md).

`job_project_build` consumes only the accepted, hash-verified plan. It resolves/prepares images,
publishes static dispatches and an immutable runtime execution graph with iterative build
dispatches. `probe.native` executes isolated native units once; product-connected native units
remain controller-owned. Other non-Unity probes do not compile. Unity retains its existing
single engine execution. Static dispatch and concrete evidence
collection can still branch immediately after planning instead of waiting for compiled analysis.

A project image is derived from the hash-pinned language baseline. Its identity covers the recipe,
baseline image, generator contract, and dependency-file hashes. Supported dependency restoration
can occur while building that image and during accepted network-enabled production commands.
Commands use direct argv, a read-only container root, a non-root user, dropped capabilities and
PID/time/output bounds. Ordinary Docker build commands have no fixed CPU/memory flags; runtime
resource admission and the opt-in native adapter's limits are separate. Generic native production
uses network `none`, while other production families use `bridge`. Images are reused only when
their manifest, declared releases and runtime image identity match.
Language-specific dependency cache locations embedded in the derived image accelerate Cargo, Go,
Maven/Gradle, NuGet, npm, Composer, or Python dependency use. Project images use a digest-pinned
Buildx/BuildKit client and load the result into the local engine. Docker image mutation is narrowly
serialized as an engine-safety boundary. Missing approved bounded image-builder capability is
explicit `derived_image_preparation_unavailable`, never permission for unmanaged build fallback.

`job_language_build` evaluates the global graph before family publication, consumes project-owned
native/Unity receipts without rebuilding and invokes registered `job_build_iteration` separately
for the remaining ready nodes. These production executions are authoritative;
there is no non-Unity full-graph probe followed by a second full-graph build. Producers commit
verified products and shared workspace generations; consumers receive real include/library,
pkg-config and CMake interfaces rather than only an upstream-ready Boolean.

Recipe recovery uses immutable failure contexts, detached full-context Docker trials and selected
recipe revisions outside frozen configuration. Validated command/cwd/product-path changes are
separate from the closed image-repair vocabulary. Promotion requires exact captured execution,
products and cleanup, then B executes again in production; replay mutations are not accepted
production outputs. Failed-write restoration and selective invalidation preserve verified A
without silently rebuilding it. See [language-build recovery](language-build.md#bounded-iterations-and-recovery).

`force_buildability_probe` is deprecated and accepts only `false`; `true` and retired
`force_probes` are rejected. Neither enables the old probe/rebuild path. Legacy dispatches require
replanning rather than a fabricated probe identity. Missing dependencies, unknown variants,
unavailable images and failed builds remain coverage gaps; successful siblings are not erased.
# Graph/2 refinement boundary

Accepted planning now publishes a complete recipe-independent source graph and its bounded
evidence bundle. A null recipe is an honest planning unknown. Model hints cannot add scheduling
authority or change graph bytes. Selected operations and native target enforcement live in a
separate immutable recipe-bound refinement, not in `node.recipe_revision`.

Choosing a late deterministic recipe requires a new accepted refinement before any cache or
execution path. Old graph/1 artifacts remain inspectable but require accepted replanning for
execution. Missing source members, unresolved operations and required interfaces remain blockers,
not managed/family exemptions. Missing static compiler metadata alone is not a native pre-build
refusal; current native output acceptance requires captured invocation proof and measured image
compiler profiles. See
[the current source contract](../architecture/build-topology-and-iterations.md#current-graph2-source-contract).


## Tuning and whole-job recovery: `job_target_analysis_plan`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.feedback.deadline_seconds` | `1800` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.feedback.max_calls` | `16` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.feedback.max_document_bytes` | `16777216` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.feedback.max_documents` | `64` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.feedback.max_evidence_bytes` | `67108864` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.feedback.max_evidence_rounds` | `10` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.feedback.max_request_bytes` | `8388608` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.feedback.max_response_bytes` | `4194304` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.feedback.max_scopes` | `20000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.feedback.units_per_scope` | `2048` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.model.max_input_tokens` | `200000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.model.max_output_tokens` | `32000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.model.retries` | `3` | coverage | integer >=0; exact parser/cross-field bounds† |
| `settings.model.timeout_seconds` | `300` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.model.workers` | `6` | execution | positive integer; exact parser/cross-field bounds† |
| `settings.summary_max_bytes` | `4194304` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.summary_max_items` | `10000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.summary_sample_per_prefix` | `100` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.feedback.min_documents` | `1` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.proposal_bounds.max_proposals` | `4096` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.proposal_bounds.max_scope_files` | `500000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.proposal_bounds.max_dependencies` | `4096` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.proposal_bounds.max_reason_bytes` | `65536` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.proposal_bounds.max_artifact_bytes` | `268435456` | coverage | positive integer; exact parser/cross-field bounds† |

† The [executing job/parser](../../src/appsec_review/jobs/job_target_analysis_plan/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `settings.model.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.model.provider` | Model/provider/reasoning or minimum thinking contract changes the reasoning method, not its execution ceiling. |
| `settings.model.model` | Model/provider/reasoning or minimum thinking contract changes the reasoning method, not its execution ceiling. |
| `settings.model.reasoning` | Model/provider/reasoning or minimum thinking contract changes the reasoning method, not its execution ceiling. |
| `steps.catalog_summary.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.analysis_decisions.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.plan_acceptance.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.


## Tuning and whole-job recovery: `job_target_catalog`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `[global] inventory.max_file_bytes` | `67108864` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_document_chunk_bytes` | `4096` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_document_chunk_lines` | `80` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_document_file_bytes` | `4194304` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_document_files` | `250000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_document_parse_depth` | `64` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_document_parse_nodes` | `1000000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_document_records` | `1000000` | coverage | positive integer; exact parser/cross-field bounds† |

† The [executing job/parser](../../src/appsec_review/jobs/job_target_catalog/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.repository_discovery.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.build_discovery.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.component_discovery.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.retrieval_indexes.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.publish_catalog.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
