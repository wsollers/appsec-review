---
title: "Operating review-data indexing"
kind: "operations"
subsystem: "runtime interchange"
status: "current"
jobs: ["job_build_iteration", "job_code_graph_index", "job_codeql_analysis", "job_inference_security_review", "job_review_data_indexing", "job_review_package_assembly", "job_security_tagging", "job_target_catalog"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Operating review-data indexing

`job_review_data_indexing` precedes `job_review_package_assembly` in both the direct review graph
(`appsec-review start`) and the Dagster `wave1_review` graph. It follows `job_code_graph_index`,
`job_security_tagging` and the default-enabled OWASP assessment when those jobs are enabled on either
surface. It accounts for declared `Job.produces` `Artifact` publications of eligible producers,
restores verified shards a manifest rewrite dropped, publishes cross-domain links and the stage-1
precomputed query sets, publishes the dataset inventory as an indexed dataset, and writes the
consolidated `INDEX_MANIFEST` (`index_manifest`, `appsec-review/retrieval-manifest/2`) at
`jobs/job_review_data_indexing/default/current/out/index_manifest/index-manifest.json`.
The design is in [`indexing-and-query-reuse.md`](../architecture/indexing-and-query-reuse.md).

The job reads only completed `jobs/<job_id>/<instance>/current/` instances (`status.json`
`appsec-review/instance-status/1` and `out/<artifact_name>/`), the retrieval manifest, the
run-owned resolved configuration (`runs/<run_id>/run.json`, `appsec-review/run-metadata/1`), and
hash-verified run-owned artifacts. It never parses raw scanner output, LLVM IR
or a CPG, never runs target code, and never adds a search service. MCP reads only the accepted
immutable shards referenced by `INDEX_MANIFEST` (`appsec-review/retrieval-manifest/2`).

`job_target_catalog.retrieval_indexes.build_target_documents` runs earlier in both graphs. It
consumes the catalog's hash-pinned file inventory and publishes the `documents` shard into the
accepted catalog manifest. This indexing job carries that shard forward and audits its dataset
declaration. Use `search`, `find`, and `read_excerpt` with `index=documents` to inspect declared
OpenAPI/Swagger HTTP operations, AsyncAPI, gRPC and GraphQL declarations, bounded full-text
document chunks, and target-owned test/document intent. Chunks and operations retain inclusive
source-line and byte spans. Non-HTTP declarations remain searchable records; they are not promoted
to HTTP route-context candidates. Missing files and unsupported formats
appear as coverage gaps; neither a design statement nor a test is observed enforcement.
`precompute.document_context` groups exact method/route and trust-boundary identifiers from the
accepted document shard. Query it with `query_precomputed(query_set="document_context")`; its facts
are review context, and unmatched declarations or requests are named gaps, not findings. See the
[document analysis design](../architecture/document-evidence-analysis.md).

## Steps

The [canonical job page](job_review_data_indexing.md) owns the generated step/task/output
declarations and authored process. `load.accepted_inputs` selects enabled review-graph producers
before this stage, excluding downstream consumers and non-graph dispatch classes. Its accepted
reads remain subject to the typed contract and admitted pins; it does not read every registered
job merely because that job exists. File-ownership accounting has a broader scope, described below.

All bounds are in `[jobs.job_review_data_indexing.settings]` in `appsec-review.toml`.

### Coverage and bounded projections

`load.accepted_inputs` also saves an outline of every accepted result it read (the handoff without
its unit results, with its digest) in the attempt's `metadata/handoff-outlines.json`.
`audit.inventory` and `matrix.coverage` read the outlines instead of parsing every result again.
The result file is still hashed before its outline is used, and a changed file means a full read.
Without the outlines, for example after a restart from an older checkpoint, both steps read the
full results. What they publish is the same either way.

The CodeQL language and build-unit lanes reduce the accepted **scope coverage rows**, not shard
presence or observation counts. All-unavailable scopes stay unavailable; mixed, missing or
incomplete coverage stays partial, with scoped reasons. An empty observation shard with complete
scope coverage is distinct from an empty shard published after a failed scan.

The current CodeQL normalizer does not put build-unit IDs in shard producer metadata, and the
runner's closed control projection removes inline `scopes`. `execution.scopes` therefore publishes
an immutable `artifacts/codeql/execution-result-<sha256>.json` **inside its own attempt**, under the existing
`codeql_plan_and_summary` declaration, and returns its hash-pinned `artifact` reference. This domain
payload retains one small binding per normalized scope/query, its status and full row counts;
it excludes source inventories, argv, environment, native-output references and streams. Full
normalized outputs are unchanged. Identical retries reuse these bytes; changed normalized identities
produce another content-addressed file. Another attempt publishes its own file without overwriting
the older attempt.

The matrix follows only that admitted artifact, recording a `codeql_plan_and_summary` read. It
checks schema, run, attempt, target and counts, then joins the exact index name, shard ID, schema,
hash, fingerprint and path to the scope's explicit build-unit ID. Each shard must also be an
admitted handoff artifact; its read receipt and execution evidence must agree on scope, language
and query profile. Missing or changed payloads and conflicting bindings fail closed—there is no
fallback to inline control fields, private task files or a floating pointer. Scope IDs, storage
basenames and languages are never guessed to be build-unit IDs; source-only scopes remain
language coverage without inventing a build unit.

A scope that read a database captured during a build has no build-unit ID. It is joined to the build
whose accepted receipt recorded the same database ID and path, and only when exactly one build did.
A build unit without CodeQL of its own, while CodeQL ran for its language without naming a unit, is
`partial` with that reason and the `unlinked_shards`, not `unavailable`.

The compiled lane of a build unit reduces the coverage of each branch (`compiled`, `ast`, `ir`,
`infer`, `binary`), not the number of files. A branch that was blocked, for example because the build
cannot be replayed on this host, is `unavailable` with its reason. A branch whose producer recorded a
complete run with no entities is `complete`, and the basis says that it found nothing. `count` is the
number of entities. The language-level compiled and symbol lanes are `unavailable` when every recorded
row is, and otherwise stay `partial`.

`max_links_per_rule` limits emitted relationships across all candidates, including ambiguous
fan-out. An advisory match reserves its `AFFECTED_BY` edge and both provenance edges together;
insufficient space omits the entire bundle and its new entities. Receipts conserve candidate
edge attempts as emitted edges plus duplicate and omitted attempts, and retain exact/ambiguous
emitted counts. Exhausting the bound produces a counted truncation gap, not complete coverage.

`max_facts_per_product` also applies **after** history metric vectors or build-command facts are
appended. Deterministically ordered base facts precede supplemental facts. Final counts describe
the retained unique facts; omitted composed facts and their removed relationships are counted.
Earlier base-product omissions remain separate gaps. Scanner lead menus retain their existing
complete-or-fail behavior and are never truncated by this composition policy.

Threat-boundary summaries retain the first 16 flow, entry-point and threat details by identity,
but their totals describe all distinct input identities assigned to the boundary. Every bounded
detail dimension reports its omitted count through the fact's gaps and the product's partial
coverage; the published threat-boundary result schema is unchanged. These are routing summaries,
not enforcement evidence.

Specialized threat/OWASP fact queries use signed keyset cursors over immutable shards. Scalar
threat filters and source-path membership are applied in SQL; Python predicate processing checks
the deadline and inspects at most the configured retrieval `max_results` candidates per call.
An incomplete scan can therefore return an empty page **with a continuation cursor and a gap**.
Continue until the cursor is absent; an empty intermediate page is not a clean result. Response
byte limits retain cursors at each result boundary, so withheld rows are not skipped. Old
offset-only continuations must be restarted. These changes do not widen input permissions or
change profile-data path filtering.

The link emission, threat-detail and composed-fact policies enter derived reuse identities.
Unchanged new computations reuse their immutable publications; old unbounded publications do
not satisfy the new policy identity.

### OWASP projection and custody

The shared enabled direct/Dagster order is tagging/tag cloud → OWASP → this job → package assembly →
hunt/red-blue/independent verification. The OWASP job is enabled by default; if explicitly
disabled, its absence produces
an unavailable `control_evidence` gap, not full coverage. Qualification-only publications remain
explicitly non-production-eligible.

`precompute.control_evidence` authenticates the accepted OWASP manifest/shards, re-resolves original
typed citations against its pinned accepted upstream snapshot, and uses the publication's
`assessment_bounds.max_source_lines` rather than silently reverting to a default cap. Deep
obligations, independent counterevidence, dissent and custody remain lossless in the immutable
workbench authority; index summaries carry hash-pinned authority links instead of depth-truncated
copies. Later lead/hunt assembly expands and verifies that authority with operation-local reuse,
not a persistent verification bypass. Duplicate-row ambiguity still fails expansion.

The projection adds a missing `reviewer_only` observation from the saved obligations: the assessor answered
`cannot_verify` and the independent reviewer failed the obligation with cited evidence. The row keeps its
status. An observation that the OWASP job already recorded is not added again.
A flaw that an answer only mentions besides its question gives a lead of its own whose text starts with "To be checked". It is no verified
control gap. A question that holds only with a build option or runtime setting as shipped (`depends_on_switch`) is neither
control evidence nor a lead.

The dataset inventory selects the same admitted OWASP handoff manifest, never the floating
`data/indexes/owasp/accepted.json` pointer. It verifies the run and target snapshot, exact
handoff membership and hashes of every specialized shard, schema/family/shard/fingerprint
agreement, records hash, actual record count and gaps. Manifest and member reads retain
`owasp_workbench` input receipts. Invalid members produce a retained inventory violation with
no positive indexed row. Residual unadmitted pointers cannot authorize consumption; incomplete
producer coverage stays partial. These specialized checks also apply in managed-publication mode.

Only eligible, source-anchored adverse assessment hypotheses become provisional `owasp_control`
leads. `not_satisfied` does not mean exploitable; `satisfied` does not mean component safety.
Unsupported/`not_assessed`/failed/`cannot_verify` outcomes remain unresolved coverage, not failures.
Every PRECOMPUTED interpretation is indirect for **every** final predicate. Downstream
red/blue/verifier roles retrieve underlying evidence and establish their own predicates.
See [OWASP operations](owasp-control-assessment.md) for mode, receipts and denominator accounting.

## Publication audit

The audit covers the declared artifact directories of completed job instances, in `strict` and in
`first_party_managed` runs alike. It does not enumerate scratch, unpromoted attempts or undeclared
files; the report says so with `run_tree.audit_scope = "immutable_artifact_directories"` and
`run_tree.scratch_audited = false`. See [performance and assurance](performance-assurance.md) for
custody, release IDs, package validation and rollback.

Each registered job declares its typed Python `Artifact` contracts on `Job.produces` and
`Job.consumes` in [`src/appsec_review/jobs/artifacts.py`](../../src/appsec_review/jobs/artifacts.py)
(`ARTIFACTS_BY_JOB`). Each completed job instance promotes an immutable directory
`jobs/<job_id>/<instance>/attempt_<NNNN>/` (`appsec-review/immutable-directory/1`, sealed read-only
`0555`/`0444`) via an atomic `current` symlink carrying `current/status.json`
(`appsec-review/instance-status/1`), `current/gaps.jsonl`, and `current/out/<artifact_name>/`.
Directory-clump `Artifact` declarations (`kind="dir"`)—including `CODEQL_DATABASE`
(`codeql_database`, `appsec-review/codeql-database-dir/1`), `BUILD_WORKSPACES`
(`build_workspaces`), and `SANITIZER_BUILD_WORKSPACES` (`sanitizer_build_workspaces`)—are
accounted as sealed directory artifacts without per-file directory-manifest hashing or artificial
file, unit, or artifact-count truncation caps, while
indexed SQLite outputs such as `SANITIZER_BUILD_INDEX` (`sanitizer_build_index`,
`appsec-review/retrieval-index/2`) and the consolidated `INDEX_MANIFEST` (`index_manifest`,
`appsec-review/retrieval-manifest/2`) are summarized directly from `current/out/`.
The audit enumerates the registered jobs and the run-owned resolved configuration, inspects
completed `jobs/<job_id>/<instance>/current/` instances, verifies declared artifacts, and summarizes
every accepted shard (row counts are recomputed, not trusted). The setting `max_run_files` limits
nothing today, because no code reads it. The audit emits one row per `Artifact` dataset
(`appsec-review/dataset-inventory/1`) with its disposition (`indexed`, `artifact_only`,
`protected`, `unavailable`), query route, exception reason, producer attempt, shard or artifact
references and coverage state (`appsec-review/dataset-audit/1`).

Only enabled upstream producers in the indexing stage participate in required-output checks,
completed-instance reconciliation, file ownership and coverage rows. Topological
`--restart-from-job` recovery
unlinks downstream `current` symlinks while preserving historical `attempt_<NNNN>` directories on
disk for forensics without accepting unpromoted attempts as current evidence. A shard whose producer
is not a registered, configured job fails the audit. A file outside every declared `Artifact`
directory is not seen by it.

`job_build_iteration` is an internal child transaction, not an unconditional graph producer.
Its `Artifact` contract owns the bounded controller/lease records, workspace custody records, and
immutable iteration/workspace outputs. The inventory doesn't require an internal completion when no
iteration ran.
The completed `job_language_build` instance (`BUILD_WORKSPACES`, `LANGUAGE_BUILD_RECEIPTS`,
`BUILD_ACTIONS`) remains the review input. The inventory does not claim to inspect internal attempts
or scratch.
Internal and maintenance eligibility is projected from `Job.contract.dispatch`, not an
indexing-specific exception or inference from `always_execute`/`propagate_handoff`. Readiness gates
can share those flags and remain graph producers. Feed snapshots are external accepted inputs;
maintenance does not need to publish a completed instance in every review run.

The producer-consumer matrix distinguishes `available`, `supplied` and observed `read`
identities across all registered jobs, including CBMC, disabled graph jobs, maintenance and
internal transactions; `cited` remains unknown because framework reads do not attest model
reasoning. Only eligible producers enter the publication-stage audit.
See [job input contracts](../architecture/job-input-contracts.md) for missing/partial policies.

The report's `file_ownership` has one group per emitted artifact of a job. Each group records the
file count, the bytes and up to five example paths. Ownership is accounting metadata, never proof of
successful coverage, and aggregate artifact rows do not attribute historical unpromoted
`attempt_<NNNN>` directories to `current`.

### Shared immutable objects and attempt receipts

Every job instance writes into a private `jobs/<job_id>/<instance>/attempt_<NNNN>/` directory,
fsyncs its outputs, seals files (`0444`) and directories (`0555`) read-only under
`appsec-review/immutable-directory/1`, and atomically swings `jobs/<job_id>/<instance>/current`
only after `status.json` (`appsec-review/instance-status/1`) is durable. Downstream consumers
resolve upstream `Job.consumes` `Artifact` inputs exclusively through `current/out/<artifact_name>/`
(`resolve_artifact_inputs` in `src/appsec_review/runtime/artifacts.py`); private outputs are never
shared across application runs, and public reference snapshots use the independently retained
feed publication records below.

JSON producers write sorted compact UTF-8 JSON with one trailing newline, SQLite shard builders
write exact database bytes into `out/<artifact_name>/`, and directory-clump producers (`kind="dir"`)
expose sealed directory trees directly without duplicating payloads into a secondary content-addressed
object store. When a compatibility or shared-layout writer (`data/guidance/<bundle-hash>/`,
`data/indices/`, `data/indexes/owasp/`, `data/review-packages/`, or review cells) records an
`appsec-review/shared-receipt/1` receipt, it binds the application run/job/attempt, computation
fingerprint, and exact byte digest (`computed` versus `reused`) without overwriting existing files.
Competing different publications to the same destination fail closed rather than clobbering
evidence.

| Layout | Writer and consumer | Classification and guarantees |
|---|---|---|
| Immutable job instance outputs (`jobs/<job_id>/<instance>/current/out/<artifact_name>/`) | `JobRunner` / `runtime/artifacts.py`; `resolve_artifact_inputs` | Read-only sealed (`0555`/`0444`) `attempt_<NNNN>` directories promoted via atomic `current` symlink with `status.json` (`appsec-review/instance-status/1`). |
| Inference v6 packages; lane/team ledgers and PoC seeds | `review/packages.py`; inference job's unit directories | Attempt-local; do not confuse these with shared v3 packages. |
| Review-team semaphore locks and cell-number reservations | `review/teams.py`; `review/cells.py` | Mutable coordination, not immutable evidence. Exclusive empty reservation directories prevent concurrent cell attempts from overwriting one another. |
| Review cells and judge/verifier sidecars | `review/cells.py`, inference `teams.py`; reuse, `stages.verify_receipts`, reporting cell readers | Immutable numbered results/checks and per-attempt reuse receipts. |
| Shared v3 packages and guidance bundles | `review_packages.publish_review_packages`, `guidance.compose.pin_bundle` | No-overwrite publication before inference, exact byte validation, computed-versus-reused receipts. |
| SQLite and OWASP indexes (`INDEX_MANIFEST`, `appsec-review/retrieval-manifest/2`) | `retrieval.index.IndexBuilder`, `owasp_workbench.indexes`; `job_review_data_indexing` | Atomic no-replace shard publication (see [index shard durability](#index-shard-durability)) consolidated into `jobs/job_review_data_indexing/default/current/out/index_manifest/index-manifest.json`. |
| Public reference snapshots | Feed `publish_snapshot`, NVD `_publish`; `verify_current`, scanner feed readers | Independent immutable producer records under repository `data/` and per-attempt consumption receipts. |

#### Index shard durability

Every `IndexBuilder` shard is written in a private temporary file beside its final path, with
`journal_mode=OFF`, `synchronous=OFF`, an exclusive lock, one transaction and no `VACUUM`. Rows are
inserted in sorted order and secondary indexes are created after the bulk inserts. That file is not
evidence while it is being written, so the builder establishes durability and integrity once, at
publication: one `fsync`, then one SHA-256 over the finished bytes, followed by atomic no-replace
publication into the attempt's `out/<artifact_name>/` directory (or verified hard-link adoption when
reusing identical shard bytes on the same filesystem). `build()` returns
only after the shard is durable, hashed, linked and registered; publication is never deferred to a
background task. Identical inputs produce byte-identical shards, so matching existing bytes are
reused and a mismatching named path is a conflict. The builder records its digest in the
validation digest cache, which recognizes hard-link aliases of one file (same device, inode, size
and modification time) within one validation context, so a published shard is hashed about once
rather than once per path. Trust in the cached digest never crosses attempts.

Job execution binds the current attempt explicitly at its validator/handler/finalizer boundary.
The participating parallel producer pools propagate this context; no filesystem-wide write
interception is used. Accepted-handoff consumption and derived-index reads produce small
`shared-input` references, including downstream jobs that did not execute the original producer.
Offline helpers and report readers without a claimed attempt do not invent one or write receipts.
Registration and provenance do not make an output accepted; required publication, source
snapshot and schema validation still apply. Mutable workspaces, status, logs, downloads, locks,
operational metadata and latest pointers remain outside the immutable-output protocol.

Public NVD, OSV, MITRE, KEV, EPSS and cve-bin-tool snapshots stay in their configured global feed
roots under repository `data/`, with no snapshot payload copied into runs. Each new claimed
computation publishes `provenance/<snapshot-id>/<record-sha256>.json`: an immutable application
assertion binding the exact manifest, original run/job/attempt/invocation, claim/configuration
hashes and a separate input/configuration/publisher computation fingerprint. Different
computations retain separate records even when they deduplicate to the same snapshot.

These records are retained independently of producing runs, together with their snapshots and
NVD parent manifests/blobs. They remain verifiable after the entire producing run is removed.
The original private claim is not exported or reconstructed: its hash is a correlation value,
not a dependency on a retained run. Records contain no target contents, prompts, credentials or
complete private configuration. Their authority is the application-owned feed filesystem, not a
third-party signature or evidence that an output was accepted.

Consumers write run-local `feed-snapshot` receipts and small content-addressed proofs, pinning
the selected global record and snapshot. Feed roots are allowlisted by the consumer claim's
SHA-pinned resolved configuration. Handoff/resume validation rechecks that configuration,
manifest, payloads, record and NVD parent/blob chain, never the current pointer. Initial
selection is lexical among complete records; an attempt cannot rebind its selection when later
writers arrive. Downstream receipt consumption creates its own reference to the global record,
not a dependency on an earlier consumer's claim.

New manifests mark publication provenance as required. Missing/corrupt records, path escapes,
symlinks, partial publications and mismatched content fail closed rather than becoming legacy
cache hits. The existing feed writer lock still rejects competing snapshot publishers; immutable
record publication is no-replace and concurrent-safe. Interrupted publication can retain a complete
snapshot before its record/current pointer is published; retry preserves those bytes.
NVD uses a complete private directory before exposing the final path, and no-replace blob links.
New claimed incremental NVD computations require their selected parent snapshot to verify;
they do not silently rebuild over a damaged pinned input.

Legacy snapshots and Grype's imported-snapshot reader retain explicit `unknown-original-producer`
consumption receipts; there is no application Grype producer to attribute. Offline helpers
without a claimed attempt do not invent one. Old claims/manifests are not rewritten, legacy
duplicate payloads are not reorganized, and no pruning or retention cleanup is introduced.
All examined new shared immutable publication surfaces are covered; mutable operational
workspaces/status/locks and historical unknown provenance remain outside that claim.

The inventory also records this job's own reports and shard. Its own shard row names the
`inventory/dataset-inventory` identity; the shard's SHA-256 resolves through the verified accepted
manifest because a shard cannot contain its own content hash.

Violation codes: `undeclared_job`, `registry_configuration_mismatch`,
`shard_without_registered_producer`, `shard_counts_disagree`, `shard_conflict`,
`missing_required_output`, `invalid_owasp_publication` and `duplicate_dataset_id`.
The warning `upstream_not_run` does not block
acceptance. A restored shard is recorded as a repair (`restored_dropped_shard`).

When the audit fails, read
`jobs/job_review_data_indexing/default/<attempt_id>/out/dataset_audit_report/` (or `current/out/dataset_audit_report/` when promoted),
fix the `Job.produces` `Artifact` declaration in `src/appsec_review/jobs/artifacts.py` or the
producer, and restart from the affected job (`--restart-from-job <job_id>`). Do not widen a
declaration to silence an unknown output.
`run_tree.unaccounted_count` is always 0, because the audit does not look for undeclared files.
Preserve failed attempts and accepted pointers rather than deleting files to
make the audit pass. Before deploying an accounting change, reproduce the failure and replay the
audit read-only over retained inputs; a successful offline replay does not launch or accept a run.

## Code-graph coverage

Code-graph facts are not precomputed query sets. The former `call_graph`, `control_flow`,
`dataflow`, `sarif_correlation`, `ast_ir_cpg_mapping`, `guards_ranges` and `entrypoint_paths`
sets are retired: `query_precomputed` rejects them as invalid, and graph facts are read through
`query_code_graph` over the `graph` index
([code-graph precomputation](../architecture/code-graph-precomputation.md)).

This job only accounts for the graph. The `code_graph` lane of the language and build-unit
matrices reads the accepted `graph` shards of `job_code_graph_index` (one per scope and fact
family; the shard's producer names `family`, `language` and `scope_id` or `build_unit_id`) and
their coverage rows. A family is `complete` only when every coverage row is complete; the lane is
`complete` only when all seven families are. With no accepted `graph` shard (including while
`job_code_graph_index` is not registered or did not run) the lane is `unavailable` and its basis
says so; that is a coverage gap, never evidence that the code is clean. A language without a
CodeQL graph export pack (Swift, PHP and Actions today; eight languages have one, see
[code-graph precomputation](../architecture/code-graph-precomputation.md#8-language-rollout-scope-fallbacks))
has `graph` shards whose rows are all
`unavailable`, so its lane is `unavailable` with the basis "every fact family unavailable".
`cpg_graph` stays `unavailable`: Joern is deprecated and disabled by default, and a retained Joern
CPG is not graph coverage.

The inventory audit accounts for `job_code_graph_index` like any producer: its `code_graph_facts`
shards (including coverage-only `unavailable` ones) and its `artifact_only` stage, checkpoint and
summary files, and `job_codeql_analysis`'s `codeql_graph_export` directory. Because
`job_codeql_analysis` rewrites the accepted manifest to its own shards, `load.accepted_inputs`
restores every dropped shard from its producer's accepted handoff (`restored_shards`).
`tests/integration/test_code_graph_end_to_end.py` runs this job after the real CodeQL and graph
jobs and checks the Python `code_graph` lane.

The `graph_follow_up` cells list the query sets this job does not produce (`hotspot_context`,
`review_package`, `redacted_secret_exposure`, `contract_enforcement`, `deployment_exposure`,
`test_intent`) with status `pending_follow_up`; `hotspot_context` and `review_package` also carry
the per-language `code_graph` states they would compose.

## SAST lead menus

`scanner_correlation` holds one `lead` fact per accepted source-SAST observation (category
`source_sast` and every CodeQL result) with native severity, normalized *reported* severity
(`appsec-review/reported-severity/1`), the normalization basis, inline-suppression state matched
from accepted prioritization syntax facts, duplicate relationship (same exact line and CWE, or same
scanner rule), flow identities and resolving location. Without a CWE key, equal path/line/rule
observations from Semgrep and Opengrep share the `semgrep-rule-pack` family and the
`same-location-same-rule-shared-pack` method. Canonical selection uses reported severity then
observation identity, while every original observation remains a member. Shared-pack duplicates
are not independent proof. `menu` facts list every High/Critical lead,
including suppressed and duplicate ones, per component in partitions of `menu_partition_size`; an
unknown native severity has its own menu and is never read as low. An `audit` fact records
counts; the job fails if any High/Critical or unknown-severity lead is missing from its menu, and a
lead menu that would exceed `max_facts_per_product` fails instead of truncating. Scanner severity
orders attention only.

## Build facts

`build_provenance` combines artifact-anchored source→build→artifact→observation chains with one
`build_action` fact per accepted language-build action. Command facts follow the
`review-package` command schema: every argv token keeps its ordinal and a kind; only
allowlisted values survive (security flags, optimization/debug/standard flags, safe defines,
library names); host paths become `target:`/`relative:` logical identities or `<external-path>`;
response files, linker arguments and unknown positional values are redacted. Environment facts
report security classes (`toolchain_selection`, `compiler_flags`, `loader_injection`,
`search_path`, `reproducibility`, `build_mode`, `network_proxy`, `package_registry`,
`sensitive_variable`) with presence and allowlisted values only. Exact argv/envp are read at job
time from the hash-verified protected capture (`events.jsonl`) and are never indexed; the fact
carries its hash.

## Offline FTS image validation

`fts_image_validation` is `disabled`, `optional` (default) or `required`. The worker exports the
FTS documents of this job's link and product shards as bounded JSONL, then runs the pinned
`tool-sqlite-fts:1.0.0` image (`probe`, `build`, `verify`) through `ContainerExecutor` (no network,
read-only root and target mount, dropped capabilities). It verifies the executed image ID against
the catalog pin, compares record count, input hash and deterministic probe terms with the
in-process shards, and keeps the image database only as a validation receipt. An unavailable image
records a named gap in `optional` mode and fails the job in `required` mode. Accepted shard text is
exported verbatim because retrieval already exposes it; documents whose text matches secret
patterns are counted as a gap against the producing shard.

## MCP routes

- `query_dataset_inventory` — bounded catalog of dataset rows, the audit record and coverage
  cells (`language`, `build_unit`, `producer_consumer`, `input_source`, `query_set`,
  `graph_follow_up`, `fts_validation`).
- `query_observations` — accepted observation shards filtered by scanner, rule, normalized
  reported severity, observation class, suppression/duplicate state, source or artifact identity
  and exact path/line range; returns native severity and the normalization rule. Suppression and
  duplicate filters need the accepted `scanner_correlation` shard; without it the response is empty
  with a named gap.
- `query_precomputed` for every stage-1 set; `find`/`trace` with `indexes=["links"]` for links.
- `query_sanitizer_readiness` — bounded per-build-unit/per-sanitizer build readiness from the
  admitted, hash-verified sanitizer summary projected into `inventory`. Generic dataset metadata
  is not per-unit readiness. Rows preserve run/attempt/source, upstream and receipt hashes, counts,
  dispositions and gaps; protected workspaces are neither read nor exposed. `asan`/`ubsan` map to
  `address`/`undefined`. Unknown counts stay null, measured zero stays zero. Disabled or unadmitted
  producers yield a named coverage gap. `ready` is instrumentation evidence only, never runtime
  sanitizer verification; see [sanitizer results](sanitizer-build.md#reading-the-result).

## Reuse

Link and product shards are keyed by rule version, the exact upstream shard identities they read,
pinned feed and OWASP identities, extra run-owned inputs and the settings they depend on. A
verified shared checkpoint object and producing receipt reuse an unchanged shard; changing one
rule rebuilds only that shard. Legacy checkpoints under `data/indexing/checkpoints/` are
verified read-only and retain explicitly unknown original producers.
The low-level `publish_derived` builder still permits callers without a job context to build
legacy fixture/offline shards; it cannot assign attempt provenance. All production indexing-job
call sites supply the shared-artifact context. This compatibility path also uses immutable
no-replace publication and never removes a conflicting shard.

The symbol and history link rules share one pass over the Tree-sitter shards. The rule that runs
first also collects what the other needs. The pass reads up to
four shards at once by default, sized to the host, and merges them in shard order so the result
doesn't depend on timing. When one rule's shard is reused, the other rule reads the shards itself.

A degraded threat model enters the `threat_boundaries` identity together with its gap texts. The
`history_context` product names the reason when a source has no history
(`history_unavailable:<reason>`), and `history_scope_unmatched` when the source has history but none
for that path.

## Telemetry

Each step unit runs in a `unit.execute` operation span. Every shard built through
`IndexBuilder.build` (link, product and inventory shards, via `publish_derived`) adds
`shards_built`, `entities_written` and `relations_written` to that span and times, in order, the
`index.prepare`, `index.sqlite_write`, `storage.fsync`, `index.digest`, `index.publish`,
`index.link` and `index.custody_bind` phases (no `index.sqlite_vacuum`; the builder runs no
`VACUUM`). Storage fsyncs add `fsync_calls` and the `storage.fsync` phase. Phases accumulate by phase name within the span, so a step that builds several shards
reports their combined phase times; nested phases are inclusive and not additive. Units running
longer than the progress interval write `OPERATION_PROGRESS`. See
[metrics operations](metrics.md#diagnosing-a-slow-or-stuck-step) for reading them.


## Tuning and whole-job recovery: `job_review_data_indexing`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.fts_max_input_bytes` | `16777216` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.fts_max_records` | `250000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.fts_max_text_bytes` | `131072` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_build_exec_events` | `20000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_commands_per_action` | `64` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_facts_per_product` | `500000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_links_per_rule` | `500000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_run_files` | `1000000` (no code reads it) | coverage | positive integer; exact parser/cross-field bounds† |

† The [executing job/parser](../../src/appsec_review/jobs/job_review_data_indexing/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `settings.menu_partition_size` | Feed age sets freshness acceptance; menu_partition_size defines stable consumer menu identities, not execution parallelism. |
| `settings.feed_max_age_days` | Feed age sets freshness acceptance; menu_partition_size defines stable consumer menu identities, not execution parallelism. |
| `settings.feed_max_age_days_overrides.kev` | Feed age sets freshness acceptance; menu_partition_size defines stable consumer menu identities, not execution parallelism. |
| `settings.feed_max_age_days_overrides.epss` | Feed age sets freshness acceptance; menu_partition_size defines stable consumer menu identities, not execution parallelism. |
| `settings.feed_max_age_days_overrides.mitre` | Feed age sets freshness acceptance; menu_partition_size defines stable consumer menu identities, not execution parallelism. |
| `steps.load.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.links.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.precompute.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.fts.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.audit.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.matrix.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.publish.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
