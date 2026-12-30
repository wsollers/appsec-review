---
title: "artifact_indexing"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_artifact_indexing"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# artifact_indexing

## Purpose

Give accepted build outputs and separately admitted target artifacts stable retrieval identities,
archive-member membership and bounded producing/linking relationships. The question is what bytes
were retained and how strongly their provenance is known, not whether an artifact is safe,
delivered to production, or uniquely attributable to a compiler action.

<!-- generated:begin job=job_artifact_indexing -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

artifact_indexing

Job: `job_artifact_indexing`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_indexing/job.py#L1506) |
| `index` | `index.catalogs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_indexing/job.py#L945) |
| `index` | `index.members` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_indexing/job.py#L1195) |
| `index` | `index.relationships` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_indexing/job.py#L1333) |
| `load` | `load.accepted_builds` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_indexing/job.py#L1440) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `archive_members` | `index` | `appsec-review/retrieval-index/2` | indexed | `artifacts` | `query_artifacts` |
| `artifact_catalog` | `index` | `appsec-review/retrieval-index/2` | indexed | `artifacts` | `query_artifacts`, `query_precomputed` |
| `artifact_index_summary` | `acceptance` | `appsec-review/artifact-indexing/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `artifact_relationships` | `index` | `appsec-review/retrieval-index/2` | indexed | `artifacts` | `query_artifacts`, `trace` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | `tests/acceptance/job_artifact_indexing/test_artifact_index_shard_layout.py`<br>`tests/acceptance/test_dependency_output_bounds.py::test_artifact_index_count_is_bounded_by_the_classified_catalog` |
| integration | `tests/integration/job_artifact_indexing/test_artifact_indexing_graph.py`<br>`tests/integration/job_artifact_indexing/test_artifact_indexing_throughput.py`<br>`tests/integration/job_artifact_indexing/test_artifact_input_contracts.py`<br>`tests/integration/job_artifact_indexing/test_artifact_indexing_scale.py` |
| live | None declared |
| unit | `tests/unit/job_artifact_indexing/test_contract.py`<br>`tests/unit/job_artifact_indexing/test_handler_wiring.py`<br>`tests/unit/job_artifact_indexing/test_job_graph.py`<br>`tests/unit/job_artifact_indexing/test_identities.py`<br>`tests/unit/job_artifact_indexing/test_receipt_validation.py`<br>`tests/unit/job_artifact_indexing/test_native_product_closure.py`<br>`tests/unit/job_artifact_indexing/test_target_artifacts.py`<br>`tests/unit/job_artifact_indexing/test_catalogs.py`<br>`tests/unit/job_artifact_indexing/test_members.py`<br>`tests/unit/job_artifact_indexing/test_relationships.py`<br>`tests/unit/job_artifact_indexing/test_shards.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_language_build`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_artifact_indexing"]
  producer0["job_language_build"]
  input0["language_build_receipts"]
  input_schema0["appsec-review/language-build-handoff/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_language_build"]
  input1["build_workspaces"]
  input_schema1["application/octet-stream"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_language_build"]
  input2["build_actions"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_target_catalog"]
  input3["catalog_documents"]
  input_schema3["appsec-review/target-catalog/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_target_catalog"]
  input4["target_artifact_inputs"]
  input_schema4["appsec-review/target-artifact-intake/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_target_catalog"]
  input5["source_files"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_target_catalog"]
  input6["components"]
  input_schema6["appsec-review/retrieval-index/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  output0["archive_members"]
  output_schema0["appsec-review/retrieval-index/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["artifact_catalog"]
  output_schema1["appsec-review/retrieval-index/2"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["artifact_index_summary"]
  output_schema2["appsec-review/artifact-indexing/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["artifact_relationships"]
  output_schema3["appsec-review/retrieval-index/2"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->

## Process

The [handler](../../src/appsec_review/jobs/job_artifact_indexing/job.py) consumes immutable
build receipts and member manifests declared in `Job.consumes` (`ctx.inputs(...)`,
`ctx.read_json_inputs(...)`, `ctx.dir_inputs(...)`) from `jobs/<upstream>/*/current/out/<artifact>/`;
it does not unpack archives or invoke a scanner. Generated tool bindings remain
[T-147](../TODO.md).

### `load`

1. Resolve `language_build_receipts` and `build_workspaces` from `job_language_build` via
   `Job.consumes` (`jobs/job_language_build/*/current/out/<artifact>/`). Require this target
   snapshot; validate receipt schema and unique build-unit identities without truncation caps on
   upstream build artifact counts (`max_artifacts = 100000` by default, configurable up to
   `1,000,000` for AAA-scale multi-project builds under [T-5275](../TODO.md)).
2. Distinguish build completion from receipt completeness. A typed `build_outcome=built`
   with `SUCCEEDED` or `COMPLETED_WITH_GAPS` may contribute verified products; older receipts
   without that field retain the legacy `SUCCEEDED` test. Failed/not-run receipts retain
   reasons but must publish no artifacts. Verify the workspace manifest, every admitted
   artifact's canonical workspace path, bytes, size and membership, including shared objects.
   A [Windows MSVC receipt](windows-msvc-build.md) instead binds the exact verified x64 PE/PDB
   pair, private binlog, request and image; this is product evidence, not compiler-command evidence.
   A Windows build-script receipt may publish artifacts only when it is `SUCCEEDED`; a receipt that
   matches that contract only in part is an integrity failure.
   A partial Linux native receipt additionally needs exactly one proven, dispatch-bound enforcement
   record: every admitted native product's path/hash/role must occur in its closure manifest
   without a rejection. Rejected products cannot be republished as admitted artifacts.
3. Validate Node-specific build-unit, exact-mapping, origin and package-integrity metadata. Reject
   duplicate canonical artifacts or inconsistent receipt identities; these are integrity failures.
4. Optionally read `target_artifact_inputs` and `catalog_documents` from
   `jobs/job_target_catalog/*/current/out/`. Require target-intake origin, unknown scope/delivery
   status, exact target mapping and immutable artifact backing; attach catalog provenance.
   Missing/legacy inventory and unknown delivery are explicit reasons.

### `index`

1. In `index.catalogs`, group each receipt's validated artifacts by family and write one SQLite
   catalog shard per family under `out/artifact_catalog/`. Publish a separate target-intake shard
   with partial delivery coverage.
2. In `index.members`, join receipt `package_members` by package path, never scan an archive.
   Validate member paths/size/identity, reject duplicate members and create `CONTAINS` edges in
   SQLite shards under `out/archive_members/`. Missing member manifests remain coverage gaps.
3. In `index.relationships`, join artifacts to recorded actions and output invocations. Preserve
   exact versus heuristic attribution. A retained input path and supplied hash must agree; path
   and hash lookups retain all candidates. A unique path/hash match may disambiguate duplicate
   paths or equal bytes. Hash fallback is allowed only when the path is not retained and the hash
   identifies one artifact. Conflicts or multiple remaining candidates emit a named gap and no
   link edge, regardless of captured confidence. Deduplicate resolved link edges and retain
   only bounded provenance observations in SQLite shards under `out/artifact_relationships/`. If
   no action maps but actions exist, relate to every candidate with low confidence and an ambiguity
   reason; if none exist, record missing provenance.
4. Sort artifacts by workspace path, hash and format, then greedily pack their member/relationship
   rows into deterministic chunked build-unit batches bounded by per-shard artifact and row targets
   so AAA-scale corpora with hundreds of object files and archives are indexed across chunked shards
   without dropping tail artifacts. A single oversized artifact occupies its own batch: the packing
   target is not a hard per-artifact row cap. Bind complete canonical records, coverage, gap reasons
   and the physical shard ID into each fingerprint before writing its SQLite output via
   `ctx.open_sqlite_output(...)`.

### `acceptance`

1. Verify all newly written `artifact_catalog`, `archive_members`, and `artifact_relationships`
   SQLite shards inside `jobs/job_artifact_indexing/default/attempt_<NNNN>/out/`.
2. Write `accepted-index.json` under `out/artifact_index_summary/` with consumed upstream attempt
   identities, target artifacts, artifact/shard counts and deduplicated reasons, stream canonical
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), seal `attempt_<NNNN>/` read-only (`chmod a-w`), and
   atomically flip `jobs/job_artifact_indexing/default/current -> attempt_<NNNN>`. Item count is
   shards, not artifacts; reasons yield `COMPLETED_WITH_GAPS`.

## Dataflow

```mermaid
flowchart LR
  builds["job_language_build/*/current/out/{language_build_receipts,build_workspaces}"] --> job["job_artifact_indexing"]
  intake["job_target_catalog/*/current/out/target_artifact_inputs"] --> job
  job --> load["load.accepted_builds"]
  load --> catalogs["index.catalogs -> out/artifact_catalog/"]
  load --> members["index.members -> out/archive_members/"]
  load --> relations["index.relationships -> out/artifact_relationships/"]
  catalogs --> publish["acceptance.publish_handoff -> out/artifact_index_summary/"]
  members --> publish
  relations --> publish
  publish --> current["chmod a-w + atomic current -> attempt_<NNNN>"]
  load -. "absent receipts / unknown delivery" .-> gaps["streaming gaps.jsonl (producer-gap/1)"]
  members -. "member manifest absent" .-> gaps
  relations -. "missing / conflicting / ambiguous / capped provenance" .-> gaps
  gaps --> current
  load -. "identity violation" .-> stop["integrity exception"]
```

## Gaps

The job streams canonical `appsec-review/producer-gap/1` records to `gaps.jsonl` via
`ctx.record_gap(...)` (`GapStreamWriter`); [interchange](../architecture/job-interchange.md)
maps legacy reason strings to `producer_reported_gap` (`retryable: false`). That bit does not make
them advisory.

- Input absent/failed: no accepted receipts, successful build without artifact entries, unavailable
  target intake, legacy catalog without target inventory, inherited build/catalog reasons and
  missing archive-member manifest.
- Coverage missing: unknown target-artifact delivery, ambiguous producing-action mapping, no
  producing-action receipt, conflicting or ambiguous retained link-input identity, `max_artifacts`
  budget exhaustion (`100,000` default), and link provenance exceeding its observation bound.
- Invalid schema, duplicate unit/artifact/member, escaping path, missing/changed artifact or
  workspace manifest, invalid Node integrity metadata and corrupt shards raise
  `ArtifactIndexIntegrityError`. Lock exhaustion is an execution failure, not a clean empty index.

Archive-intake omissions are inherited rather than repaired here. A known missing member manifest
does not imply approval by the current walk.

## Acceptance

1. **A. Inputs:** Match consumed `job_language_build` and optional `job_target_catalog` `current`
   attempt identities, workspace manifests and artifact bytes; ensure failed/not-run and
   enforcement-rejected products contributed no artifact bytes. For built-but-partial native
   receipts, verify each product's closure binding.
2. **B. Independent comparison:** Count receipt artifacts by build unit/family and target inventory
   entries independently; compare canonical identities, hashes and sizes. Count package-member
   rows and `CONTAINS` edges, then check a producing/link edge against its exact invocation
   inputs/outputs and confidence. Compare logical counts separately from chunked batch-shard counts.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) records and reconcile
   inherited failures, unknown delivery, missing members and ambiguous/capped provenance against
   receipts and the approved expected list.
4. **D. Baseline:** At authorized acceptance save `stepwise.py accept`, corpus namespace and baseline
   with artifact/member/relationship identities and shard counts. No live acceptance is claimed here.

## Resume and invalidation

`ResumePlanner` reuses `jobs/job_artifact_indexing/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) records a reusable terminal status,
`retry_required` is false, and `source_fingerprint`, `job_config_sha256`, `input_identity`, and
upstream `current` attempt bindings match. Topological `--restart-from-job` unlinks `current` on
`job_artifact_indexing` and all transitive descendants in DAG order while preserving historical
`attempt_<NNNN>` directories for forensics and keeping valid upstream `*/current` symlinks intact;
a fresh `attempt_<NNNN>` executes from scratch and seals its `out/` directory read-only
(`chmod a-w`) before atomically flipping `current -> attempt_<NNNN>`.

All shard fingerprints bind the dependency fingerprint plus complete entity/relation records before
duplicate coalescing, with the writer's bounded payload sanitization applied, coverage, published
gap reasons and physical shard ID. Canonical row ordering preserves content-addressed shard
identity for reordered equivalent inputs. See
[python and retrieval](../architecture/python-and-retrieval.md),
[input contracts](../architecture/job-input-contracts.md),
[job-local operational tuning](job-tuning.md) and
[artifact-indexing](artifact-indexing.md#tuning-and-whole-job-recovery-job_artifact_indexing).
