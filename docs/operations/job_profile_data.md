---
title: "profile_data"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_profile_data"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# profile_data

## Purpose

Turn execution-profile files explicitly retained by accepted builds into ranked hotspot context:
which named functions accumulated the reported samples or event costs? This job neither runs the
target nor converts opaque profiles. Hotness is not a vulnerability, defect probability, proof of
reachability in another workload, or a verified source location.

<!-- generated:begin job=job_profile_data -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

profile_data

Job: `job_profile_data`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_profile_data/job.py#L1446) |
| `index` | `index.profile_data` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_profile_data/job.py#L1292) |
| `load` | `load.accepted_inputs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_profile_data/job.py#L1200) |
| `normalize` | `normalize.profile_data` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_profile_data/job.py#L1280) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | current_out | required | reject |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `profile_data` | `index` | `appsec-review/retrieval-index/2` | indexed | `analysis` | `query_engineering_signals` |
| `profile_data_handoff` | `acceptance` | `appsec-review/profile-data-handoff/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/test_signal_job_acceptance.py` |
| live | None declared |
| unit | `tests/unit/job_profile_data/test_semantics.py`<br>`tests/unit/job_profile_data/test_contract.py`<br>`tests/unit/job_profile_data/test_parsers.py`<br>`tests/unit/job_profile_data/test_ingestion.py`<br>`tests/unit/job_profile_data/test_job_graph.py`<br>`tests/unit/runtime/test_wave3_contracts.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_artifact_indexing`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_profile_data"]
  producer0["job_target_catalog"]
  input0["target_artifact_inputs"]
  input_schema0["appsec-review/target-artifact-intake/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_target_catalog"]
  input1["source_files"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_target_catalog"]
  input2["declaration_symbols"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_target_catalog"]
  input3["components"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_target_catalog"]
  input4["target_documents"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_target_catalog"]
  input5["build_units"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_target_catalog"]
  input6["catalog_documents"]
  input_schema6["appsec-review/target-catalog/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_language_build"]
  input7["topology_refinement_inputs"]
  input_schema7["appsec-review/build-topology-refinement/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_language_build"]
  input8["build_actions"]
  input_schema8["appsec-review/retrieval-index/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_language_build"]
  input9["jvm_build_actions"]
  input_schema9["appsec-review/retrieval-index/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_language_build"]
  input10["language_build_receipts"]
  input_schema10["appsec-review/language-build-handoff/2"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_language_build"]
  input11["build_workspaces"]
  input_schema11["application/octet-stream"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_artifact_indexing"]
  input12["artifact_catalog"]
  input_schema12["appsec-review/retrieval-index/2"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_artifact_indexing"]
  input13["archive_members"]
  input_schema13["appsec-review/retrieval-index/2"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_artifact_indexing"]
  input14["artifact_relationships"]
  input_schema14["appsec-review/retrieval-index/2"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_artifact_indexing"]
  input15["artifact_index_summary"]
  input_schema15["appsec-review/artifact-indexing/1"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  output0["profile_data"]
  output_schema0["appsec-review/retrieval-index/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["profile_data_handoff"]
  output_schema1["appsec-review/profile-data-handoff/1"]
  job --> output1
  output1 -. schema .-> output_schema1
```

<!-- generated:end -->

## Process

The [handler](../../src/appsec_review/jobs/job_profile_data/job.py) and
[parsers](../../src/appsec_review/jobs/job_profile_data/parsers.py) define this path; task/tool
binding omissions in the generated inventory remain [T-147](../TODO.md).

### `load`

1. Resolve declared `Job.consumes` `Artifact`s from `job_target_catalog` (`CATALOG_DOCUMENTS`,
   `SOURCE_FILES`, `BUILD_UNITS`), `job_language_build` (`LANGUAGE_BUILD_RECEIPTS`,
   `BUILD_WORKSPACES` `kind="dir"` clumps), and `job_artifact_indexing` (`ARTIFACT_CATALOG`,
   `ARTIFACT_INDEX_SUMMARY`) via `ctx.inputs(...)`, `ctx.read_json_inputs(...)`,
   `ctx.sqlite_inputs(...)`, and `ctx.dir_inputs(...)` under `jobs/<upstream>/*/current/out/<artifact>/`;
   see [job input contracts](../architecture/job-input-contracts.md). Verify bound artifacts,
   schema and snapshot agreement; an integrity error fails the attempt.
2. Retain upstream `Artifact` digests and catalog fingerprint. A build/artifact producer
   without an accepted output leaves a `language_build_unavailable` or
   `artifact_indexing_unavailable` gap that says whether the producer was disabled. Without
   artifact indexing, verify against the language-build receipt or catalog manifest instead. Without
   builds, retain empty profile input and the load gap, not a clean no-profile result. Do not
   discover extra profiles by walking an unindexed target or workspace.

### `normalize`

1. Sort receipts by build-unit identity; select only artifacts whose kind is `execution-profile`,
   sort by path/hash and cap per-unit profile report count when configured. Missing candidates
   produce `missing_profile_data` text.
2. Reject invalid origin or changed file identity. Skip duplicate path/hash pairs or oversized
   files with explicit reasons. Detect exactly one supported text format: folded stacks, perf-script,
   Callgrind or LLVM sample text. Ambiguous formats and opaque gmon, pprof and LLVM binary formats
   remain unparsed reports, not empty successful profiles.
3. Parse within input-line, line-byte, frame and normalized-row bounds. Malformed input is a gap;
   preserve parser truncation and unresolved symbol/source/line reasons. Attach report hash, build
   unit, origin and context-only semantics to each row. UTF-8 detection tolerates incomplete code
   points at its prefix boundary; the parser still validates the entire admitted text.
   Perf periods are not event identities or sample weights. Callgrind self and call-inclusive costs
   remain distinct; call rows retain callee coordinates and separate caller `callsite_*` fields.
   Malformed LLVM top-level headers leave explicit partial gaps alongside valid function totals.
4. Rank rows within each build unit by descending count, then event, symbol, module, source, line
   and stable cost/callsite/report tie breakers. Record `hotness_population`; no rows means
   unavailable, rows plus gaps partial. Report path participates in identity and tie-breaking:
   identical bytes at different paths retain all their original report attributions.
   The ordering does not make different events or workloads statistically comparable.

### `index`

1. Fingerprint each build unit's report identities with snapshot, parser, normalizer, mapping and
   upstream `Artifact` digests, plus the normalized rows/report metadata/coverage digest.
2. Write `PROFILE_DATA` (`appsec-review/retrieval-index/2`) SQLite shards into
   `jobs/job_profile_data/default/attempt_<NNNN>/out/profile_data/` containing hotspot entities and
   one profile-data coverage row per unit. Rows carry names and optional reported paths, not source
   citations.
3. Write `index-manifest.json` in `out/profile_data_handoff/` binding the emitted shards.
4. Retrieve downstream with `query_engineering_signals signal_family=profile` once merged by
   `job_review_data_indexing`. Filter optional paths against actual reported sources before
   pagination; retain producer and coverage gaps, without upgrading reported coordinates to
   verified locations. Review context routes located profiles only to that file and unlocated
   profiles to their build unit.

### `acceptance`

1. Write `accepted-profile-data.json` into `out/profile_data_handoff/` with upstream `Artifact`
   digests, parser identities, normalized build units, context-only interpretation, gaps and shard
   manifest reference.
2. Stream `appsec-review/producer-gap/1` records to `gaps.jsonl`, count normalized rows (not
   reports), seal `attempt_<NNNN>` read-only (`chmod a-w`), write `<16 KB` `status.json`
   (`appsec-review/instance-status/1` — `COMPLETED_WITH_GAPS` if any reason exists, `SUCCEEDED`
   with units, or `NOT_APPLICABLE` with none), and atomically flip
   `jobs/job_profile_data/default/current -> attempt_<NNNN>`.

## Dataflow

```mermaid
flowchart LR
  inputs["jobs/{job_target_catalog,job_language_build,job_artifact_indexing}/*/current/out/"] --> job["job_profile_data"]
  job --> load["load.accepted_inputs"]
  load --> normalize["normalize.profile_data: bounded text parsers"]
  normalize --> rows["ranked context-only rows"]
  rows --> index["index.profile_data: out/profile_data/*.sqlite"]
  index --> publish["acceptance.publish_handoff: current/out/profile_data_handoff/"]
  index --> query["query_engineering_signals: profile + reported source filter + gaps"]
  index --> context["review context: file-specific or unlocated same-build"]
  normalize -. "absent / unsupported / bounded / malformed" .-> gaps["streaming gaps.jsonl"]
  gaps --> publish
  load -. "identity mismatch" .-> stop["ProfileIntegrityError; no current flip"]
```

## Gaps

Producer text reasons stream to `jobs/job_profile_data/default/attempt_<NNNN>/gaps.jsonl` as
`appsec-review/producer-gap/1` records (`producer_reported_gap`, default non-retryable metadata
under [job interchange](../architecture/job-interchange.md); that is **not** an advisory
classification or permission to accept missing coverage).

- Input absent: `missing_profile_data`; a receipt without profiles is not evidence that execution
  was cold. No receipts follows the explicit not-applicable branch.
- Input present but unsupported: `unsupported_profile_format`, `ambiguous_profile_format`,
  `ambiguous_profile_identity`; no converter is launched.
- Coverage missing or failed: `artifact_count_truncation`, `artifact_byte_bound`,
  `profile_row_truncation`, parser `row_truncation` and `frame_truncation`, `ambiguous_symbol`,
  `ambiguous_source`, `ambiguous_line`, `missing_call_cost`, `malformed_llvm_header`, and
  `malformed_profile`. Malformed includes invalid UTF-8,
  NULs, overlong lines, invalid counts and empty/unrecognized sample structures.
  Unsupported Callgrind position layouts are named explicitly rather than fabricated source lines.
- Invalid origin, missing/escaping/symlinked report, changed hash or snapshot disagreement raises
  `ProfileIntegrityError` before `current` is updated; it is not an accepted gap document.

Each observed cause must be checked against the particular walk's approved list, with the lost
workload or sample population recorded.

## Acceptance

1. **A. Inputs:** Compare every resolved `jobs/<upstream>/*/current/out/` `Artifact` digest and
   report path/hash/origin with `LANGUAGE_BUILD_RECEIPTS` and `ARTIFACT_CATALOG`; confirm no
   unlisted profile was ingested.
2. **B. Independent comparison:** In a separately inspected retained report, sum named sample
   counts or Callgrind event costs and compare symbol/event rows, rank tie-breaks and population.
   Count omitted frames/lines independently; compare report hashes. Record unverified workloads.
3. **C. Gaps:** Group `gaps.jsonl` (`appsec-review/producer-gap/1`) records by code and retained
   reason; compare unsupported-format and truncated-row counts with actual report bytes, then the
   approved expected causes. Missing profiles are not zero hotness.
4. **D. Baseline:** On an authorized walk, save acceptance with `stepwise.py accept`; record corpus
   namespace, baseline, report identities, row counts, ranks and gaps under
   `jobs/job_profile_data/default/current/out/` for the next diff. No live acceptance is asserted
   here.

## Resume and invalidation

There is no converter, model, or cross-attempt unit checkpoint. A SQLite shard whose fingerprint
matches one in the last accepted attempt is taken from it instead of being written again; the
reports are still read and normalized. Each run executes in a fresh
`jobs/job_profile_data/default/attempt_<NNNN>/` directory, binding snapshot, report paths/hashes,
parser/normalizer/mapping identities, upstream `Artifact` digests, and normalized row/metadata/
coverage digests into SQLite shards before sealing `attempt_<NNNN>` read-only (`chmod a-w`) and
atomically flipping `current -> attempt_<NNNN>`.

Running `--restart-from-job` on `job_profile_data` or an upstream producer invokes
`prepare_topological_restart`, unlinking `current` on `job_profile_data` and transitive descendants
while preserving historical `attempt_<NNNN>` directories for forensics and keeping valid upstream
`*/current` symlinks intact. See [jobs and runtime](../architecture/jobs-and-runtime.md),
[recovery and repair](recovery-repair.md),
[retrieval](../architecture/python-and-retrieval.md),
[job-local operational tuning](job-tuning.md) and
[profile-data](profile-data.md).
