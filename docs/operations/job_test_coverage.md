---
title: "test_coverage"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_test_coverage"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# test_coverage

## Purpose

Normalize coverage reports enumerated by accepted builds and ask how much reported line, branch
and function coverage can be bound to the accepted source inventory. The job never executes tests,
searches for undeclared reports, or infers test quality or security from a percentage. Unresolved
paths remain visible but do not enter bound-source totals.

<!-- generated:begin job=job_test_coverage -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

test_coverage

Job: `job_test_coverage`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_test_coverage/job.py#L1681) |
| `index` | `index.coverage` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_test_coverage/job.py#L1517) |
| `load` | `load.accepted_inputs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_test_coverage/job.py#L1416) |
| `normalize` | `normalize.coverage` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_test_coverage/job.py#L1502) |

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
| `test_coverage` | `index` | `appsec-review/retrieval-index/2` | indexed | `analysis` | `query_engineering_signals` |
| `test_coverage_handoff` | `acceptance` | `appsec-review/test-coverage-handoff/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/test_signal_job_acceptance.py` |
| live | `tests/live/test_multivuln_coverage_fixtures.py` |
| unit | `tests/unit/job_test_coverage/test_contract.py`<br>`tests/unit/job_test_coverage/test_parsers.py`<br>`tests/unit/job_test_coverage/test_ingestion.py`<br>`tests/unit/job_test_coverage/test_job_graph.py`<br>`tests/unit/runtime/test_wave3_contracts.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_artifact_indexing`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_test_coverage"]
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
  output0["test_coverage"]
  output_schema0["appsec-review/retrieval-index/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["test_coverage_handoff"]
  output_schema1["appsec-review/test-coverage-handoff/1"]
  job --> output1
  output1 -. schema .-> output_schema1
```

<!-- generated:end -->

## Process

Source: [handler and path binding](../../src/appsec_review/jobs/job_test_coverage/job.py),
[format parsers](../../src/appsec_review/jobs/job_test_coverage/parsers.py).

### `load`

1. Resolve `CATALOG_DOCUMENTS`, `SOURCE_FILES`, `COMPONENTS`, `BUILD_UNITS`, and
   `TARGET_ARTIFACT_INPUTS` from `jobs/job_target_catalog/*/current/out/`, verifying schema, unique
   paths, and SHA-256 values. Resolve `LANGUAGE_BUILD_RECEIPTS`, `BUILD_ACTIONS`, optional
   `BUILD_WORKSPACES` (`kind="dir"`) clumps, and `ARTIFACT_CATALOG` / `ARTIFACT_INDEX_SUMMARY` from
   `jobs/<upstream>/*/current/out/` when present, requiring every snapshot to match this job.
2. Retain the catalog path/hash map, supplied build receipts, and upstream hashes. A
   producer without an accepted output leaves a `language_build_unavailable` or
   `artifact_indexing_unavailable` gap that says whether the producer was disabled; load gaps
   survive indexing and publication even with zero coverage rows. Input resolution follows
   [job input contracts](../architecture/job-input-contracts.md).

### `normalize`

1. Sort build receipts, filter configured applicable families, and select enumerated coverage
   exchange paths or coverage kinds up to AAA-scale bounds (`bounds.max_artifacts = 10000`,
   `bounds.max_artifact_bytes = 268435456`); verify each report's origin and bytes. An integrity
   failure stops rather than publishing an unsupported-report gap.
2. Skip oversized artifacts; detect LCOV, Cobertura, JaCoCo, or LLVM coverage JSON. Parse within
   AAA-scale row/file bounds (`bounds.max_rows_per_artifact = 1000000`,
   `bounds.max_files_per_artifact = 100000`, `bounds.max_path_candidates = 32`). Unsupported or
   malformed reports contribute reasons, never invented zero counters.
3. Normalize separators, file URI, and drive prefixes. Try exact catalog paths and build-root
   variants first, then unique suffixes. Bind only one match; preserve unresolved/ambiguous rows
   with null path/hash and bounded candidate lists.
4. Record overlapping bound paths across reports, retaining and summing their rows rather than
   deduplicating coverage. Sum only bound rows into build-unit totals. Successful or partially
   successful receipts without candidates emit `missing_applicable_coverage`. Zero bound rows is
   unavailable; any gaps with bound rows is partial.

### `index`

1. Fingerprint each build unit with report identities, snapshot, parser/normalizer/mapping
   versions, and upstream artifact digests.
2. Write immutable `TEST_COVERAGE` SQLite shards (`out/test_coverage/*.sqlite`,
   `appsec-review/retrieval-index/2`) containing file coverage-cell entities, one aggregate cell,
   and a coverage row; never turn unbound cells into source locations.

### `acceptance`

1. Write `accepted-test-coverage.json` (`TEST_COVERAGE_HANDOFF`,
   `out/test_coverage_handoff/accepted-test-coverage.json`, `appsec-review/test-coverage-handoff/1`)
   inside `jobs/job_test_coverage/default/attempt_<NNNN>/out/` with all units, summed totals,
   upstream digests, and `index-manifest.json`.
2. Seal `attempt_<NNNN>` read-only (`chmod a-w`), write compact `<16 KB` `status.json`
   (`appsec-review/instance-status/1`) plus streaming `gaps.jsonl`
   (`appsec-review/producer-gap/1`), and atomically flip `current -> attempt_<NNNN>`. Publish unit
   count, not file count, as the item count; use `COMPLETED_WITH_GAPS` when reasons exist,
   `SUCCEEDED` when units exist without gaps, otherwise `NOT_APPLICABLE`.

## Dataflow

```mermaid
flowchart LR
  receipts["job_language_build/*/current/out/language_build_receipts + build_workspaces"] --> job["job_test_coverage"]
  catalog["job_target_catalog/*/current/out/catalog_documents + source_files"] --> job
  job --> parse["normalize.coverage: LCOV / XML / LLVM"]
  parse --> bind["exact or unique-suffix binding"]
  bind --> index["index.coverage: current/out/test_coverage/*.sqlite"]
  index --> publish["acceptance.publish_handoff: current/out/test_coverage_handoff"]
  parse -. "malformed / unsupported / bounds" .-> gaps["gaps.jsonl"]
  bind -. "unresolved / ambiguous / overlap" .-> gaps
  job -. "changed upstream identity" .-> stop["integrity exception"]
```

## Gaps

The handler streams reason records to `gaps.jsonl` (`appsec-review/producer-gap/1`,
`producer_reported_gap`, `retryable=False`); see [job interchange](../architecture/job-interchange.md).
Non-retryable is not advisory.

- Input absent: `missing_applicable_coverage` for an applicable successful build without candidates,
  plus `language_build_unavailable` / `artifact_indexing_unavailable`.
- Present but unsupported: `unsupported_coverage_format`.
- Coverage missing or failed: `malformed_coverage`, `artifact_count_truncation`
  (`max_artifacts = 10000`), `artifact_byte_bound` (`268435456` bytes), `coverage_file_truncation`
  (`max_files_per_artifact = 100000`), `unresolved_source_path`, `ambiguous_source_path`,
  `path_candidate_truncation`, `overlapping_coverage_reports`. Parser failures include
  negative/inconsistent counts, invalid LCOV ordering, invalid JSON/XML, forbidden XML
  declarations, and exceeded parser bounds. Overlap can inflate totals: it is not a successful
  report merge.
- `CoverageIntegrityError` covers missing/bad upstream outputs, duplicate catalog paths, changed
  report hashes, invalid origin, and snapshot mismatch, aborting the attempt before `current`
  moves.

No listed cause is automatically approved for a walk; missing applicable coverage has a stated cost.

## Acceptance

1. **A. Inputs:** Compare resolved `jobs/<upstream>/*/current/out/<artifact>/` catalog,
   language-build, and artifact-index digests with `status.json` and
   `accepted-test-coverage.json`; reconcile report paths/hashes/origins and family selection
   against receipts.
2. **B. Independent comparison:** Independently count covered/total lines, branches, and functions
   in retained tool-native reports; compare exact and suffix-bound file identities against
   `SOURCE_FILES`. Recalculate totals excluding unresolved rows and explicitly account for
   overlapping reports.
3. **C. Gaps:** Read `gaps.jsonl`, group records with their retained reasons, and compare skipped
   reports, ambiguous candidates, and omitted rows with the input inventory and walk's approved
   expected causes.
4. **D. Baseline:** At authorized acceptance, use `stepwise.py accept` and record corpus namespace,
   saved baseline, report identities, bound/unbound counts, and totals for a future diff. This page
   is not evidence that tests or live acceptance ran.

## Resume and invalidation

Instances write to `jobs/job_test_coverage/default/attempt_<NNNN>/out/` and atomically flip
`current -> attempt_<NNNN>` once sealed read-only (`chmod a-w`). Reruns reuse `current` when
upstream `*/current` targets, source snapshot, and configuration match, whereas failed or
invalidated reruns execute in a fresh `attempt_<NNNN>` directory without salvaging prior unit
receipts. Running `--restart-from-job job_test_coverage` (or any upstream producer) topologically
unlinks `current` on `job_test_coverage` and its transitive descendants (`job_review_prioritization`,
`job_security_tagging`, `job_review_data_indexing`, etc.) while keeping historical `attempt_<NNNN>`
directories and upstream `*/current` intact. Content-addressed `TEST_COVERAGE` SQLite shards bind
report identities, source snapshot, parser/normalizer/mapping versions, and upstream artifact
digests. Generated task binding omissions remain [T-147](../TODO.md) and never authorize running
target tests here; see [jobs and runtime](../architecture/jobs-and-runtime.md),
[recovery and repair](recovery-repair.md), [job-local operational tuning](job-tuning.md), and
[test-coverage-ingestion](test-coverage-ingestion.md#tuning-and-whole-job-recovery-job_test_coverage).
