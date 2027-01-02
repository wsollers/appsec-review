---
title: "target_catalog"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_target_catalog"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# target_catalog

## Purpose

Which files, components, build points and target-authored documents can later jobs address by
identity? The catalog publishes unbounded AAA-scale source and project inventories partitioned by
disposition (`FIRST_PARTY`, `THIRD_PARTY`, `GENERATED`, `TEST`) alongside source-resolving SQLite
retrieval shards, including explicit unsupported and omitted coverage. It refuses to treat a marker
as a successful build, a declaration-pattern symbol as semantic analysis, or a target document as
security proof.

<!-- generated:begin job=job_target_catalog -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

target_catalog

Job: `job_target_catalog`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `build_discovery` | `build_discovery.catalog_build_targets` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_catalog/job.py#L498) |
| `build_discovery` | `build_discovery.discover_build_systems` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_catalog/job.py#L422) |
| `build_discovery` | `build_discovery.discover_compile_commands` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_catalog/job.py#L486) |
| `component_discovery` | `component_discovery.catalog_components` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_catalog/job.py#L531) |
| `component_discovery` | `component_discovery.catalog_dependencies` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_catalog/job.py#L551) |
| `publish_catalog` | `publish_catalog.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_catalog/job.py#L1048) |
| `publish_catalog` | `publish_catalog.validate_catalog` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_catalog/job.py#L1015) |
| `repository_discovery` | `repository_discovery.census_languages` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_catalog/job.py#L381) |
| `repository_discovery` | `repository_discovery.discover_projects` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_catalog/job.py#L388) |
| `repository_discovery` | `repository_discovery.partition_repository` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_catalog/job.py#L307) |
| `retrieval_indexes` | `retrieval_indexes.build_component_index` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_catalog/job.py#L827) |
| `retrieval_indexes` | `retrieval_indexes.build_path_index` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_catalog/job.py#L625) |
| `retrieval_indexes` | `retrieval_indexes.build_symbol_index` | 1 | `index` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_catalog/job.py#L691) |
| `retrieval_indexes` | `retrieval_indexes.build_target_documents` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_catalog/job.py#L849) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_review_intake` | `model_preflight` | `appsec-review/model-preflight/1` | current_out | required | reject |
| `job_review_intake` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | current_out | optional | gap |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | current_out | required | reject |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `build_units` | `publish_catalog` | `appsec-review/retrieval-index/2` | indexed | `build` | `find`, `search` |
| `catalog_documents` | `publish_catalog` | `appsec-review/target-catalog/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `components` | `retrieval_indexes` | `appsec-review/retrieval-index/2` | indexed | `components` | `find`, `search` |
| `declaration_symbols` | `retrieval_indexes` | `appsec-review/retrieval-index/2` | indexed | `analysis` | `find`, `search`, `trace` |
| `source_files` | `retrieval_indexes` | `appsec-review/retrieval-index/2` | indexed | `source` | `find`, `read_excerpt`, `search` |
| `target_artifact_inputs` | `repository_discovery` | `appsec-review/target-artifact-intake/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `target_documents` | `retrieval_indexes` | `appsec-review/retrieval-index/2` | indexed | `documents` | `find`, `read_excerpt`, `search` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_target_catalog/test_catalog_graph.py`<br>`tests/integration/job_target_catalog/test_catalog_path_graph.py`<br>`tests/integration/job_target_catalog/test_catalog_documents_graph.py` |
| live | None declared |
| unit | `tests/test_target_documents.py`<br>`tests/unit/job_build_environment_analysis/test_catalog_inputs.py`<br>`tests/unit/job_target_catalog/test_cataloging_languages.py`<br>`tests/unit/job_target_catalog/test_contract.py`<br>`tests/unit/job_target_catalog/test_descriptor_discovery.py`<br>`tests/unit/job_target_catalog/test_discovery.py`<br>`tests/unit/job_target_catalog/test_documents.py`<br>`tests/unit/job_target_catalog/test_graph.py`<br>`tests/unit/job_target_catalog/test_helpers.py`<br>`tests/unit/job_target_catalog/test_indexes.py`<br>`tests/unit/runtime/test_wave5_contracts.py`<br>`tests/unit/job_target_catalog/test_c_symbols.py`<br>`tests/test_build_discovery.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_review_intake`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_target_catalog"]
  producer0["job_review_intake"]
  input0["model_preflight"]
  input_schema0["appsec-review/model-preflight/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_review_intake"]
  input1["binary_evidence"]
  input_schema1["appsec-review/binary-evidence-intake/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_review_intake"]
  input2["review_intake"]
  input_schema2["appsec-review/review-intake/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  output0["build_units"]
  output_schema0["appsec-review/retrieval-index/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["catalog_documents"]
  output_schema1["appsec-review/target-catalog/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["components"]
  output_schema2["appsec-review/retrieval-index/2"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["declaration_symbols"]
  output_schema3["appsec-review/retrieval-index/2"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["source_files"]
  output_schema4["appsec-review/retrieval-index/2"]
  job --> output4
  output4 -. schema .-> output_schema4
  output5["target_artifact_inputs"]
  output_schema5["appsec-review/target-artifact-intake/1"]
  job --> output5
  output5 -. schema .-> output_schema5
  output6["target_documents"]
  output_schema6["appsec-review/retrieval-index/2"]
  job --> output6
  output6 -. schema .-> output_schema6
```

<!-- generated:end -->

## Process

Source: [catalog handlers](../../src/appsec_review/jobs/job_target_catalog/job.py),
[inventory](../../src/appsec_review/jobs/cataloging.py),
[build discovery](../../src/appsec_review/jobs/build_discovery.py), and
[document extraction](../../src/appsec_review/indexing/target_documents.py).
The [retrieval architecture](../architecture/python-and-retrieval.md) defines resolving indices.

### `repository_discovery`

1. Inventory the entire checkout at unbounded AAA scale (10,000+ C++ files, 100+ projects, and
   hundreds of external libraries) under configured path/asset exclusions and per-file byte limits
   (`Bounds(max_file_bytes=inventory_max_file_bytes)`) **without** `max_files` truncation. Do not
   follow symlinks. Leave out Perforce client files (`.p4config`, tickets, trust and similar), which
   can name a server and account or hold a ticket, and record only their number as
   `scm_client_files_excluded`.
2. Partition every cataloged file with an explicit disposition (`FIRST_PARTY`, `THIRD_PARTY`,
   `GENERATED`, or `TEST`) alongside delivery/scope classifications so downstream analyzers can
   prioritize first-party code while retaining complete third-party, generated, and test coverage.
   A file with a NUL byte is a binary candidate, unless it is readable UTF-16 with a byte order
   mark: that file stays in the source list, whatever its suffix, with `encoding` `utf-16`. A binary
   candidate with the suffix of a source language is also a `binary_source_file` gap.
   Re-read binary candidates and require their hashes and sizes to match before writing immutable
   `TARGET_ARTIFACT_INPUTS` (`out/target_artifact_inputs/`).
3. Count languages across all cataloged files. Discover manifest roots across 100+ project layouts,
   using build discovery's engine results to avoid treating generated Unity projects as independent
   generic projects.
4. Write partition, census, and project documents under `CATALOG_DOCUMENTS`
   (`out/catalog_documents/`); missing recognized manifests is a typed `empty_result` gap, not
   proof that there are no components.

### `build_discovery`

1. Read hash-bound descriptors through `descriptor_reader` and its per-descriptor byte ceiling, as
   UTF-8 or as UTF-16 with a byte order mark. Changed descriptors fail; oversized descriptors
   retain named unread coverage.
2. Run engine and build discovery across all discovered roots. Preserve build points, descriptor
   membership, driver relationships, folded roots, demoted markers, source-only scopes, and
   orphaned sources.
3. List cataloged `compile_commands.json` files without claiming their commands ran.
4. Build descriptor packages and Android/Unity facts for each build target; derive
   `required_image_profile`. Retain facts from discovery even when smaller package byte/count
   bounds omit raw descriptor copies; a partial package cannot override those facts. Publish
   targets with discovery gaps, not inferred compiled outputs.

### `component_discovery`

1. Assign deterministic component IDs across all discovered projects (100+ projects and external
   library roots at AAA scale); use a root fallback component when no project manifest exists.
2. Add components for programs that only the source shows (`source_components.py`), after all others, so those keep
   their IDs. A build tool of the code base may generate the project files, and then the source has none. Such a
   component has `manifest: null`, `found_by: "listening-source"` and `found_because` with the places:
   - The reason is a first-party C or C++ file that no component owns and no project lists. It opens a socket that waits
     for others, or calls a method of a first-party class that does, at most two files away. The declared type of the
     object decides which class is called; the same name on another class does not count. Test, generated and
     third-party code never counts.
   - The component is the nearest folder with the start of one program (`main`, `WinMain`), in it or in a single
     folder below it. Without a program start it is the folder of the file, if nothing outside uses it.
   - A socket class that a file with an owner calls is shared code and forms no component. Neither does a file in the
     top folder. The control assessment names these files when nobody else owns them.
   - It gets no file that a project lists, and it is never above the folder of another component unless its own program
     starts there. So no file has two owners because of this step.
   - At most 20 such components are made, those with a program start and the most listening files first. A gap names
     the files of the others.
3. Extract `dependencies` and `devDependencies` from `package.json` (UTF-8, or UTF-16 with a byte
   order mark), preserving source and declaration location. Mark development declarations as build dependencies; ordinary
   declarations alone leave delivery unknown.
4. Record absent manifests, deferred non-Node parsers, and parsing failures in the dependency
   document. Non-object npm roots/sections and non-string constraints produce scoped
   `parser_error` gaps; retain valid sibling declarations, sections, and components. Do not claim
   a lockfile-resolved or complete dependency inventory.

### `retrieval_indexes`

1. Write `SOURCE_FILES` (`out/source_files/<fingerprint>.sqlite`, `appsec-review/retrieval-index/2`)
   for all source-in-scope files without file-count truncation, retaining path/hash/byte locations,
   `disposition` (`FIRST_PARTY`, `THIRD_PARTY`, `GENERATED`, `TEST`), and per-file decodable text.
   Preserve decode failures and inventory gaps.
2. Write `DECLARATION_SYMBOLS` (`out/declaration_symbols/<fingerprint>.sqlite`,
   `appsec-review/retrieval-index/2`) from the declaration scanner and dedicated C/C++ entity
   extractor (`c_symbols.py`, `catalog-parser` version `5`), carrying each file's `disposition`
   (`FIRST_PARTY`, `THIRD_PARTY`, `GENERATED`, `TEST`) up to the AAA-scale ceiling of `5,000,000`
   symbols (`MAX_CPP_SYMBOLS = 5_000_000`). Name oversize or undecodable symbol sources and derive
   exact byte spans from the hash-verified original bytes, preserving CRLF. Text is read as strict
   UTF-8, then UTF-16 with a byte order mark, then Windows-1252, and the file entity records the
   `encoding`. Data with a NUL character is not indexed as text, and neither is a file of unknown
   type that only reads as Windows-1252 and holds control characters.
3. Write `COMPONENTS` (`out/components/<fingerprint>.sqlite`, `appsec-review/retrieval-index/2`)
   from catalog component identities.
4. Select target documents from the cataloged inventory under AAA-scale bounds
   (`max_document_files = 250000`, `max_document_file_bytes = 4194304`,
   `max_document_records = 1000000`, `max_document_parse_nodes = 1000000`) and write
   `TARGET_DOCUMENTS` (`out/target_documents/<fingerprint>.sqlite`,
   `appsec-review/retrieval-index/2`). Verify source hashes and line/byte ranges before adding
   document entities and references. JSON interfaces use one bounded JSON decoder for values,
   decoded keys, and structural member spans, then share operation extraction with YAML without
   reserializing source bytes. Unresolved references remain gaps, not fetched or inferred
   definitions.

### `publish_catalog`

1. Rehash the four SQLite retrieval shards (`SOURCE_FILES`, `DECLARATION_SYMBOLS`, `COMPONENTS`,
   `TARGET_DOCUMENTS`); reject missing or changed indices.
2. Write `BUILD_UNITS` (`out/build_units/<fingerprint>.sqlite`, `appsec-review/retrieval-index/2`)
   from target actions and compile-database identities, with separate coverage for discovered
   actions and available compile units.
3. Write `index-manifest.json` and `target-catalog.json` under `CATALOG_DOCUMENTS`
   (`out/catalog_documents/`, `appsec-review/target-catalog/1`) inside
   `jobs/job_target_catalog/default/attempt_<NNNN>/out/`.
4. Seal `attempt_<NNNN>` read-only (`chmod a-w`), write compact `<16 KB` `status.json`
   (`appsec-review/instance-status/1`) plus streaming `gaps.jsonl`
   (`appsec-review/producer-gap/1`), and atomically flip `current -> attempt_<NNNN>`.
   `security_findings` is empty by design, not an assessment of target safety.

## Dataflow

```mermaid
flowchart LR
  checkout["target checkout + job_review_intake/*/current"] --> job["job_target_catalog"]
  job --> partition["repository_discovery.partition_repository (FIRST_PARTY / THIRD_PARTY / GENERATED / TEST)"]
  partition --> binaries["current/out/target_artifact_inputs"]
  partition --> discover["build_discovery.discover_build_systems"]
  discover --> targets["build_discovery.catalog_build_targets"]
  discover --> projects["repository_discovery.discover_projects"]
  partition -- "listening source without a project" --> components
  projects --> components["component_discovery.catalog_components"]
  components --> deps["component_discovery.catalog_dependencies"]
  partition --> indexes["retrieval_indexes"]
  components --> indexes
  targets --> publish["publish_catalog.publish_handoff"]
  deps --> publish
  indexes --> publish
  publish --> outputs["current/out/{catalog_documents,source_files,declaration_symbols,components,target_documents,build_units}"]
  discover -. "unsupported / unread / orphaned" .-> gaps["gaps.jsonl"]
  indexes -. "bounds / absent kinds / decode" .-> gaps
```

## Gaps

`job_target_catalog` uses `strict_gaps=True`: unit gaps are validated `appsec-review/producer-gap/1`
records streamed to `gaps.jsonl` with registered codes, deterministic gap IDs, unit/scope identity,
and retryability. Inventory and document collector mappings become `producer_reported_gap` through
`path_gap_records`, while explicit handler branches emit `parser_error` (dependency/symbol decode),
`truncated` (`MAX_CPP_SYMBOLS = 5_000_000`, document bounds, or the bound of components from source), and `empty_result` (missing
projects). SQLite coverage rows reference the observing unit's gap IDs.

| Observing unit(s) | Causes retained by the implementation | Walk interpretation |
| --- | --- | --- |
| `repository_discovery.partition_repository` | VCS `excluded_directory`, symlink, nonregular descriptor, path/per-file byte bounds, `binary_source_file` (suffix of a source language, but not readable text) | Separate configured exclusions, disposition tags (`FIRST_PARTY`, `THIRD_PARTY`, `GENERATED`, `TEST`), and binary candidates from omitted content; VCS exclusion is policy, not source coverage. |
| `repository_discovery.discover_projects` | Engine discovery gaps; no recognized project manifests | Check actual manifests/engine markers; fallback component is not discovery completeness. |
| `build_discovery.discover_build_systems`, `build_discovery.catalog_build_targets` | Unsupported descriptors, unread descriptor byte bound, engine gaps, orphaned sources, no recognized build system | Unsupported/present input or missing coverage; orphaned code is not an executable build unit. |
| `build_discovery.discover_compile_commands` | Compile database absent | Absent compile evidence, not proof compilation is unnecessary. |
| `component_discovery.catalog_components` | More than 20 listening programs without a project file (`truncated`) | The named files belong to no component and nobody reviews them as a program. |
| `component_discovery.catalog_dependencies` | Missing manifest, deferred parser, parse failure, unknown dependency delivery | Incomplete dependency/delivery knowledge; preserve each declaration's scope. |
| `retrieval_indexes` | Text decode failures, `5,000,000`-symbol ceiling or per-file byte bound, absent document kinds, document extraction/parser bounds | Compare requested versus represented files/records; absence of a kind is not automatically expected. |

`source_metric_gaps` retain SLOC-specific per-file byte/decode omissions in the partition; read
that payload when comparing metrics. Changed descriptors, target artifacts, SQLite shard hashes, or
document locations raise `CatalogIntegrityError` before `current` moves, never publishing partial
coverage as valid. See [job interchange](../architecture/job-interchange.md).

## Acceptance

1. **A. Inputs:** Match resolved `jobs/job_review_intake/*/current/out/` admission and target
   fingerprint to `status.json` and `target-catalog.json`. Confirm `repository_discovery`
   inventoried the full checkout without `max_files` truncation and recorded `FIRST_PARTY`,
   `THIRD_PARTY`, `GENERATED`, and `TEST` dispositions.
2. **B. Independent comparison:** Compare cataloged text files by disposition, binary candidates,
   descriptor matches/retentions, language counts, and SLOC across all projects/libraries with an
   independent file walk under the same exclusions. Check build roots/drivers against descriptor
   lines and compare SQLite shard entity counts and sampled source hashes/locations against source
   bytes.
3. **C. Gaps:** Group `gaps.jsonl` records by reason/path and examine document coverage and
   source-metric omissions. Distinguish missing input, unsupported input, and parsing/bound losses;
   stop for every cause outside the walk's expected-gaps list.
4. **D. Baseline:** Use `stepwise.py accept` only after those comparisons; record corpus namespace
   and the saved inventory/shard-count/disposition baseline, including exclusions and descriptor
   coverage.

## Resume and invalidation

Instances write to `jobs/job_target_catalog/default/attempt_<NNNN>/out/` and atomically flip
`current -> attempt_<NNNN>` after sealing the attempt read-only (`chmod a-w`). Reruns reuse
`current` when the target snapshot, `job_review_intake/*/current`, and configuration match. Running
`--restart-from-job job_target_catalog` (or `job_review_intake`) topologically unlinks `current` on
`job_target_catalog` and all downstream consumers while preserving historical `attempt_<NNNN>`
directories and upstream `*/current` outputs. Content-addressed SQLite shard fingerprints bind
producer artifact hashes, `catalog-parser` version `5` (`MAX_CPP_SYMBOLS = 5_000_000` and
disposition tagging), retrieval normalizer, delivery policy, and `target-documents/6` JSON-aware
interface parsing. See [jobs and runtime](../architecture/jobs-and-runtime.md),
[recovery and repair](recovery-repair.md), [job-local operational tuning](job-tuning.md), and
[target-analysis-planning](target-analysis-planning.md#tuning-and-whole-job-recovery-job_target_catalog).
