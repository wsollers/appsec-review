---
title: "job_target_catalog — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_target_catalog"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_target_catalog — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 1 — Acquire | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_target_catalog.md`](../../operations/job_target_catalog.md) | **PDF Edition:** [`job_target_catalog.pdf`](../pdf/job_target_catalog.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_target_catalog` (`target_catalog`) |
| **Stage / Subsystem** | Stage 1 (Acquire) / `target acquisition and build` |
| **Execution Mode** | Container + Index + Deterministic |
| **Steps / Tasks** | 5 steps / 14 tasks (max workers: `1`) |
| **Accepted Inputs** | 3 artifacts (2 required, 1 optional) from 1 upstream producer(s) |
| **Published Datasets** | 7 datasets (5 indexed, 2 artifact-only) |
| **Downstream Consumers** | 47 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `analysis`, `build`, `components`, `documents`, `source` / `coverage`, `find`, `query_dataset_inventory`, `read_excerpt`, `search`, `trace` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_review_intake` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Which files, components, build points and target-authored documents can later jobs address by
identity? The catalog publishes unbounded AAA-scale source and project inventories partitioned by
disposition (`FIRST_PARTY`, `THIRD_PARTY`, `GENERATED`, `TEST`) alongside source-resolving SQLite
retrieval shards, including explicit unsupported and omitted coverage. It refuses to treat a marker
as a successful build, a declaration-pattern symbol as semantic analysis, or a target document as
security proof.

---

## 1. Macro Architecture & Trust Boundaries

```mermaid
flowchart LR
  classDef up fill:#F1F5F9,stroke:#334155,stroke-width:1.5px,color:#0F172A
  classDef core fill:#0F172A,stroke:#0F766E,stroke-width:2px,color:#FFFFFF
  classDef iface fill:#F0FDFA,stroke:#0F766E,stroke-width:1.5px,color:#0F172A
  classDef llm fill:#F5F3FF,stroke:#6D28D9,stroke-width:1.5px,color:#0F172A
  classDef down fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef seal fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  subgraph UP["Upstream Producers (sealed current/out/)"]
    UP0["job_review_intake<br/>3 artifacts (2 req / 1 opt)<br/>model_preflight, binary_evidence +1"]:::up
  end

  subgraph JOB["job_target_catalog (5 steps · 14 tasks)"]
    ENGINE["job_target_catalog<br/>Mode: Container + Index + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>7 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_artifact_indexing<br/>4 artifact(s)"]:::down
    DN1["job_artifact_security_analysis<br/>1 artifact(s)"]:::down
    DN2["job_binary_evidence_indexing<br/>5 artifact(s)"]:::down
    DN3["job_build_environment_analysis<br/>7 artifact(s)"]:::down
    DN4["job_build_iteration<br/>7 artifact(s)"]:::down
    DN5["job_cbmc_analysis<br/>1 artifact(s)"]:::down
    DN6["job_change_context_analysis<br/>7 artifact(s)"]:::down
    DN7["job_ci_configuration_analysis<br/>7 artifact(s)"]:::down
    DN8["job_clang_static_analysis<br/>7 artifact(s)"]:::down
    DN9["job_code_graph_index<br/>7 artifact(s)"]:::down
    DN10["job_codeql_analysis<br/>7 artifact(s)"]:::down
    DN11["job_cpg_analysis<br/>7 artifact(s)"]:::down
    DN_MORE["+35 more downstream jobs"]:::down
  end
  UP0 --> ENGINE
  SEAL --> DN0
  SEAL --> DN1
  SEAL --> DN2
  SEAL --> DN3
  SEAL --> DN4
  SEAL --> DN5
  SEAL --> DN6
  SEAL --> DN7
  SEAL --> DN8
  SEAL --> DN9
  SEAL --> DN10
  SEAL --> DN11
  SEAL --> DN_MORE
```

---

## 2. Intra-Job Execution & Parallelism DAG

Ordered topologically from declared `task.dependencies` (Kahn wave sort). Tasks within the same wave execute concurrently up to configured pool/worker limits.

```mermaid
flowchart LR
  classDef DET fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef CONTAINER fill:#F0FDFA,stroke:#0F766E,stroke-width:1.5px,color:#0F172A
  classDef LLM fill:#F5F3FF,stroke:#6D28D9,stroke-width:1.5px,color:#0F172A
  classDef FEED fill:#F0F9FF,stroke:#0369A1,stroke-width:1.5px,color:#0F172A
  classDef INDEX fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef SEAL fill:#F0FDF4,stroke:#15803D,stroke-width:1.6px,color:#0F172A

  subgraph S_repository_discovery["Step: repository_discovery"]
    T0["partition_repository<br/>[DET] W0 · 1w · application"]:::DET
    T1["census_languages<br/>[DET] W1 · 1w · application"]:::DET
    T2["discover_projects<br/>[DET] W2 · 1w · application"]:::DET
  end
  subgraph S_build_discovery["Step: build_discovery"]
    T3["discover_build_systems<br/>[DET] W1 · 1w · application"]:::DET
    T4["discover_compile_commands<br/>[CONTAINER] W1 · 1w · application"]:::CONTAINER
    T5["catalog_build_targets<br/>[DET] W2 · 1w · application"]:::DET
  end
  subgraph S_retrieval_indexes["Step: retrieval_indexes"]
    T6["build_path_index<br/>[INDEX] W1 · 1w · index"]:::INDEX
    T7["build_symbol_index<br/>[INDEX] W1 · 1w · index"]:::INDEX
    T8["build_target_documents<br/>[DET] W1 · 1w · application"]:::DET
    T9["build_component_index<br/>[INDEX] W4 · 1w · index"]:::INDEX
  end
  subgraph S_component_discovery["Step: component_discovery"]
    T10["catalog_components<br/>[DET] W3 · 1w · application"]:::DET
    T11["catalog_dependencies<br/>[DET] W4 · 1w · application"]:::DET
  end
  subgraph S_publish_catalog["Step: publish_catalog"]
    T12["validate_catalog<br/>[DET] W5 · 1w · application"]:::DET
    T13["publish_handoff<br/>[SEAL] W6 · 1w · application"]:::SEAL
  end
  T3 --> T5
  T4 --> T5
  T0 --> T5
  T0 --> T3
  T0 --> T4
  T2 --> T10
  T0 --> T10
  T10 --> T11
  T12 --> T13
  T5 --> T13
  T11 --> T13
  T1 --> T13
  T6 --> T12
  T7 --> T12
  T9 --> T12
  T8 --> T12
  T0 --> T1
  T0 --> T2
  T3 --> T2
  T10 --> T9
  T0 --> T6
  T0 --> T7
  T0 --> T8
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: publish_catalog"]:::step
  PS1["Step: repository_discovery"]:::step
  PS2["Step: retrieval_indexes"]:::step
  DS0["build_units<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS0 --> DS0
  MCP0["MCP: find"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: search"]:::mcp
  DS0 --> MCP1
  DS1["catalog_documents<br/>appsec-review/target-catalog/1<br/>(artifact_only)"]:::art
  PS0 --> DS1
  MCP2["MCP: coverage"]:::mcp
  DS1 --> MCP2
  MCP3["MCP: query_dataset_inventory"]:::mcp
  DS1 --> MCP3
  DS2["components<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS2 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
  DS3["declaration_symbols<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS2 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
  MCP4["MCP: trace"]:::mcp
  DS3 --> MCP4
  DS4["source_files<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS2 --> DS4
  DS4 --> MCP0
  MCP5["MCP: read_excerpt"]:::mcp
  DS4 --> MCP5
  DS4 --> MCP1
  DS5["target_artifact_inputs<br/>appsec-review/target-artifact-intake/1<br/>(artifact_only)"]:::art
  PS1 --> DS5
  DS5 --> MCP2
  DS5 --> MCP3
  DS6["target_documents<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS2 --> DS6
  DS6 --> MCP0
  DS6 --> MCP5
  DS6 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `repository_discovery` (3 tasks)

1. Inventory the entire checkout at unbounded AAA scale (10,000+ C++ files, 100+ projects, and
   hundreds of external libraries) under configured path/asset exclusions and per-file byte limits
   (`Bounds(max_file_bytes=inventory_max_file_bytes)`) **without** `max_files` truncation. Do not
   follow symlinks. Leave out Perforce client files (`.p4config`, tickets, trust and similar), which
   can name a server and account or hold a ticket, and record only their number as
   `scm_client_files_excluded`.
2. Partition every cataloged file with an explicit disposition (`FIRST_PARTY`, `THIRD_PARTY`,
   `GENERATED`, or `TEST`) alongside delivery/scope classifications so downstream analyzers can
   prioritize first-party code while retaining complete third-party, generated, and test coverage.
   Re-read binary candidates and require their hashes and sizes to match before writing immutable
   `TARGET_ARTIFACT_INPUTS` (`out/target_artifact_inputs/`).
3. Count languages across all cataloged files. Discover manifest roots across 100+ project layouts,
   using build discovery's engine results to avoid treating generated Unity projects as independent
   generic projects.
4. Write partition, census, and project documents under `CATALOG_DOCUMENTS`
   (`out/catalog_documents/`); missing recognized manifests is a typed `empty_result` gap, not
   proof that there are no components.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `repository_discovery.partition_repository` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L305`](../../../src/appsec_review/jobs/job_target_catalog/job.py#L305) |
| W1 | `repository_discovery.census_languages` | **DET** | `1` / `application` | `repository_discovery.partition_repository` | In-process / undeclared (`T-147`) · [`job.py#L379`](../../../src/appsec_review/jobs/job_target_catalog/job.py#L379) |
| W2 | `repository_discovery.discover_projects` | **DET** | `1` / `application` | `repository_discovery.partition_repository`, `build_discovery.discover_build_systems` | In-process / undeclared (`T-147`) · [`job.py#L386`](../../../src/appsec_review/jobs/job_target_catalog/job.py#L386) |

### Step 2: `build_discovery` (3 tasks)

1. Read hash-bound descriptors through `descriptor_reader` and its per-descriptor byte ceiling.
   Changed descriptors fail; oversized descriptors retain named unread coverage.
2. Run engine and build discovery across all discovered roots. Preserve build points, descriptor
   membership, driver relationships, folded roots, demoted markers, source-only scopes, and
   orphaned sources.
3. List cataloged `compile_commands.json` files without claiming their commands ran.
4. Build descriptor packages and Android/Unity facts for each build target; derive
   `required_image_profile`. Retain facts from discovery even when smaller package byte/count
   bounds omit raw descriptor copies; a partial package cannot override those facts. Publish
   targets with discovery gaps, not inferred compiled outputs.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `build_discovery.discover_build_systems` | **DET** | `1` / `application` | `repository_discovery.partition_repository` | In-process / undeclared (`T-147`) · [`job.py#L420`](../../../src/appsec_review/jobs/job_target_catalog/job.py#L420) |
| W1 | `build_discovery.discover_compile_commands` | **CONTAINER** | `1` / `application` | `repository_discovery.partition_repository` | In-process / undeclared (`T-147`) · [`job.py#L484`](../../../src/appsec_review/jobs/job_target_catalog/job.py#L484) |
| W2 | `build_discovery.catalog_build_targets` | **DET** | `1` / `application` | `build_discovery.discover_build_systems`, `build_discovery.discover_compile_commands`, `repository_discovery.partition_repository` | In-process / undeclared (`T-147`) · [`job.py#L496`](../../../src/appsec_review/jobs/job_target_catalog/job.py#L496) |

### Step 3: `retrieval_indexes` (4 tasks)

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

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `retrieval_indexes.build_path_index` | **INDEX** | `1` / `index` | `repository_discovery.partition_repository` | In-process / undeclared (`T-147`) · [`job.py#L613`](../../../src/appsec_review/jobs/job_target_catalog/job.py#L613) |
| W1 | `retrieval_indexes.build_symbol_index` | **INDEX** | `1` / `index` | `repository_discovery.partition_repository` | In-process / undeclared (`T-147`) · [`job.py#L679`](../../../src/appsec_review/jobs/job_target_catalog/job.py#L679) |
| W1 | `retrieval_indexes.build_target_documents` | **DET** | `1` / `application` | `repository_discovery.partition_repository` | In-process / undeclared (`T-147`) · [`job.py#L837`](../../../src/appsec_review/jobs/job_target_catalog/job.py#L837) |
| W4 | `retrieval_indexes.build_component_index` | **INDEX** | `1` / `index` | `component_discovery.catalog_components` | In-process / undeclared (`T-147`) · [`job.py#L815`](../../../src/appsec_review/jobs/job_target_catalog/job.py#L815) |

### Step 4: `component_discovery` (2 tasks)

1. Assign deterministic component IDs across all discovered projects (100+ projects and external
   library roots at AAA scale); use a root fallback component when no project manifest exists.
2. Add components for programs that only the source shows (`source_components.py`), after all others, so those keep
   their IDs. They are first-party C and C++ programs that listen on the
   network and belong to no component, because the source has no project file for them. See
   [the operations page](../../operations/job_target_catalog.md#component_discovery).
3. Extract `dependencies` and `devDependencies` from `package.json`, preserving source and
   declaration location. Mark development declarations as build dependencies; ordinary
   declarations alone leave delivery unknown.
4. Record absent manifests, deferred non-Node parsers, and parsing failures in the dependency
   document. Non-object npm roots/sections and non-string constraints produce scoped
   `parser_error` gaps; retain valid sibling declarations, sections, and components. Do not claim
   a lockfile-resolved or complete dependency inventory.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `component_discovery.catalog_components` | **DET** | `1` / `application` | `repository_discovery.discover_projects`, `repository_discovery.partition_repository` | In-process / undeclared (`T-147`) · [`job.py#L529`](../../../src/appsec_review/jobs/job_target_catalog/job.py#L529) |
| W4 | `component_discovery.catalog_dependencies` | **DET** | `1` / `application` | `component_discovery.catalog_components` | In-process / undeclared (`T-147`) · [`job.py#L541`](../../../src/appsec_review/jobs/job_target_catalog/job.py#L541) |

### Step 5: `publish_catalog` (2 tasks)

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

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W5 | `publish_catalog.validate_catalog` | **DET** | `1` / `application` | `retrieval_indexes.build_path_index`, `retrieval_indexes.build_symbol_index`, `retrieval_indexes.build_component_index`, `retrieval_indexes.build_target_documents` | In-process / undeclared (`T-147`) · [`job.py#L1001`](../../../src/appsec_review/jobs/job_target_catalog/job.py#L1001) |
| W6 | `publish_catalog.publish_handoff` | **SEAL** | `1` / `application` | `publish_catalog.validate_catalog`, `build_discovery.catalog_build_targets`, `component_discovery.catalog_dependencies`, `repository_discovery.census_languages` | In-process / undeclared (`T-147`) · [`job.py#L1034`](../../../src/appsec_review/jobs/job_target_catalog/job.py#L1034) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_review_intake` | `model_preflight` | `appsec-review/model-preflight/1` | `required` | `reject` |
| `job_review_intake` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | `optional` | `gap` |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `build_units` | `publish_catalog` | `appsec-review/retrieval-index/2` | `indexed` | `build` | `find`, `search` |
| `catalog_documents` | `publish_catalog` | `appsec-review/target-catalog/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `components` | `retrieval_indexes` | `appsec-review/retrieval-index/2` | `indexed` | `components` | `find`, `search` |
| `declaration_symbols` | `retrieval_indexes` | `appsec-review/retrieval-index/2` | `indexed` | `analysis` | `find`, `search`, `trace` |
| `source_files` | `retrieval_indexes` | `appsec-review/retrieval-index/2` | `indexed` | `source` | `find`, `read_excerpt`, `search` |
| `target_artifact_inputs` | `repository_discovery` | `appsec-review/target-artifact-intake/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `target_documents` | `retrieval_indexes` | `appsec-review/retrieval-index/2` | `indexed` | `documents` | `find`, `read_excerpt`, `search` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `max_document_chunk_bytes` | `4096` |
| `max_document_chunk_lines` | `80` |
| `max_document_file_bytes` | `4194304` |
| `max_document_files` | `250000` |
| `max_document_parse_depth` | `64` |
| `max_document_parse_nodes` | `1000000` |
| `max_document_records` | `1000000` |

### Epistemic Gaps & Fail Gates

`job_target_catalog` uses `strict_gaps=True`: unit gaps are validated `appsec-review/producer-gap/1`
records streamed to `gaps.jsonl` with registered codes, deterministic gap IDs, unit/scope identity,
and retryability. Inventory and document collector mappings become `producer_reported_gap` through
`path_gap_records`, while explicit handler branches emit `parser_error` (dependency/symbol decode),
`truncated` (`MAX_CPP_SYMBOLS = 5_000_000`, document bounds, or the bound of components from source), and `empty_result` (missing
projects). SQLite coverage rows reference the observing unit's gap IDs.

| Observing unit(s) | Causes retained by the implementation | Walk interpretation |
| --- | --- | --- |
| `repository_discovery.partition_repository` | VCS `excluded_directory`, symlink, nonregular descriptor, path/per-file byte bounds | Separate configured exclusions, disposition tags (`FIRST_PARTY`, `THIRD_PARTY`, `GENERATED`, `TEST`), and binary candidates from omitted content; VCS exclusion is policy, not source coverage. |
| `repository_discovery.discover_projects` | Engine discovery gaps; no recognized project manifests | Check actual manifests/engine markers; fallback component is not discovery completeness. |
| `build_discovery.discover_build_systems`, `build_discovery.catalog_build_targets` | Unsupported descriptors, unread descriptor byte bound, engine gaps, orphaned sources, no recognized build system | Unsupported/present input or missing coverage; orphaned code is not an executable build unit. |
| `build_discovery.discover_compile_commands` | Compile database absent | Absent compile evidence, not proof compilation is unnecessary. |
| `component_discovery.catalog_components` | More than 20 listening programs without a project file (`truncated`) | The named files belong to no component and nobody reviews them as a program. |
| `component_discovery.catalog_dependencies` | Missing manifest, deferred parser, parse failure, unknown dependency delivery | Incomplete dependency/delivery knowledge; preserve each declaration's scope. |
| `retrieval_indexes` | Text decode failures, `5,000,000`-symbol ceiling or per-file byte bound, absent document kinds, document extraction/parser bounds | Compare requested versus represented files/records; absence of a kind is not automatically expected. |

`source_metric_gaps` retain SLOC-specific per-file byte/decode omissions in the partition; read
that payload when comparing metrics. Changed descriptors, target artifacts, SQLite shard hashes, or
document locations raise `CatalogIntegrityError` before `current` moves, never publishing partial
coverage as valid. See [job interchange](../../architecture/job-interchange.md).

### Acceptance Checks (Charter A–D)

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

### Resume & Invalidation

Instances write to `jobs/job_target_catalog/default/attempt_<NNNN>/out/` and atomically flip
`current -> attempt_<NNNN>` after sealing the attempt read-only (`chmod a-w`). Reruns reuse
`current` when the target snapshot, `job_review_intake/*/current`, and configuration match. Running
`--restart-from-job job_target_catalog` (or `job_review_intake`) topologically unlinks `current` on
`job_target_catalog` and all downstream consumers while preserving historical `attempt_<NNNN>`
directories and upstream `*/current` outputs. Content-addressed SQLite shard fingerprints bind
producer artifact hashes, `catalog-parser` version `5` (`MAX_CPP_SYMBOLS = 5_000_000` and
disposition tagging), retrieval normalizer, delivery policy, and `target-documents/6` JSON-aware
interface parsing. See [jobs and runtime](../../architecture/jobs-and-runtime.md),
[recovery and repair](../../operations/recovery-repair.md), [job-local operational tuning](../../operations/job-tuning.md), and
[target-analysis-planning](../../operations/target-analysis-planning.md#tuning-and-whole-job-recovery-job_target_catalog).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_target_catalog/test_catalog_graph.py`<br>`tests/integration/job_target_catalog/test_catalog_path_graph.py`<br>`tests/integration/job_target_catalog/test_catalog_documents_graph.py` |
| `live` | _None declared_ |
| `unit` | `tests/test_target_documents.py`<br>`tests/unit/job_build_environment_analysis/test_catalog_inputs.py`<br>`tests/unit/job_target_catalog/test_cataloging_languages.py`<br>`tests/unit/job_target_catalog/test_contract.py`<br>`tests/unit/job_target_catalog/test_descriptor_discovery.py`<br>`tests/unit/job_target_catalog/test_discovery.py`<br>`tests/unit/job_target_catalog/test_documents.py`<br>`tests/unit/job_target_catalog/test_graph.py`<br>`tests/unit/job_target_catalog/test_helpers.py`<br>`tests/unit/job_target_catalog/test_indexes.py`<br>`tests/unit/runtime/test_wave5_contracts.py`<br>`tests/unit/job_target_catalog/test_c_symbols.py`<br>`tests/test_build_discovery.py` |
