---
title: "job_artifact_indexing — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_artifact_indexing"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_artifact_indexing — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 2 — Understand & Build | **Dispatch:** `review_graph` | **Target Access:** `none` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_artifact_indexing.md`](../../operations/job_artifact_indexing.md) | **PDF Edition:** [`job_artifact_indexing.pdf`](../pdf/job_artifact_indexing.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_artifact_indexing` (`artifact_indexing`) |
| **Stage / Subsystem** | Stage 2 (Understand & Build) / `scanners and evidence collection` |
| **Execution Mode** | Index + Deterministic |
| **Steps / Tasks** | 3 steps / 5 tasks (max workers: `8`) |
| **Accepted Inputs** | 7 artifacts (6 required, 1 optional) from 2 upstream producer(s) |
| **Published Datasets** | 4 datasets (3 indexed, 1 artifact-only) |
| **Downstream Consumers** | 19 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `artifacts` / `coverage`, `query_artifacts`, `query_dataset_inventory`, `query_precomputed`, `trace` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_language_build` |
| **Strict Gaps** | `false` |

### Purpose & Epistemic Boundary

Give accepted build outputs and separately admitted target artifacts stable retrieval identities,
archive-member membership and bounded producing/linking relationships. The question is what bytes
were retained and how strongly their provenance is known, not whether an artifact is safe,
delivered to production, or uniquely attributable to a compiler action.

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
    UP0["job_target_catalog<br/>4 artifacts (4 req / 0 opt)<br/>catalog_documents, target_artifact_inputs +2"]:::up
    UP1["job_language_build<br/>3 artifacts (2 req / 1 opt)<br/>language_build_receipts, build_workspaces +1"]:::up
  end

  subgraph JOB["job_artifact_indexing (3 steps · 5 tasks)"]
    ENGINE["job_artifact_indexing<br/>Mode: Index + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>4 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_artifact_security_analysis<br/>4 artifact(s)"]:::down
    DN1["job_codeql_analysis<br/>4 artifact(s)"]:::down
    DN2["job_debug_symbol_indexing<br/>4 artifact(s)"]:::down
    DN3["job_dependency_intelligence<br/>4 artifact(s)"]:::down
    DN4["job_document_issue_analysis<br/>4 artifact(s)"]:::down
    DN5["job_dossier_publication<br/>4 artifact(s)"]:::down
    DN6["job_independent_review_club<br/>4 artifact(s)"]:::down
    DN7["job_inference_security_review<br/>4 artifact(s)"]:::down
    DN8["job_lean_finding_verification<br/>4 artifact(s)"]:::down
    DN9["job_owasp_control_assessment<br/>3 artifact(s)"]:::down
    DN10["job_poc_generation<br/>4 artifact(s)"]:::down
    DN11["job_profile_data<br/>4 artifact(s)"]:::down
    DN_MORE["+7 more downstream jobs"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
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

  subgraph S_load["Step: load"]
    T0["accepted_builds<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_index["Step: index"]
    T1["catalogs<br/>[INDEX] W1 · 1w · application"]:::INDEX
    T2["members<br/>[INDEX] W1 · 1w · application"]:::INDEX
    T3["relationships<br/>[INDEX] W1 · 1w · application"]:::INDEX
  end
  subgraph S_acceptance["Step: acceptance"]
    T4["publish_handoff<br/>[SEAL] W2 · 1w · application"]:::SEAL
  end
  T1 --> T4
  T2 --> T4
  T3 --> T4
  T0 --> T1
  T0 --> T2
  T0 --> T3
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: acceptance"]:::step
  PS1["Step: index"]:::step
  DS0["archive_members<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS1 --> DS0
  MCP0["MCP: query_artifacts"]:::mcp
  DS0 --> MCP0
  DS1["artifact_catalog<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS1 --> DS1
  DS1 --> MCP0
  MCP1["MCP: query_precomputed"]:::mcp
  DS1 --> MCP1
  DS2["artifact_index_summary<br/>appsec-review/artifact-indexing/1<br/>(artifact_only)"]:::art
  PS0 --> DS2
  MCP2["MCP: coverage"]:::mcp
  DS2 --> MCP2
  MCP3["MCP: query_dataset_inventory"]:::mcp
  DS2 --> MCP3
  DS3["artifact_relationships<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS1 --> DS3
  DS3 --> MCP0
  MCP4["MCP: trace"]:::mcp
  DS3 --> MCP4
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. Resolve `language_build_receipts` and `build_workspaces` from `job_language_build` via
   `Job.consumes` (`jobs/job_language_build/*/current/out/<artifact>/`). Require this target
   snapshot; validate receipt schema and unique build-unit identities without truncation caps on
   upstream build artifact counts (`max_artifacts = 100000` by default, configurable up to
   `1,000,000` for AAA-scale multi-project builds under [T-5275](../../TODO.md)).
2. Distinguish build completion from receipt completeness. A typed `build_outcome=built`
   with `SUCCEEDED` or `COMPLETED_WITH_GAPS` may contribute verified products; older receipts
   without that field retain the legacy `SUCCEEDED` test. Failed/not-run receipts retain
   reasons but must publish no artifacts. Verify the workspace manifest, every admitted
   artifact's canonical workspace path, bytes, size and membership, including shared objects.
   A [Windows MSVC receipt](../../operations/windows-msvc-build.md) instead binds the exact verified x64 PE/PDB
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

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_builds` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L1408`](../../../src/appsec_review/jobs/job_artifact_indexing/job.py#L1408) |

### Step 2: `index` (3 tasks)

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

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `index.catalogs` | **INDEX** | `1` / `application` | `load.accepted_builds` | In-process / undeclared (`T-147`) · [`job.py#L914`](../../../src/appsec_review/jobs/job_artifact_indexing/job.py#L914) |
| W1 | `index.members` | **INDEX** | `1` / `application` | `load.accepted_builds` | In-process / undeclared (`T-147`) · [`job.py#L1163`](../../../src/appsec_review/jobs/job_artifact_indexing/job.py#L1163) |
| W1 | `index.relationships` | **INDEX** | `1` / `application` | `load.accepted_builds` | In-process / undeclared (`T-147`) · [`job.py#L1301`](../../../src/appsec_review/jobs/job_artifact_indexing/job.py#L1301) |

### Step 3: `acceptance` (1 task)

1. Verify all newly written `artifact_catalog`, `archive_members`, and `artifact_relationships`
   SQLite shards inside `jobs/job_artifact_indexing/default/attempt_<NNNN>/out/`.
2. Write `accepted-index.json` under `out/artifact_index_summary/` with consumed upstream attempt
   identities, target artifacts, artifact/shard counts and deduplicated reasons, stream canonical
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), seal `attempt_<NNNN>/` read-only (`chmod a-w`), and
   atomically flip `jobs/job_artifact_indexing/default/current -> attempt_<NNNN>`. Item count is
   shards, not artifacts; reasons yield `COMPLETED_WITH_GAPS`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `index.catalogs`, `index.members`, `index.relationships` | In-process / undeclared (`T-147`) · [`job.py#L1474`](../../../src/appsec_review/jobs/job_artifact_indexing/job.py#L1474) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `archive_members` | `index` | `appsec-review/retrieval-index/2` | `indexed` | `artifacts` | `query_artifacts` |
| `artifact_catalog` | `index` | `appsec-review/retrieval-index/2` | `indexed` | `artifacts` | `query_artifacts`, `query_precomputed` |
| `artifact_index_summary` | `acceptance` | `appsec-review/artifact-indexing/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `artifact_relationships` | `index` | `appsec-review/retrieval-index/2` | `indexed` | `artifacts` | `query_artifacts`, `trace` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `catalog_parser_identity` | `appsec-review/produced-artifact-catalog/1` |
| `mapping_identity` | `appsec-review/receipt-workspace-mapping/1` |
| `max_artifact_bytes` | `4294967296` |
| `max_artifacts` | `100000` |
| `max_strings_per_artifact` | `8000` |
| `max_symbols_per_artifact` | `20000` |
| `member_extractor_identity` | `appsec-review/accepted-archive-member-manifest/1` |
| `member_parser_identity` | `appsec-review/archive-member-normalizer/1` |
| `normalizer_identity` | `appsec-review/produced-artifact-normalizer/1` |
| `relationship_parser_identity` | `appsec-review/produced-artifact-relations/2` |

### Epistemic Gaps & Fail Gates

The job streams canonical `appsec-review/producer-gap/1` records to `gaps.jsonl` via
`ctx.record_gap(...)` (`GapStreamWriter`); [interchange](../../architecture/job-interchange.md)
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

### Acceptance Checks (Charter A–D)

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

### Resume & Invalidation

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
[python and retrieval](../../architecture/python-and-retrieval.md),
[input contracts](../../architecture/job-input-contracts.md),
[job-local operational tuning](../../operations/job-tuning.md) and
[artifact-indexing](../../operations/artifact-indexing.md#tuning-and-whole-job-recovery-job_artifact_indexing).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | `tests/acceptance/job_artifact_indexing/test_artifact_index_shard_layout.py`<br>`tests/acceptance/test_dependency_output_bounds.py::test_artifact_index_count_is_bounded_by_the_classified_catalog` |
| `integration` | `tests/integration/job_artifact_indexing/test_artifact_indexing_graph.py`<br>`tests/integration/job_artifact_indexing/test_artifact_indexing_throughput.py`<br>`tests/integration/job_artifact_indexing/test_artifact_input_contracts.py`<br>`tests/integration/job_artifact_indexing/test_artifact_indexing_scale.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_artifact_indexing/test_contract.py`<br>`tests/unit/job_artifact_indexing/test_handler_wiring.py`<br>`tests/unit/job_artifact_indexing/test_job_graph.py`<br>`tests/unit/job_artifact_indexing/test_identities.py`<br>`tests/unit/job_artifact_indexing/test_receipt_validation.py`<br>`tests/unit/job_artifact_indexing/test_native_product_closure.py`<br>`tests/unit/job_artifact_indexing/test_target_artifacts.py`<br>`tests/unit/job_artifact_indexing/test_catalogs.py`<br>`tests/unit/job_artifact_indexing/test_members.py`<br>`tests/unit/job_artifact_indexing/test_relationships.py`<br>`tests/unit/job_artifact_indexing/test_shards.py` |
