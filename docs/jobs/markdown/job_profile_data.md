---
title: "job_profile_data — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_profile_data"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_profile_data — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 2 — Understand & Build | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_profile_data.md`](../../operations/job_profile_data.md) | **PDF Edition:** [`job_profile_data.pdf`](../pdf/job_profile_data.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_profile_data` (`profile_data`) |
| **Stage / Subsystem** | Stage 2 (Understand & Build) / `scanners and evidence collection` |
| **Execution Mode** | Index + Deterministic |
| **Steps / Tasks** | 4 steps / 4 tasks (max workers: `4`) |
| **Accepted Inputs** | 16 artifacts (12 required, 4 optional) from 3 upstream producer(s) |
| **Published Datasets** | 2 datasets (1 indexed, 1 artifact-only) |
| **Downstream Consumers** | 13 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `analysis` / `coverage`, `query_dataset_inventory`, `query_engineering_signals` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_artifact_indexing` |
| **Strict Gaps** | `false` |

### Purpose & Epistemic Boundary

Turn execution-profile files explicitly retained by accepted builds into ranked hotspot context:
which named functions accumulated the reported samples or event costs? This job neither runs the
target nor converts opaque profiles. Hotness is not a vulnerability, defect probability, proof of
reachability in another workload, or a verified source location.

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
    UP0["job_target_catalog<br/>7 artifacts (7 req / 0 opt)<br/>target_artifact_inputs, source_files +5"]:::up
    UP1["job_language_build<br/>5 artifacts (3 req / 2 opt)<br/>topology_refinement_inputs, build_actions +3"]:::up
    UP2["job_artifact_indexing<br/>4 artifacts (2 req / 2 opt)<br/>artifact_catalog, archive_members +2"]:::up
  end

  subgraph JOB["job_profile_data (4 steps · 4 tasks)"]
    ENGINE["job_profile_data<br/>Mode: Index + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>2 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_document_issue_analysis<br/>2 artifact(s)"]:::down
    DN1["job_dossier_publication<br/>2 artifact(s)"]:::down
    DN2["job_independent_review_club<br/>2 artifact(s)"]:::down
    DN3["job_inference_security_review<br/>2 artifact(s)"]:::down
    DN4["job_lean_finding_verification<br/>2 artifact(s)"]:::down
    DN5["job_owasp_control_assessment<br/>1 artifact(s)"]:::down
    DN6["job_poc_generation<br/>2 artifact(s)"]:::down
    DN7["job_remediation_planning<br/>2 artifact(s)"]:::down
    DN8["job_review_data_indexing<br/>2 artifact(s)"]:::down
    DN9["job_review_package_assembly<br/>2 artifact(s)"]:::down
    DN10["job_review_prioritization<br/>2 artifact(s)"]:::down
    DN11["job_security_tagging<br/>2 artifact(s)"]:::down
    DN_MORE["+1 more downstream jobs"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  UP2 --> ENGINE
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
    T0["accepted_inputs<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_normalize["Step: normalize"]
    T1["profile_data<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_index["Step: index"]
    T2["profile_data<br/>[INDEX] W2 · 1w · application"]:::INDEX
  end
  subgraph S_acceptance["Step: acceptance"]
    T3["publish_handoff<br/>[SEAL] W3 · 1w · application"]:::SEAL
  end
  T0 --> T3
  T1 --> T3
  T2 --> T3
  T0 --> T2
  T1 --> T2
  T0 --> T1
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
  DS0["profile_data<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS1 --> DS0
  MCP0["MCP: query_engineering_signals"]:::mcp
  DS0 --> MCP0
  DS1["profile_data_handoff<br/>appsec-review/profile-data-handoff/1<br/>(artifact_only)"]:::art
  PS0 --> DS1
  MCP1["MCP: coverage"]:::mcp
  DS1 --> MCP1
  MCP2["MCP: query_dataset_inventory"]:::mcp
  DS1 --> MCP2
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. Resolve declared `Job.consumes` `Artifact`s from `job_target_catalog` (`CATALOG_DOCUMENTS`,
   `SOURCE_FILES`, `BUILD_UNITS`), `job_language_build` (`LANGUAGE_BUILD_RECEIPTS`,
   `BUILD_WORKSPACES` `kind="dir"` clumps), and `job_artifact_indexing` (`ARTIFACT_CATALOG`,
   `ARTIFACT_INDEX_SUMMARY`) via `ctx.inputs(...)`, `ctx.read_json_inputs(...)`,
   `ctx.sqlite_inputs(...)`, and `ctx.dir_inputs(...)` under `jobs/<upstream>/*/current/out/<artifact>/`;
   see [job input contracts](../../architecture/job-input-contracts.md). Verify bound artifacts,
   schema and snapshot agreement; an integrity error fails the attempt.
2. Retain upstream `Artifact` digests and catalog fingerprint. Disabled or absent build/artifact
   producers leave `language_build_unavailable` or `artifact_indexing_unavailable` gaps. Without
   artifact indexing, verify against the language-build receipt or catalog manifest instead. Without
   builds, retain empty profile input and the load gap, not a clean no-profile result. Do not
   discover extra profiles by walking an unindexed target or workspace.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_inputs` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L1200`](../../../src/appsec_review/jobs/job_profile_data/job.py#L1200) |

### Step 2: `normalize` (1 task)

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

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `normalize.profile_data` | **DET** | `1` / `application` | `load.accepted_inputs` | In-process / undeclared (`T-147`) · [`job.py#L1280`](../../../src/appsec_review/jobs/job_profile_data/job.py#L1280) |

### Step 3: `index` (1 task)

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

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `index.profile_data` | **INDEX** | `1` / `application` | `load.accepted_inputs`, `normalize.profile_data` | In-process / undeclared (`T-147`) · [`job.py#L1292`](../../../src/appsec_review/jobs/job_profile_data/job.py#L1292) |

### Step 4: `acceptance` (1 task)

1. Write `accepted-profile-data.json` into `out/profile_data_handoff/` with upstream `Artifact`
   digests, parser identities, normalized build units, context-only interpretation, gaps and shard
   manifest reference.
2. Stream `appsec-review/producer-gap/1` records to `gaps.jsonl`, count normalized rows (not
   reports), seal `attempt_<NNNN>` read-only (`chmod a-w`), write `<16 KB` `status.json`
   (`appsec-review/instance-status/1` — `COMPLETED_WITH_GAPS` if any reason exists, `SUCCEEDED`
   with units, or `NOT_APPLICABLE` with none), and atomically flip
   `jobs/job_profile_data/default/current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `load.accepted_inputs`, `normalize.profile_data`, `index.profile_data` | In-process / undeclared (`T-147`) · [`job.py#L1446`](../../../src/appsec_review/jobs/job_profile_data/job.py#L1446) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | `required` | `reject` |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `profile_data` | `index` | `appsec-review/retrieval-index/2` | `indexed` | `analysis` | `query_engineering_signals` |
| `profile_data_handoff` | `acceptance` | `appsec-review/profile-data-handoff/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `bounds` | `{5 keys}` |
| `mapping_identity` | `appsec-review/profile-data-report-binding/1` |
| `normalizer_identity` | `appsec-review/profile-data-normalizer/1` |
| `parser_identity` | `appsec-review/profile-data-parsers/1` |

### Epistemic Gaps & Fail Gates

Producer text reasons stream to `jobs/job_profile_data/default/attempt_<NNNN>/gaps.jsonl` as
`appsec-review/producer-gap/1` records (`producer_reported_gap`, default non-retryable metadata
under [job interchange](../../architecture/job-interchange.md); that is **not** an advisory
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

### Acceptance Checks (Charter A–D)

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

### Resume & Invalidation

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
`*/current` symlinks intact. See [jobs and runtime](../../architecture/jobs-and-runtime.md),
[recovery and repair](../../operations/recovery-repair.md),
[retrieval](../../architecture/python-and-retrieval.md),
[job-local operational tuning](../../operations/job-tuning.md) and
[profile-data](../../operations/profile-data.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/test_signal_job_acceptance.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_profile_data/test_semantics.py`<br>`tests/unit/job_profile_data/test_contract.py`<br>`tests/unit/job_profile_data/test_parsers.py`<br>`tests/unit/job_profile_data/test_ingestion.py`<br>`tests/unit/job_profile_data/test_job_graph.py`<br>`tests/unit/runtime/test_wave3_contracts.py` |
