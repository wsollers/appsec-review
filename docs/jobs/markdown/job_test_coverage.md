---
title: "job_test_coverage — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_test_coverage"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_test_coverage — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 2 — Understand & Build | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_test_coverage.md`](../../operations/job_test_coverage.md) | **PDF Edition:** [`job_test_coverage.pdf`](../pdf/job_test_coverage.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_test_coverage` (`test_coverage`) |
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

Normalize coverage reports enumerated by accepted builds and ask how much reported line, branch
and function coverage can be bound to the accepted source inventory. The job never executes tests,
searches for undeclared reports, or infers test quality or security from a percentage. Unresolved
paths remain visible but do not enter bound-source totals.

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

  subgraph JOB["job_test_coverage (4 steps · 4 tasks)"]
    ENGINE["job_test_coverage<br/>Mode: Index + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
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
    T1["coverage<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_index["Step: index"]
    T2["coverage<br/>[INDEX] W2 · 1w · application"]:::INDEX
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
  DS0["test_coverage<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS1 --> DS0
  MCP0["MCP: query_engineering_signals"]:::mcp
  DS0 --> MCP0
  DS1["test_coverage_handoff<br/>appsec-review/test-coverage-handoff/1<br/>(artifact_only)"]:::art
  PS0 --> DS1
  MCP1["MCP: coverage"]:::mcp
  DS1 --> MCP1
  MCP2["MCP: query_dataset_inventory"]:::mcp
  DS1 --> MCP2
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. Resolve `CATALOG_DOCUMENTS`, `SOURCE_FILES`, `COMPONENTS`, `BUILD_UNITS`, and
   `TARGET_ARTIFACT_INPUTS` from `jobs/job_target_catalog/*/current/out/`, verifying schema, unique
   paths, and SHA-256 values. Resolve `LANGUAGE_BUILD_RECEIPTS`, `BUILD_ACTIONS`, optional
   `BUILD_WORKSPACES` (`kind="dir"`) clumps, and `ARTIFACT_CATALOG` / `ARTIFACT_INDEX_SUMMARY` from
   `jobs/<upstream>/*/current/out/` when present, requiring every snapshot to match this job.
2. Retain the catalog path/hash map, supplied build receipts, and upstream hashes. Absent
   producers leave `language_build_unavailable` or `artifact_indexing_unavailable` gaps; load gaps
   survive indexing and publication even with zero coverage rows. Input resolution follows
   [job input contracts](../../architecture/job-input-contracts.md).

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_inputs` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L1415`](../../../src/appsec_review/jobs/job_test_coverage/job.py#L1415) |

### Step 2: `normalize` (1 task)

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

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `normalize.coverage` | **DET** | `1` / `application` | `load.accepted_inputs` | In-process / undeclared (`T-147`) · [`job.py#L1501`](../../../src/appsec_review/jobs/job_test_coverage/job.py#L1501) |

### Step 3: `index` (1 task)

1. Fingerprint each build unit with report identities, snapshot, parser/normalizer/mapping
   versions, and upstream artifact digests.
2. Write immutable `TEST_COVERAGE` SQLite shards (`out/test_coverage/*.sqlite`,
   `appsec-review/retrieval-index/2`) containing file coverage-cell entities, one aggregate cell,
   and a coverage row; never turn unbound cells into source locations.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `index.coverage` | **INDEX** | `1` / `application` | `load.accepted_inputs`, `normalize.coverage` | In-process / undeclared (`T-147`) · [`job.py#L1516`](../../../src/appsec_review/jobs/job_test_coverage/job.py#L1516) |

### Step 4: `acceptance` (1 task)

1. Write `accepted-test-coverage.json` (`TEST_COVERAGE_HANDOFF`,
   `out/test_coverage_handoff/accepted-test-coverage.json`, `appsec-review/test-coverage-handoff/1`)
   inside `jobs/job_test_coverage/default/attempt_<NNNN>/out/` with all units, summed totals,
   upstream digests, and `index-manifest.json`.
2. Seal `attempt_<NNNN>` read-only (`chmod a-w`), write compact `<16 KB` `status.json`
   (`appsec-review/instance-status/1`) plus streaming `gaps.jsonl`
   (`appsec-review/producer-gap/1`), and atomically flip `current -> attempt_<NNNN>`. Publish unit
   count, not file count, as the item count; use `COMPLETED_WITH_GAPS` when reasons exist,
   `SUCCEEDED` when units exist without gaps, otherwise `NOT_APPLICABLE`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `load.accepted_inputs`, `normalize.coverage`, `index.coverage` | In-process / undeclared (`T-147`) · [`job.py#L1680`](../../../src/appsec_review/jobs/job_test_coverage/job.py#L1680) |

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
| `test_coverage` | `index` | `appsec-review/retrieval-index/2` | `indexed` | `analysis` | `query_engineering_signals` |
| `test_coverage_handoff` | `acceptance` | `appsec-review/test-coverage-handoff/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `applicable_families` | `[9 items]` |
| `bounds` | `{5 keys}` |
| `mapping_identity` | `appsec-review/test-coverage-source-binding/1` |
| `normalizer_identity` | `appsec-review/test-coverage-normalizer/1` |
| `parser_identity` | `appsec-review/test-coverage-parsers/1` |

### Epistemic Gaps & Fail Gates

The handler streams reason records to `gaps.jsonl` (`appsec-review/producer-gap/1`,
`producer_reported_gap`, `retryable=False`); see [job interchange](../../architecture/job-interchange.md).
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

### Acceptance Checks (Charter A–D)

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

### Resume & Invalidation

Instances write to `jobs/job_test_coverage/default/attempt_<NNNN>/out/` and atomically flip
`current -> attempt_<NNNN>` once sealed read-only (`chmod a-w`). Reruns reuse `current` when
upstream `*/current` targets, source snapshot, and configuration match, whereas failed or
invalidated reruns execute in a fresh `attempt_<NNNN>` directory without salvaging prior unit
receipts. Running `--restart-from-job job_test_coverage` (or any upstream producer) topologically
unlinks `current` on `job_test_coverage` and its transitive descendants (`job_review_prioritization`,
`job_security_tagging`, `job_review_data_indexing`, etc.) while keeping historical `attempt_<NNNN>`
directories and upstream `*/current` intact. Content-addressed `TEST_COVERAGE` SQLite shards bind
report identities, source snapshot, parser/normalizer/mapping versions, and upstream artifact
digests. Generated task binding omissions remain [T-147](../../TODO.md) and never authorize running
target tests here; see [jobs and runtime](../../architecture/jobs-and-runtime.md),
[recovery and repair](../../operations/recovery-repair.md), [job-local operational tuning](../../operations/job-tuning.md), and
[test-coverage-ingestion](../../operations/test-coverage-ingestion.md#tuning-and-whole-job-recovery-job_test_coverage).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/test_signal_job_acceptance.py` |
| `live` | `tests/live/test_multivuln_coverage_fixtures.py` |
| `unit` | `tests/unit/job_test_coverage/test_contract.py`<br>`tests/unit/job_test_coverage/test_parsers.py`<br>`tests/unit/job_test_coverage/test_ingestion.py`<br>`tests/unit/job_test_coverage/test_job_graph.py`<br>`tests/unit/runtime/test_wave3_contracts.py` |
