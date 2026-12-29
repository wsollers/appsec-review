---
title: "job_binary_evidence_indexing — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_binary_evidence_indexing"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_binary_evidence_indexing — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 3 — Analyze | **Dispatch:** `review_graph` | **Target Access:** `none` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_binary_evidence_indexing.md`](../../operations/job_binary_evidence_indexing.md) | **PDF Edition:** [`job_binary_evidence_indexing.pdf`](../pdf/job_binary_evidence_indexing.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_binary_evidence_indexing` (`binary_evidence_indexing`) |
| **Stage / Subsystem** | Stage 3 (Analyze) / `code intelligence` |
| **Execution Mode** | Index + Deterministic |
| **Steps / Tasks** | 3 steps / 3 tasks (max workers: `1`) |
| **Accepted Inputs** | 7 artifacts (6 required, 1 optional) from 2 upstream producer(s) |
| **Published Datasets** | 3 datasets (1 indexed, 2 artifact-only) |
| **Downstream Consumers** | 13 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `binary` / `coverage`, `find`, `query_dataset_inventory`, `read_excerpt`, `trace` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_target_catalog` |
| **Strict Gaps** | `false` |

### Purpose & Epistemic Boundary

Make intake-frozen binary decompilation publications retrievable as binary functions, calls,
imports and strings, with pseudo-C locations where supportable. This job does not decompile a
binary, apply debug symbols, establish original-source equivalence, or make vulnerability
findings. Managed-code functions are retained as unlocated metadata, not native pseudo-C evidence.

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
    UP0["job_target_catalog<br/>5 artifacts (5 req / 0 opt)<br/>catalog_documents, source_files +3"]:::up
    UP1["job_review_intake<br/>2 artifacts (1 req / 1 opt)<br/>binary_evidence, review_intake"]:::up
  end

  subgraph JOB["job_binary_evidence_indexing (3 steps · 3 tasks)"]
    ENGINE["job_binary_evidence_indexing<br/>Mode: Index + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>3 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_document_issue_analysis<br/>3 artifact(s)"]:::down
    DN1["job_dossier_publication<br/>3 artifact(s)"]:::down
    DN2["job_independent_review_club<br/>3 artifact(s)"]:::down
    DN3["job_inference_security_review<br/>3 artifact(s)"]:::down
    DN4["job_lean_finding_verification<br/>3 artifact(s)"]:::down
    DN5["job_owasp_control_assessment<br/>1 artifact(s)"]:::down
    DN6["job_poc_generation<br/>3 artifact(s)"]:::down
    DN7["job_remediation_planning<br/>3 artifact(s)"]:::down
    DN8["job_review_data_indexing<br/>3 artifact(s)"]:::down
    DN9["job_review_package_assembly<br/>3 artifact(s)"]:::down
    DN10["job_security_tagging<br/>3 artifact(s)"]:::down
    DN11["job_source_only_judgment<br/>3 artifact(s)"]:::down
    DN_MORE["+1 more downstream jobs"]:::down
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
    T0["accepted_publications<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_index["Step: index"]
    T1["binaries<br/>[INDEX] W1 · 1w · application"]:::INDEX
  end
  subgraph S_acceptance["Step: acceptance"]
    T2["publish_handoff<br/>[SEAL] W2 · 1w · application"]:::SEAL
  end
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
  DS0["binary_evidence_summary<br/>appsec-review/binary-evidence-index/1<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["binary_functions<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS1 --> DS1
  MCP2["MCP: find"]:::mcp
  DS1 --> MCP2
  MCP3["MCP: read_excerpt"]:::mcp
  DS1 --> MCP3
  MCP4["MCP: trace"]:::mcp
  DS1 --> MCP4
  DS2["binary_pseudo_c<br/>appsec-review/binary-source-backing/1<br/>(artifact_only)"]:::art
  PS1 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. Resolve `job_review_intake` outputs from `jobs/job_review_intake/*/current/out/` to locate its
   binary-evidence document; verify run-owned references and schemas. Separate resolved entries
   from unavailable entries by binary ID.
2. For each resolved entry, verify the external publication remains inside its configured store and
   still matches the frozen manifest hash, publication identity and binary SHA-256. Stop on change.
   Record unavailable entries as `binary_decompilation_unavailable` reasons.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_publications` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L1026`](../../../src/appsec_review/jobs/job_binary_evidence_indexing/job.py#L1026) |

### Step 2: `index` (1 task)

1. Re-read frozen intake; reject a changed resolved-ID set. For each sorted binary, load verified
   functions, calls, imports, strings and publication-gap tables. Cap functions, call sites,
   imports, strings, string cross-references and searchable text.
2. Create unlocated import entities and thunk mappings. External calls resolve by the exported
   library and symbol-within-library pair, not by an external address's numeric offset. Older
   publications without the library field resolve a qualified or bare spelling only when it
   identifies one import across the full import table, including rows omitted by index bounds.
   An exact, unambiguous admitted thunk can disambiguate a legacy bare name when both identify
   the same import. Conflicting library/name/thunk identities remain unresolved; import bounds
   cannot hide a conflicting thunk owner. For native functions with pseudo-C,
   recheck bytes, write immutable pseudo-C backing under `out/binary_pseudo_c/`, and bind locations
   under `@binary/<sha256>/<address>.c`. Preserve decompile/truncation metadata. Managed routing
   suppresses pseudo-C locations and points to the appropriate managed decompiler without running it.
3. For calls from retained functions, require a valid call-site address. Lexically match a callee
   to an expression inside a pseudo-C body, excluding comments, literals, declarations and
   unevaluated operands. One expression is located; several (even on one line) retain
   `line_match: ambiguous` without a source location; no reliable expression is unlocated.
   Unevaluated unary operands such as `sizeof sink()` are excluded without suppressing a later
   evaluated call in `sizeof(int) + sink()`. Backslash-continued comments are masked with either
   LF or CRLF line endings; accepted source bytes and their location offsets are not rewritten.
   This is a conservative derived-text anchor, not an instruction-to-source map.
   Relate callers/sites/callees when resolved; record unresolved computed calls.
4. Create unlocated string entities and bounded function-reference edges. Value clipping by
   either the exporter or indexer emits `string_value_truncated` with the string address,
   retaining the payload's `truncated` flag. Carry publication gaps and coverage flags, then write
   one SQLite binary shard under `out/binary_functions/`. Zero configured entries is
   `NOT_APPLICABLE`; unavailable entries or any reason prevents clean coverage.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `index.binaries` | **INDEX** | `1` / `application` | `load.accepted_publications` | In-process / undeclared (`T-147`) · [`job.py#L1065`](../../../src/appsec_review/jobs/job_binary_evidence_indexing/job.py#L1065) |

### Step 3: `acceptance` (1 task)

1. Use [scope publication](../../../src/appsec_review/jobs/cpp_index_scopes.py) to publish SQLite
   shards under `out/binary_functions/` alongside unavailable-scope coverage.
2. Write `binary-evidence-index-summary.json` under `out/binary_evidence_summary/` with counts for
   functions, located functions, call sites, located call sites, imports, strings and relations
   (item count is function count; relation counts come from the persisted SQLite shard), stream
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), seal
   `jobs/job_binary_evidence_indexing/default/attempt_<NNNN>/` read-only (`chmod a-w`), and
   atomically flip `current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `load.accepted_publications`, `index.binaries` | In-process / undeclared (`T-147`) · [`job.py#L1085`](../../../src/appsec_review/jobs/job_binary_evidence_indexing/job.py#L1085) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_review_intake` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | `optional` | `gap` |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `binary_evidence_summary` | `acceptance` | `appsec-review/binary-evidence-index/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `binary_functions` | `index` | `appsec-review/retrieval-index/2` | `indexed` | `binary` | `find`, `read_excerpt`, `trace` |
| `binary_pseudo_c` | `index` | `appsec-review/binary-source-backing/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `max_call_sites_per_binary` | `1000000` |
| `max_entity_text_bytes` | `65536` |
| `max_functions_per_binary` | `200000` |
| `max_imports_per_binary` | `20000` |
| `max_string_chars` | `4096` |
| `max_string_xrefs` | `64` |
| `max_strings_per_binary` | `200000` |

### Epistemic Gaps & Fail Gates

Legacy reasons are streamed to `gaps.jsonl` as `appsec-review/producer-gap/1` records with code
`producer_reported_gap` by [interchange](../../architecture/job-interchange.md); their default
non-retryable bit is not advisory classification.

- Input absent: `binary_decompilation_unavailable`; unlike no configured binary, this is lost coverage.
- Present but unsupported: `managed_code` routing. Metadata counts do not imply located evidence.
- Coverage missing or failed: inherited `publication_gap` and `publication_coverage` flags
  (analysis timeout, functions/strings not exported); `functions_truncated`, `call_sites_truncated`,
  `imports_truncated`, `strings_truncated`, `pseudo_c_truncated`, `string_xrefs_truncated`,
  `string_value_truncated`, `call_site_unaddressed` and `unresolved_call`.
  Ambiguous/unlocated calls must be inspected even without a separate gap string.
- Store escape, changed publication/manifest/binary hash, changed pseudo-C or changed planned
  entry set raises an exception. It is not evidence of a successfully published unavailable shard.

The walk must separately approve any expected cause and its lost binary coverage.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare consumed `job_review_intake` `current` attempt identity and each frozen
   binary SHA, publication identity and manifest hash; verify consumed `job_target_catalog` SQLite
   shards separately.
2. **B. Independent comparison:** Count verified publication-table rows and retained prefixes;
   compare import/function/site counts to the SQLite entities and relation counts to stored edges.
   Independently hash `out/binary_pseudo_c/` files, inspect one uniquely located and one unlocated
   ambiguous call, and verify managed functions have no native pseudo-C locations. Imports and
   strings must not acquire citations.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) records by canonical
   code plus retained reason; reconcile unavailable binaries, export flags, truncation and
   unresolved calls against publication tables and the walk's expected list.
4. **D. Baseline:** At authorized acceptance, record corpus namespace and saved `stepwise.py accept`
   baseline with publication identities and located/unlocated counts. No decompiler or live
   acceptance was run to write this page.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_binary_evidence_indexing/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256`, `input_identity`, and upstream `current` attempt bindings match. Topological
`--restart-from-job` unlinks `current` on `job_binary_evidence_indexing` and all transitive
descendants while keeping upstream `*/current` symlinks and historical `attempt_<NNNN>` directories
intact; a rerun writes into a fresh `attempt_<NNNN>/out/`, seals it read-only (`chmod a-w`), and
atomically flips `current -> attempt_<NNNN>`.

A binary shard fingerprint binds target snapshot, binary and publication identities, manifest hash,
Ghidra tool/image/export metadata, parser/normalizer and mapping limits; the binary-ID shard suffix
separates identical bytes reviewed under different IDs. See
[python and retrieval](../../architecture/python-and-retrieval.md) ([T-147](../../TODO.md)),
[job-local operational tuning](../../operations/job-tuning.md) and [binary-decompilation](../../operations/binary-decompilation.md#tuning-and-whole-job-recovery-job_binary_evidence_indexing).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_binary_evidence_indexing/test_binary_evidence_indexing_graph.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_binary_evidence_indexing/test_contract.py`<br>`tests/unit/job_binary_evidence_indexing/test_handlers.py`<br>`tests/test_binary_evidence_indexing.py` |
