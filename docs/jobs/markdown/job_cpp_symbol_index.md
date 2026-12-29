---
title: "job_cpp_symbol_index — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_cpp_symbol_index"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_cpp_symbol_index — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 3 — Analyze | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_cpp_symbol_index.md`](../../operations/job_cpp_symbol_index.md) | **PDF Edition:** [`job_cpp_symbol_index.pdf`](../pdf/job_cpp_symbol_index.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_cpp_symbol_index` (`cpp_symbol_index`) |
| **Stage / Subsystem** | Stage 3 (Analyze) / `code intelligence` |
| **Execution Mode** | Index + Deterministic |
| **Steps / Tasks** | 3 steps / 3 tasks (max workers: `2`) |
| **Accepted Inputs** | 18 artifacts (11 required, 7 optional) from 3 upstream producer(s) |
| **Published Datasets** | 4 datasets (2 indexed, 2 artifact-only) |
| **Downstream Consumers** | 15 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `analysis` / `coverage`, `find`, `query_dataset_inventory`, `query_precomputed`, `trace` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_cpp_compiled_analysis` |
| **Strict Gaps** | `false` |

### Purpose & Epistemic Boundary

Recover compiler-aware symbol definitions, declarations and reference/call neighborhoods from
accepted C/C++ compile scopes using clangd. These are navigation and cross-check facts, not
vulnerabilities or proof that every dynamic call is known. Symbols outside accepted sources are
counted but not indexed as source evidence.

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
    UP1["job_cpp_compiled_analysis<br/>8 artifacts (2 req / 6 opt)<br/>cpp_build_graph, clang_ast +6"]:::up
    UP2["job_evidence_collection<br/>3 artifacts (2 req / 1 opt)<br/>static_tool_observations, static_tool_evidence +1"]:::up
  end

  subgraph JOB["job_cpp_symbol_index (3 steps · 3 tasks)"]
    ENGINE["job_cpp_symbol_index<br/>Mode: Index + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>4 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_code_graph_index<br/>4 artifact(s)"]:::down
    DN1["job_codeql_analysis<br/>4 artifact(s)"]:::down
    DN2["job_document_issue_analysis<br/>2 artifact(s)"]:::down
    DN3["job_dossier_publication<br/>2 artifact(s)"]:::down
    DN4["job_independent_review_club<br/>3 artifact(s)"]:::down
    DN5["job_inference_security_review<br/>2 artifact(s)"]:::down
    DN6["job_lean_finding_verification<br/>2 artifact(s)"]:::down
    DN7["job_owasp_control_assessment<br/>2 artifact(s)"]:::down
    DN8["job_poc_generation<br/>2 artifact(s)"]:::down
    DN9["job_remediation_planning<br/>2 artifact(s)"]:::down
    DN10["job_review_data_indexing<br/>4 artifact(s)"]:::down
    DN11["job_review_package_assembly<br/>2 artifact(s)"]:::down
    DN_MORE["+3 more downstream jobs"]:::down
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
    T0["accepted_cpp<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_index["Step: index"]
    T1["scopes<br/>[INDEX] W1 · 1w · application"]:::INDEX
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
  DS0["clangd_coverage<br/>appsec-review/cpp-index-coverage/1<br/>(indexed)"]:::idx
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  DS1["clangd_summary<br/>appsec-review/cpp-symbol-index/1<br/>(artifact_only)"]:::art
  PS0 --> DS1
  DS1 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS1 --> MCP1
  DS2["clangd_symbols<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS1 --> DS2
  MCP2["MCP: find"]:::mcp
  DS2 --> MCP2
  MCP3["MCP: query_precomputed"]:::mcp
  DS2 --> MCP3
  MCP4["MCP: trace"]:::mcp
  DS2 --> MCP4
  DS3["clangd_tool_io<br/>appsec-review/container-execution/1<br/>(protected)"]:::art
  PS1 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. Read the accepted compiled-analysis result and manifest through the
   [input contract](../../architecture/job-input-contracts.md). Require this snapshot.
2. Require a `SUCCEEDED` catalog with commands; verify the compile database bytes, equality to
   the catalog's command array, and materialized source/build mapping. The compiled producer,
   not this job, applies `_USABLE_BUILD_STATUSES` to builds and can turn a usable
   `COMPLETED_WITH_GAPS` build into a `SUCCEEDED` catalog. Other catalog statuses and catalogs
   without commands are unavailable cases, not empty scopes.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_cpp` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L941`](../../../src/appsec_review/jobs/job_cpp_symbol_index/job.py#L941) |

### Step 2: `index` (1 task)

1. Re-load scopes and reject changes to the planned scope-ID set. Partition compile commands by
   declared Clang support; scopes with no supported commands become `SKIPPED_NA` without launch.
2. In bounded parallel scope workers, check the per-scope checkpoint. Otherwise invoke
   `tool-clangd-indexer` over rewritten accepted compile commands using `--executor=all-TUs`
   and YAML output. [Image pinning](../../operations/image-pin-verification.md) and
   [signing](../../operations/signing.md) remain shared launch gates.
3. Compare stderr's processed translation units with the supported database, then parse only the
   supported YAML document subset. Preserve timeout, OOM, exit, output truncation, missing units,
   malformed document and document-cap reasons. Diagnostic paths include spaces and must match
   complete accepted filenames, not whitespace-delimited prefixes. Truncated stderr emits an
   incomplete-diagnostics gap and certifies zero processed units, even if all processing markers
   survived; omitted units still count only absent markers.
   Translation-unit counts deduplicate only identical accepted command, source-hash and rebased
   file/working-directory/argument identities. Accepted driver differences survive identity even
   when replay rewrites both drivers to `clang`/`clang++`.
   `compile_contexts` records those hashes and marker/ambiguity/processed flags.
   Distinct commands or working directories for one file cannot be distinguished by these
   diagnostics: all such contexts are unprocessed with a named gap and
   `ambiguous_translation_units` count. Markers are not per-configuration exit receipts.
4. Accept unique clangd IDs with an accepted definition or canonical declaration, preferring the
   definition. Map zero-based UTF-16 positions to half-open byte spans in the same bytes whose
   accepted hash was verified, preserving CRLF and non-ASCII text. Reject out-of-range, reversed,
   mid-surrogate and clangd packed-position overflow coordinates with a source-location gap;
   they are not external symbols. On a line with invalid UTF-8, positions resolve only up to the first
   invalid byte; later ones are gaps. An absent end remains a point, not a whole-file span.
   Count external-only
   symbols separately; admit symbols `first_party` first under `max_symbols_per_scope` using the
   frozen disposition table (`config/first_party.py`), recording `symbols_by_disposition` and
   `excluded_symbols_by_disposition` where only a first-party exclusion emits the symbol-limit gap.
   Identical repeated symbol documents are idempotent. A repeated ID with different contents
   retains the existing first-record behavior but emits an unmerged-record gap; the producer does
   not guess how conflicting definitions or declaration fragments should merge.
   Unknown document tags, invalid symbol IDs and unsupported reference-document shapes are
   counted in `unaccounted_documents` with partial coverage, not silently counted as fully indexed.
   Additional fields within supported records are tolerated; this is not a complete semantic
   YAML schema validator.
5. Link retained reference containers and targets: call-bit references become `CALLS`, others
   `REFERENCES`. Retain recursive calls; resolved non-call self-references do not create edges
   or inflate the unresolved count. Aggregate repeated edges with occurrence counts and bounded,
   byte-validated locations. The relation cap rejects only new edges: later occurrences of
   retained edges still count. Rejected references contribute to `unresolved_references` and
   the relation-limit gap. No over-budget edge or fabricated source position is published.
6. Publish one analysis shard per scope and save its checkpoint. Coverage is unavailable for a
   failed exit with no symbols, partial with reasons, complete otherwise.

Configuration loading and the job boundary validate `workers`, `max_documents_per_scope`
(`2,000,000` AAA-scale default under [T-5275](../../TODO.md)), `max_symbols_per_scope` (`500,000`
default), `max_relations_per_scope` (`2,000,000` default) and `locations_per_relation` as positive
integers. Booleans, strings, floats, missing values and nonpositive values are rejected, not
coerced or clamped. There is no additional upper cap. The separate centrally resolved
`source_dispositions` table and generic `enabled` setting retain their existing validation.
Disposition resolution preserves the typed symbol-index bounds.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `index.scopes` | **INDEX** | `1` / `application` | `load.accepted_cpp` | In-process / undeclared (`T-147`) · [`job.py#L950`](../../../src/appsec_review/jobs/job_cpp_symbol_index/job.py#L950) |

### Step 3: `acceptance` (1 task)

1. Verify per-scope SQLite shards under `out/clangd_symbols/` and unavailable-scope coverage under
   `out/clangd_coverage/` alongside tool receipts in `out/clangd_tool_io/`. Known unsupported-only
   scopes receive empty shards with `SKIPPED_NA` producer metadata, not a fabricated SQLite
   coverage status. Only absent accepted scopes receive the generic
   `unavailable: no accepted C/C++ project scopes` row.
2. Write `cpp-symbol-index-summary.json` under `out/clangd_summary/` retaining upstream attempt
   bindings, per-scope results, counts and reasons (including `not_applicable_scopes` and separate
   `scopes`, `indexed_scopes` and `not_applicable_scopes` counts), stream canonical
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), seal
   `jobs/job_cpp_symbol_index/default/attempt_<NNNN>/` read-only (`chmod a-w`), and atomically flip
   `current -> attempt_<NNNN>`. Item count is accepted symbols; external symbols are not included.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `load.accepted_cpp`, `index.scopes` | In-process / undeclared (`T-147`) · [`job.py#L966`](../../../src/appsec_review/jobs/job_cpp_symbol_index/job.py#L966) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | `optional` | `gap` |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `clangd_coverage` | `acceptance` | `appsec-review/cpp-index-coverage/1` | `indexed` | `analysis` | `coverage` |
| `clangd_summary` | `acceptance` | `appsec-review/cpp-symbol-index/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `clangd_symbols` | `index` | `appsec-review/retrieval-index/2` | `indexed` | `analysis` | `find`, `query_precomputed`, `trace` |
| `clangd_tool_io` | `index` | `appsec-review/container-execution/1` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `locations_per_relation` | `8` |
| `max_documents_per_scope` | `2000000` |
| `max_relations_per_scope` | `2000000` |
| `max_symbols_per_scope` | `500000` |
| `workers` | `2` |

### Epistemic Gaps & Fail Gates

The source streams canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`;
[interchange](../../architecture/job-interchange.md) wraps legacy text reasons as
`producer_reported_gap` (`retryable: false`), which does not make them advisory.

- Input absent or upstream failed: unavailable compiled catalog and no compile commands.
  Unsupported compile units are explicit `SKIPPED_NA` decisions, not missing supported-unit
  failures.
- Tooling failure: clangd timeout, OOM or nonzero exit; malformed YAML and an incomplete final
  document also prevent trustworthy full coverage.
- Coverage missing: processed/expected translation-unit mismatch, truncated stdout or stderr,
  ambiguous compile contexts, unsupported/unmerged documents, unresolved accepted-source positions,
  and document/symbol/relation limits (`2,000,000` / `500,000` / `2,000,000` defaults). External
  symbols and unresolved references are separate counters, not automatically gap records or
  evidence of complete resolution.
- Changed source/database/manifest or a matching checkpoint with missing/changed evidence is an
  integrity exception, not a successfully published gap.

Check each cause and its affected scope against the walk's user-approved expected list.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Match consumed `job_cpp_compiled_analysis` and `job_target_catalog` `current`
   attempt bindings, source-map hashes and normalized compile database; account for supported
   versus skipped commands.
2. **B. Independent comparison:** Compare clangd stderr's processed-file set with exact supported
   compile contexts, retaining the ambiguity gap for a multiply configured filename. Count accepted
   versus external YAML symbols independently; resolve sampled declaration spans against source
   bytes and compare call-bit references to stored edges and occurrence counts.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes and compare
   each missing unit, parse failure or truncation to raw stdout/stderr and configured bounds;
   record unsupported inputs separately and stop for any unapproved cause.
4. **D. Baseline:** On authorized acceptance, save the corpus namespace and `stepwise.py accept`
   baseline with symbol/edge counts and translation-unit sets. This documentation is not live
   clangd acceptance.

The native triggers in [T-5233](../../TODO.md) remain unverified by offline units. An authorized
acceptance must capture the pinned 23.1.0 YAML/diagnostics for declarations and definitions of the
same symbol and for one filename under distinct arguments and working directories. Does that
release emit duplicate symbol fragments or a different Refs shape, and can it attest each exact
selected configuration? If duplicate fragments occur, the desired merge/conflict policy must be
decided from that evidence before changing first-record semantics. Until then, no merged-symbol
or per-configuration native assurance is claimed. This repair changes no native tool, image,
asset lock or launch grant; build, smoke, integration and live acceptance were not run.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_cpp_symbol_index/default/current` when its `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256` (up to
compatible `[operational.*]` tuning), `input_identity`, and upstream `current` attempt bindings
match. Topological `--restart-from-job` unlinks `current` on `job_cpp_symbol_index` and all
transitive descendants while keeping valid upstream `*/current` symlinks and historical
`attempt_<NNNN>` directories intact; any rerun executes all scopes inside a fresh
`jobs/job_cpp_symbol_index/default/attempt_<NNNN>/` directory without consulting another attempt's
scope checkpoint ([analyzer attempt scopes](../../operations/analyzer-attempt-scopes.md)), seals `out/` read-only
(`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`. Clangd's native YAML is the pinned
stdout stream in `out/clangd_tool_io/`, not a detached `NativeResultReference` product. Composition
follows [python and retrieval](../../architecture/python-and-retrieval.md); see
[job-local operational tuning](../../operations/job-tuning.md) and
[cpp-index-jobs](../../operations/cpp-index-jobs.md#tuning-and-whole-job-recovery-job_cpp_symbol_index).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_cpp_symbol_index/test_cpp_symbol_index_graph.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_cpp_symbol_index/test_contract.py`<br>`tests/unit/job_cpp_symbol_index/test_clangd_yaml.py`<br>`tests/unit/job_cpp_symbol_index/test_handlers.py`<br>`tests/unit/job_cpp_symbol_index/test_symbol_budget.py`<br>`tests/test_clangd_indexer_tool.py`<br>`tests/unit/job_code_graph_index/test_graph_truth.py::test_clangd_variable_reference_and_occurrences_survive_real_normalization`<br>`tests/test_analyzer_attempt_scopes.py` |
