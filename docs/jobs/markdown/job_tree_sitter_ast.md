---
title: "job_tree_sitter_ast — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_tree_sitter_ast"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_tree_sitter_ast — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 2 — Understand & Build | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_tree_sitter_ast.md`](../../operations/job_tree_sitter_ast.md) | **PDF Edition:** [`job_tree_sitter_ast.pdf`](../pdf/job_tree_sitter_ast.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_tree_sitter_ast` (`tree_sitter_ast`) |
| **Stage / Subsystem** | Stage 2 (Understand & Build) / `code intelligence` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 4 steps / 4 tasks (max workers: `8`) |
| **Accepted Inputs** | 13 artifacts (11 required, 2 optional) from 3 upstream producer(s) |
| **Published Datasets** | 8 datasets (2 indexed, 6 artifact-only) |
| **Downstream Consumers** | 17 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `analysis` / `coverage`, `find`, `query_dataset_inventory`, `query_syntax`, `search`, `trace` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_language_build` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Provide source-bound syntax nodes and containment for accepted target and retained generated
sources, with a bounded language-neutral syntax projection where implemented. Parsing is not type
checking, name/import resolution, call-target resolution or vulnerability analysis. A parseable
tree and a complete AST shard do not imply a complete semantic projection.

The normalizer also synthesizes bounded, syntax-derived per-function CFGs and guard polarity
from admitted CST nodes and unchanged source bytes. `tree_sitter_cfg`
(`appsec-review/tree-sitter-cfg/1`) retains node/edge artifacts and a manifest; the analysis shard
exposes function summaries, CFG nodes and guards. Unsupported lowering, truncation and unknown
control flow remain explicit, independently of successful parsing. See
[CFG semantics and limits](../../architecture/tree-sitter-ast.md).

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
    UP2["job_review_intake<br/>1 artifacts (1 req / 0 opt)<br/>review_intake"]:::up
  end

  subgraph JOB["job_tree_sitter_ast (4 steps · 4 tasks)"]
    ENGINE["job_tree_sitter_ast<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>8 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_change_context_analysis<br/>6 artifact(s)"]:::down
    DN1["job_code_graph_index<br/>8 artifact(s)"]:::down
    DN2["job_codeql_analysis<br/>8 artifact(s)"]:::down
    DN3["job_document_issue_analysis<br/>4 artifact(s)"]:::down
    DN4["job_dossier_publication<br/>4 artifact(s)"]:::down
    DN5["job_independent_review_club<br/>5 artifact(s)"]:::down
    DN6["job_inference_security_review<br/>4 artifact(s)"]:::down
    DN7["job_lean_finding_verification<br/>4 artifact(s)"]:::down
    DN8["job_owasp_control_assessment<br/>3 artifact(s)"]:::down
    DN9["job_poc_generation<br/>4 artifact(s)"]:::down
    DN10["job_remediation_planning<br/>4 artifact(s)"]:::down
    DN11["job_review_data_indexing<br/>8 artifact(s)"]:::down
    DN_MORE["+5 more downstream jobs"]:::down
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
  subgraph S_plan["Step: plan"]
    T1["route_scopes<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_parse["Step: parse"]
    T2["dynamic_scopes<br/>[DET] W2 · 8w · application"]:::DET
  end
  subgraph S_acceptance["Step: acceptance"]
    T3["publish_handoff<br/>[SEAL] W3 · 1w · application"]:::SEAL
  end
  T0 --> T3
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
  PS1["Step: load"]:::step
  PS2["Step: parse"]:::step
  DS0["generated_source_backing<br/>appsec-review/generated-source-backing/1<br/>(artifact_only)"]:::art
  PS1 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["tree_sitter_acceptance<br/>appsec-review/tree-sitter-ast/1<br/>(artifact_only)"]:::art
  PS0 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["tree_sitter_ast<br/>appsec-review/tree-sitter-normalizer/1<br/>(indexed)"]:::idx
  PS2 --> DS2
  MCP2["MCP: find"]:::mcp
  DS2 --> MCP2
  MCP3["MCP: query_syntax"]:::mcp
  DS2 --> MCP3
  MCP4["MCP: search"]:::mcp
  DS2 --> MCP4
  MCP5["MCP: trace"]:::mcp
  DS2 --> MCP5
  DS3["tree_sitter_cfg<br/>appsec-review/tree-sitter-cfg/1<br/>(artifact_only)"]:::art
  PS2 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
  DS4["tree_sitter_coverage<br/>appsec-review/tree-sitter-ast/1<br/>(indexed)"]:::idx
  PS0 --> DS4
  DS4 --> MCP0
  DS5["tree_sitter_node_shards<br/>appsec-review/tree-sitter-normalizer/1<br/>(artifact_only)"]:::art
  PS2 --> DS5
  DS5 --> MCP0
  DS5 --> MCP1
  DS6["tree_sitter_scope_results<br/>appsec-review/tree-sitter-ast/1<br/>(artifact_only)"]:::art
  PS2 --> DS6
  DS6 --> MCP0
  DS6 --> MCP1
  DS7["tree_sitter_tool_io<br/>appsec-review/container-execution/1<br/>(protected)"]:::art
  PS2 --> DS7
  DS7 --> MCP0
  DS7 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. Resolve `REVIEW_INTAKE` and `job_target_catalog` `Artifact`s (`CATALOG_DOCUMENTS`,
   `SOURCE_FILES`, `DECLARATION_SYMBOLS`, `COMPONENTS`, `TARGET_DOCUMENTS`, `BUILD_UNITS`,
   `TARGET_ARTIFACT_INPUTS`) from `jobs/<upstream>/*/current/out/<artifact>/` via `Job.consumes`,
   then verify partition, component, and build-target schemas and snapshot agreement.
2. Load generated-source artifacts from `job_language_build` (`LANGUAGE_BUILD_RECEIPTS`,
   `BUILD_ACTIONS`, optional zero-copy `BUILD_WORKSPACES` `kind="dir"` clumps) through the
   [generated-source reader](../../../src/appsec_review/jobs/job_tree_sitter_ast/generated_sources.py)
   under file/byte bounds (`max_generated_files = 4096`, `max_generated_total_bytes = 134217728`),
   writing immutable backing copies into `GENERATED_SOURCE_BACKING`
   (`out/generated_source_backing/`, `appsec-review/generated-source-backing/1`); reject
   logical-path collisions with target sources.
3. Load the repository's grammar lock and resolve the pinned Tree-sitter image. Invalid lock,
   untrusted input identity, or snapshot mismatch stops; image/signature policy remains in
   [image verification](../../operations/image-pin-verification.md) and [signing](../../operations/signing.md).

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_inputs` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L653`](../../../src/appsec_review/jobs/job_tree_sitter_ast/job.py#L653) |

### Step 2: `plan` (1 task)

1. Select **all** source-in-scope catalog files with languages across unbounded AAA-scale corpora
   without corpus-dropping `max_files` truncation. Assign the deepest component/build root,
   separate generated translation scopes, route TSX explicitly, order each scope's files
   `first_party` first under the frozen review disposition table (`config/first_party.py`,
   [T-5016](../../TODO.md)), and chunk sorted files into bounded parser scopes
   (`max_files_per_scope = 256`, `max_source_bytes_per_scope = 33554432`,
   `max_file_bytes = 2097152`). Include relevant catalog exclusions and the disposition table in
   scope identity.
2. Remove Swift scopes when policy disables Swift; partition remaining scopes by locked grammar.
   Preserve missing grammars, generated-source gaps, and exclusions outside any source scope as
   unavailable/partial dispositions, never silently unplanned files.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `plan.route_scopes` | **DET** | `1` / `application` | `load.accepted_inputs` | In-process / undeclared (`T-147`) · [`job.py#L653`](../../../src/appsec_review/jobs/job_tree_sitter_ast/job.py#L653) |

### Step 3: `parse` (1 task)

1. Dispatch all planned scope chunks across the worker pool (`workers = 8`), requiring target and
   generated files to have separate read-only source mounts (`GENERATED_SOURCE_BACKING` is
   read-only backing, never writable scratch).
2. Stage each bounded scope parser request (`max_nodes_per_file = 200000`,
   `max_nodes_per_scope = 5000000`) and record container execution artifacts under
   `TREE_SITTER_TOOL_IO` (`out/tree_sitter_tool_io/`).
3. Invoke the parser container. It holds every syntax node of a scope at once (about 420 MB per MB
   of C++ source), so a scope can be within the planning limits and still not fit the container's
   memory limit. A scope whose parser is killed for memory is halved by source bytes and parsed
   again until each part fits or holds a single file. Each split writes a
   `TREE_SITTER_SCOPE_SPLIT` event, the parts have their own scope ids and name the planned scope
   in `split_from`, and `scope_count` counts the parts. Nonzero exit, timeout, or a single file
   that does not fit yields a failed scope carrying explicit `appsec-review/tree-sitter-ast/1`
   schema metadata and one gap per file without a syntax tree. Missing declared output, wrong
   grammar/image/lock identity, or malformed trusted structure raises an exception.
4. Stream normalized file records into per-scope SQLite shards: `TREE_SITTER_NODE_SHARDS`
   (`out/tree_sitter_node_shards/*.sqlite`, `appsec-review/tree-sitter-normalizer/1`),
   `TREE_SITTER_AST` (`out/tree_sitter_ast/*.sqlite`, `appsec-review/tree-sitter-normalizer/1`),
   and bounded per-function CFGs in `TREE_SITTER_CFG` (`out/tree_sitter_cfg/*.sqlite`,
   `appsec-review/tree-sitter-cfg/1`, `max_cfg_functions_per_file = 4000`,
   `max_cfg_blocks_per_function = 8192`, `max_cfg_edges_per_function = 32768`). Retain parse
   diagnostics, node limits, omitted files, and exclusions; vendored files that a scope node budget
   did not reach are counted under `counts.dispositions.excluded_files` rather than emitted as a
   gap. Add syntax-projection coverage separately: a supported mapping is still a bounded
   unresolved syntax subset; an unmapped grammar has unavailable projection.
5. Sort dispositions into `TREE_SITTER_SCOPE_RESULTS` (`out/tree_sitter_scope_results/*.json`,
   `appsec-review/tree-sitter-ast/1`) and aggregate files/bytes/nodes/diagnostics and reasons.
   Successful scope count includes partial scopes with an index, not just completely parsed scopes.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `parse.dynamic_scopes` | **DET** | `8` / `application` | `load.accepted_inputs`, `plan.route_scopes` | In-process / undeclared (`T-147`) · [`job.py#L653`](../../../src/appsec_review/jobs/job_tree_sitter_ast/job.py#L653) |

### Step 4: `acceptance` (1 task)

1. Write `TREE_SITTER_COVERAGE` (`out/tree_sitter_coverage/*.sqlite`,
   `appsec-review/tree-sitter-ast/1`) across all scope dispositions, including unavailable scopes.
2. Write `accepted-tree-sitter-ast.json` (`TREE_SITTER_ACCEPTANCE`,
   `out/tree_sitter_acceptance/accepted-tree-sitter-ast.json`, `appsec-review/tree-sitter-ast/1`)
   inside `jobs/job_tree_sitter_ast/default/attempt_<NNNN>/out/` with lock/image,
   `GENERATED_SOURCE_BACKING`, build provenance, per-scope dispositions, disposition counts,
   reasons, and shard manifest. Seal `attempt_<NNNN>` read-only (`chmod a-w`), write compact
   `<16 KB` `status.json` (`appsec-review/instance-status/1`) plus streaming `gaps.jsonl`
   (`appsec-review/producer-gap/1`), and atomically flip `current -> attempt_<NNNN>`. Item count is
   parsed nodes.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `load.accepted_inputs`, `parse.dynamic_scopes` | In-process / undeclared (`T-147`) · [`job.py#L653`](../../../src/appsec_review/jobs/job_tree_sitter_ast/job.py#L653) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | `required` | `reject` |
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

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `generated_source_backing` | `load` | `appsec-review/generated-source-backing/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `tree_sitter_acceptance` | `acceptance` | `appsec-review/tree-sitter-ast/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `tree_sitter_ast` | `parse` | `appsec-review/tree-sitter-normalizer/1` | `indexed` | `analysis` | `find`, `query_syntax`, `search`, `trace` |
| `tree_sitter_cfg` | `parse` | `appsec-review/tree-sitter-cfg/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `tree_sitter_coverage` | `acceptance` | `appsec-review/tree-sitter-ast/1` | `indexed` | `analysis` | `coverage` |
| `tree_sitter_node_shards` | `parse` | `appsec-review/tree-sitter-normalizer/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `tree_sitter_scope_results` | `parse` | `appsec-review/tree-sitter-ast/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `tree_sitter_tool_io` | `parse` | `appsec-review/container-execution/1` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `max_cfg_blocks_per_function` | `8192` |
| `max_cfg_edges_per_function` | `32768` |
| `max_cfg_functions_per_file` | `4000` |
| `max_file_bytes` | `2097152` |
| `max_files_per_scope` | `256` |
| `max_generated_files` | `4096` |
| `max_generated_total_bytes` | `134217728` |
| `max_nodes_per_file` | `200000` |
| `max_nodes_per_scope` | `5000000` |
| `max_source_bytes_per_scope` | `33554432` |
| `workers` | `8` |

### Epistemic Gaps & Fail Gates

Scope dispositions and parser reasons are streamed as `appsec-review/producer-gap/1` records to
`gaps.jsonl` (`producer_reported_gap`, `retryable=False`); see
[job interchange](../../architecture/job-interchange.md). Non-retryable metadata is not an advisory
classification.

- Input absent/failed: generated-source producer unavailable or unsuccessful build, inherited
  catalog/build gaps, container omission of a cataloged file.
- Present but unsupported: unavailable grammar, disabled Swift, generated bytes not UTF-8, and no
  syntax projection for a locked grammar.
- Coverage missing: catalog exclusions/oversize files (`max_file_bytes = 2097152`), generated
  metadata/file-byte/lane bounds, per-file/per-scope node limits (`max_nodes_per_file = 200000`,
  `max_nodes_per_scope = 5000000`), CFG bounds, parse diagnostics, and projection-specific
  limitations.
- Tooling failure: `<path>: no syntax tree: container parser failed with exit <code> (<cause>)`,
  one per missing file, where the cause is `out of memory`, `timeout` or `parser error`. Out of
  memory appears only for a file that does not fit on its own. Input hash/schema/lock mismatch,
  source-domain mixing, and missing/invalid declared parser output raise before `current` moves
  rather than publishing gap evidence.

Projection reasons live in `TREE_SITTER_COVERAGE` rows even when not duplicated into top-level
reasons. Compare both surfaces; none is automatically on a walk's approved expected list.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare resolved `jobs/<upstream>/*/current/out/<artifact>/` intake, catalog, and
   language-build digests plus `GENERATED_SOURCE_BACKING` identities with `status.json` and
   `accepted-tree-sitter-ast.json`; reconcile source-in-scope files, disposition ordering,
   exclusions, and grammar assignments against `SOURCE_FILES`.
2. **B. Independent comparison:** Count requested versus returned files across all chunked scopes
   and native parser nodes; compare `TREE_SITTER_NODE_SHARDS` and `TREE_SITTER_AST` SQLite counts.
   Independently resolve sampled byte/line spans and parent-child ordinals against target source
   and `GENERATED_SOURCE_BACKING`. Inspect syntax-projection and `TREE_SITTER_CFG` completeness
   separately from AST completeness.
3. **C. Gaps:** Group `gaps.jsonl` records and reconcile `TREE_SITTER_SCOPE_RESULTS` plus
   `TREE_SITTER_COVERAGE` with omissions, diagnostics, truncation, and disabled/unsupported
   languages. Compare every observed cause with the walk's expected list.
4. **D. Baseline:** On authorized acceptance save corpus namespace and `stepwise.py accept`
   baseline with file/node/disposition counts, grammar/image identities, and coverage. No live
   parser acceptance is established by this page.

### Resume & Invalidation

Instances write to `jobs/job_tree_sitter_ast/default/attempt_<NNNN>/out/` and atomically flip
`current -> attempt_<NNNN>` once sealed read-only (`chmod a-w`). Reruns reuse `current` when
upstream `*/current` targets, source snapshot, grammar lock, and configuration match; failed or
invalidated reruns execute all chunked scopes in a fresh `attempt_<NNNN>` directory without
salvaging partial scope outputs from earlier attempts. Running
`--restart-from-job job_tree_sitter_ast` (or any upstream producer) topologically unlinks `current`
on `job_tree_sitter_ast` and its transitive descendants (`job_code_graph_index`,
`job_review_prioritization`, `job_security_tagging`, `job_threat_model_generation`,
`job_review_data_indexing`, etc.) while keeping historical `attempt_<NNNN>` directories and
upstream `*/current` intact. Content-addressed scope shard fingerprints bind snapshot,
component/translation membership, file hashes, disposition table, delivery/source backing,
exclusions, grammar lock, image, normalizer, syntax-projection schema, and parser limits. Generated
task and language/applicability metadata limitations remain [T-147](../../TODO.md) and
[T-157](../../TODO.md); see [jobs and runtime](../../architecture/jobs-and-runtime.md),
[recovery and repair](../../operations/recovery-repair.md), [job-local operational tuning](../../operations/job-tuning.md), and
[tree-sitter-ast](../../operations/tree-sitter-ast.md#tuning-and-whole-job-recovery-job_tree_sitter_ast).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_tree_sitter_ast/test_container_parser_routes.py` |
| `live` | `tests/integration/test_tree_sitter_ast_live.py` |
| `unit` | `tests/unit/job_tree_sitter_ast/test_cfg_and_guards.py`<br>`tests/unit/job_tree_sitter_ast/test_cfg_control.py`<br>`tests/unit/job_tree_sitter_ast/test_cfg_query_bounds.py`<br>`tests/unit/job_tree_sitter_ast/test_contract.py`<br>`tests/unit/job_tree_sitter_ast/test_model.py`<br>`tests/unit/job_tree_sitter_ast/test_normalize_and_projection.py`<br>`tests/unit/job_tree_sitter_ast/test_scope_execution.py`<br>`tests/unit/job_tree_sitter_ast/test_generated_sources.py`<br>`tests/unit/job_tree_sitter_ast/test_job_and_dagster.py` |
