---
title: "job_code_graph_index — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_code_graph_index"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_code_graph_index — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 3 — Analyze | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_code_graph_index.md`](../../operations/job_code_graph_index.md) | **PDF Edition:** [`job_code_graph_index.pdf`](../pdf/job_code_graph_index.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_code_graph_index` (`code_graph_index`) |
| **Stage / Subsystem** | Stage 3 (Analyze) / `code intelligence` |
| **Execution Mode** | Index |
| **Steps / Tasks** | 5 steps / 5 tasks (max workers: `2`) |
| **Accepted Inputs** | 48 artifacts (23 required, 25 optional) from 9 upstream producer(s) |
| **Published Datasets** | 7 datasets (2 indexed, 5 artifact-only) |
| **Downstream Consumers** | 14 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `analysis`, `graph` / `coverage`, `list_codeql_databases`, `query_call_paths`, `query_code_graph`, `query_codeql_neighborhood`, `query_cpg_slice`, `query_dataset_inventory`, `query_observations` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_clang_static_analysis`, `job_svf_alias_analysis`, `job_review_prioritization`, `job_cpg_analysis` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Normalize accepted CodeQL exports into bounded, source-resolving graph facts, cross-check them
against independent native producers, and correlate scanner code flows. The graph supplies
review context, not vulnerability findings. Missing exports, incomplete neighborhoods and absent
secondary evidence cannot become negative evidence; disagreement removes direct eligibility
rather than being resolved by majority vote.

The same job also composes an Alternate CPG from admitted syntax/CFG, compiler, CodeQL and
scanner context. This is a separate `analysis/alternate-cpg` projection, not a claim that the
retired Joern producer ran or that syntax-derived edges have compiler-level authority.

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
    UP2["job_tree_sitter_ast<br/>8 artifacts (2 req / 6 opt)<br/>tree_sitter_ast, tree_sitter_coverage +6"]:::up
    UP3["job_codeql_analysis<br/>6 artifacts (2 req / 4 opt)<br/>codeql_database, codeql_predecessor_import +4"]:::up
    UP4["job_clang_static_analysis<br/>4 artifacts (2 req / 2 opt)<br/>clang_static_observations, clang_static_scope_coverage +2"]:::up
    UP5["job_cpg_analysis<br/>4 artifacts (2 req / 2 opt)<br/>cpg_graph_coverage, cpg_scope_coverage +2"]:::up
    UP6["job_cpp_symbol_index<br/>4 artifacts (2 req / 2 opt)<br/>clangd_symbols, clangd_coverage +2"]:::up
    UP7["job_svf_alias_analysis<br/>4 artifacts (2 req / 2 opt)<br/>svf_alias_sets, svf_alias_scope_coverage +2"]:::up
    UP8["job_review_prioritization<br/>3 artifacts (2 req / 1 opt)<br/>priority_items, prioritization_documents +1"]:::up
  end

  subgraph JOB["job_code_graph_index (5 steps · 5 tasks)"]
    ENGINE["job_code_graph_index<br/>Mode: Index<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>7 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_detailed_finding_report<br/>2 artifact(s)"]:::down
    DN1["job_document_issue_analysis<br/>2 artifact(s)"]:::down
    DN2["job_dossier_publication<br/>2 artifact(s)"]:::down
    DN3["job_independent_review_club<br/>4 artifact(s)"]:::down
    DN4["job_inference_security_review<br/>2 artifact(s)"]:::down
    DN5["job_lean_finding_verification<br/>2 artifact(s)"]:::down
    DN6["job_owasp_control_assessment<br/>2 artifact(s)"]:::down
    DN7["job_poc_generation<br/>2 artifact(s)"]:::down
    DN8["job_remediation_planning<br/>2 artifact(s)"]:::down
    DN9["job_review_data_indexing<br/>7 artifact(s)"]:::down
    DN10["job_review_package_assembly<br/>2 artifact(s)"]:::down
    DN11["job_security_tagging<br/>5 artifact(s)"]:::down
    DN_MORE["+2 more downstream jobs"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  UP2 --> ENGINE
  UP3 --> ENGINE
  UP4 --> ENGINE
  UP5 --> ENGINE
  UP6 --> ENGINE
  UP7 --> ENGINE
  UP8 --> ENGINE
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
    T0["accepted_inputs<br/>[INDEX] W0 · 1w · index"]:::INDEX
  end
  subgraph S_normalize["Step: normalize"]
    T1["scopes<br/>[INDEX] W1 · 1w · index"]:::INDEX
  end
  subgraph S_crosscheck["Step: crosscheck"]
    T2["scopes<br/>[INDEX] W2 · 1w · index"]:::INDEX
  end
  subgraph S_correlate["Step: correlate"]
    T3["scopes<br/>[INDEX] W3 · 1w · index"]:::INDEX
  end
  subgraph S_acceptance["Step: acceptance"]
    T4["publish_handoff<br/>[SEAL] W4 · 1w · index"]:::SEAL
  end
  T0 --> T4
  T3 --> T4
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
  PS1["Step: correlate"]:::step
  PS2["Step: normalize"]:::step
  DS0["alternate_cpg<br/>appsec-review/alternate-cpg/1<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["alternate_cpg_index<br/>appsec-review/alternate-cpg/1<br/>(indexed)"]:::idx
  PS0 --> DS1
  MCP2["MCP: query_call_paths"]:::mcp
  DS1 --> MCP2
  MCP3["MCP: query_cpg_slice"]:::mcp
  DS1 --> MCP3
  DS2["code_graph_checkpoints<br/>appsec-review/code-graph-checkpoint/1<br/>(artifact_only)"]:::art
  PS1 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
  DS3["code_graph_facts<br/>appsec-review/graph-fact/1<br/>(indexed)"]:::idx
  PS1 --> DS3
  MCP4["MCP: list_codeql_databases"]:::mcp
  DS3 --> MCP4
  MCP5["MCP: query_code_graph"]:::mcp
  DS3 --> MCP5
  MCP6["MCP: query_codeql_neighborhood"]:::mcp
  DS3 --> MCP6
  MCP7["MCP: query_observations"]:::mcp
  DS3 --> MCP7
  DS4["code_graph_scorecard<br/>appsec-review/graph-quality-scorecard/1<br/>(artifact_only)"]:::art
  PS0 --> DS4
  DS4 --> MCP0
  DS4 --> MCP1
  DS5["code_graph_stages<br/>appsec-review/code-graph-stage/1<br/>(artifact_only)"]:::art
  PS2 --> DS5
  DS5 --> MCP0
  DS5 --> MCP1
  DS6["code_graph_summary<br/>appsec-review/code-graph-index/1<br/>(artifact_only)"]:::art
  PS0 --> DS6
  DS6 --> MCP0
  DS6 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. Read accepted CodeQL graph-export records and the accepted retrieval manifest. Verify the
   catalog release pin, export/source identities and source files for successful scopes.
2. Assign secondary clangd, LLVM IR, Clang AST, Tree-sitter (`tree-sitter`) and SVF shards,
   analyzer observations, scanner observations and optional priority context to matching scopes.
   Restore missing secondary shards only through their own accepted producer handoffs, not
   arbitrary files.
3. Bind those shard references, the frozen source-disposition table (`config/first_party.py`) and
   scope/export/release/settings identities. Reuse scope checkpoints only when required
   graph/validation releases are declared and output hashes verify.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_inputs` | **INDEX** | `1` / `index` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L295`](../../../src/appsec_review/jobs/job_code_graph_index/job.py#L295) |

### Step 2: `normalize` (1 task)

1. For unreused scopes with successful exports, validate bounded export documents and map rows
   against accepted source bytes and catalog classifications (`appsec-review/graph-catalog/1`
   revision 4, classifying `send`/`sendto`/`sendmsg`/`write`/`writev` as `network_output` and
   `fwrite` as `file_write` under [T-5017](../../TODO.md)).
2. Build call sites, sinks, entry points, flow summaries, dataflow paths, guards and ranges,
   retaining ambiguity, unresolved operands, language-specific unavailability and truncation.
   A `dataflow_path` copies its sink site's classification so eligibility cannot diverge from
   `sink_site`. Drop facts located in non-`first_party` files with per-family
   `excluded_<disposition>` counts while preserving paths with a first-party source or sink (plus
   that sink site) and every function symbol as a callee boundary ([T-5016](../../TODO.md)).
   Enforce path/step/text bounds; do not promote post-dominating-only checks to guarding predicates.
   A function over `max_neighbors_per_function` keeps every call once before any call's further possible
   targets (`truncated_neighbors`). A flow's paths are searched shortest first, up to 4,096 paths or
   262,144 partial paths (`path_enumeration_bound`); a flow that only returns to its own start is named
   `flow_without_end`.
3. Write a normalized stage with facts, symbols, relations and per-family coverage. Failed or
   absent exports skip this stage, not the later unavailable-family publication.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `normalize.scopes` | **INDEX** | `1` / `index` | `load.accepted_inputs` | In-process / undeclared (`T-147`) · [`job.py#L369`](../../../src/appsec_review/jobs/job_code_graph_index/job.py#L369) |

### Step 3: `crosscheck` (1 task)

1. Read that stage and independent call producers (`clangd`, Clang AST, LLVM IR, and `tree-sitter`
   syntax call expressions matched by exact span or C/C++ callee-name position). Compare supported call locations/targets;
   preserve agree, disagree, partial and not-covered states and bounded secondary-only sites
   (syntax never contradicts).
2. Apply analyzer sink corroboration when available, then SVF cross-checking. Only appropriately
   closed-world/complete points-to evidence can contradict a graph claim; open-world absence is
   not a refutation.
3. Record disagreements and secondary-only coverage, update family coverage and write the
   crosschecked stage. Do not equate exact symbol linking with independent security validation.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `crosscheck.scopes` | **INDEX** | `1` / `index` | `load.accepted_inputs`, `normalize.scopes` | In-process / undeclared (`T-147`) · [`job.py#L396`](../../../src/appsec_review/jobs/job_code_graph_index/job.py#L396) |

### Step 4: `correlate` (1 task)

1. Reuse a scope whose checkpoint and shards still verify, from this attempt or an earlier completed
   one. For an unavailable export,
   publish no graph facts and one unavailable row per family plus a database card.
2. Otherwise correlate tool-observation code flows against the graph; use optional priority only
   as context. Retain broken/unindexed flow reasons with a bounded diagnostic list, and apply
   seeded coverage limits.
3. Publish one graph SQLite shard per family, database card and bounded producer-neighborhood
   SQLite shard under `out/code_graph_facts/`, `out/code_graph_stages/`, and
   `out/code_graph_checkpoints/`. Neighborhoods retain IR flow, analyzer diagnostics, linked clangd
   symbols and optional seeded CPG function facts; they are partial when populated, unavailable
   otherwise.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `correlate.scopes` | **INDEX** | `1` / `index` | `load.accepted_inputs`, `crosscheck.scopes` | In-process / undeclared (`T-147`) · [`job.py#L518`](../../../src/appsec_review/jobs/job_code_graph_index/job.py#L518) |

### Step 5: `acceptance` (1 task)

1. Verify every consumed secondary/analyzer/observation/priority `Artifact` resolved via
   `Job.consumes` from `jobs/<upstream>/*/current/out/<artifact>/` and all newly written graph
   shards inside `jobs/job_code_graph_index/default/attempt_<NNNN>/out/`. Missing consumed
   identities is an integrity error.
2. Write `code-graph-summary.json` under `out/code_graph_summary/` (with family coverage counts and
   scope/database/fact/reuse counts) and `graph-quality-scorecard.json` (`code_graph_scorecard`,
   `appsec-review/graph-quality-scorecard/1`,
   [closed schema](../../schemas/graph-quality-scorecard.schema.json)) plus
   `graph-quality-scorecard.txt` under `out/code_graph_scorecard/`.
3. Build the bounded Alternate CPG over consumed inputs and the newly produced graph shards.
   Publish node/edge/path JSONL and `alternate-cpg-summary.json` under `out/alternate_cpg/`, and
   the `analysis/alternate-cpg` SQLite shard under `out/alternate_cpg_index/`, both under
   `appsec-review/alternate-cpg/1`, stream canonical `appsec-review/producer-gap/1` records to
   `gaps.jsonl`, write `<16 KB` `status.json` (`appsec-review/instance-status/1`), seal
   `attempt_<NNNN>/` read-only (`chmod a-w`), and atomically flip `current -> attempt_<NNNN>`.
   Preserve resolution tiers, inherited coverage and explicit fallback/omission reasons;
   source-hash disagreement cannot be reconciled by display name. Summary counters distinguish
   nodes, semantic edges, syntactic fallback edges, linked entry points and precomputed sink paths
   from the original graph-family fact count.

   Calls that a compiler producer resolved keep its target. The others are matched by qualifier, class,
   receiver type and argument count; a link that rests on the name alone is marked `name_only`. See
   [how a call gets its target](../../operations/code-graph-index.md#how-a-call-gets-its-target).

   The build verifies every accepted CFG artifact first, then assembles one source file at a time.
   Nodes, edges and the sort runs behind the published order are kept in unlinked scratch files
   under the unit directory and the temporary directory, so memory follows the compact symbol and call
   indexes rather than the total CFG size. Up to four processes read the Tree-sitter shards of
   a large target ahead of the build; the result does not depend on them. Scratch space is released when
   the step ends, including after a kill. Plan disk for it: scratch, the JSONL and the shard exist at the
   same time.
   Accepted index files that `load` read in full in the same attempt are not read again to check their
   digest, unless their device, inode, size, mtime or ctime has changed. The new shards always are.

`query_cpg_slice` and `query_call_paths` read the published Alternate CPG shard through the
authenticated database boundary. They retain producer gaps, deadlines, bounded depth/hops and
cursor identity. Failure to find a path within a bound does not prove nonreachability; neither a
slice nor a syntactic fallback supplies an independent semantic security verdict.

A large graph can't be read within one lookup's deadline. The review club and the inference review
therefore build a compact lookup index once, before their first lookup, at
`data/indexing/graph-lookup/<shard sha256>.v1.sqlite`; every process of the run shares it read-only.
It says only how nodes and edges connect: returned records still come from the published shard, and
the same shard filters and index selection apply. A failed build fails the job. A missing or
different index makes a lookup answer with a named gap, never with "no path".
The index is staged and sorted on disk, so neither its build nor a lookup needs memory in proportion to
the graph, and no graph size is refused. SQLite sorts in the temporary directory: plan space there and
beside the index.

The same step builds one file per syntax shard of `job_tree_sitter_ast`, at
`data/indexing/cfg-lookup/<shard sha256>.v1.sqlite`, for `query_cfg_function` and
`query_guard_dominators`. It holds the path, lines, names and node IDs that these lookups select
functions by; the CFG still comes from the shard. A shard without a CFG has an empty file, so "no
function" and "not indexed" stay apart. The rules above apply: here the gap means "not known", never
"no guard".

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W4 | `acceptance.publish_handoff` | **SEAL** | `1` / `index` | `load.accepted_inputs`, `correlate.scopes` | In-process / undeclared (`T-147`) · [`job.py#L607`](../../../src/appsec_review/jobs/job_code_graph_index/job.py#L607) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_clang_static_analysis` | `clang_static_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_clang_static_analysis` | `clang_static_summary` | `appsec-review/clang-static-analysis-handoff/1` | `required` | `reject` |
| `job_clang_static_analysis` | `clang_static_raw` | `application/json` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_database` | `appsec-review/codeql-database-dir/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_predecessor_import` | `appsec-review/codeql-predecessor-import/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_graph_export` | `appsec-review/codeql-graph-export/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | `required` | `reject` |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | `required` | `reject` |
| `job_codeql_analysis` | `codeql_cache_initialization` | `appsec-review/codeql-cache-initialization/1` | `optional` | `gap` |
| `job_cpg_analysis` | `cpg_graph_coverage` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpg_analysis` | `cpg_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_cpg_analysis` | `cpg_summary` | `appsec-review/cpg-analysis/1` | `required` | `reject` |
| `job_cpg_analysis` | `cpg_binary` | `application/octet-stream` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | `optional` | `gap` |
| `job_cpp_symbol_index` | `clangd_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_symbol_index` | `clangd_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_cpp_symbol_index` | `clangd_summary` | `appsec-review/cpp-symbol-index/1` | `required` | `reject` |
| `job_cpp_symbol_index` | `clangd_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_review_prioritization` | `priority_items` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_review_prioritization` | `prioritization_documents` | `appsec-review/review-prioritization/1` | `required` | `reject` |
| `job_review_prioritization` | `prioritization_signals` | `appsec-review/review-prioritization-signals/1` | `optional` | `gap` |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_svf_alias_analysis` | `svf_alias_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_svf_alias_analysis` | `svf_alias_summary` | `appsec-review/svf-alias-analysis-handoff/1` | `required` | `reject` |
| `job_svf_alias_analysis` | `svf_alias_raw` | `application/json` | `optional` | `gap` |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_cfg` | `appsec-review/tree-sitter-cfg/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_scope_results` | `appsec-review/tree-sitter-ast/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_acceptance` | `appsec-review/tree-sitter-ast/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `alternate_cpg` | `acceptance` | `appsec-review/alternate-cpg/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `alternate_cpg_index` | `acceptance` | `appsec-review/alternate-cpg/1` | `indexed` | `analysis` | `query_call_paths`, `query_cpg_slice` |
| `code_graph_checkpoints` | `correlate` | `appsec-review/code-graph-checkpoint/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `code_graph_facts` | `correlate` | `appsec-review/graph-fact/1` | `indexed` | `graph` | `list_codeql_databases`, `query_code_graph`, `query_codeql_neighborhood`, `query_observations` |
| `code_graph_scorecard` | `acceptance` | `appsec-review/graph-quality-scorecard/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `code_graph_stages` | `normalize` | `appsec-review/code-graph-stage/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `code_graph_summary` | `acceptance` | `appsec-review/code-graph-index/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `graph` | `{8 keys}` |
| `workers` | `2` |

### Epistemic Gaps & Fail Gates

The producer streams canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`;
[interchange](../../architecture/job-interchange.md) maps legacy reason strings to
`producer_reported_gap` (`retryable: false`), not advisory status.

- Input absent/failed: `export_unavailable`, missing secondary producer/neighborhood output and
  missing source/priority coverage. An unavailable export produces no positive family facts.
- Coverage missing: inexact/macro/unmapped locations; unclassified sinks/sources; unavailable or
  truncated operand text; unknown sink-operand constraint; post-dominating-only checks; unsupported
  or non-integral ranges; unresolved indirect calls; limited flow summaries; truncated path steps,
  ambiguous step locations, unmatched sources and omitted paths.
- Independent disagreement: `cross_check_disagreements`, `svf_cross_check_disagreements`,
  `secondary_only`; unresolvable clangd references and per-edge location omissions are retained.
- Correlation/neighborhood loss: `sarif_correlation_broken`, missing flow indices, producer not
  run, and bounded flow/diagnostic/symbol/CPG/trace/related-symbol rows. Inspect shard coverage as
  well as top-level outcome reasons.
- Export hash/source/cross-scope/catalog-pin errors or disappearance of consumed shards raise an
  integrity exception. They are not successful graph coverage gaps.

Known limitations still require the walk's explicit expected-cause decision.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare consumed `job_codeql_analysis`, `job_target_catalog`, and secondary
   producer `current` attempt bindings and shard hashes; verify scope assignment.
2. **B. Independent comparison:** Count native export rows versus accepted/dropped facts per family;
   resolve sampled spans against source bytes. Independently compare a call against clangd/IR and
   a closed-world SVF result, and trace one SARIF code flow to graph relations. Count unavailable
   family rows and bounded neighborhood rows separately.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes, reconcile
   family and neighborhood coverage with export truncations, disagreement states and broken-flow
   records, then check the walk's approved list.
4. **D. Baseline:** On authorized acceptance save corpus namespace and `stepwise.py accept` baseline
   with scope/family counts, export/shard identities and cross-check states. This page asserts no
   live graph acceptance.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_code_graph_index/default/current` when its `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256`
(up to compatible `[operational.*]` tuning), `input_identity`, and upstream `current` attempt
bindings match. Topological `--restart-from-job` unlinks `current` on `job_code_graph_index` and
all transitive descendants while preserving historical `attempt_<NNNN>` directories and valid
upstream `*/current` symlinks; any rerun runs every step in a fresh `attempt_<NNNN>/`
directory (a scope with an unchanged identity reuses its verified shards from an earlier completed
attempt), seals `out/` read-only (`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`.
Scope shard fingerprints bind snapshot, language/root/build unit, database/export identity/status/reasons,
seeds, file identities, catalog/column/normalizer releases, rules/settings/tool version and all
secondary/analyzer/observation/priority shard references. No CodeQL queries or models execute in
this job. Shared composition is in [python and retrieval](../../architecture/python-and-retrieval.md);
see [job-local operational tuning](../../operations/job-tuning.md) and
[code-graph-index](../../operations/code-graph-index.md#tuning-and-whole-job-recovery-job_code_graph_index).
Generated task/language bindings remain [T-147](../../TODO.md) and [T-157](../../TODO.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_code_graph_index/test_code_graph_index_jobrunner.py`<br>`tests/integration/test_code_graph_integration.py` |
| `live` | `tests/live/test_code_graph_live.py` |
| `unit` | `tests/graph/test_correlate.py`<br>`tests/graph/test_normalize.py`<br>`tests/graph/test_scorecard.py`<br>`tests/unit/job_code_graph_index/test_alternate_cpg.py`<br>`tests/unit/job_code_graph_index/test_contract.py`<br>`tests/unit/job_code_graph_index/test_graph_truth.py`<br>`tests/unit/job_code_graph_index/test_handlers.py`<br>`tests/unit/job_code_graph_index/test_producers.py`<br>`tests/unit/job_code_graph_index/test_scopes.py`<br>`tests/unit/job_code_graph_index/test_secondary_assignment.py` |
