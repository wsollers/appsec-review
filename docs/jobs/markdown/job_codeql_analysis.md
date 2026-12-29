---
title: "job_codeql_analysis — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_codeql_analysis"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_codeql_analysis — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 3 — Analyze | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_codeql_analysis.md`](../../operations/job_codeql_analysis.md) | **PDF Edition:** [`job_codeql_analysis.pdf`](../pdf/job_codeql_analysis.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_codeql_analysis` (`codeql_analysis`) |
| **Stage / Subsystem** | Stage 3 (Analyze) / `code intelligence` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 3 steps / 3 tasks (max workers: `2`) |
| **Accepted Inputs** | 50 artifacts (26 required, 24 optional) from 10 upstream producer(s) |
| **Published Datasets** | 6 datasets (1 indexed, 5 artifact-only) |
| **Downstream Consumers** | 17 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `observations` / `coverage`, `query_codeql`, `query_dataset_inventory`, `query_hotspots` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_artifact_indexing`, `job_cpp_symbol_index`, `job_tree_sitter_ast` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Create or reuse scope-specific CodeQL databases from accepted source/build environments, execute
configured query profiles, retain native SARIF observations and optionally export bounded graph
facts. Scanner results are review inputs, not confirmed vulnerabilities. Zero observations,
unavailable extractors and disabled or seed-limited exports do not establish clean or complete
target coverage.
A CodeQL database that a [Windows build script](../../operations/job_project_build.md#windows-build-script-declarations-and-imported-codeql-runs)
captured is imported and analyzed like any other. An accepted [Windows MSVC build](../../operations/windows-msvc-build.md)
without such a database is not: the planner records the gap instead of attempting Linux replay.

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
    UP2["job_cpp_compiled_analysis<br/>8 artifacts (2 req / 6 opt)<br/>cpp_build_graph, clang_ast +6"]:::up
    UP3["job_tree_sitter_ast<br/>8 artifacts (2 req / 6 opt)<br/>tree_sitter_ast, tree_sitter_coverage +6"]:::up
    UP4["job_artifact_indexing<br/>4 artifacts (2 req / 2 opt)<br/>artifact_catalog, archive_members +2"]:::up
    UP5["job_cpp_symbol_index<br/>4 artifacts (2 req / 2 opt)<br/>clangd_symbols, clangd_coverage +2"]:::up
    UP6["job_evidence_collection<br/>4 artifacts (2 req / 2 opt)<br/>static_tool_observations, static_tool_evidence +2"]:::up
    UP7["job_project_build<br/>4 artifacts (2 req / 2 opt)<br/>topology_refinement_inputs, project_build_dispatch +2"]:::up
    UP8["job_review_intake<br/>3 artifacts (2 req / 1 opt)<br/>model_preflight, binary_evidence +1"]:::up
    UP9["job_target_analysis_plan<br/>3 artifacts (2 req / 1 opt)<br/>planning_feedback_cache, analysis_plan +1"]:::up
  end

  subgraph JOB["job_codeql_analysis (3 steps · 3 tasks)"]
    ENGINE["job_codeql_analysis<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>6 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_cbmc_analysis<br/>1 artifact(s)"]:::down
    DN1["job_code_graph_index<br/>6 artifact(s)"]:::down
    DN2["job_document_issue_analysis<br/>4 artifact(s)"]:::down
    DN3["job_dossier_publication<br/>4 artifact(s)"]:::down
    DN4["job_final_publication_gate<br/>1 artifact(s)"]:::down
    DN5["job_inference_security_review<br/>4 artifact(s)"]:::down
    DN6["job_lean_finding_verification<br/>4 artifact(s)"]:::down
    DN7["job_openvex_export<br/>1 artifact(s)"]:::down
    DN8["job_owasp_control_assessment<br/>1 artifact(s)"]:::down
    DN9["job_poc_generation<br/>4 artifact(s)"]:::down
    DN10["job_remediation_planning<br/>4 artifact(s)"]:::down
    DN11["job_review_data_indexing<br/>6 artifact(s)"]:::down
    DN_MORE["+5 more downstream jobs"]:::down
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
  UP9 --> ENGINE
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

  subgraph S_plan["Step: plan"]
    T0["inventory<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_execution["Step: execution"]
    T1["scopes<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_acceptance["Step: acceptance"]
    T2["publish_handoff<br/>[SEAL] W2 · 1w · application"]:::SEAL
  end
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
  PS1["Step: analyze"]:::step
  PS2["Step: execution"]:::step
  DS0["codeql_cache_initialization<br/>appsec-review/codeql-cache-initialization/1<br/>(artifact_only)"]:::art
  PS2 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["codeql_database<br/>appsec-review/codeql-database-dir/1<br/>(protected)"]:::art
  PS1 --> DS1
  DS1 --> MCP1
  DS2["codeql_graph_export<br/>appsec-review/codeql-graph-export/1<br/>(artifact_only)"]:::art
  PS2 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
  DS3["codeql_observations<br/>appsec-review/codeql-sarif-normalizer/4<br/>(indexed)"]:::idx
  PS2 --> DS3
  MCP2["MCP: query_codeql"]:::mcp
  DS3 --> MCP2
  MCP3["MCP: query_hotspots"]:::mcp
  DS3 --> MCP3
  DS4["codeql_plan_and_summary<br/>appsec-review/codeql-analysis-handoff/1<br/>(artifact_only)"]:::art
  PS0 --> DS4
  DS4 --> MCP0
  DS4 --> MCP1
  DS5["codeql_predecessor_import<br/>appsec-review/codeql-predecessor-import/1<br/>(artifact_only)"]:::art
  PS2 --> DS5
  DS5 --> MCP0
  DS5 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `plan` (1 task)

1. Resolve `job_target_catalog`, `job_target_analysis_plan`, `job_project_build`, and
   `job_language_build` outputs via `Job.consumes` (`ctx.inputs(...)`, `ctx.read_json_inputs(...)`,
   `ctx.dir_inputs(...)`) from `jobs/<upstream>/*/current/out/<artifact>/`; verify their snapshot
   against this run and the actual target fingerprint. Load the locked CodeQL assets.
2. Resolve the configured runtime and invoke bounded extractor inventory. A host with no
   approved image builder produces an empty inventory with a reason; any other runtime failure, or
   an invalid capability/asset identity, fails the job.
3. Build scopes from accepted source, materialized build environments (`SUCCEEDED` or
   `COMPLETED_WITH_GAPS` build receipts with a replayable command set, propagating build gaps into the
   planned scope) and exact replayable commands according to language processing modes. Add one
   `imported` scope for each finished database: those captured by accepted Windows build scripts, and
   those the operator lists in `settings.external_databases` (which win when both use the same `id`).
   A Windows build that such a database covers is not applicable; one without gives the gap
   `Windows MSVC CodeQL extraction is not commissioned`. Preserve failed or non-applicable
   sibling builds, unsupported inputs, missing prerequisites/extractors and policy-disabled
   languages as decisions or reasons. Do not silently substitute autobuild for a missing manual
   replay contract. C# files without a usable build get one explicit source-only scope
   (`csharp_source_fallback`), whose results always carry a gap.
4. Verify configured query/export assets against the lock. Plan per-scope exports separately from
   queries, recording consumed upstream `current` attempt bindings.
5. Write `plan.json` and extractor inventory under `out/codeql_plan_and_summary/`; generated
   language/task metadata remains incomplete under [T-147](../../TODO.md) and [T-157](../../TODO.md).

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `plan.inventory` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L2919`](../../../src/appsec_review/jobs/job_codeql_analysis/job.py#L2919) |

### Step 2: `execution` (1 task)

1. Preflight every required runtime environment; perform explicitly configured predecessor-database
   import (`out/codeql_predecessor_import/`) before local execution. Reserve bounded
   CPU/memory/staging resources per action. The ready scheduler can advance one scope's
   queries/normalization/export without waiting for every other database.
   Up to `settings.concurrency` actions run at once. With
   [`settings.windows_analysis`](../../operations/codeql-analysis.md#windows-analysis-container) enabled, imported
   databases and scopes without a build run in a Windows container; replayed Linux builds stay on the
   Linux image.
2. For each database (`scope_instance = sanitize_instance_slug(scope.scope_id)`), resolve the scope
   runtime and materialize the finalized database directly as the zero-copy `CODEQL_DATABASE`
   directory clump (`codeql_database`, `kind="dir"`) under
   `jobs/job_codeql_analysis/<scope_instance>/attempt_<NNNN>/out/codeql_database/database/`
   ([T-5275](../../TODO.md)). Arbitrary `database_file_limit` and `database_bytes_limit` caps and full
   per-file SHA-256 walks over internal database files are retired so multi-gigabyte AAA C++, C#,
   and Java databases are never rejected for size or hashed file-by-file. Timeout/nonzero exit
   yields failed database evidence. Creating a database clears that scope's folder first. The files in
   the finished database are then compared with the files the scope should hold (`source_coverage`):
   some missing is a gap, all missing fails the scope.
3. For each query profile, skip with a named reason if database creation failed. Otherwise mount
   the finalized `CODEQL_DATABASE` directory clump (`db_dir`) read-only into the per-action
   scratch container via `database_source=db_dir` (`database_storage="readonly-clump-bind"`, zero
   `shutil.copytree` duplication), select the exact pack/suite, narrow it to the rules rated at or above
   `minimum_codeql_query_level` (`HIGH`; recorded as `query_selection`), and retain execution plus bounded
   SARIF. A set that stalls or nears its time limit keeps the finished queries and names the rest in a
   `queries_unfinished` gap. SARIF over the size or result limit is reduced by an equal share per rule, with exact
   dropped counts in `sarif_reduction` and a `sarif_reduced` gap; CodeQL's own file is kept.
   Invalid/missing SARIF is failure; failed bounded SARIF may be retained as incomplete native
   output, never successful observations.
4. Normalize successful SARIF into observations, exact native-result selectors, source entities and
   located supporting flow spans. The database builds the whole unit so calls into vendored code
   resolve, while query results located in non-`first_party` files under the frozen disposition
   table (`config/first_party.py`, [T-5016](../../TODO.md)) are counted per query (`excluded_results`)
   instead of published. A location the scope's language file list cannot place (a C++ `.inl` file,
   a script inside HTML) is looked up by exact path in the whole accepted source catalog; a result in
   a file the accepted source does not contain is not published and is named with its file types in an
   `outside_target` gap. Preserve unresolved locations and normalization gaps. Retain
   execution/native provenance; zero normalized observations gets an explicit not-clean reason.
   Publish a scope/profile observations SQLite shard under `out/codeql_observations/`, including
   unavailable coverage for failed queries.
5. Independently evaluate graph export: disabled or no pack is a not-applicable export with a
   reason; failed database skips it; seeded mode with no seeds runs nothing and records the ledger.
   Otherwise mount the scope's `CODEQL_DATABASE` clump read-only via `database_source=db_dir` with
   staged export pack and seeds, initialize the shared compile-cache volume under a per-volume lock
   (`out/codeql_cache_initialization/`, `codeql_cache_initialization`,
   `appsec-review/codeql-cache-initialization/1`), compile the custom pack through the bounded path
   and execute exports with row/byte bounds.
6. Require export schema/columns/source identities and seeded reports; retain truncation and
   unresolved seeds. Failed compile/export/output validation yields failed export coverage.
   Publish `graph-exports.json` and exported tables under `out/codeql_graph_export/`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `execution.scopes` | **DET** | `1` / `application` | `plan.inventory` | In-process / undeclared (`T-147`) · [`job.py#L3048`](../../../src/appsec_review/jobs/job_codeql_analysis/job.py#L3048) |

### Step 3: `acceptance` (1 task)

1. Require each normalized query to have an `out/codeql_observations/` SQLite shard or explicit
   failure reasons; keep graph exports under `out/codeql_graph_export/` as referenced producer
   artifacts rather than claiming normalized graph facts here.
2. Finalize per-input processing decisions using actual scope outcomes and completeness. Combine
   plan/query/export reasons, record query profile/database/reuse identities and write
   `summary.json` under `out/codeql_plan_and_summary/`.
3. Stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB`
   `status.json` (`appsec-review/instance-status/1`), seal `attempt_<NNNN>/` read-only
   (`chmod a-w`), and atomically flip `current -> attempt_<NNNN>` on both default and per-scope
   instances.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `execution.scopes` | In-process / undeclared (`T-147`) · [`job.py#L3228`](../../../src/appsec_review/jobs/job_codeql_analysis/job.py#L3228) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_review_intake` | `model_preflight` | `appsec-review/model-preflight/1` | `required` | `reject` |
| `job_review_intake` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | `optional` | `gap` |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | `required` | `reject` |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |
| `job_target_analysis_plan` | `planning_feedback_cache` | `appsec-review/target-analysis-proposal/3` | `optional` | `gap` |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | `required` | `reject` |
| `job_project_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | `required` | `reject` |
| `job_project_build` | `project_build_dispatch` | `appsec-review/project-build-dispatch/3` | `required` | `reject` |
| `job_project_build` | `probe_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_project_build` | `image_build_streams` | `text/plain` | `optional` | `gap` |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | `required` | `reject` |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | `required` | `reject` |
| `job_evidence_collection` | `corroborated_sast_evidence` | `appsec-review/corroborated-sast-evidence/1` | `optional` | `gap` |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_cfg` | `appsec-review/tree-sitter-cfg/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_scope_results` | `appsec-review/tree-sitter-ast/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_acceptance` | `appsec-review/tree-sitter-ast/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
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

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `codeql_cache_initialization` | `execution` | `appsec-review/codeql-cache-initialization/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `codeql_database` | `analyze` | `appsec-review/codeql-database-dir/1` | `protected` | — | `query_dataset_inventory` |
| `codeql_graph_export` | `execution` | `appsec-review/codeql-graph-export/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `codeql_observations` | `execution` | `appsec-review/codeql-sarif-normalizer/4` | `indexed` | `observations` | `query_codeql`, `query_hotspots` |
| `codeql_plan_and_summary` | `acceptance` | `appsec-review/codeql-analysis-handoff/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `codeql_predecessor_import` | `execution` | `appsec-review/codeql-predecessor-import/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `asset_lock_sha256` | `1ebd5fed77e92a2ba453f0784a85ee2ee0fa8a87507963a7a97944ef3c3e90c8` |
| `cli_sha256` | `5c905275695b4efcaa02ea380f6e60b01310fa3dff0fa8c442bf0638bb46055a` |
| `commit` | `b47b3e59262c95aff4eeb84ac72d09e25a9c37e9` |
| `concurrency` | `4` |
| `database_timeout_seconds` | `7200` |
| `enabled` | `true` |
| `execution_mode` | `auto` |
| `export_queries` | `{11 keys}` |
| `inventory_timeout_seconds` | `300` |
| `languages` | `{9 keys}` |
| `license_sha256` | `d0d6cfdc857c1e0153bbd2b6f0d4ab42dfc38acec9b97b2f7f55c1f51ffe9fbf` |
| `max_paths` | `4` |
| `output_bytes` | `8388608` |
| `preinstalled_undeclared` | `derive` |
| `query_timeout_seconds` | `14400` |
| `ram_mb` | `8192` |
| `result_limit` | `100000` |
| `retention` | `run-owned` |
| `runtime_user` | `10001:10001` |
| `sarif_bytes_limit` | `268435456` |
| `source_image_tag` | `audit-codeql:custom-2.27.0` |
| `threads` | `4` |
| `version` | `2.27.0` |

### Epistemic Gaps & Fail Gates

The job streams canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`;
[interchange](../../architecture/job-interchange.md) wraps legacy text as `producer_reported_gap`,
normally non-retryable, not advisory classification.

- Input absent/unsupported: failed or non-applicable build, no materialized environment, absent
  exact replay command set, Rust manifest/lock prerequisites, missing extractor, unsupported source
  languages and Swift policy/coverage limitations. Processing reason codes are not canonical
  producer-gap codes.
- Tooling failure: no approved image builder, admission timeout, database/query/export operational
  exception or timeout/nonzero exit, custom-pack compilation failure and invalid bounded
  SARIF/export output. Query/export skips retain the failed database cause. Arbitrary
  `database_file_limit` and `database_bytes_limit` caps are retired under [T-5275](../../TODO.md).
- Coverage missing: zero observations, missing verified query execution receipt, unresolved source
  locations/flow spans, source files missing from a database or from a query's results,
  `queries_unfinished`, `sarif_reduced` results, SARIF normalization bounds, export row/byte truncation
  and unresolved or bounded seeds. Disabled/no-pack export has a reason but no source gap array; downstream graph
  indexing still treats it as unavailable.
- Accepted snapshot, asset lock, or exact replay/workspace hash mismatch raises
  `FrameworkIntegrityError`. Execution-safety can stop before fallback publication. Never turn
  either condition into a completed gap-only run in an acceptance record.

Inspect verified outcomes and export/processing dispositions, not just repeated summary strings.
All expected coverage costs require the particular walk's approval.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare consumed `job_target_catalog`, `job_target_analysis_plan`,
   `job_project_build`, and `job_language_build` `current` attempt bindings,
   source/workspace manifests, replay command hashes, runtime image and query/export pack
   identities. Enumerate planned, non-applicable and uncovered source scopes.
2. **B. Independent comparison:** Compare raw SARIF result counts and selectors with indexed
   observations/support spans and independently resolve source bytes. Count native export rows,
   truncation markers and seed dispositions against export manifests; verify sealed
   `out/codeql_database/database/` clumps and read-only `database_source` query/export execution
   receipts per applicable scope.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes and reconcile
   processing decisions, failed scopes, zero-result reasons and export dispositions with native
   receipts and the approved expected list.
4. **D. Baseline:** On authorized acceptance save corpus namespace and `stepwise.py accept` baseline
   with database/query/export identities, counts and coverage. No CodeQL, compilation or live
   acceptance ran for this documentation change.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_codeql_analysis/<instance>/current` when `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256` (up to
compatible `[operational.*]` tuning), `input_identity`, and upstream `current` attempt bindings
match — without re-hashing internal files inside the sealed `CODEQL_DATABASE` directory clump.
Topological `--restart-from-job` unlinks `current` on `job_codeql_analysis` (default and per-scope
instances) and all transitive descendants while preserving historical `attempt_<NNNN>` directories
and valid upstream `*/current` symlinks; any rerun executes in fresh `attempt_<NNNN>/` directories,
seals `out/` read-only (`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`. Database
identity binds scope/source/build environment, exact replay, runtime/assets and declared releases;
query identity binds the database scope, profile material/settings and query release; export
identity binds database, export pack/settings, runner/export releases and seed rows. Missing
release declarations disable reuse rather than guessing compatibility.

Explicit predecessor reuse remains an operator-admitted boundary, never automatic cross-attempt
salvage. Runtime selection, host pins and launch verification live in
[image-pin verification](../../operations/image-pin-verification.md) and [signing](../../operations/signing.md); observation
retention lives in [job interchange](../../architecture/job-interchange.md); tuning lives in
[job-local operational tuning](../../operations/job-tuning.md) and
[codeql-analysis](../../operations/codeql-analysis.md#tuning-and-whole-job-recovery-job_codeql_analysis).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_codeql_analysis/test_codeql_jobrunner.py` |
| `live` | `tests/live/test_codeql_analysis_wave1_live.py`<br>`tests/integration/test_codeql_derived_images.py` |
| `unit` | `tests/unit/job_codeql_analysis/test_coverage_closure.py`<br>`tests/unit/job_codeql_analysis/test_contract.py`<br>`tests/unit/job_codeql_analysis/test_first_party_results.py`<br>`tests/unit/job_codeql_analysis/test_handlers.py`<br>`tests/unit/job_codeql_analysis/test_planning.py`<br>`tests/unit/job_codeql_analysis/test_sarif.py`<br>`tests/test_codeql_analysis.py`<br>`tests/test_codeql_derived_csharp.py`<br>`tests/test_codeql_derived_go.py`<br>`tests/test_codeql_derived_java.py`<br>`tests/test_codeql_derived_jspy.py`<br>`tests/test_codeql_derived_native.py`<br>`tests/test_codeql_execution_metrics.py`<br>`tests/test_codeql_export_step.py`<br>`tests/test_codeql_predecessor.py`<br>`tests/test_codeql_runtime_preflight.py`<br>`tests/test_codeql_seeded_export.py`<br>`tests/test_codeql_shipped_config_coverage.py` |
