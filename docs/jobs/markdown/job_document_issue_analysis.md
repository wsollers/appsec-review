---
title: "job_document_issue_analysis — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_document_issue_analysis"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_document_issue_analysis — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 4 — Index & Posture | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_document_issue_analysis.md`](../../operations/job_document_issue_analysis.md) | **PDF Edition:** [`job_document_issue_analysis.pdf`](../pdf/job_document_issue_analysis.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_document_issue_analysis` (`document_issue_analysis`) |
| **Stage / Subsystem** | Stage 4 (Index & Posture) / `review inference and guidance` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 1 steps / 1 tasks (max workers: `1`) |
| **Accepted Inputs** | 91 artifacts (61 required, 30 optional) from 29 upstream producer(s) |
| **Published Datasets** | 4 datasets (1 indexed, 3 artifact-only) |
| **Downstream Consumers** | 2 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `precomputed` / `coverage`, `query_dataset_inventory`, `query_doc_drift`, `query_precomputed` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_review_package_assembly` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Map accepted document-hunt subjects to bounded implementation locations and retain a private
candidate ledger. A unique route match is not proof of insecure behavior. The current handler
supplies no red, blue or independent-verifier decisions to the adjudication helper, so every
candidate remains `insufficient_evidence`; findings and scoring inputs are empty.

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
    UP1["job_threat_model_generation<br/>9 artifacts (5 req / 4 opt)<br/>generated_dfd, generated_threat_model +7"]:::up
    UP2["job_review_data_indexing<br/>5 artifacts (4 req / 1 opt)<br/>accepted_input_summary, cross_domain_links +3"]:::up
    UP3["job_language_build<br/>5 artifacts (3 req / 2 opt)<br/>topology_refinement_inputs, build_actions +3"]:::up
    UP4["job_ci_configuration_analysis<br/>3 artifacts (3 req / 0 opt)<br/>ci_observations, ci_findings +1"]:::up
    UP5["job_dependency_intelligence<br/>3 artifacts (3 req / 0 opt)<br/>native_advisory_observations, dependency_context +1"]:::up
    UP6["job_cbmc_analysis<br/>5 artifacts (2 req / 3 opt)<br/>cbmc_plan, cbmc_results +3"]:::up
    UP7["job_artifact_indexing<br/>4 artifacts (2 req / 2 opt)<br/>artifact_catalog, archive_members +2"]:::up
    UP8["job_codeql_analysis<br/>4 artifacts (2 req / 2 opt)<br/>codeql_predecessor_import, codeql_graph_export +2"]:::up
    UP9["job_binary_evidence_indexing<br/>3 artifacts (2 req / 1 opt)<br/>binary_functions, binary_pseudo_c +1"]:::up
    UP10["job_change_context_analysis<br/>3 artifacts (2 req / 1 opt)<br/>change_context, change_context_documents +1"]:::up
    UP11["job_target_analysis_plan<br/>3 artifacts (2 req / 1 opt)<br/>planning_feedback_cache, analysis_plan +1"]:::up
    UP_MORE["+17 more upstream jobs<br/>(37 additional artifacts)"]:::up
  end

  subgraph JOB["job_document_issue_analysis (1 steps · 1 tasks)"]
    ENGINE["job_document_issue_analysis<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>4 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_independent_review_club<br/>4 artifact(s)"]:::down
    DN1["job_inference_security_review<br/>4 artifact(s)"]:::down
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
  UP10 --> ENGINE
  UP11 --> ENGINE
  UP_MORE --> ENGINE
  SEAL --> DN0
  SEAL --> DN1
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

  subgraph S_analysis["Step: analysis"]
    T0["map_and_adjudicate<br/>[DET] W0 · 1w · application"]:::DET
  end
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: analysis"]:::step
  DS0["document_drift_issues<br/>appsec-review/document-drift-issue/1<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["document_issue_ledger<br/>appsec-review/document-issue-ledger/1<br/>(artifact_only)"]:::art
  PS0 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["document_navigation<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS0 --> DS2
  MCP2["MCP: query_doc_drift"]:::mcp
  DS2 --> MCP2
  MCP3["MCP: query_precomputed"]:::mcp
  DS2 --> MCP3
  DS3["validation_snapshot<br/>appsec-review/validation-snapshot/2<br/>(artifact_only)"]:::art
  PS0 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `analysis` (1 task)

1. In `analysis.map_and_adjudicate`, resolve `review_packages` (`job_review_package_assembly`) and
   upstream SQLite index shards via `Job.consumes` (`ctx.inputs(...)`, `ctx.sqlite_inputs(...)`,
   `ctx.read_json_inputs(...)`) from `jobs/<upstream>/*/current/out/`, requiring the target
   snapshot to equal the job fingerprint. Verify the package directory and manifest hash; a missing
   or escaping reference fails, rather than producing an empty ledger.
2. Derive the computation fingerprint from upstream `current` attempt bindings, package manifests,
   source snapshot, source bounds, schema and implementation/validation releases.
3. Verify the package manifest and bounded source inventory (`job_target_catalog/source_files`),
   inspect only accepted source-file rows, verify checkout bytes, omit nonimplementation paths, and
   record oversized, undecodable or capped sources. Match route method and normalized route shape.
4. For each `document_hunt` package, classify implementation mapping as `unique`, `ambiguous` or
   `unmapped`; retain document evidence, source locations and proof obligations separately. Remove
   the premapping gap only for a unique match. Do not manufacture behavioral proof or independent
   reviews.
5. Validate the ledger schema and content identity, write `out/document_drift_issues/`,
   `out/document_issue_ledger/`, and `out/document_navigation/` inside
   `jobs/job_document_issue_analysis/default/attempt_<NNNN>/`, stream canonical
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`) with `COMPLETED_WITH_GAPS` and the unadjudicated-coverage
   statement, seal `attempt_<NNNN>/` read-only (`chmod a-w`), and atomically flip
   `current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `analysis.map_and_adjudicate` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L575`](../../../src/appsec_review/jobs/job_document_issue_analysis/job.py#L575) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | `required` | `reject` |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_binary_evidence_indexing` | `binary_functions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_binary_evidence_indexing` | `binary_pseudo_c` | `appsec-review/binary-source-backing/1` | `optional` | `gap` |
| `job_binary_evidence_indexing` | `binary_evidence_summary` | `appsec-review/binary-evidence-index/1` | `required` | `reject` |
| `job_cbmc_analysis` | `cbmc_plan` | `appsec-review/cbmc-plan/1` | `optional` | `gap` |
| `job_cbmc_analysis` | `cbmc_results` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cbmc_analysis` | `cbmc_coverage` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cbmc_analysis` | `cbmc_summary` | `appsec-review/cbmc-summary/1` | `required` | `reject` |
| `job_cbmc_analysis` | `cbmc_raw` | `application/octet-stream` | `optional` | `gap` |
| `job_change_context_analysis` | `change_context` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_change_context_analysis` | `change_context_documents` | `appsec-review/change-context-analysis/1` | `required` | `reject` |
| `job_change_context_analysis` | `operator_exports` | `application/json` | `optional` | `gap` |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_documents` | `appsec-review/ci-configuration-analysis-handoff/1` | `required` | `reject` |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_clang_static_analysis` | `clang_static_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | `required` | `reject` |
| `job_code_graph_index` | `alternate_cpg_index` | `appsec-review/alternate-cpg/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_predecessor_import` | `appsec-review/codeql-predecessor-import/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_graph_export` | `appsec-review/codeql-graph-export/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | `required` | `reject` |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | `required` | `reject` |
| `job_cpg_analysis` | `cpg_graph_coverage` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpg_analysis` | `cpg_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_symbol_index` | `clangd_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_symbol_index` | `clangd_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_debug_symbol_indexing` | `normalized_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_debug_symbol_indexing` | `symbol_coverage` | `appsec-review/debug-symbol-coverage/1` | `required` | `reject` |
| `job_dependency_intelligence` | `native_advisory_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_dependency_intelligence` | `dependency_context` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_dependency_intelligence` | `dependency_intelligence_handoff` | `appsec-review/dependency-intelligence-handoff/1` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | `required` | `reject` |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_post_build_security_assessment` | `build_security_documents` | `appsec-review/post-build-security-assessment/1` | `required` | `reject` |
| `job_profile_data` | `profile_data` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_profile_data` | `profile_data_handoff` | `appsec-review/profile-data-handoff/1` | `required` | `reject` |
| `job_review_data_indexing` | `accepted_input_summary` | `appsec-review/review-data-indexing-inputs/2` | `required` | `reject` |
| `job_review_data_indexing` | `cross_domain_links` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_review_data_indexing` | `precomputed_products` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_review_data_indexing` | `index_manifest` | `appsec-review/retrieval-manifest/2` | `required` | `reject` |
| `job_review_data_indexing` | `validation_snapshot` | `appsec-review/validation-snapshot/2` | `optional` | `gap` |
| `job_review_prioritization` | `priority_items` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_review_prioritization` | `prioritization_documents` | `appsec-review/review-prioritization/1` | `required` | `reject` |
| `job_security_tagging` | `tag_assignments` | `appsec-review/tag-assignment/1` | `required` | `reject` |
| `job_security_tagging` | `tagging_documents` | `appsec-review/security-tagging-handoff/1` | `required` | `reject` |
| `job_source_history_analysis` | `history_signals` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | `required` | `reject` |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_svf_alias_analysis` | `svf_alias_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_target_analysis_plan` | `planning_feedback_cache` | `appsec-review/target-analysis-proposal/3` | `optional` | `gap` |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | `required` | `reject` |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |
| `job_test_coverage` | `test_coverage` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_test_coverage` | `test_coverage_handoff` | `appsec-review/test-coverage-handoff/1` | `required` | `reject` |
| `job_threat_model_generation` | `generated_dfd` | `appsec-review/generated-dfd/1` | `required` | `reject` |
| `job_threat_model_generation` | `generated_threat_model` | `appsec-review/generated-threat-model/2` | `required` | `reject` |
| `job_threat_model_generation` | `generated_model_evidence` | `appsec-review/generated-model-evidence/1` | `required` | `reject` |
| `job_threat_model_generation` | `generated_model_views` | `text/markdown` | `optional` | `gap` |
| `job_threat_model_generation` | `generated_tm7` | `application/xml+tm7` | `optional` | `gap` |
| `job_threat_model_generation` | `generated_otm` | `otm/0.2.0` | `optional` | `gap` |
| `job_threat_model_generation` | `generated_sarif` | `application/sarif+json;version=2.1.0` | `optional` | `gap` |
| `job_threat_model_generation` | `threat_model_documents` | `appsec-review/threat-model-generation/1` | `required` | `reject` |
| `job_threat_model_generation` | `threat_model_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | `optional` | `gap` |
| `job_review_package_assembly` | `review_packages` | `appsec-review/review-package-manifest/2` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `document_drift_issues` | `analysis` | `appsec-review/document-drift-issue/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `document_issue_ledger` | `analysis` | `appsec-review/document-issue-ledger/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `document_navigation` | `analysis` | `appsec-review/retrieval-index/2` | `indexed` | `precomputed` | `query_doc_drift`, `query_precomputed` |
| `validation_snapshot` | `analysis` | `appsec-review/validation-snapshot/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `max_comment_bytes` | `32768` |
| `max_comments_per_file` | `4000` |
| `max_issue_records` | `500000` |
| `max_prose_bytes` | `32768` |
| `max_prose_records` | `500000` |
| `max_source_file_bytes` | `1048576` |
| `max_source_files` | `500000` |

### Epistemic Gaps & Fail Gates

The job streams canonical `appsec-review/producer-gap/1` records to `gaps.jsonl` via
[interchange](../../architecture/job-interchange.md) from legacy strings and candidate gap IDs, with
no custom retryability classification.

| Source-emitted reason | Scope and walk meaning |
| --- | --- |
| `UNADJUDICATED_GAP` statement in the handler | Entire ledger, including an empty one: finding publication is not implemented in this path. This is a coverage cost, not a clean result. |
| `accepted source index is unavailable` | No implementation mapping source. |
| `source mapping truncated`, `source mapping skipped oversized file`, `source mapping skipped undecodable file` | Accepted source inventory or named path omitted by a bound/encoding limit. Files are read as UTF-8, or as Windows-1252 when they are not UTF-8. |
| `document navigation projection truncated: N records beyond M` | The navigation shard holds at most `max_issue_records` records. The ledger and the drift file stay complete. |
| `document issue gaps summarized: N additional unique gap(s) recorded in ledger and drift artifacts` | More than 2,000 unique gaps. The rest are in the ledger and drift files. |
| `implementation mapping ambiguous; no behavior conclusion`, `implementation mapping unmapped; no behavior conclusion` | Document subject has multiple or no matching source routes. |
| Inherited package `coverage_gaps` | Preserve their producer, scope, state and reason; only the unique-match premapping gap is superseded. |

Changed source bytes, package identities or ledger hashes raise errors. They are not advisory
mapping gaps. Compare every canonical outcome with the walk's expected causes before proceeding.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare the consumed `job_review_package_assembly` and `job_target_catalog`
   `current` attempt bindings, package-manifest hash, SQLite index shards, and target snapshot with
   the verified ledger bindings. Record the source-file and byte bounds used, including the
   accepted rows outside them.
2. **B. Independent comparison:** Independently count `document_hunt` entries in the accepted
   package manifest and compare with ledger candidates. Inspect accepted source lines for each
   sampled route/method match, including ambiguous/unmapped cases. Compare the three mapping
   partitions; verify `supported = 0`, `findings = []` and `scoring_inputs = []`.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes by canonical
   cause, then resolve candidate gap IDs back to ledger reasons. Record source omissions and the
   unavoidable unadjudicated coverage cost. An unexpected cause stops the walk.
4. **D. Baseline:** On an authorized walk, save the accepted baseline with `stepwise.py accept`
   and record corpus namespace, ledger content hash, package hash, counts and mapping partitions.
   Compare those identities and omissions on the next run; no run is asserted here.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_document_issue_analysis/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256` (up to compatible `[operational.*]` tuning), `input_identity`, and upstream
`current` attempt bindings match ([jobs and runtime](../../architecture/jobs-and-runtime.md)); missing
release identities disable reuse, and topological `--restart-from-job` unlinks `current` on
`job_document_issue_analysis` and transitive descendants while keeping valid upstream `*/current`
symlinks and historical `attempt_<NNNN>` directories intact. Any rerun executes in full inside a
fresh `jobs/job_document_issue_analysis/default/attempt_<NNNN>/` directory without cross-attempt
salvage, seals `out/` read-only (`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`.
This job dispatches no model; see [job-local operational tuning](../../operations/job-tuning.md) and
[document-issue-analysis](../../operations/document-issue-analysis.md#tuning-and-whole-job-recovery-job_document_issue_analysis).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/test_target_document_pipeline.py::test_document_issue_path_keeps_claims_private_and_resolves_source`<br>`tests/test_target_document_pipeline.py::test_document_issue_analysis_rejects_changed_source` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_document_issue_analysis/test_contract.py`<br>`tests/unit/job_document_issue_analysis/test_document_issues.py`<br>`tests/unit/job_document_issue_analysis/test_drift.py`<br>`tests/unit/job_document_issue_analysis/test_handlers.py`<br>`tests/test_analyzer_attempt_scopes.py` |
