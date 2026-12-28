---
title: "job_review_package_assembly — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_review_package_assembly"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_review_package_assembly — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 4 — Index & Posture | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_review_package_assembly.md`](../../operations/job_review_package_assembly.md) | **PDF Edition:** [`job_review_package_assembly.pdf`](../pdf/job_review_package_assembly.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_review_package_assembly` (`review_package_assembly`) |
| **Stage / Subsystem** | Stage 4 (Index & Posture) / `review inference and guidance` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 1 steps / 1 tasks (max workers: `1`) |
| **Accepted Inputs** | 90 artifacts (60 required, 30 optional) from 28 upstream producer(s) |
| **Published Datasets** | 1 datasets (0 indexed, 1 artifact-only) |
| **Downstream Consumers** | 2 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_review_data_indexing` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Turn the final accepted indexed evidence into immutable scanner-lead, hunt-menu and document-hunt
packages. This job establishes bounded membership and resolving context, not findings. Its
`review_packages` are upstream routing material; the inference job subsequently assembles its own
lane-specific review packages and adjudicates claims separately.

Coverage and analysis-context reads may include `ALTERNATE_CPG_INDEX` (`alternate_cpg_index`,
`appsec-review/alternate-cpg/1`) from `job_code_graph_index`, explicitly declared on `Job.consumes`
as optional producer evidence (T-5080). Its `analysis/alternate-cpg` SQLite shard and digest are
verified at the read boundary under `jobs/job_code_graph_index/*/current/out/alternate_cpg_index/`;
absent or undeclared data does not become usable merely because a file exists on disk.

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
    UP_MORE["+16 more upstream jobs<br/>(36 additional artifacts)"]:::up
  end

  subgraph JOB["job_review_package_assembly (1 steps · 1 tasks)"]
    ENGINE["job_review_package_assembly<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>1 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_document_issue_analysis<br/>1 artifact(s)"]:::down
    DN1["job_inference_security_review<br/>1 artifact(s)"]:::down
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

  subgraph S_publication["Step: publication"]
    T0["publish_packages<br/>[DET] W0 · 1w · application"]:::DET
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

  PS0["Step: publication"]:::step
  DS0["review_packages<br/>appsec-review/review-package-manifest/2<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `publication` (1 task)

1. In `publication.publish_packages`, resolve the composed `INDEX_MANIFEST`
   (`appsec-review/retrieval-manifest/2`) and declared `SOURCE_CONTEXT_ARTIFACTS` from
   `jobs/job_review_data_indexing/*/current/out/` and upstream producer `*/current/out/`
   directories (`RetrievalCore` over read-only SQLite shards), requiring `target_snapshot` to match
   the graph `source_fingerprint`.
2. Stream scanner-correlation and document-context facts across the full AAA-scale target without
   corpus-dropping `max_files` or `priority_item` caps. Validate scanner/menu accounting before
   assembling anything; unresolved identities or malformed membership fail rather than becoming
   fabricated empty packages.
3. Emit one `finding_lead` package per admitted scanner lead and chunked `hunt` packages across
   continuation partitions (`max_page_size = 20` in `appsec-review.toml`, accepted 1 to 100) so arbitrarily large
   first-party symbol and priority populations are partitioned cleanly rather than truncated.
   For lead packages only functions in files that hold a lead are read, so memory does not grow with
   the whole target. A route source file over 2 MiB, or one that is neither UTF-8 nor Windows-1252,
   is skipped.
   Preserve high/critical and unknown-severity accounting, continuation links, original observations
   and source locations, attaching only matching metrics, build facts, safe commands, tags and
   compiled-function context. When a package has more context records than its bound, the first
   records are kept, `truncation.omitted_context` counts the rest and a `truncated` gap names the
   numbers; the job goes on. More leads in one package than `max_findings_per_package`, more scopes
   than `max_scopes` or more units in one scope than `max_units_per_scope` still fail the job.
4. Emit one `document_hunt` package per accepted document-context fact. Keep its anchor and at
   most `max_entry_points_per_package - 1` additional document records (199 as shipped), with an
   explicit omission count and implementation-mapping obligation. Document statements remain hypotheses.
5. Validate package membership and schema (`appsec-review/review-package/3`; the manifest is
   `appsec-review/review-package-manifest/2`) and write canonical
   package JSON files plus `manifest.json` directly into
   `jobs/job_review_package_assembly/default/attempt_<NNNN>/out/review_packages/`
   (`ASSEMBLED_REVIEW_PACKAGES`).
6. Reverify exact directory membership, bytes, package identities, input manifest SHA-256, counts,
   menu membership and coverage-gap union in `_validate_output`. Stream every manifest coverage gap
   as an `appsec-review/producer-gap/1` record (`strict_gaps=True`) to `gaps.jsonl`, seal
   `attempt_<NNNN>` read-only (`chmod a-w`), write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), and atomically flip
   `jobs/job_review_package_assembly/default/current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `publication.publish_packages` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L417`](../../../src/appsec_review/jobs/job_review_package_assembly/job.py#L417) |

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

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `review_packages` | `publication` | `appsec-review/review-package-manifest/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `max_dependencies_per_package` | `500` |
| `max_entry_points_per_package` | `200` |
| `max_findings_per_package` | `200` |
| `max_guards_per_package` | `500` |
| `max_page_size` | `20` |
| `max_scopes` | `5000` |
| `max_sinks_per_package` | `200` |
| `max_units_per_scope` | `500` |

### Epistemic Gaps & Fail Gates

Each manifest coverage gap object (`producer`, `scope`, `state`, `reason`, `gap_id`) is converted
directly into a typed `appsec-review/producer-gap/1` record (`producer_reported_gap`) streamed to
`jobs/job_review_package_assembly/default/attempt_<NNNN>/gaps.jsonl` (`strict_gaps=True`); see
[job interchange](../../architecture/job-interchange.md).

| Producer / reason family | Scope and cost |
| --- | --- |
| Inherited shard gaps and noncomplete coverage rows | Original index/shard area remains incomplete. |
| `scanner_correlation`: no accepted scanner-correlation facts | Source-SAST input unavailable; document hunts have no scanner lead. |
| `function_scope`: unresolved or ambiguous source function | Lead-to-function association is not established. |
| `build_provenance`: ambiguous build context, no accepted build fact naming the source file, or no safe compile command explicitly naming it. The last two are one gap per kind of file, with the number of packages | No inferred compile authority or fabricated command. |
| `history_context`: no source-matched accepted metric vector | Ranking/history context absent for the package's paths. |
| `security_tagging`: no accepted matching tag assignment | Routing context absent, not absence of security behavior. |
| `compiled_analysis`: no accepted matching Clang function declaration | Native function context unavailable. |
| `document_context`: inherited reasons, document grant bound, or route/boundary not mapped to a unique implementation component | Document evidence remains bounded and unmapped; not behavioral proof. |
| `history_context`, `build_provenance`, `security_tagging`, `compiled_analysis`: `N of M context records exceeded the package bound` (state `truncated`) | The package holds the first records only: 10,000 metrics, `max_dependencies_per_package` commands, environments and artifacts, `max_guards_per_package` tags (a lead's own tags before its file's tags), `max_sinks_per_package` compiled functions. |

Gaps that belong only to leads in code the source dispositions mark as not first-party are left out.

These are coverage costs to reconcile with walk terms. Invalid manifest membership, altered files
or unaccepted document anchors fail the attempt before `current` is updated instead of producing
successful coverage.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare resolved `jobs/job_review_data_indexing/*/current/out/index_manifest/index-manifest.json`
   digest, upstream lineage, `target_snapshot`, and SQLite shard identities with `manifest.json` in
   `out/review_packages/`. Record the frozen `max_page_size` and package bounds.
2. **B. Independent comparison:** Independently count scanner leads, chunked menu continuation
   partitions and document-context facts from their upstream SQLite shards. Compare `finding_lead`,
   `hunt`, `document_hunt`, high/critical and unknown counts; compare every menu's observation IDs
   and next partition. Verify package files in `out/review_packages/` exactly match `manifest.json`
   and sample source/build attachments against upstream evidence.
3. **C. Gaps:** Reconcile `gaps.jsonl` (`appsec-review/producer-gap/1`) with the deduplicated
   `coverage_gaps` union in `manifest.json`. Separate absent context, ambiguous mapping and
   per-document record bounds. An empty scanner set or unmapped document is not a clean finding
   set; unexpected causes stop the walk.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace with
   manifest/content SHA-256 digests, package-kind counts, menu memberships and omitted document
   counts under `jobs/job_review_package_assembly/default/current/out/review_packages/`. Record any
   quantity not independently compared as not verified.

### Resume & Invalidation

Each execution runs as a whole inside a fresh
`jobs/job_review_package_assembly/default/attempt_<NNNN>/` directory without failed-attempt unit
salvage, binding `INDEX_MANIFEST`, upstream SQLite shards, continuation partition, entity context,
and assembly rule into deterministic package files in `out/review_packages/`, sealing
`attempt_<NNNN>` read-only (`chmod a-w`), and atomically flipping `current -> attempt_<NNNN>`.

Running `--restart-from-job` on `job_review_package_assembly` or an upstream producer invokes
`prepare_topological_restart`, unlinking `current` on `job_review_package_assembly` and transitive
descendants (`job_inference_security_review`, etc.) while preserving historical `attempt_<NNNN>`
directories for forensics and keeping valid upstream `*/current` symlinks intact. No model is
dispatched; see [jobs and runtime](../../architecture/jobs-and-runtime.md),
[recovery and repair](../../operations/recovery-repair.md), [job-local operational tuning](../../operations/job-tuning.md) and
[review-package-contract](../../architecture/review-package-contract.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | _None declared_ |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_review_package_assembly/test_coverage_regressions.py`<br>`tests/unit/job_review_package_assembly/test_contract.py`<br>`tests/unit/job_review_package_assembly/test_handlers.py`<br>`tests/review/test_packages.py` |
