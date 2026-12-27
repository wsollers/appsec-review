---
title: "job_review_prioritization — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_review_prioritization"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_review_prioritization — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 4 — Index & Posture | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_review_prioritization.md`](../../operations/job_review_prioritization.md) | **PDF Edition:** [`job_review_prioritization.pdf`](../pdf/job_review_prioritization.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_review_prioritization` (`review_prioritization`) |
| **Stage / Subsystem** | Stage 4 (Index & Posture) / `review inference and guidance` |
| **Execution Mode** | Index + Deterministic |
| **Steps / Tasks** | 4 steps / 7 tasks (max workers: `1`) |
| **Accepted Inputs** | 44 artifacts (30 required, 14 optional) from 12 upstream producer(s) |
| **Published Datasets** | 3 datasets (1 indexed, 2 artifact-only) |
| **Downstream Consumers** | 13 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `priority` / `coverage`, `find`, `query_dataset_inventory`, `query_hotspots`, `trace` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_codeql_analysis`, `job_artifact_security_analysis`, `job_change_context_analysis`, `job_ci_configuration_analysis`, `job_dependency_intelligence`, `job_profile_data`, `job_test_coverage` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Rank accepted source files and functions for review using deterministic complexity, boundary,
dependency, semantic-path and history signals. A high score means “review first,” never
“vulnerable.” Missing features remain missing and reduce feature coverage rather than quietly
becoming zero-valued evidence that code is safe.

Artifact-native leads retain distinct observation/artifact/subject identities and resolving native
evidence references even when they have no source span. Missing severity remains `unknown`, not
`high`; duplicate identity conflicts are rejected rather than overwritten. These changes do not
alter the normalized 0–1 score scale or the typed silence-hunt threshold.
The four artifact metadata fields are optional in `review-prioritization-signals/1`, preserving
older records. Native evidence uses the existing closed `native-result-reference/1` shape; offline
JSON Schema validation registers `job-interchange.schema.json` alongside the signals schema.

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
    UP1["job_ci_configuration_analysis<br/>3 artifacts (3 req / 0 opt)<br/>ci_observations, ci_findings +1"]:::up
    UP2["job_tree_sitter_ast<br/>6 artifacts (2 req / 4 opt)<br/>tree_sitter_ast, tree_sitter_coverage +4"]:::up
    UP3["job_codeql_analysis<br/>5 artifacts (2 req / 3 opt)<br/>codeql_database, codeql_predecessor_import +3"]:::up
    UP4["job_evidence_collection<br/>4 artifacts (2 req / 2 opt)<br/>static_tool_observations, static_tool_evidence +2"]:::up
    UP5["job_source_history_analysis<br/>4 artifacts (2 req / 2 opt)<br/>history_signals, history_documents +2"]:::up
    UP6["job_artifact_security_analysis<br/>3 artifacts (2 req / 1 opt)<br/>artifact_security_observations, artifact_security_results +1"]:::up
    UP7["job_dependency_intelligence<br/>3 artifacts (2 req / 1 opt)<br/>dependency_context, dependency_intelligence_handoff +1"]:::up
    UP8["job_review_intake<br/>3 artifacts (2 req / 1 opt)<br/>model_preflight, binary_evidence +1"]:::up
    UP9["job_change_context_analysis<br/>2 artifacts (2 req / 0 opt)<br/>change_context, change_context_documents"]:::up
    UP10["job_profile_data<br/>2 artifacts (2 req / 0 opt)<br/>profile_data, profile_data_handoff"]:::up
    UP11["job_test_coverage<br/>2 artifacts (2 req / 0 opt)<br/>test_coverage, test_coverage_handoff"]:::up
  end

  subgraph JOB["job_review_prioritization (4 steps · 7 tasks)"]
    ENGINE["job_review_prioritization<br/>Mode: Index + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>3 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_code_graph_index<br/>3 artifact(s)"]:::down
    DN1["job_document_issue_analysis<br/>2 artifact(s)"]:::down
    DN2["job_dossier_publication<br/>2 artifact(s)"]:::down
    DN3["job_inference_security_review<br/>2 artifact(s)"]:::down
    DN4["job_lean_finding_verification<br/>2 artifact(s)"]:::down
    DN5["job_owasp_control_assessment<br/>1 artifact(s)"]:::down
    DN6["job_poc_generation<br/>2 artifact(s)"]:::down
    DN7["job_remediation_planning<br/>2 artifact(s)"]:::down
    DN8["job_review_data_indexing<br/>3 artifact(s)"]:::down
    DN9["job_review_package_assembly<br/>2 artifact(s)"]:::down
    DN10["job_security_tagging<br/>2 artifact(s)"]:::down
    DN11["job_source_only_judgment<br/>2 artifact(s)"]:::down
    DN_MORE["+1 more downstream jobs"]:::down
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
  subgraph S_extract["Step: extract"]
    T1["syntax_metrics<br/>[DET] W1 · 1w · application"]:::DET
    T2["dependency_graph<br/>[DET] W2 · 1w · application"]:::DET
    T3["semantic_evidence<br/>[DET] W2 · 1w · application"]:::DET
  end
  subgraph S_prioritize["Step: prioritize"]
    T4["score<br/>[DET] W3 · 1w · application"]:::DET
  end
  subgraph S_publish["Step: publish"]
    T5["index_priority<br/>[INDEX] W4 · 1w · application"]:::INDEX
    T6["publish_handoff<br/>[SEAL] W5 · 1w · application"]:::SEAL
  end
  T1 --> T2
  T1 --> T3
  T0 --> T1
  T2 --> T4
  T3 --> T4
  T4 --> T5
  T5 --> T6
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: publish"]:::step
  DS0["prioritization_documents<br/>appsec-review/review-prioritization/1<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["prioritization_signals<br/>appsec-review/review-prioritization-signals/1<br/>(artifact_only)"]:::art
  PS0 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["priority_items<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS0 --> DS2
  MCP2["MCP: find"]:::mcp
  DS2 --> MCP2
  MCP3["MCP: query_hotspots"]:::mcp
  DS2 --> MCP3
  MCP4["MCP: trace"]:::mcp
  DS2 --> MCP4
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. In `load.accepted_inputs`, resolve declared `Job.consumes` `Artifact`s from
   `jobs/<upstream>/*/current/out/<artifact>/` (`REVIEW_INTAKE`, `SOURCE_FILES`,
   `DECLARATION_SYMBOLS`, `COMPONENTS`, `BUILD_UNITS`, `CATALOG_DOCUMENTS`, `TREE_SITTER_AST`,
   `TREE_SITTER_ACCEPTANCE`, and optional `TREE_SITTER_NODE_SHARDS` / `TREE_SITTER_COVERAGE` /
   `GENERATED_SOURCE_BACKING`) and require their source snapshots to agree with the job
   fingerprint.
2. Verify source backing and resolve upstream scanner, CodeQL, dependency/reachability
   (`SCA_REACHABILITY`), profile, test-coverage, change-context, and history `Artifact`s
   (`STATIC_TOOL_OBSERVATIONS`, `CORROBORATED_SAST_EVIDENCE`, `CODEQL_OBSERVATIONS`,
   `HISTORY_SIGNALS`, `PROFILE_DATA`, `TEST_COVERAGE`, `CHANGE_CONTEXT`). Retain policy exclusions,
   including disabled-language coverage, rather than inventing syntax.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_inputs` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L919`](../../../src/appsec_review/jobs/job_review_prioritization/job.py#L919) |

### Step 2: `extract` (3 tasks)

1. In `extract.syntax_metrics`, reserve bounded resources and stream syntax rows chunk-by-chunk
   from read-only SQLite shards across the full first-party corpus without corpus-dropping file or
   function truncation (`max_files = 500000`, `max_functions = 500000`,
   `max_file_bytes = 2097152`). Resolve source bytes before deriving function spans, SLOC,
   cyclomatic/cognitive measures, suppressions, and behavior signals.
2. Retain parse errors, unsupported constructs, absent/truncated AST, and unscored languages.
   Keep error-propagation contributions explicit; do not silently substitute lexical guesses
   for verified tree structure.
3. In `extract.dependency_graph`, stream import relationships (`max_import_records = 500000`) and
   compute afferent/efferent coupling. Mark unresolved/dynamic imports as lower-bound context.
4. In `extract.semantic_evidence`, normalize Semgrep signals and CodeQL paths against cataloged
   file identities and bounded flow steps (`max_semantic_paths = 5000`,
   `max_flow_steps_per_path = 128`). A path not bound to cataloged files contributes a gap, not a
   semantic signal.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `extract.syntax_metrics` | **DET** | `1` / `application` | `load.accepted_inputs` | In-process / undeclared (`T-147`) · [`job.py#L944`](../../../src/appsec_review/jobs/job_review_prioritization/job.py#L944) |
| W2 | `extract.dependency_graph` | **DET** | `1` / `application` | `extract.syntax_metrics` | In-process / undeclared (`T-147`) · [`job.py#L1170`](../../../src/appsec_review/jobs/job_review_prioritization/job.py#L1170) |
| W2 | `extract.semantic_evidence` | **DET** | `1` / `application` | `extract.syntax_metrics` | In-process / undeclared (`T-147`) · [`job.py#L1203`](../../../src/appsec_review/jobs/job_review_prioritization/job.py#L1203) |

### Step 3: `prioritize` (1 task)

1. In `prioritize.score`, join syntax, coupling, semantic evidence, reachability, coverage,
   profile, change-context, and available history metrics. Keep unavailable semantic/history
   dimensions null and retain their disposition.
2. Normalize each available feature to a zero-anchored mid-rank percentile in the configured
   population, separately for file and function items. Compute the weighted mean over available
   features as `base_score` and record the share of configured weight actually covered.
3. Add the engineering modifiers into `raw_score`, then divide by the fixed configured maximum
   to publish `score` in `[0, 1]` without clipping ([T-5084](../../TODO.md)).
   `score_normalization` records the versioned rule, enabled boost maxima, and exact settings hash;
   missing upstream data never changes the divisor. See the
   [score contract](../../operations/review-prioritization.md#composite-score-contract).
4. Order by descending raw score, boundary count, and feature coverage, then stable source/name
   tie-breakers. Stream the full ranked signal population to `PRIORITIZATION_SIGNALS`
   (`out/prioritization_signals/prioritization-signals.jsonl`,
   `appsec-review/review-prioritization-signals/1`) without corpus-dropping `priority_item` caps,
   and select file and function prefixes under `index.max_indexed_items = 200000` for retrieval
   indexing.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `prioritize.score` | **DET** | `1` / `application` | `extract.dependency_graph`, `extract.semantic_evidence` | In-process / undeclared (`T-147`) · [`job.py#L1391`](../../../src/appsec_review/jobs/job_review_prioritization/job.py#L1391) |

### Step 4: `publish` (2 tasks)

1. In `publish.index_priority`, fingerprint syntax, dependency, semantic, and ranking artifacts,
   settings, and rule identities, including the composite normalization contract. Refuse a cached
   ranking with an older score identity or different settings before writing the immutable
   `PRIORITY_ITEMS` SQLite shard (`out/priority_items/<fingerprint>.sqlite`,
   `appsec-review/retrieval-index/2`).
2. Add selected priority items, bounded resolving evidence, and dependency context, preserving
   location/mapping identities. Record a dependency-context cap rather than silently claiming
   the full graph was indexed.
3. Write `PRIORITIZATION_DOCUMENTS` (`out/prioritization_documents/`,
   `appsec-review/review-prioritization/1`) inside
   `jobs/job_review_prioritization/default/attempt_<NNNN>/out/`, seal the attempt read-only
   (`chmod a-w`), write compact `<16 KB` `status.json` (`appsec-review/instance-status/1`) plus
   streaming `gaps.jsonl` (`appsec-review/producer-gap/1`), and atomically flip
   `current -> attempt_<NNNN>`. Report total ranked counts separately from indexed prefixes and
   retain every extraction/history gap.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W4 | `publish.index_priority` | **INDEX** | `1` / `application` | `prioritize.score` | In-process / undeclared (`T-147`) · [`job.py#L1638`](../../../src/appsec_review/jobs/job_review_prioritization/job.py#L1638) |
| W5 | `publish.publish_handoff` | **SEAL** | `1` / `application` | `publish.index_priority` | In-process / undeclared (`T-147`) · [`job.py#L1940`](../../../src/appsec_review/jobs/job_review_prioritization/job.py#L1940) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_artifact_security_analysis` | `artifact_security_results` | `appsec-review/artifact-security-observation/1` | `optional` | `gap` |
| `job_artifact_security_analysis` | `artifact_security_acceptance` | `appsec-review/artifact-security-analysis/1` | `required` | `reject` |
| `job_change_context_analysis` | `change_context` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_change_context_analysis` | `change_context_documents` | `appsec-review/change-context-analysis/1` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_documents` | `appsec-review/ci-configuration-analysis-handoff/1` | `required` | `reject` |
| `job_codeql_analysis` | `codeql_database` | `appsec-review/codeql-database-dir/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_predecessor_import` | `appsec-review/codeql-predecessor-import/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_graph_export` | `appsec-review/codeql-graph-export/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | `required` | `reject` |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | `required` | `reject` |
| `job_dependency_intelligence` | `dependency_context` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_dependency_intelligence` | `dependency_intelligence_handoff` | `appsec-review/dependency-intelligence-handoff/1` | `required` | `reject` |
| `job_dependency_intelligence` | `sca_reachability` | `appsec-review/sca-reachability/1` | `optional` | `gap` |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | `required` | `reject` |
| `job_evidence_collection` | `corroborated_sast_evidence` | `appsec-review/corroborated-sast-evidence/1` | `optional` | `gap` |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_profile_data` | `profile_data` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_profile_data` | `profile_data_handoff` | `appsec-review/profile-data-handoff/1` | `required` | `reject` |
| `job_review_intake` | `model_preflight` | `appsec-review/model-preflight/1` | `required` | `reject` |
| `job_review_intake` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | `optional` | `gap` |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | `required` | `reject` |
| `job_source_history_analysis` | `history_signals` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | `required` | `reject` |
| `job_source_history_analysis` | `raw_git_history` | `application/octet-stream` | `optional` | `gap` |
| `job_source_history_analysis` | `history_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |
| `job_test_coverage` | `test_coverage` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_test_coverage` | `test_coverage_handoff` | `appsec-review/test-coverage-handoff/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_acceptance` | `appsec-review/tree-sitter-ast/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `prioritization_documents` | `publish` | `appsec-review/review-prioritization/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `prioritization_signals` | `publish` | `appsec-review/review-prioritization-signals/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `priority_items` | `publish` | `appsec-review/retrieval-index/2` | `indexed` | `priority` | `find`, `query_hotspots`, `trace` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `composite_weights` | `{5 keys}` |
| `count_error_propagation` | `true` |
| `custom_parsing_min_density` | `0.5` |
| `custom_parsing_min_operations` | `6` |
| `cyclomatic_thresholds` | `10, 15` |
| `index` | `{7 keys}` |
| `max_file_bytes` | `2097152` |
| `max_files` | `500000` |
| `max_flow_steps_per_path` | `128` |
| `max_functions` | `500000` |
| `max_import_records` | `500000` |
| `max_semantic_paths` | `5000` |
| `max_signals_per_file` | `200` |
| `min_edge_confidence` | `0.8` |
| `normalization_population` | `run` |
| `priority_weights` | `{20 keys}` |
| `sast_silence_min_complexity` | `5` |
| `scored_threshold` | `15` |
| `sources.codeql` | `true` |
| `sources.history` | `true` |
| `sources.semgrep` | `true` |
| `state_mutation_min_operations` | `3` |
| `syntax_metrics_reservation.admission_timeout_seconds` | `3600` |
| `syntax_metrics_reservation.cpu` | `1` |

### Epistemic Gaps & Fail Gates

Handler/helper reasons are streamed as `appsec-review/producer-gap/1` lines to `gaps.jsonl` in the
instance attempt directory (`producer_reported_gap`, `retryable=False` unless otherwise classified);
see [job interchange](../../architecture/job-interchange.md).

| Reason family | Scope and walk interpretation |
| --- | --- |
| Delivery-policy and disabled Swift gaps; `language_not_scored` | Source population excluded or unsupported; absence of rank has no safety meaning. |
| `file_byte_bound_reached`, `file_bound_reached`, `function_bound_reached`, `signals_truncated` | Named file or AAA-scale ceiling (`max_files = 500000`, `max_functions = 500000`) reached. |
| `ast_unavailable`, `ast_truncated`, `parse_errors`, `unsupported_construct`, `parse_error` | Syntax/function metrics incomplete or qualified. |
| `unresolved_or_dynamic_imports`, `import_record_bound_reached` | Coupling is a lower bound, not a complete dependency graph (`max_import_records = 500000`). |
| `semgrep_review_signals_unavailable`, Semgrep review signal without category or location, `semgrep_signal_not_bound_to_accepted_file`; inherited `semgrep` reasons | Scanner signal unavailable, incomplete, or rejected at file association. |
| `semantic_paths_unavailable`, `semantic_paths_partial`, `semantic_path_step_bound_reached`, `semantic_path_flow_boundaries_unavailable`, `semantic_paths_truncated`, semantic path not bound to accepted files | CodeQL path coverage unavailable, capped, missing flow boundaries, or outside cataloged file identities. |
| `history_hotspots_unavailable` | History decision/source does not supply usable hotspot metrics. |
| `dependency_graph_context_bound_reached` | Published retrieval context is smaller than the dependency graph. |

Source/hash disagreement and incompatible input snapshots fail the attempt before `current` moves.
Missing-feature lists and `feature_coverage` must be inspected alongside `gaps.jsonl`; a score
alone conceals what was not measured. Named approximation work remains [T-031](../../TODO.md):
resolved call targets, fuller import resolution, API diffs, conditional/macro flow, and additional
language mappings.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare resolved `jobs/<upstream>/*/current/out/<artifact>/` intake, catalog,
   Tree-sitter, and optional scanner/history identities with `status.json` and
   `prioritization_documents`. Record scored-language and delivery-scope populations and AAA-scale
   ceilings.
2. **B. Independent comparison:** Count eligible cataloged source files and AST function spans,
   partitioning scored, skipped, and capped cases. Independently recompute representative metrics
   from read-only syntax shards and source bytes plus percentile/weight calculations from the
   streamed `prioritization-signals.jsonl` population. Compare ranked totals with `priority_items`
   SQLite prefix counts and resolving evidence, not just top scores.
3. **C. Gaps:** Group `gaps.jsonl` records by cause and map path/function reasons to omissions,
   missing features, and lower-bound coupling. Unexpected loss or unscored target language stops
   the walk unless its cost was explicitly accepted.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace with
   source/rule hashes, rank population, ranked/indexed counts, and feature-coverage distributions.
   Compare rule/settings changes separately from target changes.

### Resume & Invalidation

Instances publish to `jobs/job_review_prioritization/default/attempt_<NNNN>/out/` and atomically
flip `current -> attempt_<NNNN>` once sealed read-only (`chmod a-w`). Reruns reuse an existing
`current` symlink when upstream `*/current` targets and configuration match. Running
`--restart-from-job job_review_prioritization` (or any upstream producer) topologically unlinks
`current` on `job_review_prioritization` and its transitive descendants (`job_security_tagging`,
`job_threat_model_generation`, `job_review_data_indexing`, `job_review_package_assembly`, etc.)
without deleting historical `attempt_<NNNN>` directories or upstream `*/current` outputs.
Content-addressed priority-shard fingerprints bind the computation artifacts, target snapshot,
settings, score/rule identities, Tree-sitter parser, language/delivery mapping, and import-graph
mapping. See [jobs and runtime](../../architecture/jobs-and-runtime.md),
[recovery and repair](../../operations/recovery-repair.md), [job-local operational tuning](../../operations/job-tuning.md), and
[review-prioritization](../../operations/review-prioritization.md#tuning-and-whole-job-recovery-job_review_prioritization).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_review_prioritization/test_review_prioritization_graph.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_review_prioritization/test_engineering_status.py`<br>`tests/unit/job_review_prioritization/test_audit_delivery.py`<br>`tests/unit/job_review_prioritization/test_semantic_attribution.py`<br>`tests/unit/job_review_prioritization/test_review_followup.py`<br>`tests/test_review_prioritization.py`<br>`tests/test_syntax_metrics_streaming.py`<br>`tests/unit/job_review_prioritization/test_contract.py`<br>`tests/unit/job_review_prioritization/test_signals_and_rewiring.py` |
