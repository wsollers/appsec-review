---
title: "job_source_only_judgment — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_source_only_judgment"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_source_only_judgment — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 6 — Validate & Report | **Dispatch:** `review_graph` | **Target Access:** `accepted_evidence` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_source_only_judgment.md`](../../operations/job_source_only_judgment.md) | **PDF Edition:** not built yet

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_source_only_judgment` (`source_only_judgment`) |
| **Stage / Subsystem** | Stage 6 (Validate & Report) / `review inference and guidance` |
| **Execution Mode** | LLM + Deterministic |
| **Steps / Tasks** | 3 steps / 3 tasks (max workers: `1`) |
| **Accepted Inputs** | 93 artifacts (62 required, 31 optional) from 29 upstream producer(s) |
| **Published Datasets** | 2 datasets (0 indexed, 2 artifact-only) |
| **Downstream Consumers** | 1 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | Providers: `claude-cli` · Models: `claude-sonnet-5-5` · Specialized workers: 1 |
| **Dagster Predecessors** | `job_inference_security_review` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

`job_source_only_judgment` gives a second opinion on every finding of
[`job_inference_security_review`](../../operations/job_inference_security_review.md). One agent per finding reads the
text of the finding and the source code of the target, and nothing else. It answers *real*, *not
real* or *can't tell*, with a reason and the source lines the answer rests on.

The verdict is only recorded. It changes, removes and ranks no finding, and no other agent gets to
see it. The [final report](../../operations/final-report.md#judgment-from-the-source-code-alone) shows it beside the
review's own state and marks where the two differ. The
[run metrics](../../operations/metrics.md#judgment-from-the-source-alone) count how often they agree.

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
    UP11["job_inference_security_review<br/>3 artifacts (2 req / 1 opt)<br/>accepted_scope, claim_ledger +1"]:::up
    UP_MORE["+17 more upstream jobs<br/>(39 additional artifacts)"]:::up
  end

  subgraph JOB["job_source_only_judgment (3 steps · 3 tasks)"]
    ENGINE["job_source_only_judgment<br/>Mode: LLM + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    LLM_BOX["Bounded Model / Guidance<br/>claude-sonnet-5-5<br/>1 specialized worker(s)"]:::llm
    ENGINE <--> LLM_BOX
    SEAL["Atomic Seal<br/>2 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_final_publication_gate<br/>1 artifact(s)"]:::down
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
    T0["select_findings<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_judge["Step: judge"]
    T1["judge_findings<br/>[DET] W1 · 1w · application"]:::DET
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
  PS1["Step: judge"]:::step
  DS0["source_only_judgment_summary<br/>appsec-review/source-only-judgment-summary/1<br/>(protected)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["source_only_judgments<br/>appsec-review/source-only-judgment/1<br/>(protected)"]:::art
  PS1 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

`load.select_findings` prepares what the agent may see.

1. Read the accepted claim ledger and the verification of the independent club.
2. Take every claim except duplicates, claims outside the scope and coverage gaps. Count those left
   out.
3. Write one brief per finding for the agent, with tool names, severities and verdicts withheld.
4. Write the states of the review to a separate file.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.select_findings` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`fault_barrier.py#L99`](../../../src/appsec_review/lean/fault_barrier.py#L99) |

### Step 2: `judge` (1 task)

`judge.judge_findings` holds one conversation per finding, with nothing in it from any other finding.

1. Open the briefs, but not the states of the review.
2. For each finding, give the agent its brief and serve the source it asks for, until it answers or
   its turns or requests are used up.
3. Accept an answer only when its form is right and every place it names is source the agent was
   shown. A line that a search returned cut to 300 characters doesn't count until the agent reads it.
   Otherwise tell the agent what is wrong and let it answer again, within the shared
   [response remediation](../../architecture/llm-response-remediation.md) limit.
4. Write a record per finding under `out/source_only_judgments/`, and a gap where there is no verdict.

A record holds the verdict with its reason and places, or the reason why there is none; the text the
agent was given; the model that was asked and the one that answered; calls, tokens and time; and the
lines it was shown. Source text isn't stored again.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `judge.judge_findings` | **DET** | `1` / `application` | `load.select_findings` | In-process / undeclared (`T-147`) · [`fault_barrier.py#L299`](../../../src/appsec_review/lean/fault_barrier.py#L299) |

### Step 3: `acceptance` (1 task)

`acceptance.publish_handoff` is the first step to open the states of the review after `load`.

1. Put the state of the review beside each verdict and compare the two.
2. Count agreement, differences, gaps, calls, tokens and time.
3. Write `out/source_only_judgment_summary/summary.json`.

| Review state | Counts as |
| --- | --- |
| `supported`, `confirmed` | real |
| `contradicted`, `not_reachable`, `not_exploitable_in_observed_configuration` | not real |
| any other | undecided |

`agree` and `differ` are counted only where both sides decided. Otherwise the finding is
`not_comparable`, or `no_verdict` when it has none.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `load.select_findings`, `judge.judge_findings` | In-process / undeclared (`T-147`) · [`fault_barrier.py#L255`](../../../src/appsec_review/lean/fault_barrier.py#L255) |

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
| `job_inference_security_review` | `accepted_scope` | `appsec-review/inference-review-accepted-scope/1` | `required` | `reject` |
| `job_inference_security_review` | `claim_ledger` | `appsec-review/ledger-event/1` | `required` | `reject` |
| `job_inference_security_review` | `independent_club_verification` | `appsec-review/independent-club-verification/1` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `source_only_judgment_summary` | `acceptance` | `appsec-review/source-only-judgment-summary/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `source_only_judgments` | `judge` | `appsec-review/source-only-judgment/1` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `enabled` | `true` |
| `finding_timeout_seconds` | `0` |
| `max_listed_files` | `200` |
| `max_requests_per_turn` | `8` |
| `max_search_matches` | `60` |
| `max_window_lines` | `240` |
| `models` | `{1 keys}` |
| `parallel_findings` | `8` |
| `retry.backoff_seconds` | `5` |
| `retry.max_attempts` | `2` |

### Model Usage & Guidance

The worker is `source_only_judge` with the runtime skill `source-only-judgment`. A finding takes one
call per turn. The record and the summary name the model that answered, and give tokens and time per
finding; a value the provider didn't report is null, not zero.

### Epistemic Gaps & Fail Gates

A finding without a verdict is a gap. It stands in `gaps.jsonl`, in the summary, in the report and in
the metrics. It never stops the run.

| Code | Meaning |
| --- | --- |
| `refusal` | The model refused to answer, and so did every fallback model |
| `timeout` | The model didn't answer in time, also not when asked again |
| `provider_error` | The model couldn't be reached |
| `unusable_answer` | The answer stayed in the wrong form after all corrections |
| `limit_reached` | The time, calls or tokens for this finding were used up |
| `source_unavailable` | The run has no readable source of the target |
| `not_asked` | The model couldn't be reached for many findings in a row, so the rest weren't tried |
| `internal_error` | An unexpected error of the application |

With the Copilot provider, a refused request goes, unchanged, to the models of `[inference]
refusal_fallback_models`, in that order. The model that takes over keeps the finding until its answer.
The record names the models that refused and the one that answered; if all refuse, the gap names them.
With another provider or an empty list, a refusal is a gap at once.

When the job itself fails, it still publishes a summary, with the status `degraded` and the reason.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** The attempt is bound to the current review attempt and the index manifest. The model
   in the receipts is the one the profile names.
2. **B. Independent comparison:** The findings in the summary plus those under `not_judged_states` are
   all claims of the ledger and the club. `judged` plus `gaps` is `findings`. For a few findings, open
   the places a verdict names and check that they say what the reason claims.
3. **C. Gaps:** Every finding without a verdict has a gap with a code. Compare the codes with the gaps
   the walk expects.
4. **D. Baseline:** Record the hash of the summary. The verdicts are answers of a model, so two runs
   needn't be identical. A difference from the review is something to look into, not an error of either.

### Resume & Invalidation

A new attempt judges all findings again; single findings aren't carried over. Identical requests can
[reuse paid answers](../../operations/recovery-repair.md#reusing-paid-answers-after-a-restart). A resumed run reuses the
job when its settings, its code and the outputs it reads are unchanged. Restarting from this job also
renews the publication gate and the reports, and leaves the review as it is. See
[recovery and repair](../../operations/recovery-repair.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | _None declared_ |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_source_only_judgment/test_job.py`<br>`tests/unit/job_source_only_judgment/test_report_and_metrics.py`<br>`tests/unit/job_source_only_judgment/test_source_and_text.py` |
