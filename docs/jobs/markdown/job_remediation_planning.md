---
title: "job_remediation_planning — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_remediation_planning"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_remediation_planning — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 6 — Validate & Report | **Dispatch:** `review_graph` | **Target Access:** `accepted_evidence` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_remediation_planning.md`](../../operations/job_remediation_planning.md) | **PDF Edition:** [`job_remediation_planning.pdf`](../pdf/job_remediation_planning.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_remediation_planning` (`remediation_planning`) |
| **Stage / Subsystem** | Stage 6 (Validate & Report) / `review inference and guidance` |
| **Execution Mode** | LLM |
| **Steps / Tasks** | 3 steps / 3 tasks (max workers: `1`) |
| **Accepted Inputs** | 97 artifacts (63 required, 34 optional) from 29 upstream producer(s) |
| **Published Datasets** | 2 datasets (0 indexed, 2 artifact-only) |
| **Downstream Consumers** | 3 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | Providers: profile · Models: profile · Specialized workers: 1 |
| **Dagster Predecessors** | `job_inference_security_review` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Create bounded, inert remediation proposals for the accepted review's confirmed and supported findings
that are in the [filtered issue stream](../../architecture/filtered-issue-stream.md). Each proposal
describes the violated/corrected invariant, exact source edits and a separate safe regression
specification. Planning neither applies a patch to the target nor proves a fix, and a proposal for a
supported finding doesn't confirm it.

The `appsec-review/remediation-priority-ranking/2` artifact preserves missing or unrecognized
severity as `unknown`, separately from informational, with `severity_missing_or_unrated`.
Unrated items without chain elevation sort after rated tiers without being relabeled low risk. Reachability is nullable:
only an explicit reachability determination supplies true/false. Entry-point, PoC or direct-evidence
presence alone leaves `reachability_not_established`; missing finding/claim identities remain null
with named gaps rather than synthetic identifiers.

Native build context is optional: planning resolves `BUILD_WORKSPACES` (`kind="dir"`) clumps only
when `job_language_build` has published `jobs/job_language_build/*/current/out/build_workspaces/`.
An absent build yields `run_owned_source_unavailable:<path>:no_native_build`, not a required-input
violation or a fallback to live target files. Published `BUILD_WORKSPACES` clumps still undergo
source-identity verification; undeclared, foreign or tampered inputs remain errors. Required-build
consumers are unchanged.

Source gaps discovered before writing remain on the finding outcome and in the published summary,
including when the writer times out, returns invalid output, or proposes an invalid exact patch.
The bounded failure reason is retained alongside those gaps; a null plan does not erase source
coverage facts. Source context and writer receipts remain protected attempt artifacts. These
outcomes do not claim a validated fix or runtime coverage (T-5169, T-5170).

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
    UP3["job_inference_security_review<br/>7 artifacts (3 req / 4 opt)<br/>accepted_scope, lead_triage +5"]:::up
    UP4["job_language_build<br/>5 artifacts (3 req / 2 opt)<br/>topology_refinement_inputs, build_actions +3"]:::up
    UP5["job_ci_configuration_analysis<br/>3 artifacts (3 req / 0 opt)<br/>ci_observations, ci_findings +1"]:::up
    UP6["job_dependency_intelligence<br/>3 artifacts (3 req / 0 opt)<br/>native_advisory_observations, dependency_context +1"]:::up
    UP7["job_cbmc_analysis<br/>5 artifacts (2 req / 3 opt)<br/>cbmc_plan, cbmc_results +3"]:::up
    UP8["job_artifact_indexing<br/>4 artifacts (2 req / 2 opt)<br/>artifact_catalog, archive_members +2"]:::up
    UP9["job_codeql_analysis<br/>4 artifacts (2 req / 2 opt)<br/>codeql_predecessor_import, codeql_graph_export +2"]:::up
    UP10["job_binary_evidence_indexing<br/>3 artifacts (2 req / 1 opt)<br/>binary_functions, binary_pseudo_c +1"]:::up
    UP11["job_change_context_analysis<br/>3 artifacts (2 req / 1 opt)<br/>change_context, change_context_documents +1"]:::up
    UP_MORE["+17 more upstream jobs<br/>(39 additional artifacts)"]:::up
  end

  subgraph JOB["job_remediation_planning (3 steps · 3 tasks)"]
    ENGINE["job_remediation_planning<br/>Mode: LLM<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    LLM_BOX["Bounded Model / Guidance<br/>configured model<br/>1 specialized worker(s)"]:::llm
    ENGINE <--> LLM_BOX
    SEAL["Atomic Seal<br/>2 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_dossier_publication<br/>2 artifact(s)"]:::down
    DN1["job_final_publication_gate<br/>2 artifact(s)"]:::down
    DN2["job_remediation_validation<br/>2 artifact(s)"]:::down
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
  SEAL --> DN2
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
    T0["verify_inputs<br/>[LLM] W0 · 1w · application"]:::LLM
  end
  subgraph S_assess["Step: assess"]
    T1["propose<br/>[LLM] W1 · 1w · inference_teams"]:::LLM
  end
  subgraph S_acceptance["Step: acceptance"]
    T2["publish_handoff<br/>[SEAL] W2 · 1w · lifecycle"]:::SEAL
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
  PS1["Step: assess"]:::step
  DS0["remediation_planning_summary<br/>appsec-review/remediation-planning/1<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["remediation_proposals<br/>appsec-review/remediation-plan/1<br/>(protected)"]:::art
  PS1 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. In `load.verify_inputs`, resolve declared `Job.consumes` `Artifact`s (`SCORES_AND_FINDINGS`,
   `ATTACK_CHAINS`, `INFERENCE_REVIEW_PACKAGES`, and optional `BUILD_WORKSPACES` `kind="dir"` clumps from
   `job_language_build`) via `ctx.inputs(...)`, `ctx.read_json_inputs(...)`,
   `ctx.sqlite_inputs(...)`, and `ctx.dir_inputs(...)` under `jobs/<upstream>/*/current/out/<artifact>/`.
2. Reject any disagreement between the finding states and the review's confirmed and supported partitions.
   Take the findings of both that are in the filtered issue stream, one per claim, confirmed ones first. In a
   review from before the filter, supported findings still need a critical or high severity. Rank before
   applying the candidate cap: accepted critical, high, medium/low attack-chain participants,
   remaining medium, low, informational, then unknown severity. Ties in accepted findings use
   ascending finding-package identity, then claim identity. Record how many
   findings were selected, admitted and left out.
3. Write the immutable `inputs.json` snapshot and `priority-ranking.json` inside the attempt; a
   missing required upstream `Artifact` fails the attempt rather than producing empty success.

The ranker reads the production accepted-finding projection (T-5085 / RMP-01): severity comes from
`ship_block.technical_severity`, not a top-level alias or a different provider's score. An absent
or unrecognized rating stays `unknown`; severity bounds do not become an asserted rating.
`attack_chains` membership elevates the planning priority of medium/low findings, not their
accepted technical severity. Membership does not establish a composed severity or reachability.
The current accepted projection supplies neither, so the ranking retains `composed_severity: null`
and `reachable: null`, with `reachability_not_established` recorded.

The four dimensions in accepted `scores` retain their provider/scale identities in the input
snapshot; they are not summed, maximized, clamped or substituted for one another. There is no
cross-provider scalar-priority policy, so the ranking's numeric `score` is a neutral tie weight
of `0.0` for accepted projections, **not** a measured zero-risk score. Unknown severity also records
`severity_missing_or_unrated`. The ranking does not change adjudication or ship-block decisions.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.verify_inputs` | **LLM** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L115`](../../../src/appsec_review/jobs/job_remediation_planning/job.py#L115) |

### Step 2: `assess` (1 task)

1. In `assess.propose`, account for every confirmed candidate. With the shipped
   `max_candidates = "all"` every one is worked on; a numeric bound records the rows beyond it as
   `capped`. The shared dispatcher decides
   [how many run at once](../../operations/job-tuning.md#how-many-calls-and-workers-run-at-once). Resolve each
   candidate's direct evidence relations from the accepted projection.
2. For usable evidence, map accepted locations to sealed `BUILD_WORKSPACES` (`kind="dir"`) source
   files. Require index and build hashes to agree, enforce relation/file/byte bounds and retain
   source omissions.
3. Commission the bounded writer with finding identity, source/evidence and invariant/patch/
   regression-specification response fields. Allow retrieval only from already admitted source
   files; retain the model/guidance/answer receipt.
4. Validate closed output, evidence IDs and exact patch scope. Retain `manual_design_required`
   or `insufficient_evidence` rather than repairing an invalid answer into a proposal.
5. Write immutable source context, writer receipt, optional patch and verified plan under
   `jobs/job_remediation_planning/default/attempt_<NNNN>/out/remediation_proposals/` with
   nonexecution assurance. Record a candidate gap for every non-`proposal_generated` outcome.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `assess.propose` | **LLM** | `1` / `inference_teams` | `load.verify_inputs` | In-process / undeclared (`T-147`) · [`job.py#L339`](../../../src/appsec_review/jobs/job_remediation_planning/job.py#L339) |

### Step 3: `acceptance` (1 task)

1. In `acceptance.publish_handoff`, reload `SCORES_AND_FINDINGS` from
   `jobs/job_inference_security_review/*/current/out/` and verify its bytes have not changed;
   rehash its bindings.
2. Require the ordered outcome finding triples to equal the selected findings exactly.
   Reverify each plan/schema and nested patch reference.
3. Write `out/remediation_planning_summary/remediation-planning.json`, stream row
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, seal `attempt_<NNNN>` read-only
   (`chmod a-w`), write `<16 KB` `status.json` (`appsec-review/instance-status/1` — `SKIPPED_NA`
   when no finding was selected), and atomically flip
   `jobs/job_remediation_planning/default/current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `acceptance.publish_handoff` | **SEAL** | `1` / `lifecycle` | `load.verify_inputs`, `assess.propose` | In-process / undeclared (`T-147`) · [`job.py#L343`](../../../src/appsec_review/jobs/job_remediation_planning/job.py#L343) |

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
| `job_inference_security_review` | `lead_triage` | `application/json` | `optional` | `gap` |
| `job_inference_security_review` | `review_packages` | `appsec-review/review-package/7` | `optional` | `gap` |
| `job_inference_security_review` | `review_cells` | `appsec-review/cell-attempt-receipt/1` | `optional` | `gap` |
| `job_inference_security_review` | `claim_ledger` | `appsec-review/ledger-event/1` | `required` | `reject` |
| `job_inference_security_review` | `attack_chains` | `appsec-review/attack-chain-manifest/1` | `optional` | `gap` |
| `job_inference_security_review` | `scores_and_findings` | `appsec-review/finding-package/2` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `remediation_planning_summary` | `acceptance` | `appsec-review/remediation-planning/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `remediation_proposals` | `assess` | `appsec-review/remediation-plan/1` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `bounds` | `{16 keys}` |
| `enabled` | `true` |
| `writer` | `{8 keys}` |

### Model Usage & Guidance

The selected [remediation_writer](../../generated/guidance.md#roles-remediation_writer) produces
the proposal, not a verdict that the finding is fixed. The specialized-worker selector assigns
no persona or stack; it uses the job-bound role and registered invariant-analysis procedure.
Its in-process protocol permits bounded source retrieval and a closed final answer, not shell
tools or patch execution. See [worker contracts](../../architecture/worker-prompt-contracts.md#dispatch-inventory)
and [guidance selection](../../architecture/guidance-procedures.md#selection-and-provenance).

### Epistemic Gaps & Fail Gates

Candidate and source reasons stream to `jobs/job_remediation_planning/default/attempt_<NNNN>/gaps.jsonl`
as `appsec-review/producer-gap/1` records; see
[job interchange](../../architecture/job-interchange.md).

| Emitted cause or outcome | Scope and cost |
| --- | --- |
| `remediation_planning:<claim>:capped` / reason `candidate_bound_reached` | Selected finding was not commissioned. |
| `remediation_planning:<claim>:manual_design_required` or `insufficient_evidence` | No valid exact proposal; inspect the retained row/model reason. |
| `confirmed_finding_has_no_resolving_evidence`, writer failure/budget/schema reason, `invalid_patch` | Candidate could not produce a validated proposal. Integrity exceptions still propagate. |
| `source_location_unavailable`, `run_owned_source_unavailable` | Relation/path lacks usable sealed build source. |
| `source_file_bound_reached`, `source_byte_bound_reached`, `evidence_relation_bound_reached` | Source context is bounded, not whole-finding verification. |
| `source_encoding_unsupported` | Named source is not usable UTF-8. |

Failed scope/hash verification is not manual-design success. Expected limitations must be recorded
with their cost; no source retryability field implies no automatic advisory classification.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare resolved `jobs/job_inference_security_review/*/current/out/` `Artifact`
   digests, selected findings, finding triples and direct relation IDs with `inputs.json`. Verify
   each supplied source hash against both indexed locations and sealed `BUILD_WORKSPACES` files.
2. **B. Independent comparison:** Independently count the confirmed and supported findings in the filtered
   issue stream; require exactly one outcome for each, including capped rows. Compare proposed
   old bytes/offsets and new-file absence proofs with accepted source, and check cited relations
   and regression specifications against the finding's invariant without applying the patch.
3. **C. Gaps:** Group `gaps.jsonl` (`appsec-review/producer-gap/1`) records and resolve row
   reasons/source gaps. Separate an empty selection from missing evidence or a failed writer.
   Record proposal/manual/capped counts and stop on unexpected causes.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace with
   intake identities, proposal/patch hashes, outcome partition and source/guidance receipt hashes
   under `jobs/job_remediation_planning/default/current/out/`. Record that runtime remediation
   validation has not been established.

### Resume & Invalidation

No separate proposal semantic cache or sub-job unit salvage is implemented. Each run executes all
selected findings inside a fresh `jobs/job_remediation_planning/default/attempt_<NNNN>/`
directory, binding settings, source context, guidance and writer receipt hashes before sealing
`attempt_<NNNN>` read-only (`chmod a-w`) and atomically flipping `current -> attempt_<NNNN>`.
When the operator switches it on, a restarted attempt can take a
[recorded model answer](../../operations/recovery-repair.md#reusing-paid-answers-after-a-restart) for an identical
writer request; validation and publication still run in full.

Running `--restart-from-job` on `job_remediation_planning` or an upstream producer invokes
`prepare_topological_restart`, unlinking `current` on `job_remediation_planning` and transitive
descendants (`job_remediation_validation`, `job_final_publication_gate`, etc.) while preserving
historical `attempt_<NNNN>` directories for forensics and keeping valid upstream `*/current`
symlinks intact. See [jobs and runtime](../../architecture/jobs-and-runtime.md),
[recovery and repair](../../operations/recovery-repair.md), [job-local operational tuning](../../operations/job-tuning.md) and
[remediation](../../operations/remediation.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | `tests/test_remediation_jobs.py::test_real_review_produces_exact_confirmed_only_proposals_and_regression_specs` |
| `integration` | _None declared_ |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_remediation_planning/test_source_context_failures.py`<br>`tests/test_remediation_models.py`<br>`tests/test_remediation_patches.py`<br>`tests/unit/job_remediation_planning/test_coverage_edges.py`<br>`tests/unit/job_remediation_planning/test_t174_risk_first_planning.py` |
