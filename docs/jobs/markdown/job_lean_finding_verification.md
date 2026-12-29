---
title: "job_lean_finding_verification — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_lean_finding_verification"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_lean_finding_verification — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 6 — Validate & Report | **Dispatch:** `review_graph` | **Target Access:** `accepted_evidence` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_lean_finding_verification.md`](../../operations/job_lean_finding_verification.md) | **PDF Edition:** [`job_lean_finding_verification.pdf`](../pdf/job_lean_finding_verification.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_lean_finding_verification` (`lean_finding_verification`) |
| **Stage / Subsystem** | Stage 6 (Validate & Report) / `review inference and guidance` |
| **Execution Mode** | LLM + Deterministic |
| **Steps / Tasks** | 4 steps / 4 tasks (max workers: `2`) |
| **Accepted Inputs** | 97 artifacts (63 required, 34 optional) from 30 upstream producer(s) |
| **Published Datasets** | 4 datasets (0 indexed, 4 artifact-only) |
| **Downstream Consumers** | 3 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | Providers: `claude-cli` · Models: `claude-sonnet-4-6` · Specialized workers: 1 |
| **Dagster Predecessors** | `job_lean_formalization`, `job_inference_security_review` |
| **Strict Gaps** | `false` |

### Purpose & Epistemic Boundary

`job_lean_finding_verification` forks the confirmed and supported issues of the
[filtered issue stream](../../architecture/filtered-issue-stream.md) from
[`job_inference_security_review`](../../operations/job_inference_security_review.md) alongside
[`job_remediation_planning`](../../operations/remediation.md), intersects affected source files and line spans with
the verified coverage map from [`job_lean_formalization`](../../operations/job_lean_formalization.md), formulates
bounded Lean 4 specification-negation witnesses or safety theorems via `lean_obligation_writer`,
and checks them offline in `tool-lean` (`lake env lean -DwarningAsError=true` + `leanchecker` +
`#print axioms`) against the sealed target `.olean` + Mathlib cache. It never executes target
binaries, never mutates upstream R5 ledger history, and never refutes a finding unless a
kernel-checked safety theorem holds over an `EXCERPT_SHA256_VERIFIED` `whole_value_model` with
standard Lean axioms only (`SOURCE_PROPERTY_PROVEN`). Corroborating counterexample witnesses
(`COUNTEREXAMPLE_CHECKED`) and qualified proof verdicts join optionally into
[`job_poc_generation`](../../operations/job_poc_generation.md),
[`job_dossier_publication`](../../operations/job_dossier_publication.md),
[`job_final_publication_gate`](../../operations/final-report.md),
[`job_final_report_publication`](../../operations/job_final_report_publication.md), and
[`job_detailed_finding_report`](../../operations/job_detailed_finding_report.md). See the
[architecture](../../architecture/lean-formalization-verification.md) and
[operator runbook](../../operations/lean-formalization-verification.md).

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
    UP4["job_inference_security_review<br/>4 artifacts (3 req / 1 opt)<br/>accepted_scope, claim_ledger +2"]:::up
    UP5["job_ci_configuration_analysis<br/>3 artifacts (3 req / 0 opt)<br/>ci_observations, ci_findings +1"]:::up
    UP6["job_dependency_intelligence<br/>3 artifacts (3 req / 0 opt)<br/>native_advisory_observations, dependency_context +1"]:::up
    UP7["job_cbmc_analysis<br/>5 artifacts (2 req / 3 opt)<br/>cbmc_plan, cbmc_results +3"]:::up
    UP8["job_artifact_indexing<br/>4 artifacts (2 req / 2 opt)<br/>artifact_catalog, archive_members +2"]:::up
    UP9["job_codeql_analysis<br/>4 artifacts (2 req / 2 opt)<br/>codeql_predecessor_import, codeql_graph_export +2"]:::up
    UP10["job_binary_evidence_indexing<br/>3 artifacts (2 req / 1 opt)<br/>binary_functions, binary_pseudo_c +1"]:::up
    UP11["job_change_context_analysis<br/>3 artifacts (2 req / 1 opt)<br/>change_context, change_context_documents +1"]:::up
    UP_MORE["+18 more upstream jobs<br/>(42 additional artifacts)"]:::up
  end

  subgraph JOB["job_lean_finding_verification (4 steps · 4 tasks)"]
    ENGINE["job_lean_finding_verification<br/>Mode: LLM + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    LLM_BOX["Bounded Model / Guidance<br/>claude-sonnet-4-6<br/>1 specialized worker(s)"]:::llm
    ENGINE <--> LLM_BOX
    SEAL["Atomic Seal<br/>4 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_dossier_publication<br/>3 artifact(s)"]:::down
    DN1["job_final_publication_gate<br/>3 artifact(s)"]:::down
    DN2["job_poc_generation<br/>2 artifact(s)"]:::down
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
    T0["select_candidates<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_formulate["Step: formulate"]
    T1["lean_obligations<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_check["Step: check"]
    T2["kernel_verify<br/>[LLM] W2 · 1w · application"]:::LLM
  end
  subgraph S_acceptance["Step: acceptance"]
    T3["publish_handoff<br/>[SEAL] W3 · 1w · application"]:::SEAL
  end
  T0 --> T3
  T1 --> T3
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
  PS1["Step: check"]:::step
  PS2["Step: formulate"]:::step
  DS0["lean_finding_results<br/>appsec-review/lean-finding-result/1<br/>(artifact_only)"]:::art
  PS1 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["lean_finding_verification_summary<br/>appsec-review/lean-finding-verification-summary/1<br/>(artifact_only)"]:::art
  PS0 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["lean_finding_witnesses<br/>appsec-review/lean-counterexample-witness/1<br/>(protected)"]:::art
  PS1 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
  DS3["lean_verification_cells<br/>appsec-review/lean-verification-receipt/1<br/>(protected)"]:::art
  PS2 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. In `load.select_candidates`, resolve `issue_gate`, `scores_and_findings`, `claim_ledger`, and
   `independent_club_verification` from `job_inference_security_review` together with optional
   `lean_formalization_summary`, `lean_formalization_coverage`, and `lean_build_cache`
   (`kind = "dir"`) from `job_lean_formalization` via `JobContext` consumer helpers
   (`ctx.read_json_inputs(...)`, `ctx.iter_jsonl_inputs(...)`, `ctx.dir_inputs(...)`).
2. When upstream formalization is `not_applicable`, short-circuit candidate dispatch so `acceptance`
   publishes a schema-valid `not_applicable` summary (`ProducerStatus.NOT_APPLICABLE`) with zero
   model or container calls. `enabled = false` does the same. When the formalization summary is
   missing, the kernel check is skipped with a gap and the findings are `inconclusive`. Otherwise,
   select the findings (`max_candidates`, `"all"` by default) deterministically
   and intersect their resolved source paths and line spans against `lean_formalization_coverage`,
   partitioning out-of-scope items (`Excluded`, `Unsupported`, or unmodeled spans) immediately as
   `unmodeled_scope` (`proof_strength = "NONE"`, `correspondence_status = "UNMODELED"`). Findings
   promoted by the independent club and eligible claims of the ledger are included. Modeled findings
   come first, then those whose spans overlap the modeled lines most closely, then confirmed before
   other findings, then by claim ID. When a numeric `max_candidates` leaves some out, a gap says how many.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.select_candidates` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`fault_barrier.py#L227`](../../../src/appsec_review/lean/fault_barrier.py#L227) |

### Step 2: `formulate` (1 task)

1. In `formulate.lean_obligations`, iterate over `Partial` modeled candidates selected by `load`
   (or record deterministic fallback state when `enable_model_formulation = false`).
   With `enable_model_formulation = false`, modeled findings end as `inconclusive` with a gap.
2. Dispatch `lean_obligation_writer` (bounded to `max_excerpt_lines = 240` and
   `max_lean_module_bytes = 65536`) under the global `appsec-review/llm-response-contract/1` and
   3-attempt response remediation loop, recording transcripts, validated proposals
   (`appsec-review/lean-obligation-proposal/1`), and candidate `.lean` modules under
   `out/lean_verification_cells/`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `formulate.lean_obligations` | **DET** | `1` / `application` | `load.select_candidates` | In-process / undeclared (`T-147`) · [`fault_barrier.py#L255`](../../../src/appsec_review/lean/fault_barrier.py#L255) |

### Step 3: `check` (1 task)

1. In `check.kernel_verify`, validate each formulated `.lean` obligation deterministically before
   execution: enforce module byte caps, restrict imports to declared target/Mathlib modules, and
   refuse every obligation whose text contains `sorry`, `admit`, `axiom`, `native_decide`,
   `bv_decide`, `#eval`, `#reduce`, `#print`, `#check`, `IO.`, `System.`, `run_cmd`, `run_elab` or
   its own `import` line (imports belong in `lean_imports`).
2. Execute `lake env lean -DwarningAsError=true -M 3072 -T 200000` inside offline `tool-lean`
   (`--network none`, `--read-only`, `--cpus 2`, `LEAN_NUM_THREADS=2`, `--memory 4g`,
   `--memory-swap 4g`, `command_timeout_seconds = "quick_tool"`, 300 s) mounting the sealed `lean_build_cache`
   read-only, then replay compiled `.olean` outputs with `leanchecker` (`require_leanchecker = true`)
   and parse `#print axioms <declaration_name>` to reject `sorryAx`, `Lean.ofReduceBool`, and
   `Lean.trustCompiler`.
3. Assign each candidate's epistemic triple (`verdict`, `proof_strength`, `correspondence_status`),
   write per-claim `appsec-review/lean-finding-result/1` records under `out/lean_finding_results/`,
   and—for verified `corroborated_by_counterexample` checks—write protected
   `appsec-review/lean-counterexample-witness/1` artifacts with concrete `witness_bindings` under
   `out/lean_finding_witnesses/`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `check.kernel_verify` | **LLM** | `1` / `application` | `load.select_candidates`, `formulate.lean_obligations` | In-process / undeclared (`T-147`) · [`fault_barrier.py#L295`](../../../src/appsec_review/lean/fault_barrier.py#L295) |

### Step 4: `acceptance` (1 task)

1. In `acceptance.publish_handoff`, aggregate per-claim results, SHA-256 artifact references
   (`result_ref`, `witness_ref`), upstream handoff digests, and exact verdict counts into
   `out/lean_finding_verification_summary/lean-finding-verification-summary.json` and validate
   against `appsec-review/lean-finding-verification-summary/1`.
2. Under the 3-layer non-halting fault barrier (`safe_item_call`, `wrap_non_halting_unit`,
   `wrap_non_halting_job`, `strict_gaps = False`), isolate any per-candidate model, Docker, timeout,
   OOM (`exit 137`), or unexpected Python error into `inconclusive` + `appsec-review/producer-gap/1`
   in `gaps.jsonl` and resolve degraded runs to `ProducerStatus.COMPLETED_WITH_GAPS` (never
   `FAILED`).
3. Flush `gaps.jsonl`, write `<16 KB` `status.json` (`appsec-review/instance-status/1`), `fsync`,
   seal `attempt_<NNNN>` read-only (`chmod a-w`), and atomically flip
   `jobs/job_lean_finding_verification/default/current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `load.select_candidates`, `formulate.lean_obligations`, `check.kernel_verify` | In-process / undeclared (`T-147`) · [`fault_barrier.py#L361`](../../../src/appsec_review/lean/fault_barrier.py#L361) |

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
| `job_lean_formalization` | `lean_formalization_summary` | `appsec-review/lean-formalization-summary/1` | `optional` | `gap` |
| `job_lean_formalization` | `lean_formalization_coverage` | `appsec-review/lean-formalization-coverage/1` | `optional` | `gap` |
| `job_lean_formalization` | `lean_build_cache` | `application/octet-stream` | `optional` | `gap` |
| `job_inference_security_review` | `accepted_scope` | `appsec-review/inference-review-accepted-scope/1` | `required` | `reject` |
| `job_inference_security_review` | `claim_ledger` | `appsec-review/ledger-event/1` | `required` | `reject` |
| `job_inference_security_review` | `scores_and_findings` | `appsec-review/finding-package/2` | `required` | `reject` |
| `job_inference_security_review` | `independent_club_verification` | `appsec-review/independent-club-verification/1` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `lean_finding_results` | `check` | `appsec-review/lean-finding-result/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `lean_finding_verification_summary` | `acceptance` | `appsec-review/lean-finding-verification-summary/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `lean_finding_witnesses` | `check` | `appsec-review/lean-counterexample-witness/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `lean_verification_cells` | `formulate` | `appsec-review/lean-verification-receipt/1` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `command_timeout_seconds` | `quick_tool` |
| `enable_model_formulation` | `true` |
| `enabled` | `true` |
| `formulation_workers` | `6` |
| `lean_max_heartbeats` | `200000` |
| `lean_memory_mb` | `3072` |
| `lean_num_threads` | `2` |
| `max_candidates` | `all` |
| `max_excerpt_lines` | `240` |
| `max_lean_module_bytes` | `65536` |
| `memory` | `4g` |
| `memory_swap` | `4g` |
| `models` | `{1 keys}` |
| `require_leanchecker` | `true` |
| `retry.max_attempts` | `3` |
| `retry.retry_on_invalid_output` | `true` |
| `retry.retry_on_provider_error` | `true` |
| `retry.retry_on_timeout` | `true` |
| `tool_id` | `tool-lean` |
| `workers` | `2` |

### Model Usage & Guidance

Only specialized worker `lean_obligation_writer` (`pipeline/prompt-fragments/roles/lean_obligation_writer.md`
paired with runtime skill `lean-finding-verification`, `metadata.audience: runtime-worker`, and no
persona or stack) is dispatched when `enable_model_formulation = true` and a candidate intersects a
`Partial` modeled file. Prompts frame obligation synthesis strictly as mathematical specification
correspondence over `<untrusted_target_data_...>` excerpts, embed the closed
`appsec-review/lean-obligation-proposal/1` response contract and per-enum meanings, and run up to
`[turn_limits].response_remediation_attempts = 3` in-place validation retries. Model output has
zero authority on its own: deterministic tactic/axiom validators, the Lean 4 kernel, `leanchecker`,
and SHA-256 excerpt correspondence decide every verdict.

### Epistemic Gaps & Fail Gates

Operational faults, unavailable `tool-lean` images, model-formulation exhaustion, timeouts, and OOM
kills stream `appsec-review/producer-gap/1` records to `gaps.jsonl` and produce
`ProducerStatus.COMPLETED_WITH_GAPS`:

- **`unmodeled_scope` vs operational gaps:** Candidates touching `Excluded` or `Unsupported` files
  are normal scope boundaries (`verdict = "unmodeled_scope"`) rather than tool failures; they are
  counted in `counts.unmodeled_count` and never falsely refuted.
- **`model_proven_correspondence_assumed` (`MODEL_PROVEN`):** Theorems proved over a `projection`
  model or `EXCERPT_MISMATCH` file explicitly retain `SOURCE_CORRESPONDENCE_ASSUMED` /
  `EXCERPT_MISMATCH` so downstream consumers never treat an abstract projection proof as source
  refutation.
- **Unverified or timed-out obligations (`inconclusive`):** Failed tactic elaboration, `sorryAx` or
  forbidden native-decide axioms, a container timeout (`command_timeout_seconds`), 4 GiB OOM kills, or 3-retry response
  remediation exhaustion yield `verdict = "inconclusive"` (`proof_strength = "NONE"`) with retained
  cell and container receipts under `out/lean_verification_cells/`.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Reconcile consumed `job_inference_security_review` and `job_lean_formalization`
   `current` attempt digests (`upstream_review_handoff`, `upstream_formalization_summary`),
   frozen `LeanFindingVerificationSettings`, hash-pinned `lean_obligation_writer` guidance bundle,
   and pinned `tool-lean` image ID. Confirm no live target checkout write or binary execution
   occurred.
2. **B. Independent comparison:** Independently intersect upstream findings against
   `lean-formalization-coverage.json` and verify `counts` parity across `corroborated_count`,
   `refuted_source_proven_count`, `model_proven_assumed_count`, `unmodeled_count`, and
   `inconclusive_count`. For every `SOURCE_PROPERTY_PROVEN` or `COUNTEREXAMPLE_CHECKED` item,
   verify its `.lean` source, zero-`sorryAx` `#print axioms` output, `leanchecker` receipt, and
   `EXCERPT_SHA256_VERIFIED` / `whole_value_model` preconditions.
3. **C. Gaps:** Group `gaps.jsonl` (`appsec-review/producer-gap/1`) records and compare them against
   the walk's confirmed expected causes. Confirm no `projection`, `EXCERPT_MISMATCH`,
   `unmodeled_scope`, or `inconclusive` item was promoted to `refuted_by_proof`.
4. **D. Baseline:** Record the accepted run baseline (`lean-finding-verification-summary.json` and
   referenced result/witness SHA-256 digests) alongside downstream PoC, dossier, and gate joins
   before comparing later runs.

### Resume & Invalidation

Each execution evaluates all selected candidates in a fresh
`jobs/job_lean_finding_verification/default/attempt_<NNNN>/` directory without salvaging individual
cells across attempts (identical requests can
[reuse paid answers](../../operations/recovery-repair.md#reusing-paid-answers-after-a-restart)), seals `out/` read-only (`chmod a-w`), and atomically flips
`current -> attempt_<NNNN>`. `ResumePlanner` reuses `current` when `status.json`,
`source_fingerprint`, `job_config_sha256`, and upstream `job_inference_security_review` +
`job_lean_formalization` `current` attempt bindings match. Running
`--restart-from-job job_lean_finding_verification` reuses both upstream `job_inference_security_review`
and the sealed `lean_build_cache` from `job_lean_formalization` while re-executing obligation
checking and downstream PoC, dossier, gate, and report consumers. See
[recovery and repair](../../operations/recovery-repair.md) and
[Lean operations](../../operations/lean-formalization-verification.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | _None declared_ |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_lean_finding_verification/test_lean_finding_verification.py`<br>`tests/unit/job_lean_finding_verification/test_fault_containment.py`<br>`tests/unit/lean_consumers/test_downstream_lean_join.py` |
