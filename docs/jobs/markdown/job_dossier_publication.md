---
title: "job_dossier_publication — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_dossier_publication"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_dossier_publication — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 6 — Validate & Report | **Dispatch:** `review_graph` | **Target Access:** `accepted_evidence` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_dossier_publication.md`](../../operations/job_dossier_publication.md) | **PDF Edition:** [`job_dossier_publication.pdf`](../pdf/job_dossier_publication.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_dossier_publication` (`dossier_publication`) |
| **Stage / Subsystem** | Stage 6 (Validate & Report) / `reporting and metrics` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 3 steps / 3 tasks (max workers: `1`) |
| **Accepted Inputs** | 113 artifacts (67 required, 46 optional) from 33 upstream producer(s) |
| **Published Datasets** | 1 datasets (0 indexed, 1 artifact-only) |
| **Downstream Consumers** | 1 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_remediation_validation` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Produce protected developer dossiers for every accepted confirmed finding and, separately, every
accepted PoC outcome. Rendering preserves evidence, qualification, remediation and chain context;
it neither confirms supported findings nor converts compile-only artifacts into runtime proof.
The final publication gate certifies these dossiers later; dossiers do not consume that gate.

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
    UP2["job_inference_security_review<br/>13 artifacts (4 req / 9 opt)<br/>accepted_scope, lead_triage +11"]:::up
    UP3["job_review_data_indexing<br/>5 artifacts (4 req / 1 opt)<br/>accepted_input_summary, cross_domain_links +3"]:::up
    UP4["job_language_build<br/>5 artifacts (3 req / 2 opt)<br/>topology_refinement_inputs, build_actions +3"]:::up
    UP5["job_ci_configuration_analysis<br/>3 artifacts (3 req / 0 opt)<br/>ci_observations, ci_findings +1"]:::up
    UP6["job_dependency_intelligence<br/>3 artifacts (3 req / 0 opt)<br/>native_advisory_observations, dependency_context +1"]:::up
    UP7["job_cbmc_analysis<br/>5 artifacts (2 req / 3 opt)<br/>cbmc_plan, cbmc_results +3"]:::up
    UP8["job_artifact_indexing<br/>4 artifacts (2 req / 2 opt)<br/>artifact_catalog, archive_members +2"]:::up
    UP9["job_codeql_analysis<br/>4 artifacts (2 req / 2 opt)<br/>codeql_predecessor_import, codeql_graph_export +2"]:::up
    UP10["job_binary_evidence_indexing<br/>3 artifacts (2 req / 1 opt)<br/>binary_functions, binary_pseudo_c +1"]:::up
    UP11["job_change_context_analysis<br/>3 artifacts (2 req / 1 opt)<br/>change_context, change_context_documents +1"]:::up
    UP_MORE["+21 more upstream jobs<br/>(49 additional artifacts)"]:::up
  end

  subgraph JOB["job_dossier_publication (3 steps · 3 tasks)"]
    ENGINE["job_dossier_publication<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>1 dataset(s) · gaps.jsonl · status.json"]:::seal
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
    T0["verify_inputs<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_dossiers["Step: dossiers"]
    T1["create<br/>[DET] W1 · 1w · application"]:::DET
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
  DS0["dossier_publications<br/>appsec-review/dossier-publication/1<br/>(protected)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. In `load.verify_inputs`, resolve `job_inference_security_review` outputs via `Job.consumes`
   (`ctx.inputs(...)` / `ctx.read_json_inputs(...)`) from
   `jobs/job_inference_security_review/*/current/out/` and verify the review, package partition,
   and projection, requiring exact claim, finding-package and content-hash identities.
2. Explicitly opt into the decision-audit reader over the consumed decision-audit artifact. Verify
   its complete bundle and original scanner/control source permissions, retaining actual read pins
   in the snapshot. A review from before the audit existed is read as `legacy_unrecorded`; undeclared
   reads and present schema/authority mismatches still fail.
3. Load optional consumed `job_poc_generation`, `job_remediation_planning` and
   `job_remediation_validation` summaries from `jobs/<upstream>/*/current/out/`. Verify their
   review binding, item/gap counts, nested references and nonexecution assurance; validation must
   name the planning summary. Refuse a remediation attachment unless its
   finding is a confirmed or supported one in the [filtered issue stream](../../architecture/filtered-issue-stream.md). Read
   the bounded, hash-bound exact-edit `patch` reference when present and validate its existing
   schema. Do not look for nonexistent `proposed_patch` or `unified_diff` plan fields.
   Load the consumed [`job_lean_finding_verification`](../../operations/job_lean_finding_verification.md) results the
   same way. A result is used only when its claim and finding package (id and hash) are the dossier's
   own. It adds one Lean section with the verdict, proof strength, source correspondence, axioms and any
   counterexample. It never changes the finding's state or score.
4. Bind the review's source manifest and attack-chain manifest. Write the attempt-owned input
   snapshot inside `jobs/job_dossier_publication/default/attempt_<NNNN>/`; malformed or changed
   accepted evidence fails the unit.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.verify_inputs` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L270`](../../../src/appsec_review/jobs/job_dossier_publication/job.py#L270) |

### Step 2: `dossiers` (1 task)

1. In `dossiers.create`, reverify the snapshot and audit reference/unavailability against the
   accepted reader. Form a sorted set of `(confirmed_finding, finding_package_id)` and
   `(poc, finding_package_id)` candidates. Split at the dossier bound and retain the remainder as
   explicit omissions.
2. Resolve cited direct or analyst-assessed relations first, followed by additional original
   relations from the verified decision basis, through bounded `read_excerpt`. Keep opposing,
   qualifying and noncounted relations distinct from supporting evidence. Record unavailable,
   truncated and capped excerpts. Read bounded PoC text without executing it; attach matching
   remediation and chain qualifications.
3. Build the bounded dossier projection, including evidence and text truncation records. Include
   the verified decision basis, original-policy attribution and verification limits without raw
   conversations or a new finding state. Excerpts/citations are unordered context, not an inferred
   source-to-sink path. Guard narratives and scanner corroboration remain unrecorded without
   accepted structured facts; the verifier headline uses only the explicit finding independence
   result. Preserve the audit's actual verification values separately. Render deterministic JSON
   plus Markdown, HTML and escaped LaTeX into a new item directory under
   `out/dossier_publications/`. All three text formats use the common document so decision basis,
   dissent, qualifications, risk dimensions, detailed remediation checks and provenance remain
   available. Exact-edit patches show redacted old/new text, original byte ranges, baseline/absence
   identities and the patch reference with explicit bounds, never a fabricated unified diff. The
   accepted overall validation outcome controls the headline; applicability alone cannot promote
   rejection, inconclusive or manual status. Unvalidated generated proposals are `proposal_only`;
   absent remediation is `not_available` with no invented corrective invariant.
4. If PDF is commissioned, run the pinned LaTeX renderer and retain its execution receipt. Publish
   a PDF only for successful real output; otherwise retain `render_failed` or `latex_only` with a
   reason. A pin/integrity failure is not downgraded into rendering success. The private rendering
   receipt `/2` requires both Markdown/HTML references, pinned before the external boundary and
   rechecked before sealing. The public file map remains `json`, `latex`, `pdf`, `receipt`.
5. Write the dossier summary under `out/dossier_publications/` with admitted,
   rendered/failed/LaTeX-only and omitted counts.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `dossiers.create` | **DET** | `1` / `application` | `load.verify_inputs` | In-process / undeclared (`T-147`) · [`job.py#L606`](../../../src/appsec_review/jobs/job_dossier_publication/job.py#L606) |

### Step 3: `acceptance` (1 task)

1. In `acceptance.publish_handoff`, reverify upstream pointers, all bound inputs and dossier
   JSON/LaTeX/PDF/receipt references and the `/2` receipt's exact Markdown/HTML bytes. Check these
   bytes against the real deterministic renderers, not replacement hashes.
2. Require items plus omissions to partition the exact expected kind/finding pairs, without
   duplicates. Require PDF presence to agree with `rendered` and receipt/model identities to agree.
3. Stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB`
   `status.json` (`appsec-review/instance-status/1`), seal
   `jobs/job_dossier_publication/default/attempt_<NNNN>/` read-only (`chmod a-w`), and atomically
   flip `current -> attempt_<NNNN>`; a partition or reference mismatch rejects publication.

The gate includes the private format references in its existing accepted binding list.
Report listings verify this membership and expose references only. Legacy receipt `/1`
keeps its existing read path and explicitly lacks Markdown/HTML certification; no sidecar
is discovered from a guessed path. See [private format custody](../../operations/dossier-publication.md#private-format-custody).

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `acceptance.publish_handoff` | **SEAL** | `1` / `lifecycle` | `load.verify_inputs`, `dossiers.create` | In-process / undeclared (`T-147`) · [`job.py#L613`](../../../src/appsec_review/jobs/job_dossier_publication/job.py#L613) |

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
| `job_inference_security_review` | `review_audit_metadata` | `appsec-review/review-audit-publication/1` | `optional` | `gap` |
| `job_inference_security_review` | `review_decision_audit` | `appsec-review/review-audit-manifest/1` | `optional` | `gap` |
| `job_inference_security_review` | `review_decisions` | `appsec-review/review-decision/1` | `required` | `reject` |
| `job_inference_security_review` | `review_verification_coverage` | `appsec-review/verification-coverage/1` | `optional` | `gap` |
| `job_inference_security_review` | `review_decision_bases` | `appsec-review/decision-basis/1` | `optional` | `gap` |
| `job_inference_security_review` | `review_audit_continuations` | `application/x-ndjson` | `optional` | `gap` |
| `job_poc_generation` | `poc_generation_summary` | `appsec-review/poc-generation-handoff/2` | `required` | `reject` |
| `job_poc_generation` | `poc_writer_cells` | `appsec-review/poc-writer-receipt/1` | `optional` | `gap` |
| `job_poc_generation` | `poc_reproducers` | `appsec-review/poc-provenance/2` | `optional` | `gap` |
| `job_remediation_planning` | `remediation_planning_summary` | `appsec-review/remediation-planning/1` | `required` | `reject` |
| `job_remediation_planning` | `remediation_proposals` | `appsec-review/remediation-plan/1` | `optional` | `gap` |
| `job_remediation_validation` | `remediation_validation_summary` | `appsec-review/remediation-validations/1` | `required` | `reject` |
| `job_remediation_validation` | `remediation_validation_receipts` | `appsec-review/remediation-validation/1` | `optional` | `gap` |
| `job_lean_finding_verification` | `lean_finding_verification_summary` | `appsec-review/lean-finding-verification-summary/1` | `optional` | `gap` |
| `job_lean_finding_verification` | `lean_finding_results` | `appsec-review/lean-finding-result/1` | `optional` | `gap` |
| `job_lean_finding_verification` | `lean_finding_witnesses` | `appsec-review/lean-counterexample-witness/1` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `dossier_publications` | `acceptance` | `appsec-review/dossier-publication/1` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `enabled` | `true` |
| `image_tag` | `appsec-review/tool-report-latex:1.0.0` |
| `max_artifact_bytes` | `134217728` |
| `max_code_chars` | `4000` |
| `max_code_lines` | `40` |
| `max_dossiers` | `200000` |
| `max_evidence_rows` | `24` |
| `max_packages` | `100000` |
| `max_source_excerpts` | `4` |
| `max_text_chars` | `1800` |
| `render_pdf` | `true` |
| `render_timeout_seconds` | `long_tool` |

### Epistemic Gaps & Fail Gates

These source-emitted legacy strings stream to `gaps.jsonl` as `appsec-review/producer-gap/1` via
[interchange](../../architecture/job-interchange.md) rather than a repeated count of summary strings.

| Reason family | Scope and interpretation |
| --- | --- |
| `source_excerpt_unavailable`, `source_excerpt_truncated`, `source_excerpt_cap` | Cited identity or dossier source budget; missing context remains missing. |
| `poc_assurance_limited`, `poc_source_cap`, `poc_source_unavailable` | Candidate status or generated source; compilation and readable text do not prove execution. |
| Inherited finding/PoC gaps | Exact finding or candidate; preserve their original limitations. |
| `dossier_cap` | Kind/finding pairs in `omitted`, never silently dropped. |
| `dossier_pdf_disabled_by_policy` | `latex_only`, no PDF was commissioned. |
| `dossier_render_failed`, `dossier_renderer_unavailable` | Render execution or renderer availability; JSON/LaTeX may survive but no successful PDF is asserted. |

Projection truncation/redaction records are additional limits to inspect, not invented gap codes.
Audit absence is an explicit decision-basis availability reason, not proof that no opposing
evidence exists. An available audit is fully verified before bounded presentation; malformed,
unbound or over-budget reads fail rather than rendering a partly verified success.
All candidate/producer integrity failures stop publication. A nonretryable canonical record is
not permission to accept the cost without the walk's expected-gap decision.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare consumed `job_inference_security_review` and optional producer `current`
   attempt bindings and hashes with the loaded snapshot; verify validation-to-planning binding,
   source-manifest identity, exact finding triples and audit/source pins.
2. **B. Independent comparison:** Count confirmed packages in the accepted review and candidate
   outcomes in the accepted PoC summary independently of the dossier summary. Their kind/finding
   union must equal items plus omissions. Compare per-kind/per-status totals; verify PDFs only
   exist for `rendered`, and compare rendered excerpts with cited accepted bytes. Check that
   audit decisions bind the same finding bytes and that counterevidence/noncounted citations
   did not become new supporting evidence.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes and reconcile
   each with item gap lists, omissions, rendering receipts and truncation records. Record the cost
   of absent PDF/source context; unexpected causes stop the walk.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace,
   recording the kind/finding partition, input and rendering identities and status counts.
   Later comparisons must not equate changed rendering with changed claim state.

### Resume & Invalidation

There is no dossier-specific semantic cache or sub-job unit salvage. `ResumePlanner` reuses
`jobs/job_dossier_publication/default/current` when its `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256` (up to
compatible `[operational.*]` tuning), `input_identity`, and upstream `current` attempt bindings
match ([jobs and runtime](../../architecture/jobs-and-runtime.md)). Topological `--restart-from-job`
unlinks `current` on `job_dossier_publication` and transitive descendants while keeping valid
upstream `*/current` symlinks and historical `attempt_<NNNN>` directories intact; any rerun
executes all dossiers inside a fresh `jobs/job_dossier_publication/default/attempt_<NNNN>/`
directory, seals `out/` read-only (`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`.
The handler is deterministic and dispatches no model. See [job-local operational tuning](../../operations/job-tuning.md)
and [dossier-publication](../../operations/dossier-publication.md#tuning-and-whole-job-recovery-job_dossier_publication).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_dossier_publication/test_dossier_review_chain.py` |
| `live` | `tests/integration/test_dossier_live.py` |
| `unit` | `tests/test_dossier_publication.py`<br>`tests/test_dossiers.py`<br>`tests/unit/job_dossier_publication/test_coverage_edges.py`<br>`tests/unit/review_decision_audit_consumers/test_dossier.py` |
