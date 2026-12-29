---
title: "job_poc_generation — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_poc_generation"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_poc_generation — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 6 — Validate & Report | **Dispatch:** `review_graph` | **Target Access:** `accepted_evidence` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_poc_generation.md`](../../operations/job_poc_generation.md) | **PDF Edition:** [`job_poc_generation.pdf`](../pdf/job_poc_generation.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_poc_generation` (`poc_generation`) |
| **Stage / Subsystem** | Stage 6 (Validate & Report) / `review inference and guidance` |
| **Execution Mode** | Container + LLM + Deterministic |
| **Steps / Tasks** | 7 steps / 7 tasks (max workers: `1`) |
| **Accepted Inputs** | 99 artifacts (63 required, 36 optional) from 30 upstream producer(s) |
| **Published Datasets** | 3 datasets (0 indexed, 3 artifact-only) |
| **Downstream Consumers** | 3 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | Providers: `claude-cli` · Models: `claude-haiku-5-5` · Specialized workers: 1 |
| **Dagster Predecessors** | `job_lean_finding_verification` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Generate bounded PoC and negative-control functions for the admitted review candidates that are in the
[filtered issue stream](../../architecture/filtered-issue-stream.md), then validate policy and, when
enabled, compile them against an accepted native build workspace.
Nothing is linked into an executable or run. `compile_verified` means compile checks passed,
not exploit reproduction; compile failure neither refutes the finding nor changes its state.

The default accepted verdicts are `red_correct`, `not_convened`, `partly` and `unresolved`
(`accepted_judge_verdicts` in `appsec-review.toml`). `not_convened` means no judge
was selected, not a failed, unlaunched or incomplete selected judge. Existing candidate-state,
technical-severity and resolving-basis checks still apply, and `PocBrief` includes
`compiled_functions` from `peelf_dissection/1` when available. `build.compile_check` defaults to
`true` on compiled C/C++ units (running offline syntax, plain-object, sanitizer-object, and symbol
checks without linking or executing); when set to `false` or on non-native languages, validated
source retains `artifact_generated` / `static_checked` with its explicit check disposition.

The actual `validate.policy` path first runs the bounded static harness preflight and retains its
`appsec-review/poc-compile-check/2` record in validation output and packaged `compile.json`.
Its success is only `static_checked`: delimiter and regex checks are not parsing or compilation.
The helper uses Python's AST parser only for Python; other languages retain `syntax_valid: null`.
The job still admits native C/C++ build workspaces, runs the existing clang AST policy checks and,
only when configured, the compile-only adapter. Preflight success cannot replace either check,
promote `artifact_generated` to `compile_verified`, or authorize target execution.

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
    UP_MORE["+18 more upstream jobs<br/>(41 additional artifacts)"]:::up
  end

  subgraph JOB["job_poc_generation (7 steps · 7 tasks)"]
    ENGINE["job_poc_generation<br/>Mode: Container + LLM + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    LLM_BOX["Bounded Model / Guidance<br/>claude-haiku-5-5<br/>1 specialized worker(s)"]:::llm
    ENGINE <--> LLM_BOX
    SEAL["Atomic Seal<br/>3 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_dossier_publication<br/>3 artifact(s)"]:::down
    DN1["job_final_publication_gate<br/>3 artifact(s)"]:::down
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
  subgraph S_plan["Step: plan"]
    T1["briefs<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_write["Step: write"]
    T2["poc_writer<br/>[LLM] W2 · 1w · application"]:::LLM
  end
  subgraph S_validate["Step: validate"]
    T3["policy<br/>[DET] W3 · 1w · application"]:::DET
  end
  subgraph S_compile["Step: compile"]
    T4["build_check<br/>[CONTAINER] W4 · 1w · cpp_build"]:::CONTAINER
  end
  subgraph S_package["Step: package"]
    T5["files<br/>[DET] W5 · 1w · application"]:::DET
  end
  subgraph S_publish["Step: publish"]
    T6["publish_handoff<br/>[SEAL] W6 · 1w · application"]:::SEAL
  end
  T1 --> T4
  T3 --> T4
  T0 --> T5
  T1 --> T5
  T2 --> T5
  T3 --> T5
  T4 --> T5
  T0 --> T1
  T0 --> T6
  T5 --> T6
  T0 --> T3
  T1 --> T3
  T2 --> T3
  T1 --> T2
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: package"]:::step
  PS1["Step: publish"]:::step
  PS2["Step: write"]:::step
  DS0["poc_generation_summary<br/>appsec-review/poc-generation-handoff/2<br/>(artifact_only)"]:::art
  PS1 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["poc_reproducers<br/>appsec-review/poc-provenance/2<br/>(protected)"]:::art
  PS0 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["poc_writer_cells<br/>appsec-review/poc-writer-receipt/1<br/>(protected)"]:::art
  PS2 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. In `load.verify_inputs`, resolve declared `Job.consumes` `Artifact`s (`SCORES_AND_FINDINGS`,
   `INFERENCE_REVIEW_PACKAGES`, `REVIEW_ACCEPTED_SCOPE`, and related `job_inference_security_review`
   outputs, the results and witnesses of `job_lean_finding_verification`, plus
   optional `BUILD_WORKSPACES` `kind="dir"` clumps from `job_language_build` and retrieval shards)
   via `ctx.inputs(...)`, `ctx.read_json_inputs(...)`, `ctx.sqlite_inputs(...)`, and
   `ctx.dir_inputs(...)` from `jobs/<upstream>/*/current/out/<artifact>/`. Missing required
   candidate fields are rejected rather than treated as an empty candidate list.
2. Order confirmed candidates before supported candidates, then by claim ID. Plan all of
   them, or the first `max_candidates` when that is a number, and retain every omitted claim. Record resolved `job_language_build`
   `BUILD_WORKSPACES` / receipt identity when available.
3. Write the immutable `inputs.json` snapshot into the attempt step directory and retain
   candidate-bound and build-availability reasons.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.verify_inputs` | **LLM** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L299`](../../../src/appsec_review/jobs/job_poc_generation/job.py#L299) |

### Step 2: `plan` (1 task)

1. In `plan.briefs`, check configured judge verdict and usable entry/path/trigger basis.
2. Require the accepted review package, resolving sink function and accepted build source.
   Unsupported build mapping is `not_applicable`; missing proof/package/sink is
   `insufficient_evidence`.
3. Build a bounded source/declaration/compile-context brief under `out/poc_writer_cells/briefs/`.
   If no basis entry/path identity resolves in the package view, do not commission a writer.
4. When Lean corroborated the finding with a counterexample, add its bindings and the expected
   violation as `lean_counterexample`. They are shortened or left out when the brief would exceed
   `max_brief_bytes`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `plan.briefs` | **DET** | `1` / `application` | `load.verify_inputs` | In-process / undeclared (`T-147`) · [`job.py#L374`](../../../src/appsec_review/jobs/job_poc_generation/job.py#L374) |

### Step 3: `write` (1 task)

1. In `write.poc_writer`, commission only nonterminal plans. The
   [shared dispatcher](../../operations/job-tuning.md#how-many-calls-and-workers-run-at-once) decides how many writers
   run; `settings.workers` sizes the validations and compile checks.
2. Load the job's pinned writer guidance and use in-process retrieval from the accepted workspace/
   header/declaration view. The writer returns two functions or an allowed decline, not tools.
3. Validate response shape and retain receipt (`out/poc_writer_cells/receipts/`), guidance
   identity, answer/decline and failure reason. No pending plans means no model invocation.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `write.poc_writer` | **LLM** | `1` / `application` | `plan.briefs` | In-process / undeclared (`T-147`) · [`job.py#L410`](../../../src/appsec_review/jobs/job_poc_generation/job.py#L410) |

### Step 4: `validate` (1 task)

1. In `validate.policy`, preserve prior terminal outcomes and writer declines.
2. Assemble generated source and run answer/file validators. Violations yield `policy_denied`.
3. Prepare bounded scratch input and obtain a reduced Clang AST in the accepted pinned build
   image. Unavailable validators yield `artifact_generated`; parse failure yields `compile_failed`.
4. Check function/call/trigger policy against the accepted brief. Retain violations, AST and
   unchecked-trigger qualifications; only policy-passing candidates proceed to compilation.
   Accepted-byte integrity errors propagate, and scratch is removed.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `validate.policy` | **DET** | `1` / `application` | `load.verify_inputs`, `plan.briefs`, `write.poc_writer` | In-process / undeclared (`T-147`) · [`job.py#L472`](../../../src/appsec_review/jobs/job_poc_generation/job.py#L472) |

### Step 5: `compile` (1 task)

1. In `compile.build_check`, retain earlier terminal outcomes; prepare fresh scratch for admitted
   source only.
   If compile checking is disabled, publish that limitation without invoking compile replay.
2. Run syntax, plain-object and sanitizer-object checks using the safe accepted compile context
   from the zero-copy `BUILD_WORKSPACES` clump, and check undefined symbols. Never link the
   functions or run generated code.
3. Retain actual command/result diagnostics and object/symbol identities. Tool/workspace
   unavailability limits assurance to generated artifacts; clean scratch afterward.
4. Compiler options that load or run something the build supplied are not repeated. They are listed
   under `dropped_compiler_options`; if one could carry macros or include paths, that is also a gap.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W4 | `compile.build_check` | **CONTAINER** | `1` / `cpp_build` | `plan.briefs`, `validate.policy` | In-process / undeclared (`T-147`) · [`job.py#L503`](../../../src/appsec_review/jobs/job_poc_generation/job.py#L503) |

### Step 6: `package` (1 task)

1. In `package.files`, emit exactly one candidate row for each planned claim, preserving state,
   judge verdict, finding hash and PoC-basis hash.
2. Where a source-bearing status permits, write immutable source, policy, compile and provenance
   files under `jobs/job_poc_generation/default/attempt_<NNNN>/out/poc_reproducers/candidates/`.
   Bind brief/package/source/settings/guidance/model/build/image identities.
3. Keep unavailable or declined outcomes without pretending they have source or successful checks.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W5 | `package.files` | **DET** | `1` / `application` | `load.verify_inputs`, `plan.briefs`, `write.poc_writer`, `validate.policy`, `compile.build_check` | In-process / undeclared (`T-147`) · [`job.py#L535`](../../../src/appsec_review/jobs/job_poc_generation/job.py#L535) |

### Step 7: `publish` (1 task)

1. In `publish.publish_handoff`, rehash all loaded bindings and verify that resolved upstream
   `jobs/job_inference_security_review/*/current/out/` `Artifact` bytes remain unchanged.
2. Assemble ordered candidate rows, every omitted claim and exact by-status counts; validate the
   summary schema and explicit nonexecution assurance.
3. Write `out/poc_generation_summary/poc-generation.json`, stream `appsec-review/producer-gap/1`
   records to `gaps.jsonl`, seal `attempt_<NNNN>` read-only (`chmod a-w`), write `<16 KB`
   `status.json` (`appsec-review/instance-status/1`), and atomically flip
   `jobs/job_poc_generation/default/current -> attempt_<NNNN>` without promoting supported
   candidates into confirmed findings.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W6 | `publish.publish_handoff` | **SEAL** | `1` / `application` | `load.verify_inputs`, `package.files` | In-process / undeclared (`T-147`) · [`job.py#L554`](../../../src/appsec_review/jobs/job_poc_generation/job.py#L554) |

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
| `job_lean_finding_verification` | `lean_finding_verification_summary` | `appsec-review/lean-finding-verification-summary/1` | `optional` | `gap` |
| `job_lean_finding_verification` | `lean_finding_witnesses` | `appsec-review/lean-counterexample-witness/1` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `poc_generation_summary` | `publish` | `appsec-review/poc-generation-handoff/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `poc_reproducers` | `package` | `appsec-review/poc-provenance/2` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `poc_writer_cells` | `write` | `appsec-review/poc-writer-receipt/1` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `accepted_judge_verdicts` | `[4 items]` |
| `bounds` | `{16 keys}` |
| `brief` | `{6 keys}` |
| `build` | `{12 keys}` |
| `enabled` | `true` |
| `max_candidates` | `all` |
| `models` | `{1 keys}` |
| `policy` | `{6 keys}` |
| `retry.max_attempts` | `2` |
| `retry.retry_on_invalid_output` | `true` |
| `retry.retry_on_provider_error` | `true` |
| `retry.retry_on_timeout` | `true` |
| `roles` | `{1 keys}` |
| `workers` | `10` |

### Model Usage & Guidance

Only [poc_writer](../../generated/guidance.md#roles-poc_writer) is selected here, with no persona
or stack. It proposes functions within the supplied evidence/build brief and can decline;
deterministic policy/compiler code owns acceptance. `poc_designer` and `poc_verifier` are not
dispatched by this job. See [worker contracts](../../architecture/worker-prompt-contracts.md#dispatch-inventory)
and [guidance selection](../../architecture/guidance-procedures.md#selection-and-provenance).

### Epistemic Gaps & Fail Gates

Summary gap reasons stream to `jobs/job_poc_generation/default/attempt_<NNNN>/gaps.jsonl` as
`appsec-review/producer-gap/1` records alongside `status.json`
(`appsec-review/instance-status/1`). Candidate statuses below are payload values, not additions to
the closed producer terminal-status enum; see
[job interchange](../../architecture/job-interchange.md).

| Emitted reason/status | Scope and walk cost |
| --- | --- |
| `candidate_bound_reached` | Exact omitted claim IDs were not attempted. |
| `accepted_build_unavailable` | Planning cannot obtain usable accepted build context from `BUILD_WORKSPACES`; corrupted required upstream `Artifact`s still fail closed. |
| `insufficient_evidence` | Unusable basis, missing package/sink, unresolved identities or unusable writer answer. |
| `not_applicable` | Configured verdict/build/language boundary or writer decline; retained candidate outcome, not automatically a summary gap. |
| `unsafe_to_attempt`, `policy_denied` | Allowed decline or deterministic policy refusal. |
| `artifact_generated` | Source exists but validators/build checks were unavailable or compile checking was disabled; inspect retained reason and row gaps. |
| `compile_failed` | Generated functions failed parse/compile/symbol checks; not a refutation of the original claim. |
| Brief/retrieval and unchecked-trigger limitations | Inspect retained brief/validation/compile records even when compilation succeeds. |

`GAP_NO_CANDIDATES` exists as a constant but this handler does not emit it: an explicitly empty
candidate list publishes zero candidates without inventing that gap. Hash/integrity failures
block flipping `current`. No candidate status means runtime verification.
Separately authorized dynamic-evidence production remains [T-026](../../TODO.md), not a permission
to run these generated functions; this job's compile-only policy is unchanged.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare resolved `jobs/job_inference_security_review/*/current/out/` and
   `jobs/job_language_build/*/current/out/` `Artifact` digests, candidate membership, judge/basis
   records, finding/package hashes and accepted compile/image identities. Confirm no live target
   checkout was used as a substitute for sealed run-owned `Artifact` files.
2. **B. Independent comparison:** Independently enumerate review PoC candidates and reconcile
   planned outcomes plus omitted IDs. Compare every source-bearing candidate's source/policy/
   AST/compile/symbol receipts and by-status counts. Verify compile-only commands and explicit
   nonexecution flags; supported finding state must remain supported.
3. **C. Gaps:** Group `gaps.jsonl` (`appsec-review/producer-gap/1`) records and map them to
   candidate/omission reasons and retained brief/compile qualifications. Distinguish unsupported,
   policy-denied, unavailable and failed compilation. Stop on unexpected causes; do not call failed
   compilation evidence of safety.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace with
   candidate partition, basis/source/receipt hashes and status counts under
   `jobs/job_poc_generation/default/current/out/`. Record runtime reproduction as not performed,
   including for compile-verified candidates.

### Resume & Invalidation

There is no standalone PoC result cache or sub-job unit salvage; identical requests can
[reuse paid answers](../../operations/recovery-repair.md#reusing-paid-answers-after-a-restart). Each execution runs all planned
candidates inside a fresh `jobs/job_poc_generation/default/attempt_<NNNN>/` directory with clean
scratch stages, binding basis, package, brief, source, settings, guidance and image identities
before sealing `attempt_<NNNN>` read-only (`chmod a-w`) and atomically flipping
`current -> attempt_<NNNN>`.

Running `--restart-from-job` on `job_poc_generation` or an upstream dependency invokes
`prepare_topological_restart`, unlinking `current` on `job_poc_generation` and transitive
descendants while preserving historical `attempt_<NNNN>` directories for forensics and keeping
upstream `*/current` outputs intact. See [jobs and runtime](../../architecture/jobs-and-runtime.md),
[recovery and repair](../../operations/recovery-repair.md), [job-local operational tuning](../../operations/job-tuning.md) and
[poc-generation](../../operations/poc-generation.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_poc_generation/test_poc_generation_job.py`<br>`tests/integration/test_authentic_poc_contract.py` |
| `live` | `tests/integration/test_poc_live_compile.py` |
| `unit` | `tests/test_poc_generation_contracts.py`<br>`tests/test_poc_generation_units.py`<br>`tests/test_poc_policy.py`<br>`tests/test_poc_writer.py`<br>`tests/unit/job_poc_generation/test_brief_inputs_and_helpers.py`<br>`tests/unit/job_poc_generation/test_buildctx_locate.py`<br>`tests/unit/job_poc_generation/test_context_bounds_regressions.py`<br>`tests/unit/job_poc_generation/test_job_units.py`<br>`tests/unit/job_poc_generation/test_policy_regressions.py` |
