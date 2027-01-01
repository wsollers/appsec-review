---
title: "job_independent_review_club — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_independent_review_club"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_independent_review_club — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 5 — AI Review | **Dispatch:** `review_graph` | **Target Access:** `accepted_evidence` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_independent_review_club.md`](../../operations/job_independent_review_club.md) | **PDF Edition:** [`job_independent_review_club.pdf`](../pdf/job_independent_review_club.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_independent_review_club` (`independent_review_club`) |
| **Stage / Subsystem** | Stage 5 (AI Review) / `review inference and guidance` |
| **Execution Mode** | LLM + Deterministic |
| **Steps / Tasks** | 3 steps / 4 tasks (max workers: `1`) |
| **Accepted Inputs** | 81 artifacts (58 required, 23 optional) from 23 upstream producer(s) |
| **Published Datasets** | 8 datasets (0 indexed, 8 artifact-only) |
| **Downstream Consumers** | 2 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | Providers: `claude-cli` · Models: `claude-haiku-5-5` · Specialized workers: 0 |
| **Dagster Predecessors** | `job_document_issue_analysis` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Run a strictly SAST-blind, multi-team dissection review over first-party components and publish
sealed independent observations, peer reconciliations, advisory Embedded Blue challenges, depth-1
follow-up ledgers, and neutral predicate propositions (`verifier_handoffs`) for downstream blind
confirmation in `job_inference_security_review` ([T-5275](../../TODO.md)).

`settings.sast_blind = true` is a hard architectural invariant (any other value is refused): the job
refuses inputs from `SAST_PRODUCER_JOBS` (`job_evidence_collection`, `job_codeql_analysis`,
`job_clang_static_analysis`, `job_cbmc_analysis`, `job_artifact_security_analysis`), rejects
`observations` shards, strips SAST-derived priority scores, tags, and precomputed query sets, and
rejects evaluator-root corpora (`appsec-multi-vuln-guide`, `appsec-review-smoke-guide`). Its
exported `open_club_retrieval_core` helper applies `is_club_retrieval_shard_admissible` so both
in-club reviewers and downstream depth-1 club follow-ups in `independent_club_bridge.py` query an
identical SAST-blind `RetrievalCore` without cross-index relation errors on excluded entities.

Club propositions are candidate claims, never adjudicated findings: Embedded Blue challenges are
advisory (`BlueChallengeDisposition`, no veto), lead/blue disagreements survive into
`verifier_handoffs`, and independent confirmation happens only in `job_inference_security_review`
via a fresh blinded `independent_verifier` session receiving `proposition.verifier_view()` alone.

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
    UP1["job_review_data_indexing<br/>6 artifacts (5 req / 1 opt)<br/>index_manifest, validation_snapshot +4"]:::up
    UP2["job_threat_model_generation<br/>5 artifacts (5 req / 0 opt)<br/>generated_dfd, generated_threat_model +3"]:::up
    UP3["job_document_issue_analysis<br/>4 artifacts (3 req / 1 opt)<br/>document_navigation, validation_snapshot +2"]:::up
    UP4["job_debug_symbol_indexing<br/>3 artifacts (3 req / 0 opt)<br/>normalized_symbols, symbol_coverage +1"]:::up
    UP5["job_cpp_compiled_analysis<br/>7 artifacts (2 req / 5 opt)<br/>cpp_build_graph, clang_ast +5"]:::up
    UP6["job_tree_sitter_ast<br/>5 artifacts (2 req / 3 opt)<br/>tree_sitter_ast, tree_sitter_coverage +3"]:::up
    UP7["job_artifact_indexing<br/>4 artifacts (2 req / 2 opt)<br/>artifact_catalog, archive_members +2"]:::up
    UP8["job_code_graph_index<br/>4 artifacts (2 req / 2 opt)<br/>code_graph_facts, code_graph_summary +2"]:::up
    UP9["job_cpg_analysis<br/>4 artifacts (2 req / 2 opt)<br/>cpg_graph_coverage, cpg_scope_coverage +2"]:::up
    UP10["job_language_build<br/>4 artifacts (2 req / 2 opt)<br/>build_actions, jvm_build_actions +2"]:::up
    UP11["job_binary_evidence_indexing<br/>3 artifacts (2 req / 1 opt)<br/>binary_functions, binary_pseudo_c +1"]:::up
    UP_MORE["+11 more upstream jobs<br/>(25 additional artifacts)"]:::up
  end

  subgraph JOB["job_independent_review_club (3 steps · 4 tasks)"]
    ENGINE["job_independent_review_club<br/>Mode: LLM + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    LLM_BOX["Bounded Model / Guidance<br/>claude-haiku-5-5<br/>0 specialized worker(s)"]:::llm
    ENGINE <--> LLM_BOX
    SEAL["Atomic Seal<br/>8 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_final_publication_gate<br/>4 artifact(s)"]:::down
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

  subgraph S_board["Step: board"]
    T0["assemble_board<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_club["Step: club"]
    T1["run_teams<br/>[LLM] W1 · 1w · inference_teams"]:::LLM
  end
  subgraph S_publication["Step: publication"]
    T2["publish_ledger_and_timeline<br/>[DET] W2 · 1w · lifecycle"]:::DET
    T3["publish_handoff<br/>[SEAL] W3 · 1w · lifecycle"]:::SEAL
  end
  T0 --> T1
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

  PS0["Step: club"]:::step
  PS1["Step: publication"]:::step
  DS0["autonomous_followup_ledger<br/>appsec-review/independent-club-followup-ledger/1<br/>(artifact_only)"]:::art
  PS1 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["club_accounting_and_metrics<br/>appsec-review/independent-club-accounting/1<br/>(artifact_only)"]:::art
  PS1 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["club_board_and_coverage<br/>appsec-review/independent-club-board/1<br/>(artifact_only)"]:::art
  PS1 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
  DS3["club_coordination_store<br/>application/vnd.sqlite3<br/>(protected)"]:::art
  PS0 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
  DS4["club_operator_timeline<br/>appsec-review/independent-club-timeline/1<br/>(protected)"]:::art
  PS1 --> DS4
  DS4 --> MCP0
  DS4 --> MCP1
  DS5["embedded_blue_challenges<br/>appsec-review/independent-club-challenge/1<br/>(protected)"]:::art
  PS1 --> DS5
  DS5 --> MCP0
  DS5 --> MCP1
  DS6["sealed_observations<br/>appsec-review/independent-club-observation/1<br/>(protected)"]:::art
  PS1 --> DS6
  DS6 --> MCP0
  DS6 --> MCP1
  DS7["verifier_handoffs<br/>appsec-review/independent-club-verifier-handoff/1<br/>(protected)"]:::art
  PS1 --> DS7
  DS7 --> MCP0
  DS7 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `board` (1 task)

1. Enforce `sast_blind = true` and reject evaluator-root corpora (`_check_evaluator_isolation`)
   before reading any upstream payload. Resolve non-SAST `Artifact`s
   declared in `Job.consumes` (`ctx.inputs(...)`, `ctx.read_json_inputs(...)`,
   `ctx.sqlite_inputs(...)`) from `jobs/<upstream>/*/current/out/<artifact>/`, refusing any
   `SAST_PRODUCER_JOBS` (`job_evidence_collection`, `job_codeql_analysis`,
   `job_clang_static_analysis`, `job_cbmc_analysis`, `job_artifact_security_analysis`),
   `observations` SQLite shards, SAST-derived priority scores, or scanner query projections.
2. Open the shared SAST-blind `RetrievalCore` via `open_club_retrieval_core`, which loads only the shards
   that `is_club_retrieval_shard_admissible` allows and runs its lookups in worker processes, over
   `job_review_data_indexing`, `job_target_catalog`
   (`source_files`, `declaration_symbols`, `components`, `target_documents`, `build_units`,
   `catalog_documents`), `job_target_analysis_plan` (`analysis_plan`), `job_code_graph_index`
   (`code_graph_facts`), and optional structural/context shards from `job_cpp_symbol_index`,
   `job_debug_symbol_indexing`, `job_binary_evidence_indexing`, `job_cpg_analysis`,
   `job_change_context_analysis`, `job_post_build_security_assessment`,
   `job_ci_configuration_analysis`, and `job_document_issue_analysis`.
3. Partition first-party components into deterministic `DissectionBoardScope` areas
   (`dissection_scope.py`) using structural topology, entrypoints, sinks, and change/environment
   signals without scanner findings. `coordination.max_areas_per_run` is `"all"` by default: every
   eligible area goes on the board, most exposed first ([T-5275](../../TODO.md)). A number caps the board
   and records what it leaves out. `coordination.quick_look_promoted_areas`, off by default, has a small model
   choose some of those areas for the teams as well
   ([quick look](../../operations/job_independent_review_club.md#quick-look-at-the-areas-over-the-limit)).
   - **Slices.** An area holds what one turn can show in full, so a large file is divided at function
     boundaries over several areas (`area:<component>:m01`, `:m02`, ..., `area_slices.py`). The board
     item records the lines of each part in `source_ranges`; a file without an entry there belongs to
     the area as a whole. Every line of a file is in one area. A function longer than a part is divided
     with a short overlap, and a part that does not begin at line 1 also shows the first lines of its
     file, marked as context (`file_header_context`).
   - **Names.** An area names every function, direct graph fact, guard and located build fact of its
     lines. Constants, types, fields, debug records and build actions without a file are named as
     examples, and a gap counts the others.
   - **Skipped files.** Pure data tables and long static text without code are not reviewed. The board
     lists each of them with its number of lines and the reason (`skipped_sources`), and a gap names it.
     A file with a function or a direct graph fact is never skipped. Code and build files that the source
     policy leaves out (vendored, test, generated and other sources that aren't first party) are listed
     with their `disposition`, and one gap per disposition states how many they are.
4. Write the board (`appsec-review/independent-club-board/1`) with scope IDs, file manifests, source
   SHA-256 digests, and coverage dispositions. The step keeps it as `dissection-board-scope.json`;
   publication writes it as `out/club_board_and_coverage/board.json`. A board without areas makes no
   model calls. The job never ends `NOT_APPLICABLE`: it ends `COMPLETED_WITH_GAPS` when there is a gap
   and `SUCCEEDED` otherwise.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `board.assemble_board` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L461`](../../../src/appsec_review/jobs/job_independent_review_club/job.py#L461) |

### Step 2: `club` (1 task)

1. Initialize the deterministic Python `ClubManager` (`manager.py`) and `ClubCoordinationStore`
   (`coordination.py`, backed by `coordination/club_board.sqlite3` in the attempt, in WAL mode) to
   schedule `teams` (`2`) independent teams with opaque ids (`tm_<hex>`) under a
   semaphore enforcing `max_concurrent_inflight_calls` (`4`; none with `"auto"`, where the shared
   dispatcher decides) and global call/token
   budgets. Publication copies the database to `out/club_coordination_store/club_board.sqlite`.
2. Have each [`club_team_lead`](../../generated/guidance.md#roles-club_team_lead) frame the assigned
   `DissectionBoardScope`, then execute [`club_outside_in_reviewer`](../../generated/guidance.md#roles-club_outside_in_reviewer)
   (external entrypoints, trust boundaries, parsers, and request/protocol handlers) and
   [`club_inside_out_reviewer`](../../generated/guidance.md#roles-club_inside_out_reviewer)
   (sensitive sinks, state transitions, authorization checks, and memory/resource lifetimes) in
   strict isolation over the SAST-blind retrieval tools of `DISSECTION_TOOLS` (`dissection_scope.py`:
   `find`, `search`, `expand`, `trace`, `read_excerpt`, `query_call_paths` and others). The answer is a
   `appsec-review/club-reviewer-observation/1` document. The manager seals it in the coordination
   store (`appsec-review/independent-club-observation/1`, `seal_sha256`) before peer exchange; a
   request to read the peer observations before both are sealed raises an `IntegrityError`.
3. Once both readings of an area are sealed, run
   [`club_team_lead`](../../generated/guidance.md#roles-club_team_lead) reconciliation,
   and execute bounded autonomous follow-ups and cross-team questions
   (`coordination.max_followup_depth = 1`, `max_autonomous_followups_per_team = 1`,
   `max_cross_team_questions_per_team = 2`, `appsec-review/independent-club-followup-ledger/1`
   under `out/autonomous_followup_ledger/`). A follow-up below the allowed depth is not run; the
   ledger records it as `denied_depth_limit`.
4. Run [`club_blue_challenger`](../../generated/guidance.md#roles-club_blue_challenger)
   (`team_composition.blue_per_team = 1`; answer schema `appsec-review/club-blue-challenge/1`,
   published as `appsec-review/independent-club-challenge/1` under `out/embedded_blue_challenges/`) to test
   candidate claims against concrete code guards, caller preconditions, and type invariants without
   veto authority (`BlueChallengeDisposition`), then assemble neutral predicate propositions
   (`NeutralVerifierProposition`, `appsec-review/independent-club-verifier-handoff/1`) under
   `out/verifier_handoffs/` preserving lead/blue disagreements and `proposition.verifier_view()`
   projections.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `club.run_teams` | **LLM** | `1` / `inference_teams` | `board.assemble_board` | In-process / undeclared (`T-147`) · [`job.py#L488`](../../../src/appsec_review/jobs/job_independent_review_club/job.py#L488) |

### Step 3: `publication` (2 tasks)

1. Verify referential integrity across `club_board_and_coverage`, `sealed_observations`,
   `embedded_blue_challenges`, `autonomous_followup_ledger`, `verifier_handoffs`, and
   `club_coordination_store` in `publication.publish_ledger_and_timeline`: every sealed observation
   must match its `seal_sha256`, every document must carry its expected schema, and no
   `asr:tool_observation:` identity may appear in any of them.
2. Write `timeline.json` (`appsec-review/independent-club-timeline/1`) under
   `out/club_operator_timeline/` and write `accounting.json`
   (`appsec-review/independent-club-accounting/1`) plus `independent-review-club-handoff.json`
   under `out/club_accounting_and_metrics/` in `publication.publish_handoff`.
3. Stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB`
   `status.json` (`appsec-review/instance-status/1`), seal
   `jobs/job_independent_review_club/default/attempt_<NNNN>/` read-only (`chmod a-w`), and
   atomically flip `jobs/job_independent_review_club/default/current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `publication.publish_ledger_and_timeline` | **DET** | `1` / `lifecycle` | `club.run_teams` | In-process / undeclared (`T-147`) · [`job.py#L554`](../../../src/appsec_review/jobs/job_independent_review_club/job.py#L554) |
| W3 | `publication.publish_handoff` | **SEAL** | `1` / `lifecycle` | `publication.publish_ledger_and_timeline` | In-process / undeclared (`T-147`) · [`job.py#L570`](../../../src/appsec_review/jobs/job_independent_review_club/job.py#L570) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_review_data_indexing` | `index_manifest` | `appsec-review/retrieval-manifest/2` | `required` | `reject` |
| `job_review_data_indexing` | `validation_snapshot` | `appsec-review/validation-snapshot/2` | `optional` | `gap` |
| `job_review_data_indexing` | `accepted_input_summary` | `appsec-review/review-data-indexing-inputs/2` | `required` | `reject` |
| `job_review_data_indexing` | `cross_domain_links` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_review_data_indexing` | `precomputed_products` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_review_data_indexing` | `coverage_matrices` | `appsec-review/coverage-matrices/2` | `required` | `reject` |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_cfg` | `appsec-review/tree-sitter-cfg/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_acceptance` | `appsec-review/tree-sitter-ast/1` | `required` | `reject` |
| `job_cpg_analysis` | `cpg_graph_coverage` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpg_analysis` | `cpg_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_cpg_analysis` | `cpg_summary` | `appsec-review/cpg-analysis/1` | `required` | `reject` |
| `job_cpg_analysis` | `cpg_binary` | `application/octet-stream` | `optional` | `gap` |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_svf_alias_analysis` | `svf_alias_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_svf_alias_analysis` | `svf_alias_summary` | `appsec-review/svf-alias-analysis-handoff/1` | `required` | `reject` |
| `job_cpp_symbol_index` | `clangd_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_symbol_index` | `clangd_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_cpp_symbol_index` | `clangd_summary` | `appsec-review/cpp-symbol-index/1` | `required` | `reject` |
| `job_debug_symbol_indexing` | `normalized_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_debug_symbol_indexing` | `symbol_coverage` | `appsec-review/debug-symbol-coverage/1` | `required` | `reject` |
| `job_debug_symbol_indexing` | `debug_symbol_summary` | `appsec-review/debug-symbol-indexing/1` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | `optional` | `gap` |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | `required` | `reject` |
| `job_code_graph_index` | `code_graph_summary` | `appsec-review/code-graph-index/1` | `required` | `reject` |
| `job_code_graph_index` | `alternate_cpg_index` | `appsec-review/alternate-cpg/1` | `optional` | `gap` |
| `job_code_graph_index` | `alternate_cpg` | `appsec-review/alternate-cpg/1` | `optional` | `gap` |
| `job_project_build` | `project_build_dispatch` | `appsec-review/project-build-dispatch/3` | `required` | `reject` |
| `job_project_build` | `probe_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | `required` | `reject` |
| `job_binary_evidence_indexing` | `binary_functions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_binary_evidence_indexing` | `binary_pseudo_c` | `appsec-review/binary-source-backing/1` | `optional` | `gap` |
| `job_binary_evidence_indexing` | `binary_evidence_summary` | `appsec-review/binary-evidence-index/1` | `required` | `reject` |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_post_build_security_assessment` | `build_security_documents` | `appsec-review/post-build-security-assessment/1` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_documents` | `appsec-review/ci-configuration-analysis-handoff/1` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_security_tagging` | `tag_assignments` | `appsec-review/tag-assignment/1` | `required` | `reject` |
| `job_security_tagging` | `tagging_documents` | `appsec-review/security-tagging-handoff/1` | `required` | `reject` |
| `job_threat_model_generation` | `generated_dfd` | `appsec-review/generated-dfd/1` | `required` | `reject` |
| `job_threat_model_generation` | `generated_threat_model` | `appsec-review/generated-threat-model/2` | `required` | `reject` |
| `job_threat_model_generation` | `generated_model_evidence` | `appsec-review/generated-model-evidence/1` | `required` | `reject` |
| `job_threat_model_generation` | `threat_model_documents` | `appsec-review/threat-model-generation/1` | `required` | `reject` |
| `job_threat_model_generation` | `threat_model_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_test_coverage` | `test_coverage` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_test_coverage` | `test_coverage_handoff` | `appsec-review/test-coverage-handoff/1` | `required` | `reject` |
| `job_profile_data` | `profile_data` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_profile_data` | `profile_data_handoff` | `appsec-review/profile-data-handoff/1` | `required` | `reject` |
| `job_source_history_analysis` | `history_signals` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | `required` | `reject` |
| `job_change_context_analysis` | `change_context` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_change_context_analysis` | `change_context_documents` | `appsec-review/change-context-analysis/1` | `required` | `reject` |
| `job_document_issue_analysis` | `document_navigation` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_document_issue_analysis` | `validation_snapshot` | `appsec-review/validation-snapshot/2` | `optional` | `gap` |
| `job_document_issue_analysis` | `document_issue_ledger` | `appsec-review/document-issue-ledger/1` | `required` | `reject` |
| `job_document_issue_analysis` | `document_drift_issues` | `appsec-review/document-drift-issue/1` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `autonomous_followup_ledger` | `publication` | `appsec-review/independent-club-followup-ledger/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `club_accounting_and_metrics` | `publication` | `appsec-review/independent-club-accounting/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `club_board_and_coverage` | `publication` | `appsec-review/independent-club-board/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `club_coordination_store` | `club` | `application/vnd.sqlite3` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `club_operator_timeline` | `publication` | `appsec-review/independent-club-timeline/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `embedded_blue_challenges` | `publication` | `appsec-review/independent-club-challenge/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `sealed_observations` | `publication` | `appsec-review/independent-club-observation/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `verifier_handoffs` | `publication` | `appsec-review/independent-club-verifier-handoff/1` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `budgets` | `{7 keys}` |
| `concurrency.max_concurrent_inflight_calls` | `4` |
| `coordination` | `{5 keys}` |
| `deadlines.club_deadline_seconds` | `0` |
| `deadlines.stage_stall_seconds` | `stage_stall` |
| `deadlines.worker_assignment_timeout_seconds` | `1200` |
| `enabled` | `true` |
| `models` | `{1 keys}` |
| `sast_blind` | `true` |
| `team_composition.blue_per_team` | `1` |
| `team_composition.leads_per_team` | `1` |
| `team_composition.managers_per_club` | `1` |
| `team_composition.reviewers_per_team` | `2` |
| `teams` | `2` |

### Model Usage & Guidance

Four specialized worker roles execute under the
[`independent-club-workflow`](../../generated/guidance.md#runtime_skills-independent-club-workflow)
runtime skill:

- [`club_team_lead`](../../generated/guidance.md#roles-club_team_lead) (`reasoning` role): frames per-area hypotheses, reconciles sealed reviewer observations after peer-exchange unlock, dispatches depth-1 follow-ups, and formulates neutral `NeutralVerifierProposition` handoffs.
- [`club_outside_in_reviewer`](../../generated/guidance.md#roles-club_outside_in_reviewer) (`reasoning` role): traces attacker-controlled inputs from external entrypoints and trust boundaries inward, submitting sealed observations before peer exchange.
- [`club_inside_out_reviewer`](../../generated/guidance.md#roles-club_inside_out_reviewer) (`reasoning` role): audits security-sensitive sinks, invariants, and state/memory primitives outward toward callers, submitting sealed observations before peer exchange.
- [`club_blue_challenger`](../../generated/guidance.md#roles-club_blue_challenger) (`reasoning` role): attempts concrete code-cited falsification of reconciled candidates (`contradicts`, `narrows`, `unresolved`) without vetoing handoff publication.

Python `ClubManager` owns scheduling, phase gates, answer-schema validation (`ClubSchemaSet`), concurrency
(`max_concurrent_inflight_calls = 4`), whole-job budgets (`budgets.max_model_turns = 20000`,
`max_input_tokens`, `max_output_tokens`, `max_retrieval_queries = 80000`), limits per call
(`models.default.max_turns = 6`, `max_queries = 40`), deadlines
(`worker_assignment_timeout_seconds = 1200`, `stage_stall_seconds = "stage_stall"`, no total
deadline by default), and SQLite coordination state; model prose never mutates phase
state directly or overrides downstream `independent_verifier` confirmation.

### Epistemic Gaps & Fail Gates

Canonical `appsec-review/producer-gap/1` records stream to `gaps.jsonl` via `ctx.record_gap(...)`
in `O(1)` memory:

- Coverage bounds and optional inputs: unavailable optional non-SAST structural/context shards
  (C/C++ symbols, debug/binary indices, CPG, change context, build/CI/document analysis),
  an explicit `max_areas_per_run` number, skipped data tables and static text, and exhausted
  follow-up, cross-team question, or total model-call budgets (`COMPLETED_WITH_GAPS`).
- Source that was not shown: before each turn the club compares the excerpts with the lines the area
  is responsible for. If a line is missing, or a file could not be read, a gap names it and the area
  stays unfinished instead of being closed as reviewed. A file the board itself could not read has its
  own gap from the start and does not keep the area open.
- Unfinished work: every board area ends as done, failed or waiting, and the three counts must add
  up to the board (`work_accounting` in the board document, `areas_unfinished` and `work_complete`
  in `accounting.json`). An area left by the deadline, a used-up budget or a failed reading is
  reported with its reason, so the club cannot end `SUCCEEDED` with areas left over.
- Partial caller lists: `caller_edges` ends with one `{"caller_list": "partial", "reasons": [...]}`
  entry when a caller lookup was unanswered, cut or joined to an incomplete graph. The verifier is
  told not to read such a list as all the callers.
- Worker and citation rejections: worker turn/tool/timeout exhaustion, malformed structured tool
  envelopes, or candidate propositions whose file hashes or line spans fail first-party source
  verification (recorded in `accounting.json` and `gaps.jsonl`, excluded from verified
  propositions).
- Invariant violations: SAST producer leakage, evaluator-root access or a premature read of peer
  observations fail the attempt (`IntegrityError` or `ValueError`) rather than publishing degraded
  club outputs.

A step that faults is retried once. A second fault of the same step fails the job (`Job.stop_on_fault`):
nothing is sealed as `current`, and no job that needs its results starts. Independent jobs, also paid ones, go on. A worker that failed
through the machine or our own code, not through a model answer, faults its step too. Fix the cause and restart
the same run ([recovery runbook](../../operations/recovery-repair.md#a-step-that-fails-twice)).

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Verify consumed `current` attempt bindings come exclusively from declared
   non-SAST producers, `open_club_retrieval_core` loaded zero `observations` or SAST-priority
   shards, and `board.json` source hashes match `job_target_catalog`'s `source_manifest`.
2. **B. Independent comparison:** Inspect `club_board.sqlite` and `timeline.json` to confirm
   both observations of an area were sealed before its reconciliation,
   no follow-up was dispatched below depth `1`, Blue challenges keep their dispositions without
   dropping disputed candidates, and `verifier_handoffs` `verifier_view()` payloads strip club
   rhetoric while citing exact first-party spans.
3. **C. Gaps:** Reconcile `gaps.jsonl` (`appsec-review/producer-gap/1`) and `accounting.json`
   against omitted optional indices, clipped board areas, worker timeouts/budget stops, and the
   walk's approved expected gap list.
4. **D. Baseline:** At authorized walk acceptance, record corpus namespace, model/role bindings,
   board scope count, sealed-observation/challenge/proposition counts, and `stepwise.py accept`
   baseline. No live model walk is claimed by this documentation.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_independent_review_club/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) records a reusable terminal status
(`SUCCEEDED`, `COMPLETED_WITH_GAPS`, `NOT_APPLICABLE`), `retry_required` is false, and
`source_fingerprint`, `job_config_sha256` (including resolved model, prompt/guidance, and role
bindings), `input_identity`, and upstream `current` attempt bindings match.

Topological `--restart-from-job job_independent_review_club` (`prepare_topological_restart`)
unlinks `current` on `job_independent_review_club` and all transitive descendants
(`job_inference_security_review`, finding reports, dossiers, and publication gates) in DAG order
while preserving historical `attempt_<NNNN>` directories (including the coordination database and
`timeline.json`) for forensic inspection and keeping valid upstream `*/current` symlinks intact.
A rerun executes in a fresh `attempt_<NNNN>/` directory, seals `out/` read-only (`chmod a-w`), and
atomically flips `current -> attempt_<NNNN>`. See [jobs and runtime](../../architecture/jobs-and-runtime.md)
and [job-local operational tuning](../../operations/job-tuning.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | _None declared_ |
| `live` | _None declared_ |
| `unit` | `tests/test_job_selection.py`<br>`tests/orchestration/test_topology.py` |
