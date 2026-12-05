---
title: "Independent Review Club: autonomous vertical-slice plan"
kind: "review"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_independent_review_club", "job_inference_security_review"]
last reconciled: "ba56cc2d42cd4cafcfbb14edf2abbd41fc93da74"
---
# Independent Review Club: autonomous vertical-slice plan

## 1. Scope and architectural boundary

`job_independent_review_club` is a distinct, read-only `REVIEW_GRAPH` producer scheduled in
`wave1_review` upstream of `job_inference_security_review`. It operates on a frozen target snapshot
and finite scope with **zero human-in-the-loop pauses** and **strict SAST blindness**:

- **Admitted structural and binary dissection ("code dissecting jujitsu"):** source & Tree-sitter
  AST/CFG (`job_tree_sitter_ast`), Joern CPG (`job_cpg_analysis`), SVF alias/indirect-call slices
  (`job_svf_alias_analysis`), CodeQL structural graph facts (`job_code_graph_index` with
  `asr:tool_observation:` stripped), clangd symbols (`job_cpp_symbol_index`), PDB/DWARF debug
  symbols (`job_debug_symbol_indexing`), Clang AST & LLVM IR (`job_cpp_compiled_analysis`), build
  and link receipts (`job_project_build`, `job_language_build`, `job_build_iteration`,
  `job_post_build_security_assessment`), produced binary/archive catalogs (`job_artifact_indexing`),
  Ghidra decompiled pseudo-C (`job_binary_evidence_indexing`), non-SAST behavior/PII metadata tags
  (`job_security_tagging`), DFD flows (`job_threat_model_generation`), coverage/profile receipts,
  and history/change context.
- **Excluded SAST and advisory inputs:** `job_evidence_collection` (Semgrep/SAST/scanner alerts),
  `job_codeql_analysis` SARIF alert queries (`query_codeql`), `job_clang_static_analysis`,
  `job_cbmc_analysis`, `job_artifact_security_analysis`, SAST-derived `lead_hints`, prior verdicts,
  and benchmark answer keys.
- **Autonomous follow-up resolution (no human gate):** when reconciliation identifies a deciding
  fact outside the team's initial area slice, deterministic application policy dispatches **at most
  one depth-1 bounded cross-scope follow-up** if the target anchor exists in the run's non-SAST
  `IndexSelection` and club wall-clock remains; otherwise it emits a `producer-gap/1`
  (`strict_gaps=True`) and `unresolved_missing_evidence` ledger record naming the exact missing
  artifact and producer/supplier.

## 2. Producer and consumer contracts

| Artifact / dataset | Producer | Consumer | Authority / disposition |
| --- | --- | --- | --- |
| `club_board_and_coverage` (`independent-club-board/1`) | `job_independent_review_club` (`publication`) | `job_inference_security_review`, `smoke_score`, `observability.findings` | `PRODUCER_EVIDENCE`, `artifact_only` |
| `sealed_observations` (`independent-club-observation/1`) | `job_independent_review_club` (`publication`) | `observability.findings` operator audit | `PROVISIONAL`, `protected` |
| `embedded_blue_challenges` (`independent-club-challenge/1`) | `job_independent_review_club` (`publication`) | `observability.findings`, `smoke_score` | `PROVISIONAL`, `protected` |
| `autonomous_followup_ledger` (`independent-club-followup-ledger/1`) | `job_independent_review_club` (`publication`) | `job_final_publication_gate`, `observability.findings` | `PRODUCER_EVIDENCE`, `artifact_only` |
| `verifier_handoffs` (`independent-club-verifier-handoff/1`) | `job_independent_review_club` (`publication`) | `job_inference_security_review` (`independent_verifier` + `adjudication.py`) | `PROVISIONAL`, `protected` |
| `club_accounting_and_metrics` (`independent-club-accounting/1`, `independent-club-metrics/1`) | `job_independent_review_club` (`publication`) | `smoke_score`, `smoke_scorecard`, `telemetry.overview`, `model_comparison_report` | `OPERATIONAL`, `artifact_only` |
| `club_operator_timeline` (`independent-club-timeline/1`) | `job_independent_review_club` (`publication`) | `observability.findings independent-club` CLI | `OPERATIONAL`, `protected` |
| `club_coordination_store` (`club_board.sqlite3`) | `job_independent_review_club` (`board`, `club`) | Attempt-local deterministic `ClubManager` only | `OPERATIONAL`, `protected` |

## 3. Parallel implementation chunks

1. **Wave 0 ? Shared contract (Coordinator):** `review/models.py`, `review/independent_club.py`,
   `config/independent_club.py`, `docs/schemas/independent-review-club/*.schema.json`.
2. **Chunk 1 ? SAST-blind code-dissection capability:** `review/capability.py`,
   `review/cell_retrieval.py`, `jobs/job_independent_review_club/dissection_scope.py`.
3. **Chunk 2 ? Attempt-scoped SQLite coordination & operator timeline:**
   `jobs/job_independent_review_club/coordination.py`, `timeline.py`.
4. **Chunk 3 ? Bounded guidance roles, tasks, and runtime skill:** `pipeline/guidance/registry.json`,
   4 role fragments, 5 task prompts, `pipeline/skills/independent-club-workflow/SKILL.md`,
   `guidance/skills.py`, `guidance/workers.py`.
5. **Chunk 4 ? Job engine & downstream blind verifier/adjudication bridge:**
   `jobs/job_independent_review_club/{datasets,manager,publication,job}.py`,
   `jobs/job_inference_security_review/independent_club_bridge.py` + `datasets.py` + `job.py`,
   `jobs/job_final_publication_gate/attachments.py`.
6. **Chunk 5 ? Telemetry, smoke scorecard, model comparison & CLI inspector:**
   `observability/findings/independent_club.py` + `cli.py`, `reporting/smoke_score.py`,
   `smoke_scorecard.py`, `telemetry/overview.py`, `model_comparison_report.py`.
7. **Chunk 6 ? `layout_dfd` process SVG & architecture/operations/profile/recovery documentation:**
   `scripts/render-independent-review-club-flow.py`, `docs/assets/independent-review-club-flow.svg`,
   `scripts/render-review-evidence-flow.py`, `docs/architecture/independent-review-club.md`,
   `docs/operations/independent-review-club.md`, and cross-linked architecture/operations updates.
8. **Wave 3 ? Central integration, doc generation, merge to local `main`, and push:**
   `appsec-review.toml`, `profiles/*.toml`, `config/loader.py`, `runtime/registry.py`,
   `orchestration/dagster/adapter.py`, `indexing/input_matrix.py`, `docs/intelligence-buckets.json`,
   `tests/job-test-map.json`, `./scripts/generate-docs.sh`, merge to `~/projects/appsec-review`
   (`main`), and `git push` to `origin/main`.
