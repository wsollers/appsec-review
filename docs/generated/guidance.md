---
title: "Model guidance registry"
kind: "generated"
subsystem: "review inference and guidance"
status: "current"
jobs: []
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
# Model guidance registry

Assignments below are allowed or routed job candidates, not evidence that a task selected them.
Undeclared per-task selections remain [T-147](../TODO.md).

## roles adjudication_judge

Jobs: `job_inference_security_review`.

```json
{
  "lens": "skeptical",
  "output_schema": "judge-result-compact",
  "outputs": [
    "supports",
    "contradicts",
    "qualifies"
  ],
  "path": "pipeline/prompt-fragments/roles/adjudication_judge.md",
  "prohibited": [
    "accept_claim",
    "assign_severity",
    "execute_code",
    "propose_claim",
    "read_target_guidance",
    "request_unlisted_tool",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Decide which of two labelled sides is correct about one claim, citing resolvable evidence.",
  "tools": [
    "find",
    "list_codeql_databases",
    "query_artifacts",
    "query_build_security",
    "query_call_paths",
    "query_cfg_function",
    "query_change_context",
    "query_code_graph",
    "query_codeql_neighborhood",
    "query_cpg_slice",
    "query_debug_symbols",
    "query_doc_drift",
    "query_guard_dominators",
    "query_input_routes",
    "query_owasp_gaps",
    "query_precomputed",
    "query_sca_reachability",
    "query_syntax",
    "query_threat_boundaries",
    "read_excerpt",
    "resolve_evidence",
    "trace"
  ]
}
```

## roles applicability_router

Jobs: `job_owasp_control_assessment`.

```json
{
  "responsibility": "Resolve one bounded control-component applicability question."
}
```

## roles attack_chain_analyst

Jobs: `job_inference_security_review`.

```json
{
  "lens": "generative",
  "output_schema": "attack-chain",
  "outputs": [
    "attack_chain",
    "component_of_chain",
    "requests_evidence"
  ],
  "path": "pipeline/prompt-fragments/roles/attack_chain_analyst.md",
  "prohibited": [
    "accept_claim",
    "assign_severity",
    "execute_code",
    "propose_claim",
    "read_target_guidance",
    "request_unlisted_tool",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Propose attack chains composed only of existing adjudicated claims.",
  "tools": [
    "find",
    "query_call_paths",
    "query_code_graph",
    "query_cpg_slice",
    "query_doc_drift",
    "query_owasp_gaps",
    "query_precomputed",
    "query_threat_boundaries",
    "read_excerpt",
    "resolve_evidence",
    "trace"
  ]
}
```

## roles blue_team_refuter

Jobs: `job_inference_security_review`.

```json
{
  "lens": "skeptical",
  "output_schema": "blue-compact",
  "outputs": [
    "contradicts",
    "qualifies",
    "requests_evidence"
  ],
  "path": "pipeline/prompt-fragments/roles/blue_team_refuter.md",
  "prohibited": [
    "accept_claim",
    "assign_severity",
    "execute_code",
    "propose_claim",
    "read_target_guidance",
    "request_unlisted_tool",
    "see_other_cell_output",
    "see_red_reasoning",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Seek resolvable evidence that one claim's predicates do not hold.",
  "tools": [
    "find",
    "list_codeql_databases",
    "query_artifacts",
    "query_build_security",
    "query_call_paths",
    "query_cfg_function",
    "query_change_context",
    "query_ci_configuration",
    "query_code_graph",
    "query_codeql_neighborhood",
    "query_cpg_slice",
    "query_debug_symbols",
    "query_doc_drift",
    "query_guard_dominators",
    "query_input_routes",
    "query_owasp_gaps",
    "query_precomputed",
    "query_sanitizer_readiness",
    "query_sca_reachability",
    "query_syntax",
    "query_threat_boundaries",
    "read_excerpt",
    "resolve_evidence",
    "trace"
  ]
}
```

## roles bounded_comparator

Jobs: `job_inference_security_review`.

```json
{
  "lens": "skeptical",
  "output_schema": "bounded-comparison-answer",
  "outputs": [],
  "path": "pipeline/prompt-fragments/roles/bounded_comparator.md",
  "prohibited": [
    "accept_claim",
    "assign_severity",
    "change_configuration",
    "execute_code",
    "propose_claim",
    "read_target_guidance",
    "refute_claim",
    "request_unlisted_tool",
    "see_other_cell_output",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Compare one approved property and countercase against only the supplied source excerpts.",
  "tools": []
}
```

## roles build_engineer_dotnet

Jobs: `job_project_build`, `job_target_analysis_plan`.

```json
{
  "responsibility": "Produce bounded reproducible .NET and MSBuild recipes."
}
```

## roles build_engineer_go

Jobs: `job_project_build`, `job_target_analysis_plan`.

```json
{
  "responsibility": "Produce bounded reproducible Go module and workspace build recipes."
}
```

## roles build_engineer_java

Jobs: `job_project_build`, `job_target_analysis_plan`.

```json
{
  "responsibility": "Produce bounded reproducible JVM build-system recipes."
}
```

## roles build_engineer_native

Jobs: `job_project_build`, `job_target_analysis_plan`.

```json
{
  "responsibility": "Produce bounded reproducible C/C++ and native build-system recipes."
}
```

## roles build_engineer_node

Jobs: `job_project_build`, `job_target_analysis_plan`.

```json
{
  "responsibility": "Produce bounded reproducible JavaScript and TypeScript build recipes."
}
```

## roles build_engineer_php

Jobs: `job_project_build`, `job_target_analysis_plan`.

```json
{
  "responsibility": "Produce bounded reproducible PHP and Composer recipes."
}
```

## roles build_engineer_python

Jobs: `job_project_build`, `job_target_analysis_plan`.

```json
{
  "responsibility": "Produce bounded reproducible Python packaging recipes."
}
```

## roles build_engineer_rust

Jobs: `job_project_build`, `job_target_analysis_plan`.

```json
{
  "responsibility": "Produce bounded reproducible Rust and Cargo build recipes."
}
```

## roles build_engineer_wasm

Jobs: `job_project_build`, `job_target_analysis_plan`.

```json
{
  "responsibility": "Produce bounded reproducible WebAssembly build recipes."
}
```

## roles build_security_assessor

Jobs: `job_post_build_security_assessment`.

```json
{
  "responsibility": "Explain supplied deterministic build-security checks through requested settings, observed compile/link evidence and actual artifact properties; missing or failed producers remain gaps."
}
```

## roles club_area_scout

Jobs: `job_inference_security_review`.

```json
{
  "lens": "skeptical",
  "output_schema": "club-quick-look-result",
  "outputs": [],
  "path": "pipeline/prompt-fragments/roles/club_area_scout.md",
  "prohibited": [
    "accept_claim",
    "execute_code",
    "override_score",
    "propose_claim",
    "read_target_guidance",
    "refute_claim",
    "request_unlisted_tool",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Take one quick look at the source of one area that the independent review club has not read, and say how much a full review of it would be worth and where to start.",
  "tools": []
}
```

## roles club_blue_challenger

Jobs: `job_inference_security_review`.

```json
{
  "lens": "skeptical",
  "output_schema": "club-blue-challenge",
  "outputs": [
    "contradicts",
    "qualifies"
  ],
  "path": "pipeline/prompt-fragments/roles/club_blue_challenger.md",
  "prohibited": [
    "accept_claim",
    "assign_severity",
    "change_configuration",
    "execute_code",
    "propose_claim",
    "read_target_guidance",
    "request_unlisted_tool",
    "see_other_cell_output",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Challenge each material team proposition on scope, alternative explanations, and counterevidence using admitted code-dissection and build or binary artifacts, returning contradicts, narrows, or unresolved with resolving citations, without exercising a veto or treating zero propositions as a refutation.",
  "tools": [
    "coverage",
    "find",
    "list_codeql_databases",
    "query_artifacts",
    "query_build_security",
    "query_call_paths",
    "query_cfg_function",
    "query_change_context",
    "query_ci_configuration",
    "query_code_graph",
    "query_codeql_neighborhood",
    "query_cpg_slice",
    "query_dataset_inventory",
    "query_debug_symbols",
    "query_doc_drift",
    "query_engineering_signals",
    "query_guard_dominators",
    "query_input_routes",
    "query_owasp_gaps",
    "query_precomputed",
    "query_sanitizer_readiness",
    "query_syntax",
    "query_threat_boundaries",
    "read_excerpt",
    "resolve_evidence",
    "search",
    "trace"
  ]
}
```

## roles club_inside_out_reviewer

Jobs: `job_inference_security_review`.

```json
{
  "lens": "generative",
  "output_schema": "club-reviewer-observation",
  "outputs": [
    "requests_evidence"
  ],
  "path": "pipeline/prompt-fragments/roles/club_inside_out_reviewer.md",
  "prohibited": [
    "accept_claim",
    "assign_severity",
    "change_configuration",
    "execute_code",
    "propose_claim",
    "read_target_guidance",
    "refute_claim",
    "request_unlisted_tool",
    "see_other_cell_output",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Start from accepted implementation, AST/CFG/CPG/SVF structure, code graph facts, symbols, debug symbols, LLVM IR, decompiled binary mappings, build and link receipts, configuration, and persistence?state a concrete behavioral prediction, cite resolving evidence and strongest counterevidence, and state revision and build limits.",
  "tools": [
    "coverage",
    "find",
    "list_codeql_databases",
    "query_artifacts",
    "query_build_security",
    "query_call_paths",
    "query_cfg_function",
    "query_change_context",
    "query_ci_configuration",
    "query_code_graph",
    "query_codeql_neighborhood",
    "query_cpg_slice",
    "query_dataset_inventory",
    "query_debug_symbols",
    "query_doc_drift",
    "query_engineering_signals",
    "query_guard_dominators",
    "query_input_routes",
    "query_owasp_gaps",
    "query_precomputed",
    "query_sanitizer_readiness",
    "query_syntax",
    "query_threat_boundaries",
    "read_excerpt",
    "resolve_evidence",
    "search",
    "trace"
  ]
}
```

## roles club_outside_in_reviewer

Jobs: `job_inference_security_review`.

```json
{
  "lens": "skeptical",
  "output_schema": "club-reviewer-observation",
  "outputs": [
    "requests_evidence"
  ],
  "path": "pipeline/prompt-fragments/roles/club_outside_in_reviewer.md",
  "prohibited": [
    "accept_claim",
    "assign_severity",
    "change_configuration",
    "execute_code",
    "propose_claim",
    "read_target_guidance",
    "refute_claim",
    "request_unlisted_tool",
    "see_other_cell_output",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Start from user-visible and operator-visible promises?documentation, API and schema contracts, component ownership, lifecycle rules, DFD boundary expectations, and test intent?state a concrete behavioral prediction, cite resolving evidence and strongest counterevidence, and state what available evidence cannot establish.",
  "tools": [
    "coverage",
    "find",
    "list_codeql_databases",
    "query_artifacts",
    "query_build_security",
    "query_call_paths",
    "query_cfg_function",
    "query_change_context",
    "query_ci_configuration",
    "query_code_graph",
    "query_codeql_neighborhood",
    "query_cpg_slice",
    "query_dataset_inventory",
    "query_debug_symbols",
    "query_doc_drift",
    "query_engineering_signals",
    "query_guard_dominators",
    "query_input_routes",
    "query_owasp_gaps",
    "query_precomputed",
    "query_sanitizer_readiness",
    "query_syntax",
    "query_threat_boundaries",
    "read_excerpt",
    "resolve_evidence",
    "search",
    "trace"
  ]
}
```

## roles club_team_lead

Jobs: `job_inference_security_review`.

```json
{
  "lens": "generative",
  "output_schema": "club-lead-reconciliation",
  "outputs": [
    "proposed",
    "requests_evidence"
  ],
  "path": "pipeline/prompt-fragments/roles/club_team_lead.md",
  "prohibited": [
    "accept_claim",
    "assign_severity",
    "change_configuration",
    "execute_code",
    "override_score",
    "read_target_guidance",
    "refute_claim",
    "request_unlisted_tool",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Choose an available component area from the neutral board with an explicit selection reason, frame discrete outside-in and inside-out readings, reconcile sealed observations and bounded inbox clarifications, preserve disagreement with embedded Blue without averaging, and emit neutral in-scope propositions, bounded follow-up questions naming exact missing deciding evidence and supplier, or an explicit no-claim outcome.",
  "tools": [
    "coverage",
    "find",
    "list_codeql_databases",
    "query_artifacts",
    "query_build_security",
    "query_call_paths",
    "query_cfg_function",
    "query_change_context",
    "query_ci_configuration",
    "query_code_graph",
    "query_codeql_neighborhood",
    "query_cpg_slice",
    "query_dataset_inventory",
    "query_debug_symbols",
    "query_doc_drift",
    "query_engineering_signals",
    "query_guard_dominators",
    "query_input_routes",
    "query_owasp_gaps",
    "query_precomputed",
    "query_sanitizer_readiness",
    "query_syntax",
    "query_threat_boundaries",
    "read_excerpt",
    "resolve_evidence",
    "search",
    "trace"
  ]
}
```

## roles completeness_reviewer

Jobs: No dispatched job declaration.

```json
{
  "lens": "generative",
  "output_schema": "completeness-result",
  "outputs": [
    "coverage_gap",
    "requests_evidence"
  ],
  "path": "pipeline/prompt-fragments/roles/completeness_reviewer.md",
  "prohibited": [
    "accept_claim",
    "assign_severity",
    "execute_code",
    "propose_claim",
    "read_target_guidance",
    "refute_claim",
    "request_unlisted_tool",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Identify review-coverage gaps across units, strategies, and personas.",
  "tools": [
    "coverage",
    "find",
    "query_dataset_inventory"
  ]
}
```

## roles component_classifier

Jobs: No dispatched job declaration.

```json
{
  "responsibility": "Classify bounded component purpose and trust roles from cited evidence."
}
```

## roles control_assessor

Jobs: `job_owasp_control_assessment`.

```json
{
  "responsibility": "Assess named subject-bound proof obligations against accepted evidence, preserving uncertainty and cited provisional hypotheses."
}
```

## roles evidence_verifier

Jobs: No dispatched job declaration.

```json
{
  "responsibility": "Resolve cited observations to accepted source or run artifacts."
}
```

## roles finding_adjudicator

Jobs: No dispatched job declaration.

```json
{
  "lens": "skeptical",
  "output_schema": "adjudication",
  "outputs": [
    "supported",
    "confirmed",
    "contradicted",
    "not_reachable",
    "not_exploitable_in_observed_configuration",
    "insufficient_evidence",
    "duplicate",
    "out_of_scope",
    "coverage_gap"
  ],
  "path": "pipeline/prompt-fragments/roles/finding_adjudicator.md",
  "prohibited": [
    "assign_severity",
    "execute_code",
    "override_score",
    "propose_claim",
    "read_target_guidance",
    "refute_claim",
    "request_unlisted_tool",
    "widen_scope"
  ],
  "responsibility": "Apply the deterministic adjudication table to recorded evidence relations.",
  "tools": []
}
```

## roles hunt_planner

Jobs: `job_inference_security_review`.

```json
{
  "lens": "generative",
  "output_schema": "hunting-campaign-plan",
  "outputs": [],
  "path": "pipeline/prompt-fragments/roles/hunt_planner.md",
  "prohibited": [
    "accept_claim",
    "assign_severity",
    "execute_code",
    "propose_claim",
    "read_target_guidance",
    "refute_claim",
    "request_unlisted_tool",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Partition one program's attack surface into hunting areas and divide the hunters' work and agent budget between them from a bounded brief; never a finding.",
  "tools": []
}
```

## roles hypothesis_hunter

Jobs: `job_inference_security_review`.

```json
{
  "lens": "generative",
  "output_schema": "red-compact",
  "outputs": [
    "proposed"
  ],
  "path": "pipeline/prompt-fragments/roles/hypothesis_hunter.md",
  "prohibited": [
    "accept_claim",
    "assign_severity",
    "execute_code",
    "read_target_guidance",
    "refute_claim",
    "request_unlisted_tool",
    "see_other_cell_output",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Propose evidence-cited hypotheses for one hunt package through one strategy lens.",
  "tools": [
    "coverage",
    "find",
    "list_codeql_databases",
    "query_artifacts",
    "query_build_security",
    "query_call_paths",
    "query_cfg_function",
    "query_change_context",
    "query_code_graph",
    "query_codeql",
    "query_codeql_neighborhood",
    "query_cpg_slice",
    "query_debug_symbols",
    "query_doc_drift",
    "query_engineering_signals",
    "query_guard_dominators",
    "query_hotspots",
    "query_input_routes",
    "query_observations",
    "query_owasp_gaps",
    "query_precomputed",
    "query_sanitizer_readiness",
    "query_sca_reachability",
    "query_syntax",
    "query_threat_boundaries",
    "read_excerpt",
    "search",
    "trace"
  ]
}
```

## roles independent_reviewer

Jobs: `job_owasp_control_assessment`.

```json
{
  "responsibility": "Independently assess the original named obligations and accepted evidence in a fresh blinded context, without a previous assessor's conclusions."
}
```

## roles independent_scorer

Jobs: No dispatched job declaration.

```json
{
  "lens": "skeptical",
  "output_schema": "score-package",
  "outputs": [
    "score"
  ],
  "path": "pipeline/prompt-fragments/roles/independent_scorer.md",
  "prohibited": [
    "accept_claim",
    "execute_code",
    "override_score",
    "propose_claim",
    "read_target_guidance",
    "refute_claim",
    "request_unlisted_tool",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Apply a configured deterministic scoring provider to one adjudicated claim.",
  "tools": []
}
```

## roles independent_verifier

Jobs: `job_inference_security_review`.

```json
{
  "lens": "skeptical",
  "output_schema": "verifier-compact",
  "outputs": [
    "supports",
    "contradicts",
    "qualifies",
    "requests_evidence"
  ],
  "path": "pipeline/prompt-fragments/roles/independent_verifier.md",
  "prohibited": [
    "accept_claim",
    "assign_severity",
    "execute_code",
    "propose_claim",
    "read_target_guidance",
    "request_unlisted_tool",
    "see_other_cell_output",
    "see_red_reasoning",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Blindly check each predicate of one claim against resolvable direct evidence.",
  "tools": [
    "find",
    "list_codeql_databases",
    "query_artifacts",
    "query_build_security",
    "query_call_paths",
    "query_cfg_function",
    "query_change_context",
    "query_code_graph",
    "query_codeql_neighborhood",
    "query_cpg_slice",
    "query_debug_symbols",
    "query_doc_drift",
    "query_guard_dominators",
    "query_input_routes",
    "query_owasp_gaps",
    "query_precomputed",
    "query_sca_reachability",
    "query_syntax",
    "query_threat_boundaries",
    "read_excerpt",
    "resolve_evidence",
    "search",
    "trace"
  ]
}
```

## roles lead_first_checker

Jobs: `job_inference_security_review`.

```json
{
  "lens": "skeptical",
  "output_schema": "lead-first-check-result",
  "outputs": [],
  "path": "pipeline/prompt-fragments/roles/lead_first_checker.md",
  "prohibited": [
    "accept_claim",
    "execute_code",
    "override_score",
    "propose_claim",
    "read_target_guidance",
    "refute_claim",
    "request_unlisted_tool",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Look once at each scanner lead that admission would leave out and say whether it looks real, is true but harmless, does not look real, or needs more context.",
  "tools": []
}
```

## roles lead_third_looker

Jobs: `job_inference_security_review`.

```json
{
  "lens": "skeptical",
  "output_schema": "lead-third-look-result",
  "outputs": [],
  "path": "pipeline/prompt-fragments/roles/lead_third_looker.md",
  "prohibited": [
    "accept_claim",
    "execute_code",
    "override_score",
    "propose_claim",
    "read_target_guidance",
    "refute_claim",
    "request_unlisted_tool",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Decide the scanner leads that the first two looks left undecided, after naming the missing fact and reading the source that holds it.",
  "tools": []
}
```

## roles lead_triager

Jobs: `job_inference_security_review`.

```json
{
  "lens": "skeptical",
  "output_schema": "lead-triage-result",
  "outputs": [],
  "path": "pipeline/prompt-fragments/roles/lead_triager.md",
  "prohibited": [
    "accept_claim",
    "execute_code",
    "override_score",
    "propose_claim",
    "read_target_guidance",
    "refute_claim",
    "request_unlisted_tool",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Assign one priority severity to each scanner lead whose scanner reported none, from the rule and a bounded excerpt.",
  "tools": []
}
```

## roles lean_failure_reader

Jobs: `job_lean_statement_check`.

```json
{
  "responsibility": "Name every kind of failure that the text of one finding reports, from a fixed list, without seeing the program or judging whether the finding is right."
}
```

## roles lean_obligation_writer

Jobs: `job_lean_finding_verification`.

```json
{
  "responsibility": "Translate one candidate finding intersecting a modeled Lean 4 component into a bounded mathematical specification theorem or counterexample witness obligation without widening model authority."
}
```

## roles lean_proof_writer

Jobs: `job_lean_determination`.

```json
{
  "responsibility": "Write a Lean proof of one fixed statement about a generated model for the proof checkers to examine, or say what is missing for one, without judging whether the program has a defect."
}
```

## roles lean_statement_author

Jobs: `job_lean_proposition_freeze`.

```json
{
  "responsibility": "Choose the modeled function, statement template and expressions that say exactly what one finding denies, or report that no template can, without judging whether the finding is real."
}
```

## roles lean_statement_checker

Jobs: `job_lean_statement_check`.

```json
{
  "responsibility": "Answer whether one frozen Lean statement, harness, assumption or list of input limits matches its finding and the supplied source, without deciding whether the finding is a defect."
}
```

## roles native_dependency_resolver

Jobs: `job_dependency_intelligence`.

```json
{
  "responsibility": "Resolve one bounded native dependency candidate to plausible public repository context."
}
```

## roles native_sbom_investigator

Jobs: `job_dependency_intelligence`.

```json
{
  "responsibility": "Curate bounded native component candidates and propose component-local metadata from supplied source evidence."
}
```

## roles poc_designer

Jobs: No dispatched job declaration.

```json
{
  "lens": "generative",
  "output_schema": "poc-plan",
  "outputs": [
    "poc_plan"
  ],
  "path": "pipeline/prompt-fragments/roles/poc_designer.md",
  "prohibited": [
    "accept_claim",
    "assign_severity",
    "change_configuration",
    "execute_code",
    "read_target_guidance",
    "request_unlisted_tool",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Design one benign, policy-bounded proof-of-trigger plan for one eligible finding.",
  "tools": [
    "find",
    "query_artifacts",
    "query_build_security",
    "query_sanitizer_readiness",
    "read_excerpt"
  ]
}
```

## roles poc_verifier

Jobs: No dispatched job declaration.

```json
{
  "lens": "skeptical",
  "output_schema": "poc-result",
  "outputs": [
    "poc_result",
    "supports",
    "contradicts",
    "requests_evidence"
  ],
  "path": "pipeline/prompt-fragments/roles/poc_verifier.md",
  "prohibited": [
    "accept_claim",
    "assign_severity",
    "execute_code",
    "propose_claim",
    "read_target_guidance",
    "request_unlisted_tool",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Check one proof-of-trigger result against its plan and run-owned artifacts.",
  "tools": [
    "query_artifacts",
    "read_excerpt",
    "resolve_evidence"
  ]
}
```

## roles poc_writer

Jobs: `job_poc_generation`.

```json
{
  "responsibility": "Write one benign, bounded unit-test function with a negative control that demonstrates an agreed finding; never run by the pipeline."
}
```

## roles pre_vetting_scorer

Jobs: `job_inference_security_review`.

```json
{
  "lens": "skeptical",
  "output_schema": "pre-vetting-score-result",
  "outputs": [],
  "path": "pipeline/prompt-fragments/roles/pre_vetting_scorer.md",
  "prohibited": [
    "accept_claim",
    "execute_code",
    "override_score",
    "propose_claim",
    "read_target_guidance",
    "refute_claim",
    "request_unlisted_tool",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Rate how bad each candidate issue would be if it is true, before refutation, verification and judgment.",
  "tools": []
}
```

## roles reach_judge

Jobs: `job_inference_security_review`.

```json
{
  "lens": "skeptical",
  "output_schema": "reach-judgment-result",
  "outputs": [],
  "path": "pipeline/prompt-fragments/roles/reach_judge.md",
  "prohibited": [
    "accept_claim",
    "execute_code",
    "override_score",
    "propose_claim",
    "read_target_guidance",
    "refute_claim",
    "request_unlisted_tool",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Answer one small question about one step of a possible path of untrusted input: does this function hand it on, can this call happen, can it reach this place.",
  "tools": []
}
```

## roles red_team_analyst

Jobs: `job_inference_security_review`.

```json
{
  "lens": "generative",
  "output_schema": "red-compact",
  "outputs": [
    "proposed"
  ],
  "path": "pipeline/prompt-fragments/roles/red_team_analyst.md",
  "prohibited": [
    "accept_claim",
    "assign_severity",
    "execute_code",
    "read_target_guidance",
    "refute_claim",
    "request_unlisted_tool",
    "see_other_cell_output",
    "set_claim_state",
    "widen_scope"
  ],
  "responsibility": "Propose evidence-cited claims for the admitted finding leads of one package through one assigned lens.",
  "tools": [
    "find",
    "list_codeql_databases",
    "query_artifacts",
    "query_build_security",
    "query_call_paths",
    "query_cfg_function",
    "query_change_context",
    "query_ci_configuration",
    "query_code_graph",
    "query_codeql",
    "query_codeql_neighborhood",
    "query_cpg_slice",
    "query_debug_symbols",
    "query_doc_drift",
    "query_engineering_signals",
    "query_guard_dominators",
    "query_input_routes",
    "query_observations",
    "query_owasp_gaps",
    "query_precomputed",
    "query_sanitizer_readiness",
    "query_sca_reachability",
    "query_syntax",
    "query_threat_boundaries",
    "read_excerpt",
    "search",
    "trace"
  ]
}
```

## roles remediation_reviewer

Jobs: `job_remediation_validation`.

```json
{
  "responsibility": "Independently assess one inert correction and bounded static or compile-check evidence without declaring a runtime fix."
}
```

## roles remediation_writer

Jobs: `job_remediation_planning`.

```json
{
  "responsibility": "Propose inert exact-byte corrections and safe regression specifications for accepted confirmed findings only."
}
```

## roles result_adjudicator

Jobs: No dispatched job declaration.

```json
{
  "responsibility": "Apply deterministic acceptance rules while preserving disagreement."
}
```

## roles source_only_judge

Jobs: `job_source_only_judgment`.

```json
{
  "responsibility": "Decide from the text of one finding and the target's source alone whether it is real, not real or cannot be told; recorded only."
}
```

## roles unit_purpose_collator

Jobs: `job_security_tagging`.

```json
{
  "responsibility": "State one first-party component's role and asset facets and purpose from supplied excerpts, citing a supplied line or a deterministic tag for every claim (T-5008 collation model pass)."
}
```

## personas api_web

Jobs: `job_owasp_control_assessment`.

```json
{
  "viewpoint": "Web and API attack surfaces and protocol boundaries."
}
```

## personas authentication_session

Jobs: `job_inference_security_review`, `job_owasp_control_assessment`.

```json
{
  "path": "pipeline/prompt-fragments/personas/authentication_session.md",
  "viewpoint": "Authentication, session, and identity boundaries."
}
```

## personas authorization_access_control

Jobs: `job_inference_security_review`, `job_owasp_control_assessment`.

```json
{
  "path": "pipeline/prompt-fragments/personas/authorization_access_control.md",
  "viewpoint": "Authorization and access-control boundaries."
}
```

## personas build_supply_chain

Jobs: `job_inference_security_review`, `job_owasp_control_assessment`, `job_post_build_security_assessment`.

```json
{
  "path": "pipeline/prompt-fragments/personas/build_supply_chain.md",
  "viewpoint": "Build provenance, dependency, and supply-chain integrity."
}
```

## personas business_logic_abuse

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/personas/business_logic_abuse.md"
}
```

## personas ci_cd_pipeline

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/personas/ci_cd_pipeline.md"
}
```

## personas cloud_container_deployment

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/personas/cloud_container_deployment.md"
}
```

## personas cryptography_data_protection

Jobs: `job_inference_security_review`, `job_owasp_control_assessment`.

```json
{
  "path": "pipeline/prompt-fragments/personas/cryptography_data_protection.md",
  "viewpoint": "Cryptography, key handling, and data protection."
}
```

## personas dependency_repository_investigator

Jobs: `job_dependency_intelligence`.

```json
{
  "viewpoint": "Resolve bounded native package observations to plausible public repository context."
}
```

## personas deployment_operations

Jobs: `job_owasp_control_assessment`.

```json
{
  "viewpoint": "Deployment, configuration, and operational controls."
}
```

## personas devops_engineer

Jobs: `job_project_build`, `job_target_analysis_plan`.

```json
{
  "viewpoint": "Reproducible automation, immutable containers, dependencies, CI behavior, and diagnosable operational failures."
}
```

## personas filesystem_resources

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/personas/filesystem_resources.md"
}
```

## personas generalist

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/personas/generalist.md"
}
```

## personas injection_interpreters

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/personas/injection_interpreters.md"
}
```

## personas memory_safety_native

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/personas/memory_safety_native.md"
}
```

## personas mobile_platform

Jobs: `job_inference_security_review`, `job_owasp_control_assessment`.

```json
{
  "path": "pipeline/prompt-fragments/personas/mobile_platform.md",
  "viewpoint": "Android and iOS platform security behavior."
}
```

## personas native_dependency_analyst

Jobs: `job_dependency_intelligence`.

```json
{
  "viewpoint": "Native dependency identity, component-local release evidence, physical packaging, and provenance without conflating SDK parents or separate copies."
}
```

## personas network_api_surface

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/personas/network_api_surface.md"
}
```

## personas parsing_deserialization

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/personas/parsing_deserialization.md"
}
```

## stacks android

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/stacks/android.md"
}
```

## stacks c_systems_embedded

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/stacks/c_systems_embedded.md"
}
```

## stacks ci_pipeline

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/stacks/ci_pipeline.md"
}
```

## stacks cpp_native_service

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/stacks/cpp_native_service.md"
}
```

## stacks cpp_rpc_service

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/stacks/cpp_rpc_service.md"
}
```

## stacks dotnet_service

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/stacks/dotnet_service.md"
}
```

## stacks generic

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/stacks/generic.md"
}
```

## stacks go_service

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/stacks/go_service.md"
}
```

## stacks iac_kubernetes

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/stacks/iac_kubernetes.md"
}
```

## stacks ios

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/stacks/ios.md"
}
```

## stacks jvm_service

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/stacks/jvm_service.md"
}
```

## stacks node_web

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/stacks/node_web.md"
}
```

## stacks php_web

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/stacks/php_web.md"
}
```

## stacks python_service

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/stacks/python_service.md"
}
```

## stacks rust_service

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/stacks/rust_service.md"
}
```

## stacks wasm

Jobs: `job_inference_security_review`.

```json
{
  "path": "pipeline/prompt-fragments/stacks/wasm.md"
}
```

## runtime_skills binary-evidence

Jobs: `job_independent_review_club`, `job_inference_security_review`.

```json
{
  "jobs": [
    "job_inference_security_review",
    "job_independent_review_club"
  ],
  "path": "pipeline/skills/binary-evidence/SKILL.md"
}
```

## runtime_skills build-image-repair

Jobs: `job_project_build`.

```json
{
  "jobs": [
    "job_project_build"
  ],
  "path": "pipeline/skills/build-image-repair/SKILL.md"
}
```

## runtime_skills conflict-resolution

Jobs: `job_inference_security_review`, `job_owasp_control_assessment`.

```json
{
  "jobs": [
    "job_inference_security_review",
    "job_owasp_control_assessment"
  ],
  "path": "pipeline/skills/conflict-resolution/SKILL.md"
}
```

## runtime_skills effective-control-verification

Jobs: `job_independent_review_club`, `job_inference_security_review`, `job_owasp_control_assessment`.

```json
{
  "jobs": [
    "job_inference_security_review",
    "job_owasp_control_assessment",
    "job_independent_review_club"
  ],
  "path": "pipeline/skills/effective-control-verification/SKILL.md"
}
```

## runtime_skills evidence-and-graph-querying

Jobs: `job_inference_security_review`, `job_poc_generation`, `job_remediation_planning`, `job_threat_model_generation`.

```json
{
  "jobs": [
    "job_inference_security_review",
    "job_poc_generation",
    "job_remediation_planning",
    "job_threat_model_generation"
  ],
  "path": "pipeline/skills/evidence-and-graph-querying/SKILL.md"
}
```

## runtime_skills generative-investigation

Jobs: `job_inference_security_review`.

```json
{
  "jobs": [
    "job_inference_security_review"
  ],
  "path": "pipeline/skills/generative-investigation/SKILL.md"
}
```

## runtime_skills independent-club-workflow

Jobs: `job_independent_review_club`.

```json
{
  "jobs": [
    "job_independent_review_club"
  ],
  "path": "pipeline/skills/independent-club-workflow/SKILL.md"
}
```

## runtime_skills lean-failure-classes

Jobs: `job_lean_statement_check`.

```json
{
  "jobs": [
    "job_lean_statement_check"
  ],
  "path": "pipeline/skills/lean-failure-classes/SKILL.md"
}
```

## runtime_skills lean-finding-verification

Jobs: `job_lean_finding_verification`.

```json
{
  "jobs": [
    "job_lean_finding_verification"
  ],
  "path": "pipeline/skills/lean-finding-verification/SKILL.md"
}
```

## runtime_skills lean-proof-search

Jobs: `job_lean_determination`, `job_lean_fact_proof`.

```json
{
  "jobs": [
    "job_lean_determination",
    "job_lean_fact_proof"
  ],
  "path": "pipeline/skills/lean-proof-search/SKILL.md"
}
```

## runtime_skills lean-statement-check

Jobs: `job_lean_statement_check`.

```json
{
  "jobs": [
    "job_lean_statement_check"
  ],
  "path": "pipeline/skills/lean-statement-check/SKILL.md"
}
```

## runtime_skills lean-statement-choice

Jobs: `job_lean_proposition_freeze`.

```json
{
  "jobs": [
    "job_lean_proposition_freeze"
  ],
  "path": "pipeline/skills/lean-statement-choice/SKILL.md"
}
```

## runtime_skills native-dependency-resolution

Jobs: `job_dependency_intelligence`.

```json
{
  "jobs": [
    "job_dependency_intelligence"
  ],
  "path": "pipeline/skills/native-dependency-resolution/SKILL.md"
}
```

## runtime_skills native-sbom-investigation

Jobs: `job_dependency_intelligence`.

```json
{
  "jobs": [
    "job_dependency_intelligence"
  ],
  "path": "pipeline/skills/native-sbom-investigation/SKILL.md"
}
```

## runtime_skills outside-input-routes

Jobs: `job_independent_review_club`, `job_inference_security_review`.

```json
{
  "jobs": [
    "job_inference_security_review",
    "job_independent_review_club"
  ],
  "path": "pipeline/skills/outside-input-routes/SKILL.md"
}
```

## runtime_skills poc-writer

Jobs: `job_poc_generation`.

```json
{
  "jobs": [
    "job_poc_generation"
  ],
  "path": "pipeline/skills/poc-writer/SKILL.md"
}
```

## runtime_skills post-build-security-assessment

Jobs: `job_post_build_security_assessment`.

```json
{
  "jobs": [
    "job_post_build_security_assessment"
  ],
  "path": "pipeline/skills/post-build-security-assessment/SKILL.md"
}
```

## runtime_skills predicate-verification

Jobs: `job_inference_security_review`, `job_owasp_control_assessment`.

```json
{
  "jobs": [
    "job_inference_security_review",
    "job_owasp_control_assessment"
  ],
  "path": "pipeline/skills/predicate-verification/SKILL.md"
}
```

## runtime_skills source-only-judgment

Jobs: `job_source_only_judgment`.

```json
{
  "jobs": [
    "job_source_only_judgment"
  ],
  "path": "pipeline/skills/source-only-judgment/SKILL.md"
}
```

## runtime_skills stateful-invariant-analysis

Jobs: `job_inference_security_review`, `job_remediation_planning`, `job_remediation_validation`.

```json
{
  "jobs": [
    "job_inference_security_review",
    "job_remediation_planning",
    "job_remediation_validation"
  ],
  "path": "pipeline/skills/stateful-invariant-analysis/SKILL.md"
}
```

## runtime_skills target-analysis-planning

Jobs: `job_target_analysis_plan`.

```json
{
  "jobs": [
    "job_target_analysis_plan"
  ],
  "path": "pipeline/skills/target-analysis-planning/SKILL.md"
}
```

## runtime_skills unit-purpose-collation

Jobs: `job_security_tagging`.

```json
{
  "jobs": [
    "job_security_tagging"
  ],
  "path": "pipeline/skills/unit-purpose-collation/SKILL.md"
}
```
