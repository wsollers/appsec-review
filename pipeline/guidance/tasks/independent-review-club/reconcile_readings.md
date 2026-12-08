---
id: reconcile_readings
version: 1
roles: ["club_team_lead"]
requests_tools: ["find", "query_artifacts", "query_build_security", "query_call_paths", "query_cfg_function", "query_code_graph", "query_codeql_neighborhood", "query_cpg_slice", "query_guard_dominators", "query_threat_boundaries", "read_excerpt", "resolve_evidence", "trace"]
max_tokens: 650
---
## Question
Compare the sealed `outside_in` and `inside_out` observations in the task input together with any
answered team or cross-team boundary clarifications, any returned depth-1 follow-up evidence, and
any embedded Blue challenge. Check resolving citations directly (`read_excerpt`, `resolve_evidence`,
`trace`, `find`, `query_cfg_function`, `query_guard_dominators`, `query_cpg_slice`,
`query_call_paths`, `query_code_graph`, `query_codeql_neighborhood`, `query_threat_boundaries`,
`query_build_security`, `query_artifacts`) where needed to compare promised invariants against
executed behavior. Keep pre-exchange `independent` facts distinct from post-exchange
`collaborative` clarifications, and keep Lead-versus-Blue disagreement explicit without averaging
positions or treating Blue as a veto.

## Expected result
Emit one `appsec-review/club-lead-reconciliation/1` object with `outcome` (`propositions_emitted`,
`no_claim`, or `unresolved_missing_evidence`), `reconciliation_summary`, neutral in-scope
`propositions` (`neutral_predicate`, closed `security_predicate`, `cwe_id`, cell-local
`affected_entities` and `citations`, and `lead_position` in `agrees_narrowed`, `disagrees_proceed`,
or `unresolved_preserved`; at most 16 `propositions`), bounded `cross_team_questions` (at most 8),
and bounded `followup_requests` (at most 8; each
naming `subject_anchor`, `deciding_question`, `evidence_already_examined`,
`missing_evidence_description`, and `appropriate_supplier`). Never turn a missing-evidence question
into unapproved scope expansion.
