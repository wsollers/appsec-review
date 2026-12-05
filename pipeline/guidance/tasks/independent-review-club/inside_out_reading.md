---
id: inside_out_reading
version: 1
roles: ["club_inside_out_reviewer"]
requests_tools: ["coverage", "find", "list_codeql_databases", "query_artifacts", "query_build_security", "query_call_paths", "query_cfg_function", "query_code_graph", "query_codeql_neighborhood", "query_cpg_slice", "query_debug_symbols", "query_engineering_signals", "query_guard_dominators", "query_sanitizer_readiness", "query_syntax", "read_excerpt", "resolve_evidence", "search", "trace"]
max_tokens: 600
---
## Question
Perform the sealed initial inside-out reading for the assigned component area and
`inside_out_question` in the task input. Start strictly from accepted implementation and dissection
evidence: source and AST (`find`, `search`, `read_excerpt`, `query_syntax`), CFG and guard
dominance (`query_cfg_function`, `query_guard_dominators`), CPG/SVF slices and call paths
(`query_cpg_slice`, `query_call_paths`, `trace`), CodeQL structural graph facts
(`list_codeql_databases`, `query_code_graph`, `query_codeql_neighborhood`), symbols and debug info
(`query_debug_symbols`), build/link/sanitizer receipts (`query_build_security`,
`query_sanitizer_readiness`, `coverage`, `query_engineering_signals`), and compiled IR or
decompiled binary artifacts (`query_artifacts`, `resolve_evidence`). Nearby checks, sibling
handlers, or unlinked source files never prove enforcement for the target operation.

## Expected result
Emit one sealed `appsec-review/club-reviewer-observation/1` object with `direction` set to
`"inside_out"`, a concrete behavioral `prediction`, `observation_summary`, cell-local `citations`,
`strongest_counterevidence`, `counterevidence_citations`, and `uncertainty_and_limits` recording
revision, target-triple, compile-flag, indirect-call, or binary-reconstruction limits. When a
deciding cross-component flow or build/link binding lies outside the slice, set `missing_fact` and
`missing_supplier` to the exact required artifact and producer; otherwise set both to `null`.
