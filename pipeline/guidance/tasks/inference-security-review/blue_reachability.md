---
id: blue_reachability
version: 3
roles: ["blue_team_refuter"]
requests_tools: ["find", "query_build_security", "query_call_paths", "query_cfg_function", "query_ci_configuration", "query_code_graph", "query_cpg_slice", "query_input_routes", "query_sanitizer_readiness", "query_sca_reachability", "read_excerpt", "resolve_evidence", "trace"]
max_tokens: 450
---
## Question
For the claim in the task input, seek a concrete reachability or configuration break: the affected
construct is dead or excluded from the build, the caller-to-callee dispatch on a `syntactic_fallback`
edge resolves to a different symbol in source, the input is fixed rather than attacker-controlled, or
the observed build/deployment configuration disables the path. For C/C++ code, `query_input_routes`
gives the known ways of outside input; read their steps for the break. That it knows no way is never
a break.

## Expected result
Evidence relations in the role's result schema citing cell-local labels for the concrete break. An
indirect multi-hop call without disproving source, CPG/CFG, or build facts is `unresolved` (with a
targeted evidence request), never `contradicts`.
