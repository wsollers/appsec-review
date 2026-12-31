---
id: inside_out_reading
version: 9
roles: ["club_inside_out_reviewer"]
requests_tools: ["coverage", "find", "list_codeql_databases", "query_artifacts", "query_build_security", "query_call_paths", "query_cfg_function", "query_code_graph", "query_codeql_neighborhood", "query_cpg_slice", "query_debug_symbols", "query_engineering_signals", "query_guard_dominators", "query_input_routes", "query_sanitizer_readiness", "query_syntax", "read_excerpt", "resolve_evidence", "search", "trace"]
max_tokens: 580
---
## Question
Read `module_source_excerpts`, `module_dfd_threat_boundaries`, `asvs_mitre_crosswalk`, and (when present) `module_binary_dissection` directly for `inside_out_question` and write a brief, direct
function-by-function note (1-2 sentences per security-relevant function; skip trivial helpers and do
not exhaustively cross-match every `area_entities` row; call `query_code_graph`,
`query_guard_dominators`, `query_cfg_function`, `query_cpg_slice`, `query_call_paths`,
`query_syntax`, `trace`, `list_codeql_databases`, `query_codeql_neighborhood`,
`query_debug_symbols`, `query_build_security`, `query_sanitizer_readiness`, `query_artifacts`,
`query_engineering_signals`, `query_input_routes`, `coverage`, `find`, `search`, `read_excerpt`, or `resolve_evidence`
only if needed). Note each function's inputs, sensitive operations, and presence or absence of
conditional checks/locks (citing matching `guard_fact` or `range_fact` labels via
`query_code_graph` for numeric checks). For C/C++ code, read first what `query_input_routes` shows outside input
to reach; no known route does not mean that no input arrives. When `module_binary_dissection` is present, cross-check
C/C++/native functions against compiled `local_buffers`, `stack_frame_bytes`, `has_stack_canary`,
`dominating_guards`, and `decompiled_pseudo_c` to catch UB-elided checks or confirm surviving
assembly guards, citing the `A*` `binary_function` label alongside source labels.

## Expected result
Emit one compact `appsec-review/club-reviewer-observation/1` object (`direction`: `"inside_out"`,
`prediction` under 500 chars, `observation_summary` under 1800 chars, citing up to 16 directly
relevant labels from `area_entities`), `strongest_counterevidence`, `counterevidence_citations`, and
`uncertainty_and_limits`, with `missing_fact` and `missing_supplier` set to `null`.
