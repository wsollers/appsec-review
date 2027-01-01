---
id: outside_in_reading
version: 6
roles: ["club_outside_in_reviewer"]
requests_tools: ["coverage", "find", "query_artifacts", "query_build_security", "query_ci_configuration", "query_code_graph", "query_dataset_inventory", "query_input_routes", "query_precomputed", "query_syntax", "query_threat_boundaries", "read_excerpt", "resolve_evidence", "search", "trace"]
max_tokens: 600
---
## Question
Summarize the expected behavioral specification for every file, public function, route, and manifest
in `module_source_excerpts` and `module_dfd_threat_boundaries` for the assigned area and `outside_in_question` (using
`query_threat_boundaries`, `query_precomputed`, `query_code_graph`, `query_syntax`,
`query_ci_configuration`, `query_build_security`, `query_artifacts`, `query_dataset_inventory`,
`query_input_routes`,
`coverage`, `find`, `search`, `read_excerpt`, `trace`, or `resolve_evidence` only when additional
context beyond `module_source_excerpts` is needed). Document each operation's expected caller
identity and owner isolation, signed or protected fields, input length/type/path/command constraints,
synchronization expectations, and workload privileges, noting where comments or tests check status
only. For C/C++ code, `query_input_routes` tells where outside input enters and how it gets here; state for
each such operation what it has to expect from that input. No known route does not mean that no input arrives.

## Expected result
Emit one `appsec-review/club-reviewer-observation/1` object (`direction`: `"outside_in"`, keeping
`prediction` under 1800 chars and `observation_summary` under 3600 chars) documenting the expected
behavioral contracts across `source_paths`, citing construct-level cell labels (`symbol`,
`entry_point`, `sink_site`, `ast_node`, `source_span`, `build_action`, at most 48 labels),
`strongest_counterevidence`, `counterevidence_citations`, and `uncertainty_and_limits`, with
`missing_fact` and `missing_supplier` set to `null` when `module_source_excerpts` is present.
