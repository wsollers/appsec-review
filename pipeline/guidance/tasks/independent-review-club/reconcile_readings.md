---
id: reconcile_readings
version: 9
roles: ["club_team_lead"]
requests_tools: ["find", "query_artifacts", "query_build_security", "query_call_paths", "query_cfg_function", "query_code_graph", "query_codeql_neighborhood", "query_cpg_slice", "query_guard_dominators", "query_syntax", "query_threat_boundaries", "read_excerpt", "resolve_evidence", "trace"]
max_tokens: 680
---
## Question
Compare `outside_in_observation` and `inside_out_observation` directly against `module_source_excerpts`, `module_dfd_threat_boundaries`, `asvs_mitre_crosswalk`, and (when present) `module_binary_dissection` (skip unused `area_entities` rows; call
`query_code_graph`, `query_guard_dominators`, `query_cfg_function`, `query_cpg_slice`,
`query_call_paths`, `query_syntax`, `query_codeql_neighborhood`, `query_threat_boundaries`,
`query_build_security`, `query_artifacts`, `find`, `read_excerpt`, `trace`, or `resolve_evidence`
only if needed).
1. Exclude false-positive and fixed functions enforcing a dominating check backed by a `guard_fact`
   or `range_fact` (`query_code_graph`), safe parameterized API (`snprintf` with checked result,
   bound SQL parameters, argv array without option injection), constant format/command literal,
   canonical path prefix check (`realpath` + prefix match), mutex lock, or caller-ownership check on
   all incoming paths. When `module_binary_dissection` is present, cross-check C/C++/native
   functions against compiled `local_buffers`, `stack_frame_bytes`, `has_stack_canary`,
   `dominating_guards`, and `decompiled_pseudo_c` to catch UB-elided checks or confirm surviving
   assembly guards, citing the `A*` `binary_function` label alongside source labels. When
   `embedded_blue_challenges` is supplied, drop any `prior_propositions` entry whose `contradicts`
   critique proves a dominating check, safe API, or sink-attribution mismatch in
   `module_source_excerpts`; retain entries with `lead_position`: `"disagrees_proceed"` or
   `"agrees_narrowed"` when Blue's check does not dominate all paths.
2. For each distinct function/sink in `module_source_excerpts` where implemented behavior diverges
   from required safety invariants, emit one brief factual `neutral_predicate` in `propositions`
   (1-2 sentences; never defer source-verified divergences to `unresolved_missing_evidence` over
   absent runtime logs).

## Expected result
Emit one compact `appsec-review/club-lead-reconciliation/1` object (`reconciliation_summary` under
1000 chars):
- Set `outcome`: `"propositions_emitted"` whenever one or more construct-level divergences exist in
  `module_source_excerpts` (up to 12 `propositions`, one per distinct vulnerable function/sink).
- Each proposition's `affected_entities` MUST cite the specific function `symbol` or `sink_site`
  label (never bare `source_file` alone), and `citations` MUST cite up to 8 matching `entry_point`,
  `dataflow_path`, `sink_site`, `guard_fact`, `range_fact`, `binary_function`, and `symbol` labels.
- Set `outcome`: `"no_claim"` when all inspected functions enforce dominating checks.
