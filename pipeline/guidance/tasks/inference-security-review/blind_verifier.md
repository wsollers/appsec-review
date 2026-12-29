---
id: blind_verifier
version: 4
roles: ["independent_verifier"]
requests_tools: ["find", "query_build_security", "query_call_paths", "query_cfg_function", "query_code_graph", "query_cpg_slice", "query_guard_dominators", "query_syntax", "read_excerpt", "resolve_evidence", "trace"]
max_tokens: 850
---
## Question
For the neutral hypothesis and `affected` constructs in the task input, independently verify every
required predicate against `module_source_excerpts` (when supplied) and `area_entities` (using
`find`, `query_build_security`, `query_call_paths`, `query_cfg_function`, `query_code_graph`,
`query_cpg_slice`,
`query_guard_dominators`, `query_syntax`, `read_excerpt`, `resolve_evidence`, or `trace` if not
already inline). Try to disprove the hypothesis first: look for the check, the broken path or the safe
operation that makes it false, and answer `supports` only for what survives that attempt.
1. Cite specific construct and graph-fact labels from `area_entities` (never bare `source_file`
   labels alone): `sink_site` or `symbol` for `affected_construct`; `entry_point`, `dataflow_path`,
   or entry `symbol` for `attacker_input_control`; `dataflow_path` or call-chain `symbol` for
   `source_to_sink_reachability`; `guard_fact` or `range_fact` (`query_code_graph`) for numeric
   `missing_or_ineffective_guard` (or the unguarded handler `symbol` for non-numeric authn, authz,
   crypto, path, command, or race predicates); `build_action` or manifest construct for
   `configuration_enables`.
2. Check carefully for mitigations and fixed-code patterns: dominating check backed by a
   `guard_fact` or `range_fact` (`query_code_graph`), safe bounded formatting (`snprintf`),
   constant format/command strings, parameterized queries, `realpath` + canonical prefix checks,
   constant-time MAC comparison, caller-ownership enforcement, or dominating mutex locks. If an
   effective control holds on the path, answer `contradicts` citing that construct—never affirm
   `supports` on a mitigated function.
3. In each `why`, state what you read: quote the deciding code with its `file:line` for every step from
   the entry to the operation. Where the code of a step was not available to you, answer `unresolved` and
   name it under `missing`; never fill in code you have not seen.
When `M*` (`peelf_dissection`) rows appear in the package view or via `query_build_security` /
`find` on `binary_function`, cross-check C/C++/native stack buffer capacities (`local_buffers`),
`stack_frame_bytes`, `has_stack_canary`, and compiled `dominating_guards` against source checks
(catching `-O2` UB-elided checks or verifying surviving bounds guards).

## Expected result
One concise stance per required predicate in `appsec-review/verifier-compact/1` citing construct and
graph-fact cell labels (`supports` when verified unmitigated and reachable, `contradicts` when a
dominating check, safe API, or broken path disproves the claim, or `unresolved` when you cannot tell).
