---
id: persona_sweep
version: 3
roles: ["hypothesis_hunter"]
requests_tools: ["find", "query_build_security", "query_call_paths", "query_cfg_function", "query_cpg_slice", "query_doc_drift", "query_engineering_signals", "query_hotspots", "query_input_routes", "query_sca_reachability", "query_threat_boundaries", "read_excerpt", "search", "trace"]
max_tokens: 400
---
## Question
Review this unit as the assigned specialist. Using the persona's coverage and likely failure
modes, look for the weaknesses that specialist would expect in a unit with these tags and this
stack. For C/C++ code, `query_input_routes` shows where outside input enters the unit and how it gets here. No known
route is no reason to skip code.
When `M*` (`peelf_dissection`) rows appear in the package view or via `query_build_security` /
`find` on `binary_function`, cross-check C/C++/native stack buffer capacities (`local_buffers`),
`stack_frame_bytes`, `has_stack_canary`, and compiled `dominating_guards` against source checks
(catching `-O2` UB-elided checks or verifying surviving bounds guards).

## Expected result
Zero or more hypotheses in the role's result schema with per-predicate evidence that names
cell-local labels. Known claims in the task input are not re-reported. Finding nothing is a
valid result and never a statement that the unit is free of defects.
Account for every lead on the package menu exactly once; not developing a lead is never a
statement that it is safe. Each hypothesis names its security consequence from the closed
vocabulary. Label every taint hop by its basis: a hop resting on an accepted tool path, an accepted
graph fact, or source-mapped analysis cites it; an inferred hop stays a hypothesis, paired with an
evidence request and a gap.
