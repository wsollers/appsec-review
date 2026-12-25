---
id: lead_red_failure_modes
version: 3
roles: ["red_team_analyst"]
requests_tools: ["find", "query_cfg_function", "query_code_graph", "query_codeql", "query_cpg_slice", "query_guard_dominators", "query_observations", "read_excerpt", "trace"]
max_tokens: 400
---
## Question
The package holds one or more admitted finding leads. Through the persona's likely failure modes, check
whether each reported location matches one of those concrete patterns, and whether the same
weakness has a different, more precise affected construct nearby in the package.

## Expected result
Zero or more proposals in the role's result schema with per-predicate evidence that names
cell-local labels. Do not restate the lead's reported severity as evidence.
Account for every lead on the package menu exactly once: a claim's `leads`, `no_claim` with what you
checked (never a statement that it is safe), or `blocked` with the named gap. Each proposal names its security
consequence from the closed vocabulary and its preconditions from the closed precondition
vocabulary. Label every taint hop by its basis: a hop resting on an accepted tool path, an accepted
graph fact, or source-mapped analysis cites it; an inferred hop stays a hypothesis, paired with an
evidence request and a gap.
