---
id: lead_red_stack
version: 4
roles: ["red_team_analyst"]
requests_tools: ["find", "query_build_security", "query_cfg_function", "query_cpg_slice", "query_input_routes", "query_sanitizer_readiness", "query_sca_reachability", "read_excerpt", "trace"]
max_tokens: 420
---
## Question
The package holds one or more admitted finding leads. Through the stack profile lens, decide whether each
reported location is a real weakness in this runtime, framework, and build: which idiomatic
mechanism should apply here, is it present on this path, and does a stack-specific pitfall make
the reported behaviour reachable? For C/C++ code, `query_input_routes` gives the known ways of
outside input to the location; that there is none does not rule a lead out.
For a dependency or artifact advisory lead the package carries
advisory context from pinned feeds (NVD CVSS vector and weakness ids, CISA KEV listing, EPSS
percentile, OSV fixed versions). Treat it as reference context about the advisory: establish the
resolved version and any reachable use of the affected API from target evidence.

## Expected result
Zero or more proposals in the role's result schema. For every proposal, give per-predicate
evidence that cites cell-local labels from the package or this cell's retrieval transcript.
When a lead does not hold in this stack, propose nothing for it and state which stack fact rules it out.
Account for every lead on the package menu exactly once: a claim's `leads`, `no_claim` with what you
checked (never a statement that it is safe), or `blocked` with the named gap. Each proposal names its security
consequence from the closed vocabulary and its preconditions from the closed precondition
vocabulary. Label every taint hop by its basis: a hop resting on an accepted tool path, an accepted
graph fact, or source-mapped analysis cites it; an inferred hop stays a hypothesis, paired with an
evidence request and a gap.
