---
id: outside_in_reading
version: 1
roles: ["club_outside_in_reviewer"]
requests_tools: ["coverage", "find", "query_artifacts", "query_build_security", "query_ci_configuration", "query_dataset_inventory", "query_precomputed", "query_syntax", "query_threat_boundaries", "read_excerpt", "resolve_evidence", "search", "trace"]
max_tokens: 600
---
## Question
Perform the sealed initial outside-in reading for the assigned component area and
`outside_in_question` in the task input. Start strictly from user-visible and operator-visible
promises: documentation, API and schema contracts (`find`, `search`, `read_excerpt`,
`query_syntax`), component ownership and lifecycle rules (`query_precomputed`,
`query_dataset_inventory`, `coverage`), DFD boundary expectations (`query_threat_boundaries`), CI
and build configuration (`query_ci_configuration`, `query_build_security`, `query_artifacts`), and
test assertions (`trace`, `resolve_evidence`). Treat contracts, DFD arrows, and presence-only or
status-only tests as statements of intent rather than proof of enforcement; for example, a
published contract promising UTC receipt timestamps cannot settle runtime behavior when the
revision-matched build binding that selects the formatter is absent.

## Expected result
Emit one sealed `appsec-review/club-reviewer-observation/1` object with `direction` set to
`"outside_in"`, a concrete behavioral `prediction`, `observation_summary`, cell-local `citations`,
`strongest_counterevidence`, `counterevidence_citations`, and `uncertainty_and_limits` stating what
available promises and tests cannot establish. When a deciding fact such as an unpinned build or
link binding is absent from the slice, populate `missing_fact` and `missing_supplier` naming the
exact artifact and producer instead of inferring behavior; otherwise set both to `null`.
