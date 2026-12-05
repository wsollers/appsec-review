---
id: select_and_frame_area
version: 1
roles: ["club_team_lead"]
requests_tools: ["coverage", "find", "query_code_graph", "query_dataset_inventory", "query_engineering_signals", "query_precomputed", "query_threat_boundaries", "read_excerpt", "search"]
max_tokens: 550
---
## Question
From the neutral component board in the task input, select one available component area?including
untagged first-party areas, which remain first-class review targets rather than safe exclusions?and
frame discrete outside-in and inside-out investigation questions without preselecting a weakness.
Inspect dataset availability (`query_dataset_inventory`, `coverage`), DFD boundary crossings
(`query_threat_boundaries`), structural context (`query_code_graph`, `query_engineering_signals`,
`query_precomputed`), and bounded source context (`find`, `search`, `read_excerpt`) only as needed
to ground the framing.

## Expected result
Emit one `appsec-review/club-lead-selection/1` object with `area_id`, an explicit
`selection_reason` grounded in component ownership, boundary exposure, or untagged coverage need,
`shared_boundaries_noted` naming adjacent areas or DFD boundaries that touch the component, a
concrete `outside_in_question` testing promises/contracts/DFD expectations/test assertions, and a
concrete `inside_out_question` testing actual implementation, control/dataflow structure, build
bindings, and compiled or binary behavior.
