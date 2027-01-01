---
id: select_and_frame_area
version: 7
roles: ["club_team_lead"]
requests_tools: []
max_tokens: 500
---
## Question
From `available_areas` in the task input, select one component area (treating untagged first-party
areas as priority review subjects) and frame paired **specification-versus-implementation
characterization questions** covering the files in `source_paths`:
- `outside_in_question`: Ask what interface contracts, caller identity and ownership rules, signed
  or protected fields, input/size/path formatting expectations, and configuration scope apply to the
  files in `source_paths`.
- `inside_out_question`: Ask how each function and script in `source_paths` processes parameters,
  conditional checks, buffer/size arithmetic, external library/command/query/path calls, signed
  fields, ownership predicates, and synchronization in the implementation.

An area's `outside_input` says where outside input is known to enter it, or the nearest known route to
it. Prefer areas close to outside input when nothing else decides, and use it to frame the outside-in
question. An area without a known route is not shown to be out of reach: never pass it over for that.

`same_source` says that another area has the same source lines. Then ask also what a difference in
compiler defines or callers changes in this area.

## Expected result
Emit one `appsec-review/club-lead-selection/1` object with `area_id`, concise `selection_reason`,
`shared_boundaries_noted` (at most 8 items), `outside_in_question` (under 800 chars), and
`inside_out_question` (under 800 chars).
