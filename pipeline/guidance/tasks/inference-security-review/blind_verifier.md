---
id: blind_verifier
version: 7
roles: ["independent_verifier"]
requests_tools: ["find", "query_build_security", "query_call_paths", "query_cfg_function", "query_code_graph", "query_cpg_slice", "query_guard_dominators", "query_input_routes", "query_syntax", "read_excerpt", "resolve_evidence", "trace"]
max_tokens: 1400
---
## Question
For the neutral hypothesis and `affected` constructs in the task input, independently verify every
required predicate against `module_source_excerpts` (when supplied) and `area_entities` (using
`find`, `query_build_security`, `query_call_paths`, `query_cfg_function`, `query_code_graph`,
`query_cpg_slice`,
`query_guard_dominators`, `query_input_routes`, `query_syntax`, `read_excerpt`, `resolve_evidence`, or `trace` if not
already inline). Try to disprove the hypothesis first: look for the check, the broken path or the safe
operation that makes it false, and answer `supports` only for what survives that attempt.
`source_lines` holds the claimed functions and code named as missing before, `calls_around_the_claim`
their callers and callees, `route_from_untrusted_input` the known way from outside. A `possible` entry
may not happen; one that is not listed may still exist. `query_input_routes` gives more such ways for C/C++ code. That
it knows none is never a reason for `contradicts`.
Read any other code you need with `read_source`: lines of a file, the function around a line, or a name
with its definition and all its uses. It also has the code where graph and syntax tools have nothing.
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
   the entry to the operation. Where `read_source` did not have the code of a step either, answer
   `unresolved` and name its file and lines or its function under `missing`; never fill in code you have
   not seen.
4. The check may be far from the claimed code. For each value the claim depends on (size, index, count,
   offset, pointer, state) answer in `why`: where does it enter the program, what checks it there, and does
   EVERY path to the claimed code pass that check, with the value unchanged in between?
   `where_the_value_is_checked` lists what a search found: `checks` that leave or limit, comparisons, code
   that sets the value and code that reads it from raw data. It is not complete; without it, look yourself.
   - A check elsewhere prevents this: answer `contradicts` only with the check's `file:line` and the lines
     of every path from it to the claimed code. A writer, caller or entry point that you have not seen may
     go around the check: then do not answer `contradicts`.
   - Code you cannot read (not shown, generated, in no index, under `not_known`): answer `unresolved` only if
     it could decide this claim and the source you have gives a concrete reason, such as a call there that
     checks this value; name both under `missing`. A header or file that nobody can read is no reason by
     itself. `generated_code` marks generated code that you do have.
   - No such check: before `supports`, read each entry marked as not shown. Cite the `file:line` where the
     value enters and of the code that passes it on unchecked, and say why each listed check does not help.
When `M*` (`peelf_dissection`) rows appear in the package view or via `query_build_security` /
`find` on `binary_function`, cross-check C/C++/native stack buffer capacities (`local_buffers`),
`stack_frame_bytes`, `has_stack_canary`, and compiled `dominating_guards` against source checks
(catching `-O2` UB-elided checks or verifying surviving bounds guards).

## Expected result
One concise stance per required predicate in `appsec-review/verifier-compact/1` citing construct and
graph-fact cell labels (`supports` when verified unmitigated and reachable, `contradicts` when a
dominating check, safe API, or broken path disproves the claim, or `unresolved` when you cannot tell).
