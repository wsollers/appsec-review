---
title: "Code-graph index"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_clang_static_analysis", "job_code_graph_index", "job_codeql_analysis", "job_cpp_compiled_analysis", "job_cpp_symbol_index", "job_review_data_indexing", "job_review_prioritization", "job_security_tagging", "job_tree_sitter_ast"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Code-graph index

`job_code_graph_index` turns the accepted CodeQL graph exports into the `graph` retrieval index
that `query_code_graph` serves. Current behavior is summarized in
[code intelligence](../architecture/code-intelligence.md) and the
[canonical job page](job_code_graph_index.md); the original D4 decision remains in the historical
[design record](../architecture/code-graph-precomputation.md).
The job runs no analyzer and reads no target tree beyond the source files the
accepted CodeQL plan names, each verified against its accepted SHA-256.

## Inputs

| Input | Where it comes from | How it is verified |
|---|---|---|
| Per-scope export records | `outputs["execution.scopes"].graph_export_artifact` in the accepted `job_codeql_analysis` result (`appsec-review/codeql-graph-exports/1`), not the compact handoff output projection | The artifact, the result and the plan must be bound to the accepted handoff by path and SHA-256 |
| Raw exports | `out/codeql_graph_export/<scope>/` of the accepted `job_codeql_analysis` attempt | `export-manifest.json` must equal the manifest identity bound to the accepted handoff, then `codeql.runtime.load_graph_exports` checks every file. The CodeQL job's own `export-checkpoint.json` is never read |
| Scope files | The accepted CodeQL plan (`plan.inventory`) | Bytes are read from the target root and must match the planned SHA-256 |
| clangd, LLVM IR, Clang AST and tree-sitter shards | `analysis` shards of `job_cpp_symbol_index` (`clangd-*`), `job_cpp_compiled_analysis` (`branch` `ir` and `ast`) and `job_tree_sitter_ast` (one per component, build unit and language; the `tree-sitter-coverage-*` shard is not a producer), from the accepted manifest or, when the `job_codeql_analysis` manifest rewrite dropped them, from those jobs' own accepted handoffs (`restored_secondary` in the load output) | Accepted manifest verification; a restored shard's handoff manifest is re-verified and the shard must be produced by that handoff's job |
| Compiled files of a native scope | `src.zip` of the scope's published CodeQL database, with `source_coverage` in the CodeQL `summary.json` | The archive's file counts must match `source_coverage`. A missing or mismatched archive makes build membership unknown for the scope and records a gap; it never fails the job |
| Source dispositions | `settings.source_dispositions`, the review's T-165 table frozen into this job by the loader (`config/first_party.py`) | A table that differs from `jobs.job_inference_security_review.settings.source_dispositions` fails loading |
| CodeQL observations | Accepted `observations` shards `codeql-<language>-<scope>-*` | Accepted manifest verification |
| Prioritization flow steps | Accepted `priority` shards of `job_review_prioritization`, when present | Accepted manifest verification |
| Catalog and columns | Supplied `rules/codeql-graph-export/catalog.json` and `columns.json` | Catalog shape and export contracts are checked; the catalog release must match frozen `review_policy.releases.graph_catalog`. Missing bound configuration or a contradictory release fails. Reuse requires declared graph catalog, columns, normalizer and validation releases, not fresh customer-evidence hashes of supplied files. |

Each clangd, IR, AST and SVF shard describes one build and serves exactly one CodeQL scope: the scope
whose planned files hold most of the shard's located paths, with ties broken by scope id. A tree-sitter
shard describes source text and depends on no build, so it serves every C/C++ scope that plans one of its
files: when a target is compiled into two databases, both are checked against the same syntax. Each scope
publishes its own facts, relations and coverage, so per-scope counts such as `agree` and `secondary_only`
count a shared file once per scope. A shard that matches no planned file, or has no located rows, still
gets at most one owner, by its declared scope, build unit or project root.

A scope that has facts but no shard to check them is `not_covered` and says so, in the `call_site` row and
the job's gaps. Both gaps name the language, the number of facts and the reason:

| Gap | Meaning |
|---|---|
| `no_secondary_index` | No clangd, IR, AST, tree-sitter or SVF shard was assigned to the scope |
| `no_tree_sitter_index` | A C/C++ scope with calls got no tree-sitter shard. It can have other shards |

Call matching supports C and C++ only. Tree-sitter shards of another language are never assigned, to a scope
of their own language or of any other, and such a scope carries `no_secondary_index`. A language needs
its own matching rules first: class instantiation and chained calls in Python, unresolved indirect calls in
JavaScript, delegates and dynamic calls in C#, and calls outside a function, which the Python and
JavaScript exports leave out.

On smoke-cpp run `2026-11-14-0005` no shard was assigned at all: the clangd job had indexed nothing
because `job_cpp_compiled_analysis` marked the only build unit `BLOCKED_BY_COMPILE` on a single
low-confidence build-output heuristic gap (a build that completed with named gaps is usable since
T-5016, as the CodeQL planner already treated it), the Clang AST and IR shards were empty for the same
reason, and the three populated tree-sitter shards were not a producer. Tree-sitter now is one
(`graph-cross-check/1`, producer `tree-sitter`): a CodeQL `call_site` whose exact span equals a syntax
`call_expression` agrees when the written callee name matches, is `partial` when the written text
differs (syntax resolves nothing, so it never contradicts), and a syntax call in a file CodeQL covers but
at a span CodeQL reports no call for becomes a bounded `secondary_only` fact.

In C and C++ CodeQL often locates a call at the callee name alone (`Name` in `obj.Name()`), where
Tree-sitter locates the whole expression. Such a call agrees with the one syntax call whose callee name is
written at that position and equal (method `tree-sitter-callee-name-position`); it never matches a call it
is only an argument or a receiver of. Two calls have no callee name in the source and are `not_covered`,
with the reason named, when another name is written at their span: a constructor, destructor, conversion or
operator call the compiler inserts, and a named function a macro expands to. The second is inferred: C++
calls a named function only by writing its name, so a different name must be a macro. The call stays
`partial` when the written name is itself a function the scope calls and no source in the scope defines it
as a macro, and when CodeQL resolved a function pointer.

The syntactic C++ models (`graph-syntactic-models/1`) record a `remote` HTTP entry point only on evidence in the
same file. A route call such as `svr.Get("/path", handler)` needs a receiver declared or constructed as an HTTP
server, or a handler that takes the framework's request type. A framework type or function written without its
namespace counts only when the file names that framework. A server declared in another file, with a handler
whose parameters do not name the request type, is therefore not found.

### Build membership

A CodeQL plan lists every source file under a scope's root, so two builds of one tree plan the same files.
For a native (C/C++) scope, the syntactic models therefore check each file against the files that build
really read: the sources and headers CodeQL stored in the scope's database. Folder and platform names are
never used, and paths match across Windows and Linux separators and letter case. Each syntactic entry
point, sink and path of a native scope carries `result.build_membership`:

| Value | Meaning | Fact |
|---|---|---|
| `compiled` | The build compiled the file or included it as a header | Directly eligible. `build_unit_id` is the plan's build unit; it is `null` for an imported database, whose plan entry names only the database |
| `not_compiled` | No record that this build read the file | Kept, with `build_unit_id: null`, `coverage_status: partial`, a `not_compiled_by_build` gap and `direct_eligible: false`. These facts take what is left of the per-family limit after the others |
| `unknown` | The scope has no usable record of compiled files | Eligible as before |

The coverage row of a family with such facts is `partial`, and the row and the job's gaps give the number:
`syntactic_not_compiled` (also a count on the row) or `build_membership_unknown` with the reason.

A native syntactic fact has one producer, so its `cross_check.state` is `not_covered`, never `agree`.
Facts from CodeQL, and all facts of Python and JavaScript scopes, are unchanged.

## First-party scoping

The graph producers spend their budgets on first-party code first and keep every exclusion as a count
(T-5016). `job_tree_sitter_ast` orders each scope's files first-party first before chunking and the
container's per-scope node budget; a vendored file the budget did not reach is counted in
`counts.dispositions.excluded_files`, never a gap. `job_cpp_symbol_index` admits symbols first-party first
under `max_symbols_per_scope` (`symbols_by_disposition`, `excluded_symbols_by_disposition`; only a
first-party exclusion is the `clangd symbol limit reached` gap). `job_codeql_analysis` still builds the
database over the whole unit, so calls into vendored code resolve, but query results located in a
non-first-party file are counted per query (`excluded_results`) and not published. This job's
`normalize.scopes` drops facts located in non-first-party files with per-family `excluded_<disposition>`
counts on the coverage row: a path survives when its source or its sink is first-party and keeps that
sink site as its boundary, and every function `symbol` stays so a first-party call into vendored code
keeps its callee. The disposition table is part of each scope's checkpoint identity, and so is a native scope's
build membership record.

## Graph quality scorecard

`acceptance.publish_handoff` writes `graph-quality-scorecard.json`
(`appsec-review/graph-quality-scorecard/1`, closed schema
`docs/schemas/graph-quality-scorecard.schema.json`, dataset `code_graph_scorecard`) and a one-screen
`graph-quality-scorecard.txt` beside `code-graph-summary.json`. Per scope it lists every first-party
function that has a source location once with its call edges by cross-check verdict (`agree`, `disagree`, `partial`, `not_covered`
= CodeQL only, `secondary_only`) and the producers that agreed; every dataflow path with its endpoints,
classes, direct eligibility and SARIF correlation state (`bridged`, `partial`, `uncorrelated`); the
code flows that found no path (`correlation.broken`, split in `broken_code_flows` into rules the graph
does not model and real mismatches); sink classification coverage with the unclassified APIs; the cross-check producers
attached; and the first-party exclusion counts. The report renders the text in its coverage section
(`reporting/graph_quality.py`). It is a measurement of the published graph, never evidence about the
target. [Smoke runs](test-targets.md#smoke-runs) says how to read it.

Function and path detail arrays are bounded samples (5,000 functions and 1,000 paths per scope).
Functions on a dataflow path come first, then those with a source, then those with the most sinks, then
those with the most calls. A function without a source location is never listed or counted as
first-party; `functions_without_location` counts it, and its calls are under `call_sites.unattributed`.
Run totals count all analyzed functions and eligible paths, not just displayed rows; the
`functions_omitted` and `paths_omitted` counts describe display omissions.
SARIF correlation requires monotonically ordered step matches, including endpoints. An exact span
found earlier in a candidate path does not corroborate a reversed scanner trace. Integer range
bounds are parsed as integers directly, including values outside binary floating-point precision.

## Alternate graph context

The optional `analysis/alternate-cpg` shard is a context projection, not a replacement for the
primary graph's admissibility rules (T-5098/T-5099).

- `enabled=false` bypasses input harvesting and synthesis and publishes an empty shard with an
  explicit disabled gap. Primary graph work is unaffected.
- Tree-sitter fallback consumes the actual normalized `syntax`, `grammar_native_type`, `cfg`,
  `cfg_nodes` and `cfg_edges` fields. Distinct CFG node identities remain distinct even when
  they refer to one AST location. Scope dispositions and CFG artifact references come from the
  declared `tree_sitter_acceptance` dataset (`appsec-review/tree-sitter-ast/1`), not inline handoff
  fields: the runner projects those fields out. The consumer verifies the pinned producer's
  `accepted-tree-sitter-ast.json` reference, attempt path, bytes and target snapshot before reading
  dispositions, retaining a typed summary read receipt alongside shard and CFG receipts. Missing or
  malformed acceptance metadata fails; a valid scope without CFG artifacts remains a named
  `tree_sitter_cfg_unavailable` coverage gap.
- A function is an entry point (`is_entrypoint`) when an entry point fact, a CodeQL source or a route
  signal lies in it, or when its declaration says so. For C and C++ only the names a runtime or the
  operating system calls count as such a declaration (`main`, `wmain`, `WinMain`, `wWinMain`,
  `DllMain`, `DriverEntry`), outside any class or namespace. A name such as `OpenAction` or `MapView`
  is as often editor or UI code. HTTP handlers get the mark from the tree-sitter entry point facts,
  which require server evidence in the source. Other languages keep their framework name conventions.
  `entrypoint_sources` names the evidence: `codeql_entry_point`, `syntactic_model_entry_point`,
  `framework_route` (route signal), `syntactic_entrypoint` (name or decorator only) or one of the
  `declared_*` labels below.
- Functions the operator lists in `[declared_entry_points]` ([job tuning](job-tuning.md)) are entry points
  too. The label says how the entry describes them: `declared_entry_point`; `declared_local_entry_point` for
  `sender = "local_user"`; `declared_possible_entry_point` for `certain = false`. The last two aren't remote
  input. The node's `declared_entry_points` holds the entry's position in the list (from 0), definition
  line, `sender`, `certain` and tainted parameter; a stored path that starts there repeats the strongest as
  `declared_entry`. The graph uses the same name and path rules as security tagging, but marks every
  overload that fits. It also marks a definition in a class body if the graph has the function. Lambdas and
  constructors with an initialiser list aren't found. A function in a file no build compiled isn't marked,
  but counted in the gap below. An entry without any function is the gap
  `alternate_cpg_declared_entry_point_unresolved: declared_entry_points.entries[N]: <reason>`; the job goes on.
- The `ingress` and `public_api` signals of `job_review_prioritization` count as route signals except in
  C and C++. There they mean a call such as `fgets` or `getenv`, or a declaration in a header, and make
  no entry point. They stay in the priority index. An explicit route still counts.
- A tree-sitter entry point in a file no build compiled (`build_membership: not_compiled`) marks
  nothing here unless another scope's build compiled that file. The gap
  `alternate_cpg_entry_points_not_compiled` counts them; the facts stay in the primary graph.
- The same holds for a C or C++ function with a program entry name or a route signal. The function stays
  in the graph, and the gap `alternate_cpg_entry_functions_not_compiled` counts those that no other
  evidence marks. A file counts as not compiled only when every native scope that plans it has a compile
  record without it. If one of these scopes has no usable record, for example because its database
  failed, membership is unknown and the function is marked as before.
- Stored paths are candidates: they show that a sink can be reached from the start, not that data an attacker
  controls gets there. They follow calls and the steps of data flows that a tool found between two functions.
  A step goes into a called function or back to the calling one. `flow_direction` of the `TAINT_STEP` edge says
  which: `call`, `return`, `both`, or `unknown` when neither function calls the other, for example with a global
  or a callback. It is what the flow's producer states for the step, or else what the `CALLS` edges between the
  two functions say; calls known by name alone count only without a better one. CodeQL's export also calls a step
  through a global a `return`.
- A path returns to callers only before its first call. After a call, a return could only lead back to the
  function that made it, so a path over another caller describes no run and is not stored. `path_kind` says what a
  path is worth: `calls` (each function calls the next one), `returns_first` (the start hands data back to a
  caller, which goes on to the sink; the start itself doesn't call it), or `unproven_flow` (a step of unknown
  direction or into a closure, so nothing says that the path can happen). An unknown step counts as a call and is used only where
  no better one exists. The gap `alternate_cpg_flow_direction_unknown` counts these steps. Paths stored
  before these fields existed have no `path_kind` and can contain reversed steps. `query_call_paths` applies the
  same rules, also to such older graphs, where it works out the directions from the calls.
- Paths follow the `REFERENCES` edge with the subtype `lambda_defined_in`, from a function to a closure that it
  defines. The hop keeps this kind and subtype and is no call: the closure may run later, elsewhere or never. Paths
  follow no other reference.
- The tier of a path is that of its weakest step, and only a path of exact steps is `exact`. The first path of each
  start is one of known steps if it has one within the hop limit, also if a shorter one exists: known means no call
  linked by name alone (`name_only` in the edge's evidence), no return and no `unproven_flow` step.
- A call is a sink by its name only if the name is that of a specific function, such as `strcpy`. Names that any
  class can have, such as `Execute`, `Start`, `Get` or `rand`, also need a receiver that names a database, a
  process or an HTTP client, or a language in which the plain name means that function. The receiver's type counts
  where CodeQL or the C++ facts know it. The gap `alternate_cpg_sink_name_without_evidence` counts the other calls
  and lists their most common names. They are not stored as sinks and were not assessed.
- For the C# database methods (`Query`, `Execute`, `ExecuteScalar` and their variants) the file itself can also give
  this evidence: the type it declares the receiver with, such as `SQLiteConnection`, or, where it declares none, a
  `using` of a database library. Such a `using` is not enough for `Execute`, because commands of a user interface
  have a method with that name too.
- For C and C++, `sql_execution.py` holds the one rule for calls that execute or prepare SQL. The call names, the
  modelled `sql_query` facts (and with them the `func:data:sql-query` tag) and the OWASP procedure for `V1.2.4` use
  it. The argument index of such a fact is null if the call doesn't show which argument is the query, as with the
  execution of a prepared statement.
- Two producers can store one function as two nodes, for example one with the calls and one with the sinks. A
  path search, stored or live, treats all nodes of one definition as one function: same file, language and name,
  overlapping lines, and qualified names that agree. Overloads, methods of other classes and a declaration in
  another file stay separate. The function is an entry point if one of its nodes is. Paths name one node per
  function; `edge_source_id` and `edge_target_id` of a hop give the nodes its edge really connects, if others.
- `alternate_cpg_declared_entry_without_path` names the declared entry functions that have no stored path, as many
  as fit, and counts the others. For them no path was found, which is no assessment of these functions.
- At most 2000 paths are stored (`max_precomputed_paths`, at most 5000). If all of them fit, all are stored.
  Otherwise the room is shared out in rounds: each start function that reaches a sink gets one path before any
  gets a second one, with one path for each pair of start function and sink. The order in each round is:
  1. listed functions that are certain, those with a local sender last
  2. remote input that CodeQL or the syntax facts report
  3. other CodeQL entry points
  4. other source evidence, including listed functions that aren't certain
  5. name matches

  Starts in folders named `tools`, `scripts`, `tests`, `examples`, `samples`, `demos` or `benchmarks` (also in
  the singular) come after all others, and get at most a quarter of the room while the rest of the program has
  more sinks to show. A listed, certain function keeps its place wherever it is. If the room ends within one
  group, it is split evenly by sender, language and folder. Each start chooses from the 64 sinks it finds first and
  takes the one whose function, then file, has the fewest paths so far, so a helper that everything uses, such as a
  log or an allocation, does not fill the list. The gaps `path_limit`, `start_path_limit`,
  `work_limit`, `hop_limit` and `alternate_cpg_paths_not_followed` count what was left out.
  `query_call_paths` lookups keep location order and their own limits, see
  [the lookup's rules](#alternate-graph-lookups-by-path).
- Every class of sinks, which is a language with a `sink_class`, gets a stored path before the classes that have
  one get more, if any start reaches it within the hop limit (14 calls, setting `alternate_cpg.max_hops`). The job finds the nearest start of each sink in one
  search from all starts, without a work limit, so common sinks can't hide a rare class. Paths of known steps come
  first, and tools and tests only stand for a class that no other start reaches. A class then gets up to its share, a
  quarter of the room divided by the number of classes, from different starts and to different functions where
  possible. If the room is short, a class can take the place of a start's only path, for at most half of the room.
- `alternate_cpg_sink_class_without_path` names the classes that have sinks but no stored path, with the number of
  sinks and one of three reasons: no entry point leads to them in this graph, all ways need more calls than the
  limit, or there was no room. `alternate_cpg_sink_class_weak_paths_only` names those whose stored paths all have a
  step that is not known, such as a call linked by name only. Both give the fewest calls of any way to the class,
  also beyond the limit, and the fewest without such a step, so that a person can decide if a higher limit is
  worth it. They name as many classes as fit and count the others. None of these classes was assessed as safe.
- Tree-sitter calls follow [the rules below](#how-a-call-gets-its-target). A closure gets a `REFERENCES`
  edge with the subtype `lambda_defined_in` from the function that contains it. It says where the closure
  is written, not that it runs: it may run later, or never. Its tier is `syntactic_fallback`.
- clangd variable symbols stay non-call symbols. `REFERENCES` stays a reference; only `CALLS`
  contributes invocation reachability, and each available occurrence keeps its producer location.
  Missing occurrences, unresolved overloads and ambiguous enclosing/guard contexts are gaps.
- Canonical nested `result.caller` and `result.callee` identities determine calls. Each occurrence
  keeps its own location and guards; a caller/callee pair alone never merges two branch conditions.
  Original producer, coverage, cross-check and admissibility qualifiers survive projection and
  SQLite round-tripping. A resolution tier alone never makes a disputed edge exact.
- A syntactic sink in `finally` can execute in several CFG contexts at one source occurrence.
  Each `FN_TO_SINK` edge retains its context identity and guards, so guarded and unguarded paths
  remain distinct. The shared sink exposes only guards common to every context, joined by their
  original guard AST identity when available; these source-level guard anchors are not an
  arbitrary context's CFG node.
- Flat SARIF steps are grouped by flow/thread and ordered by ordinal. Unmapped steps break the
  projected chain rather than introducing a flow across missing evidence.
- Source hashes come only from accepted source locations/catalog rows. Original bytes, coordinates
  and backing metadata are retained. Line-only projections are ambiguous; absent identities
  publish no fabricated source location and carry `source_identity_unavailable`.
- Alternate JSONL files live under `out/alternate_cpg/<content-fingerprint>/` of the attempt; the
  SQLite name also uses a content fingerprint covering graph content, source identities and
  synthesis settings. Publication never unlinks a previously named SQLite shard.
- Indexed records retain the legacy JSON-string representation when it fits the index's existing
  sanitizer unchanged. Larger or redacted records use additive structured payload fields instead
  of truncated JSON strings. Any structural redaction/truncation is a named
  `alternate_cpg_projection_limited` gap and cannot retain an exact projected edge/path; the full
  portable JSONL artifact remains available. Readers accept both representations under the same
  declared schema version.
- Path traversal bounds are 1,024 visited states, 1,024 frontier states and 16,384 edge inspections,
  independent of configured path/hop limits. When the precomputed path search exceeds them, it searches
  each affected language again in groups of 16 entry functions, each group with that budget, up to
  262,144 states and 4,194,304 edge inspections in total. Lookups keep the single budget. Slice seeds obey the node bound; reaching depth,
  node, path or work bounds records cut metadata and named gaps. Counts describe unexamined
  branches, not a claimed count of all omitted complete paths.
- Slice admission follows breadth distance, path, source line and node identity before applying
  the node cap. A bounded candidate heap completes each breadth layer before admitting its
  ordered prefix. Growing a cursor's budget therefore extends the same result order, including
  traversal-discovered nodes, without duplicating or losing earlier rows. Existing node, frontier,
  edge-work and response caps remain unchanged.

The summary records synthesis cuts and publication gaps. Query adapters retain the most restrictive
saved `max_slice_depth` when composing accepted shards, check the query deadline during loading and
Python traversal, and forward cut gaps and truncation even when no path was found. Slice query
pagination cannot enlarge the traversal beyond 1,024 nodes. Legacy shards without saved limits
remain readable using the pre-existing query bounds; missing evidence qualifiers are never treated
as exactness.

### Alternate graph lookups by path

`query_call_paths` first searches all paths in location order, with one budget for each language. Common sinks and
helpers can use that up before a rare sink comes. If this search stopped early, or found nothing, a second search
asks for one kind of sink at a time: each language with a `sink_class` that the lookup allows, or the sinks that it
names. It grows an outline of calls from the sinks and from the starts until every way within `max_hops` must be in
it, then follows real edges with the path-direction rules above. It needs no field that older graphs lack.

- The first path to each kind of sink comes first, the languages in turn and short paths before long ones. The other
  paths follow in the order of the first search. An answer whose first search was complete and fits one page keeps
  that order.
- A path without a weak step (a call linked by name only, a return, or a flow of unknown direction) is preferred, also
  if it is longer. If there is only one with such a step, the answer has it with its low tier. If it is not known
  whether a better one exists, a gap says so.
- A gap for each of these reasons, before all other gaps, names the kinds of sinks without a path:
  `this graph has no way from these starts to these sinks`; `there is none of at most N calls`, with the length of the
  shortest way if it was found; `the search stopped at its limit, so it is not known if there is one`. Only the first
  two are results. None of them covers calls that the graph lacks. If other paths were found and no class was asked
  for, kinds without any way are not listed.
- The second search reads at most 32,768 functions and edges for its outline, the edges of 1,024 functions, and the
  records of 4,096 calls. It gives each kind of sink a share, the rare ones first. Of a class with more sinks than
  its share it looks at some from all parts of the program, and then only a path that it finds counts, not its
  absence. It also stops when a quarter of the lookup's time is left, so that the paths found so far are not lost.

### How a call gets its target

If CodeQL, clangd or SCIP resolved the call at that place, the edge goes to their target and no name is
tried. This also holds when their target is outside the project, such as a library function.

Every other Tree-sitter call gets its target by the first of these rules that fits. The rule is stored as
`call_resolution` in the evidence of the `CALLS` edge and of the `ARG_TO_PARAM` edges that follow it. An edge
that a compiler producer also reports keeps that producer's evidence and has no `call_resolution`.

| `call_resolution` | The target is |
|---|---|
| `compiler` | the one a compiler producer named for this place |
| `qualified` | the function in the class or namespace written before the name; `std::` never leads to a project function outside `std` |
| `own_class` | a function of the calling function's class, or of its nearest base class that has one |
| `receiver_type` | a function of the class of the object: a parameter, local variable, field, cast, smart pointer, or the value of another call |
| `constructor` | a constructor, for `new X(...)`, `X(...)` and a declared variable; never a function that only has that name |
| `same_file` | a function of the same file |
| `free_function` | a free function in one of the enclosing namespaces |
| `name_only` | a function with the same name, and nothing else in the source supports it |

- C and C++ use all rules. Other languages use the own class, the written class or module, the same file
  and the name. A call on an object never leads to a free function in C++.
- A candidate that can't take the number of arguments is left out. Default values and variable argument
  lists count. An unknown number of parameters leaves nothing out.
- A candidate that no build compiles together with the calling file is left out when build membership is
  known for both files. So the Windows, Linux and other versions of one function don't compete.
- The limit of four applies last, and to different functions. Several nodes of one function, and all
  instances of one template, count once, and a call never gets two edges to the same function. A call that
  still has more than four gets no edge. `syntactic_call_candidates_omitted` counts those calls for each
  calling function, and `alternate_cpg_unlinked_calls` counts them all.
- `name_only` edges have `name_only: true` in their evidence and the tier `syntactic_fallback`. They are
  often right, but they are guesses: check the source before you rely on one. `alternate_cpg_name_only_calls`
  counts them.
- In `a.b().c()` the call is to `c`, and the return type written for `b` gives the class. If that type isn't
  known, the edge is `name_only`. A call whose text can't be split safely keeps the name that the syntax
  facts give.
- A route whose handler name fits functions in several files gets no guessed handler. `ambiguous_route_handler`
  names the route.

## Units

| Unit | Work |
|---|---|
| `load.accepted_inputs` | Loads and verifies the inputs above and computes each scope's checkpoint identity. It reuses every scope whose checkpoint and shards still verify. A changed export, export manifest or source is an `IntegrityError` that fails the unit |
| `normalize.scopes` | `graph.normalize.normalize_scope` for each scope that has to be rebuilt |
| `crosscheck.scopes` | `graph.crosscheck.cross_check` with only the scope's own secondary shards. Disagreements, `secondary_only` call sites and the two missing-index gaps make the scope's `call_site` row `partial` |
| `correlate.scopes` | `graph.correlate.correlate` with the scope's observations and the prioritization shard. Every broken flow becomes a named `dataflow_path` gap. The unit then publishes the shards and the scope checkpoint |
| `acceptance.publish_handoff` | Composes the graph shards and any restored secondary shards onto the current accepted manifest and replaces only this job's earlier shards. It fails if a shard the graph was built from has left the accepted set |

Intermediate fact sets pass between units as `out/code_graph_stages/<scope>-<stage>.json`.

`crosscheck.scopes` maps up to 2 GiB of each secondary shard into memory instead of reading it through
SQLite's small page cache, which read the same pages many times. Mapped pages appear in the process's
resident memory but are file cache that the kernel can reclaim. The calls of a tree-sitter shard that
several scopes use are read once and copied to a `syntax-calls-*` directory in the unit's directory,
about 700 bytes per call, which is deleted when the unit ends. Plan 1 to 2 GB of free disk for it on a
target with more than 100 GB of tree-sitter shards.

## Shards and coverage

The job publishes one `graph` shard, `graph-<scope_id>-<family>`, for each CodeQL scope and fact
family. CodeQL-export `symbol` entities ride in the `call_site` shard, and each relation goes in the
shard of its fact endpoint. The shard producer carries `job`, `unit`, `family`, `language`,
`scope_id`, `build_unit_id`, `rule` and `catalog_release`. Consumers select shards by these keys.

Every shard has one coverage row, `graph:<scope_id>:<family>`, with the section 7.4 state. A scope
whose export is `SKIPPED`, `FAILED` or `NOT_APPLICABLE` still publishes all seven shards. Each holds
only an `unavailable` row that names the export status and reason, and no entities, so the
inventory audit reports these shards as `unavailable` rather than missing.

## Producer neighborhoods

Beside the card the job publishes one `producer_neighborhood` shard per scope,
`graph-<scope_id>-producers`. It holds the flow (`ir_entity`), diagnostic (`tool_observation`) and
linked clangd `symbol` rows of the seeded Clang AST/IR, Clang-Tidy/Static Analyzer and clangd producers,
bounded per kind with `limit_reached` gaps, and each card carries
`producers: [{name, state, seeded, depth, gaps}]`. When a producer's own secondary shard was dropped by
the upstream selection, the job restores it from that producer's accepted handoff. A producer with no
accepted output is a `producer_not_run` gap. The shard also carries the `cpg` rows of an enabled Joern job.

## Analyzer sinks

`crosscheck.scopes` passes the accepted `clang-static` diagnostics to `graph.analyzers.apply_analyzer_sinks`
(rule `graph-analyzer-sinks/1`). A diagnostic whose check is in the reviewed check-to-sink-class table and
whose line lies inside an exact CodeQL `sink_site` of the same class adds `clang-static` as an agreeing
cross-check producer to that fact. Any other mapped diagnostic becomes an analyzer-only `sink_site` fact
(inexact, `partial`, never direct-eligible; at most 500 per scope, `analyzer_sinks_limit`). Unmapped checks
and unlocated diagnostics are counted in `analyzer_checks_unmapped` and `analyzer_diagnostics_unlocated`
gaps on the `sink_site` coverage row; the per-scope summary is under `cross_check.analyzer_sinks`. See
`docs/architecture/seeded-neighborhoods.md` section 9.

## Facts for the sinks of the alternate graph

Security tagging, the OWASP procedures, the threat model and the claim check read sinks as `sink_site` facts, not
as nodes of the alternate graph. CodeQL and the C++ and Python models write such facts before that graph is built.
The graph also finds sinks by the name of the call, in every language. After the graph is published, the job
(`graph_sinks.py`, rule `graph-sink-names/1`) writes a fact for each of its sinks that has none:

- The facts are in one more shard per scope, `graph-<scope_id>-sink_site-graph`. A file that no CodeQL scope plans
  gets the scope `syntactic-<language>`. They are written after the graph, so they add no node or path to it.
- They say how they were found: `basis` is `written_name`, `resolution_tier` is `syntactic_fallback` and the
  producer is `tree-sitter`. Security tagging gives tags from such facts the confidence `medium`, not `high`.
- A call that already has a fact of the same class gets no second one, and the existing fact stays as it is.
- In a C or C++ file that no build compiled the fact is marked `not_compiled_by_build` and can't be used as direct
  evidence, like the other facts of such files. If one of several builds compiled the file, the fact belongs to
  that build.
- The gap `graph_sink_without_fact` names the language, number and reason of the sinks that still have no fact. The
  reasons are a language that no later step supports, such as PHP, Swift if it is not enabled, a file that is not
  first-party, a class that no fact class fits, a file that can't be read, a call without an exact place, and the
  limit on facts per scope.
- The count `sink_facts_from_graph` gives their number, and `facts` includes them. The scorecard and the coverage
  rows of the scopes are made earlier and do not include them.

The graph stores one sink for calls with the same name in one block when one of them already has a fact, so a
second call there gets no fact of its own.

A run made before this step existed needs `job_code_graph_index` again, and then the jobs after it.

## Sink classification

`normalize.scopes` classifies every `sink_site` once, through the catalog
(`rules/codeql-graph-export/catalog.json`, `appsec-review/graph-catalog/1` revision 4): API rules first,
then CodeQL model rules. A `dataflow_path` copies its sink site's `sink_class` and `cwe_family` into
`result.sink` and is `direct_eligible` exactly when that sink site is classified; the path does not
classify again, so the two can never disagree. Since T-5017 the network and file output sinks `send`,
`sendto`, `sendmsg`, `write`, `writev` (`network_output`) and `fwrite` (`file_write`) are classified; on
smoke-cpp run `2026-11-14-0005` they were the only unclassified sinks (`send` 7, `write` 2) and the 10
`src/request.cpp` paths into `send` were the only ineligible paths. A remote-flow sink outside those APIs
stays `unclassified` and is published ineligible with an `unclassified_sink` gap; C++ stream writes are
not exported as sinks (member functions), which is a named limitation of the pack. A catalog change alone
does not change a CodeQL export or need a recompile; it takes effect when `job_code_graph_index` runs
again. C and C++ header names are compared without case, and `write` is `file_write` when the Microsoft
C runtime's `corecrt_io.h` declares it. The catalog hash recorded per language is updated as the
[pack README](../../rules/codeql-graph-export/README.md#changing-the-pack-or-catalog) describes.

## Resume and invalidation

A scope's checkpoint (`out/code_graph_checkpoints/<scope>-checkpoint.json`) binds:

- the scope's identity, root, build unit, database identity and export status
- the export-manifest hash and the export pack
- the planned file hashes
- the declared graph catalog and columns releases
- the rule versions: `graph-normalize/2`, `graph-cross-check/1`, `graph-sarif-correlation/1` and
  `graph-fact-admissibility/1`
- the `GraphSettings` bounds and the CodeQL version
- the identities of every secondary, observation and prioritization shard read, and why a secondary
  index is missing when one is
- the declared graph normalizer release

A rerun with unchanged eligible identities reuses its scope without normalizing again. It looks in its own
attempt first, then in earlier completed attempts of the same run, newest first. Missing
required releases disables scope reuse. A changed catalog declaration requires a new frozen run;
do not infer arbitrary cross-run database/export reuse from the local graph key. CodeQL's
explicit predecessor admission is a separate boundary. If a local output checkpoint
matches but its shards no longer verify, the job rebuilds the scope.

## Configuration

`[jobs.job_code_graph_index]` declares the five steps, `settings.workers` (the number of scopes
processed at once in each unit) and `settings.graph`, which holds the `GraphSettings` bounds from
`graph/contract.py`. `settings.source_dispositions` is not written in the TOML: the loader copies the
review's table into this job, `job_tree_sitter_ast`, `job_cpp_symbol_index` and `job_codeql_analysis`
(`config/first_party.py`), and refuses a producer table that differs. The same `settings.graph` table, read from the run-bound resolved configuration
(`graph/settings.py::run_graph_settings`), sets the caps `query_code_graph` enforces for review
cells, scoring and MCP sessions; contract defaults apply only when a run binds no such table.

## Orchestration

In Dagster `wave1_review`, the job runs after `job_codeql_analysis`, `job_cpp_compiled_analysis`,
`job_clang_static_analysis`, `job_cpp_symbol_index`, `job_tree_sitter_ast` and
`job_review_prioritization`. The export it consumes is bounded by
`jobs.job_codeql_analysis.settings.export_queries` (`row_limit`, `max_bytes`, `timeout_seconds`),
not by `settings.graph`. It runs before
`job_security_tagging` and `job_review_data_indexing`, which keeps the manifest publishers in one
chain. Its units run in the `index` pool. The CLI graph (`appsec-review start`, `resume`,
`plan-resume`) runs it between `job_review_prioritization` and `job_review_data_indexing`, and
`--force-from job_code_graph_index` is accepted.

Enabled predecessor edges are projected from typed input/scheduling contracts; the
[generated job declaration](job_code_graph_index.md) is the inventory reference. When admitted,
SVF contributes qualified alias cross-checks in addition to the call-edge producers above.
Its module coverage and root accounting differ as recorded in [T-159](../TODO.md);
neither an empty aggregate gap list nor an unavailable secondary is a negative graph fact.

## Verification

Offline: `tests/unit/job_code_graph_index/` (staged accepted run) and
`tests/integration/test_code_graph_end_to_end.py` (the real CodeQL job with an injected executor,
this job, indexing and the inference review). Both use recordings
(`tests/fixtures/graph/codeql_export/`); the C/C++ native recording is copied from a live export.
The live tier `tests/live/test_code_graph_live.py` needs the pinned CodeQL image, which builds from
this repository on any Linux Docker host (`containers/tools/codeql/README.md`).


## Tuning and whole-job recovery: `job_code_graph_index`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.graph.export_timeout_seconds` | `1800` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.graph.max_export_bytes` | `268435456` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.graph.max_facts_per_family_per_scope` | `200000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.workers` | `2` | execution | positive integer; exact parser/cross-field bounds† |

A host reviewing a very large C or C++ target can raise `max_facts_per_family_per_scope` and
`max_export_bytes` in its untracked `APPSEC_REVIEW_EXCLUSIONS_FILE`, under
`[jobs.job_code_graph_index.settings.graph]`. Raise `row_limit` and `max_bytes` under
`[jobs.job_codeql_analysis.settings.export_queries]` by the same amount: a truncated guard export
stops every sink in that scope from being reported as unguarded.

† The [executing job/parser](../../src/appsec_review/graph/contract.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `settings.graph.max_call_depth` | Changes graph traversal/path/guard semantics presented to consumers, not export capacity. |
| `settings.graph.max_neighbors_per_function` | Changes graph traversal/path/guard semantics presented to consumers, not export capacity. |
| `settings.graph.max_paths_per_sink` | Changes graph traversal/path/guard semantics presented to consumers, not export capacity. Raise it only when the `dataflow_path` coverage row counts `omitted_sources` or `omitted_routes`; a published path is about 1 KB per step, and the same value bounds the paths in a review package. |
| `settings.graph.max_path_steps` | Changes graph traversal/path/guard semantics presented to consumers, not export capacity. |
| `settings.graph.max_guards_per_sink` | Changes graph traversal/path/guard semantics presented to consumers, not export capacity. |
| `steps.load.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.normalize.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.crosscheck.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.correlate.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.acceptance.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
