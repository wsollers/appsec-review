---
title: "Review package and finding-lead contract"
kind: "architecture"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_artifact_security_analysis", "job_ci_configuration_analysis", "job_code_graph_index", "job_cpg_analysis", "job_dependency_intelligence", "job_document_issue_analysis", "job_inference_security_review", "job_profile_data", "job_review_package_assembly", "job_svf_alias_analysis", "job_test_coverage"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Review package and finding-lead contract

Status: implementation contract. Inference review packages are schema version 7
(`appsec-review/review-package/7`, assembly rule `assemble-review-packages/20`); the catalog-derived
document packages below stay at version 3. Accepted-manifest scope assembly, lane A
finding-lead packages for every lead family, lane B review-unit ranking and hunt packages,
membership audits and the package manifest are implemented in `src/appsec_review/review/`
(`scope.py`, `lead_families.py`, `units.py`, `packages.py`, with pinned-feed reference context
from `advisories.py` and `references.py`). The inference job consumes these packages
(`job_inference_security_review`). Version 3 added lead `advisory_context`, `advisory_summary`,
`weaknesses` and `admission_reasons`, and the `advisory_kev`/`advisory_epss` rank signals.
Version 4 adds accepted code-graph context (see [Code-graph context](#code-graph-context-version-4)).
Version 6 adds the package neighborhood and the model-facing view (see
[Neighborhood and view](#neighborhood-and-view-version-6)).
Version 5 adds lead-level memory and caller context for C/C++ leads (see
[Memory and caller context](#memory-and-caller-context-version-5)).

This contract specializes [inference security review](inference-security-review.md). Its
machine-checkable shape is [review-packages.schema.json](../schemas/review-packages.schema.json).
The earlier broad `review-input-package.schema.json` draft was removed when this implemented schema
became authoritative. Both package kinds here are pre-adjudication inputs: the effective lead
severity (reported when known, otherwise the audited triage assessment) controls ordering.
Admission separately weighs reported and assessed severity under `lanes.lead_admission_basis`
(`either` in the checked-in recipe); neither determines adjudicated finding severity.

The same versioned schema also accepts the separate catalog-derived package producer
`job_review_package_assembly`. Its `document_hunt` variant contains one accepted
`document_context` route or boundary fact and bounded source-record grants, with no scanner lead.
That producer also emits its earlier `finding_lead` and `hunt` shapes. The two producers have
distinct content-addressed manifests (`review-package-manifest/2` for catalog packages and `/1`
for inference packages), independent membership checks, and separate consumers. The document
packages are consumed by `job_document_issue_analysis`, which retains private candidates and
publishes a bounded provisional `document_navigation` projection for inference's own source-scoped
packages. Inference does not consume those document hunts directly. Its `threat_model_hunt` variant
has no scanner lead either: `model_checks` holds source locations that the generated threat model cites for
an authentication or key-material step (`model_check` facts of `threat_boundaries`). Its packages name every
candidate trust boundary in `scope.trust_boundaries` and set `trust_boundary_id` only when there is exactly
one; the inference producer described below follows the same rule (`review/threat_links.py`). A declared route, test assertion, or
exact route registration is not proof of control enforcement.

For this separate catalog-derived producer (`src/appsec_review/review_packages.py`), the
manifest retains accepted input coverage gaps independently of package membership. An audited
empty scanner menu can produce zero packages, but incomplete input coverage still produces
`COMPLETED_WITH_GAPS`; verification reconciles the manifest against the input gaps as well as
the package-local gaps. Empty results without a valid scanner audit or document subject are
unavailable inputs, not a clean review.

Selected `build_provenance/build_action` facts carry their own `coverage_status`, top-level
gaps and `result.gaps` into package and manifest coverage, scoped to the accepted fact identity.
Producer omission reasons (including supplied command counts) remain verbatim even when shard
coverage is complete. A non-complete fact without a reason receives an explicit status
qualification. The package's `truncation.omitted_context` counts assembly omissions, not a guessed
count of work the upstream producer omitted. Safe command and environment facts remain safe
projections; assembly does not read protected capture bytes.

Catalog scanner packages grant the produced artifact IDs already in their own
`scope.artifact_ids`/`build_context.artifact_ids`, not every artifact in the run. A scoped lookup
still requires the actual typed, admitted producer inputs and exact shard hashes; neither an
artifact name in a fact, a manifest ancestor nor an available `current` output of another job grants a new
input.
Missing optional build context adds a named gap and no artifact grant. The gap names the kind of file
(`c-family-source-files`, `header-files` or `other-source-files`), so the packages of one kind share one
manifest gap; the job's gap record adds how many packages carry it.

A `build_provenance/compile_flags` fact applies to every source it names. The package copies its compiler,
standard, optimization, warning, hardening and other flags; search paths and defines stay in the referenced
fact and are counted in `omitted_tokens`. When a file has both kinds of fact, its commands come from the
`compile_flags` fact.

## Source of each field

| Contract field | Accepted source and current query |
|---|---|
| `run_id`, `manifest_sha256`, `target_snapshot` | `resolve_accepted_manifest` and `load_verified_manifest` in `retrieval/core.py` and `retrieval/index.py`; verify each shard and the source snapshot before assembly. |
| `scope`, `source_ids`, `artifact_ids` | Catalog component, source, build-unit and artifact entities; `find`, `query_artifacts`. `trust_boundary_id` is set only when every file of the package is in one accepted trust boundary and in no other (`trust_boundaries.basis: member_files`), or when the data flows of a hunted operation cross one (`data_flow`); otherwise it is `null` and `trust_boundaries.reason` says why. With `data_flow`, `state` and `candidates` still are the answer of the file map, and `reason` says so when that answer is another one. `trust_boundaries` (since `assemble-review-packages/19`) also gives the `state`, how many boundaries hold the files (`total`) and up to eight of them (`candidates`). A hunt package or its view that is too big leaves `package_files` and `candidates` out before it leaves out a lead, and joins the gaps about cut file lists into one with their number; the unit context document has every candidate and `omitted_rows.jsonl` lists those the package doesn't show (since `/20`). Their facts are `context` entries of role `trust_boundary`. A boundary whose file list the index cut leaves the answer open and is a gap of the package. These links are routing context, not evidence. On a hunt package (v7) `scope` has no `source_ids`: the unit's source identities are in the referenced unit context document. |
| `unit_context` (v7) | `{schema, path, sha256, size_bytes, counts}`: the hash-pinned reference to the unit's context document (`package-unit-context/2`, `unit-context/<sha256>.json` beside the packages), published once per hunted unit and listed in the manifest under `unit_contexts`. It holds the unit's `context` entries, `scope.source_ids`, unit-wide `entity_ids` and, from `/2`, the unit's collation `facets` ([collation-pass.md](collation-pass.md)); the body's `context` is empty and its `retrieval.entity_ids` are the partition's own. The document also lists every coverage gap of the unit, every neighborhood row, every scanner lead with the partition that shows its source, and every function and entry point of its campaign area. A finding-lead package has such a document as soon as `max_context_entries` or `max_package_bytes` cuts anything from it: written before the first cut, it lists every context entry (tags by name), evidence gap and granted identity. `null` on a finding-lead package that is shown whole. Consumers read the body through `resolve_package_document`, which verifies and merges the document back ([dataflow-bounded-slices.md](dataflow-bounded-slices.md), "Package, view and manifest"). |
| `lead_menu` | `review/lead_families.py`: one versioned rule per lead family (see gate 3). Source-SAST and CodeQL reuse `normalize_reported_severity` and the accepted `scanner_correlation` lead facts of `indexing/sast.py` for suppression, duplicate and flow identities. Each lead keeps its accepted identity, scanner, rule, bounded `message`, `rule_cwe` (from the scanner's CWE fields or its SARIF rule and result tags, else from the CERT rule; `retrieval/rule_tags.py`, `review/cert_weaknesses.py`), native severity, reported severity, `severity_rule` and `severity_basis`. `severity_record` preserves the original values, any audited assessment and reason, the effective value, and any unresolved triage gap. |
| `lead_menu[].unlocated_disposition`, `lead_menu[].unlocated_detail` | Only on a lead whose scanner names no source file: `undecided` or `first_party`, and the reason from the accepted `scanner_correlation` lead fact's `origin` (`indexing/bytecode_origin.py`). An `undecided` lead may be in a library; the reviewer has to settle that first. The unit context's `scanner_leads` repeats the disposition without the reason. |
| `lead_menu[].advisory_context` (lane A only) | `review/advisories.py` over the accepted `dependency_advisories` facts that cite the lead's observation: up to three advisories, each with the OSV summary, fixed versions and aliases; CVE ids; NVD records (status, dates, bounded description, CWEs, up to six CVSS metrics with family, version, vector, base score and severity); KEV entries (listed, date added, due date, ransomware use, name); EPSS entries (score, percentile, score date); per-join status; the snapshot id and staleness of each feed; and the fact's gaps. `null` when no accepted fact cites the lead. Reference context only (R3: indirect for every predicate). |
| `lead_menu[].advisory_summary` | The compact form on every lead (the only advisory form on hunt menus): CVE ids, KEV flag (`null` when unknown), highest EPSS percentile and max CVSS base score; `null` without an advisory fact. |
| `lead_menu[].weaknesses` | One block per CWE in `rule_cwe` (origin `rule` when the scanner states it, `cert_rule` when the scanner names only a CERT rule and [`data/reference/taxonomy/cert-cwe.json`](../../data/reference/taxonomy/cert-cwe.json) gives the CWE) and in the joined NVD records (origin `nvd`), at most eight: CWE id, name and abstraction from the run-pinned MITRE catalog (`source: mitre_catalog`), else from accepted `reference_intelligence` facts, else `unresolved`. |
| `lead_menu[].admission_reasons` (lane A only) | `reported_severity` when the scanner-reported value is admitted, `assessed_severity` when an audited triage assessment is admitted (both when both qualify under `lanes.lead_admission_basis = "either"`), `kev_listed` when the advisory is KEV-listed and `lead_admission_kev` is on, and `first_check_looks_real`, `first_check_true_but_harmless`, `first_check_undecided`, `first_check_no_source`, `first_check_unchecked` or, with `first_check.admit_not_real`, `first_check_does_not_look_real` when the [first check](../operations/lead-severity-triage.md#first-check-of-every-lead) lets the lead through: alone when no severity qualifies, after the severity reasons when `first_check.check_admitted` had the lead checked first. A lead that the first check rates below the vetting setting is in no package. |
| `lane`, `lead_family`, `rank` | `finding_lead` packages are lane `lead` with a non-null family and `rank: null`. `hunt` packages are lane `hunt` with `lead_family: null` and carry the unit's `review-unit-rank/6` rank and basis. |
| `persona`, `stack_profile` | Always `null` at assembly. Routing fills them later; assembly never guesses them. |
| `evidence`, `context` | Accepted observation, priority, CodeQL, source, build and precomputed shard identities; `find`, `trace`, `resolve_evidence`, `query_codeql`, `query_hotspots`, `query_precomputed`. A cited relation is a nomination until it resolves to a source line or hash-verified run artifact. |
| `proof_obligations` | Deterministic rule table keyed by lead class and observed prerequisites: affected construct, input control, reachability, guard/configuration state, and impact. Missing predicates stay open; model prose cannot close them. |
| `coverage_gaps` | Finding-local observation gaps, exact artifact/tool scan-summary gaps, explicit build/link mapping limitations, joined advisory-feed gaps and scoped context limitations. Family-wide and run-wide limitations remain in the assembly manifest, not copied onto every finding. A failed, absent or skipped producer is a named gap, not a vulnerability or a statement that another tool failed. |
| `retrieval` | Intersection of accepted package identities, available index names, query sets and configured caps, plus `graph_families` (v4): the code-graph families accepted for the package scope, and `graph_scopes` (v4): the CodeQL scope ids of those facts, which bound every capability's scope-checked graph grant. These are grants proposed by assembly, not an MCP authorization token. |

Each `context` entry is typed `{id, kind, role}`. `kind` is the retrieval entity kind of `id`.
`role` is one of `source`, `artifact`, `component`, `build_unit`, `duplicate_of`, `flow`,
`priority`, `history`, `hotspot`, `tag`, or (v4) `entry_point`, `sink`, `path`, `guard` and
`range`. Bare identity lists are not accepted. Since the engineering-signal and profile-data
wiring, `review/units.py` also emits `test_coverage`, `profile_hotspot`, `dependency` and
`openssf_scorecard` context roles from the accepted `job_test_coverage`, `job_profile_data` and
`job_dependency_intelligence` producers registered in `review/scope.py`. They are named once in
`review/units.py::SIGNAL_CONTEXT_ROLES`, and `review-packages.schema.json` enumerates them for
`inference_context.role`; `tests/review/test_packages.py` keeps the two in step.

The `bounded_analysis` role carries conditional ESBMC and CBMC `review_signal` context, not another
scanner lead. `review/bounded_analysis.py` joins a result only to its exact accepted seed observation,
path, file hash and line span. The view retains assumptions, property/trace bounds and
`counterexample_candidate`, `bounded_pass`, `inconclusive` or `not_attempted` judgments. An ESBMC
entry also names its engine, the bounds, the branches reached and the stubs; a pass carries the
conditions under which ESBMC can miss a bug, such as an overrun from one struct member into another.
Missing exact-seed results are gaps, never a safe verdict; this context cannot itself confirm a
finding or satisfy an unrestricted runtime claim. On hunt partitions, unit-wide `bounded_analysis`
entries live in `unit_context` while each partition's `coverage_gaps` carries only the
`bounded_analysis` gaps for its own `lead_menu` seeds (with all unit-wide gaps retained in the
assembly manifest).

### Artifact-local evidence and coverage

Assembly rule 8 adds optional `lead_menu[].artifacts`, resolved through accepted observation-to-artifact
relations. It preserves the artifact identity, name, workspace and run-owned paths, hash and build unit.
Lane A also includes accepted `GENERATED_FROM` and `LINKS_INTO` provenance with direction, exactness,
confidence and ambiguity. Build commands come only from accepted `build_provenance` safe ordered tokens;
raw argv, environment values and protected capture files are not read by package assembly. Command
text is bounded to 1024 characters and command/relation lists to `max_context_entries`, with explicit
truncation gaps and references for retrieval. No accepted link-use relation means **unknown**, not
unused; an ambiguous producing-action mapping is not promoted to exact compiler/linker attribution.

An artifact's scan-summary gaps retain the scanner identity and exact artifact identity. A Grype
SBOM gap on one DLL neither invalidates a successful Blint observation nor applies to other DLLs.
Global index/dataset coverage remains complete in the assembly manifest; gaps are not synthesized
into vulnerability findings. Binary-only leads do not acquire source-code graph or source-text gaps
merely because they have no source line. The model-facing view shows the artifact identity and
available safe command/link context instead.

Hunt menus carry compact artifact identity records with omitted-provenance counts, as they do compact
advisory summaries. Each hunt partition grants only the artifacts of its own leads, not all artifacts
of an unlocated unit. The configured package byte ceiling and membership gates are unchanged.

### Code-graph context (version 4)

`review/packages.py::GraphContext` reads the accepted `graph` shards
([code-graph precomputation](code-graph-precomputation.md) section 7.5, rule
`package-graph-context/2`). A graph shard applies to a package scope when it names the scope's
build unit (shard producer `build_unit_id` or a fact's `scope.build_unit_id`) or holds a fact
located in one of the scope's paths. A family is listed in `retrieval.graph_families` when an
applying shard covers it in any state but `unavailable`.

- Lane A: a lead package embeds every `dataflow_path` correlated with its observation by a
  `DERIVED_FROM` relation whose state is `bridged` or `partial` (role `path`), that path's
  `sink_site` (`sink`) and `entry_point` (`entry_point`), and the sink's `guard_fact` (`guard`)
  and `range_fact` (`range`) facts. A `broken` correlation is never embedded.
- Lane B: a hunt package embeds the unit's `sink_site` and `entry_point` identities, taken
  round-robin by (role, class) in identity order within whatever `max_context_entries` leaves after
  the unit's other context; the rest are counted in `omitted_context` with a `code_graph`
  `truncated` gap.
- `coverage_gaps` carry the applicable source scope's `code_graph` lane: `partial` for families covered only
  partially and `unavailable` for families with no accepted coverage. Without any accepted `graph`
  index source-oriented packages carry a `code_graph` `missing` gap, and the accepted scope's `code_graph`
  producer (`review/scope.py`) adds the run-level one.
- `retrieval.graph_families` also decides lane B strategies: `sink_site` provides
  `source_sink_facts` (`sink_up`) and `entry_point` provides `entry_point_catalog` (`entry_down`)
  for that package only (`guidance/routing.py::unit_sources`). Symbol links unlock no strategy.

- `retrieval.graph_scopes` lists the CodeQL `scope_id`s of the applying shards that are not
  `unavailable`. A review cell's `CellCapability` and the scoped MCP adapter accept a `graph` row
  outside the package's exact `entity_ids` only when the row's accepted `payload.scope.scope_id` is
  listed; the row and the graph identities its payload references then become addressable and
  citable by that cell. Rows of every other scope are withheld. There is no kind-wide grant.

Graph context is a search aid. An embedded identity is evidence only when a cell cites it and
`resolve_relation` re-resolves it under `evidence-admissibility/3`.

### Memory and caller context (version 5)

Lane A only. Every finding lead gets this context, whatever scanner reported it. The rules are
`package-memory-context/1` (`review/memory_context.py`) and `package-graph-context/2`; the design is
in [`svf-alias-producer.md`](svf-alias-producer.md) section 7.

- **Memory context (C/C++ leads).** The lead's path and line are joined to the accepted
  `job_svf_alias_analysis` shards in the `analysis` index:
  - role `points_to`: the `points_to_set` records of the pointer sites on that line;
  - role `indirect_call`: its `indirect_call_targets` records;
  - role `memory_object`: the `memory_object` records those sites reference, each carrying its
    allocation site, allocator and bounded accessor fan-in.

  Every gap uses producer `svf_points_to`:
  - `missing` when no SVF shard is accepted (the job is opt-in);
  - `ambiguous` for a lead without a line;
  - `unavailable` when the line holds no record or the file is in no analyzed module;
  - `partial` when a record comes from an open-world module or is incomplete;
  - `truncated` beyond `max_memory_context_entries`, which keeps objects first, then sites, then
    indirect calls.

  Leads in other languages get neither entries nor gaps.
- **Caller context.** The lead's enclosing function comes from three places: the SVF records on its
  line, the `sink_site.enclosing_function` of graph facts on that line, and the caller of `call_site`
  facts on that line. Role `caller` lists the accepted `call_site` facts reaching that function,
  breadth-first to `caller_depth` levels and at most `max_callers` entries, in (depth, identity)
  order. A call matches by callee symbol when both sides have one, otherwise by unqualified name;
  `secondary_only` facts from SVF and clangd have no callee symbol. When a package has leads in
  several functions, their direct callers take turns, so that one function does not use up
  `max_callers`. A clangd row whose caller is the class or namespace of the callee is the callee's
  own declaration or definition, not a call, and is left out. Gaps use producer
  `code_graph_callers`:
  - `ambiguous` when any match was by name;
  - `truncated` beyond `max_callers`;
  - `unavailable` when the callers were not looked up, because no accepted fact names the enclosing
    function or the run has no code graph, or when no accepted call site reaches it. The second case
    is one gap per function. It says first that callers may exist and which calls the graph can miss
    (in lambdas, through pointers, virtual methods, macros or library templates, and from code it does
    not cover), then what the graph has: no call of the function, calls tied to another function of
    the same qualified name, calls of that name tied to other functions, or a lambda, whose calls are
    listed as `operator()`. It never means that nothing calls the function. The line fits a view
    whole; a longer function name loses its beginning.

  A package that knows its lead's function and lists no caller always carries an `unavailable` gap, or
  a `truncated` one with the number of callers left out. The `unavailable` gaps stay in the package body
  also when `unit_context.jsonl` holds the other evidence gaps, and a view states `code_graph_callers`
  gaps directly after the truncated ones.

The three bounds are tunables of the review job, set in `appsec-review.toml` under
`[jobs.job_inference_security_review.settings.packages]` and validated at load. They are required
keys with no code default on the job path:

| Setting | Meaning | Bounds |
|---|---|---|
| `max_memory_context_entries` | SVF entries per lead package | 1–1000 |
| `max_callers` | caller call-site entries per lead package (fan-out) | 1–1000 |
| `caller_depth` | caller levels walked from the enclosing function | 1–4 |

The entries still count toward `max_context_entries` and `max_package_bytes`, under the same
role-balanced truncation as every other role. Like graph context, this is a search aid: an
embedded identity is evidence only when a cell cites it and it re-resolves.

The proposed `buffer_bound` role in
[`graph-alias-slice-layout-modes.md`](graph-alias-slice-layout-modes.md) (chunk G7) planned to
claim version 5. Versions 5, 6 and 7 are taken, so it needs a later one.

`input_fingerprint` hashes canonical JSON of the accepted manifest hash, package scope, all
sorted referenced shard hashes (including every applying graph shard), lead IDs, rule versions
(assembly, obligations, rank, every lead-family rule, the advisory-context rule and the
graph-context rule), the CWE reference record (source, MITRE snapshot and gap) and resolved cap
settings. `package_id` is `<kind>-<sha256>` over the
canonical package body without `package_id`. Arrays of IDs,
evidence and gaps sort by stable identity; no timestamps or completion order enter identity.
Reassembly from the same accepted inputs must produce byte-identical packages. The schema
closes object keys and bounds structural types; a semantic validator must additionally verify
hashes, sorted uniqueness, cited identities, page/byte caps and membership invariants.

### Neighborhood and view (version 6)

Review protocol v2 ([`review-protocol-v2.md`](review-protocol-v2.md)) changes what a cell is shown, not
what the stored package pins. Two things are new.

**The stored `neighborhood` (`package-neighborhood/3`, `review/neighborhood.py`, `GraphContext.neighborhood`).**
Every package has a required `neighborhood` object. It records the bound that selected it:

- `bound: {kind, paths, call_depth}`;
- `slice`: a `package-slice/2` record, or `null`.

A lane A lead with a correlated `dataflow_path` is bounded by that path. The rows are then limited to
the path's flows, sinks, guards, ranges and entry points, and to the call sites between functions on
the path. The source is a slice of the path's functions. See
[`dataflow-bounded-slices.md`](dataflow-bounded-slices.md) for the details.

A lead without such a path gets a `dataflow_slice` gap `dataflow_path_unavailable`. If the tool that reported the
lead gave its own steps, `neighborhood.tool_path` carries them, bounded and marked as not verified by the graph,
and the gap says `tool_path_unmatched` instead. In both cases the lead is then selected
by *location and function scope*, to `max_call_depth`, as follows:

- `function`: the lead's function symbol, name, path, start line, file hash and `basis`
  (`enclosing_fact_on_line` when a sink or call fact on the lead's line names it, otherwise
  `nearest_preceding_definition`, which also adds an `ambiguous` gap);
- `sinks`, `ranges`, `guards`, `flows`, `entries`: every `sink_site` on the lead's line or in its function, the
  `range_fact`, `guard_fact` and `dataflow_path` facts of those sinks, and the `entry_point` facts of the function or
  of those flows;
- `callers`, `callees`: `call_site` facts to `max_call_depth` levels, matched like caller context;
- `chain`: a bounded breadth-first call-site walk to an attacker-driven `entry_point`;
  program-opened file/internal/database stream entries remain fallback context rather than
  stopping a search that can reach a stronger entry (`reached`, ordered `hops`, the `entries` reached).
  When no entry point lies within
  `max_call_depth` levels the package carries an `unavailable` `code_graph_neighborhood` gap: reachability is
  unknown, never excluded;
- `corroboration`: other observations on the same line (strongest first, at most 16);
- `build`: compiler, ordered flags and hardening flags from the accepted `build_provenance` command facts that
  compile the file (`package-build-summary/1`), or a `build_provenance` gap. `native_options` is present, and
  `complete` false, when the build did not record the compiler's own options, so that an empty `hardening` list is
  not read as missing hardening;
- `omitted`: per-section counts of rows removed by the bounds.

Each row is an identity, a line and a one-line summary (`fact-summary/1`, `review/fact_summary.py`). A guard summary
states the guard state, polarity, condition text, operator and operand texts, and nothing about whether the guard
bounds the destination of a write. Every row is also a `context` entry (new roles `function`, `callee`,
`corroboration`, `build`), so a cell may cite it. The bounds are the code-graph settings
(`max_call_depth`, `max_neighbors_per_function`, `max_paths_per_sink`, `max_guards_per_sink`, frozen into the run) plus
`max_package_bytes`. The byte trim of a finding-lead package (`_Assembler.finding_leads`) first halves the build
commands and then the build and link rows of its artifacts (`provenance_omitted` and an `artifact_provenance` gap;
one build action can list the commands of a whole build). It then removes capped
`context` entries, tags and precomputed signals before derived graph context and the component last
(`CONTEXT_TRIM_ORDER`), then neighborhood rows and slice lines least valuable first (`NEIGHBORHOOD_TRIM_ORDER`:
corroboration, callees, callers, non-anchor slice lines, flows, ranges, guards, entries, sinks), and never cuts the
anchor floor (the sink rows on the anchor lead's line, their guards and ranges, every entry row and the chain)
while anything else can go. Each kind of removal is counted in `omitted`/`truncation.omitted_context` and named by
a `truncated` gap with its breakdown by role or section; a package that still cannot fit cuts the floor and names
the sections it cut (run 2026-11-16-0005 trimmed every neighborhood section to nothing before one tag). Neighborhood
rows are not capped by `max_context_entries`. A hunt package carries the
summaries of its embedded sink and entry-point facts. The neighborhood enters the package fingerprint with
`package-neighborhood/3`, `fact-summary/1`, `package-build-summary/1` and the graph caps. The manifest counts
finding-lead packages by bound in `counts.neighborhood_bounds`.

The slice is configured under `[jobs.job_inference_security_review.settings.packages]`. These are
required keys, validated at load:

| Setting | Meaning | Bounds |
|---|---|---|
| `slice_strategies` | slice strategies to run, by registered name (`review/slicing/registry.py`) | non-empty, unique, known |
| `max_slice_lines` | slice lines per package | 1–2000 |
| `max_slice_lines_per_function` | slice lines per function | 1–`max_slice_lines` |

**The model-facing view (`package-view/11`, or `/12` with callers; `review/package_view.py`).** A cell is shown a view built at cell time
from the stored package, never stored as an identity and never part of a reuse basis (the basis stays the hash of the
stored package). Labels are assigned in a fixed order so one package always yields the same labels: `L` lead, `S`
source, `K` sink, `R` range, `G` guard, `F` call site (chain hops first, then callers, then callees), `P` flow, `E`
entry point, `M` memory context, `C` corroborating finding, `B` build, `T` tag, `X` material gap, `O` other context,
`U` group of context entries;
`Q` labels are added for every row a retrieval turn returns, and `A` labels for a claim's affected entities in blue and
verifier cells. The view:

- embeds the function's source text and, as a stated rule, the declaration (field names, types, array sizes) of every
  type the function's signature and body name that the accepted index or the lead's file declares; source is read
  through the accepted index (`RetrievalCore.read_source_lines`) and verified against the indexed file hash, and a
  type that cannot be located is a material gap;
- in a lead package, shows the source of the functions that the lead's function calls at or before the lead's line
  (`review/setup_functions.py`), so that a reviewer sees where a length, a pointer or a buffer comes from. Functions that
  give or take a value used at the line come first, then the nearest calls. Which function a call leads to comes from the code
  graph, and otherwise from the class, the receiver's type and the arguments in the source index. Such a source row has the
  role `called:<name>` and `called` with the line of the call, the reason it is shown and how the call was resolved. When
  several definitions remain, none is shown: a material gap names the candidates. What was cut or left out for size is a gap too;
- in a lead package, and only when `max_view_caller_bytes` is not 0, shows the nearest callers of the lead's function
  (`review/view_callers.py`) as the last source rows: see [Callers in the view](#callers-in-the-view);
- shows inline only the coverage gaps that bear on the package (its partition or unit, or naming its paths,
  function, build unit, a lead or a sink: `package-gap-view/1`). Every other gap stays in the stored package and is
  written once to a hash-referenced `gaps.jsonl` listed under `files` with its count and SHA-256, reachable with
  `expand`; inline plus file always equals the stored gap count. Gaps that name what the package itself cut come first
  inline, and gaps with the same text share one row with their number, each one listed in `gaps.jsonl`;
- has a byte budget (`max_view_bytes`) and drops the least valuable rows first, counted in `omitted`, named by a
  material gap and written whole to `omitted_rows.jsonl`, reachable with `expand`;
- says in a hunt package's neighborhood that callers and callees were not looked up, how a cell asks for them and
  which calls the code graph can miss (`callers_and_callees`), in place of two empty lists;
- omits `retrieval.entity_ids` and every raw identity that is not a labelled row;
- redacts the literal on the line(s) of every `secret` lead (`secret-redaction/1`; see gate 2);
- under the `dataflow_path` bound, shows only the slice's lines in the `S` source section: one `slice` row per slice
  function, with elision markers between runs and per-line reasons, the lead's line always included. A slice whose
  file hash differs from the accepted source falls back to the whole function extent with a gap (see
  [`dataflow-bounded-slices.md`](dataflow-bounded-slices.md)).

View rule history: `/2` added the secret redaction; `/3` carries a lead's `artifacts` into its row, keeps an
artifact lead without a source path out of source rendering, and adds the scope's artifact ids to the retrieval
terms; `/4` renders dataflow-bounded leads as slice lines and adds the slice summary (paths, lines, omitted lines,
strategy states) to the neighborhood summary; `/8` adds `omitted_rows.jsonl`, the context entries of a cut
finding-lead package in `unit_context.jsonl` and the campaign files to the paths a locator may name; `/10` drops the
candidate trust boundaries before a hunt's leads and says beside every threat model check that it is a place to look;
`/12` is `/11` with callers, and only a lead's view for which they were asked has it.

**Nothing that is cut is out of reach.** A package or view may show the start of a list; its gap then names a route
that brings the rest, to the end: `expand` for the `.jsonl` files, `query_code_graph` for callers, callees, flows,
entry points and sinks (subject: the function; depth: the package's call depth) and for guards and ranges (subject: a
sink), `find` with kind `tool_observation` and a locator for the leads of a file. A gap names only lookups that every
reviewing role has; the refuter, the verifier and the judge have no `query_observations`, for example. The lists are
read page by page as described in [worker-prompt-contracts.md](worker-prompt-contracts.md); the last page carries
`list_complete: true`. A gap longer than 300 characters is shown shortened in the view; its whole text is in
`gaps.jsonl`.

`unit_context.jsonl` keeps one record per context entry, and a worker reads it as a shorter list
(`review/context_rows.py`): the entries on the package's own lines and functions, then those elsewhere in its files,
then those without a recorded place, each in a row of its own. Entries of other files share one row per tag or kind and
file, with their number and line numbers; `gap:crosswalk-unmapped`, which is about the tag mapping and not about the
code, is one row at the end. Entries that read the same share a row with `×N`. Such a row has a `U` label, and `expand`
on it gives its single entries, which can be cited like any other. The first page states the totals by kind and place.

Every view is validated against [review-package-view.schema.json](../schemas/review-package-view.schema.json) when it
is built (`build_view`, `review/schemas.py`). A violation raises `IntegrityError`; it is never turned into a gap.

The view bounds live next to the package bounds:

| Setting | Meaning | Bounds |
|---|---|---|
| `max_view_bytes` | byte budget of one view | 4096–1048576 |
| `max_view_source_lines` | longest function excerpt in lines | 10–2000 |
| `max_view_type_declarations` | type declarations embedded in a view | 0–32 |
| `max_view_setup_bytes` | source of the functions called at or before the lead's line, per view; 0 shows none | 0–262144 |
| `max_view_setup_lines` | longest excerpt of one of these functions | 1–1000 |

| `max_view_caller_bytes` | source around the calls of the lead's function, per view; 0, the default, shows none | 0?262144 |
| `max_view_caller_lines` | longest excerpt of one caller | 5?400 |
| `max_view_callers` | callers shown per view | 1?40 |

### Callers in the view

Whether a lead is real often depends on what the callers pass: which size, which checks before the call, which lock.
With `max_view_caller_bytes` above 0, a lead's view ends its source rows with the nearest callers. Each has the role
`caller:<name>` and `calls`: the function called, the line of the call, how the call is known, and whether it is
established, in the analysed build, on a recorded route or reached by outside input.

- **Which callers.** The calls in the program stores come first, then those in the code graph. Only when neither has a
  call is the source searched for the name; such a caller is never called established. Direct calls stand before calls
  through other functions, then places that register or store the function, then weak guesses. Within each of these, a
  caller with a new call text stands before one that repeats it, and both before another call in the same caller. Then
  callers on a recorded route or reached by outside input stand first, and then those in the analysed build.
- **What is shown.** A short caller is shown whole. Of a long one: its head, the statement with the call, the lines right
  before it, lines further up that give or check a value of the call or take a lock, and a few lines after it.
  Left-out lines are marked. Secrets are hidden and the file hash is given as in other source rows, and a reviewer may
  cite the lines.
- **What is missing.** A material gap says how many calls are known, how many are shown and why the others are not. When
  none is found it says "no caller found in the analysed code; calls through pointers, tables or message registration
  may be missing". That never proves that nobody calls the function.
- **Full view.** Callers add to the view within `max_view_bytes` and go first, the last one first, before any other row
  is taken out. Only the short gap that says so stays, and it alone may take the room of another row.

The hash of a cell's task covers its view, so an answer to a view without callers is never used for one with them. With
the setting at 0, every view and the settings identity are what they were before it existed.

## Assembly and admission gates

1. Resolve one accepted pointer and verify the run-owned handoff, manifest, target snapshot,
   physical shards and embedded identities. A changed hash, escaped path, conflicting shard,
   failed dataset publication audit or contradictory schema blocks package publication.
   `scope.accept_manifest` uses `resolve_accepted_manifest` and `load_verified_manifest`,
   re-checks each shard's row counts and snapshot against its embedded metadata, and raises
   `IntegrityError` on any mismatch. `AcceptedScope.verify` re-hashes every shard before
   assembly returns.
2. Build the evidence map: available and missing coverage per producer, components, build
   units, languages and reference-intelligence freshness. An absent producer shard is a
   `missing` gap and a stale feed a `stale` gap, with ids from `make_id("gap", 1, ...)`. Then
   normalize every accepted lead of every family with its versioned rule
   `appsec-review/lead-family/<family>/<n>` from `review/lead_families.py::FAMILY_RULES`.
   OWASP uses `lead-family/owasp_control/4` for provisional evidence-bound hypotheses, one per
   [failing function](owasp-control-workbench.md#one-lead-per-failing-function):

   | Family | Accepted records | Reported severity |
   |---|---|---|
   | `source_sast` | `tool_observation` classified `source_sast`, plus the producers the decision table below maps to it (shellcheck and psalm, whose records carry the generic `static_analysis` category, and Infer) | `normalize_reported_severity`; suppression, duplicate and flows from accepted `scanner_correlation` lead facts (unknown for the tools correlation does not index) |
   | `codeql` | CodeQL observations | the same rule; `security_severity` bands first |
   | `artifact_scanner` | `job_artifact_security_analysis` observations | scanner CVSS band, else the pinned NVD CVSS band (basis `nvd-cvss-band`), else native label |
   | `dependency_advisory` | dependency-class observations (OSV, Grype) | the advisory's own CVSS band, else the pinned NVD CVSS band (v4.0, v3.1, v3.0, then v2; basis `nvd-cvss-band`), else its severity label |
   | `ci_rule` | `job_ci_configuration_analysis` observations | native label |
   | `post_build_hardening` | deterministic `build_security` checks with status `FAIL` | native label if published, else `unknown` |
   | `owasp_control` | assessment-mode `control_evidence` with `not_satisfied`, or `cannot_verify` with a `dispute` (only the independent reviewer failed it), an eligible anchored hypothesis and re-resolving original evidence | provisional hypothesis label if published, else `unknown`; not final severity |
   | `secret` | secret-scanner observations (`tool-gitleaks`; any observation of class `secret`) | `unknown` (basis `no-native-severity`): the scanner reports none, and an unmapped label stays `unknown`, never low. Rule CWE `CWE-798`. |
   | `config_scanner` | Dockerfile and IaC misconfiguration observations (hadolint, checkov, trivy) | `normalize_reported_severity` (checkov reports none: `unknown`) |

   OWASP assembly re-opens the hash-pinned workbench authority and re-resolves typed original
   citations under the publication's `assessment_bounds`. It preserves control/procedure scope,
   independent counterevidence, dissent, assumptions, evidence requests, hypotheses and limitations
   in lead and hunt packages and labelled red/blue/verifier requests. Qualification, unsupported,
   unresolved and benign rows are not adverse leads. A component-level lead has no invented exact
   line. Its PRECOMPUTED interpretation is indirect for **every** final predicate; downstream
   reviewers must retrieve original evidence and establish their own predicates. Source identity
   alone is not a direct predicate fact. Repeated original sources do not multiply rank or
   corroboration. Operation-local verified expansion retains all run/snapshot/pin, citation,
   membership and duplicate-row ambiguity checks; it is not a persistent trust cache.
   Evidence-first hunt context ordering retains useful refs under the byte cap; clipped context
   remains a named truncation gap.

   A family whose accepted producer shard is absent is a `missing` gap, never an empty list.
   `secret` needs the `secret_scanner` producer (the `tool-gitleaks` observation shard) and `config_scanner` the
   `config_scanner` producer; neither counts as source-SAST coverage.

   **Producer decisions (`OBSERVATION_PRODUCERS`).** Every producer of `tool_observation` rows has one explicit
   decision in `review/lead_families.py`: a lead family, or a reason it is deliberately not a lead (SBOM inventory,
   scanner diagnostics, binary hardening of catalog binaries, GitHub Actions findings the CI job already reviews,
   model-proposed post-build observations, derived graph rows). An observation whose scanner is neither mapped nor
   listed is counted per shard and scanner in an `unmapped_observations` `partial` gap, never dropped silently;
   deliberate non-leads are counted in the manifest's `non_lead_observations` (`class:<class>` or
   `scanner:<id>`). `tests/review/test_lead_coverage.py` fails when an evidence-collection tool or a job that
   derives `tool_observation` entities has no decision. The audit is in
   [`../reviews/lead-coverage-audit.md`](../reviews/lead-coverage-audit.md).

   **Secret-lead view redaction (`secret-redaction/1`, `review/secret_redaction.py`).** Secret scanners run
   with `--redact` and the intake keeps no match, secret or entropy field: a `secret` lead carries only scanner,
   rule id, location, `location_exact` and the stable observation id, and its scanner message is passed through
   `redact_message_for_request`. The one remaining path is the source text of the model-facing view: for a `secret` lead the
   flagged line(s) are shown with every quoted literal, unquoted value after `=` or `:`, and long mixed token
   replaced by `<redacted:n chars>`, indentation, names and call structure kept (a multi-line span is replaced line
   by line), so the model can reason about where the credential is used but never sees it. Residual: the typed
   retrieval tools (`read_excerpt`, locators) read the file themselves and are not redacted by this rule.
   Narrative text has one entry point per reader over the same core: `redact_prose_for_request` (and
   `redact_message_for_request`) for text that can reach a model request, whose output stays byte-identical because a
   paid answer is found again by its request, and `redact_prose_for_people` (with `redact_message_for_people`,
   `redact_code_for_people`, `redact_source_for_people` for target source and patches, `redact_diff_for_people` for a
   unified diff and, for log records, `redact_assignments_for_people`) for logs, reports, dossiers and exported results.
   The second also hides a short or plain password after its name (`password=x`) and keeps code that only names one
   (`password = get_password()`). Text for people hides, too, a literal that code passes on as a credential
   (`review/argument_credentials.py`): `login(user, "x")`, `connect(password="x")`, `{"token": "x"}`, a list of
   characters or a macro, in C, C++, C#, Java, Python, JavaScript and similar languages, also over several lines. The
   called function, the keyword or key, the parameter comment or the argument before it has to name a credential.
   Formats, paths, names of fields and messages stay readable. In a sentence only code between backticks is read this
   way, and a location, weakness or tag there (`src/a.c:42`, `CWE-798`, `asset:x`) is not a value. Not recognised: a
   password shorter than three characters or equal to a field name, a list of byte numbers, and a patch edit that holds
   only a piece of the call. This rule and the older ones both read the original text (`redact_with_arguments`), and
   what either hides stays hidden.
   A patch with a hidden or cut part (`holds_hidden_part`) is never offered as a SARIF fix, a GitHub suggestion or a
   patch to copy or download in the workbench. A proof of concept with one carries a notice there. Source excerpts on
   a page go through `redact_source_for_display`: a line over 2,000 characters is cut before its secrets are searched,
   says so, and leaves out the string or word that the cut goes through.
   T-180 brings the same rules to requests.
   Outside a flagged line, in messages, reports and agent text, a source path or a code symbol is not a credential
   just because it is long and holds digits. A path with a known file suffix keeps its readable segments (either
   separator, with or without a line number), and only a segment that reads as random characters or matches a known
   key pattern is hidden. No knowledge of the target is needed. A field that holds a path by contract goes through
   `redact_path_field`, which skips the prose rules. A random segment shorter than about 16 characters inside a
   path cannot always be told from a name.
   The rules above take time in step with the length of a line, so a data file with one line of a megabyte takes
   seconds. A rule that looks at the rest of the line for each name or string would undo that;
   `test_long_line_redaction.py` checks it.
   Report text goes through one more step (`redact_keeping_technology_names`, used by `sanitize_report_text` and
   `sanitize_report_path`). In a path to a known kind of file, a segment with a public technology word in it (`Win32`,
   `Aes128`, `D3D12`, `Rfc6520`, `V12.0.0`) is judged without that word, so `KTMixer_XAudio2.cpp` stays readable. The
   rest must have no digit and nearly all of its letters in words. The rules about the surroundings still apply to it.
   In the other direction, a name of 14 characters or more whose rest is mostly not words is hidden even when the
   technology word alone made it pass before. Model requests do not use this step, so their bytes do not change, and
   text prepared for a model can still hide such a name.
   A passphrase made of words has the shape of a symbol, so the surroundings decide first
   (`review/credential_context.py`): a value that a credential word presents (`pw = "..."`, `The password is ...`,
   `login("root", "...")`, `--pass ...`, a name and its value on two lines) is hidden, and in doubt it stays hidden.
   Only a path to a known kind of file stays readable there. The user information of a URL (`scheme://user:value@`,
   `scheme://value@`) is always hidden, except a pure template such as `{password}`. So is the password that a
   well-known command takes on its command line, matched on the command name and the option together
   (`review/command_secrets.py`: `net use`, `schtasks /rp`, `openssl -k` and `-passin pass:`, `mysql -pVALUE`,
   `sshpass -p`, `curl -u user:VALUE`, `psexec -p`, `cmdkey /pass:` and similar); a variable or a source path stays
   readable there. In prose, a snake_case word with a digit is hidden only right after a credential word
   (`The password is ...`), because prose names functions and fields that way. Residual: a word-like value with no
   credential word near it, for example an option of an unknown tool, reads as a symbol; a snake_case value in
   backticks or without a digit reads as code.
   Without an accepted `scanner_correlation` shard, duplicate state is recomputed with
   `build_scanner_correlation`, suppression is `unknown`, and a `partial` gap is recorded. When
   the shard is present, its lead facts must cover exactly the accepted source-SAST
   observations and agree with the severity rule, and its audit counts per severity must match;
   a contradiction is an integrity failure. The assembler enumerates accepted shards
   exhaustively and never pages through a bounded MCP route such as `query_observations`.
3. **Lane A.** Admit every lead whose reported or assessed severity is in `admit_severities` (default
   `critical`, `high`, `unknown`) under `admission_basis` (`lanes.lead_admission_basis`: `either` by
   default, `reported` for the earlier effective-severity policy, `assessed`) from every family, plus every lead whose advisory is KEV-listed
   when `admit_kev` (`lanes.lead_admission_kev`, default `true`) is set. Every admitted lead goes in exactly
   one `finding_lead` package, including suppressed, duplicate, unresolved-location and unknown-severity
   records. Leads of one defect site share a package: the same file, within `packages.lead_cluster_lines`
   lines (default `8`), the same function, and the same sink or weakness class. One package holds at most
   `max_leads_per_package` leads (default `16`), and a group that is too large is split.
   Preserve the original identity, native and reported severity, and the
   assessment reason or unresolved triage gap separately.
   Duplicate and suppression state is context, not a reason to remove the package.
4. **Lane B.** Build accepted graph-operation units with exact source sites and bounded generated
   boundary context when supplied; retain component/build-unit path batches (`unit_max_files`)
   as whole-file fallback. Assign a located lead to at most one operation or fallback unit.
   Rank units by `review-unit-rank/6`: the sum of available signals
   in integer points 0–1000 (LPS, SII, hotspot, distinct invoked operation sites under the retained
   `tag_density` setting name, lead hints by effective severity (`lead_hint_high` for critical and high,
   then medium/low/info; members of a repeated pattern add none),
   `advisory_kev` = 250 when any advisory lead in the unit is KEV-listed, and `advisory_epss` =
   250 times the highest EPSS percentile, and `model_check` = 250 when the accepted threat model names a line
   of the unit as an authentication or key-material step), then the count of known signals, then the unit's lead count,
   distinct scanners, first path and operation line, then unit key. A
   missing signal is `unknown` with reason `producer_unavailable`, `no_record`,
   `feed_unavailable` or `history_unavailable:<reason>`, never zero. `no_record` means the file's
   source has history but none for that file; `history_unavailable:<reason>` means its source has no
   history at all, with the source's own reason, such as `history_unavailable:no_git_metadata`; a unit without advisory leads scores a true zero for both
   advisory signals. With `hunt_max_units = "all"` every unit receives hunt packages in this
   order; under an integer every unit beyond it is a `skipped` gap with reason `below_hunt_cutoff`. A unit
   has one hunt package per share of its source (`max_view_source_lines`), and `next_partition` names
   the following one. Its menu lists the leads at that source, those without a finding-lead package of
   their own first, then by reported severity and identity, and embeds no source or raw scanner
   output. There is no fixed number of leads per package. When a body exceeds `max_package_bytes`,
   neighborhood and campaign routing rows go first and only as many as needed, then the candidate trust
   boundaries, then leads from the end of the menu; the unit context document keeps all of them, the view lists what is left out in
   `omitted_rows.jsonl`, and a `truncated` gap of the package names each cut with its count. Context beyond
   `max_context_entries`, or beyond the byte bound of a single-lead package, is omitted with a
   `truncated` gap and `omitted_context`. Leads are never dropped, and one lead never
   fails the step: a package that still exceeds the bound with a single lead and nothing left to
   omit is written at its size. A `partial` gap (`package_size` for a finding lead, `lane_b_hunt`
   for a hunt partition) names its largest part, the lane step counts such packages in
   `packages_above_max_bytes` and logs each as `INFERENCE_REVIEW_PACKAGE_ABOVE_MAX_BYTES`. What a
   model reads stays bounded by `max_view_bytes` and by its own input limit. Units, menus and
   `scope.source_ids` hold first-party source files only (`SourceFile.disposition`,
   `settings.source_dispositions`, T-165); a lead located in a vendored, SDK, generated or test file,
   or matching a stylistic rule class (`settings.lead_filters`, T-167), is listed in the manifest's
   `admission` as `not_admitted` with `residual_coverage: outside_review_scope` and its `exclusion`
   reason, counted under `counts.dispositions`, and never a gap. A lead without a source path follows the
   [origin that indexing decided](indexing-and-query-reuse.md#whose-code-a-bytecode-finding-is-in): a library
   finding is excluded, an `undecided` one stays in scope and is counted apart from `first_party`.
   The manifest retains source identities and `coverage_scope` even below the hunt cutoff.
   Operation-only review is not whole-file coverage. Generated model identities remain
   routing context; `review/behavior.py` verifies their origin, hashes and original citations.
5. Form the expected set `E` of all admitted leads (by severity or KEV listing), including
   suppressed and duplicate IDs, and `F` from finding-lead packages. Require `E ⊆ F` per family and
   severity, exactly one package
   per ID, and no invented ID. Each hunted unit's context document lists every lead of the unit exactly
   once, with the partition that shows its source; the leads of a unit below the cutoff are accounted for by its `below_hunt_cutoff` gap.
   Any violation raises `IntegrityError`.
6. Publish a run-owned manifest (`appsec-review/review-package-manifest/1`) listing every
   package id, kind, lane, family, partition, SHA-256 and size; the accepted input shard hashes;
   the evidence-map hash; the CWE reference record; ranked units with their basis and hunt state;
   every gap; per-family and per-severity counts, including KEV-admitted leads; and both audits. Its shape is
   [review-package-manifest.schema.json](../schemas/review-package-manifest.schema.json), checked before the
   manifest is hashed and again on verification (`review/schemas.py`); a violation raises `IntegrityError`
   and blocks publication. `publish_packages` writes and verifies the bytes, and
   the review job consumes the manifest only after `verify_package_manifest` succeeds. Producer
   failure publishes explicit gaps; membership or integrity failure blocks the handoff.

## Bounded retrieval and producer dependencies

| Slice | Current accepted producer/index | Query or precompute | Missing dependency and required gap |
|---|---|---|---|
| All languages, source | target catalog `source`; Tree-sitter `analysis` where grammar/scope succeeds | `search`, `find`, `read_excerpt`, `trace`, `query_precomputed(symbol_links)` | Parse failure or unsupported grammar is per language/scope; no symbol/call graph inference from syntax alone. |
| C/C++ build units | language build, compiled analysis, clangd symbols; `build`, `compiled`, `analysis`; CodeQL graph exports normalized by `job_code_graph_index` into `graph` | `query_build_security`, `query_artifacts`, `symbol_links`, `query_code_graph` | Graph families are per CodeQL scope and family, with `complete`/`partial`/`unavailable` rows. LLVM direct-call and Clang AST are cross-check inputs only. Joern is deprecated and absent from runs by default. |
| Other configured CodeQL languages | accepted build/artifact, observation and graph shards for successfully published scopes | `query_artifacts`, `query_codeql`, `query_code_graph`, `build_provenance`, `scanner_correlation` | Export packs are configured beyond C/C++; actual family coverage is determined by accepted per-scope publication, not language presence. See [code intelligence](code-intelligence.md). SARIF path steps alone do not become general graph edges. |
| PHP, shell and other catalog languages | source/Tree-sitter and applicable SAST observations | `query_observations`, `scanner_correlation`, `search` | CodeQL, compiled and symbol lanes unavailable unless a matching accepted shard exists. |
| Cross-cutting build, CI, history, control and intelligence | accepted artifact, CI, history, priority, OWASP and pinned reference shards | `query_artifacts`, `query_ci_configuration`, `query_change_context`, `query_hotspots`; `query_precomputed` products `artifact_inventory`, `dependency_advisories`, `ci_trust`, `history_context`, `control_evidence`, `reference_intelligence` | Missing input/feed, stale feed or partial source yields a named query-set gap, not complete coverage. |

`indexing/matrix.py` computes language and build-unit cells from accepted shards;
`input_matrix.py` reconciles producer declarations against them. Current stage-1 products,
including `document_context`, and publication boundaries are described in the
[indexing job page](../operations/job_review_data_indexing.md#process).
The five link families are `representation`, `finding_source`, `package_advisory`,
`symbol_syntax` and `history_code`. The seven former graph query sets (`call_graph`,
`control_flow`, `dataflow`, `sarif_correlation`, `ast_ir_cpg_mapping`, `guards_ranges`,
`entrypoint_paths`) are retired: code-graph facts live in the `graph` index and are read through
`query_code_graph` ([code-graph precomputation](code-graph-precomputation.md)). `hotspot_context`
and `review_package` remain planned stage-3 products. `job_cpg_analysis` is deprecated and runs no
Joern unless explicitly enabled. The optional SQLite FTS image validates a derived
text stream; accepted in-process shards remain retrieval authority.

## Role-specific views and capability enforcement

The application creates a signed or MAC-protected, short-lived capability binding **run ID,
manifest hash, package ID and hash, role, round, tool allowlist, index and query-set allowlists,
entity scope, page/byte/depth caps and expiry**. MCP verifies the binding on every call before
dispatch, then intersects request filters and result identities with the package grant. A cursor
is bound to the same capability and query hash. `mcp/capability.py::ScopedRetrievalMcpAdapter`
implements this gate over the unrestricted `RetrievalMcpAdapter`, and review cells use the
equivalent in-process `review/capability.py::CellCapability`. Both apply the package's
`graph_scopes` grant to `query_code_graph` rows. Never hand workers the unrestricted adapter.

| View | Package content | Tool reach |
|---|---|---|
| Red discovery (`hypothesis_hunter`, `red_team_analyst`) | Hunt slice and lead menu, accepted context and gaps; no adjudicated labels | Bounded `search`, `find`, `read_excerpt`, `trace`, `coverage`, `query_observations`, `query_precomputed` and relevant domain queries inside the package scope. |
| Blue refutation | One normalized claim, original cited evidence, open obligations, relevant finding-lead package and scope; may seek counterevidence | Same bounded read routes for that claim's package, including contradicting evidence. No other claim transcript. |
| Blind verifier | One normalized claim and original evidence IDs plus the minimum scope; no red/blue narratives, scores, dispositions or actor/cache IDs | Independent fresh retrieval context and the same read-only scope. Seal its result before joining red and blue records. With several `independent_verifiers`, each gets the same package and none is told about another. |

No role receives arbitrary filesystem paths, shell, SQL, regex, target guidance, evaluator roots,
raw argv/environment, network access or writes. Current MCP routes on `main` are core search,
find, excerpt, trace, resolve, coverage, artifact/build/CI/CodeQL/change/OWASP queries, and
`query_hotspots`, `query_precomputed`, `query_observations`, `query_dataset_inventory` and
`query_code_graph` (`mcp/schema.py`). `query_code_graph` is the only graph route: closed modes and
exact subject identities over accepted, hash-verified `graph` shards, with caps from the run-bound
`jobs.job_code_graph_index.settings.graph`.

## Validation and Dagster handoff

Fixtures should include two languages and two build units; accepted High/Critical, unknown,
suppressed and duplicate SAST observations; a partial CodeQL scope; an unavailable Tree-sitter
scope; an ambiguous source mapping; a stale feed; a CPG binary without graph export; and
same-line contradictory evidence. Focused tests must prove schema rejection of extra fields,
stable package hashes under shuffled input, exact High/Critical and unknown membership across
partitions, unchanged lead IDs through suppression/deduplication, gap propagation, source-line
resolution, manifest/hash tampering rejection, package-scoped MCP denial, blind-view isolation,
cursor rebinding denial and reuse invalidation when one upstream shard changes. An empty query
with partial coverage must remain a gap.

Dagster exposes the job's units as visible dependencies. The implemented topology
(`[jobs.job_inference_security_review.steps]` in `appsec-review.toml`) is `scope.accept_manifest →
scope.assemble_scope → triage.lead_severity → packages.assemble_lead_packages / packages.assemble_hunt_packages →
lead_review.teams / hunt_review.teams` (each team unit runs red, normalization, triage, blue and
verifier and selected judge cells) `→ merge.claims → adjudicate.apply_policy → scoring.score_claims →
attack_chains.compose_candidates → attack_chains.refute_edges → attack_chains.verify_weakest_links →
completeness.audit → publication.publish_claim_ledger → publication.publish_handoff`.
Assembly and publication use immutable application attempts and a serialized accepted handoff;
Dagster schedules and records node outcomes. Every expected worker cell has one terminal record.
Ordinary producer/worker failures become scoped gaps; integrity and membership failures stop
publication. Resume fingerprints depend on accepted manifest, package bytes, guidance and
configuration so an upstream change invalidates only affected packages and worker cells.

## Ordered implementation

1. Done: schema version 4 (code-graph context roles, `retrieval.graph_families` and
   `retrieval.graph_scopes` on top of version 3's pinned-feed advisory context, weaknesses, KEV
   admission and advisory rank signals), deterministic assembly over accepted shards for both
   lanes, membership audits and manifest publication in `src/appsec_review/review/`. The fixture
   tests live in `tests/review/`, and the fixture builder is
   `tests/fixtures/inference_review/builder.py`.
2. Done: `job_inference_security_review` consumes the verified package manifest; the Dagster
   acceptance and `tests/integration/test_code_graph_end_to_end.py` run lead and hunt packages end
   to end.
3. Done: capability-scoped dispatch (in-process `CellCapability`, `ScopedRetrievalMcpAdapter`) and
   red, blue and blind projections, with denied cross-package and cross-scope queries tested.
4. Implemented beyond the original C/C++ slice: configured per-language graph exports feed
   accepted `graph` shards. Per-language live verification and remaining producer limits are
   tracked separately; registration is not successful target coverage.
5. Implemented: inference fan-out, adjudication, finding/score publication and the downstream
   completion gate/report path. The document-candidate integration described above remains
   separate; see [review inference](review-inference-and-guidance.md) and
   [reporting](reporting-and-metrics.md) for current boundaries.


## Tuning and whole-job recovery: `job_review_package_assembly`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.max_dependencies_per_package` | `500` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_entry_points_per_package` | `200` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_findings_per_package` | `200` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_guards_per_package` | `500` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_page_size` | `20` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_scopes` | `5000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_sinks_per_package` | `200` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_units_per_scope` | `500` | coverage | positive integer; exact parser/cross-field bounds† |

A host reviewing a very large target can raise `max_sinks_per_package`, `max_guards_per_package`,
`max_findings_per_package` and `max_dependencies_per_package` in its untracked
`APPSEC_REVIEW_EXCLUSIONS_FILE`, also for a run that already started. The same file takes the element,
threat and bundle limits of `job_threat_model_generation`, the fact and search limits of
`job_review_data_indexing` and the discovery, evidence and tag limits of `job_owasp_control_assessment`. This is a stopgap until these jobs process their input in batches.

† The [executing job/parser](../../src/appsec_review/jobs/job_review_package_assembly/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.publication.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
