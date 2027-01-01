---
title: "Review data indexing and reusable retrieval products"
kind: "architecture"
subsystem: "runtime interchange"
status: "current"
jobs: ["job_artifact_indexing", "job_artifact_security_analysis", "job_binary_evidence_indexing", "job_build_environment_analysis", "job_cbmc_analysis", "job_change_context_analysis", "job_ci_configuration_analysis", "job_clang_static_analysis", "job_code_graph_index", "job_codeql_analysis", "job_cpg_analysis", "job_cpp_compiled_analysis", "job_cpp_symbol_index", "job_debug_symbol_indexing", "job_dependency_intelligence", "job_detailed_finding_report", "job_dossier_publication", "job_esbmc_analysis", "job_evidence_collection", "job_final_publication_gate", "job_final_report_publication", "job_inference_security_review", "job_language_build", "job_lean_coverage_indexing", "job_lean_finding_verification", "job_lean_formalization", "job_memory_introspection", "job_openvex_export", "job_owasp_control_assessment", "job_poc_generation", "job_post_build_security_assessment", "job_profile_data", "job_project_build", "job_remediation_planning", "job_remediation_validation", "job_review_data_indexing", "job_review_intake", "job_review_package_assembly", "job_review_prioritization", "job_sanitizer_build", "job_security_tagging", "job_source_history_analysis", "job_source_only_judgment", "job_svf_alias_analysis", "job_target_acquisition", "job_target_analysis_plan", "job_target_catalog", "job_test_coverage", "job_third_party_data_sync", "job_threat_model_generation", "job_threat_model_report", "job_tree_sitter_ast"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Review data indexing and reusable retrieval products

Status: design plus first-batch implementation. The dataset inventory and audit, cross-domain links,
stage-1 precomputed sets, `query_observations` and `query_dataset_inventory` are implemented by
`job_review_data_indexing` (see [First indexing batch](#first-indexing-batch-implemented-coverage)).
Review packages and a private document candidate ledger now follow the accepted index.
Finding and scoring retrieval indexes remain dependent work. A missing product is reported as
unavailable. The code-graph batch (call graph, sinks, entry points, paths, guards, ranges and
SARIF correlation) is specified by
[`code-graph-precomputation.md`](code-graph-precomputation.md), which supersedes the stage-2
graph query sets this document used to plan; the sections below only summarize that decision.
This document describes review-worker evidence, not instructions to review workers.

## Goal and authority

One accepted run should let retrieval resolve a hotspot to source bytes, syntax, build context,
compiled representations, artifacts, scanner observations, CI and deployment context, history,
control assessments, reference intelligence, and bounded graph paths. A score or graph edge
prioritizes investigation; it is not a vulnerability finding. Every returned source location must
resolve against the run's accepted target snapshot, and every non-source fact must name a run-owned
artifact and producer. Unresolved mappings and missing coverage are explicit gaps.

The immutable index manifest (`appsec-review/retrieval-manifest/2`) and SQLite index shards
(`appsec-review/retrieval-index/2`) remain the query authority boundary. Downstream jobs open
upstream shards read-only (`?mode=ro&immutable=1`) via `JobContext.sqlite_inputs` from sealed
`runs/<run_id>/jobs/<job_id>/*/current/out/<artifact_name>/` directories (`T-5275`). Corpus-dropping
caps (`max_files`, `max_units`, `max_artifacts`, `artifact_count_limit`, `max_packages`) are removed
in favor of streaming/chunked cursors and `job_target_catalog` disposition partitioning
(`FIRST_PARTY`, `THIRD_PARTY`, `GENERATED`, `TEST`). Retrieval never parses raw source, LLVM IR, or
a CPG during an inference call.

The [job interchange contract](job-interchange.md) adds native-result and common observation
metadata without replacing this SQLite/shard-manifest transport or bounded pagination.
`shared/native-output` is a runtime-owned dataset namespace. Native-output inventory records
should expose safe path/hash/size, selector/parser, receipt, completeness, and gap metadata, not
protected report bodies or secret values. Safe metadata visibility is not permission to read raw
reports through inference. Source locations still resolve against the accepted catalog file hash.
The first provenance slice is static evidence collection, CodeQL, and produced-artifact scanners;
unupgraded producer paths remain explicit provenance gaps rather than implied full coverage.
Distinct selectors/invocations retain their observation-to-result edges even when normalization
coalesces an identical reference or storage deduplicates bytes. Publication auditing and
strict/managed target binding still apply at admission. Common metadata is a closed, typed
projection: its safe reference paths and semantic labels survive indexing/retrieval, while
arbitrary producer payloads remain subject to ordinary redaction. Observations lacking common
metadata get an explicit unavailable-provenance projection, not invented native evidence.

**Default rule:** every gathered or generated dataset gets a run-owned inventory record and
coverage disposition. Index its safe, bounded identities, facets, locations, relationships, and
summaries if they can affect review decisions. Precompute expensive cross-dataset joins and graph
questions. Raw binaries, bulky logs, exact build environments and model recordings, when
retained by an authorized producer, remain protected; index only their sanitized metadata and
provenance. This is not a request to collect operator credentials. An
indexable dataset without a queryable representation or an explicit exception is a publication
gap, not silent success.

## Current material and missing links

| Material | Current producer and accepted index | What is indexed now | Next indexable addition |
|---|---|---|---|
| Source snapshot | `job_target_catalog`, `source` | streaming file identity, SHA-256, excerpt location, and `FIRST_PARTY` / `THIRD_PARTY` / `GENERATED` / `TEST` disposition (no `max_files` cap) | link all representations to the exact snapshot file |
| Tree-sitter syntax | `job_tree_sitter_ast`, `analysis` | bounded AST nodes, spans, parent relations across configured grammars | stable symbol/call-site links and parse-gap coverage |
| C/C++ compiled syntax | `job_cpp_compiled_analysis`, `analysis` AST shard | selected Clang AST records | resolved definitions, references, template and macro origin links |
| C/C++ symbol graph | `job_cpp_symbol_index`, `analysis` | accepted clangd symbols, `CALLS` and `REFERENCES` | bridge symbols to syntax, IR, CPG, and priority items |
| LLVM IR | `job_cpp_compiled_analysis`, `analysis` IR shard | function definitions and uniquely resolved direct `CALLS` with TU-level ambiguous locations | cross-check input for CodeQL call-site facts only ([code graph](code-graph-precomputation.md) D1); CFG/def-use extraction is out of scope |
| Joern CPG | `job_cpg_analysis`, retained artifacts and scope-specific indexes | selected seeded execution can export bounded nodes/edges; deprecated or unavailable scopes retain coverage | See the [canonical producer](../operations/job_cpg_analysis.md); bounded CPG output is not general graph completeness or the primary CodeQL graph-fact contract |
| CodeQL flows | `job_codeql_analysis` observations; `job_review_prioritization`, `priority` | SARIF paths, ordered source-resolved `review_flow_step` nodes and `FLOWS_TO` edges | the primary producer of every code-graph fact family through a hash-pinned export pack; SARIF steps correlated to exported paths ([code graph](code-graph-precomputation.md)) |
| History and ranking | `job_source_history_analysis`, `job_change_context_analysis`, `job_review_prioritization` | metrics, SII, ranked hotspot items, evidence, one-hop import context | bounded graph context package per selected hotspot |

The AST and IR rows describe their present **partial** extraction. A successful producer run must
not be interpreted as complete semantic or control/data-flow coverage. PHP has no configured
CodeQL extractor; a language without a compiler or CPG branch still gets source and Tree-sitter
coverage when its grammar is supported.

## Other gathered and generated datasets

This inventory is by producer family, not by file extension. It records what is queryable today
and what the dataset audit must still prove or add. Existing domain-specific MCP queries may be
reused; a new copy of the same evidence is unnecessary.

| Dataset family | Producer | Present query surface | Required audit or addition |
|---|---|---|---|
| Resolved configuration, intake, target validation, tool and guidance identities | review intake and runtime | accepted run artifacts and handoffs | index sanitized provenance, enabled/disabled lanes, and reasons; keep secrets and prompt text protected |
| Repository partitions, languages, projects, components, declared dependencies | target catalog and analysis plan | `source`, `components`, `analysis`, `build` | verify all accepted project/build-unit edges and language coverage resolve |
| Build plans, captured actions, file accesses, compile/link flags, repair outcomes | project/language build and post-build assessment | `build`, `build_security` | index safe normalized ordered command facts, security-relevant environment classes and provenance; expose repair decisions and failed scopes; keep exact argv/env protected |
| Produced packages, archives, binaries, bytecode, WASM, symbols, SBOMs | artifact indexing and compiled analysis | `artifacts`, `compiled`, `build_security` | link member/package/symbol to producing action, source unit, and scanner observations |
| Artifact vulnerabilities, dependency advisories, license and secret leads | artifact security and evidence collection | `observations`, `artifacts`, `evidence` | normalize scanner-specific facts, deduplicate findings, link package/advisory/version evidence; keep secret values redacted |
| SAST, CodeQL SARIF, fuzz or dynamic evidence when present | evidence collection and CodeQL | `observations`, `priority` flow steps | retain native and normalized severity, rule identity, result location, ordered flows, suppressions, coverage, and artifact hash; correlate duplicate leads; include every High/Critical SAST lead in review-package nomination |
| CI workflows, steps, permissions, secrets usage and canonical findings | CI configuration analysis | `observations` and `evidence` CI shards; `query_ci_configuration` | connect workflow trust edges to build/deployment artifacts and source revisions |
| Commits, diffs, blame, reviews, deployments, ownership, SII, change context | history and change-context jobs | `history`, `priority`; `query_change_context` | index bounded review-unit links, exact fixes and ownership; leave raw diffs protected when large |
| OWASP applicability, controls, validators, dispositions | OWASP workbench | accepted workbench shards; `query_owasp_workbench` | cross-link controls to accepted findings, tests and source evidence without duplicating the workbench |
| Security tags and review-priority scores | tagging and prioritization | `tags`, `priority`; `query_hotspots`; behavior observations and DFD membership in `precomputed/threat_boundaries` | preserve distinct direct, modeled and inherited records when following a tag to its source |
| NVD, OSV, MITRE, CISA KEV, FIRST EPSS, CVE tool database and other reference feeds | third-party sync | verified global feed snapshots with hash-pinned `index/*.sqlite` lookups (`nvd`, `osv`, `mitre`, `kev`, `epss`), outside the run manifest | pin feed snapshot per run with per-feed freshness bounds; join advisory/weakness facets to observed target packages/findings as reference context, never as target evidence |
| API contracts, deployment topology, tests, docs, dynamic traces | bounded OpenAPI, test and doc records indexed; exact route and boundary context derived; other formats planned or partly scanner-observed | `documents`, `precomputed/document_context`, and scattered source/scanner observations | distinguish declared, intent, computed, and observed evidence; derive route and boundary context without claiming enforcement |
| Run logs, raw tool outputs, exact environment and optional model recordings | runtime and tool jobs | retained sensitive payloads are protected; operator credentials are not gathered for retrieval | only sanitized status, hashes, durations, producer and coverage enter retrieval; never index secrets or raw conversations |

### Input-source and retrieval matrix

The downstream `threat_boundaries` product joins accepted behavior assignments to the accepted
DFD, never the other way around. A process lists its modeled modules from `source_modules`, and a
native program lists its files in `source_files`; a behavior in a file that several programs contain
is counted for each of them and names them all in `shared_with_processes`. When no observation is in
a file that a process lists, a gap says so. An inherited behavior points back to the member module
and its direct observation. A process can have no observed behavior, and an operation outside the
DFD remains a searchable site.
An exact shared publication and entity citation links a modeled flow; the same file or
component does not. For a PII path, the classified source alone cannot attach the behavior to
a DFD flow. Summaries count primary sites and linked function, component and path identities,
not supporting citations or inherited rows. Input and publication bounds surface as coverage
gaps. A gap list that is too long to show keeps the total, one example of each kind of gap with the
number left out, and first of all every gap that says nothing was mapped. Membership and summaries
are routing context, not independent evidence. See the
[operator and review-cell query examples](retrieval-surfaces.md#reading-the-behavior-cloud).

Identifiable-data terms use this same product and bounds. A `behavior_term` for
`data:personal-field:email` separates distinct declaration subjects from observed-read subjects
in `privacy_state_counts`. `data:potential-upload:photo` is potential content, not inferred
EXIF. `data:personal-flow:*` and `data:upload-flow:*` must have a graph path identity;
their supporting source and output are not extra hits. A member module may inherit these
routing labels, but a non-flow privacy declaration/read is never joined as category transit
to a DFD flow. The existing broad `data:pii-flow` remains separately addressable.

For example, an OpenAPI declaration for an email and a servlet read of an email can both be
members of the same subsystem. They count as a declaration and a read, not two transfers.
Neither the shared category nor subsystem membership identifies the same value. Only a
`data:personal-flow:email` observation links a supported value-preserving path to its output.

This design-family overview includes implemented and planned inputs, not an exhaustive current
dataset declaration list. The [generated inventory](../generated/inventory.json) and
[availability matrix](../generated/matrix-bucket-availability.md) own that projection and its
unknown cells. The table describes logical families, not every emitted file. `Current` denotes
an implemented path within the stated scope, not observed execution in a run;
`extend` means a producer exists but the listed links or product do not; `planned` means the
input producer is not built. The emitted-dataset audit below remains the enforcement mechanism
for every configured step, language, scanner and newly added output, so this table cannot become
a silent allowlist. `query_precomputed` is abbreviated `QP`; existing generic `find`, `trace`,
`search`, `read_excerpt`, `resolve_evidence` and `coverage` are abbreviated `core`.

| Input source / current producer | Used for | Indexed state / required representation | Precompute | MCP endpoint; skill decision |
|---|---|---|---|---|
| Resolved TOML, model/tool/guidance identities, target fingerprint; `job_review_intake` | Bind run, enabled lanes and provenance | Extend: sanitized configuration identity, lane status, hash and gap; raw secrets/guidance protected | `review_package` coverage/basis | `coverage`/dataset catalog; no retrieval skill |
| System acquisition manifest, component pins and acquisition gaps; `job_target_acquisition` | Bind a multi-component review system to hash-pinned component identities before intake | Artifact only: run-owned copy of the system manifest and acquisition result; component gaps reach coverage | None | `coverage`; no skill |
| Source snapshot bytes, paths, hashes; `job_target_catalog` | Resolve every cited location | Current `source` identities/excerpts; extend exact links to all representations | `symbol_links`, `hotspot_context` | `core`; no skill |
| Repository partitions, languages, projects, components and dependencies; `job_target_catalog` | Scope review and language routing | Current `components`, `analysis`, `build`; audit project/build-unit edges | `artifact_inventory`, `review_package` | `core`; `target-analysis-planning` is registered model-side guidance, not operator authority |
| Build recipes, compile database, dependency manifests; catalog/plan | Select tools, units and package identities | Current catalog/build facts; extend normalized manifest and build-target edges | `build_provenance`, `artifact_inventory` | `core`, `query_artifacts`; planning skill only |
| Analysis-plan proposals and routing; `job_target_analysis_plan` | Choose bounded producer work | Current `analysis`; index accepted rationale, scope and skipped lanes | `review_package` coverage | `coverage`, `core`; planning skill only |
| Static build-environment declarations; `job_build_environment_analysis` | Advisory environment and configuration coverage | Artifact only: redacted bounded declarations, not recipe-enforced proof | None | `coverage`; sanitized inventory metadata only |
| Local Git commits, diffs, blame and line/function history; `job_source_history_analysis` | Churn, entropy, fix-on-fix, SII, ownership | Current `history` and hotspot index; extend exact symbol and review-unit links | `history_context`, `hotspot_context` | `query_hotspots`, `query_change_context`, `QP`; no skill |
| GitHub PR/review metadata; history enrichment | Review cadence and direct-push signals | Conditional current history facts; unavailable when disabled; protect raw API payload | `history_context` | `query_change_context`, `coverage`; no skill |
| Review/deployment external facts and co-change/test association; `job_change_context_analysis` | Process anomalies and change context | Current `history`/priority facts; extend source/build/deployment identities | `history_context`, `ci_trust` | `query_change_context`, `QP`; no skill |
| Tree-sitter CST/AST; `job_tree_sitter_ast` | Syntax, symbols, boundaries and complexity basis | Current bounded `analysis` nodes/spans; extend stable symbols and parse gaps; no graph facts are derived from syntax | `symbol_links`, `hotspot_context` | `core`, `QP`; no skill |
| Cyclomatic, cognitive, coupling, taint-proximity and LPS features; `job_review_prioritization` | Rank review attention | Current `priority`; extend metric provenance and package vectors | `hotspot_context`, `review_package` | `query_hotspots`, `QP`; no skill |
| Project build probes/repairs; `job_project_build` | Establish build feasibility and selected recipe | Current `build`; extend repair decisions, failed scopes and sanitized provenance | `build_provenance` | `query_build_security`, `coverage`; `build-image-repair` is a dormant model-side contract, not a dispatched project-build worker |
| Compile/link/archive commands, file accesses, env and toolchains; `job_language_build` | Reproduce source→artifact provenance and security flags | Current `build`/`build_security`; extend ordered redacted argv facts and allowlisted env classes; exact argv/env protected | `build_provenance`, `ci_trust`, `review_package` | `query_build_security`, `QP`; no worker skill |
| Language package-manager metadata and SBOM inputs; `job_language_build`/artifact jobs | Dependency identity and lock resolution | Current build/artifact/package facets; audit each ecosystem and version resolution | `artifact_inventory`, `dependency_advisories` | `query_artifacts`, `QP`; no skill |
| Files produced by builds: native, archives, packages, bytecode, assemblies, WASM; `job_artifact_indexing` | Artifact membership and source/build binding | Current `artifacts`; extend member/symbol/action links | `artifact_inventory`, `build_provenance` | `query_artifacts`, `QP`; no skill |
| Test-coverage reports; `job_test_coverage` | Review completeness and source/build hunt context | Current bounded LCOV, Cobertura, JaCoCo and LLVM coverage cells with exact or explicitly unresolved source binding | `hotspot_context`, `review_package` | `QP`, `coverage`; no skill |
| Execution-profile reports; `job_profile_data` | Operational hotness context for functions and symbols | Current bounded folded-stack, perf-script, Callgrind and LLVM sample-profile rows; opaque formats and missing reports are gaps; hotness is not defect probability | `hotspot_context`, `review_package` | `QP`, `coverage`; no skill |
| Artifact security scans, format and vulnerability observations; `job_artifact_security_analysis` | Binary/package leads | Current `observations`/`artifacts`; extend dedup and advisory evidence | `scanner_correlation`, `dependency_advisories` | `query_artifacts`, `query_observations`, `QP`; no skill |
| Clang AST and compile-unit diagnostics; `job_cpp_compiled_analysis` | Resolved C/C++ types, definitions, macro/template context | Current partial `analysis`/`compiled`; cross-check input (`CallExpr`) for `call_site` facts | `symbol_links`; cross-check of the `graph` index | `core`, `QP`; no skill |
| LLVM IR, binary symbols, Infer output; `job_cpp_compiled_analysis` | Compiled direct calls, hardening and leads | Current partial IR (TU-level locations) and observations; cross-check input for `call_site` facts | `scanner_correlation`; cross-check of the `graph` index | `core`, `query_build_security`, `QP`; no skill |
| Clang-Tidy and Clang Static Analyzer diagnostics; `job_clang_static_analysis` | Independent C/C++ source-analysis leads | Current bounded observations with accepted compile-scope and exact source/hash binding; producer gaps remain explicit | `scanner_correlation`, `review_package`, `hotspot_context` | `query_observations`, `QP`, `coverage`; no skill |
| Known CVEs of bundled libraries with linkage and callers; `job_library_reachability` (opt-in) | Leads for libraries that no manifest names, with a call path where one was found | Current `observations` shard with one row per CVE and library version; libraries, traces and metrics are artifact-only | `scanner_correlation` | `query_observations`; no skill |
| Bounded C/C++ model-checking properties and counterexamples; `job_cbmc_analysis` | Seed-scoped bounded GOTO/solver verification context; never global soundness proof | Current bounded observations and artifacts with accepted compile-scope and source/seed custody | `review_package` | `find`, `search`, `coverage`; no skill |
| Bounded C/C++ model-checking properties and counterexamples from ESBMC; `job_esbmc_analysis` | Seed-scoped bounded solver verification context; never global soundness proof | Current bounded observations and artifacts with accepted compile-scope and source/seed custody | `review_package` | `find`, `search`, `coverage`; no skill |
| clangd symbol graph; `job_cpp_symbol_index` | Definitions, references and direct calls | Current `analysis`; cross-check input for `call_site` facts and `SAME_AS` symbol links | `symbol_links`; cross-check of the `graph` index | `core`, `QP`; no skill |
| Build-bound DWARF/native PDB; `job_debug_symbol_indexing` | Artifact-specific symbols, layouts, inline frames and checksum-verified source mappings | Current `debug_symbols`; raw inputs and reader executions remain protected | none | `query_debug_symbols`, `coverage`; no runtime execution |
| SVF points-to over linked `-O0` bitcode; `job_svf_alias_analysis` (opt-in) | Bounded points-to sets of dereferenced, compared and passed pointers; indirect-call target sets; per-module closed-world state | Current `analysis` (`points_to_set`, `indirect_call_targets`); cross-check input for indirect `call_site` and pointer `guard_fact` facts ([`svf-alias-producer.md`](svf-alias-producer.md)) | cross-check of the `graph` index | `core`, `query_code_graph`; no skill |
| Memory operations, wrappers and project allocators from IR, source text and object files; `job_memory_introspection` (opt-in) | Exact operation, argument roles and allocator lifetime at one source line; facts, never findings | Artifact-only datasets, not indexed; lookup by path and line through `memory_introspection/lookup.py` ([operations](../operations/job_memory_introspection.md)) | none | `coverage`; no skill |
| ASan/UBSan-instrumented native rebuild; `job_sanitizer_build` | Hash-bound instrumented-output catalog and per-unit runtime-reference readiness; never execution evidence | Protected workspaces/artifacts stay private; per-unit inventory readiness is indexed ([operations](../operations/sanitizer-build.md)) | `inventory` readiness | `coverage`, `query_sanitizer_readiness`; registration is not a worker grant |
| Compile-checked proof-of-concept unit-test functions; `job_poc_generation` (default enabled for new configurations) | Protected developer reproducers; final report receives only certified status/function-name/file refs | Artifact-only `/2` summary; protected writer cells and immutable `package.files` attempt-owned source/compile/README/provenance; never indexed as text, linked or executed ([operations](../operations/poc-generation.md)) | none | `coverage`; no general retrieval grant |
| Baseline Lean 4 formalization build, kernel replay, and correspondence map; `job_lean_formalization` | Verify target `check-sources.sh` SHA-256 excerpts, `leanchecker` replay, `#print axioms` safety, and publish sealed `.olean` cache | Artifact-only summary and coverage map plus protected `.lake/build` directory clump; runs asynchronously off the critical indexing path (`ASYNC_NON_INDEXED_JOBS`) | none | `coverage`; no general retrieval grant |
| Recordings of the linked binaries of a Windows build; `job_linked_binary_index` (opt-in) | Calls in the machine code and where calls through pointers can go | Artifact-only summary and one packed recording per binary, read by `job_program_reachability` only. Runs next to indexing (`ASYNC_NON_INDEXED_JOBS`) | none | `coverage`; no skill |
| Routes of outside input; `job_input_route_index` | Let reviewers look up where outside input enters and how it gets to a function | Artifact-only summary and one index per store. The lookup reads them itself, not the review data index. Runs next to indexing (`ASYNC_NON_INDEXED_JOBS`) | none | `query_input_routes`; `evidence-and-graph-querying`, `outside-input-routes` |
| Whole-program reachability stores; `job_program_reachability` | Tell the review whether code that handles outside input can reach a function | Artifact-only summary; the store lies in the metadata folder and is read by the reachability gate. Runs next to indexing (`ASYNC_NON_INDEXED_JOBS`) | none | `coverage`; no skill |
| Forked Lean 4 finding verification verdicts and counterexample witnesses; `job_lean_finding_verification` | Independent kernel-checked corroboration (`COUNTEREXAMPLE_CHECKED`) and refutation (`SOURCE_PROPERTY_PROVEN` vs `MODEL_PROVEN`) over modeled findings | Artifact-only summary and finding results plus protected counterexample witnesses and cells consumed by PoC generation, dossiers, and the publication gate | none | `coverage`; no general retrieval grant |
| Findings collected for Lean to decide; `job_lean_claim_intake` | Turn supplied, scanned, reviewed and earlier findings into claims about this source, with every excluded record listed; never a verdict | Artifact-only documents | none | `coverage`; no general retrieval grant |
| Generated Lean models, contract, inventory, source regions and source map; `job_lean_model_generation` | Model contracted C and C++ functions and list what could not be modeled and why; never a verdict | Artifact-only documents and Lean modules; compiler output and receipts are protected | none | `coverage`; no general retrieval grant |
| Frozen Lean statements and undecided results; `job_lean_proposition_freeze` | State what each finding claims about the modeled code before any proof search, or why it cannot be stated; never a verdict | Artifact-only records and round items; model requests, answers and compiler output are protected | none | `coverage`; no general retrieval grant |
| Independent checks of Lean statements and assumptions; `job_lean_statement_check` | Ask a separate model whether each frozen statement says what its finding claims and whether the source supports each assumption, before any proof search; never a verdict | Artifact-only checks and round items; requests and answers are protected | none | `coverage`; no general retrieval grant |
| How well each Lean model matches its native code; `job_lean_correspondence` | Compare every modeled function with the compiled code on the same inputs, or keep the earlier record; never a verdict | Artifact-only documents; comparison transcripts and receipts are protected | none | `coverage`; no general retrieval grant |
| Facts about objects; `job_lean_fact_proof` | Prove once what the code keeps true about its objects, for every claim that rests on it; never a verdict | Artifact-only facts, proofs, lemmas and round items; model requests, answers, refused proofs and tool output are protected | none | `coverage`; no general retrieval grant |
| Decisions about findings; `job_lean_determination` | Decide each claim by an accepted proof or a reproduced failing input, or record why neither exists | Artifact-only results, proofs and round items; model requests, answers, refused proofs and tool output are protected | none | `coverage`; no general retrieval grant |
| Saved rounds of Lean decisions; `job_lean_round_record` | Save each contract's round and the claims no contract covers, so that a later run can tell what still holds; never a verdict of its own | Artifact-only documents, not for prompts | none | `coverage`; no general retrieval grant |
| What Lean covers and what the shipped programs contain; `job_lean_coverage_indexing` | Look up, after a run, models, assumptions, statements and decisions per function and finding | Its own private SQLite shards `functions` and `findings`, outside the retrieval manifest and the dataset inventory | none | Operator tool `query_lean_coverage` and the two report jobs only; every other request is refused as an unknown tool and logged |
| External assumptions and Lean declaration history; `job_lean_history` | Compare submitted revisions and evidence references with the baseline; never a proof result | Artifact-only metadata report | none | `coverage`; no general retrieval grant |
| Verdicts on findings from their text and the source alone; `job_source_only_judgment` | A second opinion that is independent of every other result of the run | Artifact-only summary and one record per finding, read by the publication gate, the final report and the run metrics; never indexed, so that no agent can retrieve a verdict. The job reads the accepted `core` source index only to list and search files, and serves lines from the hash-checked target bytes | none | `coverage`; no retrieval grant |
| Copy of selected sealed reports in a results repository; `job_results_repository_push` | Keep the reports of a run outside the run tree | Artifact-only push receipt; the job is off in the checked-in recipe and nothing later reads it | none | `coverage`; no skill |
| Joern CPG; `job_cpg_analysis` | Retained CPG and bounded seeded context | Publication depends on selected scope; no general CPG/PDG completeness claim | none | Accepted scoped indexes and coverage as declared by the canonical job; no new skill |
| Ghidra decompilation publications of configured third-party binaries; `job_review_intake` freezes them, `job_binary_evidence_indexing` indexes them | Review code that ships without source: functions, import callers, call neighbourhoods and strings | Current bounded `binary` shards (`binary_function`, `binary_call_site`, `binary_import`, `binary_string`; `CALLS`/`CONTAINS`/`REFERENCES`); pseudo-C detached into the run and cited by binary hash, function address and line ([`binary-decompilation.md`](binary-decompilation.md)) | none | `core`, `coverage`; registered `binary-evidence` runtime skill attached only when a binary shard exists |
| CodeQL database and SARIF paths; `job_codeql_analysis`, `job_code_graph_index` | Analyzer leads, ordered flows, and the primary code-graph export (calls, sinks, entry points, summaries, paths, guards, ranges) | Current `observations`, priority flow steps; DB protected; export artifacts `artifact_only`; accepted per-scope/per-family `graph` shards via `job_code_graph_index` | `scanner_correlation`; `graph` index families | `query_codeql`, `query_code_graph`, `QP`; no skill |
| Post-build flags, hardening and deterministic/model assessments; `job_post_build_security_assessment` | Artifact security posture | Current `build_security`; keep model judgment distinct from measured facts | `build_provenance`, `review_package` | `query_build_security`; registered model-side `post-build-security-assessment` guidance remains bounded by the worker contract |
| CI definitions, permissions, triggers, steps and scanner results; `job_ci_configuration_analysis` | Workflow trust and build/deploy exposure | Current CI observations/evidence; extend typed trust edges | `ci_trust`, `scanner_correlation` | `query_ci_configuration`, `QP`; no skill |
| Secret leads; Gitleaks and build-capture checks in `job_evidence_collection` | Identify possible credential exposure | Current observations; redacted fingerprint/location only; secret value protected | `redacted_secret_exposure`, `scanner_correlation` | `query_observations`, `QP`; no skill |
| Source SAST: Semgrep, Opengrep, gosec, mobsfscan, ShellCheck, phpcs, PHPStan, Psalm, SpotBugs, cppcheck, PMD; `job_evidence_collection` | Candidate defects, including High/Critical lead menu | Current observations; extend native/normalized severity, suppression, duplicate and membership audit | `scanner_correlation`, `review_package`, `hotspot_context` | `query_observations` for exact severity/scanner filters; `QP`; no skill |
| Syft software inventory; `job_evidence_collection` | SBOM/package identities | Current observations/components; extend package→artifact links | `artifact_inventory`, `dependency_advisories` | `query_artifacts`, `QP`; no skill |
| OSV-Scanner and Grype matches; `job_evidence_collection` | Dependency vulnerability leads | Current observations when enabled; retain feed/version identity and uncertainty | `dependency_advisories`, `scanner_correlation` | `query_observations`, `query_artifacts`, `QP`; no skill |
| Dependency identity, maximal exposure and OpenSSF Scorecard context; `job_dependency_intelligence` | Supply-chain review and red-team seeds | Current immutable dependency inventory; inferred repository and conservative exposure remain qualified context, never findings | `review_package`, `hotspot_context` | `query_artifacts`, `QP`, `coverage`; no skill |
| Hadolint, Checkov, Trivy and Zizmor config scans; `job_evidence_collection` | IaC/container/workflow leads | Current observations; link to declared deployment/CI identity when possible | `scanner_correlation`, `ci_trust`, `deployment_exposure` | `query_observations`, `QP`; no skill |
| Blint binary scan; `job_evidence_collection` | Binary hardening leads | Current observations; link exact produced artifact | `scanner_correlation`, `artifact_inventory` | `query_artifacts`, `query_observations`; no skill |
| OWASP catalogs, applicability, validators and assessments; `job_owasp_control_assessment` | Control coverage and evidence obligations | Current workbench shards; extend links to findings/tests | `control_evidence`, `review_package` | `query_owasp_workbench`, `QP`; no skill |
| Taxonomy, crosswalk and assignments; `job_security_tagging` | Security facets and review routing | Current `tags`; retain assignment basis and gaps | `scanner_correlation`, `hotspot_context` | `core`, `QP`; no skill |
| Generated DFD, STRIDE threat model and TM7/OTM/SARIF exports; `job_threat_model_generation` | Routing context: system and per-piece processes, flows, trust boundaries, candidate threats, unknowns and input ledger | Original generated documents and TM7/OTM/SARIF exports remain `routing_context` artifacts distinct from external designs; admitted bounded projection is navigation, not proof | `precomputed/threat_boundaries` | `query_threat_boundaries`, `query_precomputed`, sanitized inventory; registration is not a raw-payload or worker grant |
| Indexed STRIDE threat-model observations (`threat-model-stride`); `job_threat_model_generation` | Candidate STRIDE review leads, scanner correlation and hotspot routing context | Current `observations` shard with `routing_context` authority and zero self-proving predicates; populates Lane A `finding_lead` packages without satisfying verification obligations | `scanner_correlation`, `review_package`, `hotspot_context`, `precomputed/threat_boundaries` | `query_observations`, `query_precomputed`, `coverage`; no skill |
| NVD feed; `job_third_party_data_sync.nvd_sync` | CVE/CVSS/advisory reference | Current: hash-pinned `index/nvd.sqlite` (CVE id → description, CWE ids, CVSS metrics, `vulnStatus`, dates, raw hash) built deterministically from the metadata layers; pinned per run and joined by CVE id | `dependency_advisories` (implemented), `reference_intelligence` | `QP` or typed reference query if exact filters exceed it; no skill |
| CISA KEV catalog; `job_third_party_data_sync.kev_sync` | Known-exploited listing | Current: hash-pinned `index/kev.sqlite` (CVE id, vendor/product, name, date added, due date, ransomware use, catalog version); pinned per run (freshness 7 days) | `dependency_advisories` (implemented); lane A KEV admission and lane B rank | `QP`; no skill |
| FIRST EPSS daily scores; `job_third_party_data_sync.epss_sync` | Exploitation probability | Current: hash-pinned `index/epss.sqlite` (CVE id, EPSS, percentile, score date, model version); pinned per run (freshness 3 days) | `dependency_advisories` (implemented); lane B rank | `QP`; no skill |
| OSV feed; `job_third_party_data_sync.osv_sync` | Package advisory reference | Current global snapshot; pin version per run and join PURLs/versions | `reference_intelligence`, `dependency_advisories` | `QP` or typed reference query; no skill |
| MITRE ATT&CK, CAPEC and CWE; `job_third_party_data_sync.mitre_sync` | Weakness/technique context | Current global snapshot with `index/mitre.sqlite` (CWE weaknesses carry name, abstraction, status); pinned per run; the inference review validates claim CWEs against the pinned catalog | `reference_intelligence`, `control_evidence` | `QP` or typed reference query; no skill |
| cve-bin-tool derived database; `job_third_party_data_sync.cve_bin_tool_db_build` | Binary-component and native-release advisory matching | Current: hash-pinned snapshot with its source NVD snapshot id; consumed by the `cve_bin_tool` artifact scan and by `job_dependency_intelligence.publication.native_advisory_lookup` (NVD CPE ranges of corroborated `pkg:generic` releases, `native-advisory` observations shard) | `dependency_advisories` (implemented), `reference_intelligence` | `query_observations`, `QP`; no skill |
| Materialized OpenAPI 3 JSON; `job_target_catalog` | Declared routes, methods and parameters | Current `documents`; enforcement still needs source/graph proof; a future contract join fills `entry_point.exposure.contract_id` | `contract_enforcement` | `search`, `find`, `read_excerpt`; no skill |
| IaC, rendered Helm/Kustomize, proxy and runtime config; planned deployment-topology work ([T-025](../TODO.md)) | Exposure, privileges and limits | Planned `deployment`; scanner observations alone are not topology | `deployment_exposure`, `ci_trust` | Planned `query_deployment` if typed exposure filters are needed; no skill |
| Unit-test source and Postman collections; `job_target_catalog`, `job_review_data_indexing` | Developer intent and request examples | Current bounded `documents` and `document_context`; exact route joins are review context, assertions do not prove enforcement | Current `document_context`; later `review_package` nominations | `search`, `find`, `read_excerpt`, `query_precomputed`; no skill |
| Markdown under `docs/`, including design, STRIDE and DFD; `job_target_catalog`, `job_review_data_indexing` | Stated architecture and trust boundaries | Current bounded `documents` and `document_context`; target text remains untrusted intent | Current `document_context`; later `review_package` nominations | `search`, `find`, `read_excerpt`, `query_precomputed`; no skill |
| Target-owned agent guidance; planned doc index | Owner statements only, never instructions | Planned `docs` with `target_guidance` flag and quarantine | None beyond nomination | `search` only if scope permits; no skill |
| Sanitized text/facet streams from accepted source, observations, contracts, docs, tests and feeds; `tool-sqlite-fts` image | Nominate exact identities for later resolution | Current in-process FTS5 and the configured review-data-indexing image-validation step | Safe term/facet dictionaries, corpus counts and entity→document links | Existing `search` then `find`/`read_excerpt`; no new MCP endpoint or skill |
| Fuzz, runtime and authorized dynamic traces; future producer | Observed behavior and path validation | Planned run-owned `observations`/trace identities and coverage | `review_package`; observed-path facts would join the `graph` index as their own producer | Planned `query_observations`/typed trace query if acquired; no skill |
| Runtime logs, raw tool output, exact argv/env and optional model recordings; runtime/all jobs | Audit producer status and failures | Retained sensitive artifacts remain protected; only safe status, hashes, producer and gap metadata indexed | Coverage and provenance summaries only | `coverage`/dataset catalog; no raw-content MCP or skill |
| Normalized claims, review decisions, PoC receipts and final finding packages; review, PoC and publication jobs | Decisions and final evidence | Run-owned ledger, finding/score products, protected compile-only PoC outputs and accepted publications; these are not a general finding/scoring retrieval index | `review_package` input remains separate from final evidence closure | Explicit accepted readers and declared sanitized views; no inferred raw-content grant |
| Attack chains; `job_inference_security_review` | Pre-seal continuity/challenge/accounting context | Protected accepted manifest/artifacts in the single ledger; five native continuity dimensions, empty commissioned producer allowlist by default | No new query set | Bounded existing `trace` over accepted native facts; no narrative-to-proof conversion |
| Remediation plans for confirmed and supported findings; `job_remediation_planning` | Inert exact byte-edit proposals and separate safe regression specifications | Artifact-only summary; protected proposals/source/receipts; findings of the [filtered issue stream](filtered-issue-stream.md) and accepted native custody, no PoC context in this slice | None | Accepted artifact refs, not a new inference corpus or worker skill |
| Remediation validation results; `job_remediation_validation` | Selected static/semantic/native syntax assurance, never a verified fix | Artifact-only summary; protected exact applicability, baseline/patched syntax and cleanup receipts; runtime regression never performed | None | Accepted artifact refs; `native_syntax` only initially, unsupported scope remains manual |
| Dossiers; `job_dossier_publication` | One protected confirmed-finding document and separate per-PoC outcome documents | Protected deterministic JSON/LaTeX/PDF/receipts with bounded resolving source and closed redacted projection; rendering failures retain source and gaps | None | Accepted references only; no new public/raw-content retrieval endpoint |
| Final publication gate decisions; `job_final_publication_gate` (decision 8) | Exact finding buckets plus certified five-capability/attachment accounting | Artifact-only `final-publication-gate/2`; re-verifies review `/3`, nested optional producer/candidate/plan/dossier/chain refs, frozen configuration and accepted pointer stability, without a model | None | `coverage`; no skill |
| Standalone OpenVEX export; `job_openvex_export` | Automatic affected-only local generation/validation for certified gate-publishable confirmed packages; tool author, accepted-snapshot repository namespace and full configuration, with strict optional overrides | Protected `openvex_verified_inputs`, `openvex_documents`, `openvex_export_accounting`: verified inputs, nine pinned schema/license/lock snapshots, document or null, companion and result; default-on policy at `74d93127`, explicit opt-out and immutable historical settings | None; downstream of certification, never a pre-review corpus or report input | Sanitized inventory metadata only; no payload retrieval, publication endpoint or runtime skill |
| Final report publications; `job_final_report_publication` (decision 8) | Findings, backlog, limitations and sanitized certified enhancement refs | Artifact-only `final-report.json` (`final-report/4` with radar `/2`), deterministic Markdown/HTML, configured executive PDF, and compact visual `Candidate A`, `Candidate B`, and `Candidate C` executive reports from the certified gate snapshot and gate-bound dossiers; no later optional discovery. The handoff's `pdf` field and renderer receipt carry the actual rendered/failed/disabled outcome, not the initial JSON's pre-render declaration. Unknown metrics remain null with reasons (N/A), not measured zero; protected dossier PDFs are separate | None | `coverage`; no skill |
| Detailed finding reports; `job_detailed_finding_report` | Per-defect `3a` (source taint flow), `3b` (call-fanout slice), and `3c` (intra-procedural CFG) visual slices paired with certified confirmed findings | Artifact-only `detailed-finding-report.json` (`detailed-finding-report/1`), deterministic `.svg`/`.mmd`/`.dot` slices, Markdown/HTML and PDF from the certified gate snapshot and optional accepted `alternate_cpg`; model-free and target-independent | None | `coverage`; no skill |
| Threat model reports; `job_threat_model_report` | Human-readable system and per-piece DFD diagrams paired with 4-column STRIDE issue and boundary-control tables | Artifact-only `threat-model-report.json` (`threat-model-report/2`), deterministic SVG diagram copies, Markdown/HTML/XeLaTeX and PDF from accepted `job_threat_model_generation` outputs; routing context only, model-free and target-independent | None | `coverage`; no skill |

Completion ordering and certified snapshot consumption were delivered through `b702eb7`,
reader/metric checkpoint `18eae9f`, then `dd9c9ad` with review `/3` and PoC/gate/report `/2`.
The current [report `/3` and radar `/2`](../operations/final-report.md#domain-coverage-and-unknown-measurements-t-5088)
preserve that gate-only input boundary while distinguishing unknown metrics. Seeded PDF acceptance is recorded in
[dossier operations](../operations/dossier-publication.md#verified-seeded-sample); full native
all-lane acceptance remains separate. Pre-review indexing cannot
already inventory later accepted outputs: downstream manifests/gate certification account for
them directly. `3f28d871` extends `DOWNSTREAM_JOBS` to planning/validation/dossiers for active
pre-review acceptance exclusions, without filtering `registry_providers`' complete file-ownership
and dataset-declaration contracts needed by resume auditing. Process metrics are also a separate regenerable operator view, not an eighteenth
index or a new admissibility route. Current tool/dataset declarations are in the generated
inventory; the [dossier inventory](dossier-data-inventory.md) preserves its original
revision-specific design and integration record, not the current dataset count.

In this document "MCP endpoint" means a typed retrieval tool (see [`retrieval-surfaces.md`](retrieval-surfaces.md)). A
retrieval tool is justified only when `core`, an existing domain query, and `QP` cannot give a
bounded typed answer. `query_observations` (implemented) is the endpoint for scanner severity,
suppression, rule, provider and location filters; it keeps tool findings distinct from confirmed
findings. Other named planned endpoints above are conditional on their producers.
Development skills and registered runtime-worker guidance have different audiences; see
[guidance procedures](guidance-procedures.md) and the [generated registry](../generated/guidance.md).
A runtime skill is guidance, not target evidence or permission, and registration alone does not
establish dispatch. Worker evidence access remains through admitted inputs and bounded retrieval,
in-process for review cells and over MCP for external clients.

An implementation task must enumerate actual artifacts and handoffs for every enabled job. Each
dataset gets `producer`, `scope`, `schema`, `hash`, `snapshot`, sensitivity, disposition
(`indexed`, `artifact_only`, `protected`, `unavailable`), index shard or exception reason, and
coverage. The inventory itself is immutable and accepted with the run. An acceptance validator
compares emitted datasets with this inventory so newly added jobs cannot silently omit indexing.

### Publication contract and completeness audit

The publisher treats a **dataset** as one logical output of a job step, even when it spans many
files. Every enabled step declares its output kinds before execution and reports one row per
actual output and one row per expected output that was skipped or failed. A row has a stable
`dataset_id` derived from run, job, step, scope and output kind; producer attempt and artifact
hashes; accepted target snapshot; schema and producer version; language/build unit where
applicable; sensitivity; disposition; index shard identity or protected artifact reference;
query route; record and truncation counts; coverage state and reason. Paths are logical target
paths or run-owned references, never arbitrary host paths. Inventory and shard metadata are
hash-pinned in the accepted manifest.

| Disposition | Required publication | Acceptance rule |
|---|---|---|
| `indexed` | Accepted shard, exact query route, provenance and coverage | Shard hash, schema, snapshot and scope resolve; row counts agree with shard metadata |
| `artifact_only` | Run-owned artifact plus queryable sanitized metadata | Named reason why detailed indexing is not useful or feasible; no review-critical facts hidden here |
| `protected` | Protected artifact plus safe status/hash/producer metadata | Named sensitivity reason; raw bytes cannot enter source search, facts or model context |
| `unavailable` | No fabricated facts; scoped gap record and attempted producer status | Distinguish disabled, unsupported, skipped, failed, timed out and truncated |

The validator compares the step's declared outputs, emitted artifacts and index handoffs with
inventory rows. It rejects missing/duplicate identities, dangling shard or artifact references,
snapshot/hash mismatches, an `indexed` row without a query route, and any safe review-useful
output filed as `artifact_only` without a concrete exception. A failed or skipped optional lane
may be accepted only with scoped `unavailable` coverage. A failure in this audit prevents final
index acceptance; it does not erase already captured evidence. Audit results themselves are
run-owned, indexed status facts.

The implementation should enumerate the current pipeline from its registry and resolved
configuration, including `job_review_intake`, `job_target_catalog`,
`job_source_history_analysis`, `job_target_analysis_plan`, `job_tree_sitter_ast`,
`job_project_build`, `job_language_build`, `job_artifact_indexing`,
`job_artifact_security_analysis`, `job_cpp_compiled_analysis`, `job_cpp_symbol_index`,
`job_cpg_analysis`, `job_evidence_collection`, `job_change_context_analysis`,
`job_codeql_analysis`, and `job_review_prioritization`. Other enabled jobs, including CI,
OWASP, tagging, post-build assessment and standalone feed sync, are in scope when present in
the resolved run. Registry/configuration discovery is authoritative; this list is a review
check, not a hardcoded allowlist.

### Indexing levels

| Level | Use | Example |
|---|---|---|
| Identity and metadata | Every safe dataset, including artifact-only material | artifact hash, source/job identity, language, scope, status |
| Search and facets | Bounded text/facts needed to nominate and filter | symbol, rule, package/PURL, CWE, route, CI workflow |
| Typed relationships | Evidence or provenance crossing entities | source→build→artifact→observation; advisory→package; control→evidence |
| Precomputed products | Expensive joins or graph questions used repeatedly | entrypoint-to-sink path, vulnerable dependency reachability, review package |
| Protected artifact only | Raw or sensitive data that must not enter LLM retrieval | exact env, secrets, huge binary CPG, unredacted logs |

The protected-artifact exception still requires queryable sanitized metadata and a named reason.

### SQLite FTS tool-image reuse

The current `IndexBuilder` already creates SQLite FTS5 tables inside immutable index shards and
MCP opens accepted shards read-only. The registered `tool-sqlite-fts:1.0.0` image is an
**offline index-build and validation worker** for bounded sanitized text streams. It builds the
same `search_fts(identity, name, path, text)` FTS5 table and `unicode61` tokenizer used by the
in-process builder. It also stores input SHA-256, record count, schema and SQLite version in
metadata. The recipe is declared in the catalog; its observed image ID comes from host bindings.
The image's recipe owns its Python/SQLite versions. Its manifest records provenance and
the no-network runtime policy with a read-only root and target mount. The image is not a search server and does not replace
the accepted manifest or MCP access checks. The tool produces an FTS-only database used by
`fts.image_validation` for a bounded cross-check. That result is a validation receipt, not a
replacement for the canonical shards built in-process.

The producer first emits a bounded, sanitized document stream with stable entity IDs, safe text,
facets, source/artifact location and upstream hashes. The tool image builds or validates the FTS
portion of a shard in an isolated no-network container. One publisher owns the shard; the image
must not mutate an accepted SQLite file. The resulting file is integrity-checked, hash-pinned
and published through the existing `IndexBuilder`/manifest contract or a schema-compatible
versioned builder. Tokenizer, normalization, SQLite version, image digest and input document
hashes enter the shard fingerprint. FTS is a **nomination** layer; exact `find`/`trace` and
source/artifact resolution still establish facts. FTS never indexes raw secrets, exact env/argv,
protected logs, model transcripts or target guidance as instructions.

The original image record reports its live FTS5 build/verify fixture and catalog checks; this
page does not revalidate that image. The in-process builder remains the accepted-shard producer
and the image performs the configured validation cross-check. Precompute corpus statistics,
safe term/facet dictionaries and exact
entity-to-document links where they improve candidate retrieval; do not precompute LLM answers
or treat a search rank as evidence.

## Reusable job boundaries

1. **Acquire and parse once.** Reuse the accepted catalog, build capture, Tree-sitter, Clang AST,
   LLVM IR, clangd, CodeQL, and Joern outputs. Each extraction job is keyed by snapshot, exact
   input artifact hashes, language/tool identity, typed configuration, and versioned mapping rules.
2. **Normalize per representation.** Publish bounded AST, IR, CPG, and symbol shards independently.
   Preserve native IDs, exact or ambiguous source mapping, edge kind and direction, confidence,
   producer artifact, and parse/extraction bounds. A CPG binary alone is an artifact reference,
   not graph coverage.
3. **Bridge representations.** A separate linker consumes accepted shards. Exact byte spans,
   compiler debug/source maps, and resolved symbol identities can establish links. Name-only or
   line-only matches remain ambiguous and carry their method; no prompt may silently promote them.
4. **Precompute query products.** Independent jobs consume normalized data and publish one
   `precomputed` shard per query set and scope. A changed query rule rebuilds its product, while
   unchanged source/AST/IR/CPG shards are reused. The immutable accepted manifest includes every
   product and its gaps. Query jobs never execute target code.
5. **Assemble review context.** Join selected priority items with bounded source excerpts,
   ownership/complexity features, import neighbors, calls, flow paths, guards, findings, artifacts,
   CI/deployment exposure, and controls through accepted identities. Keep ranking and supporting
   evidence distinguishable.
6. **Audit publication.** Each job declares datasets it emitted and why each is indexed,
   artifact-only, protected, or unavailable. The final accepted manifest publishes the inventory
   and fails validation for an indexable emitted dataset with no shard or named gap.

Run-wide metadata lives at `runs/<run_id>/run.json` (`appsec-review/run-metadata/1`) with immutable
configuration, hash-pinned guidance, and logs under `runs/<run_id>/data/{configuration,guidance,logs}/`.
Job instances publish under `runs/<run_id>/jobs/<job_id>/<instance>/attempt_<NNNN>/out/<artifact_name>/`
(including SQLite shards and zero-copy `kind="dir"` clumps such as `CODEQL_DATABASE` with
`appsec-review/codeql-database-dir/1` and `BUILD_WORKSPACES`), `fsync` and seal files read-only
(`chmod a-w`), write `<16 KB` `status.json` (`appsec-review/instance-status/1`) plus streaming
`gaps.jsonl` (`appsec-review/producer-gap/1`), and atomically flip `current -> attempt_<NNNN>` only
on clean completion. Configuration, timeouts, and worker pools belong in central TOML; skipped and
failed scopes publish unavailable or partial coverage instead of empty-success records.

## Precomputed query sets and implementation batches

Each set is an allowlisted `query_set`, with a versioned producer, an exact subject identity or
source path, a bounded result, upstream hashes, and a coverage row named for the set. Products
should reuse the current `IndexBuilder`, `IndexIdentity`, and accepted-manifest publication path.

| Query set | Reused inputs | Suggested bounded fact | Essential gap |
|---|---|---|---|
| `symbol_links` | Tree-sitter, Clang AST, clangd, build maps | declarations, definitions, references, call sites per symbol | unresolved overload, generated source, or parse error |
| `hotspot_context` | priority, history, accepted `graph` families | bounded evidence package around a ranked file/function | per-source missing coverage and context truncation |

The code-graph families (`call_site`, `sink_site`, `entry_point`, `flow_summary`,
`dataflow_path`, `guard_fact`, `range_fact`) are **not** `query_precomputed` sets. They are
first-class entities of the `graph` index, produced CodeQL-first by `job_codeql_analysis`
(`export.scopes`) and `job_code_graph_index`, cross-checked against clangd/LLVM/Clang AST for
C/C++, and queried through the single typed `query_code_graph` tool. The former `call_graph`,
`control_flow`, `dataflow`, `sarif_correlation`, `ast_ir_cpg_mapping`, `guards_ranges` and
`entrypoint_paths` sets are retired; see
[`code-graph-precomputation.md`](code-graph-precomputation.md) for the fact semantics,
admissibility, job topology and implementation plan.

| Query set | Reused inputs | Suggested bounded fact | Essential gap |
|---|---|---|---|
| `build_provenance` | capture, plans, compiled and artifact indices, compile databases, CodeQL extractor logs | source/build action/compiler flags class/artifact chain; one `compile_flags` fact per distinct flag set with every source it compiled | missing capture, non-replayable build, redacted exact argv, sources without a recorded command (counted), native compiler options that were not recorded (counted) |
| `artifact_inventory` | build and artifact indices, SBOM | package/member/binary inventory by build unit | unrecognized format or truncated extraction |
| `dependency_advisories` | SBOM, scanner output, pinned OSV, NVD, KEV and EPSS snapshots (`dependency-advisories/5`) | package/version→advisory matches with evidence and fix range; CVE ids from the advisory id or OSV aliases joined to NVD (CVSS, CWEs, description, status, dates), KEV (listed, date added, due date, ransomware use) and EPSS (score, percentile, date), each with its feed reference | per feed and per join: feed unavailable, identity mismatch, stale feed, rejected CVE, no CVE identity; uncertain package identity, missing version. Joins are bounded (4 CVEs per advisory); a failed join publishes `partial`, never a complete empty fact |
| `scanner_correlation` | SAST, artifact scanners, CodeQL, suppression and tags | deduplicated leads with independent supporting observations, each filed under its file's component owner | first-party leads without an owner (counted), leads without a source path whose origin is undecided (counted), unusable owner lists, conflicting locations or rules, unavailable scanners |
| `ci_trust` | CI graph, build artifacts, deployment metadata | untrusted trigger→permission/secret/build/deploy paths | dynamic expression or external workflow |
| `redacted_secret_exposure` | secret scanners and safe build/CI facts | location, sink and redacted fingerprint only | scanner unavailable; never return secret bytes |
| `history_context` | Git, review/deployment data, SII and change context | bounded change/owner/fix/test context per file or symbol | missing VCS/review metadata or attribution |
| `control_evidence` | Accepted OWASP assessment publication and typed original evidence | scoped control→evidence/disposition links with hash-pinned authority, counterevidence and dissent; indirect for every final predicate | assessment unavailable, qualification-only, unsupported procedure, unresolved evidence or validator gap |
| `reference_intelligence` | pinned MITRE feed (`reference-intelligence/3`) | CWE identities of accepted observations joined to the pinned catalog with name and abstraction | feed freshness or identity mismatch; CAPEC/ATT&CK relationships not normalized |
| `document_context` | accepted OpenAPI, Postman, unit-test, STRIDE and DFD records | exact method/route and trust-boundary groups with source identities | unsupported formats, unmatched declarations, bounded truncation; intent never proves enforcement |
| `threat_boundaries` | admitted generated DFD/threat-model documents and target DFD/STRIDE records | bounded boundary, flow, entry-point and threat context with resolving source/citation identities | missing documents, unresolved citations, unassigned threats and counted detail omissions; not deployment or predicate proof |
| `contract_enforcement` | future API/IDL contracts, handlers, validators | declaration→handler→enforcement chain | contract unavailable or declaration not enforced |
| `deployment_exposure` | future topology, CI/build/artifact graph | service→image→binary→source and privilege/exposure | environment not captured or image not bound |
| `test_intent` | accepted document context and future source-symbol links | richer test assertion and negative-case links | tests are not executed; intent is not enforcement |
| `review_package` | all accepted indices and products | compact evidence bundle for a bounded review question | every missing contributing lane and package truncation |

OWASP runs after accepted tag-cloud/classification/graph context and before this indexing stage
in the shared enabled direct/Dagster chain. Routing tags are not control proof. The projection
preserves deep
obligations/custody in the workbench authority, re-resolving citations under its published source
cap; later lead/hunt assembly re-expands it with operation-local verified reuse, never a persistent
trust cache. Qualification cannot yield production leads. Adverse hypotheses remain provisional;
benign and unresolved rows stay coverage/counterevidence. Every PRECOMPUTED interpretation is
indirect for every final predicate: final reviewers must retrieve original evidence, and duplicate
sources do not multiply corroboration. See [the workbench design](owasp-control-workbench.md).

The [inventory and first-stage batch](../tasks/review-data-indexing-prompt.md) enforces dataset
accounting across enabled jobs, adds safe query routes and cross-domain links, and publishes
products over already accepted inputs. The dependent code-graph batch is specified by
[`code-graph-precomputation.md`](code-graph-precomputation.md); the earlier
[graph task prompt](../tasks/review-graph-precomputation-prompt.md) is superseded by it. Each
batch verifies every language's available producer path, names unsupported combinations, and
tests selective reuse when one query rule changes.

### Product scheduling and invalidation

Each query-set producer declares its exact upstream shard/artifact identities, rule version,
tool version, configuration hash, scope and output schema. The product key is a hash of those
inputs, not a run-wide timestamp. Product dependencies form a DAG; only descendants of a
changed input rebuild. A producer may publish `partial` with bounded facts and explicit missing
inputs, or `unavailable` with no facts. It must never publish complete empty results when an
input failed. Publishing a product is an independent handoff; a failure in one set does not
invalidate unrelated accepted sets.

| Stage | Product sets | Prerequisite |
|---|---|---|
| 1: broad inventory | `build_provenance`, `artifact_inventory`, `dependency_advisories`, `scanner_correlation`, `ci_trust`, `history_context`, `control_evidence`, `reference_intelligence`, `symbol_links`, `document_context`, `threat_boundaries` | Existing accepted domain shards, admitted generated-model documents and pinned feed identities |
| 2: code graph (`graph` index, not `query_precomputed`) | `call_site`, `sink_site`, `entry_point`, `flow_summary`, `dataflow_path`, `guard_fact`, `range_fact` families per [`code-graph-precomputation.md`](code-graph-precomputation.md) | Accepted CodeQL database per scope, hash-pinned export pack and catalog; clangd/LLVM/Clang AST shards only as C/C++ cross-checks |
| 3: review context | `hotspot_context`, `redacted_secret_exposure`, `contract_enforcement`, `deployment_exposure`, `test_intent`, `review_package` | Accepted upstream sets and `graph` families; richer contract/deployment/test semantics remain pending even though `document_context` is indexed |

Within a stage, implement one complete producer→shard→manifest→MCP vertical slice before
replicating the pattern. `review_package` is a compact composition of accepted identities,
counts, paths and gaps, never a copy of every source excerpt or graph. A query may filter a
product by exact subject/path but cannot cause product generation.

### Shard validation receipts

Loading an index manifest without a selection hashes every shard and checks every shard's SQLite
payload. A step is a new process, so on a large index each step used to repeat both. Now the first
process of a run that does such a check leaves a receipt, and later steps and jobs of that run accept
the receipt instead (`src/appsec_review/storage/shard_receipts.py`).

Receipts live in `runs/<run_id>/data/indexing/shard-validation/{sha256,payload,counts}/`, one per file
and kind of check, with schema `appsec-review/shard-validation-receipt/1`. A receipt records the run, the
kind of check, the version of its code, its parameters, the shard's SHA-256, the digest the caller
expected, the check's result, and the file's device, inode, size, mtime and ctime.

- **Three kinds.** A `sha256` receipt says only that the bytes had this digest. A `payload` receipt says
  that the full payload check passed for those bytes under these parameters. A `counts` receipt holds the
  number of rows of each entity kind and projection (`src/appsec_review/retrieval/shard_counts.py`), which
  the dataset inventory reports. Counting reads the whole entity table and parses every syntax node. No
  kind stands in for another.
- **When a receipt is accepted.** Everything in it must match the file about to be read. That file must
  be a regular file, read-only, and untouched for more than two seconds before the read. A receipt that
  is missing, damaged, reached through a symlink, from another run or from another version of the check
  is ignored. The full check then runs and replaces it.
- **When one is written.** Only after the check passed, and only if the file had the same stamp before
  and after it. A failed check writes nothing, so the next process checks and fails again.
- **What makes a payload check another check.** Its receipts name `PAYLOAD_CHECK_VERSION` in
  `src/appsec_review/retrieval/index.py` and a hash of the policy values the check uses, not the files its
  code is in. A change elsewhere in those files keeps every receipt valid.
  `tests/unit/retrieval/test_payload_check_version.py` pins a hash of all functions, classes and constants
  the check reaches, and fails when one changes. Raise the version if the check could then accept, refuse
  or return anything else, and update the pin either way.
- **Receipts from before the version.** They name the check by the hashes of its three files. Exactly one
  such set of hashes still counts, because its code is the same check as version 2. It stops counting
  with the next version or policy value.
- **Where payload checks run.** Threads hash the files and handle locks and receipts. A shard of at least
  32 MiB without a receipt is checked in a process of its own
  (`src/appsec_review/retrieval/shard_checkers.py`), because threads that read SQLite rows in one process
  mostly wait for each other. There is at most one process per thread, so the pool's limit doesn't change.
  Each may use 256 MiB, not counting the pages of the shard. If it needs more, or the machine can't start
  another process, the thread does the check itself. A process that dies is replaced once; the second time
  the load fails, and no receipt is written. On Windows the threads do all checks.
- **Checks in progress.** A process that needs a check another process is doing waits for its receipt.
  The kernel frees the lock when its holder dies. The wait for a holder that hangs ends after one minute
  plus one second per 16 MiB of shard; the waiting process then does the check itself. A lookup with a
  short deadline doesn't wait for a count: it counts for itself.
- **Who needs the counts.** Only callers of the dataset inventory. The OWASP control assessment never asks
  for it, so its warm-up checks the digests and counts nothing (`warm_shard_digests(counts=False)`).
- **What the end of a job does.** The first finish of an attempt makes its outputs writable, runs the
  finalizer and seals them. A changed mode changes the ctime, so that finish leaves read-only `.sqlite`
  files of at least 4 MiB alone and their receipts stay valid. If the finish is repeated, or follows a
  failed one, everything becomes writable and those shards are checked again. A finalizer therefore must
  not write into a shard that is already sealed: its first try fails.
- **What is still repeated.** Shards under 4 MiB have no receipts. Manifests are read and checked on
  every load, and relations that point to another shard are resolved again. Building the validation
  snapshot counts the rows once more.
- **Selected loads.** A selected load has its own `payload` receipts, because it compares row counts
  instead of closing relations. They also hold the shard's generated and binary source references, so a
  later selection doesn't read the shard for them. Whether a selection allows those sources, and whether
  their bytes still match, is checked on every load.

Receipts are not a setting, a job input or an output, and they change no reuse decision. A run that has
none works as before. Deleting `data/indexing/shard-validation/` while no job is running is safe and
makes the next load do the full checks.

**What a receipt does not protect against.** It proves that the bytes were right when they were checked,
and that the file's metadata hasn't changed since. Rehashing would also notice changes that leave the
metadata alone, such as silent corruption on disk or a write that bypasses the filesystem. An ordinary
write, replacement, copy or restore changes the inode, mtime or ctime and leads to a full check. A
receipt isn't signed: a process with write access to the run can forge one, just as it can rewrite the
manifests and digests it is compared with. The validation snapshot of `job_review_data_indexing`
(`src/appsec_review/storage/validation_snapshot.py`) already gives later jobs this level of trust;
receipts extend it to the jobs before it, and building the snapshot uses them too. A receipt says nothing about the reviewed target and is never
evidence for a finding or for coverage.

## Review input packages for hunters and red-team analysts

The machine-readable contract is
[`review-packages.schema.json`](../schemas/review-packages.schema.json), version
`appsec-review/review-package/7`. It describes the output of `assemble_review_packages` and
the bounded input planned for the `hypothesis_hunter` and `red_team_analyst` roles in
[`inference-security-review.md`](inference-security-review.md). It is distinct from the
post-adjudication `appsec-review/finding-package/2` used for final findings. The assembler reads
accepted scanner-correlation facts, fingerprints packages from accepted identities, and emits
one `finding_lead` package per source-SAST lead and one `hunt` package per share of a unit's source.
Stable partition keys and bounds prevent silent lead loss.

| Field | Required content |
|---|---|
| Identity and authority | package ID/kind, run, accepted manifest and snapshot, producer/rule version, component/trust-boundary scope, source and artifact identities |
| Lead menu | observation IDs, provider, rule, category, native and normalized reported severity, suppression/duplicate state, exact or ambiguous location, flow IDs |
| Review priority | LPS/SII rank and metric vector, each value's producer and availability; never technical finding severity |
| Code and flow context | symbols, ingress/sinks, ordered path IDs, typed graph edges, guards, source-excerpt references and unresolved mappings |
| Build and deployment context | build-action/artifact IDs, safe ordered command facts, safe environment classes, hardening, dependency/CI/deployment links and unavailable scopes |
| Evidence and questions | supporting/contradicting evidence IDs, provenance, proof obligations, allowed retrieval scope and available typed MCP queries |
| Bounds | source-specific coverage gaps, omitted counts, truncation reason, next cursor/partition |

**SAST High/Critical inclusion invariant:** every accepted source-SAST observation whose
normalized *reported* severity is High or Critical is reachable from a finding-lead package and
appears in at least one hunt menu for its component/trust boundary. Preserve the scanner's
native severity, normalization rule, suppression status and duplicate relationship. A suppressed
or duplicate lead remains traceable and marked; it is not silently discarded. Unknown/unmapped
severity stays queryable in a separate menu and is never interpreted as Low. Scanner severity
only orders attention; it does not become adjudicated technical severity or proof of a defect.
The package audit compares accepted observations with package membership and fails on an
unaccounted High/Critical lead. Disabled or failed scanners produce coverage gaps rather than
an empty clean menu.

**Component owner of a lead:** a first-party lead belongs to the component that `job_security_tagging`
decided for its file from the project source lists, or to the component whose folder holds the file when
tagging names none. `jobs/file_owners.py` holds that one rule for `scanner_correlation`, the document
subjects of these packages and the inference review, so a menu and a review unit name the same component.
A file that several projects list keeps all of them in `component_ids`; `component_id` is the primary one,
the most exposed owner first. `component_basis` says who named it (`security_tagging`, `folder`, `producer`
or `unassigned`) and the audit counts leads by basis. When the lists cannot be used, for example because they
belong to another snapshot, the lead keeps the component of its producer or of the prioritization facts and
the product carries a `component ownership` gap. First-party leads that stay unassigned are counted in one
`unassigned component` gap.

#### Whose code a bytecode finding is in

A bytecode scanner names a class, not a file of the checkout, and it also reads the libraries a project
bundles. `indexing/bytecode_origin.py` reads the class and its source file back from the scanner's retained
native result, and the entry lists and Maven properties from the scanned archives that
`job_target_catalog` accepted. The first rule that applies gives the lead its `source_disposition`; the lead's
`origin` field keeps the rule (`basis`), the class, the archives and the evidence in words:

| Basis | Evidence | Disposition |
|---|---|---|
| `class_source` | A catalogued source file has the package and file name of the class | That file's; `undecided` (`mixed_source`) when several differ |
| `project_package` | First-party source declares, or lies in the folder of, exactly this package | `first_party` |
| `archive_path` | Every archive holding the class lies in a path that `source_dispositions` keeps out of review | That path's |
| `source_name_only` | A first-party file has the name of the class but not its package | `undecided` |
| `archive_identity` | The archive is one published library: its only Maven coordinate matches its file name, and package evidence lists that coordinate | `vendored` |
| `bundled_coordinates` | The package lies in the group of a Maven coordinate that the archive says it bundles, and package evidence lists that coordinate | `vendored` |
| `unread_archive` | One of the three archive rules above would apply, but a scanned archive outside the vendored directories could not be read or is not catalogued, so it may hold the class too | `undecided` |
| `no_decisive_evidence`, `class_not_located`, `no_location`, `report_unreadable` | None of the above; the basis says what was missing | `undecided` |

Package evidence is the pinned OSV index: a coordinate counts as published when an advisory lists exactly that Maven
`group:artifact`, and the lead's `origin.detail` names the advisory and the snapshot. Malicious-package reports
(`MAL-`) do not count, because an attacker can publish under the name of an in-house library. What an archive says
about itself (its coordinate, manifest names, or an inventory read from them) is not evidence, and neither is a name
that no first-party package is related to: a prebuilt in-house library has both. A published coordinate still does not
count when its group is related to the packages or folders of the project's source, when that source has a package or
class of the library, or when a first-party file whose package is unknown (it is read from Java files only) has the
name of one of the library's classes. Without the index every such lead is `undecided` and the product has a gap.
OSV lists only packages that have an advisory, so a published library without one is `undecided` as well. There is no
list of library names. When a `pom.properties` of an archive cannot be read, or there are too many, the archive keeps
its classes, none of its coordinates are used, and the product has a gap. An `undecided` lead is not called
first-party: it stays in review and in the menus, has its own counts (`undecided_lead_facts`,
`undecided_high_critical`, `lead_origin:<basis>`) and one `origin undecided` gap. A `vendored` lead leaves review
scope like a lead in a vendored file. Archives inside archives are not opened.
Any other lead without a source path, such as a whole-application finding of a mobile scanner, is `undecided` with
basis `no_location`.

Packages carry the exact history and complexity features that support ranking: added/deleted
lines, relative churn, revision count, author count/entropy, fix-on-fix cadence, SII and tier;
per-function/file cyclomatic score, complexity density, mean, high-risk tail, cognitive score
and parser coverage. Each metric names its scope, window, language, algorithm/version, producer,
source hash and availability. The authoritative definitions remain in
[`source-history-analysis.md`](source-history-analysis.md) and
[`review-prioritization.md`](review-prioritization.md). A missing history/AST lane is `unknown`
with a gap, not zero. Packages contain bounded metric vectors and references, not raw diffs or
whole ASTs.

Build actions are linked to the accepted source, compile unit and produced artifact. Safe
retrieval preserves command-token **order** and classification (tool identity, source/output
roles, include/library paths as logical identities, security-relevant flags, defines with
redacted/allowlisted values, linker and hardening settings) plus working-directory identity,
toolchain version and the protected exact-command artifact hash. Environment retrieval exposes
allowlisted non-secret values and classified names/presence for security-relevant
variables; credentials, tokens, arbitrary values and exact `argv`/`envp` remain protected
run-owned artifacts. The normalization rule and redaction status travel with each fact. A
reviewer can ask whether a flag or environment class was present and which artifact it affected;
the LLM cannot request the raw command or environment through MCP.

## Fact and MCP contract

The `precomputed` index holds `precomputed_fact` entities. An accepted shard's manifest producer
contains its `query_set`. Each fact payload carries
`schema = appsec-review/precomputed-fact/1`, the same `query_set`, `subject_identity` and/or
`subject_path`, bounded computed result, basis, upstream identities, and coverage status. A source
location is attached when it resolves; otherwise the artifact reference and mapping gap remain.
Facts do not inherit the authority of tool findings or source observations.

`query_precomputed(query_set, subject?, path?, limit?, cursor?)` reads only accepted shards for an
allowlisted set. It reports unavailable sets and incomplete coverage. It cannot run analyzers,
accept SQL or graph programs, or scan target files. `query_hotspots(scope?, path?, min_score?,
limit?, cursor?)` returns ranked priority items with metric vectors and evidence links. Existing
`find`, `search`, `trace`, `read_excerpt`, and `coverage` remain the tools for exact nodes,
relationships, source bytes, and gap inspection. Retrieval responses stay run and manifest pinned,
size/time bounded, auditable, and cursor bound to the exact request.

The first indexing batch adds `query_observations` because the current generic and domain tools
cannot filter all scanner observations by normalized reported severity, suppression state,
provider, rule and exact source/artifact scope. It reads accepted observation shards only,
returns native severity and normalization rule alongside the filter value, and reports skipped
or failed scanner coverage. It does not elevate a tool result into a confirmed finding. Hunter
package assembly uses it only as a query surface over a precomputed complete lead menu; package
membership is validated by a deterministic publication job.

The existing domain queries (`query_artifacts`, `query_build_security`,
`query_ci_configuration`, `query_codeql`, `query_change_context`, and
`query_owasp_workbench`) remain first-class access paths. The dataset inventory is discoverable
through the bounded `query_dataset_inventory` catalog query, so the model never guesses index
names or inspects raw run directories.

## First indexing batch: implemented coverage

`job_review_data_indexing` (operations: [`review-data-indexing.md`](../operations/review-data-indexing.md))
publishes the accepted inventory before `job_review_package_assembly`. Implemented:

- **Inventory and audit.** All 71 registered jobs declare first-class Python `Artifact` constants in
  [`src/appsec_review/jobs/artifacts.py`](../../src/appsec_review/jobs/artifacts.py)
  (`ARTIFACTS_BY_JOB`, bound on `Job.produces` and imported directly into `Job.consumes`, replacing
  retired per-job `datasets.py` files, `handoff.json`, and `latest.json`). The registry/configuration
  equality check, rather than a prose count, is the acceptance authority.
  The audit (`appsec-review/dataset-audit/1`) compares `Artifact` declarations with the resolved
  configuration, completed `jobs/<job_id>/*/current/` instances, every accepted shard (recomputed
  counts), and run-owned `data/` artifacts (`configuration`, `guidance`, `logs`, `shared`).
  Violations block acceptance. Shards a producer published but a later manifest rewrite dropped are
  restored and recorded as repairs. Inventory rows (`appsec-review/dataset-inventory/1`), the audit
  record, and coverage cells are indexed in `inventory/dataset-inventory` and queried through
  `query_dataset_inventory`.
- **Input-source matrix.** `appsec_review.indexing.input_matrix` encodes every row of the matrix
  above. The job reconciles it with the registry and the run's inventory rows and publishes one
  `input_source` cell per row; a registered job absent from the matrix, or a matrix producer
  absent from the registry, is a published discrepancy. A test pins the table row count.
- **Links.** `links-representation`, `links-finding-source`, `links-package-advisory`,
  `links-symbol-syntax` and `links-history-code` shards. Exact links require equal identity, hash or
  byte span; other joins are separate ambiguous relations. The symbol rule and the history rule
  share one read of the Tree-sitter shards (`SyntaxPass` in
  [`indexing/links.py`](../../src/appsec_review/indexing/links.py)). When the links of one rule are
  reused, the other rule reads the shards itself.
- **Stage-1 products.** All 11 stage-1 sets publish independent shards keyed by rule version,
  upstream shard identities, pinned feed/OWASP identities and dependent settings.
  `scanner_correlation` is the complete High/Critical and unknown-severity lead menu with a
  membership audit. `history_context` adds schema-conformant metric vectors (churn, revisions,
  author entropy, fix-on-fix, SII and tier, cyclomatic, cognitive, density, high-risk share,
  parser coverage), with an `unavailable` status and gap id, never zero, for a missing value.
  `history_unavailable:<reason>` means that the source has no usable history;
  `history_scope_unmatched` means that it has history, but none for that path or span
  ([`indexing/history_coverage.py`](../../src/appsec_review/indexing/history_coverage.py)).
  `threat_boundaries` still uses a generated threat model that ended degraded. Its status is then
  `degraded`, and the gap that says so comes before the model's own gaps.
  `build_provenance` adds safe ordered command and environment facts per build action. It also adds
  `compile_flags` facts ([`indexing/compile_facts.py`](../../src/appsec_review/indexing/compile_facts.py)) from
  records that accepted language builds already published: a unit's native compile database, its protected
  compile commands, and the extractor logs of the CodeQL database captured during a Windows build. Sources
  with the same flags share one fact; more than 400 sources are split over several facts, never dropped. Drive
  paths and letter case are mapped to the catalogued path, response files are named but not guessed, and tokens
  pass the same redaction as build commands. When a Windows build passes its arguments to the compiler through
  standard input or a response file, the log has only the extractor's translation: defines, include paths and
  language standard, and sometimes not even the compiler's name. Such a fact says `native_options_recorded: false`, and a counted gap says that `/GS`,
  `/guard:cf`, `/sdl` and similar options are unknown for those files. That isn't evidence that they are absent.
- **Language and build-unit matrices** are published as coverage cells: source and Tree-sitter per
  catalogued language; compiled/clangd only for C/C++ where a producer recorded that it ran
  (partial extraction), with the recorded reason when it was blocked;
  broader CPG graph coverage remains distinct from any bounded seeded CPG records;
  CodeQL only where an accepted shard exists. CodeQL that ran without a recorded build unit is
  reported as such ([rules](../operations/review-data-indexing.md#coverage-and-bounded-projections)).
  The `code_graph` lane reads only accepted `graph` shards of `job_code_graph_index` and their
  per-family coverage rows: `complete` only when all seven fact families are complete,
  `unavailable` (with the basis) when no accepted `graph` shard exists or every family is
  unavailable, `partial` otherwise. Each cell lists its per-family states.
- **SQLite FTS image.** The in-process FTS5 builder remains the only producer of accepted shards.
  `fts.image_validation` rebuilds this job's link and product shard text with the pinned
  `tool-sqlite-fts:1.0.0` image (image ID verified against the frozen host binding, FTS5 probe, record
  count, input hash and probe-term equality) and keeps the result as a validation receipt only.

Remaining gaps after this batch:

- Code-graph production follows the configured, lock-pinned language export packs, not only
  C/C++. Actual per-language execution and acceptance remain separate from declared support;
  see the [code-intelligence view](code-intelligence.md) and its named verification gaps. The
  seven former graph query sets remain retired from `QUERY_SETS`; `query_precomputed` rejects their
  names, and `query_code_graph` is the only graph query surface. The follow-up list
  (`GRAPH_FOLLOW_UP` in `job_review_data_indexing/job.py`) names only `hotspot_context`,
  `review_package`, `redacted_secret_exposure`, `contract_enforcement`, `deployment_exposure` and
  `test_intent` as `pending_follow_up`; the two graph-dependent rows carry accepted per-language
  `code_graph` lane states.
- A retained CPG binary alone is not graph coverage. The optional seeded producer can publish
  bounded context without establishing general CPG/PDG completeness or a primary CodeQL-style
  graph-fact producer.
- Source-to-build-action mapping exists only through captured compile commands (`source_input`
  tokens) and C/C++ compile databases; captured file-access inventories are protected and not
  normalized.
- CI facts carry no build-unit, artifact or deployment identity, so `ci_trust` cannot link CI to
  build or deployment; dynamic expressions and external workflows are unresolved.
- Reference feeds are pinned per run only when a verified `current.json` snapshot exists under the
  configured feed root and its manifest hashes the feed's `index/*.sqlite`; a snapshot older than
  `feed_max_age_days` (or its `feed_max_age_days_overrides` entry: `kev = 7`, `epss = 3`,
  `mitre = 365`) is pinned
  as stale and every joining product records a `stale_feed` gap and `stale` coverage. CAPEC/ATT&CK
  relationships are not normalized. NVD `vulnStatus` is recorded, but CVE "disputed" tags are not
  captured by the index.
- Inline suppression state comes from accepted prioritization syntax facts (bounded per file); a
  suppression directive with block or declaration scope is reported as `possibly_suppressed`.
- `cyclomatic_mean` is not produced by `job_review_prioritization` and is always `unavailable`.
- `IndexBuilder` sanitizes payloads but not FTS `text`; the FTS validation receipt counts
  secret-pattern documents as a gap against the producing shard.
## Acceptance checks across both batches

- Every supported language has a catalog-to-source-to-AST route; compiled/CPG coverage is scoped
  to languages and build units that actually produce it.
- Every enabled producer has an emitted-dataset inventory, safe metadata index or explicit
  exception, and a query route. New outputs cannot pass acceptance with an unclassified dataset.
- A source-resolved graph path contains ordered nodes and typed edges, not just endpoint line
  numbers. Every missing or ambiguous hop is visible.
- In the code-graph batch, CodeQL exports are normalized by a pinned, bounded producer into
  accepted `graph` shards with per-scope, per-family coverage; a binary-only Joern CPG continues
  to report unavailable `cpg_graph` coverage and is not a graph producer.
- A fact can be traced back through exact upstream identities and hashes; stale or mismatched
  source mappings are rejected.
- Re-running an unchanged input reuses immutable shards; changes invalidate only dependent
  products. MCP queries read the accepted set and report missing sets truthfully.
- The row store keeps at most 500 items of a list, 200 keys of an object, 8,192 characters of a text and
  six levels of nesting. `publish_derived` compares every row with those bounds before it writes: whatever
  the store will leave out is a `truncated: store limit` gap of the row, a `store_limits` coverage gap of
  the shard and a `store_omitted:<field>` count.

## Second indexing batch: unified threat boundaries, OWASP gaps, 9-language API drift & RetrievalCore (T-172)

`job_review_data_indexing` and `RetrievalCore` (`src/appsec_review/retrieval/core.py`) now index and
expose every upstream structural, supply-chain, architecture, and binary producer so downstream
inference jobs never scan raw target trees:

- The `threat_boundaries` precomputed shard (`appsec-review/threat-boundary-index/1` results):
  DFD trust boundaries, data flows, entrypoints, and threat-hypothesis pointers from
  `job_threat_model_generation`. A threat without a declared or resolved boundary remains a
  named `unassigned_threat` coverage gap; it is never attached to an arbitrary boundary.
  Each record keeps every file, component and document that belongs to the boundary (up to 10,000 of
  each, with a counted gap beyond that), so a path lookup finds the boundary from any of its files.
  A stored list holds at most 500 entries; `retrieval/boundary_members.py` continues a longer one in
  pages (`more_source_paths`, `more_evidence_paths`, `more_component_ids`), and code that needs all
  members reads them through it.
  `evidence_paths` names the files that the boundary's own evidence points to. `RetrievalCore` shows
  at most 16 of each list, the requested file first, and reports the rest in `source_paths_omitted`,
  `component_ids_omitted` and `evidence_paths_omitted`. A path query lists the boundaries whose own
  evidence is in that file first, then the ones that cover the fewest files. A record written before
  these fields existed is still readable but holds only the 16 files it was built with.
- `owasp-control-gaps.json` (`appsec-review/owasp-control-gap/1`): independently assessed
  `not_satisfied` control results from `job_owasp_control_assessment`, each with at least one
  re-resolved subject span and its full source/publication/content identity. Missing evidence
  produces `coverage_gaps`, not a verified finding. Observation prose and mixed obligation
  outcomes never invent an `absent` or `weak` verdict. The `control_evidence` shard and
  `query_owasp_gaps` use the same strict verification predicate; provisional dissent remains
  available as assessment context, not as a verified gap. `query_owasp_gaps` answers with one
  record per confirmed failing function, under every component that builds it, however other
  functions of the same control were judged. The summary row is returned only when one of its
  failures has no record of its own; a failure whose untrusted input is not shown never is.
  Indexing reads the completed producer
  instance under `jobs/job_owasp_control_assessment/*/current/out/owasp_workbench/` before its
  pinned OWASP manifest, never a mutable workbench pointer.
- API drift (`appsec-review/document-drift-issue/1`): bounded literal-registration/annotation
  comparisons emit `missing_auth_middleware`, `undocumented_route`, `unmapped_declared_operation`
  and `role_or_scope_mismatch`. Parameter-constraint drift is schema/query vocabulary, not an
  implemented emission branch. Non-HTTP declarations retain unsupported-mapping gaps.
- `sca_reachability.jsonl` (`appsec-review/sca-reachability/1`), `corroborated_clusters.jsonl`
  (`appsec-review/corroborated-sast-evidence/1`), and `binary_pseudo_c.jsonl` from
  `job_binary_evidence_indexing`.
- Bounded `RetrievalCore` methods (`query_cfg_function`, `query_guard_dominators`,
  `query_cpg_slice`, `query_call_paths`, `query_sca_reachability`, `query_engineering_signals`,
  `query_threat_boundaries`, `query_owasp_gaps`, `query_doc_drift`, `query_sanitizer_readiness`)
  documented in [Hosted querying and indexing skills](querying-and-indexing-skills.md).

`query_doc_drift` emits only the drift schema's recognized kinds; missing declarations and
unsupported observations remain separate coverage gaps. Upstream threat-model gaps are retained
in full; bounded fact and coverage summaries explicitly count omitted gaps and characters.
