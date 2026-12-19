# Inference investigation log | Opus, December 13

**Final cohort: `2026-12-13-0002`, dispatch `50a5c676-3aaa-4e4b-be31-7d4d2cc0c958`, `copilot-prod-opus-5.5`.** This fresh top-level dispatch failed at 08:09 EST. All 47 graph jobs are accounted for: 35 had accepted publications to audit; 12 did not. The 13 accepted subordinate instances are not additional jobs. Earlier-run results are labeled as comparison data. This is a process-quality log, not a findings list.

**Main conclusion:** The restarted OWASP job produced assessor answers for every supported, dispatched check, but 96 of 112 checks still ended `cannot_verify`. The largest group was 51 explicit assessor abstentions, not missing model responses. Start with the 35 abstentions that recorded no validation gap: determine whether the needed evidence existed, reached the role, and could decide the check. Report missing evidence, justified abstention, rejected evidence and actual disagreement separately. See the 07:52 entry for the matched comparison and original proposals.

## Restart: fresh per-job verification | 03:51 EST

The initial graph has **47 jobs**; this first pass covers **4/47**, all `default/current` pointing to `attempt_0001`. The run ID, profile, graph content hash, and actual bytes of the frozen resolved configuration agree. The new intake target fingerprint matches the canceled run, but the resolved configuration differs; do not attribute any outcome change to one fix without checking its inputs.

| Job | Decision checked against sealed evidence | What it does not establish |
|---|---|---|
| Target acquisition | The plan says `requested=false`; the result and handoff both say `NOT_REQUESTED`. Intake independently identifies a directory target. | Job success is not a fresh download. |
| Image pin verification | All 72 planned `(tag, image ID, source)` entries match across plan, verification and handoff; all 72 resolved IDs equal their requested IDs. | A pin match is not a signature or security assessment. |
| Model connectivity | 15 required settings refer to one provider/model, `copilot-sdk/claude-opus-5.5`; one model verified, none unavailable. The intake preflight has identical bytes. | These are not 15 model calls or an assessment-quality result. |
| Review intake | Fingerprinted 151 files and retained all 9 matched descriptors. Target hash matches the prior intake. Each named base/profile/host config file matches its recorded layer hash; `resolved.json` separately matches the graph. The intake explicitly records exclusions. | An intake fingerprint is not evidence that every file reached a reviewer. |

Provenance: bound graph `82785f369816f7cf641484545ad88654fb388a71ca9066014748633eb72f47a0`; implementation/source `bce2919698edc1f9cb163e992a251ed71feca7d88e5a6cda5047687a31f5f6c1`; resolved configuration `c9d504f194b26928810fbf31f90e5bee96a422cf4ce3606ed5f441585b01c551`; intake target `316c4c7c5f45f3d638b8f6548365e99e7fa7c97b371fa312e443ea6b7a442a2f`. Accepted status SHA-256 prefixes in table order: `4cf48c5ced7b8aec`, `2eaa0ea9f4822ddd`, `37d6819d259d5738`, `a53bb8ff3b76a407`. First backup verified at `~/appsec-review-backups/2026-12-13-0002/files`; `~/appsec-review-backups/current-opus` selects that set without overlaying prior files.

Next passes record job/instance, accepted attempt and digest, input-to-output decision, denominators, and unresolved questions. Recheck old investigations I-01 through I-05 rather than importing their verdicts. For OWASP, compare original role proposals, accepted checks, independent verification and final control coverage on matched subjects. For exploit-related stages record operational accounting only. Confirm all remaining jobs against the terminal graph, explicitly including missing or unassessed outputs.

### 04:08 EST | Six more jobs checked; 10/47 reviewed

**I-05, planner contribution: demonstrated for build recipes, not scanner selection.** The restarted planner sent one uncached request for one unresolved group. All three accepted build actions changed recipe and went from `requires_inference=true` to `false`; the 10 selected and 10 nonselected scanner identities did not change. There were no proposal-validation rejections or extra evidence rounds. This is a concrete contribution despite unchanged scanner selections. It establishes a planning decision, not a successful build: join each of the three planned unit IDs to its eventual build and capture receipts.

| Job | Decision and coverage | Interpretation or next check |
|---|---|---|
| Target analysis plan | 3 proposed recipes accepted. The same 13 gap reasons occur at validation, indexing and handoff: 39 occurrences, not 39 independent problems. | Report distinct reasons separately from the number of stages that carried them forward. |
| Target catalog | All 12 referenced output files matched declared size and SHA-256. Catalog: 1 component, 151 path items, 1,295 symbols, 177 target documents. The plan consumed a summary with 3 build units and no compilation databases. | `VALID` establishes integrity, not complete coverage. Ten gap occurrences represented seven distinct reason texts, including an excluded directory and unavailable diagram/model documents. |
| Source history | 63 changes walked; 32 in the normalized/window count. All 61 candidate files received blame data; 61 files and 459 symbols ranked. One unsupported-language reason appeared at three stages. | The difference of 31 is not established data loss. Check the window and filter decisions first. Unavailable PR/deployment timing is not zero. |
| Build environment | Published `AVAILABLE`, with coverage `not_applicable`: zero scripts inspected, zero declarations. The planner referenced this exact output hash. | The result describes the eligible input, not absence of build configuration across the target. |
| CI configuration | Zero definitions across eight provider buckets; all 15 tool rows were `NOT_APPLICABLE`, none disabled. Coverage file hash matched the handoff. | `complete` here means all buckets were accounted for, not that 15 tools examined CI definitions. |
| Binary evidence indexing | Intake supplied zero binaries; the index published zero binaries, zero items and no declared gaps. | This says nothing about binaries produced later by the build. Check those at their producing stage. |

Evidence from the publication follow-up: dispatch `50a5c676-3aaa-4e4b-be31-7d4d2cc0c958`, `attempt_0001` for all six. Paths are relative to the named job's `default/current/out/`.

| Job | Accepted artifact | SHA-256 |
|---|---|---|
| `job_target_analysis_plan` | `analysis_plan_documents/accepted-analysis-plan.json` | `c9b5d41837e613d8b216f0409a5e8a8f417616727c01bcb693aec23702aa7d1f` |
| `job_target_catalog` | `catalog_documents/target-catalog.json` | `575d3cc33cec1472e9890ea783dc509e640372e712d7c9eba86ed372697a02cf` |
| `job_source_history_analysis` | `history_documents/source-history.json` | `8d4f55d11681433077ee1247b4f5a161a37e1144fc55f4b287f089295f381e62` |
| `job_build_environment_analysis` | `build_environment/build-environment.json` | `cbf40a90a8d6c691278537be4116259995cdee3337dbcb714a5e3cf0c7f2f194` |
| `job_ci_configuration_analysis` | `ci_documents/handoff.json` | `76f3efe583571711b45727cefc7e2ac7cc0e26e88efbafea0f72a10625fd8a15` |
| `job_binary_evidence_indexing` | `binary_evidence_summary/binary-evidence-index-summary.json` | `f903b6ecfd1319817930763c76d9efd19160ae964925e94eb7b876977d7d525c` |

### 04:24 EST | Four more jobs checked; 14/47 reviewed

**I-05 follow-through: all three units built successfully from the accepted plan.** Each planned unit ID matched its build action, dispatch, successful captured probe and language-build receipt. Two recipes matched exactly; the third listed the same five system packages in a different order. No unit needed build-time inference, repair or checkpoint reuse. This supports a concrete use for the planner's one fresh call; it does not prove that the build would have failed without the call. The three subordinate build instances are not additional graph jobs.

| Job | Decision and coverage | Interpretation or next check |
|---|---|---|
| Project build | All three subordinate workspace-manifest file hashes matched receipts from the dispatch-bound parent. The subordinate statuses did not independently name a dispatch. | Attribute the units through the parent receipts; do not infer ownership from a `current` path alone. |
| Language build | Its three receipts exactly match the project probe receipts: one set of executions, not two. They contain 89 artifact rows (18 + 66 + 5). All three captures report complete, zero lost events. | **22 distinct provenance gaps** leave artifact delivery status unknown. Compare the affected artifact IDs with a delivery manifest before describing those artifacts as shipped or excluded. |
| Artifact indexing | 89 build rows plus one target artifact yielded 90 listed artifacts. Manifest: 15 local shards plus eight upstream entries. Five inherited entries share a bare shard ID but have distinct paths, producers and content hashes; all five are present. | No loss observed in this manifest. Check how consumers identify shards before attributing a downstream omission to the repeated ID. The handoff has 23 distinct gap reasons, including the 22 carried from language build, not 46 distinct issues. |
| Evidence collection | All 20 tool dispositions joined to shards: 11 not applicable, seven succeeded, two partial. The partial tools emitted 885 of 1,094 records; the seven successful tools emitted 209. | Report tool coverage alongside record counts. Corroboration used a different population: 960 raw scanner findings, 518 clusters, 412 marked corroborated, none omitted by the cluster cap. These are not verified vulnerabilities; the difference between 1,094 and 960 does not establish lost records. The 453 stage gap events represent 66 distinct reason texts. |

Evidence: same restarted dispatch, `attempt_0001` for all four; paths are relative to each job's `default/current/out/`.

| Job | Accepted artifact | SHA-256 |
|---|---|---|
| `job_project_build` | `project_build_dispatch/accepted-project-build-dispatch.json` | `a3a2fb4e350315b758580c8442fb39b87c2072cc8c800fb93f5ed93afa949561` |
| `job_language_build` | `language_build_receipts/accepted-language-builds.json` | `2ab40aa460311a07fbf35f60f85d6ed879001941e05e00fb89e3bc791b45e415` |
| `job_artifact_indexing` | `artifact_index_summary/accepted-index.json` | `79f122d9b934735eced64d664779d8a6b1c86ff347f3f6b0c9035e7c0361c8ac` |
| `job_artifact_indexing` | `artifact_index_summary/index-manifest.json` | `06019619dd40acead0c16f883a946b352c88b9b87d47a068b4c775e8db2031cc` |
| `job_evidence_collection` | `static_tool_evidence/handoff.json` | `bd408428c76907a6cdccb483c994caf2b115d065ebd2519369b61a49b93e9922` |

### 04:40 EST | Four more jobs checked; 18/47 reviewed

**Tree-sitter parsed every routed file, but that is not the same as complete control-flow analysis.** All nine runnable scopes produced results without index reuse or truncation. The stage counted nine successful executions; the accepted scope results were **one `SUCCEEDED`, eight `PARTIAL`**. A separate generated-source gap was not runnable and is not a tenth parser execution.

| Job | What the accepted output establishes | What remains unknown or needs checking |
|---|---|---|
| Tree-sitter AST | 110/110 routed files parsed (39 first-party, 16 test, 55 vendored; 344,996 nodes). The control-flow analysis marked 210/1,201 functions partial and recorded 298 unmodeled constructs. | The other 41 of 151 catalog paths had no language label. Check parser eligibility before treating them as missed files. Report parse success separately from control-flow completeness. The 802 stage gap events include propagation and are not 802 independent losses; the artifact contains 386 distinct reason texts. |
| Sanitizer build | All three accepted build units were instrumented and cataloged, yielding 80 outputs (16 + 60 + 4). All three subordinate workspace-manifest hashes matched the parent summary. | The job did not load or execute the binaries. Instrumentation is verified; runtime behavior requires a separate execution receipt. |
| Test coverage | All three upstream unit IDs joined. Each produced an `unavailable` row, not a coverage report. There were no accepted covered files, the denominators were zero, and rates were null. | `item_count=3` counts unit rows, not measurements. Inspect report production and intake before attributing the absence to tests not running. |
| Profile data | The same three unit IDs joined as `unavailable`; no profile reports or measurement rows were accepted (`item_count=0`). | No execution frequency can be inferred. For both this job and test coverage the three per-unit gaps were logged at three stages each, not nine distinct missing units. |

Evidence: all four default claims bound to the restarted dispatch, `attempt_0001`. The three sanitizer subordinates are not additional graph jobs. Paths are relative to each job's `default/current/out/`.

| Job | Accepted artifact | SHA-256 |
|---|---|---|
| `job_tree_sitter_ast` | `tree_sitter_acceptance/accepted-tree-sitter-ast.json` | `853de9a62cdec20e9d1c749963c9ae57d2fcc0a9a0efc26feccc3f9ee85c75cd` |
| `job_sanitizer_build` | `sanitizer_build_summary/sanitizer-build-summary.json` | `5da8b4449fcadba722d1ef300e5f9154b36e86ef1f8721357523ae85eea29edc` |
| `job_test_coverage` | `test_coverage_handoff/accepted-test-coverage.json` | `dde7b7b4cee3977c264268f3384eb9efceec49605a9f61a0dcd5c9f39cea2a74` |
| `job_profile_data` | `profile_data_handoff/accepted-profile-data.json` | `91676cd241f8e66943c8ceeaaac5d33c7b6db2a0a42a22b3b5592da770da227b` |

### 04:56 EST | Three more jobs checked; 21/47 reviewed

| Job | Decision and coverage | Interpretation or next check |
|---|---|---|
| C++ compiled analysis | All three accepted native build units joined to all five analysis branches. The compiled and binary branches succeeded for all three units (6/15 unit-branch pairs); AST, IR and Infer completed with gaps on all three (9/15). The publish step succeeded with zero gaps, but the **published analysis summary** says `COMPLETED_WITH_GAPS` and records 122 distinct reasons across 256 job gap records. The manifest contains 15 local and 28 inherited entries. | These statuses describe different operations: writing the summary succeeded; analysis coverage was partial. Check which status downstream consumers read before concluding that any consumer misclassified the result. |
| Artifact security analysis | All 90 inventory rows matched the 90 indexed artifact IDs and hashes. All 168 observations joined: 90 inventory and 78 other observations. Ten of 11 capabilities completed with gaps; one was disabled/not applicable. Delivery status was `not_established` for 67 artifacts and `unknown` for 23. | No artifact in this handoff has established delivery. The 40 records labeled findings are not 40 proven shipped defects. Report specialized scans against their eligible artifacts, not all 90 inventory rows. All 24 producer gap texts are present among 50 distinct published reasons; 378 stage events are not independent omissions. |
| Change context | The source-history identity and target snapshot matched. There were 32 in-scope changes and 61/61 candidate files attributed. The full ranking contains one component, 98 files and 368 functions. The published shortlist exactly matched the leading one component, 98 files and 200 functions. Four of eight coverage areas were complete, one partial and three unavailable. | The other 168 functions remain in the full ranking. Label the shortlist **200 of 368 ranked functions**. Deployment, schedule and organization signals were unavailable, not zero. Treat ranks as review priorities, not security evidence. |

Evidence: dispatch `50a5c676-3aaa-4e4b-be31-7d4d2cc0c958`, `attempt_0001` for all three. Digests verified by the publication follow-up against the accepted handoffs; paths relative to each job's `default/current/out/`.

| Job | Accepted artifact | SHA-256 |
|---|---|---|
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary/cpp-compiled-summary.json` | `fe652fb996db7022583390134e463db868a1f9e9338d12dcb9722bc5f9c0360d` |
| `job_artifact_security_analysis` | `artifact_security_acceptance/accepted-analysis.json` | `8fae5d8be76de4b7719078adf0a71d979c0968d2644c95fc828bbdfa4441faae` |
| `job_change_context_analysis` | `change_context_documents/change-context.json` | `a5de55ad7881029625fce83d9d89cfbdda05378daff7dd920d5f917dd6878f00` |

### 05:13 EST | Five more jobs checked; 26/47 reviewed

**I-03 recurred on the restart.** Three fresh post-build calls produced 47 proposed observations: 20 retained and 27 rejected. The same validator message covered all 27 rejections. Compare the check ID, scope and required evidence actually delivered with what the response supplied and what the validator matched. Counting submitted check rows alone cannot distinguish these causes.

| Post-build case, by input shape | Accepted | Rejected | What the input accounting shows |
|---|---:|---:|---|
| Compacted, 106 applicable checks | 0 | 12 | 106/106 submitted; action details and artifact tables omitted |
| Compacted, 378 applicable checks | 8 | 15 | 378/378 submitted; action details and artifact tables omitted |
| No compaction metadata | 12 | 0 | No comparison of omitted detail available |

The 20 retained observations had 13 pipeline `confirmed`, three `refuted`, and four `unvalidated` labels; none of those labels is an independent verification. Rejections concentrated in the compacted cases again, but the cases have different inputs, so compaction is not established as the cause. The successful publish step reported no gaps; the accepted summary retained 29 reasons (22 load, three deterministic, four inference), repeated across stages to 58 gap events.

**I-04: use the field or release as the denominator, not just the claims metric.** The dependency investigation metrics reported three version claims and three corroborations. The metadata document separately contained ten field records: three corroborated versions and seven inferred fields (three versions, three package URLs, one upstream identity). Of 36 native release entries, **31 were unknown, two inferred, and three corroborated**. A 3/3 metric is not evidence that all 36 versions were verified.

| Job | Decision and coverage | Interpretation or next check |
|---|---|---|
| Dependency intelligence | Unit metrics: 4 curation + 8 investigation calls, no failures, complete usage at that level. Of 37 distinct candidates, 36 selected and one rejected; 38 decision rows because one selected candidate links to two components. Eleven curated components; 36 native SBOM additions plus one baseline package. | Check whether the candidate-to-component multiplicity is intended, not whether the row count equals the candidate count. Of 13 advisory matches, 11 were labeled package-imported and two unknown; none had established symbol reachability or unreachability. |
| Clang static analysis | All three accepted scope summaries completed with gaps: 45 analyzed-unit entries, 652 observations, six distinct reasons (12 stage events). The publish step itself succeeded with no gaps. | Use per-scope eligible static-analysis units as the denominator; do not subtract 45 from clangd's 64 to infer missing units. |
| C++ symbol index (clangd) | Same upstream handoff and three compile-database hashes as Clang. Processed 64/64 translation units, with 2,167 symbols and 6,163 relations. All three scopes reported unresolved references and completed with gaps; the publish step succeeded. | Processing all units does not establish that every reference resolved. Report both counts with their own denominators. |
| Debug symbol indexing | All 17 DWARF coverage identities joined to the 81 input identities; 16 partial, one unavailable, zero complete. The PDB lane was not applicable. The producer published 515,490 records and 27 index entries; 136 distinct gap reasons appear in 272 stage events. | Check per-format eligibility for the other 64 inputs. Record volume is not a validated-symbol count or evidence of complete debug coverage. |

Evidence: all five `default/current` publications bound to the restarted dispatch, `attempt_0001`. Paths are relative to each job's `default/current/out/`.

| Job | Accepted artifact | SHA-256 |
|---|---|---|
| `job_post_build_security_assessment` | `build_security_documents/post-build-security-summary.json` | `ef10fdbd0a8cc0376a6f05e49f352a698b742d3ccb9ca6ab2f86b72f5ef54201` |
| `job_dependency_intelligence` | `dependency_intelligence_handoff/dependency-intelligence-handoff.json` | `d0c0f2c59c40e152935792deab04fd925d6da248e2246f18ea13947d6fb08caf` |
| `job_clang_static_analysis` | `clang_static_summary/clang-static-analysis-summary.json` | `f7164f87ff1256ae2bfbc5ab9af5518abcd6097a95f8e5e9443b3020c7a8482a` |
| `job_cpp_symbol_index` | `clangd_summary/cpp-symbol-index-summary.json` | `b262d8c6a3b6a7a6a6379c7d9b902512b5ba75d34d3a5cca53ec4c8109f4787e` |
| `job_debug_symbol_indexing` | `debug_symbol_summary/accepted-index.json` | `4209b57bf840d8b91aff1d223621ddd79e29fbf397fedd60ddb29bc066240ebb` |

### 06:16 EST | Three more jobs checked; 29/47 reviewed

The publication follow-up checked these three `default/current` outputs for the restarted dispatch, all `attempt_0001`. Seven subordinate CodeQL instances are included in the CodeQL job, not counted as seven more jobs. Eighteen graph jobs remained unreviewed at this inventory.

| Job | What the accepted output establishes | What to investigate |
|---|---|---|
| CodeQL analysis | All 13 query variants across seven database scopes succeeded, as did all seven graph exports. The variants produced 392 raw SARIF rows and 275 normalized observations (default 15 to 10, pack 23 to 18, custom 354 to 247). All seven subordinate receipts matched the parent, but none contained a database-tree hash. | Account for the 117-row difference by normalization disposition before calling it loss or claiming full retention. Receipt hashes establish receipt identity, not database byte identity. This does not show whether OWASP received usable evidence. |
| CBMC analysis | Of 50 judgment rows, 21 were not attempted. The 29 attempts yielded 23 inconclusive results, five counterexample candidates and one bounded pass. The plan's 20 omitted seeds are a different unit. There were 88 published gap rows, 47 distinct gap IDs/reasons and 94 status events. | Show non-attempt separately from inconclusive. Neither candidates nor a bounded pass establish target-wide behavior. No counterexample payloads were inspected. |
| Review prioritization | Scored 35 files and 272 functions; selected/indexed nine files and 28 functions. The handoff reports zero local gaps but carries 43 upstream reasons, including partial syntax and semantic extraction. | Distinguish the population scored (307) from the population selected (37). The difference is not an indexing failure. Retain inherited gaps when reporting coverage; these counts do not measure ranking quality. |

Accepted artifacts (paths relative to each job's `default/current/out/`):

| Job | Artifact | SHA-256 |
|---|---|---|
| `job_codeql_analysis` | `codeql_plan_and_summary/summary.json` | `6ce7d2a637378640e55c44836eda33f9e6f104316a9ca00cc97a60215778bad3` |
| `job_cbmc_analysis` | `cbmc_summary/summary.json` | `2fd6ed9add2b4793040ea400354808e00e060e69348781ff7f8e1d6493c5ec9b` |
| `job_review_prioritization` | `prioritization_documents/review-prioritization.json` | `431d7f92f66d9a806424c6d8be952cc9f99af825231216ae3e1f311a5b1bff99` |

### 06:31 EST | Graph indexing and security tagging checked; 31/47 reviewed

The publication follow-up verified both accepted handoffs and their index-manifest hashes for dispatch `50a5c676-3aaa-4e4b-be31-7d4d2cc0c958`, `default/current`, `attempt_0001`. Sixteen graph jobs remained unreviewed at this inventory.

| Job | What the accepted output establishes | What to investigate |
|---|---|---|
| Code graph index | All seven CodeQL export scope IDs joined to the index, with no reuse and a matching upstream status-reference digest. The scopes reported 12,573 facts in total, but all 49 scope/family coverage assessments were partial. The job ledger recorded 9,770 gap occurrences and 9,721 distinct reason texts. Of those texts, 9,689 appear in the summary; 20 normalization and 12 cross-check texts do not appear verbatim. | Reconcile the 32 texts by stable gap identity before calling any limitation lost. For OWASP, distinguish whether the relevant graph evidence was partial, delivered to the reviewer, and sufficient for the specific check. These aggregate counts alone do not explain a `cannot_verify` result. No graph paths were inspected. |
| Security tagging | The model pass was disabled, not failed. All 1,623 assignment IDs were distinct: 553 source, 772 observation, 80 coverage-gap, 181 collation, 37 crosswalk, zero model. Across these stages, 652 assignments were gap-family tags and 135 were derived; these are classifications, not additional assignments. The handoff reports zero security findings and carries all 95 distinct job gap reasons in its aggregate list, versus six listed locally. | Show tags as routing information with their evidence basis, not independent evidence that a control passed or failed. Preserve inherited gaps and distinguish disabled inference from an unsuccessful call. |

Accepted artifacts (paths relative to each job's `default/current/out/`):

| Job | Artifact | SHA-256 |
|---|---|---|
| `job_code_graph_index` | `code_graph_summary/code-graph-summary.json` | `114660560f5e2eb095de396596327388bef4a6c99892cdcec02bb0ee27b3d760` |
| `job_security_tagging` | `tagging_documents/handoff.json` | `d128cf2b33cc0350a9e1beec8242ff7b66ce1d63eeac7120314c5b45d3966156` |

### 07:52 EST | OWASP accepted; 32/47 jobs reviewed

**The restart recovered missing assessor answers, not broad verification coverage.** All 11 assessor parts and all 11 reviewer parts ultimately succeeded. Nevertheless, 96 of 112 obligations ended `cannot_verify`, and 21 of 23 applicable controls did too. The other two controls were `not_satisfied`, both with row-level dissent; neither establishes a verified finding. All 23 had partial coverage.

The publication follow-up reconciled 277 selected rows out of 369 catalog controls: 230 lacked applicability evidence, 24 were not applicable, and 23 were applicable. Sixteen of the 23 were dispatched. Six rows counted as independently reviewed, all six with dissent; ten were unresolved and seven pending. One row was lead-eligible; zero verified control gaps were indexed. These are control rows, not individual obligations.

**First recorded point at which the 96 checks became unresolved.** Joined each original role proposal to the accepted obligation by row and obligation ID within the run; categories below are disjoint. A validation gap accompanying a model abstention is not proof the validator caused that abstention.

| First recorded point | Restart 0002 | Canceled 0001 comparison |
|---|---:|---:|
| Control not dispatched | 7 | 7 |
| Unsupported coverage obligation on dispatched control | 16 | 16 |
| No assessor proposal for a supported check | 0 | 18 |
| Assessor unresolved, with a recorded validation gap | 30 | 43 |
| Assessor unresolved, without a recorded validation gap | 35 | 2 |
| Accepted assessor decision not sustained by review | 8 | 12 |
| **Total final unknown** | **96** | **98** |

- **51 original assessor abstentions:** all 35 without validator gaps, plus 16 of the 30 with gaps. The other 14 of those 30 were proposed decisions (10 `satisfied`, four `not_satisfied`) that did not pass validation. For the 35 without gaps, all 35 original conclusions recorded a rationale and limitation, **none recorded an evidence request in the conclusion**, and only one included a supporting reference. They spanned 12 control rows; reviewers independently proposed unknown on 33 and satisfied on two. This does not show that no earlier retrieval occurred, that abstention was wrong, or that the missing proof existed.
- **Eight lost during independent review:** all eight assessors had an accepted `satisfied`. On seven, the reviewer originally proposed `satisfied` too, but its proposal did not validate. Reviewer gap reasons on those seven were subject/relationship only (two), subject/relationship plus incomplete/redacted/ambiguous evidence (four), and incomplete/redacted/ambiguous plus prerequisite/proof requirements (one). The eighth reviewer proposed unknown. None proposed an opposing adverse judgment.
- **No demonstrated quality gain from call count:** five batches, 108 dispatched requests (54 per role), 88 successful attempts and 20 `ModelOutputError` attempts. Fifteen errors were at `consider`, four at `conclude`, one at `assess`; all parts eventually returned proposals. Initial retrieval: 174 attempts, no truncations. Batch retrieval: 590 attempts, 315 truncations and two denials. These aggregate events do not identify which decision lacked which evidence.

**Comparison on matched subjects.** All 112 obligations paired uniquely across 0001 and 0002 on target snapshot, row, invariant, support flag, and named subject's file/hash/range where present. Seven previously unknown checks gained a decision (three satisfied, four adverse); five previously decided checks became unknown (three satisfied, two adverse). Nine stayed satisfied and 91 stayed unknown. The net gain was two decisions, from 14 to 16, not evidence that the new decisions were correct. Neither previous adverse decision remained decisive.

**Improvement priority:** for the 35 no-gap abstentions, distinguish a missing prerequisite not present in the accepted inputs, evidence present but not delivered to that role, and delivered evidence that legitimately cannot decide the check. Join request and delivery receipts by role, row and subject before attributing any case to truncation; leave unmatched cases unknown. Report original proposal, validation outcome and independent agreement separately. Evaluate changes on grounded gains, grounded losses and justified abstentions; do not lower proof requirements or add response limits.

Evidence: `jobs/job_owasp_control_assessment/default/current/`, `attempt_0001`, exact restarted dispatch. Workbench `out/owasp_documents/owasp-workbench-result.json` SHA-256 `a33a42462b6c70a13bca8d969c71d2ae9cae9ce841581d2ca578f563e59dd18a`; `out/owasp_documents/control-results.json` `bd65ab403b5ff2ae26b81ef071f6cf9ecd54bd254247fe6506bf84eec58ca53b`; original role proposals in `independent_review/verification/result.json` `f8ea1100a91a6330e376f650f5c2fc822b4158c9435414f340e57aea6ab98633`. Prior comparison control-results and verification hashes matched the 0001 entries below. Fifteen graph jobs remained unreviewed at this inventory.

### 08:07 EST | Threat-model generation and report checked; 34/47 reviewed

The publication follow-up verified both `default/current` outputs for the restarted dispatch, `attempt_0001`. Both jobs completed with gaps. Of 27 generation inputs, 22 were partial, three complete, one unregistered and one disabled. Generation recorded 24 distinct gap reasons. The 237 generated routing items match the counts indexed and reported as displayed. That is a count reconciliation, not independent verification of the items. The report carries 24 upstream gaps separately from one local gap; the local count alone understates the limitations.

**The two different upstream hashes are expected, not evidence of corruption.** On the review host, `indexing/store.py:25-26,61-65,212-213` (under `src/appsec_review/`) computes SHA-256 over the canonical JSON of a synthesized handoff and returns it alongside a status-file path. `jobs/job_threat_model_report/job.py:241,398,459` publishes this pair and calls the digest `handoff_sha256` downstream. The recorded logical handoff digest `69c135b206d60534e0bc59413d24f26dfd00b2a8f1443b55b5e48ca3f8c3b21a` therefore need not match the SHA-256 of the referenced generation status file (`88059f646715d957fc36b569eb84a21132aacd5d00a8abb3dcddb0ad90ec44ff`). A provenance display should label the logical digest and status-file path separately; do not present that pair as a file checksum. This explains the distinction without claiming an independent recomputation of the logical digest.

Accepted artifacts (paths relative to each job's `default/current/out/`): `job_threat_model_generation`, `threat_model_documents/result.json`, SHA-256 `a1e456aa8dc589b6c4a09c6d37409767b49693001567b1d6e3369ca520109895`; `job_threat_model_report`, `threat_model_reports/threat-model-report.json`, SHA-256 `f7f258cdeb327a4a3ab30babdd1e4412cb877e6134f2cca1a4d3161c493cc2e8`. Thirteen graph jobs remained unreviewed at this inventory.

### 08:24 EST | Terminal reconciliation: 35 audited, 12 without accepted publications

The final publication follow-up reconciled the exact dispatch against the sole 47-job graph. `data/logs/pipeline.jsonl` sequence 5381 (`GRAPH_FAILED`, event `4cc90e61014234e2b4da45f64abde1c0c9375e0766a671fa7b4182eb436c363d`) names this run and dispatch at `2026-12-13T13:09:17.481386Z`; `RUN_COMPLETED` also carries `completion_status=FAILURE`. The bound 13:13:03Z monitor snapshot SHA-256 was `a463ab10236b0354973800776df8252004d63f31081ed0edffbad8e6d4bcdce2`. Of the 35 audited graph jobs, 9 were `SUCCEEDED` and 26 `COMPLETED_WITH_GAPS`. No later accepted attempt or graph revision was observed. The final inventory digest over 48 sorted, LF-terminated job/instance/attempt/status-byte-SHA rows (35 graph jobs + 13 subordinate instances) was `225e70ec1aedbe8169b6284ee591aa8d13a360916c221aa3364817252b86ea2a`.

**Job 35: review data indexing.** The accepted job consumed 34 upstream handoffs and 220 input shards, none restored. Its inventory audit passed all rules with zero violations, but only 185 of 372 inventory rows were indexed; 129 were artifact-only and 58 unavailable. Of 11 precomputed products, 10 completed with gaps and one succeeded with CI trust explicitly not applicable; none were reused. The 393 publication rows count a different population from the 372 inventory rows. Document the identity that links the two before calling the difference loss or duplication. The job recorded 354 gap events and 347 distinct reason strings.

Evidence under `jobs/job_review_data_indexing/default/current/`, `attempt_0001` (SHA-256): `status.json` `1e93bf52f51485f0c57dd4bb48746f7149ae9a79f0ff4a5888072ab1834b9134`; `out/dataset_audit_report/inventory.json` `47715e141339eab2a931b9c5fdca6cfb50a6b8b9664b0ca737114456dca9fdf6`; `result.json` `5150462dbeafec362eb59146a5796f890557641badfabbb166b9a253edf4771a`; `out/index_manifest/index-manifest.json` `c566011cd87965ee4dc02d5d648e2fbd8bcb51e7f7abaa556f720aba091c5f83`.

**No accepted publication for 12 jobs.** `job_review_package_assembly` was `UNCONFIRMED`: no accepted terminal result, and this alone does not establish that it caused the graph failure. Eleven were `REMAINING`: `job_detailed_finding_report`, `job_document_issue_analysis`, `job_dossier_publication`, `job_final_publication_gate`, `job_final_report_publication`, `job_independent_review_club`, `job_inference_security_review`, `job_openvex_export`, `job_poc_generation`, `job_remediation_planning`, and `job_remediation_validation`. Their result quality and inference outcomes cannot be assessed from this dispatch; missing output is not a clean result.

### 12:50 EST | Failure localized from the original dispatch

The absence of a package assembly publication did not, by itself, identify the failure. Two dispatch-owned records now do. Dagster `runOrError` for `50a5c676-3aaa-4e4b-be31-7d4d2cc0c958` reports 462 successful steps and one failed step, `review_package_assembly__publication__publish_packages`. Its start/end timestamps span 4h 23m 26s. The error-state file named by both terminal events, `runs/metadata/dagster-error-state/50a5c676-3aaa-4e4b-be31-7d4d2cc0c958.log`, records `NameError: name 'os' is not defined` at that step. This identifies the immediate exception, not the exact source line or whether a repair has since been deployed. Package assembly is the whole job to evaluate for targeted recovery; the 35 earlier accepted publications are candidates for reuse, not a guarantee of admission.

## Canceled cohort: comparison only

The entries that follow describe run `2026-12-13-0001`, dispatch `38bb500b-21d7-4cad-8555-362128249181`, compared where specified with `2026-12-12-0002`. They are retained for comparison, not counted in the restarted run's coverage.

## What to investigate first

| ID | Job | Recorded problem or question | Next discriminating check |
|---|---|---|---|
| I-01 | OWASP assessment | The control-level result hides both proven checks and gaps in coverage. | Separate checks decided for reviewed subjects from coverage of the whole control. Establish whether each recorded limitation actually leaves an in-scope subject unexamined. Do not waive material gaps. |
| I-02 | OWASP assessment | Missing assessor answers and loss of reviewer agreement are bigger contributors in the staged run. | Separate missing conclusions from decisions rejected for their evidence, then distinguish reviewer dissent from reviewer abstention or absence. |
| I-03 | Post-build assessment | 22 proposed observations across two cases were rejected with the same ambiguous reason. | Distinguish check identity, scope, missing evidence, ambiguous match and empty claim at the validator. Compare against what was actually delivered, not just what the producer had. |
| I-04 | Dependency intelligence | Uncertain candidates decreased, but fewer uncertainty labels do not establish that identities were resolved correctly. Unit call counts and transport call counts also differ. | Pair candidate decisions against corroboration; reconcile logical units and provider calls separately. |
| I-05 | Target analysis plan | The plan is marked model-assisted; the ten recorded scanner selections are all marked deterministic. | Compare other accepted plan fields with their deterministic inputs. Identify an actual model contribution, or record that none can be demonstrated. |

## First pass | December 13, 03:01-03:04 EST

### I-01 and I-02: OWASP assessment (both publications sealed)

The same target snapshot and 23 applicable control rows occurred in both runs. Seven rows had no dispatchable subject; all 16 dispatched rows had one unsupported coverage obligation in addition to the subject checks. Whole-control `satisfied` requires every check to pass; a single established violation can yield `not_satisfied`. Both runs therefore had 22 `cannot_verify` controls, one `not_satisfied`, and no `satisfied`. The adverse control changed from `V2.2.1` to `V16.3.4`.

The 112 obligations paired one-to-one on control row, invariant, support flag, and named subject/source location, with the same target snapshot and no duplicate or unmatched keys. Most obligation IDs alone were not stable across runs. Of those 112, 105 belonged to dispatched controls; seven were the undispatched rows.

| Final obligation outcome | Prior direct | New staged |
|---|---:|---:|
| `satisfied` | 19 | 12 |
| `not_satisfied` | 5 | 2 |
| `cannot_verify` | 88 | 98 |

Thirteen decisions became unknown (8 previously satisfied, 5 previously adverse); three unknowns became decisions (1 satisfied, 2 adverse). This measures the ability to reach a decision, not its accuracy. It does not isolate a causal effect of staging. All five lost adverse decisions were on `V2.2.1`, whose new assessor part did not return an accepted conclusion. Both new adverse decisions were on `V16.3.4`.

| First recorded reason for a final unknown (mutually exclusive here) | Prior | Staged |
|---|---:|---:|
| Control not dispatched | 7 | 7 |
| Unsupported coverage obligation on dispatched control | 16 | 16 |
| No model obligation returned for a supported check | 0 | 18 |
| Assessor result unresolved with a recorded validation gap | 52 | 43 |
| Assessor result unresolved without a recorded validation gap | 12 | 2 |
| Assessor accepted as satisfied, not sustained by independent review | 1 | 12 |
| **Total** | **88** | **98** |

The 18 missing answers occurred across three controls in two assessor parts: `V1.4.1` + `V2.2.1`, and `V16.2.1`. Both parts reached `assess` but exhausted `conclude` attempts; a successful provider call was not a successful application conclusion. The aggregated error class does not establish which response field was invalid. Separately, the combined reason "incomplete, redacted or ambiguous evidence" affected 36 prior and 34 staged assessor-gap checks; these are not counts of truncation alone. The 108 staged calls versus 44 prior calls are not a coverage or correctness metric.

Evidence: `jobs/job_owasp_control_assessment/default/current/out/owasp_documents/control-results.json`, accepted `attempt_0001` in both runs; SHA-256 prior `f05a510e7c53e7229ca0d37d1813c86acd6e5b896389901e9ac419f255804099`, staged `4ba473a890b71054137f00f2a1add94716ea6d33aacb7b4808b7cbff76c31d97`. Stage events: run-owned `data/logs/pipeline.jsonl`, `OWASP_MODEL_ATTEMPT`. Roll-up: `owasp_workbench/assessment.py:942-971`; creation of material coverage obligations: `owasp_workbench/obligations.py:519-523,569-579` (paths under `src/appsec_review`).

### I-03: Post-build assessment (three sealed inference results)

| Case | Accepted observations | Rejected entries | Input description |
|---|---:|---:|---|
| `p-44986a401d00` | 1 | 10 | Compacted; 378/378 applicable checks submitted |
| `p-d9da0ef4a12a` | 0 | 12 | Compacted; 106/106 applicable checks submitted |
| `p-934021df0ab1` | 19 | 0 | No compaction recorded in the result |

All three calls succeeded. All 22 rejections say "observation lacks a known deterministic check." This does **not** establish that the check was missing: the validator uses that reason for an empty claim or when it cannot select a matching check after identity, scope and evidence matching. The two compacted cases report omission of action details and artifact tables, but not of applicable check rows. Compaction is a lead, not a proven cause. The same two cases also had rejections in the prior run (15 and 12). Do not count a rejected entry as a missed finding or relax the evidence match.

Evidence: `jobs/job_post_build_security_assessment/default/current/out/build_security_documents/<case>-inference-results.json` (current SHA-256 prefixes in table order: `c545332750a10aa3`, `27b9e31dc2952c7d`, `7571cc3be9d87cd5`). See `src/appsec_review/jobs/job_post_build_security_assessment/assessment.py:1343-1391` for the actual acceptance conditions.

### I-04: Dependency intelligence (curation and metadata investigation sealed)

Curation had 37 input candidates and produced 11 curated components in each run. Its uncertainty count went from 10 to zero; the new unit still recorded one identity conflict. Components are not candidates and those two counts are not a partition. Metadata investigation examined four roots and corroborated all three version claims in both runs. The new result still lists seven ambiguous-root gaps, five bounds gaps, and five unsupported-metadata gaps. Those are reason counts, not necessarily distinct affected components.

There are 28 successful job-level provider call receipts in the new run versus 4 + 8 calls reported by the two sealed unit metrics. These are different accounts; do not infer 16 retries, wasted calls, or missing usage without joining call identities. Nor does an unknown candidate becoming decided establish the new decision is correct.

Evidence: `jobs/job_dependency_intelligence/default/current/out/native_inference_metrics/{curation,investigation}-native-inference-metrics.json`, current SHA-256 prefixes `54fa969b6a5fe918`, `d3dbe75902ac1b01`; `data/logs/pipeline.jsonl` filtered to this job and `MODEL_CALL_COMPLETED`.

### I-05: Target analysis plan (sealed)

One uncached feedback call was accepted; its feedback metrics report zero additional evidence rounds and zero evidence bytes. That does **not** mean the call had no input: the request was 102,525 bytes. All ten scanner selections in the accepted plan are labeled deterministic. There were 13 coverage gaps and zero contradictions recorded. These totals alone neither establish that the model improved the plan nor prove it was redundant.

Evidence: `jobs/job_target_analysis_plan/default/current/out/analysis_plan_documents/accepted-analysis-plan.json`, SHA-256 prefix `e5922a1c66104929`. Fields: `feedback[0].metrics`, `model.status`, `scanner_selections[].provenance`, `coverage_gaps`.

## Continuation

Track actual inference separately from configured model capability. The first call-receipt inventory identified the four jobs above. Project build has a conditional model configuration; no job-level `MODEL_CALL_COMPLETED` was observed for it in that inventory. A sealed threat-model document or rendered report alone does not demonstrate a model call.

Check for later review and remediation publications on this exact run. For each new item, record its accepted attempt and artifact identity, the unit of counting, verified reason, competing explanation, and the next check that would distinguish them. Keep missing or unsealed outputs visible. For hunting, chain or PoC stages, restrict this log to aggregate operational accounting or an explicit scope exclusion; no target or reproduction details. The separate 15-minute publication follow-up reports material changes here and reconciles unsealed jobs at terminal status. The private file-copy watcher is independent.

### 03:05 EST | Project build: conditional inference was not needed

The accepted build dispatch joins all **3/3 distinct unit IDs** across actions, dispatch decisions and probe receipts. All three units built and were captured without reuse; **0/3 required inference**, with zero repair attempts and zero proposal paths. Classify this as *configured, no repair invocation evidenced*, not missing inference output. Preflight registered an enabled model for project build; registration is not a call. If contrary usage appears, match its invocation receipt to the exact job, attempt and role.

Evidence: `jobs/job_model_connectivity/default/current/out/model_connectivity/model-connectivity.json`, `attempt_0001`, SHA-256 `6f6d9a60c2a0390da0b9218196ac96aa8412b08e510cb19165835e02a314cae4`; `jobs/job_project_build/default/current/out/project_build_dispatch/accepted-project-build-dispatch.json`, `attempt_0001`, SHA-256 `94d7e7a23199ebe66f7cc518805e292704ec479fae6df44c3e62220b3a2cf89e`.

The threat-model generation publication records `origin.model=null` and `authority=routing_context`; do not count it as model inference. At this inventory, inference security review, independent review club, PoC, remediation planning and remediation validation had no accepted `default/current` status. This is a point-in-time observation, not five failed jobs.

### 03:20 EST follow-up | OWASP: proposals, citation quality, and what to change first

The owner reports the separate run-fault response limit is fixed. This analysis does not reopen it or recommend a replacement cutoff. It uses the already sealed OWASP publication.

**Reviewer disagreement was mostly a reporting artifact, not opposing model opinions.** In the 12 staged checks where an accepted assessor `satisfied` did not survive independent review, the original reviewer proposal was `satisfied` in **10**, `cannot_verify` in **one**, and absent in **one**. In the 11 with reviewer answers, each had one accepted primary subject citation; none proposed `not_satisfied`. In five of the ten agreeing proposals the only reviewer validation gap was failure to establish the relationship from a supplemental citation to the named subject. All five were `V16.4.1`; the same supplemental reference recurred on those five and on two other checks. Two more agreeing proposals had both a relationship failure and an incomplete citation. The remaining three had assumptions and additional gaps. A shared proposal is not independent proof, and a validator rejecting it may be correct.

**An evidence gap recorded beside an abstention is not necessarily what caused the abstention.** Of the 34 staged assessor checks with a blocking "incomplete, redacted or ambiguous" citation reason, the original model **already proposed `cannot_verify` on 33**. Only one proposed `satisfied` and was downgraded. In the prior run, 22 of 36 already abstained; 14 offered a decision. Fixing a late validator message alone cannot explain or recover the 33 staged abstentions.

**The shape and relevance of the cited evidence matter more than window size alone.** The 34 staged checks contained 50 blocking citation occurrences (22 distinct exact references). All were published as resolved `source_file` references. Reconstructing the cited ranges against the hash-matched files with the repository subject parser found that none of the 50 ranges exactly matched a recognized complete subject. Forty included at least one whole non-module subject **plus other lines**; seven crossed a subject boundary, two were inside a subject, and one overlapped no recognized non-module subject. Redaction also applied on six occurrences; none of these reconstructed excerpts exceeded the character cutoff. These are reconstructed properties, not original delivery receipts, and do not rule out additional ambiguity. None of the blocking references exactly matched a packaged seed reference; retrieval event counts do not identify the delivered bytes.

Comparison with the **actual subject named by the obligation**, using the sealed paths, file hashes and line ranges, is more revealing: **33/50** were in the same file but disjoint from that subject, **13/50** in a different file, and only **4/50** enclosed the named subject. The 46 non-overlapping citations might be relevant prerequisites, but location alone proves neither a relationship nor a control. Automatically expanding a window to the nearest function, or raising a response cap, is not a remedy for this.

**Improvement order and acceptance criteria:**

1. **Distinguish a worker decision from its validation result.** Report the assessor and reviewer proposals separately from accepted outcomes. Give an abstention, missing response, invalid citation, and opposing judgment different labels. Offline check: reproduce the 10/1/1 reviewer split and 33/1 assessor split above from the sealed records, without changing any verdict.
2. **Help both roles select evidence before they conclude.** For each check, expose a reference to the exact named subject; present other retrieved records as either a verified prerequisite with its relationship, or unverified context with the missing relationship named. Let roles request the relevant complete subject or follow a reference in pages. Do not silently crop evidence, snap a citation to a nearby function, remove redaction, or treat a complete function as proof of the control. Preserve independence: neither role sees the other's answer.
3. **Evaluate on decisions and justified abstentions, not citation volume.** Compare current delivery with subject-and-relationship-aware delivery on held-out inert cases: exact subject, neighboring but unrelated code, genuine prerequisite across files, absent policy, and a redacted prerequisite. Score evidence-backed judgments gained **and lost**, unsupported definitive judgments, and correct abstentions. Report per reviewed subject and whole-control coverage separately. No live run or code change made.

Provenance: `jobs/job_owasp_control_assessment/default/current/independent_review/verification/result.json`, SHA-256 `2d3be366757312a6e35dbee85498115879a485288c2e56df772f9f1bf1de00e5` (prior `dbb95ab30209ade7f99387bddb20b7b3ba59c5311afd17e8693dc424cff9fcb8`); joined original role proposals to accepted `control-results.json` by row and obligation ID **within** each run. Packaged evidence: `out/owasp_documents/finding-packages.json`, SHA-256 `17085712bfaa7ae8a84ffe54575f4bb1d427d28e0bdec3fd63121a4baa199854`. Span/redaction reconstruction used file hashes from the sealed references, the current host parser/redactor, and no target execution; this was not a replay of the original model input. Resolver completeness rule: `owasp_workbench/evidence.py:416-428`; prerequisite check: `evidence.py:510-561`; acceptance and join: `owasp_workbench/assessment.py:813-901,942-956`.
