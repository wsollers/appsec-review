---
title: "Effective worker prompt contracts"
kind: "architecture"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_independent_review_club", "job_inference_security_review", "job_remediation_planning"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Effective worker prompt contracts

This inventory describes model-worker contracts and marks the ones that are not dispatched now;
registration alone does not establish dispatch.
The dispatch boundary is `ModelRequest` or `ReviewModelRequest`. Both retain a generated
Capability & Artifact Card in their serialized request; providers use the shared request renderers.
The card is a projection, not a grant, and does not replace output validation.

## Dispatch inventory

When invoked, these contracts receive `pipeline/prompt-fragments/governing-rules.md` through shared
authenticated bundle publication. Viewpoints and procedures are job-selected application inputs, never target
guidance. The same selected content is verified before rendering and pinned under
`data/guidance/<bundle-sha256>/`.

| Worker family / role | Effective viewpoint and task | Response / citation contract | Retrieval and missing evidence |
| --- | --- | --- | --- |
| Review lead: `red_team_analyst` | Routed rich persona and stack; stack, preconditions or failure-mode lead task; generative investigation | `red-compact` expanded and validated as red discovery; cell-local labels or admitted logical identities | Application-mediated cell capability, exact catalog and existing remaining-query/turn fields. Missing predicates produce evidence requests or blocked claims. |
| Review hunt: `hypothesis_hunter` | Routed rich persona/stack; selected variant, sink-up, entry-down, control-gap or persona-sweep task; generative investigation and, for control-gap, effective-control verification | Same compact discovery contract; no acceptance or severity authority | Same scoped cell retrieval. Missing/excluded/failed coverage is not absence of a defect or proof of one. |
| Review challenge: `blue_team_refuter` | Skeptical persona view; control or reachability task; effective-control verification | `blue-compact`, expanded into bounded relations; labels/admitted identities | No other cell's hidden reasoning. A hypothetical guard is not a refutation; name the unresolved predicate. |
| Review verification: `independent_verifier` | Skeptical persona; blind predicate task; predicate verification | `verifier-compact`; per-predicate labels/admitted identities | Neutral condition, not red argument; unresolved evidence remains insufficient. |
| Review judge: `adjudication_judge` | Generalist skeptical view with hand-offs withheld; conflict-resolution task/procedure | `judge-result-compact`, labelled sides A/B and resolvable citations | Application mediates the same bounded evidence tools; no role names or private deliberation are injected into the side comparison. |
| Chain composition / challenge | `attack_chain_analyst`, `blue_team_refuter`, `independent_verifier`; `chain_composer`, `chain_refuter`, `chain_weakest_link_verifier` | Chain schemas in `jobs/job_inference_security_review/chains.py`, for example `chain-composer-result`; the step also publishes `finding_paths` over cited `dataflow_path` facts without model calls | Bounded cell machinery. The composer is called only when at least two scored claims exist and a pair can be linked: with the shipped settings, when both source files build into the same native executable. Otherwise the step makes no model call. |
| Lead prioritization: `lead_triager` | Lean governing/role/`lead_severity` contract, not a full persona panel | `lead-triage-result`; exact supplied lead ID and that lead's tool-fact ID | No retrieval. Missing basis leaves unresolved priority; this worker does not verify a vulnerability. |
| First check of every lead: `lead_triager` with the `lead_first_checker` guidance | Lean governing/role/`lead_first_check` contract, not a persona panel | `lead-first-check-result`; every supplied lead ID once, with the labels of the evidence used, a severity and the source lines it rests on | No retrieval; the application adds source for one second look. A missing or unusable item leaves the lead unchecked, never rejected or rated low. |
| [Third look](../operations/lead-severity-triage.md#the-third-look) at a lead that two looks left open: `lead_triager` with the `lead_third_looker` guidance | Lean governing/role/`lead_third_look` contract, not a persona panel | `lead-third-look-result`; every supplied lead ID once, either an answer as in the first check, or lookups, or the missing fact | Bounded lookups by place or name that the application does between the requests; no tool runs during a request. A failed call leaves the lead unchecked with its cause, never undecided. |
| [Score before vetting](inference-security-review.md#score-before-vetting): `lead_triager` with the `pre_vetting_scorer` guidance | Lean governing/role/`pre_vetting_score` contract, not a persona panel | `pre-vetting-score-result`; every supplied issue once, with a severity, a range only if the evidence leaves it open, and the source lines it rests on | No retrieval. The worker assumes that the issue is real and does not judge whether it is. A missing or unusable item leaves the issue unscored, never rated low. |
| Unknown reachability: `lead_triager` with the `reach_judge` guidance | Lean governing/role/`judge_reachability_step` contract, not a persona panel | `reach-judgment-result`; every supplied question ID once, with cited lines of its own sources | No retrieval; a no is asked again without mention of the first answer. A missing, uncited or disputed answer leaves the item in scope. |
| [Reachability outside functions](reachability-core.md#issues-outside-functions): `lead_triager` with the `reach_judge` guidance | Lean governing/role/`judge_outside_code` contract, not a persona panel | `reach-judgment-result`; every supplied question ID once, with cited lines of its own sources | No retrieval; the application finds every place that names the subject, and asks nothing if it can't show them all. A no is asked again without mention of the first answer. A missing, uncited or disputed answer leaves the issue in scope. |
| [Quick look at club areas](../operations/job_independent_review_club.md#quick-look-at-the-areas-over-the-limit): `lead_triager` with the `club_area_scout` guidance | Lean governing/role/`quick_look_area` contract, not a persona panel | `club-quick-look-result`; a score and up to three concerns with source lines, which the application checks | No retrieval and no scanner results. The answer only decides which areas the club reads next. No concern or no answer never means clean. |
| Hunt planning: `hunt_planner` | Lean governing/role/`hunt_campaign_plan` contract over one bounded attack-surface brief (files, functions, entry points, lead density and complexity under short ids), not a persona panel | `hunting-campaign-plan`; areas reference the brief's F/N/E ids only; every function and entry point in exactly one area or unassigned with a reason | No retrieval. Unknown ids are refused then dropped with a record; an empty or twice-invalid plan falls back to the rank with `hunt_plan_unavailable:<code>`. The plan orders hunting; coverage is derived from cells and receipts, never from it. |
| OWASP: `control_assessor`, `independent_reviewer` | Domain persona, verification procedure and named proof obligations; [staged or direct assessment](../operations/owasp-control-assessment.md#assessment-flow) | Staged: `owasp-review-stage/1` public work products. Both flows conclude with `owasp-assessment-turn/1` and **complete typed references**, including original source identity, publication and locator | Application-mediated accepted-component expansion through `EvidenceResolver`; `cannot_verify` for unsupported obligations. No assessor work products, transcript or conclusion enter the independent reviewer context. |
| Build planning: `build_engineer_{family}` | DevOps persona plus native, Rust, Go, Java, Node, .NET, Python, PHP or Wasm role; `target-analysis-planning` | `target-analysis-proposal/3`; one recipe or abstention per unit. Evidence requests copy exact inventory `path`, `sha256`, `reason` | No direct tools. The existing bounded planning feedback loop reads admitted inventory documents. Omitted inventory and ambiguity require abstention, not guessed layouts. |
| Build image repair in project build: `build_engineer_{family}`, for isolated native units | Same family expertise; `build-image-repair` | `build-image-repair/3`; `reason` grounded in diagnostics and allowed repair options, **no extra citation field** | No direct retrieval. Source-layout, failed prerequisite/capture and ambiguous failures are not proof an image repair is appropriate; `NOT_IMAGE_REPAIRABLE` is supported. |
| Unit purpose: `unit_purpose_collator` in security tagging, off as shipped (`collation.model_pass.enabled`) | Role, `unit_purpose_collation` task and skill; one call per first-party component | `unit-purpose-proposal/1`; claims cite lines of the supplied excerpts | No retrieval. Excerpt and component limits are recorded as gaps. |
| Source-only judgment: `source_only_judge` | Role, `judge_finding_from_source` task and `source-only-judgment` skill; one conversation per finding | `source-only-answer/1` with verdict `real`, `not_real` or `cannot_tell` and the source places used | `list_paths`, `read_lines` and `search_text` over the source tree only; no scanner or review evidence. A missing answer is a gap. It never changes the review's own verdict. |
| Lean obligation: `lean_obligation_writer` | Role, `formulate_lean_obligation` task and `lean-finding-verification` skill | `lean-obligation-proposal/1`; names modelled symbols, or says that the scope is not modelled | No retrieval; the application supplies source excerpts, laws and models. A failed kernel check goes back with the compiler message for repair. |
| Bounded comparison: `bounded_comparator`, only when the run has a register of approved questions | `compare_approved_question` task over the approved source spans | `bounded-comparison-answer/1` | No retrieval and no claim publication. |
| Post-build: `build_security_assessor` | Rich build/supply-chain persona, bounded registered responsibility, `post-build-security-assessment` | `build-security-inference-proposal/1`; `evidence_ids` names supplied action, compile-unit, artifact or artifact-hash identities | No retrieval. Explain the requested-setting -> observed compile/link -> actual-artifact chain. Deterministic checks retain authority; failed/missing producers are gaps. |
| Dependency repository: `native_dependency_resolver` | The substantive `dependency_repository_investigator.md`, role, `native_repository_resolution`, `native-dependency-resolution` | `native-dependency-resolution-proposal/1`; exact `allowed_evidence_refs`, allowed repository hosts | No browsing/tools. Plausible repository context is provisional; unsupported identity returns null with zero confidence. |
| Native curation: `native_sbom_investigator` | Substantive `native_dependency_analyst.md`, curation task, `native-sbom-investigation` | `native-component-curation/1`; supplied input candidate IDs and exact supporting paths | No direct tools. Keep physical copies separate and account for selected, rejected and uncertain candidates. |
| Native metadata planning / proposal | Same analyst/role/skill, component-local metadata task; separately pinned plan and proposal schemas | `native-metadata-plan/1` selects supplied catalog paths; `native-metadata-proposal/1` cites `{path,start_line,end_line,quote}` from displayed excerpts | Application reads selected bounded files between stages. An unread path is not release evidence; omit unsupported/conflicting fields, including parent-SDK or ABI versions presented as component releases. |
| PoC writing: `poc_writer` | Role plus `poc-writer`; accepted brief and bounded PoC basis | `poc-writer-answer/1`; exact compact function/negative-control or decline contract | Application `read_source` / `find_declaration`, no direct tools. Query/turn limits and denial recovery are retained. Generated source is not an executed reproduction. |
| Remediation: `remediation_writer` | Bounded correction responsibility, supplied invariant and accepted source/evidence; selected `stateful-invariant-analysis` plus hash-pinned `evidence-and-graph-querying` | Worker-turn containing `PlanAnswer`; `evidence_ids` must be supplied **relation IDs**, not paths | Optional application `SourceReader.retrieve` over admitted source windows, not the general review-tool catalog. Insufficient evidence or architectural changes require the corresponding explicit non-patch outcome. |
| Remediation review: `remediation_reviewer` | Independent semantic responsibility; planner argument withheld; selected `stateful-invariant-analysis` | Worker-turn containing exact `decision`, `reason`, `evidence_ids`, `residual_concerns`; same relation IDs | Current dispatch is final-only. Analyst assessment and static/compile results are not proof of a runtime fix. |
| Independent club lead: `club_team_lead` | `job_independent_review_club` area selection and post-seal reconciliation role/tasks plus `independent-club-workflow` runtime skill | Selection: `appsec-review/club-lead-selection/1`; reconciliation: `appsec-review/club-lead-reconciliation/1` (`propositions_emitted`, `no_claim`, `unresolved_missing_evidence`) with resolving `asr:...` citations; [claims left out](../operations/job_independent_review_club.md#claims-that-an-answer-leaves-out), off by default: `appsec-review/club-lead-remaining-claims/1` | SAST-blind `CellCapability` (`scanner_blind = true`); unsealed peer drafts withheld until both directional readings seal; cross-scope deciding facts request at most one autonomous depth-1 read or record `producer-gap/1`. |
| Independent club reader: `club_outside_in_reviewer` | `outside_in` entry-to-sink dissection role/task plus `independent-club-workflow` | `appsec-review/club-reviewer-observation/1`, sealed (`seal_sha256`) into `appsec-review/independent-club-observation/1` before peer exchange | SAST-blind `CellCapability` over non-SAST `IndexSelection`; Reviewer B's prompt, lookups, and unsealed draft withheld; missing bindings reported via `missing_fact` / `missing_supplier`. |
| Independent club reader: `club_inside_out_reviewer` | `inside_out` invariant/sink-to-caller dissection role/task plus `independent-club-workflow` | `appsec-review/club-reviewer-observation/1`, sealed (`seal_sha256`) into `appsec-review/independent-club-observation/1` before peer exchange | SAST-blind `CellCapability` over non-SAST `IndexSelection`; Reviewer A's prompt, lookups, and unsealed draft withheld; PII tags expose metadata only (`PiiMetadataRef`). |
| Independent club challenge: `club_blue_challenger` | Skeptical Embedded Blue challenge role/task plus `independent-club-workflow` (skipped when team emits `0` propositions) | `appsec-review/club-blue-challenge/1` (`contradicts`, `narrows`, `unresolved`) with `scope_critique`, `alternative_explanation`, and `citations` | Same SAST-blind `CellCapability`; holds **no veto** (Lead disagreement `disagrees_proceed` still forwards a blinded `NeutralVerifierProposition` to `independent_verifier`). |

`api_web` still maps to `network_api_surface`; `deployment_operations` still maps to
`cloud_container_deployment`. Native dependency personas are substantive files despite their
short registry records. Binary-evidence procedures remain conditioned on admitted binary state.
Selected stateful review personas/tasks add the same bounded invariant procedure; see the
[selection matrix](guidance-procedures.md#selection-and-provenance). This does not expand grants
or inject deployment/threat-model artifacts whose producers have not yet supplied them.

`independent_scorer`, `finding_adjudicator`, `completeness_reviewer`, Independent Review Club
`club_manager` (`ClubManager` coordinating `club_board.sqlite3`, sealing, turn-boundary inboxes,
and autonomous depth-1 follow-ups; see [`independent-review-club.md`](independent-review-club.md)),
and workbench `component_classifier`, `evidence_verifier`,
`result_adjudicator` describe deterministic responsibilities, not additional model dispatches. The workbench
dispatches `applicability_router` only when `first_pass_profile` is set (off by default). `poc_designer` and `poc_verifier`
are registered in guidance but not dispatched by the current PoC writer. No scorer rubric, tools, new
worker pool, or development skill was added.

The project build job calls the build-repair worker after the first build of an isolated native unit
fails or its image could not be prepared
([`_execute_native_probe_with_repairs`](../../src/appsec_review/jobs/job_project_build/job.py)).
It repeats up to `repair_attempts` times while the job's model is enabled. Units with product
dependencies, Unity projects and Windows container builds do not call it. The older helper
`_probe_with_repairs` has no caller. The image step can also reuse an already accepted repair.

## Publication and compatibility

`guidance.compose` owns verification, rendering and immutable `pin_bundle` publication through
the existing shared-storage authentication boundary. Review bundles retain `/3`; lean triage
retains its established version. New specialized and workbench bundles use
`appsec-review/guidance-bundle/4`, whose explicit `selected_sections` must be in the common order
and include governing rules, role and task. Selected procedure text is loaded exclusively through
the registered, job-allowlisted runtime-skill loader. Only selected files affect content hashes.
Build-system/model identity remains pinned where it previously participated.

New publications contain `bundle.json` and verified `prompt.md`. Native curation, plan and
metadata variants snapshot together on first use; changing a repository file during the run does
not replace that snapshot. Republish verifies existing immutable bytes rather than overwriting.
The complete specialized rendered bundle is bounded to 48 KiB.

`load_pinned_prompt` reads common `/1`-`/4`, lean triage and the explicitly recognized historical
native, remediation, dependency, build, post-build and PoC layouts. It verifies their original
hash algorithms and retained bytes, including line endings; it never rewrites them into `/4`.
Legacy audit readability is **not** a claim that old unguided dependency/build publications
retroactively contained governing rules. New dispatch uses newly assembled governed bundles.

## Capability & Artifact Card

The card is generated from the issued capability and/or explicitly admitted request fields.
It contains only the selected worker's datasets, availability, evidence authority, producer and
accepted identities when supplied, scoped references, exact operation schemas, citation contract,
existing limits/remaining fields, and missing/omitted coverage counts. Unknown producer or dataset
identity is explicit `null`, not a fabricated receipt. Source file hashes remain distinct from
dataset acceptance hashes. Review producer lookup is bounded to 64 exact in-scope seed identities,
not an inventory query; unrelated same-index producer details are not copied.

Cards are canonical JSON with their own SHA-256 and a 32 KiB limit. Complete schemas and a
dataset availability row are preserved; excess identity samples are deterministically omitted
and counted. Raw protected artifacts, source bodies, credentials, target guidance, private
outputs and opposing-role reasoning are not card fields. Cards cannot authorize retrieval:
`CellCapability`, accepted-source readers and output validators still decide access and citations.
OWASP's direct workbench tool remains MCP-only, not a cell grant; accepted `control_evidence`
projections remain available through their existing admitted retrieval surface.

The prompt lists the granted ids of source files and the component only. `entities_not_listed` counts
the other granted entities by kind; a worker takes their ids from the package or from returned rows.
The request object, the card's `entities_count` and `entities_sha256`, and authorization keep every
granted id. A large unit grants over 16,000, which as a list took more tokens per turn than the model accepts.

The common catalog renderer preserves cell parameter schemas, including locator and `expand`
forms. Existing `remaining_queries`, `remaining_turns`, `final_required`, `open_lists` and
`continuations_only` are copied only from application turns, not recalculated from a second counter or
accepted from worker prose.
Specialized protocol bounds remain those already supplied by the owning job.

### Using the reported-issue evidence directory

Only a claim-bound **lead-lane** `blue_team_refuter/blue_control` or `independent_verifier/blind_verifier`
receives `capability_artifact_card.reviewer_directory`. No scanner-blind, hunting, chain, reproduction
or comparator cell receives it. A verifier still sees its neutral claim and its own evidence, not
another worker's argument, answer or lookups. The directory does not run any lookup.

On this job path, admission and retries use the population already measured for the grant:
the run, accepted manifest, selected read view and admitted index set must all match.
There is no second inventory walk. Each attempt still resolves its own granted seeds, and
reading evidence still uses the normal authorization and file-integrity checks.

Read `datasets` as a directory, not as findings. Each `index/<name>` row describes one admitted
index: measured entity kinds (`find_kinds`), known producer jobs, accepted shard or shard-set hash,
backing counts and coverage. `kinds_measured: false` means the list is a lower bound. Other rows
describe overlapping retrieval families, the admitted indices backing them and their **granted**
specialized operations. `indexed_entities` lists cross-family navigation. Counts are for the
accepted index view, before the cell's filters or entity-scope checks; do not sum overlapping
families. An empty `operations` list is not a grant. For example, an unavailable CodeQL database
does not invalidate independent source, compile-unit or build evidence.

The reviewer chooses the question, tool and stopping point. To use the directory:

1. If the labelled package already settles the predicate, cite that evidence and finish. Otherwise
   consult the granted tool's `turn_protocol.tool_catalog` entry. For `find`, use an exact `identity`,
   `name`, measured `kind`, or a package `locator` with `path` and `line` (only the rows on that line;
   `path` alone is the whole file). `indexes` and `cursor` alone are not selectors. For example, **if**
   `index/build` lists `compile_unit` and grants `find`, one request is
   `{"tool":"find","parameters":{"indexes":["build"],"kind":"compile_unit"}}`.
   Put it in the `requests` list of a `retrieve` turn and respect the current batch bounds.
2. A page holds what fits in the turn, in bytes, and at least one row; the review cells' tool cards name
   no `limit`. A page of full rows has at most 20 KB for `find`, `search` and `expand`, and 32 KB for the other
   list tools, also when it is all that a cell asks for first. A row larger than that comes alone on its page and
   whole, as long as the turn's other requests and the next turn keep their room. Otherwise the row carries
   `shortened`: its whole size, what was cut and how much of it is shown (`cut`), and the request that brings
   it whole (`rest`). When no request can, `rest` says so and the cell records the gap `row_not_shown_whole`.
   Page by copying `next_cursor` into `cursor` on the **same** tool with the same filters. `expand` on a
   listed package file uses `next_offset` instead, and `expand` on a label gives its open
   lists as ready requests in `continue_with`. `list_complete: true` means that nothing is left. Reading on
   costs no query, and a turn that only reads on costs no turn; when `continuations_only` is true, nothing
   else is answered. Without any continuation, a clipped page is not exhaustive. Narrow it or stop.
   An answer has the status `timeout` when a lookup behind it ran out of time, also when that was only one of the
   lookups that `expand` or `read_source` makes. Rows missing from it say nothing about the code; `expand` names the
   lost lookup in `continue_with`.
   `withheld_out_of_scope` counts the rows of a page about code outside the package.
   Callers, callees, flows, sinks and tool results come as one short line per row (`retrieval/short_rows.py`):
   label, name, `path:line`, depth, and `certain`, `possible` or `unknown` from the edge's own evidence;
   `columns` explains the line. The nearest rows come first, and `totals` counts the whole list, by depth where
   the list has one. `expand` on the label gives the full row, once per line without using a query.
   A list of callers holds the calls that concern the function. Calls with an unknown target are the same for every
   function of a program, so the answer only counts them: `not_listed` says how many there are and that any of them
   might call the function, and the request with `unknown_target_cursor` as its `cursor` lists them. They don't make
   the list incomplete. `not_listed` also says what the graph can miss when it records no call of the function.
3. If a body matters and `read_excerpt` is granted, copy the exact identity of the relevant
   source-mapped row into `parameters.identity`. Inspect the returned excerpt and lines, not just
   a symbol, call, declaration or file name. Cite a supplied or returned cell-local label in the
   compact predicate's `cites`. Directory names, counts and binding hashes are not citations.
4. A complete empty result means **no match in that lookup**. No accepted shard, unknown population,
   producer gaps, denied reads and truncated excerpts each leave a different limit on the answer.
   Name the missing fact rather than treating it as support for either side.

`review/cells.py` selects this presentation from the cell specification, before model input.
`guidance/cards.py` joins the existing measured admission and grant; it never loads protected
product bodies or supplies shell, filesystem, network or provider tools. The first turn carries the
checked, scope-specific schemas; subsequent turns use typed signatures only when the catalog hash
matches. Both carry the same directory and current budget. The 32 KiB card bound fails explicitly
if complete directory rows cannot fit. This limit is on the card, not the package or transcript.

## Verification and limits

Unit coverage includes every specialized family/family-specific build role, all registered review
tasks, rich persona migration, selected-only hashes, common rules, immutable legacy reads,
authority/tool/schema rejection, deterministic card bounds, scope denial, missing artifacts and
blinded metadata. Existing output-validator tests remain the authority for good/bad examples:
native curation/metadata, dependency resolution, build repair/planning, post-build evidence,
compact review outputs, PoC and remediation.

The scripted competence harness adds real multi-turn cells, accepted index manifests, scoped
retrieval, paging/truncation, denial recovery, final-turn limits, missing artifacts, wrong
citations, misleading source text, false-positive controls and justified abstention. Scripts
fake only the external model boundary. Passing scripts establish **protocol behavior, not model
quality**. Discovery now includes both hunter and lead-analyst compact expansion and configured
red admission, including the admitted outcome when raw no-claim and blocked entries overlap.
Specialized competence adapters exercise the production planning feedback loop and
remediation accepted-review, scope, source/build readers and final validators. Remediation
experiments cannot substitute an unverified review mapping or a different retrieval manifest.
Their fixture derives finding/adjudication/partition identities by applying production publication
functions to synthetic review inputs rather than assigning a confirmed state directly.
The remediation writer task is assembled
once in `job_remediation_planning.inputs.writer_task`, with a baseline wire-shape compatibility
fixture; its fields and authority did not change.
See [manual evaluation](../operations/guidance-evaluation.md) and the package's
[verification record](../tasks/2026-11-06-worker-prompt-contracts.md).

Manual cross-family integration:

```sh
.venv/bin/python -m pytest tests/integration/test_worker_prompt_contracts.py \
  --basetemp=test/tmp/pkg04-manual-integration -q
```

This suite is written but not run by package 04. It connects accepted producer shards and real
application authorization/retrieval to review, dependency, build and remediation card assembly.
It deliberately does not claim end-to-end build execution or accepted remediation findings.
The acceptance/live entrypoint is also written but not run; no deployment, model call or review
run is an automatic completion gate.
