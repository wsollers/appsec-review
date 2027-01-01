---
title: "Independent Review Club architecture"
kind: "architecture"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_independent_review_club", "job_inference_security_review"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Independent Review Club architecture

![Independent Review Club dataflow and blind verification](../assets/independent-review-club-flow.svg)

`job_independent_review_club` (`cohort = "independent_review_club"`, guidance key
`independent-review-club`) is an autonomous, read-only, SAST-blind code-dissection producer in the
`wave1_review` graph upstream of `job_inference_security_review`. Teams claim first-party components
from a neutral board, record cryptographically sealed `outside_in` and `inside_out` readings before
any peer exchange, let the [issue gate](filtered-issue-stream.md#the-clubs-propositions) pick the candidate
propositions that are severe enough and reachable, challenge those with an embedded Blue reviewer that holds no
veto, resolve cross-scope deciding facts with at most one autonomous depth-1 bounded read (or emit
`producer-gap/1` records when evidence is absent), and hand neutral predicate propositions to the
existing blind `independent_verifier` and deterministic adjudicator in
`job_inference_security_review`.

The diagram ([`../assets/independent-review-club-flow.svg`](../assets/independent-review-club-flow.svg),
regenerated deterministically by
[`../../scripts/render-independent-review-club-flow.py`](../../scripts/render-independent-review-club-flow.py)
through `appsec_review.threat_model.layout.layout_dfd`) shows supported data and audit contracts,
not a live execution receipt or proof that every optional route ran in a given review. See
[operations, configuration, and telemetry](../operations/independent-review-club.md) and the
[implementation plan](../reviews/independent-review-club/implementation-plan.md).

## Architectural boundary: SAST-blind dissection vs fixed-question and SAST lanes

The review pipeline separates scanner/nomination evaluation from blind structural dissection so
neither contaminates the other's attribution or recall:

- **Fixed-question and SAST lanes (`job_inference_security_review`):** scanner alerts, CodeQL SARIF
  findings, Clang, CBMC and ESBMC static-analyzer alerts, derived cross-source nominations, and owner-approved
  fixed questions route to Lane A (`lead` review) and post-seal
  [Bounded Hunt Club](../reviews/bounded-hunt-club/operating-model.md) inside
  [`job_inference_security_review`](inference-security-review.md).
- **SAST-blind Independent Review Club (`job_independent_review_club`):** operates over a frozen
  target snapshot and finite component scope with `sast_blind = true` and **zero human-in-the-loop
  pauses**. It never receives SAST alerts, scanner-derived `lead_hints`, prior run verdicts, or
  benchmark answer keys.

### Dissection surface ("code dissecting jujitsu") and PII metadata boundary

`job_independent_review_club` builds an explicit, non-SAST `IndexSelection` (`read_view_sha256`) and
issues worker capabilities (`appsec-review/cell-capability/1`) with `scanner_blind = true`:

| Surface category | Producers and retrieval indexes | Boundary enforcement |
| --- | --- | --- |
| Admitted structural, compiler, and binary dissection | Source & Tree-sitter AST/CFG (`job_tree_sitter_ast`), Joern CPG (`job_cpg_analysis`), SVF alias/indirect-call slices (`job_svf_alias_analysis`), CodeQL structural graph facts (`job_code_graph_index`), clangd C/C++ symbols (`job_cpp_symbol_index`), build-bound PDB/DWARF symbols (`job_debug_symbol_indexing`), Clang AST & LLVM IR (`job_cpp_compiled_analysis`), build/link receipts & `peelf_viewer` `peelf_dissection/1` `BINARY_FUNCTION` entities (`job_project_build`, `job_language_build`, `job_build_iteration`, `job_post_build_security_assessment`), produced binary/archive catalogs (`job_artifact_indexing`), Ghidra pseudo-C (`job_binary_evidence_indexing`), DFD flows (`job_threat_model_generation`), ASVS -> `FM-*` -> MITRE crosswalk (`asvs-5.0.0-r2`), non-SAST behavior/PII metadata tags (`job_security_tagging`), coverage/profile/history (`job_test_coverage`, `job_profile_data`, `job_source_history_analysis`, `job_change_context_analysis`, `job_target_catalog`) | Bound to the run's accepted manifest and non-SAST `IndexSelection`; `cell_retrieval.filter_graph_rows` strips any `asr:tool_observation:` entity or reference from `graph` shards; `query_artifacts` queries only non-SAST `artifacts` catalog shards |
| Neutral component board (including untagged first-party) | `ComponentBoardItem` records (`appsec-review/independent-club-board/1`) with `SelectionProvenance` in `blind_inventory`, `behavior_tag`, `untagged_first_party`, `shared_boundary`, `sast_tainted_withheld`, `unknown_withheld`; `:m01..` slice coalescing, `128`-symbol callable-first area view (`MAX_AREA_SYMBOLS = 128`, `MAX_AREA_NON_CALLABLE_SYMBOLS = 16`, `_ClubAreaView.files` parity), `A1..Am` pinned selection labels, SAST-blind contract chunks, full config excerpts, `24KB`/`48KB` inline windows, and DFD `/api/...` route peer snippets | First-party components without security tags remain eligible (`untagged_first_party = true`), while zero-code scaffolding areas are deterministically excluded and SAST-tainted or unknown-provenance entries are withheld (`withheld_non_blind_components`) |
| Withheld SAST, scanner, and advisory inputs | `job_evidence_collection`, `job_codeql_analysis` SARIF alert shards, `job_clang_static_analysis`, `job_cbmc_analysis`, `job_artifact_security_analysis`, `job_dependency_intelligence` advisory leads, `lead_hints`, answer keys | Excluded from `IndexSelection`; `CellCapability` forbids `observations`, `query_observations`, `query_codeql`, and `asr:tool_observation:` parameters |
| Read by the issue gate only | Program stores of `job_program_reachability` (functions, calls and inputs of each C++ database, no alerts) and the severity ratings of the club's own propositions | The gate works in the coordinator. No worker prompt or lookup contains a rating, or what the gate decided about an issue |
| Routes of outside input | `job_input_route_index`: where outside input enters the C/C++ builds, and the known ways from there to a function. Facts about the code only, made before any issue is judged | Reviewers, challengers and reanalysis get them through `query_input_routes`, and each area carries a short hint (`outside_input`). They hold no alert, severity, issue or gate decision. A route that isn't known is always reported as unknown, never as "not reachable" |
| PII metadata-only anchor (`PiiMetadataRef`) | `job_security_tagging` privacy/data-classification metadata (`entity_id`, `classification_kind`, `category`, `resolving_source_id`) | Carries structural classification, read, and movement metadata only—never personal values, sample payloads, or value hashes; privacy-tag `read_excerpt` calls return metadata-only gaps |

### Order of the areas

`area_input.py` orders the board by what [the routes of outside input](reachability-core.md#routes-of-outside-input) say about each
area. There are five kinds of areas, and they take turns, so each kind has a share of the places wherever the list is cut:

| Kind | Turns | Areas |
| --- | --- | --- |
| Network | 6 of 10 | A known route starts at a network, at another process, or at a source that isn't known |
| Local | 2 of 10 | A known route starts at a file, the command line or the environment |
| Passed on | 1 of 10 | Outside data is known to get there, but not where it came in |
| No known route | 1 of 10 | Nothing is known, which doesn't mean that no input gets there |
| Not covered | Its part of all areas | No build of the index compiles it, for example another language, a file left out of the builds, or a build whose index failed. The others share the rest |

- An area with network and local routes waits in both kinds. When a kind has no area left, the others share its turns.
- Areas without a known route never have more places than a kind with evidence that still has areas waiting. That doesn't hold
  for areas that the index doesn't cover: nothing was measured there, so they keep the share that they have in the whole list.
- Within a kind, an area with a way that is established in every step comes before one that is only possibly reached. In a large
  C++ program many short ways are only possible, because a call through a pointer or a virtual function gets every target that
  fits. The fewest calls come next, so areas where the input comes in are first. A function with many callers is a helper, such as
  a container, and says little about the input: 10 callers count as one more call, 100 as two.
- Among ways that are equal in that, areas whose input comes from the same place wait for those of the other places, so one place
  that leads everywhere doesn't fill the list. Then the more exposed area comes first (direct graph facts such as sinks and entry
  points, behaviour tags, PII metadata, shared boundaries).
- Every second turn of the network kind goes to an area with a function that the program declares as the handler of a remote
  message, as long as there are any (`message_handlers.py`). The [message lists](owasp-control-workbench.md#handlers-of-remote-messages)
  and registrations in the source say so, also if no route leads to the function. The order takes nothing from the OWASP job.
- When several projects compile the same files, each has an area for them. Such an area comes after all areas with source of
  their own if **one** earlier area has all its source lines; a partial overlap doesn't count. The repeats take turns by kind too.
  Both areas say so in `same_source`, and whether the recorded compiler commands of their files have different defines. No
  recorded difference proves nothing, so a repeat stays an area of its own.

An area is the part of a file that its team reads, so a large function can be in several areas. All of them count as having
the route of the function. The entry place is in the hint of the area that has its line.

The hint names up to three places where input enters the area, or else the nearest known route, and also the best established
one if that is longer. It says so if nothing is known, or if no index covers the area. A file that isn't shown to reviewers is
not named. Without the index the areas are in the order of their exposure, no area has a hint, and the gap `board_order` says why.

With `max_areas_per_run`, the areas after the cut are **not checked**, except repeats of an area on the board. Those have a count
(`areas_repeated_over_limit`) and a gap of their own, and `same_source_as` names the area that has their lines. Whether that one
was finished is in its own state, and what other compiler settings change in the repeat was not looked at. The board document has their number before the cut
(`areas_before_limit`) and each one with its files (`omitted_areas`). The gap `club_areas_not_checked` points there, and the final
report has the number under [`packages_not_checked`](../operations/final-report.md).

With `quick_look_promoted_areas` a small model takes one short look at each of these areas, and the most promising ones go on the
board after the others. The rest stays in the same gap and list, as looked at quickly or as not checked. See
[Quick look at the areas over the limit](../operations/job_independent_review_club.md#quick-look-at-the-areas-over-the-limit).

To see the order before the paid part begins, run this on a run whose index and review data are finished. It asks no model and
writes nothing:

```bash
python -m appsec_review.jobs.job_independent_review_club.area_preview runs/<run-id> --first 40 100
```

It also prints how many of these places, and of all areas, don't repeat the source of an earlier area, and how many have an
established way, input in the area itself or a declared message handler. Each place names the function where its input came in. Run it where the target's source has the path that the run recorded, as in the application container. For a large program it takes
as long as the board of the job, about half an hour for 39 GB of code property graph.

### Files without a single owner

The folder of a first-party file can belong to several components alike, for example to two solutions in one folder. The
club reviews such a file once, in an area of its own. It is not withheld.

| Case | Component ID of the area |
| --- | --- |
| Exactly one readable project file lists the file | `partition:listed-by:<project component id>` |
| Several projects list it, or none does | `partition:ownership-unresolved:<closest shared folder>` |

- Large areas are split into `:m01`, `:m02` and so on, like all others. A file that is already part of another first-party
  area, such as a manifest, is not repeated.
- `shared_boundaries` of the area names the candidate owners as `ownership-unresolved:<id> (<name>)`, and the single
  listing project as `listed-by:<id> (<name>)`. It names up to 16 and counts the rest. These names do not affect the
  review order.
- The club reads the accepted project files as target source. It does not open the tagging documents, because they also
  hold classes derived from scanner results. A project file that cannot be read is an `input_unavailable` gap.
- The areas of all other files, with their IDs and evidence, are the same as without these files. The lead's selection
  prompt lists all open areas, so it does change.
- `max_areas_per_run` limits the whole board, these areas included ([Order of the areas](#order-of-the-areas)).

## Roles and information boundaries

Opaque runtime identifiers prevent role or model identity leakage across audit and verification
boundaries: `ptc_[0-9a-f]{24}` (participant), `tm_[0-9a-f]{16}` (team), `asg_[0-9a-f]{24}`
(assignment), `att_[0-9a-f]{24}` (attempt), `msg_[0-9a-f]{24}` (inbox message), and
`asr:[a-z][a-z0-9_]*:[0-9a-f]{64}` (logical evidence anchors).

| Actor / role | Execution kind | Admitted inputs | Excluded / withheld information | Validated output & authority |
| --- | --- | --- | --- | --- |
| `ClubManager` (`club_manager`, `managers_per_club = 1`) | Deterministic Python coordinator (zero LLM calls; split per-model inflight semaphores—e.g. `8` Neon / `6` Astra within `max_concurrent_inflight_calls = 14`—acquired before the global club semaphore) | Frozen `IndependentClubSettings`, accepted non-SAST `IndexSelection`, `club_board.sqlite3` state | Target filesystem writes, SAST shards, answer keys | Owns atomic area claims (`A1..Am` label validation with deterministic refusal fallback), monotonic deadline clipping, `CellCapability` grants (stripping dead ungranted tools), observation sealing, turn-boundary SAST-blind `team_inbox` / `cross_team_inbox` settlement, per-`(team_id, area_id)` depth-1 & truncated in-origin follow-up gating, `CooperatingStagePipeline` + `AtomicMaildirSpool` batched Blue streaming, and immutable dataset publication. Asks the issue gate about the propositions of each area; the ratings come from the review's scorer, not from a club role |
| Team Lead (`club_team_lead`, `leads_per_team = 1`) | Bounded model worker (`independent-club-workflow` runtime skill; Turn-0 `select_and_frame_area` routes to `models.astra` when configured; `reconcile_readings` runs tool-free single-turn over `24KB`/`48KB` windows with `gemini-4-hydrogen` / `astra` rescue fallback) | Neutral `ComponentBoardItem` board (selection); after sealing, both `SealedObservation` records, bounded inbox replies, Embedded Blue challenges, and depth-1 follow-up results | Unsealed peer drafts, SAST/scanner alerts, other teams' private scratch, verifier results | Selection: `appsec-review/club-lead-selection/1`. Reconciliation: `appsec-review/club-lead-reconciliation/1` (`propositions_emitted`, `no_claim`, `unresolved_missing_evidence`; `lead_position`: `agrees_narrowed`, `disagrees_proceed`, `unresolved_preserved`). `refine_club_proposition_cwe` narrows umbrella Pillar/Class and `other` CWEs to Base/Variant CWEs and `deduplicate_verifier_propositions` suppresses cross-team duplicates (`propositions_deduplicated`). Proposes predicates; never sets final `ClaimState` |
| Reviewer A (`club_outside_in_reviewer`) | Bounded model worker (`direction = "outside_in"`, `binary-evidence` skill auto-attached when binary artifacts/dissection exist) | Area slice, Turn-1 `module_dfd_threat_boundaries` + `asvs_mitre_crosswalk` + `module_binary_dissection` (`peelf_dissection/1`), Lead's `outside_in_question`, scoped SAST-blind `CellCapability`; post-seal `team_inbox` questions only after sealing | Reviewer B's prompt, lookups, and unsealed draft; SAST alerts; Embedded Blue output | `appsec-review/club-reviewer-observation/1` (`prediction`, `observation_summary`, `citations`, `strongest_counterevidence`, `counterevidence_citations`, `uncertainty_and_limits`, `missing_fact`, `missing_supplier`), sealed into `appsec-review/independent-club-observation/1` |
| Reviewer B (`club_inside_out_reviewer`) | Bounded model worker (`direction = "inside_out"`, specialist security persona + `binary-evidence` skill auto-attached when binary dissection exists) | Area slice, Turn-1 `module_dfd_threat_boundaries` + `asvs_mitre_crosswalk` + `module_binary_dissection` (`peelf_dissection/1`), Lead's `inside_out_question`, scoped SAST-blind `CellCapability`; post-seal `team_inbox` questions only after sealing | Reviewer A's prompt, lookups, and unsealed draft; SAST alerts; Embedded Blue output | `appsec-review/club-reviewer-observation/1`, cryptographically sealed into `appsec-review/independent-club-observation/1` before peer exchange |
| Embedded Blue Challenger (`club_blue_challenger`, `blue_per_team = 1`) | Parallel multi-proposition bounded model worker in the cooperating challenge pool (skipped when team emits `0` propositions or the issue gate lets none of them through) | Reconciled team propositions that the issue gate lets through, cited `asr:...` anchors, scoped SAST-blind `CellCapability` | Veto power over publication; SAST alerts; downstream verifier state | `appsec-review/club-blue-challenge/1` (`BlueChallengeDisposition`: `contradicts`, `narrows`, `unresolved` with `scope_critique`, `alternative_explanation`, `citations`). Advisory challenge only—**no veto**; Lead dissent (`disagrees_proceed`) is preserved |
| Downstream Blind Verifier & Adjudicator (`independent_verifier` + `review/adjudication.py` in `job_inference_security_review`) | Parallelized blind model verifier pool (`independent-club-verifier-bridge/1`, `verify_independence()`) + deterministic Python adjudicator | `NeutralVerifierProposition.verifier_view()` (`neutral_predicate`, `security_predicate`, `cwe_id`, `required_predicates`, `affected_entities`, `admitted_evidence_ids`, `graph_scopes`) | All club prose, votes, `disputed_by_embedded_blue`, `blue_disposition`, `lead_position`, and club `participant_id` / actor IDs (checked against `forbidden_markers` and `origin_actor_records`) | Independently retrieves predicate evidence in fresh parallel sessions; `adjudication.py` sets canonical `ClaimState`, and novel `confirmed`/`supported` Club findings synthesize `appsec-review/independent-club-promoted-downstream/1` + `appsec-review/independent-club-promoted-relations/1` packages for PoC, remediation, dossiers, and `job_final_publication_gate` |

## Sealing invariant and SQLite coordination vs immutable publications

### Pre-exchange sealing (`SealedObservation`)

For each claimed `ComponentBoardItem`, `ClubManager` dispatches `club_outside_in_reviewer` and
`club_inside_out_reviewer` in isolated sessions. Neither worker can read `club_board.sqlite3`,
`team_inbox`, or peer output during its initial pass. As each pass returns a schema-valid
`appsec-review/club-reviewer-observation/1`, `ClubManager` records `sealed_at_ns`, sets
`fact_origin = "independent"` (`FactOrigin.INDEPENDENT`), and computes `seal_sha256` over the
canonical JSON body (`appsec-review/independent-club-observation/1`).

Peer exchange (`max_peer_exchanges_per_area`) and Team Lead reconciliation unlock **only after**
both directional passes are sealed (or an assignment reaches a terminal failure/deadline state in
`AssignmentLifecycle`). Once reconciliation emits candidate propositions for an area, `ClubManager`
immediately hands them via `CooperatingStagePipeline` and lock-free `AtomicMaildirSpool` to the
cooperating Embedded Blue challenge & refinement pool so the discovery team immediately claims the
next available board area. That pool first asks the
[issue gate](filtered-issue-stream.md#the-clubs-propositions) about the whole area. A proposition that is below
`[vetting] severities`, held or not reachable gets no challenge and no reanalysis and is published with its reason. A claim that a
reanalysis changes is rated again. When `coordination.max_reanalysis_bounces > 0` (`2` in
`copilot-prod-hybrid`), actionable Embedded Blue challenges (`contradicts`, `narrows`, or
non-empty `unresolved` critiques) push priority-0 SAST-blind `ReanalysisTicket`s back for 1-hop
caller expansion and targeted Lead refinement, short-circuiting on unchanged proposition digests or
withdrawn claims while recording all bounce actors and critiques in `origin_actor_records` and
`forbidden_markers`. In the Lead's answer to a challenge, with or without bounces, Blue's record stays with the claim that it
is about: the same claim identity (entities, refined CWE and predicate) and the same statement, apart from spacing. The order
of the answer has no part in that or in a `proposition_id`.
Statements about one place that differ [stay apart](filtered-issue-stream.md#the-clubs-propositions). A record whose claim isn't in
the answer any more is dropped and counted in the gap `club_blue_challenge_without_claim`, except when the Lead withdrew every
claim, which the reconciliation says.

An answer has no field for a claim that the Lead gives up. It just doesn't have it any more, or has another one (other entities,
CWE or predicate, or another statement) in its place. The club keeps each such claim in `withdrawn_propositions` of the area's reconciliation, with
Blue's word and the summary of the answer as the reason, unless a later answer makes the same claim in the same words again. A claim
in other words is a new claim, published without a challenge unless Blue is asked again: that takes another bounce and an
answer that changes more than the words of the area's claims (entities, CWE, predicate or citations). The number is in the accounting and the claims are in the leads tracker.
A new claim that only says once more what a claim of the area says that the answer still has isn't taken. Both must be about
the same kind of fault and the same functions or sinks, and at least 40 % of their words must be the same
([the same claim in other words](filtered-issue-stream.md#the-same-claim-in-other-words)). It is kept in
`repeated_propositions` of the reconciliation, with the other one's id in `represented_by`. If Blue contradicted that other one,
the new one may be the Lead's correction, so both are published.
A withdrawal is a decision and not a gap, so it doesn't make the job incomplete. With `remaining_claim_rounds` the Lead can also
withdraw a claim with a reason of its own, and one that an answer drops without a word mostly stays
([claims that an answer leaves out](../operations/job_independent_review_club.md#claims-that-an-answer-leaves-out)).

A file that is too large for one turn is cut, between functions where possible, and each part is a
board item of its own ([`area_slices.py`](../../src/appsec_review/jobs/job_independent_review_club/area_slices.py)). Any evidence or clarification surfaced through post-seal `team_inbox` or
`cross_team_inbox` turns carries `fact_origin = "collaborative"` (`FactOrigin.COLLABORATIVE`) and
never overwrites a `SealedObservation`.

### Attempt-scoped `club_board.sqlite3` vs published datasets

`club_board.sqlite3` lives inside the attempt directory (`jobs/job_independent_review_club/<instance>/attempt_<NNNN>/`)
and coordinates concurrent teams within that single attempt:

- **Atomic area claims:** transitions `AreaState` (`available` -> `assigned` -> `closed`) in SQLite
  transactions so two teams never double-claim an area (`area_claim_collisions` counts contended
  attempts).
- **Repeatable requests:** a restarted attempt of the same run must ask the same questions, or its
  recorded answers can't be reused. Attempt, team, participant, assignment, observation and message
  ids stay in the database and the outputs; a request gets none of them (`_request_view`), and its
  own ids come from the run and the content. The board is cut into fixed selection blocks
  (`_selection_blocks`, up to 8 areas). A lead chooses among the open areas of one block, which no
  other team can claim from until the choice is made, so what is offered doesn't depend on the
  number of teams. Questions from other teams always get their own answer turn.
- **Turn-boundary mailboxes (`InboxKind`):** `team_inbox` (bounded intra-team clarification after
  sealing) and `cross_team_inbox` (bounded `cross_team_questions` targeting another `area_id` at a
  shared boundary, capped by `max_cross_team_questions_per_team`). `ClubManager` validates recipient
  scope and `CellCapability` before injecting queued messages at the **next turn boundary**
  (`InboxDeliveryState`: `queued`, `included_in_dispatched_turn`, `answered`,
  `unanswered_at_cutoff`, `denied_access`), counting rejected cross-scope deliveries in
  `recipient_access_denials`.
- **Assignment and failure tracking:** records `AssignmentLifecycle` (`unstarted`,
  `dispatched_no_result`, `returned_not_included`, `included_in_dispatched_turn`,
  `signed_off_final`, `no_claim`, `wrapper_failed`, `cli_failed`, `model_failed`, `schema_failed`,
  `expired_no_dispatch`) and `FailureLayer` (`none`, `wrapper`, `cli`, `model`, `schema`,
  `deadline`).

`club_board.sqlite3` is attempt-local operational state (`OPERATIONAL`, `protected`), never an
accepted cross-job artifact and never salvaged across retries. Cross-job consumers read only the
immutable datasets published under `jobs/job_independent_review_club/<instance>/current/out/`
(`appsec-review/independent-review-club-handoff/1`) through `JobContext` `Artifact` helpers.

## Autonomous depth-1 cross-scope follow-up and `producer-gap/1`

When reconciliation identifies a deciding fact outside the area's initial slice (`followup_requests`
in `appsec-review/club-lead-reconciliation/1`), `ClubManager` resolves it autonomously with
`strict_gaps=True`, **zero human pause**, and **zero recursive follow-up loop**
(`max_followup_depth = 1`):

1. **Admitted anchor available (`dispatched_depth1` -> `settled`):** if `depth == 0`, per-`(team_id, area_id)`
   quota (`max_autonomous_followups_per_team`, preventing early areas from starving later areas
   claimed by the same team) and the club's time remain (`stage_stall_seconds`), and
   `subject_anchor` resolves in the run's non-SAST `IndexSelection`, `ClubManager` issues one
   narrowly scoped depth-1 read and delivers the bounded rows to final Lead reconciliation,
   recording `resolved_citations` on `AutonomousFollowupRecord`. Any depth-2 request is
   deterministically refused (`denied_depth_limit`).
2. **Missing artifact or producer (`unresolved_missing_evidence` + `producer-gap/1`):** if the
   deciding artifact or build/symbol binding is absent from the non-SAST `IndexSelection`,
   `ClubManager` records `FollowupResolution.UNRESOLVED_MISSING_EVIDENCE` in
   `autonomous_followup_ledger` (`appsec-review/independent-club-followup-ledger/1`) and emits a
   `producer-gap/1` record (gap code `producer_reported_gap` or `input_unavailable`, linked via
   `gap_id`) naming `missing_evidence_description` and `appropriate_supplier`.
3. **Policy or deadline cutoff (`denied_depth_limit`, `denied_expired`, `denied_out_of_scope`):**
   recorded deterministically in `autonomous_followup_ledger` and `autonomous_followups_by_resolution`
   without blocking publication or fabricating a clean result.

### Synthetic worked example: UTC receipt-timestamp promise vs build-selected formatter

Consider a synthetic `receipt_writer` component whose public contract and generated DFD boundary
state that persisted audit receipts always normalize timestamps to UTC:

1. **Sealed orthogonal readings:** Reviewer A (`outside_in`) traces the public RPC handler into
   `write_receipt(raw_ts)` -> `FormatReceiptTimestamp(raw_ts)`, noting that `FormatReceiptTimestamp`
   is bound at compile/link time across platform targets. Reviewer B (`inside_out`) inspects
   `time_format.cpp`, finding both `format_iso8601_utc()` and a local-offset `format_local_tz()`
   helper. Both observations are sealed (`seal_sha256`) before exchange.
2. **Why a nearby formatter is not proof:** seeing `format_local_tz()` or `format_iso8601_utc()` in
   adjacent source files proves neither a defect nor compliance. Which formatter executes in the
   reviewed target depends on the **build-selected compilation unit, preprocessor flags, and link
   binding**, not file proximity.
3. **Autonomous depth-1 resolution:** Team Lead reconciliation submits one `followup_requests` entry
   naming `FormatReceiptTimestamp`'s build/symbol anchor and `job_cpp_compiled_analysis` /
   `job_debug_symbol_indexing` as the supplier:
   - **Admitted build binding present:** the depth-1 read resolves `FormatReceiptTimestamp` in the
     accepted compiled/debug-symbol shard to `format_local_tz()`. Lead records `settled` with those
     resolving `asr:...` citations and emits a `NeutralVerifierProposition`; Embedded Blue
     challenges scope/preconditions without veto, and `job_inference_security_review` verifies the
     neutral predicate blind via `independent_verifier`. (If the binding instead resolves to
     `format_iso8601_utc()`, Lead closes the area with `outcome = "no_claim"`.)
   - **Build binding absent:** only uncompiled source was indexed. `ClubManager` refuses to infer
     behavior from the nearby formatter, records `unresolved_missing_evidence` naming the compiled
     build producer as `appropriate_supplier`, and publishes a `producer-gap/1` record.

## Published datasets and schema contracts

| Output / artifact | Schema | Producer step | Consumers | Authority & disposition |
| --- | --- | --- | --- | --- |
| Job summary (`independent-review-club-handoff.json` in the `club_accounting_and_metrics` output) | `appsec-review/independent-review-club-handoff/1` | `publication` | `job_inference_security_review`, `job_final_publication_gate`, `smoke_score`, `observability.findings` | Control summary binding all artifact `{path, sha256, size_bytes}` refs and `semantic_settings_sha256` |
| `club_board_and_coverage` | `appsec-review/independent-club-board/1` | `publication` | `job_inference_security_review`, `smoke_score`, `observability.findings` | `PRODUCER_EVIDENCE`, `artifact_only` |
| `sealed_observations` | `appsec-review/independent-club-observation/1` | `publication` | `observability.findings` operator audit | `PROVISIONAL`, `protected` (`seal_sha256` verified) |
| Reconciliation records | `appsec-review/independent-club-reconciliation/1` | `publication` | `observability.findings` operator audit | `PROVISIONAL`, `protected` |
| `embedded_blue_challenges` | `appsec-review/independent-club-challenge/1` | `publication` | `observability.findings`, `smoke_score` | `PROVISIONAL`, `protected` |
| `autonomous_followup_ledger` | `appsec-review/independent-club-followup-ledger/1` | `publication` | `job_final_publication_gate`, `observability.findings` | `PRODUCER_EVIDENCE`, `artifact_only` (links `producer-gap/1` `gap_id`s) |
| `verifier_handoffs` | `appsec-review/independent-club-verifier-handoff/1` | `publication` | `job_inference_security_review` (`independent_verifier` + `adjudication.py`) | `PROVISIONAL`, `protected` (`verifier_view()` strips prose, votes, and Blue metadata) |
| `club_accounting_and_metrics` | `appsec-review/independent-club-accounting/1`, `appsec-review/independent-club-metrics/1` | `publication` | `smoke_score`, `smoke_scorecard`, `telemetry.overview`, `model_comparison_report` | `OPERATIONAL`, `artifact_only` |
| `club_operator_timeline` | `appsec-review/independent-club-timeline/1` | `publication` | `observability.findings independent-club` CLI | `OPERATIONAL`, `protected` (sanitized IDs/phases only) |
| `club_coordination_store` (`club_board.sqlite3`) | Attempt-local SQLite | `board`, `club` | Attempt-local deterministic `ClubManager` only | `OPERATIONAL`, `protected` (never an accepted cross-job handoff) |
| Worker turn outputs | `appsec-review/club-lead-selection/1`, `appsec-review/club-reviewer-observation/1`, `appsec-review/club-lead-reconciliation/1`, `appsec-review/club-blue-challenge/1` | `club` | Validated in-process by `ClubManager` (`docs/schemas/independent-review-club/*.schema.json`) | Untrusted model judgment until citation- and schema-validated |
