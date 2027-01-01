---
title: "Independent Review Club operations"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_independent_review_club"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Independent Review Club operations

Architecture, sealing invariants, SAST-blind dissection boundaries, and downstream blind
verification contracts live in
[`../architecture/independent-review-club.md`](../architecture/independent-review-club.md). The
generated job declaration page (`docs/operations/job_independent_review_club.md`) is projected from
central configuration and registry metadata by `scripts/generate-docs.py`. This guide covers exact
typed TOML configuration, profile overrides, benchmark parity rules, operator commands, and the
complete telemetry and metrics catalog.

## Typed TOML configuration (`[jobs.job_independent_review_club.settings]`)

`src/appsec_review/config/independent_club.py` (`parse_independent_club_settings`) validates every
setting with closed table schemas and explicit integer/enum bounds. Team counts and budgets are
explicit configuration fields, never inferred from model names.

| Setting path under `[jobs.job_independent_review_club.settings]` | Type / units | Parser bounds | Base / `prod` / `wsollers1-dev` | `copilot-*` profiles | Notes |
| --- | --- | --- | --- | --- | --- |
| `enabled` | `bool` | `true` / `false` | `true` (`false` in `fast-triage`) | `true` (`false` in `copilot-fast-triage`) | Controls scheduling in `wave1_review` and direct `start` / `resume` |
| `sast_blind` | `bool` | must be `true` | `true` | `true` | Fails closed (`ValueError`) if set to `false` |
| `teams` | `"auto"` or `int` (teams) | `"auto"`, `1..16` | `2` (`9` logical participants) | `6` (`25` participants) in `copilot-prod-neon`, `copilot-prod-neon-hydrogen`, `copilot-prod-neon-no-build`, `copilot-prod-hybrid` and `copilot-prod-opus-5.6`; `"auto"` in `copilot-dev`; `4` (`17` participants) in the others | `logical_participants = managers_per_club + teams * (leads_per_team + reviewers_per_team + blue_per_team)` |
| `team_composition.leads_per_team` | `int` | `1..1` | `1` | `1` | Fixed 1 `club_team_lead` per team (Turn-0 `select_and_frame_area` routes to `models.astra` when configured) |
| `team_composition.reviewers_per_team` | `int` | `2..2` | `2` | `2` | Fixed 1 `club_outside_in_reviewer` + 1 `club_inside_out_reviewer` |
| `team_composition.blue_per_team` | `int` | `1..1` | `1` | `1` | Fixed 1 `club_blue_challenger` per team (no veto) |
| `team_composition.managers_per_club` | `int` | `1..1` | `1` | `1` | Deterministic Python `ClubManager` (zero LLM calls) |
| `deadlines.stage_stall_seconds` | [shared timeout](job-tuning.md#shared-timeouts) or `int` (seconds) | `60..604800`, or `0` = off | `"stage_stall"` (`7200`) | same | The club ends when no model call has been answered for this long. Every answer starts the time again, so a club that keeps working is never stopped |
| `deadlines.club_deadline_seconds` | `int` (seconds) | `60..86400`, or `0` = off | `0` | `0` | An optional cap on the total time of the attempt. One of the two must be above 0 |
| `deadlines.worker_assignment_timeout_seconds` | `int` (seconds) | `10..3600`, below `stage_stall_seconds` | `1200` | `1200` | Limit of one assignment, which is several model calls. Shortened to the time the club has left |
| `concurrency.max_concurrent_inflight_calls` | `"auto"` or `int` (calls) | `"auto"`, `1..32` | `4` | `4` (`"auto"` in `copilot-dev`; `14` in `copilot-prod-neon` / `copilot-prod-hybrid`, split across per-model Neon `8` / Astra `6` semaphores acquired before the global semaphore) | Capacity-only bound; stripped from `semantic_club_settings_sha256` |
| `coordination.max_areas_per_run` | `"all"` or `int` (areas) | `"all"`, `>= 1` | `"all"` | `"all"` | `"all"` puts every eligible area on the board and teams claim areas until none is left; a number caps the board, and the areas left out are listed as [not checked](../architecture/independent-review-club.md#order-of-the-areas). A coverage setting: it can be changed on a continued run as long as the club has no accepted result |
| `coordination.quick_look_promoted_areas` | `int` (areas) | `0..100000`, `0` = off | `0` | `0` | Areas over `max_areas_per_run` that the club reads as well, chosen by a [quick look](job_independent_review_club.md#quick-look-at-the-areas-over-the-limit) of a small model. Needs the `models.quick_look` profile. A coverage setting: [it can be turned on for a stopped run](job_independent_review_club.md#quick-look-at-the-areas-over-the-limit) |
| `coordination.remaining_claim_rounds` | `int` (calls) | `0..20`, `0` = off | `0` | `0` | How often a Lead is asked per area for the [claims that its answers had no room for or left out](job_independent_review_club.md#claims-that-an-answer-leaves-out). Can be turned on for a stopped run |
| `coordination.max_peer_exchanges_per_area` | `int` (rounds) | `0..4` | post-seal peer cap | post-seal peer cap | Bounded `team_inbox` exchanges per area after both readings seal |
| `coordination.max_cross_team_questions_per_team` | `int` (questions) | `0..8` | cross-team cap | cross-team cap | Bounded SAST-blind `cross_team_inbox` boundary questions and settled replies per team and area |
| `coordination.max_autonomous_followups_per_team` | `int` (follow-ups) | `0..4` | depth-1 quota | depth-1 quota | Per-`(team_id, area_id)` autonomous cross-scope follow-up quota so early areas cannot starve later areas |
| `coordination.max_followup_depth` | `int` (hops) | `0..1` | `1` | `1` | Hard depth-1 ceiling; parser rejects values `> 1` |
| `coordination.max_reanalysis_bounces` | `int` (bounces) | `0..4` | `0` | `0` (`2` in `copilot-prod-neon` / `copilot-prod-hybrid`) | Bounded `CooperatingStagePipeline` / `AtomicMaildirSpool` SAST-blind re-analysis bounces after Embedded Blue challenge |
| `models.default` and `models.<profile>` (`[a-z][a-z0-9_]{0,63}`) | table | `provider`, `model`, `reasoning` (`low`..`max`), `max_input_tokens` (`1024..10000000`), `max_output_tokens` (`256..2000000`), `max_queries` (`0..500`), `max_turns` (`1..64`), `timeout_seconds` (a [shared timeout](job-tuning.md#shared-timeouts) or `1..3600`), `thinking_min_output_tokens` (`0..262144`, default `4096`) | Base Claude CLI or `prod` `claude-fable-5-2` | Profile-bound `copilot-sdk` model (`800000` input / `256000` output on single-family prod; `200000`/`32768` `360s` `gemini-4-neon` `default` + `256000`/`128000` `360s` `gpt-6.3-astra` `astra` in `copilot-prod-neon` and `copilot-prod-hybrid`) | Named profiles inherit omitted fields from `models.default` |
| `roles.<role>.model_profile` | `str` | `<role>` in `club_team_lead`, `club_outside_in_reviewer`, `club_inside_out_reviewer`, `club_blue_challenger` | `"default"` | `"default"` (or named profile) | Must reference a defined entry in `models` |
| `budgets.max_model_turns` | `int` (turns) | `1..1000000` | job turn ceiling | Copilot high ceiling | Model turn cap across all teams for up to 64 areas. This and the next three budgets grow in proportion above 64 areas and never shrink; the amounts in force are in `budgets_for_board` of the metrics document |
| `budgets.max_input_tokens` | `int` (tokens) | `1024..1000000000000` | job input ceiling | Copilot high ceiling | Whole-job input token ceiling |
| `budgets.max_output_tokens` | `int` (tokens) | `256..100000000000` | job output ceiling | Copilot high ceiling | Whole-job output token ceiling |
| `budgets.max_retrieval_queries` | `int` (queries) | `0..1000000` | job query ceiling | Copilot high ceiling | Whole-job in-process retrieval query ceiling |
| `budgets.page_size` | `int` (rows) | `1..100` | per-query page cap | per-query page cap | Passed into each `CellCapability` |
| `budgets.max_depth` | `int` (hops) | `1..8` | retrieval call/slice depth | retrieval call/slice depth | Traversal depth inside granted retrieval tools (distinct from `max_followup_depth`) |
| `budgets.max_result_bytes` | `int` (bytes) | `1024..1048576` | per-call result cap | per-call result cap | Maximum serialized retrieval payload bytes per request |

### Frozen run configuration and semantic digest

When a run starts, the merged base TOML, selected [`profiles/<name>.toml`](model-profiles.md), and
capacity overlay freeze into `runs/<run-id>/data/configuration/resolved.json` (parsed on reload via
`parse_frozen_independent_club_settings`). `semantic_club_settings_view` emits
`appsec-review/independent-club-semantic-settings/1`, removing only
`concurrency.max_concurrent_inflight_calls` before computing `semantic_club_settings_sha256`
(recorded in `appsec-review/independent-review-club-handoff/1`). Changing `teams`, `team_composition`,
`deadlines`, `coordination`, `models`, `roles`, or `budgets` alters `semantic_club_settings_sha256`
and invalidates whole-job reuse on fresh runs; changing `max_concurrent_inflight_calls` adjusts
in-flight execution concurrency without changing the semantic contract.

With `"auto"` the [shared dispatcher](job-tuning.md#how-many-calls-and-workers-run-at-once) decides both.
The club then has no call semaphore of its own, and adds a team whenever capacity is free and an area is
waiting. The number of teams that really worked is in `teams_configured` of the metrics document.

## Profile overrides and benchmark parity guidance

`copilot-prod-hybrid` sets `teams = 6` (`25` logical participants), the other eight Copilot
profiles (`copilot-dev`, `copilot-dev-astra-6.2`, `copilot-dev-gemini`, `copilot-dev-opus-5.5`,
`copilot-prod`, `copilot-carbon-prod`, `copilot-prod-astra-6.2`, and `copilot-prod-opus-5.5`) set
`teams = 4` (`17` logical participants), and `dev` (`appsec-review.toml`), `prod`
(`profiles/prod.toml`), and `wsollers1-dev` (`profiles/wsollers1-dev.toml`) set `teams = 2` (`9`
logical participants).

- **Freeze initial benchmark configuration:** pin the target commit, configuration profile,
  `teams`, `deadlines`, `coordination`, and `budgets` before starting a benchmark series.
- **Equal-team and equal-budget rule for model quality:** the three uniform Copilot comparison
  profiles (`copilot-dev-astra-6.2`, `copilot-dev-gemini`, `copilot-dev-opus-5.5`) share `teams = 4`
  and matching club budgets, supporting controlled model-family comparisons among those profiles.
  Comparing a 4-team `copilot-*` run directly against a 2-team `dev` or `prod` run compares
  **deployment profiles** (team throughput and model limits), not
  intrinsic model quality. Align `teams` and budgets explicitly before attributing recall or
  wall-time differences to a model family.

## Operator entry points

Configuring a profile, registering a CLI command, or enabling `job_independent_review_club` in
`wave1_review` defines a **supported route**, never proof that the job ran, claimed an area, or
delivered evidence to a worker. Always verify
`runs/<run-id>/jobs/job_independent_review_club/default/current/status.json`
(`appsec-review/instance-status/1`), `current/gaps.jsonl`, and `current/out/` artifacts
(`club_accounting_and_metrics/` with `independent-review-club-handoff.json`, `accounting.json` and
`metrics.json`, and `club_operator_timeline/timeline.json`).

### 1. Full-graph execution (Dagster `wave1_review` and direct CLI)

In both Dagster's `wave1_review` job (`scripts/review-start.sh --profile <profile> --target <name>`)
and direct `appsec-review start --target <path>`, `job_independent_review_club` runs after
`job_review_data_indexing`, `job_document_issue_analysis`, `job_program_reachability`, and non-SAST producers and before
`job_inference_security_review` (see [`wave1-review.md`](wave1-review.md)). Board assembly packs the
files of a component into `:m01..` areas and divides large files at function boundaries, so that the
turns show every line of an area (`area_slices.py`), names every function, direct graph fact and guard
of those lines, excludes zero-code scaffolding areas with a record, and attaches DFD `/api/...` route
peer summaries. The number of areas therefore grows with the size of the target. Turn-0
`select_and_frame_area` routes to `models.astra` when configured, Turn-1 area packages inject
SAST-blind `module_dfd_threat_boundaries`, the pinned `asvs-5.0.0-r2` ASVS -> `FM-*` -> MITRE
CWE/CAPEC/ATT&CK `asvs_mitre_crosswalk`, and first-party `module_binary_dissection`
(`peelf_dissection/1`), auto-attach `binary-evidence` when binary artifacts/dissection exist, and
deterministically route `club_inside_out_reviewer` to the module's specialist security persona from
source paths and non-SAST behavior tags. Post-seal `reconcile_readings` runs tool-free at `medium`
reasoning with `astra` rescue fallback, streaming propositions via `AtomicMaildirSpool` into
parallel multi-proposition `club_blue_challenger` workers (`max_reanalysis_bounces = 2` in
`copilot-prod-hybrid`). Before that, the
[issue gate](../architecture/filtered-issue-stream.md#the-clubs-propositions) decides which of them are challenged.

### 2. Direct single-job dispatch against completed upstream `current` outputs

To run `job_independent_review_club` standalone on a run whose non-SAST upstream jobs already have
completed `jobs/<upstream>/<instance>/current/` outputs:

```sh
.venv/bin/appsec-review --config appsec-review.toml run job_independent_review_club \
  --run-id "$RUN_ID" --target "$TARGET_PATH" --upstream-from-run
```

`--upstream-from-run` resolves only the job's declared `Job.consumes` `Artifact` contracts
(`src/appsec_review/jobs/artifacts.py`) through `runtime.artifacts.resolve_artifact_inputs` over
completed upstream `current/out/<artifact_name>/` directories; it never reads unlinked `attempt_*`
directories, never consumes SAST alert artifacts, and never bypasses `sast_blind`.

While `[vetting] reachable_only` is on, the run also needs a program store for every C++ database. Without one the club stops
before its first model call and [names what is missing](../architecture/filtered-issue-stream.md#when-reachability-cant-be-decided).

### 3. Read-only operator inspection (`observability.findings independent-club`)

Inspect the accepted club board, propositions, Embedded Blue challenges, autonomous follow-ups,
accounting, and sanitized timeline offline without invoking models, opening `club_board.sqlite3`,
or touching the target checkout:

```sh
RUN="runs/$RUN_ID"
.venv/bin/python -m appsec_review.observability.findings independent-club --run "$RUN"
.venv/bin/python -m appsec_review.observability.findings independent-club --run "$RUN" --team "$TEAM_ID"
.venv/bin/python -m appsec_review.observability.findings independent-club --run "$RUN" --area "$AREA_ID"
.venv/bin/python -m appsec_review.observability.findings independent-club --run "$RUN" --proposition "$PROPOSITION_ID"
.venv/bin/python -m appsec_review.observability.findings independent-club --run "$RUN" --timeline
```

Exit status is `0` on verified read (including `{"available": false, "reason": "not_published"}`
when the run predates or disabled the club) and `2` on integrity mismatch, missing bound artifact,
or unusable input (see [`finding-metrics.md`](finding-metrics.md)).

`downstream_verification.status` is `not_vetted` for a proposition that
[the filter before verification](../architecture/filtered-issue-stream.md#the-clubs-propositions) set aside, and `reason` says
why. It is the same for one that [says the same as another](../architecture/filtered-issue-stream.md#the-same-claim-in-other-words)
and wasn't verified by itself, or that [the settings left out](../architecture/filtered-issue-stream.md#a-limit-on-what-is-verified).
That says nothing about whether it is real. The summary counts these as `propositions_not_vetted`, not as
`propositions_verifier_not_run`.

## Telemetry and metrics catalog

### 1. Cohort accounting (`appsec-review/independent-club-accounting/1`)

Serialized by `ClubCohortAccounting` (`src/appsec_review/review/independent_club.py`) and verified by
`smoke_score`, `smoke_scorecard`, `telemetry.overview`, and `observability.findings`:

| Field | Type / domain | Denominator & interpretation rule |
| --- | --- | --- |
| `schema` | `"appsec-review/independent-club-accounting/1"` | Closed accounting contract version |
| `run_id`, `attempt_id`, `target_snapshot`, `manifest_sha256`, `read_view_sha256` | strings / 64-hex digests | Must match `current/status.json` (`appsec-review/instance-status/1`), `INDEX_MANIFEST` (`appsec-review/retrieval-manifest/2`), and the non-SAST `IndexSelection` view identity |
| `cohort` | `"independent_review_club"` | Attribution cohort key across downstream verification and scorecards |
| `sast_blind`, `leaked_sast_fields` | `bool`, `list[str]` | Must be `true` and `[]`; any non-empty `leaked_sast_fields` invalidates blind-discovery credit |
| `teams_configured`, `logical_participants_total` | `int`, `int` | Configured `teams`, or with `"auto"` the number of teams that were started, and `1 + 4 * teams` logical actors |
| `max_concurrent_inflight_observed` | `int` | Peak simultaneous in-flight model calls observed (`<= max_concurrent_inflight_calls` when that is a number) |
| `club_deadline_seconds`, `stage_stall_seconds`, `club_elapsed_ms`, `deadline_expired` | `int`, `int`, `int`, `bool` | `deadline_expired = true` means that nothing finished for `stage_stall_seconds`, or that a total cap above 0 was reached. It explains `expired_post_deadline_skips` and `areas_uncovered` |
| `eligible_components_total`, `untagged_first_party_components_total`, `withheld_non_blind_components` | `int`, `int`, `int` | Board intake partition: `untagged_first_party_components_total <= eligible_components_total`; withheld components never enter `areas_available`. A first-party file without a single owner is not withheld: it has an area of its own |
| `areas_available`, `areas_claimed`, `areas_closed`, `areas_uncovered`, `area_claim_collisions` | `int` | `areas_claimed + areas_uncovered == areas_available`; `areas_closed / areas_claimed` is completion of claimed work, whereas `areas_uncovered` is unreviewed coverage debt, never clean code |
| `areas_over_limit` | `int` | Areas that `max_areas_per_run` left out. They aren't in `areas_available`. `omitted_areas` of the board document names them. Areas promoted by a quick look are not in it, those that got only a quick look are. Not checked, never clean code |
| `areas_repeated_over_limit` | `int` | Areas that `max_areas_per_run` left out as well, but whose source lines are all in an area on the board (`same_source_as` in `omitted_areas`). Not in `areas_over_limit`. What another project's compiler settings change in them was not looked at |
| `areas_unfinished`, `work_complete` | `int`, `bool` | Areas that failed or were still waiting when the club ended. `work_complete` is `true` only when every board area is done; the reasons are in `work_accounting` of the board document and in `gaps.jsonl` |
| `assignments_by_lifecycle` | `map[AssignmentLifecycle, int]` | Partition of all worker assignments across `unstarted`, `dispatched_no_result`, `returned_not_included`, `included_in_dispatched_turn`, `signed_off_final`, `no_claim`, `wrapper_failed`, `cli_failed`, `model_failed`, `schema_failed`, `expired_no_dispatch` |
| `failures_by_layer` | `map[FailureLayer, int]` | Counts across `none`, `wrapper`, `cli`, `model`, `schema`, `deadline`; separates transport/CLI breakage from model schema errors |
| `deduplicated_resubmissions`, `expired_post_deadline_skips`, `no_claim_teams` | `int`, `int`, `int` | Duplicate worker submissions suppressed, dispatches skipped at deadline cutoff, and teams finishing all claimed areas with `no_claim` |
| `sealed_outside_in_count`, `sealed_inside_out_count` | `int`, `int` | Cryptographically sealed directional observations; compare each against `areas_claimed` |
| `independent_facts_count`, `collaborative_facts_count` | `int`, `int` | Pre-seal (`independent`) vs post-seal inbox/reconciliation (`collaborative`) cited facts; independent share uses `independent_facts_count + collaborative_facts_count` (`null` when `0`) |
| `team_inbox_counts`, `cross_team_inbox_counts` | `map[InboxDeliveryState, int]` | Counts by `queued`, `included_in_dispatched_turn`, `answered`, `unanswered_at_cutoff`, `denied_access`; only `included_in_dispatched_turn` / `answered` reached a worker prompt |
| `recipient_access_denials` | `int` | Inbox messages blocked by `ClubManager` recipient `CellCapability` checks |
| `propositions_emitted`, `propositions_deduplicated`, `propositions_disputed_by_blue` | `int`, `int`, `int` | Dispute rate = `propositions_disputed_by_blue / propositions_emitted` (`null` when `propositions_emitted == 0`); `propositions_deduplicated` counts the propositions that say the same about the same place, in the same words, as another one after Base/Variant CWE refinement. Another statement about the place is no duplicate |
| `propositions_set_aside` | `map[outcome, int]` | Propositions that the issue gate didn't let through, by [outcome](../architecture/filtered-issue-stream.md). Counted before deduplication, so a duplicate counts too and the sum can be higher than what `verifier_handoffs_emitted` has of them. They were never challenged. Empty when `[vetting]` filters nothing |
| `propositions_withdrawn` | `int` | Claims that a Lead made and that its answer to Embedded Blue's challenge doesn't have any more, or that it withdrew with a reason when it was asked for [claims left out](job_independent_review_club.md#claims-that-an-answer-leaves-out). They aren't in `propositions_emitted`, and nobody else checks them. `withdrawn_propositions` in the area's record in `reconciliations.json` has each of them with Blue's word and the Lead's reason, so the number per area is the length of that list. An area with `outcome = "no_claim"` and such a list isn't one where nothing was found |
| `blue_dispositions` | `map[BlueChallengeDisposition, int]` | Counts for `contradicts`, `narrows`, `unresolved` |
| `zero_proposition_blue_skips`, `lead_blue_disagreements_preserved` | `int`, `int` | Areas skipping Embedded Blue because Lead emitted `0` propositions (not those where the issue gate set all of them aside), and propositions forwarded to `verifier_handoffs` despite Blue challenge (`disagrees_proceed`) |
| `autonomous_followups_by_resolution` | `map[FollowupResolution, int]` | Counts across `dispatched_depth1`, `settled`, `unresolved_missing_evidence`, `denied_depth_limit`, `denied_expired`, `denied_out_of_scope` |
| `verifier_handoffs_emitted` | `int` | Blinded `NeutralVerifierProposition` records published to `job_inference_security_review` (proposals, not confirmed findings), including those that the issue gate set aside. Each is one statement |
| `verifier_handoff_places` | `int` | How many places those statements are about. A place is a function with one weakness type and predicate, and it can have [several statements](../architecture/filtered-issue-stream.md#the-clubs-propositions). Compare numbers of faults by this one, not by the number of statements |
| `missing_sources_by_kind` | `map[str, int]` | Count of absent non-SAST dissection inputs by source kind across board items |

### Refused challenges

A model can decline a challenge and still send a valid answer: `unresolved`, with citations, but no word about the code.
That isn't a challenge.

- If it declined all claims of a call, the call counts as refused. The
  [next model](model-profiles.md#when-a-copilot-model-refuses) answers, and a model that wrote the claims comes last.
- If it declined only some, the others are kept. Those it declined are asked about once more, in a call of their own.
- `club_claims_not_challenged` in `gaps.jsonl` lists, for each area, the published claims without a real challenge in any
  round. They still go to the verifier. Their record says `unresolved` and that the batch failed or left the claim out, and
  `blue_dispositions` counts it. Don't read it as Blue's opinion.
- `club_challenge_not_independent` lists the claims that, after a refusal, only the model that wrote them has challenged.

Either gap makes the job end as `completed_with_gaps`. When the job is restarted in the same run, a stored answer that only
declines is [asked again](recovery-repair.md#reusing-paid-answers-after-a-restart), and so is what the Lead said after it.

### 2. Execution metrics (`appsec-review/independent-club-metrics/1`) and sanitized timeline (`appsec-review/independent-club-timeline/1`)

| Record / surface | Key fields | Interpretation rule |
| --- | --- | --- |
| `appsec-review/independent-club-metrics/1` | Per-role (`club_team_lead`, `club_outside_in_reviewer`, `club_inside_out_reviewer`, `club_blue_challenger`) and per-team call counts, succeeded/failed/timed-out counts, `input_tokens`, `output_tokens`, latency quantiles (`p50_ms`, `p95_ms`, `max_ms`), retrieval queries allowed/denied, area turnaround `ms` | `ClubManager` (`club_manager`) is deterministic Python and emits zero model-call rows; zero succeeded calls yields `null` quantiles rather than `0`. The calls that rate propositions aren't in here. They are in the run log (`PRE_VETTING_ESTIMATED`) and in the usage figures of the run. `first_check.max_questions` of the review job [limits them](lead-severity-triage.md#a-limit-on-the-questions-of-a-run) together with the other scoring questions of the run |
| `appsec-review/independent-club-timeline/1` (`TimelineEvent`) | `sequence`, `phase` (`assigned`, `evidence_shown`, `request_allowed`, `request_denied`, `results_returned`, `included_in_next_dispatch`, `cited_or_finished`), `timestamp_ns`, `team_id`, `participant_id`, `role`, `assignment_id`, `attempt_id`, `area_id`, `detail_code`, `evidence_refs` (capped at `128` + `evidence_refs_omitted`), `limits`, `receipt_sha256`, `historical_available` | Sanitized read-only audit: never contains source excerpts, secrets, or raw query strings. `results_returned` without a subsequent `included_in_next_dispatch` means the lookup completed before cutoff/termination and was **never** shown to the model |

### 3. Downstream reporting and benchmark surfaces

| Consumer module | Surface / section | Metrics & denominator rules |
| --- | --- | --- |
| `reporting/smoke_score.py` & `reporting/smoke_scorecard.py` | `keyed.team_grades.independent_review_club` ([`smoke-scorecard.md`](smoke-scorecard.md)) | Verifies `sast_blind == true` and empty `leaked_sast_fields`; reports `scoped_recall` (confirmed or proposed positive code items inside `areas_claimed` / planted code positives in `areas_claimed`), whole-corpus `recall` (over all planted code positives), `unique_to_independent_club`, overlap with `lead` and `hunt`, and planted-trap false-report rate. Zero denominators remain `null` with explicit `*_reason`, never `0.0` or `1.0`; overall run recall/precision stay deduplicated by `claim_id` |
| `reporting/telemetry/overview.py` | Run telemetry overview (`summary.json` / PDF Part I) | Summarizes `job_independent_review_club` status, wall time (`club_elapsed_ms`), `areas_closed / eligible_components_total`, sealed reading counts, `propositions_emitted`, `propositions_disputed_by_blue`, `autonomous_followups_by_resolution`, and `verifier_handoffs_emitted` (with `verifier_handoff_places` where that is another number); prints `unavailable` (never `0`) when unexecuted |
| `reporting/_verifier_leads_tracker.py`, `reporting/executive_report.py` and `reporting/findings_summary.py` | Leads tracker, executive report and findings summary | Each statement has a row and a verdict of its own in the leads tracker, with links to the others about its place. The numbers of statements have the numbers of places next to them where the two differ (`places_total`, `places_evaluated`, `places_confirmed` and `places_supported` in the `counts` of `independent_club_verification`, and `places_shared_with_lanes` for those that a lane has a claim about too). A place counts as confirmed as soon as one of its statements is. The leads tracker also lists by area what the club withdrew (`withdrawn`, `withdrawn_by_club`). Those have no verdict and aren't counted as leads |
| `reporting/model_comparison_report.py` | Per-role call latency breakdown & concurrency decomposition ([`model-comparison-report.md`](model-comparison-report.md)) | Adds per-role latency (`succeeded` `p50`/`p95`, `all_calls` `p50`, timeout ceiling) and outcome rows for `club_team_lead`, `club_outside_in_reviewer`, `club_inside_out_reviewer`, and `club_blue_challenger`; records configured club `teams` alongside `review_teams` so 4-team vs 2-team wall-time differences are never misread as single-call speed |
