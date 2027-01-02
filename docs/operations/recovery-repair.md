---
title: "Recovery and repair admission"
kind: "operations"
subsystem: "testing and operations"
status: "current"
jobs: ["job_ci_configuration_analysis", "job_independent_review_club", "job_model_connectivity", "job_review_intake", "job_source_history_analysis"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Recovery and repair admission

Recovery is **fail -> inspect bounded evidence -> reproduce in a focused unit test -> repair ->
measure the release -> inspect recovery plan -> explicitly restart**. Inspection does not run tests,
captured commands, workers, Docker builds, or models.

## Minimal rerun workflow

A run with a file `ARCHIVED.json` has only its reports and job records left. Commands refuse it.
[Restore it](run-archive-and-disk-upkeep.md#restore-a-run) before you plan anything with it.

Prefer topological recovery of the existing application run (`runs/<run_id>/run.json`,
`appsec-review/run-metadata/1`) when its frozen inputs remain compatible.
Inspect the exact plan before restarting. `appsec-review plan-resume` gives `REUSE` or `RUN` and the
reasons for each job; `appsec-review plan-repair` lists the jobs that run again and the jobs that are
kept, without reasons. Report the job counts and reasons separately from any top-level errors. If a small repair invalidates unrelated jobs, diagnose the `Job.consumes` /
`schedule_after` dependency boundary rather than choosing a new run or forcing the whole graph. New
runs still require the operator's explicit decision.

When `job_independent_review_club` or `job_inference_security_review` runs again, read `vetting` in the plan first. It shows which severities are vetted and
whether reachability can be decided. `program_stores_note` says whether the run builds the program stores itself. If a line of
`reachability_limits` says that the review stops, both stop before their first model call until what it names is there. With
`[vetting] allow_missing_reachability = true` they go on, vet more and cost more. A line that says that reachability can't
decide every C++ finding stops nothing:
see [filtered issue stream](../architecture/filtered-issue-stream.md#when-reachability-cant-be-decided).

A run that was frozen before the `[vetting]` table existed can't pay for a review with its old configuration, because it would
filter nothing. The plan names this first. Restart the run with the current configuration
([configuration revisions](#operational-configuration-revisions)). To vet everything on purpose, switch
[both steps](job-tuning.md#which-issues-are-vetted) off in it. A finished review of such a run stays readable for the jobs
after it and the reports.

**Job is the atomic recovery boundary.** Under the immutable directory protocol
(`appsec-review/immutable-directory/1`, `runtime/resume.py`, `runtime/repair.py`), each job instance
writes a fresh `runs/<run_id>/jobs/<job_id>/<instance>/attempt_NNNN/` directory (`status.json` with
schema `appsec-review/instance-status/1`, `gaps.jsonl`, and `out/<artifact_name>/`) and atomically
swaps the `current -> attempt_NNNN` symlink only on terminal completion:

| Decision | Condition | Effect on disk |
| --- | --- | --- |
| Upstream / unchanged job (`REUSE`) | Outside the `--restart-from-job` closure, `always_execute` is false, `jobs/<job_id>/*/current/status.json` (`appsec-review/instance-status/1`) has a reusable terminal status (`SUCCEEDED`, `COMPLETED_WITH_GAPS`, `NOT_APPLICABLE`), and `config_sha256` + `source_fingerprint` match | Existing `jobs/<upstream>/*/current` symlinks remain intact and downstream consumers resolve `current/out/<artifact_name>/` directly |
| Restart target and transitive descendants (`RUN`) | Selected by `--restart-from-job <job_id>`, missing a reusable `current/status.json`, changed `config_sha256` / `source_fingerprint`, `always_execute`, or transitively downstream via `Job.consumes` / `schedule_after` | `prepare_topological_restart` unlinks `current` symlinks across `<job_id>` and its transitive DAG descendants while leaving historical `attempt_0001`, `attempt_0002`, ... directories intact on disk for forensics |

Any failed, interrupted, invalidated, or forced job re-executes **as a whole** in the next monotonic
`attempt_NNNN/` directory (`attempt_0001`, `attempt_0002`, ...); individual unit, scanner, scope, or
model-cell outputs from failed or prior attempts are never salvaged across attempts, while prior
`attempt_NNNN/` directories remain untouched on disk without rewriting an active status record to
manufacture a failure. Unlinking `current` across `<job_id>` and its transitive descendants prevents
downstream jobs from reading stale outputs and schedules `<job_id>` forward cleanly. The one exception
is a provider's answer to an identical request, described next.

### A step that fails twice

A step that faults is retried once with fewer workers. What a second fault does depends on the job:

- **The review needs the job** (`Job.stop_on_fault`, for example the paid reviews, the build, the indexes and the final
  reports). The job fails and `current` keeps its old state. No job that needs its results starts, and the
  run ends as failed. Fix the cause and restart the same run. The failed job runs again as a whole,
  finished jobs stay, and with `--recording reuse` the answers it already paid for are used again.
- **The review can go on without it** ([list](#jobs-the-review-can-go-on-without)). The job ends as
  `COMPLETED_WITH_GAPS` with a gap that names the step. If it ran before the publication gate, the final report names it
  under its limitations (`jobs_lost`), with what was not checked.

A failed job doesn't end the jobs that run beside it, and jobs that don't need it still start. **They can be paid
jobs.** To avoid that cost, cancel the run when a job fails, or start it with `--stop-on-first-error`. That option
starts nothing more after the first unexpected error, and it also skips the retry.

In the paid reviews (inference review, review club, OWASP) the cause decides about a failure inside a step, for example
in one package, cell, lead or batch:

- **Named gap, the job goes on:** the model refused, the answer stayed invalid after its repairs, a budget or token limit
  was reached. The same holds for few packages without an answer from the provider ([below](#when-the-model-provider-gives-no-answer)).
- **Fault of the whole step:** the machine or our own code failed. Examples are a thread or process that can't start,
  full memory or disk, too many open files, a broken worker pool, unreadable run files or a programming error. So is a
  local model process that was killed or died: that call is sent up to two more times first. An error
  of an unknown type counts as this too. Integrity and permission errors stop the review at once, without the retry.

The answers that other packages already got are used again, by the retry and by a restart with `--recording reuse`.

#### When the model provider gives no answer

This rule holds for the steps of the paid reviews that ask about packages, cells or controls. It covers questions that
only the provider left open: a timeout, a network or server error, a rate limit or a failed login, after the configured
retries and fallback models. Refusals, invalid answers, spent budgets and too large requests never count.

1. An open question waits until the step has asked nothing else for two minutes. That wait happens once per step.
2. The job then asks the same model a tiny health question ("reply with OK"). All workers of the job share it. It is
   skipped if any other question was answered after the miss. Any reply shows that the provider works, also a refusal or an
   unusable one. A machine fault during the check is a fault of the whole step, as above.
3. Without a reply it asks again every 30 seconds, up to `inference.provider_wait_seconds` (default 600, at most 3600).
   Still no reply means that the provider is down: the job stops and nothing is sealed. Restart the same run when the
   provider works again. With `--recording reuse` only the open questions are paid for.
   The error names the models that didn't reply: if the provider's other models work, it may no longer offer that one.
4. When the provider works, each open question is asked once more. If the provider fails again in between, the job
   checks its health again, and the open questions get one more try.
5. What is still open then has to do with the question, not the provider. Its package gets the gap
   `not checked: no answer from the provider`, also when it is the only one of its step. The final report counts and names
   these packages (`packages_not_checked`). A finished job is reused at a restart, so they aren't asked again.
6. After 30 misses in a row the step sends nothing new until the provider has answered a health question.
7. At the end of the step the job stops if at least four packages have open questions and these are more than
   `lanes.incomplete_gap_ratio` of everything the step had to ask. So many open questions while the provider works point to a
   fault of ours. Find the cause, for example a timeout that is too short, or raise the ratio at the restart.

The share is the average over the packages of the step. A package is a lead, an area or a claim. The control assessment
counts the rows without an answer instead, per cell and at the end over all its cells, and a control that was split into
several requests counts once towards the four. The ratio of the inference review holds for all three jobs; without that
review in the run it is 0.25.

If a step ends because nothing finished any more (`stage_stall_seconds`), the packages that it never got to count as open in
point 7. Below the limit they get their gaps, as after a step that ran out of budget. Waiting for the provider doesn't
count towards `stage_stall_seconds`. It does count towards the total limits of a job (`budgets.timeout_seconds`,
`club_deadline_seconds`), which are off by default.

Health questions appear in the telemetry and the receipts with the role `provider-health`. They never use a recorded answer
and aren't recorded. With `--recording replay` nothing is asked and the provider counts as working.

Steps whose result everything later depends on have stricter rules of their own: the severity check of leads, the hunt
plan, the rating of claims and the reachability judgments.

#### Jobs the review can go on without

Every job that isn't in this table fails on a second fault.

| Job | Why the review can go on |
| --- | --- |
| `job_binary_evidence_indexing` | The reviews read the source. Binary evidence only adds to it. |
| `job_build_iteration` | It isn't part of the review graph. The project build calls it and handles its failures. |
| `job_cbmc_analysis` | An extra check. Findings stay reported without it. |
| `job_change_context_analysis` | It only influences which code is reviewed first. |
| `job_ci_configuration_analysis` | A separate area. The review of the code doesn't depend on it. |
| `job_cpg_analysis` | The other indexes still answer lookups about calls and data flow. |
| `job_cpp_symbol_index` | The other indexes still answer lookups about calls and definitions. |
| `job_debug_symbol_indexing` | The reviews read the source. Debug symbols only add to it. |
| `job_dependency_intelligence` | A separate area. The review of the target's own code doesn't depend on it. |
| `job_document_issue_analysis` | The reviews find code issues without the comparison of documents and code. |
| `job_dossier_publication` | It only presents results that are already stored. |
| `job_esbmc_analysis` | An extra check. Findings stay reported without it. |
| `job_lean_claim_intake` | It only passes findings to the other Lean jobs. Findings stay reported without it. |
| `job_lean_correspondence` | An extra check of the Lean models. Findings stay reported without it. |
| `job_lean_coverage_indexing` | It only lists what Lean covers in a finished run. Reviews can't read the list. |
| `job_lean_determination` | An extra check. A finding without a Lean decision stays reported. |
| `job_lean_fact_proof` | An extra check. A finding without a Lean proof stays reported. |
| `job_lean_finding_verification` | An extra check. Findings stay reported without it. |
| `job_lean_formalization` | An extra check. No finding depends on the baseline proofs. |
| `job_lean_history` | It only shows which proofs need attention after a change. No finding depends on it. |
| `job_lean_model_generation` | Without a Lean model there is no Lean decision, and the finding stays reported. |
| `job_lean_proposition_freeze` | Without a Lean statement there is no Lean decision, and the finding stays reported. |
| `job_lean_round_record` | It only saves the Lean results for later runs. It changes no decision. |
| `job_lean_statement_check` | A statement that nobody checked decides nothing, so the finding stays reported. |
| `job_library_reachability` | Known vulnerabilities stay reported, without a statement about reachability. |
| `job_linked_binary_index` | The program store only lacks what the binaries add. Calls that they could have named stay open. |
| `job_memory_introspection` | It only describes how the code uses memory. No review reads it yet. |
| `job_poc_generation` | It works on findings that are already reported. |
| `job_post_build_security_assessment` | A separate area. The review of the code doesn't depend on it. |
| `job_profile_data` | It only influences which code is reviewed first. |
| `job_remediation_validation` | The fixes stay proposals that nobody has checked. |
| `job_sanitizer_build` | It adds a build for run-time checks. The reviews read the source. |
| `job_source_history_analysis` | It only influences which code is reviewed first. |
| `job_source_only_judgment` | A second opinion on findings that are already judged. |
| `job_svf_alias_analysis` | The other indexes still answer lookups about calls. Some indirect calls stay unresolved. |
| `job_test_coverage` | It only influences which code is reviewed first. |
| `job_third_party_data_sync` | It isn't part of the review graph. It updates stored data and no job reads its result. |
| `job_threat_model_report` | It only presents the stored threat model, and no job reads the report. |

### Reusing paid answers after a restart

A restarted attempt may use answers that were already paid for in the same run when the request is exactly
identical. Cell, unit and receipt outputs are still never carried over: only the provider call is skipped, and the
job still runs and validates everything as a whole. New runs always start fresh.

`APPSEC_REVIEW_MODEL_RECORDING` on the `code-location` container controls this. Set it with the stack scripts:

| `--recording` | Effect |
| --- | --- |
| `reuse` | Records every answer and uses those of earlier attempts. **Must be on before the attempt that you want to protect starts.** |
| `renew` | Records every answer, but uses none from an earlier attempt, now or later. For a restart after a fault in the answers themselves. |
| `off` | Records and uses nothing. Answers already recorded stay valid for a later `reuse`. |
| `record` | Like `reuse`, but also stores the full requests, for the [parity walk](../processes/local-dagster-parity.md). Takes far more disk space and runs one job at a time under the direct runner. |

The setting isn't part of the configuration. You can switch it on for a run that has already started, and finished
jobs stay finished.

```sh
# Once, before the review starts, or between a stop and a restart of the same run (no run may be active):
scripts/stack-restart.sh --code-location-only --recording reuse

# After a crash or cancel, restart the same run. The reload in this command keeps the setting:
scripts/review-restart.sh --run-id RUN

# Only if the old answers were the problem: switch, restart the job, wait until every job
# to be renewed has started, then switch back once no run is active.
scripts/stack-restart.sh --code-location-only --recording renew
scripts/stack-restart.sh --code-location-only --recording reuse
```

`renew` acts on every job that starts while it is set. Switching back doesn't bring the old answers back.

The setting lives in the environment of the `code-location` container. The stack scripts and `review-restart` carry it
over; it is lost only when that container is removed, or when `lifecycle.py reload` is called directly without it.

**Where the answers are:** in `data/inference-recordings/` of the run folder, readable only by the account that runs the
containers. With `reuse` and `renew` a file holds the answer and a hash of the request, not the prompt. Answers can
still quote target source. No job publishes this folder, and it isn't part of the results push.

**A conversation that is only partly recorded:** the first call that goes to the provider again carries the whole
conversation so far. The turns after it use the [prompt cache](model-profiles.md#conversations-and-the-prompt-cache)
again.

**What goes to the provider again:**

- A request that differs in any way: prompt, model, reasoning, guidance, limits, lookup answers or cell. A change in
  the code that renders the request counts too. So does different evidence behind the lookups: the request holds the
  hash of the retrieval copy, though not where the copy is stored. In `job_owasp_control_assessment` the number of the
  request in its batch and the number of the try don't count, so a batch whose other questions changed keeps the rest.
- A call that failed, timed out or was refused, and an answer that broke a limit. The current code decides what is a
  refusal, so an answer that an earlier version accepted is asked again if it only declines the work.
- An answer at which our own code failed, for example because it holds something the code didn't expect. Otherwise every
  restart would meet the same error.
- A conversation that ended without a valid answer because its repairs were used up: from its first invalid answer on.
- An answer that secret redaction changed on disk, and a damaged, truncated or edited file.
- Every call, if the recordings belong to another run ID. The event log then shows `MODEL_RECORDING_REUSE_REFUSED`.

**Invalid answers that were repaired:** an answer that failed validation is never accepted as a result, but the model
often repairs it in the next step. The restarted job replays such a conversation step by step: it rejects the invalid
answer again, builds the same repair request and gets the recorded repair. How the conversation ended is in
`<key>.<number>.ended` next to its first invalid answer:

| End mark | After a restart |
| --- | --- |
| `valid` | The invalid answer, its repair and the rest are reused. |
| `failed` | Everything from the first invalid answer on is asked again, so a restart can't get stuck on it. |
| Missing or damaged | The conversation was still open. Its recorded steps are reused, and the next one, such as the repair, is asked live. |

If the validation code has changed, the repair request differs and is asked live.

**What to expect:**

- A reused answer costs nothing and counts as reused in the cost figures. It still uses up the turn limits of the new
  attempt.
- Each unit writes `MODEL_RECORDING_SUMMARY` to `data/logs/pipeline.jsonl` when it ends, with the number of live,
  reused, recorded and unrecorded calls, of invalid and rejected answers, of damaged files and of conversations asked
  again because they had failed.
- An answer that can't be recorded, for example because the disk is full, never fails the call. The log shows
  `MODEL_RECORDING_FAULT`, and that answer is asked again after a restart.
- An answer belongs to its job and unit. The validation and verification cells of `job_owasp_control_assessment`
  use each other's answers, because the cell that starts first asks for all of them. An attempt without a
  `max_batches` cap and without `only_batches` reuses everything that a limited one of the same run paid for. A run started with `appsec-review` and one started with Dagster don't share
  answers for jobs with units.
- A restarted `job_independent_review_club` reuses its answers for an area even if another team takes it this time, and
  its choices of an area. Which questions of other teams an area answers in one turn still depends on timing, so a
  turn with other questions in it is asked again, and what follows from it too.
- The issue gate of the club asks the same scoring requests after a restart. Areas that wait at the same moment share a
  reachability request, so its content depends on timing, but every answer is stored for its own question: no question
  is paid for twice, whichever areas share a request.
- `job_project_build` builds again in every attempt, and its repair request holds the end of the build log. A repair
  is reused only if the log is the same to the byte, so a log with times or parallel output is asked again.

Dagster graph assembly and deployment-only asset verification stay separate from job execution
contracts (`Job.produces` and `Job.consumes` in `src/appsec_review/jobs/artifacts.py`). Actual
computation code, validators, material job configuration (`job_config_sha256`), or target checkout
fingerprint changes cause whole-job recomputation, never partial or fallback outputs.

### Lean jobs repeat when their code changes

For most jobs, a resume compares the target, the settings and the inputs of a finished job, but not its code. A
Lean result can dismiss a finding, so a result that older code made must not stay. For these nine jobs the code is
part of the input identity (`src/appsec_review/jobs/lean_code.py`): `job_lean_model_generation`,
`job_lean_correspondence`, `job_lean_claim_intake`, `job_lean_proposition_freeze`, `job_lean_statement_check`,
`job_lean_fact_proof`, `job_lean_determination`, `job_lean_round_record` and `job_lean_coverage_indexing`.

When the code has changed, `plan-resume` shows `RUN` with the reason `input identity changed`. The job runs again as
a whole, and so does every job that reads from it, including the two report jobs.

| Change in | Jobs that run again |
| --- | --- |
| A contract, library description or stand-in in `data/lean/`, the generator in `src/appsec_review/lean/extract/`, or the C and C++ files in `src/appsec_review/lean/compare/` | All nine |
| The rules that decide a finding, such as `rules.py`, `acceptance.py` and `facts.py` in `src/appsec_review/lean/determination/` | All nine. Model generation uses the same rules to decide what still holds from an earlier round |
| Claim intake: its folder, or what it shares with later jobs, such as `intake.py` and `source_search.py` in `src/appsec_review/lean/determination/`, the Lean schemas and `job_lean_finding_verification/` | All except model generation and the comparison |
| The freeze: its folder, or the prompts and skills of the statement author | The freeze and the statement check, and the four jobs of the row for proofs |
| The statement check: its folder, or its prompts and skills | The statement check, and the four jobs of the row for proofs |
| The comparison: `job_lean_correspondence/`, or the Python files in `src/appsec_review/lean/compare/` except `pointees.py` | The comparison, and the four jobs of the row for proofs |
| Proofs and counterexamples: for example `checker.py` and `counterexample.py` in `src/appsec_review/lean/determination/`, the proof libraries, the prompts and skills of the proof writer, `job_lean_determination/` or `job_lean_fact_proof/` | The fact proof, the determination, the round record and the coverage index |
| Only `job_lean_round_record/` | The round record and the coverage index |
| Only `job_lean_coverage_indexing/` | The coverage index |

**What counts as code.** The key covers the Python files in the job's folder and all project code they import,
directly or through other files, also from the folders of other jobs. A Lean job that needs the source context
therefore imports `jobs/source_context.py` and not `jobs/accepted_review.py`, which leads to the review and report
jobs. The key also covers the headers, Lean files and scripts beside the Lean code, the files in `data/lean/` that
this code names, the Lean schemas, and the instructions, skills and answer formats of the Lean workers. Any change to
such a file counts, even a comment.

**What doesn't count:**

- The general code that every job uses: `runtime/`, `config/`, `storage/`, `inference/`, `guidance/`,
  `container_runtime/`, `signing/`, `observability/`, `interchange.py`, `application_paths.py` and `jobs/artifacts.py`
  in `src/appsec_review/`. After a fix there that changes a Lean result, restart from the first Lean job it affects.
- Container images. After an image change, restart from the first Lean job that uses the image.
- `job_lean_finding_verification`, `job_lean_formalization` and `job_lean_history`. No finding is dismissed because
  of them, so they follow the general rule.
- How the reports show a decision. No Lean job repeats after such a change, only the reports.

**The two report jobs.** `job_final_report_publication` and `job_detailed_finding_report` run again after a change in
the code that shows Lean decisions, so a report doesn't keep a "refuted" that the code would no longer show. That
code is `jobs/lean_decisions.py`, `reporting/lean_marks.py`, `reporting/linked_page.py`,
`reporting/suite/lean_determination*.py`, `reporting/suite/lean_nothing_judged.py` and
`reporting/suite/library_advisories.py` in `src/appsec_review/` (`SHOWN_BY` in `jobs/lean_decisions.py`). A change in
other report code repeats nothing, also where that code places a mark or counts it, such as `reporting/executive_report.py`.
The key only exists in runs in which `job_lean_claim_intake` or `job_lean_round_record` has finished. Without the Lean
jobs, both reports are reused as before.

**Before you resume:**

- Model generation can take over an hour on a large project. The freeze, the statement check, the fact proof and
  the determination ask a model, and a repeated job asks everything again that it cannot take from an earlier *round*.
- Attempts that were recorded before these jobs had the key have none, so the first resume repeats them once. The
  same holds for the two reports of a run with Lean results.
- A Dagster restart from a chosen job doesn't run the jobs before it and doesn't compare their code. `plan-repair`
  only looks at their status. Use `plan-resume` to see which Lean job has to run first, and restart from there.

### Whole-job recovery for `job_independent_review_club`

`job_independent_review_club` follows the same whole-job atomic recovery boundary
([`independent-review-club.md`](independent-review-club.md)):

- **No partial team or area salvage:** a completed reusable instance (`current/status.json` in
  `SUCCEEDED`, `COMPLETED_WITH_GAPS`, or `NOT_APPLICABLE`) is reused as a whole (`REUSE`), while any
  failed, interrupted, or topologically restarted execution reruns from scratch in a fresh
  `jobs/job_independent_review_club/default/attempt_NNNN/` directory without importing prior area
  claims, sealed `outside_in`/`inside_out` observations, or partial propositions. Its requests don't
  name the attempt, team or assignment, so [paid answers](#reusing-paid-answers-after-a-restart)
  are reused.
- **Changed `[vetting]` or scorer settings:** they don't make an accepted club output invalid, so the paid club hunt isn't
  repeated. What they do change:
  - A changed `[vetting]` table alone runs nothing again: it is no part of a finished job's identity, for the review job
    neither. It counts when the review job runs again for another reason, or because it was chosen as the restart job.
  - Each rating of the club says how it came about: the scoring models, a hash of the prompt, `severities` and the other
    settings that decide it. A review job that would have asked in another way asks about that claim again. An older club
    result doesn't say it, so all of its ratings are asked again. `INFERENCE_REVIEW_CLUB_RATINGS_ASKED_AGAIN` in the run log and
    `ratings_asked_again` in `report.json` and `preverified-propositions.json` count them by reason.
  - Asking again is cheap when model and prompt are the same: the run's stored answers are used, and only second opinions
    that the new `severities` need are new calls. With another model or prompt it is one new question per claim, up to
    `pre_vetting.batch_size` claims per call, plus the second opinions.
  - A claim that the club set aside and that the new settings let through is verified without the club's challenge.
- **Attempt-scoped `club_board.sqlite3`:** the SQLite coordination database and its
  `team_inbox` / `cross_team_inbox` mailbox rows are attempt-local operational state, never
  published under `out/` and never reused across attempts or read by downstream jobs.
- **Attempt deadline:** the club ends when no model call has been answered for
  `deadlines.stage_stall_seconds` (a [shared timeout](job-tuning.md#shared-timeouts), `7200`s). Every
  answer moves the deadline in `club_board.sqlite3`; failed calls and retries do not. Once it has
  passed, the attempt stays ended. `deadlines.club_deadline_seconds` is an optional fixed cap (`0` = none).
  `worker_assignment_timeout_seconds` (`1200`s) is shortened to the time that is left.
  `concurrency.max_concurrent_inflight_calls` (a number or `"auto"`) is a
  capacity-only bound (stripped from `semantic_club_settings_sha256`), whereas `teams`,
  `deadlines`, `coordination`, `models`, `roles`, and `budgets` are semantic and apply only to
  new attempts.

## Operational configuration revisions

`config.operational.OPERATIONAL_SETTINGS` explicitly declares exact execution, coverage, and
`-dev`-only development leaves across 53 of the 56 configured jobs (the remaining three jobs have
no independent mutable job-local setting and are explicitly accounted for in
[job tuning](job-tuning.md)), while analyzer retries isolate per-attempt working directories as
documented in [analyzer attempt scopes](analyzer-attempt-scopes.md). Names or suffixes such as
`timeout`, `workers` or `limit` never grant compatibility by convention: undeclared changes,
authority, models, scope and output semantics remain material.

Preview compares the full resolved documents without writing configuration state. Admission
writes a full immutable snapshot under `data/configuration/revisions/<resolved-sha256>/`
and records its exact deltas and original base identity. The existing atomic repair binding
is the admission commit point; an orphan revision grants no permission to execute.
Original `data/configuration/` files, accepted attempts, limits and coverage gaps remain
unchanged. New claims record the actual effective configuration hash and manifest reference;
their publications include both revision and original-base configuration artifacts.
Managed claim authentication and publication checks resolve each attempt's own snapshot.
Public-feed use receipts likewise bind the consuming claim's snapshot, while preserving
the original feed publisher's configuration and immutable publication record.

Jobs needing full resolved settings use `runtime.configuration.context_configuration(context)`,
not a mutable latest pointer. Admitted changes affect fresh attempts, never an active
attempt's deadline. Retaining an accepted output does not claim expanded coverage or erase
its original limitations. Configuration compatibility does not waive source, target,
contract, custody, stopped-worker or publication-integrity checks.

Code that has only the run's folder uses `runtime.configuration.attempt_configuration_revision(run_root)`.
It gives the revision that the active attempt was admitted with, or nothing if the attempt uses the original
configuration. This is how `inference.continue_copilot_sessions`, `inference.refusal_fallback_models`,
`inference.provider_wait_seconds` and `turn_limits.response_remediation_attempts` take effect after a restart:

- A key that the revision leaves out has its default, whatever the original says.
- A revision on disk that the attempt was not admitted with is never read.
- If the admitted revision is missing or damaged, the attempt fails with `AttemptConfigurationError`. It never goes on
  with the original settings, and it doesn't become a failed cell or a gap.
- `review-restart` stores the revision before it starts anything. A changed configuration that nobody stored, for
  example with a direct `appsec-review resume`, stops at the first job that needs it.

`job_program_reachability` takes the settings of the CodeQL job the same way: the Windows engine, threads, memory and
the resource limits of its containers. They only decide how missing queries run. Stored query results and stores are found
by the database, the query and the CodeQL release, so a change of these settings doesn't make finished queries run again.

`job_model_connectivity` asks the models of the revision, so a newly adopted model is checked before the review uses it.
The issue trackers have no active attempt. They take the number of independent verifiers from the configuration that the
`claim.json` of the attempt they show names (`resolved_config_sha256`). A run without `data/configuration/revisions/` uses
its original configuration unless its claim names another one. If the claim or the configuration it names can't be
verified, the number is unknown: the trackers show every answer, leave a claim that isn't decided undetermined and say
why.

## Targeted parent re-execution

**In normal use, run `review-restart`.** It does this whole procedure for one application run: stop,
wait for the `wave1_error_state` run, optional update to `origin/main`, choice of the restart jobs,
reload, reconcile, launch dry run, launch, and the wait until the new run is started. Look at the
plan first; the dry run changes nothing and works while the run is still active:

```sh
scripts/review-restart.sh --run-id RUN --dry-run
scripts/review-restart.sh --run-id RUN --update
```

The plan also lists the kept jobs that hold a gap from an unexpected internal error, with the
`--rerun-job` option for each: such a job is reused after the fix unless you name it. See
[Restarting the same run after a fix](operator-scripts.md#restarting-the-same-run-after-a-fix)
for the options and the refusals. The rest of this section
explains the mechanism and the single commands, for when you must choose the boundary yourself.

Resuming an application run ID and restarting from a specific job are complementary topological
operations (`runtime/resume.py`, `runtime/repair.py`). `review-start --run-id RUN` (or direct
`appsec-review resume --run-id RUN --target TARGET`) inspects every `jobs/<job_id>/*/current/status.json`
(`appsec-review/instance-status/1`) and reuses completed upstream jobs while running incomplete or
invalidated jobs. To restart from a specific job in Dagster or the direct CLI:

```sh
# Direct CLI topological inspection and restart:
appsec-review plan-repair --run-id RUN --target TARGET --restart-from-job job_security_tagging
appsec-review resume --run-id RUN --target TARGET --restart-from-job job_security_tagging

# Dagster parent-linked targeted restart:
scripts/review-start.sh --run-id RUN --parent-run-id FAILED_DAGSTER_UUID \
  --restart-from-job job_security_tagging --dry-run
scripts/review-start.sh --run-id RUN --parent-run-id FAILED_DAGSTER_UUID \
  --restart-from-job job_security_tagging
```

Repeat `--restart-from-job` in `scripts/review-start.sh` for independent failed jobs; the plan
selects the union of their transitive DAG descendant closures (`Job.consumes` and `schedule_after`),
not their successful common ancestor. On Windows, `scripts/review-start.ps1` has the same options as
`-ParentRunId`, `-RestartFromJob` and `-RestartFromStep`. When the stack runs in WSL, add `-Wsl` or
run the Linux wrapper over the configured WSL SSH connection.

When `--restart-from-job <job_id>` runs, `runtime.repair.prepare_topological_restart` enforces clean
directory-level invalidation:

- **Upstream of `<job_id>`:** existing `jobs/<upstream>/*/current` symlinks are kept intact whenever
  `current/status.json` (`appsec-review/instance-status/1`) records a reusable terminal status
  (`SUCCEEDED`, `COMPLETED_WITH_GAPS`, or `NOT_APPLICABLE`). Any corrupt or non-terminal upstream
  `current` symlink is unlinked so it cannot masquerade as completed output.
- **At `<job_id>` and its transitive DAG descendants:** `runtime.repair.transitive_descendants`
  walks `graph_dependencies` (`{a.job for a in job.consumes}` plus `schedule_after`) to compute the
  full downstream closure and unlinks every `jobs/<descendant>/*/current` symlink while leaving all
  historical `attempt_0001`, `attempt_0002`, ... directories untouched on disk for forensics.
  Pipeline event `TOPOLOGICAL_RESTART_PREPARED` records `restart_from_job`, `invalidated_jobs`,
  `unlinked_instances`, and `preserved_upstreams`.

Because downstream consumers resolve upstream inputs exclusively through
`jobs/<producer>/<instance>/current/out/<artifact_name>/` (`runtime.artifacts.resolve_artifact_inputs`),
unlinking `current` across the invalidated closure guarantees downstream jobs cannot accidentally
read stale outputs from superseded attempts, and `<job_id>` plus its descendants execute fresh
`attempt_NNNN/` directories in topological order.

**A plain resume does not pick up changed code.** `REUSE` depends on the terminal status, the configuration and the
source fingerprint, not on the implementation. After a change to how review data is indexed or packages are
assembled, name the first job whose output changed:

| Changed | `--restart-from-job` |
| --- | --- |
| Rules in `job_review_data_indexing` (such as trust boundary links and checks named by the threat model), with or without package assembly | `job_review_data_indexing` |
| Only package assembly | `job_review_package_assembly` |
| File ownership rules, or a run whose `job_security_tagging` output predates them | `job_security_tagging` |

Without the restart, packages keep the old links, or a later reader stops with `review package directory or assembly
rule mismatch`. To see whether the tagging output can stay, compare `schema` and `ownership_rules` in its `scope.json`
with `jobs/file_owners.py`, and check that it has `project_sources`. If they do not match, indexing
does not fail: it records a `component ownership` gap, trust boundaries keep only the components that the threat
model declares, and scanner leads keep their folder-root component.

Before Dagster submission, the wrapper verifies the same application run (`runs/<run_id>/run.json`),
compatible frozen configuration and profile/overlay selection, stopped workers, and retained
upstream `current` instances. It refuses missing upstream outputs, failed steps outside the selected
boundary, or mismatched configuration, and never silently falls back to an unguarded whole-graph
launch. The execution graph may differ from the parent's only in steps that run again: a repair can add,
remove or reconnect steps inside the restarted jobs, and the plan lists them as `changed_steps`. A
change to any kept step is refused and the message names the step, with one exception: a kept step may
also wait for other kept steps of the parent run. It isn't executed, so its finished result stays as it
was, without whatever the new input would have added. The check that Windows CodeQL has its image, memory
and free disk space applies only when a selected job starts a Windows container. `review-restart` makes these checks
before it stops the run or reloads the stack, from the parent's steps as Dagster stored them. The launch
makes them again in the reloaded stack.

A job that the version to run has and this run never had is such an added step. `review-restart`
[runs it for the first time or leaves it out](operator-scripts.md#restarting-the-same-run-after-a-fix)
and says which. With `review-start --parent-run-id`, name each new job that must not run with
`--left-out-job JOB`; this is accepted only for an enabled job that is new to the run and that no
repeated job needs, and it excuses no other change.

A change that adds a job to the review graph must also add its "switched off" settings to
`_implicit_section_defaults` in `src/appsec_review/config/operational.py`. Without that entry the new
settings count as a change that is not allowed, and every restart of an older run is refused.

The same holds for a new setting or model section of an existing job: declare it in `OPERATIONAL_SETTINGS` and give
the value that an older run behaved like in `_IMPLICIT_OPERATIONAL_DEFAULTS` or `_implicit_section_defaults`.
`tests/test_operational_configuration.py` compares `copilot-prod-neon` with an earlier state of itself and names each
setting that an existing run could not adopt.

Choose an upstream producer as `--restart-from-job` whenever its computed artifacts need
repair; do not retain known-bad upstream outputs merely to save time.

## Development input overrides

In an explicitly selected development profile (`copilot-dev`, `copilot-dev-astra-6.2`,
`copilot-dev-gemini`, `wsollers1-dev`), one job may read an edited copy of a declared upstream
artifact instead of the producer's published file. Use it to test a fix to a bad lookup without
repeating an expensive upstream job. The upstream job's `current/out/` directory and status stay
unchanged. Fix the producer's source separately for its next run. The base `appsec-review.toml`, a
capacity overlay, and every non-`-dev` profile reject the table.

1. Copy the upstream file from `runs/<run_id>/jobs/<producer>/<instance>/current/out/<artifact_name>/`
   to `data/development/input-overrides/<consuming job>/` (Git-ignored) and edit the copy.
2. Add the override to the selected `-dev` profile, for example `profiles/wsollers1-dev.toml`:

   ```toml
   [[jobs.job_build_environment_analysis.development.input_overrides]]
   producer = "job_target_catalog"
   output_kind = "catalog_documents"
   artifact = "jobs/job_target_catalog/default/current/out/catalog_documents/catalog.json"
   replacement = "data/development/input-overrides/job_build_environment_analysis/catalog.json"
   ```

   `producer`/`output_kind` must match a declared `Artifact` in `Job.consumes`. Control records,
   executable code, and signing material are rejected.
3. Retry from the overridden job with `--restart-from-job job_build_environment_analysis` so its
   `current` symlink and downstream closure are unlinked and recomputed in fresh `attempt_NNNN/`
   directories while upstream `current` symlinks remain intact.
4. Turn it off by deleting the table after testing and running `--restart-from-job` from the
   overridden job again so fresh attempts read the upstream `current/out/` artifact directly and
   clear any `development_tainted` state across the downstream closure. `job_config_sha256` covers
   `development` settings, and certification/export gates (`job_final_publication_gate`,
   `job_dossier_publication`, and `job_openvex_export`) refuse `development_tainted` inputs.

## Release and deployment identity

`release-dependencies.json` declares job packages, shared application code and package resources,
container catalogs/query packs/adapters, validators/schema assets, bundled reference fixtures,
runtime guidance/rules, dependency locks, the image recipe, and scripts. The release
builder walks each job's transitive static `appsec_review` imports into `common` (including
enclosing package `__init__` files, falling back to full `common` on dynamic or unresolvable
imports, while shared modules that import job packages contribute only themselves; see
[Deployment image and source mount](../architecture/deployment-image-and-source-mount.md)) as well
as cross-job helper imports. It rejects a release lacking shared
code or validator coverage, or an absent explicitly named dependency. At release measurement:

```sh
python -m appsec_review.runtime.release            # direct (non-Dagster) runs: beside the sources
python -m appsec_review.runtime.release --root /opt/app --verify-assets --exec dagster code-server start ...
                                                   # Dagster code-location start: onto /var/dagster/release
```

This creates byte-deterministic `implementation-release.json`; it is generated, not source. In the
Dagster deployment the code-location's start command runs this builder against the mounted checkout
and then execs the code server; the `test` image stage runs it at build time because it is the one
stage that carries sources. Job handlers never scan or hash installed platform payloads as customer
evidence. They read the bounded generated manifest at the configured location.
Changing a source/helper/schema/script and remeasuring changes the appropriate identity even
when operator release labels are unchanged. Labels can invalidate an identity, but cannot
replace source provenance. Missing manifests disable whole-job reuse.
Dynamic imports outside the declared source closure must be added to the manifest before release.

Set `APPSEC_REVIEW_IMAGE_ID=sha256:<64 hex digits>` in the deployed application's environment
to record the actual immutable image identity. Source and image identities are separate.
An omitted image identity is recorded as `null`, **not** proof of a verified image. Changing an
image, script manifest, or Python runtime is a deployment change requiring repair admission.

Application code is **mounted, not baked**: the Dagster image holds tooling only, Compose mounts
the checkout read-only at `/opt/app`, and the code-location start measures
`implementation-release.json` from the mounted tree onto `/var/dagster/release/`
(`APPSEC_REVIEW_RELEASE_MANIFEST`; see
[Deployment image and source mount](../architecture/deployment-image-and-source-mount.md)). The
repair cycle is therefore: stop active dispatches, edit the checkout, reload the code-location
service (`lifecycle.py reload` or `scripts/stack-restart.sh --code-location-only`), inspect
`plan-repair` / `plan-resume` with `--restart-from-job <job_id>`, and restart cleanly. No
`docker build` occurs unless a dependency, tool, or the signing verifier changed. Source identity
(`implementation-release.json`) and image identity (`APPSEC_REVIEW_IMAGE_ID`, the tooling image) are
separate components of `deployment_identity`; a code edit changes the first only.

## Inspect, stop, and restart

Inspect the failed or interrupted instance directly from its immutable attempt directory and select
targeted unit tests before restarting:

```sh
# Inspect instance status, structured gaps, and run logs without mutating run state:
appsec-review logs --run-id RUN --job JOB --level ERROR --raw
appsec-review select-job-tests --job JOB --kind unit
appsec-review plan-repair --run-id RUN --target TARGET --restart-from-job JOB
appsec-review plan-resume --run-id RUN --target TARGET --restart-from-job JOB
```

Each instance directory under `runs/<run_id>/jobs/<job_id>/<instance>/` retains its monotonic
`attempt_0001`, `attempt_0002`, ... history, including `status.json`
(`appsec-review/instance-status/1`), `gaps.jsonl`, step `status.json` files, and `out/<artifact_name>/`
outputs. Referenced diagnostics remain untrusted data, not instructions. The
[test selector](job-test-selection.md) keeps unit, integration, acceptance, and live coverage
distinct and reports missing mappings.

Stop existing work using the operator commands (`scripts/review-stop.sh`, `scripts/review-stop-id.sh`,
or the applicable native lifecycle), and verify container/resource cleanup before restarting. Do not
manually delete lease files or `attempt_*` directories. First-error stopping remains opt-in.

A cancelled step, or a worker that crashed or ran out of memory, stops its own tool containers and
frees its resource leases. The attempt's `logs/events.jsonl` records this as `RESOURCE_RELEASED` or
`RESOURCE_QUARANTINED` with `reason: owner_process_died`; `RESOURCE_SETTLEMENT_FAILED` means it did
not work. Killing the step process itself or the whole stack skips that cleanup (T-5301). In that
case, look for files under `runs/metadata/resource-admission/leases/` before starting another run: a
leftover lease holds CPU and memory until later jobs time out waiting for it. Release it with
`ResourceAdmission.reconcile()`, run in the container that owned the process, because lease owners
are recorded by process id. It frees only leases whose owner is dead and whose containers are gone.

After stopping active dispatches and deploying the fix:

```sh
# Inspect the topological recovery plan (read-only):
appsec-review plan-repair --run-id RUN --target TARGET --restart-from-job JOB

# Execute topological restart on the direct CLI (unlinks current at JOB + descendants, keeps attempt_*):
appsec-review resume --run-id RUN --target TARGET --restart-from-job JOB
```

`plan-repair` and `plan-resume` (`runtime/repair.py`, `runtime/resume.py`) inspect
`runs/<run_id>/run.json` (`appsec-review/run-metadata/1`) and each job's
`jobs/<job_id>/*/current/status.json` (`appsec-review/instance-status/1`) without mutating the run:

- **Upstream jobs (`REUSE`):** jobs outside the `--restart-from-job` descendant closure whose
  `current/status.json` is in `TERMINAL_REUSABLE_STATUSES` (`SUCCEEDED`, `COMPLETED_WITH_GAPS`,
  `NOT_APPLICABLE`) and whose `config_sha256` and `source_fingerprint` match keep their `current`
  symlinks intact.
- **Restart boundary and transitive descendants (`RUN`):** `resume --restart-from-job JOB` calls
  `prepare_topological_restart`, which computes `transitive_descendants(JOB, dependencies)` from
  `Job.consumes` and `schedule_after` and unlinks `current` symlinks across `JOB` and every
  transitive consumer while keeping all `attempt_0001`, `attempt_0002`, ... directories intact on
  disk for forensic comparison.
- **Atomic `current` publication (`appsec-review/immutable-directory/1`):** each rerun executes the
  entire job inside a new `attempt_NNNN/` directory, sets published outputs read-only (`0444` files,
  `0555` directories), writes `status.json` (`appsec-review/instance-status/1`), and atomically
  renames a temporary symlink over `current`. A crash before the symlink swap leaves `current`
  absent so incomplete outputs are never read by downstream consumers.

### Guarded Dagster recovery by hand

To continue the same run after a code fix, use `scripts/review-restart.sh --run-id RUN`, which does all
of this in the right order. By hand, for a Dagster `wave1_review` run, stop any active run (`scripts/review-stop-id.sh`), reload the
code-location container if Python sources changed (`scripts/stack-restart.sh --code-location-only`),
and resume from a specific boundary with `scripts/review-start.sh --run-id RUN --parent-run-id
FAILED_DAGSTER_UUID --restart-from-job JOB`. Every recorded Dagster dispatch of `RUN` must be terminal
before recovery proceeds, and `--force` overrides only the active-run guard for *other* reviews, never a
non-terminal dispatch of `RUN` itself.

`scripts/review-recover.sh` does not work on runs made by the current code
([why](operator-scripts.md#recovering-a-failed-run), [T-5305](../TODO.md)).

### Stepwise walk comparison accounting

`stepwise.py` does not start at present ([T-5305](../TODO.md)); these rules apply once it is repaired.

In stepwise corpus verification (`deploy/dagster/bin/stepwise.py`), replayed jobs are compared
against preserved normalized corpus keys without broad environmental reclassification: semantic
output, coverage, findings, gaps, and artifact-content differences fail acceptance. Only closed,
evidence-checked normalization adjustments apply:

| Producer/artifact | Accounted-for difference | Everything else |
| --- | --- | --- |
| `job_model_connectivity`, `model_connectivity` JSON | Temporary pass-01 workaround: only unrelated names added/removed from `providers.<provider>.listed` | Strict; configured/checked models, results, provider set, transport, errors, and gaps cannot change |
| `job_review_intake`, `model_preflight` JSON | Temporary pass-04 workaround: the identical inventory-only rule for this named artifact | Strict, as above |
| `job_source_history_analysis`, git-history and snapshot execution JSON | Proved Docker Desktop / native checkout mount-root aliases (`/target`, `/scratch`, `/gitdir`) with identical relative suffixes | Strict; all remaining normalized content must match |
| `job_ci_configuration_analysis`, Azure/Bitbucket/GitLab Checkov scan and normalization JSON | Proved mount-root aliases on `/target` and `/scratch` with exact execution-copy agreement | Strict; all other raw observation and normalized content must match |
| Every other artifact/producer | No additional equivalence rule | Strict normalized diff |

Host image bindings (`deploy/dagster/host-pins.toml`) remain a hashed configuration layer, not a
source repair: changing pinned images requires a fresh authorized run rather than an in-place
restart. Live gates (`always_execute=True`, `propagate_handoff=False`) always execute on resume, and
`COMPLETED_WITH_GAPS` upstream instances remain reusable (`TERMINAL_REUSABLE_STATUSES`) without
erasing their recorded `gaps.jsonl` entries.

## Starting a clean successor run

When frozen configuration, host image pins, or target commits must change—or when an operator wants
a clean full-graph rerun from scratch rather than topological reuse—start a new application run
(`scripts/review-start.sh` or `appsec-review start --target TARGET`) rather than mutating the
existing `runs/<old_run_id>/` directory. The prior run's `run.json`, `jobs/*/*/attempt_*/` forensic
directories, and `data/logs/pipeline.jsonl` remain immutable in `runs/<old_run_id>/`.

## Validation coverage

Focused unit and integration coverage for immutable directory publication, topological
`--restart-from-job` invalidation, and `ResumePlanner` reuse lives in `tests/test_job_runtime.py`,
`tests/test_wave1_resume.py`, and `tests/test_operator_scripts.py`. Run them via
`scripts/run-tests.sh -- tests/test_job_runtime.py tests/test_wave1_resume.py`.
