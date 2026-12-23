---
title: "Saving a finished round of Lean decisions"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_lean_round_record"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Saving a finished round of Lean decisions

## Purpose

`job_lean_round_record` saves what a run found out about each claim, and everything a later run needs to
tell which of it still holds after the code changes. It runs last of the Lean jobs. It has no agent, runs
no tool and changes no decision.

It is off by default and needs `job_lean_claim_intake` and `job_lean_model_generation` enabled. The other
Lean jobs may be off. Their part is then recorded as not done, and the claims stay undecided. The job
publishes `NOT_APPLICABLE` when no component contract is about the target and no earlier run is configured.

## Process

### `publish`

1. Read the contracts of this run, the claims, the inventories, and what each Lean job published.
2. Read the earlier run from the settings of `job_lean_model_generation`, if there is one.
3. Refuse documents that do not belong together, such as two results for one claim.
4. Decide where each claim is saved, by the table below. Give a claim that no job answered an undecided
   result that says so.
5. Make a round for each contract that has a model, and collect the other claims as uncovered. Take over
   from the earlier run what a later run still needs, such as old inventories and the history of claims.
6. Record every claim that is saved in another place than before.
7. Check that every claim is there exactly once and that no claim of the earlier run is missing. Then
   write the files, and read them back with the checks a later run makes.

## Dataflow

```mermaid
flowchart LR
  intake["job_lean_claim_intake<br/>claims"] --> job["job_lean_round_record"]
  models["job_lean_model_generation<br/>contracts, models, inventories"] --> job
  other["Comparison, statements, checks<br/>and decisions, if those jobs ran"] --> job
  before["Earlier saved run"] --> job
  job --> rounds["One round for each contract"]
  job --> record["Run record<br/>with the uncovered claims"]
  job --> next["next-run.toml"]
  next -. "Copied into the settings" .-> later["Later run"]
```

## Where each claim is saved

Every claim of the run is saved in exactly one place. The job fails if one is missing, is there twice, or
differs from the claim set.

| Claim | Saved in |
| --- | --- |
| Belongs to a contract that has a model | The round of that contract. |
| No contract covers it | The uncovered claims of the run record, as `undecided`. |
| Its contract got no model in this run | The uncovered claims, as `undecided`. The result names the contract. |
| Its code is gone (`code_removed`) or cannot be traced (`undecided`) | The round of the contract it was in before. If that contract has no round now, or its round is about another build of the code, the uncovered claims. |

A claim that is now saved in another place than in the earlier run is listed under `moves` in both places,
with the reason. It keeps its history and is decided again from the start.

**If a contract gets no model in one run, all of its claims are decided again in the next run that has
one.** Nothing is lost, but the work is repeated. To avoid that, fix the cause and start the next run from
the earlier saved run instead of this one.

A claim of the earlier run can end only with a recorded reason. No job records such a reason yet, so a
claim that is neither followed nor kept fails this job.

## Starting the next run from this one

Copy everything in `next-run.toml` into `[jobs.job_lean_model_generation.settings]`. It names the run
record and every round with their SHA-256. All entries belong together: the next run refuses a round without
its run record, or a run record without all of its rounds.

Nothing looks for the latest run. Without these settings a run starts from zero.

The paths name the attempt that wrote them, so a rerun of this job does not change what they mean. Keep that
run folder for as long as a later run may start from it.

## What later jobs may show to an agent

A later agent must not learn how an earlier search ended, because that would steer its answer. The run
record therefore only counts the gaps of other jobs and leaves out their text, and the round items and tool
output of `job_lean_determination` stay with that job.

Two fields of a saved round can still say it: `detail` of a fact proof and `explanation` of a result. They are
kept because reuse needs the whole document. No job puts them in a prompt, and none may.

## Settings

| Setting | Meaning |
| --- | --- |
| `enabled` | Off by default. |

Which run this one continues from is a setting of
[`job_lean_model_generation`](job_lean_model_generation.md#settings), and all Lean jobs read it there.

## Published files

| Artifact | Files |
| --- | --- |
| `lean_run_record` | `run.json`, and the documents and proof sources of the uncovered claims in `documents/` and `sources/` |
| `lean_round_bundle` | `<contract>/bundle.json`, with its documents and proof sources in `documents/` and `sources/` |
| `lean_maintenance_round` | `<contract>.json`: what was kept or done again in that round, and what it cost |
| `lean_next_run_settings` | `next-run.toml` |

`run.json` names every other file by its SHA-256, directly or through a `bundle.json`. Changing any of them
makes the next run refuse it.

These files describe findings. They are run output and must not be committed.

A job of the same run reads them with `published_run(context)` from `job_lean_round_record/records.py`, which
checks the record and all rounds against each other.

## Gaps

`complete` in `run.json` is true only when every Lean job ended without a gap, every contract has a round, and
no claim is undecided because a tool failed. Many useful runs are not complete, for example because one
function could not be compared. `complete` says nothing about how many claims are decided.

A run that is not complete is still saved, and the job ends `COMPLETED_WITH_GAPS`:

| Gap | Scope | Cause | What to do |
| --- | --- | --- | --- |
| `INPUT_UNAVAILABLE` | A job | That job did not run, failed, or reported gaps of its own. | Read the gaps of that job. |
| `INPUT_UNAVAILABLE` | A contract | It got no model, so it has no round. | Fix the reason that is given and rerun `job_lean_model_generation` and the jobs after it. |
| `PRODUCER_REPORTED_GAP` | `claims` | Claims are undecided because a tool failed or stopped. | They are decided again in the next round. |

It is not saved at all, and the job fails, when a later run could not rely on it:

| Message | What to do |
| --- | --- |
| `published no claims` | Fix `job_lean_claim_intake`. |
| `did not finish: it left no summary.json` | Fix `job_lean_model_generation`. The contracts of the run are unknown without it. |
| `no build of the target was measured` | Fix the build. A later run could not tell what changed since. |
| `an earlier run is configured, but no contract is for this target` | Check `target` and `contracts_dir`, or remove the earlier run from the settings. |
| Anything about a document that is missing, was made for another version, or belongs to another claim set | The outputs of the Lean jobs do not belong together. Rerun them from the first one that is wrong. |

A later run can still start from the earlier saved run in all of these cases.

## Acceptance

1. **A. Inputs:** Compare the hashes of the claim set and the inventories in `run.json` with the files that
   `job_lean_claim_intake` and `job_lean_model_generation` published.
2. **B. Independent comparison:** Count the claims in the claim set, in each bundle and in the uncovered
   claims. The parts add up to the whole. Pick some claims and compare their saved results with those of
   `job_lean_determination`.
3. **C. Gaps:** Every contract of the run has a bundle or a gap. Every Lean job that failed, did not run or left
   gaps is listed under `jobs` in `run.json`.
4. **D. Baseline:** For a run that continues another, look up some earlier claims, including removed ones.
   Each is still there, or has a successor that names it. Compare the cost and the counts of kept and new
   records with the earlier run.

## Resume and invalidation

The runtime reuses or reruns the whole job. The same inputs give the same rounds with the same hashes. Only the
paths in `next-run.toml` differ, because each attempt names its own folder. When any Lean job runs again, this
job has to run again too. A later run that already started from the older files is not affected.

<!-- generated:begin job=job_lean_round_record -->
<!-- generated:end -->
