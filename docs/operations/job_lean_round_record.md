---
title: "Saving a finished round of Lean decisions"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_lean_round_record"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Saving a finished round of Lean decisions

## Purpose

`job_lean_round_record` saves what a run found out about each claim, and everything a later run needs to
tell which of it still holds after the code changes. It runs last of the Lean jobs. It has no agent, runs
no tool and changes no decision.

It is off by default and needs `job_lean_claim_intake` and `job_lean_model_generation` enabled. The latter runs only
with [the Lean fleet](job_lean_model_generation.md#before-you-switch-the-lean-jobs-on) (`APPSEC_REVIEW_LEAN_FLEET`). The other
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
   write the files, and read them back with the checks a later run makes. Every round has its own copy of
   the inventory. Each copy is compared with its digest, but equal copies are parsed only once.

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
record and every round with their SHA-256. These entries belong together: the next run refuses a round without
its run record, or a run record without all of its rounds.

It also names the models that this run compiled, as `previous_models`. The next run then compiles only what
changed. This entry can be left out, and the folder can be gone: the next run then takes longer and has the same results.

Nothing looks for the latest run. Without these settings a run starts from zero.

The paths name the attempt that wrote them, so a rerun of this job does not change what they mean. Keep that
run folder for as long as a later run may start from it.

## What later jobs may show to an agent

A later agent must not learn how an earlier search ended, because that would steer its answer. The run
record therefore only counts the gaps of other jobs and leaves out their text, and the round items and tool
output of `job_lean_fact_proof` and `job_lean_determination` stay with those jobs.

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
| `lean_round_bundle` | `<contract>/bundle.json`, with its documents and proof sources in `documents/` and `sources/`. The documents include `lean_description_tests`: what the comparison found about the contract's assumptions, which it does not test again for an unchanged function. They also include every `lean_broken_description`: where the search for a failing input saw a real call break one. `kept_description_tests` in `bundle.json` lists records of earlier rounds, of any contract, whose contradictions still count. They stay even while no function uses the description, because a later round can use it again. The documents also include every `lean_model_disagreement` and `lean_comparison_disagreement`: where a search or the comparison showed that a model is wrong. `kept_disagreements` lists all of earlier rounds, of any contract. They stay even after a comparison agreed, because that says nothing about the next model. `clearances` lists the functions for which a comparison of this round ended such a difference while the code was as recorded, and `kept_clearances` those of earlier rounds. [What that is good for](job_lean_determination.md#models-that-the-compiled-code-contradicted) |
| `lean_maintenance_round` | `<contract>.json`: what was kept or done again in that round, and what it cost |
| `lean_next_run_settings` | `next-run.toml` |

`run.json` names every other file by its SHA-256, directly or through a `bundle.json`. Changing any of them
makes the next run refuse it.

These files describe findings. They are run output and must not be committed.

A job of the same run reads them with `published_run(context)` from `job_lean_round_record/records.py`, which
checks the record and all rounds against each other.

## Gaps

`complete` in `run.json` is true only when every Lean job ended without a gap, every contract has a round, most
files of every build compiled, and no claim is undecided because a tool failed or a limit ended the work on it. Many useful runs are not complete, for example because one
function could not be compared. `complete` says nothing about how many claims are decided.

`builds` in `run.json` gives the number of files of each build profile and how many of them could not be read. If
that is more than half, the build itself went wrong. The claims are then undecided for that reason, and the run
should not be used to judge how well the process works.

A run that is not complete is still saved if at least one contract has a round, and the job ends
`COMPLETED_WITH_GAPS`. These gaps are listed but not retryable, so a resume does not save a second round over
the same decisions.

**If no contract got a model, nothing was judged and nothing is saved.** The job then ends
`COMPLETED_WITH_GAPS` with one gap for each contract and writes no `run.json`. If the run continues an earlier
one, the next run can still start from that earlier saved run: leave its settings as they are. The report of
the run says the same. The job does not ask for a retry. `job_lean_model_generation` does that itself when a
tool or the host failed, and a resume then runs this job again too.

It ends the same way if the run found no contract for the target and either of these is true:

- A contract file could not be read. That file may be the one for this target.
- The run continues an earlier one, whose claims are then not judged again.

If all files are readable, none is for this target and there is no earlier run, the job ends `NOT_APPLICABLE`.

| Gap | Scope | Cause | What to do |
| --- | --- | --- | --- |
| `INPUT_UNAVAILABLE` | A job | That job did not run, failed, or reported gaps of its own. | Read the gaps of that job. |
| `INPUT_UNAVAILABLE` | `contracts` | No contract is for this target, and a contract file could not be used. | Fix that file and rerun `job_lean_model_generation` and the jobs after it. |
| `INPUT_UNAVAILABLE` | `contracts` | An earlier run is configured, but no contract is for this target. | Check `target` and `contracts_dir`, or remove the earlier run from the settings. |
| `INPUT_UNAVAILABLE` | A build profile | More than half of its files did not compile. | Read the gap of `job_lean_model_generation` with `files did not compile`, and fix the build. |
| `INPUT_UNAVAILABLE` | A contract | It got no model, so it has no round. | Fix the reason that is given and rerun `job_lean_model_generation` and the jobs after it. |
| `PRODUCER_REPORTED_GAP` | `claims` | Claims are undecided because a tool failed or the time ran out. | They are decided again in the next round. |

The job refuses and saves nothing when a later run could not rely on the result:

| Message | What to do |
| --- | --- |
| `published no claims` | Fix `job_lean_claim_intake`. |
| `did not finish: it left no summary.json` | Fix `job_lean_model_generation`. The contracts of the run are unknown without it. |
| Anything about a document that is missing, was made for another version, or belongs to another claim set | The outputs of the Lean jobs do not belong together. Rerun them from the first one that is wrong. |

A later run can still start from the earlier saved run in all of these cases.

**Under Dagster a refusal does not end as `FAILED`.** The runtime tries the job a second time, as it does for
every job, and then ends it `COMPLETED_WITH_GAPS`, so the rest of the review goes on. The message is in the
one `PRODUCER_REPORTED_GAP` of the job. `lean_run_record` and `lean_round_bundle` are then empty folders, and
`next-run.toml` holds a placeholder instead of settings, so it cannot be used. The reports say that nothing
was saved. A resume repeats the job if one of the jobs before it ran again or if the code of this job was
repaired. In other cases, rerun it explicitly. A direct run with `appsec-review run` ends as `FAILED`.

## Acceptance

1. **A. Inputs:** Compare the hashes of the claim set and the inventories in `run.json` with the files that
   `job_lean_claim_intake` and `job_lean_model_generation` published.
2. **B. Independent comparison:** Count the claims in the claim set, in each bundle and in the uncovered
   claims. The parts add up to the whole. Pick some claims and compare their saved results with those of
   `job_lean_determination`, and some facts with those of `job_lean_fact_proof`.
3. **C. Gaps:** Every contract of the run has a bundle or a gap. Without any bundle there is no `run.json`. Every Lean job that failed, did not run or left
   gaps is listed under `jobs` in `run.json`.
4. **D. Baseline:** For a run that continues another, look up some earlier claims, including removed ones.
   Each is still there, or has a successor that names it. Compare the cost and the counts of kept and new
   records with the earlier run.

## Resume and invalidation

The runtime reuses or reruns the whole job. It reruns it when an input, a setting or its
[code](recovery-repair.md#lean-jobs-repeat-when-their-code-changes) has changed. The same inputs give the same rounds with the same hashes. Only the
paths in `next-run.toml` differ, because each attempt names its own folder. When any Lean job runs again, this
job has to run again too. A later run that already started from the older files is not affected.

<!-- generated:begin job=job_lean_round_record -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

Save the round of each component contract, and the claims no contract covers, so that a later run can continue from them.

Job: `job_lean_round_record`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `publish` | `publish.round_record` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_lean_round_record/job.py#L77) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_lean_claim_intake` | `lean_claim_intake` | `appsec-review/lean-claim-intake/1` | current_out | required | reject |
| `job_lean_claim_intake` | `lean_claim_set` | `appsec-review/lean-claim-set/1` | current_out | required | reject |
| `job_lean_model_generation` | `lean_component_contract` | `appsec-review/lean-component-contract/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_snapshot_inventory` | `appsec-review/lean-snapshot-inventory/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_manifest` | `appsec-review/lean-model-manifest/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_round_items` | `appsec-review/lean-model-round-items/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_generation_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_lean_correspondence` | `lean_function_correspondence` | `appsec-review/lean-function-correspondence/1` | current_out | optional | gap |
| `job_lean_correspondence` | `lean_comparison_disagreement` | `appsec-review/lean-model-disagreement/1` | current_out | optional | gap |
| `job_lean_correspondence` | `lean_description_tests` | `appsec-review/lean-description-tests/1` | current_out | optional | gap |
| `job_lean_correspondence` | `lean_correspondence_round_items` | `appsec-review/lean-correspondence-round-items/1` | current_out | optional | gap |
| `job_lean_proposition_freeze` | `lean_frozen_proposition` | `appsec-review/lean-frozen-proposition/1` | current_out | optional | gap |
| `job_lean_proposition_freeze` | `lean_unfrozen_result` | `appsec-review/lean-determination-result/1` | current_out | optional | gap |
| `job_lean_proposition_freeze` | `lean_freeze_round_items` | `appsec-review/lean-freeze-round-items/1` | current_out | optional | gap |
| `job_lean_statement_check` | `lean_statement_check` | `appsec-review/lean-statement-check/1` | current_out | optional | gap |
| `job_lean_statement_check` | `lean_statement_check_round_items` | `appsec-review/lean-statement-check-round-items/1` | current_out | optional | gap |
| `job_lean_fact_proof` | `lean_fact_statement` | `appsec-review/lean-fact-statement/1` | current_out | optional | gap |
| `job_lean_fact_proof` | `lean_fact_proof` | `appsec-review/lean-fact-proof/1` | current_out | optional | gap |
| `job_lean_fact_proof` | `lean_fact_proof_source` | `appsec-review/lean-proof-source/1` | current_out | optional | gap |
| `job_lean_fact_proof` | `lean_fact_round_items` | `appsec-review/lean-fact-round-items/1` | current_out | optional | gap |
| `job_lean_determination` | `lean_determination_result` | `appsec-review/lean-determination-result/1` | current_out | optional | gap |
| `job_lean_determination` | `lean_model_disagreement` | `appsec-review/lean-model-disagreement/1` | current_out | optional | gap |
| `job_lean_determination` | `lean_broken_description` | `appsec-review/lean-description-tests/1` | current_out | optional | gap |
| `job_lean_determination` | `lean_outside_answer_check` | `appsec-review/lean-statement-check/1` | current_out | optional | gap |
| `job_lean_determination` | `lean_proof_source` | `appsec-review/lean-proof-source/1` | current_out | optional | gap |
| `job_lean_determination` | `lean_determination_round_items` | `appsec-review/lean-determination-round-items/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `lean_maintenance_round` | `publish` | `appsec-review/lean-maintenance-round/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_next_run_settings` | `publish` | `appsec-review/lean-next-run-settings/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_round_bundle` | `publish` | `appsec-review/lean-round-bundle/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_run_record` | `publish` | `appsec-review/lean-run-record/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_lean_round_record/test_after_determination.py`<br>`tests/unit/job_lean_round_record/test_contract.py`<br>`tests/unit/job_lean_round_record/test_job.py`<br>`tests/unit/job_lean_round_record/test_records.py`<br>`tests/unit/lean_determination/test_run_record.py`<br>`tests/unit/lean_determination/test_uncovered_claims.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_lean_determination`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_lean_round_record"]
  producer0["job_lean_claim_intake"]
  input0["lean_claim_intake"]
  input_schema0["appsec-review/lean-claim-intake/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_lean_claim_intake"]
  input1["lean_claim_set"]
  input_schema1["appsec-review/lean-claim-set/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_lean_model_generation"]
  input2["lean_component_contract"]
  input_schema2["appsec-review/lean-component-contract/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_lean_model_generation"]
  input3["lean_snapshot_inventory"]
  input_schema3["appsec-review/lean-snapshot-inventory/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_lean_model_generation"]
  input4["lean_model_manifest"]
  input_schema4["appsec-review/lean-model-manifest/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_lean_model_generation"]
  input5["lean_model_round_items"]
  input_schema5["appsec-review/lean-model-round-items/1"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_lean_model_generation"]
  input6["lean_model_generation_tool_io"]
  input_schema6["appsec-review/container-execution/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_lean_correspondence"]
  input7["lean_function_correspondence"]
  input_schema7["appsec-review/lean-function-correspondence/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_lean_correspondence"]
  input8["lean_comparison_disagreement"]
  input_schema8["appsec-review/lean-model-disagreement/1"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_lean_correspondence"]
  input9["lean_description_tests"]
  input_schema9["appsec-review/lean-description-tests/1"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_lean_correspondence"]
  input10["lean_correspondence_round_items"]
  input_schema10["appsec-review/lean-correspondence-round-items/1"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_lean_proposition_freeze"]
  input11["lean_frozen_proposition"]
  input_schema11["appsec-review/lean-frozen-proposition/1"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_lean_proposition_freeze"]
  input12["lean_unfrozen_result"]
  input_schema12["appsec-review/lean-determination-result/1"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_lean_proposition_freeze"]
  input13["lean_freeze_round_items"]
  input_schema13["appsec-review/lean-freeze-round-items/1"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_lean_statement_check"]
  input14["lean_statement_check"]
  input_schema14["appsec-review/lean-statement-check/1"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_lean_statement_check"]
  input15["lean_statement_check_round_items"]
  input_schema15["appsec-review/lean-statement-check-round-items/1"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_lean_fact_proof"]
  input16["lean_fact_statement"]
  input_schema16["appsec-review/lean-fact-statement/1"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_lean_fact_proof"]
  input17["lean_fact_proof"]
  input_schema17["appsec-review/lean-fact-proof/1"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_lean_fact_proof"]
  input18["lean_fact_proof_source"]
  input_schema18["appsec-review/lean-proof-source/1"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_lean_fact_proof"]
  input19["lean_fact_round_items"]
  input_schema19["appsec-review/lean-fact-round-items/1"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_lean_determination"]
  input20["lean_determination_result"]
  input_schema20["appsec-review/lean-determination-result/1"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_lean_determination"]
  input21["lean_model_disagreement"]
  input_schema21["appsec-review/lean-model-disagreement/1"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_lean_determination"]
  input22["lean_broken_description"]
  input_schema22["appsec-review/lean-description-tests/1"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_lean_determination"]
  input23["lean_outside_answer_check"]
  input_schema23["appsec-review/lean-statement-check/1"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_lean_determination"]
  input24["lean_proof_source"]
  input_schema24["appsec-review/lean-proof-source/1"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_lean_determination"]
  input25["lean_determination_round_items"]
  input_schema25["appsec-review/lean-determination-round-items/1"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  output0["lean_maintenance_round"]
  output_schema0["appsec-review/lean-maintenance-round/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["lean_next_run_settings"]
  output_schema1["appsec-review/lean-next-run-settings/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["lean_round_bundle"]
  output_schema2["appsec-review/lean-round-bundle/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["lean_run_record"]
  output_schema3["appsec-review/lean-run-record/1"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->
