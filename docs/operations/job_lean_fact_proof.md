---
title: "Proving facts about objects with Lean"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_lean_fact_proof"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Proving facts about objects with Lean

## Purpose

Some claims can only be decided if the code keeps something true about an object, for example "a buffer
never counts more than four packets". `job_lean_fact_proof` proves each of these facts once, before
[the determination job](job_lean_determination.md) decides the claims that rest on them. It decides no
claim itself.

It is a job of its own because it can take many hours. When the decisions about claims fail or are
repeated, the finished proofs stay.

A fact without a proof is not evidence of a bug. The claims that rest on it stay undecided with
`internal_fact_not_proved`.

The job is off by default. Turn it on together with `job_lean_determination`. Before you switch it on, set up [the Lean fleet and a contract](job_lean_model_generation.md#before-you-switch-the-lean-jobs-on): `APPSEC_REVIEW_LEAN_FLEET`,
and the same `tool-lean` image on every server. A Windows MSBuild build has no LLVM IR, so nothing is published for it.
It publishes
`NOT_APPLICABLE` when `job_lean_model_generation` published no component contract. No step waits for a
person.

## Process

### `publish`

The job has one step, `publish.facts`.

1. **Which facts:** Every fact that a claim still to be decided rests on, for all component contracts. A
   fact has one statement for each function that could break it. A fact that no longer matters is not
   proved.
2. **Earlier rounds:** An earlier proof counts again without any work if its statement, model, checker and
   lemma library are unchanged. If only the model, the checker or the library changed, the old proof is
   checked again. A fact that could not be proved is tried again only if something about the search has
   changed, or if a failure or a limit had stopped it.
3. **Order:** The facts that most claims rest on come first.
4. **Search for a counterexample:** Lean runs the statement on many inputs. If one of them breaks it, a
   proof is impossible and none is tried.
5. **Proof search:** A model writes the proof in small pieces and the proof checker examines it, as
   described under [How a proof is made](job_lean_determination.md#how-a-proof-is-made).
6. **Lemmas for the next job:** Lemmas about functions that compiled are published. The determination job
   compiles them again and offers them to its own proofs.

Some facts can't help to refute a claim, so they aren't tried for one:

- Facts that rest on a description which
  [a real call contradicted](job_lean_determination.md#descriptions-that-a-real-call-contradicted).
- Facts about a function whose model was
  [contradicted by the compiled code](job_lean_determination.md#models-that-the-compiled-code-contradicted) in an
  earlier round. If the determination job finds this only later in the same run, it withdraws what rests on the fact.

## Dataflow

```mermaid
flowchart LR
  claims["job_lean_claim_intake<br/>claims"] --> job["job_lean_fact_proof"]
  models["job_lean_model_generation<br/>models, contracts, inventory"] --> job
  compared["job_lean_correspondence<br/>model compared with compiled code"] --> job
  frozen["job_lean_proposition_freeze<br/>statements"] --> job
  checked["job_lean_statement_check<br/>answers about statements"] --> job
  saved["Saved earlier rounds<br/>facts and their proofs"] --> job
  job --> facts["Facts with their proofs"]
  job --> lemmas["Lemmas about functions"]
  facts --> decide["job_lean_determination"]
  lemmas --> decide
  facts --> record["job_lean_round_record"]
```

## Model usage

The job uses the same role (`lean_proof_writer`), skill (`lean-proof-search`), model and limits as the
determination job, and the same fixed text in the system part of the request. Each fact gets its own session. The model sees the statement of the fact, the Lean model
and the checker's errors. It is not told which claims rest on the fact, and it is never shown where a claim
came from or what other tools said about it. See
[Model usage](job_lean_determination.md#model-usage) of the determination job.

## Settings

| Setting | Meaning |
| --- | --- |
| `enabled` | Off by default. |
| `workers` | Facts that are worked on at the same time. |
| `total_seconds` | When this time is over, facts that have not started stay unproved in this run. The default is 4 hours. The profiles for real runs give each of the two jobs 12 hours. |

The model, its limits, the tries and the time for each proof are settings of
[`job_lean_determination`](job_lean_determination.md#settings), so that both jobs search alike. Any other
key here is refused.

## Published files

| Artifact | Files |
| --- | --- |
| `lean_fact_statement` | Each fact that a claim rests on, as a Lean statement about one function |
| `lean_fact_proof` | For each of them the record of its proof, or of why there is none |
| `lean_fact_proof_source` | The Lean text of every proof that a record names, one file for each module |
| `lean_fact_lemmas` | One file for each component with the lemmas about its functions that compiled, and the functions for which none could be proved. They are no evidence |
| `lean_fact_round_items` | One file for the run: every fact with its steps, time and model use |
| `lean_fact_tool_io` | Model requests and answers, every compiled group of lemmas, checker output, container receipts. Protected |

The models are not compiled again, see [Compiled models](job_lean_determination.md#compiled-models).

The steps and costs in `lean-fact-round-items.json` have the same form as those of the determination job, see
[Reading time and cost](job_lean_determination.md#reading-time-and-cost). A fact belongs to no single
component, so its row says which contract it was worked on for.

## Gaps

The job ends with gaps that name each fact that a failure or a limit left open.

- **A model call, a proof check or a container fails:** Only that fact is affected and the job goes on.
- **`total_seconds` is over:** The job stops asking, keeps everything that is finished and publishes. The
  next run continues with the rest.
- **A record of an earlier job is missing or can't be read:** The gap names it. What this job does then is
  described on the [page of `job_lean_determination`](job_lean_determination.md#gaps), which reads the same records.
- **The Lean image cannot be started at all:** The job fails.

A fact that has a counterexample, or for which the writer found no proof, is not a gap. Its record says why.

## Acceptance

1. **A. Inputs:** Each record names its statement, model, checker and lemma library by hash. Compare them
   with the accepted outputs of `job_lean_model_generation`.
2. **B. Independent comparison:** For each proved fact, find the modules of its proof in
   `lean_fact_proof_source` and check them again, in the listed order, with the Lean image. For each fact
   that a refuted claim names, find its proof here.
3. **C. Gaps:** Compare the gaps with the facts whose record says `unfinished`.
4. **D. Baseline:** Keep `lean-fact-round-items.json` of the accepted run. Compare the number of proved
   facts, the time and the model use with the next run. A run of unchanged code proves nothing again.

## Resume and invalidation

An interrupted job starts over as a whole in a new attempt, like every other job. All components share one
attempt, because the runtime gives a job one attempt for all its parts. A finished job is reused while its
inputs, settings and [code](recovery-repair.md#lean-jobs-repeat-when-their-code-changes) stay the same, also when
only the determination job is repeated.

The search settings belong to `job_lean_determination`, so changing them does not make the runtime repeat
this job. Restart from this job to try the unproved facts with the new settings.

A new run takes over the facts of an earlier round that still hold, as described under
[Process](#process). They come from the saved round that `job_lean_model_generation` names, not from an
earlier attempt.

<!-- generated:begin job=job_lean_fact_proof -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

Prove what the code keeps true about its objects, once for all the claims that rest on it.

Job: `job_lean_fact_proof`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `publish` | `publish.facts` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_lean_determination/stage.py#L167) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_lean_claim_intake` | `lean_claim_set` | `appsec-review/lean-claim-set/1` | current_out | required | reject |
| `job_lean_model_generation` | `lean_component_contract` | `appsec-review/lean-component-contract/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_snapshot_inventory` | `appsec-review/lean-snapshot-inventory/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_manifest` | `appsec-review/lean-model-manifest/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_package` | `appsec-review/lean-source/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_generation_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_lean_correspondence` | `lean_function_correspondence` | `appsec-review/lean-function-correspondence/1` | current_out | optional | gap |
| `job_lean_correspondence` | `lean_correspondence_round_items` | `appsec-review/lean-correspondence-round-items/1` | current_out | optional | gap |
| `job_lean_correspondence` | `lean_comparison_disagreement` | `appsec-review/lean-model-disagreement/1` | current_out | optional | gap |
| `job_lean_correspondence` | `lean_description_tests` | `appsec-review/lean-description-tests/1` | current_out | optional | gap |
| `job_lean_proposition_freeze` | `lean_frozen_proposition` | `appsec-review/lean-frozen-proposition/1` | current_out | optional | gap |
| `job_lean_proposition_freeze` | `lean_unfrozen_result` | `appsec-review/lean-determination-result/1` | current_out | optional | gap |
| `job_lean_statement_check` | `lean_statement_check` | `appsec-review/lean-statement-check/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `lean_fact_lemmas` | `publish` | `appsec-review/lean-fact-lemmas/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_fact_proof` | `publish` | `appsec-review/lean-fact-proof/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_fact_proof_source` | `publish` | `appsec-review/lean-proof-source/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_fact_round_items` | `publish` | `appsec-review/lean-fact-round-items/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_fact_statement` | `publish` | `appsec-review/lean-fact-statement/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_fact_tool_io` | `state` | `appsec-review/container-execution/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_lean_determination/test_contract.py`<br>`tests/unit/job_lean_determination/test_facts.py`<br>`tests/unit/job_lean_determination/test_shared_facts.py`<br>`tests/unit/job_lean_determination/test_two_jobs.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_lean_correspondence`, `job_lean_statement_check`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_lean_fact_proof"]
  producer0["job_lean_claim_intake"]
  input0["lean_claim_set"]
  input_schema0["appsec-review/lean-claim-set/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_lean_model_generation"]
  input1["lean_component_contract"]
  input_schema1["appsec-review/lean-component-contract/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_lean_model_generation"]
  input2["lean_snapshot_inventory"]
  input_schema2["appsec-review/lean-snapshot-inventory/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_lean_model_generation"]
  input3["lean_model_manifest"]
  input_schema3["appsec-review/lean-model-manifest/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_lean_model_generation"]
  input4["lean_model_package"]
  input_schema4["appsec-review/lean-source/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_lean_model_generation"]
  input5["lean_model_generation_tool_io"]
  input_schema5["appsec-review/container-execution/1"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_lean_correspondence"]
  input6["lean_function_correspondence"]
  input_schema6["appsec-review/lean-function-correspondence/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_lean_correspondence"]
  input7["lean_correspondence_round_items"]
  input_schema7["appsec-review/lean-correspondence-round-items/1"]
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
  producer10["job_lean_proposition_freeze"]
  input10["lean_frozen_proposition"]
  input_schema10["appsec-review/lean-frozen-proposition/1"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_lean_proposition_freeze"]
  input11["lean_unfrozen_result"]
  input_schema11["appsec-review/lean-determination-result/1"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_lean_statement_check"]
  input12["lean_statement_check"]
  input_schema12["appsec-review/lean-statement-check/1"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  output0["lean_fact_lemmas"]
  output_schema0["appsec-review/lean-fact-lemmas/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["lean_fact_proof"]
  output_schema1["appsec-review/lean-fact-proof/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["lean_fact_proof_source"]
  output_schema2["appsec-review/lean-proof-source/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["lean_fact_round_items"]
  output_schema3["appsec-review/lean-fact-round-items/1"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["lean_fact_statement"]
  output_schema4["appsec-review/lean-fact-statement/1"]
  job --> output4
  output4 -. schema .-> output_schema4
  output5["lean_fact_tool_io"]
  output_schema5["appsec-review/container-execution/1"]
  job --> output5
  output5 -. schema .-> output_schema5
```

<!-- generated:end -->
