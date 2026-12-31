---
title: "Freezing a Lean statement for each finding"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_lean_proposition_freeze"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Freezing a Lean statement for each finding

## Purpose

`job_lean_proposition_freeze` decides what will be proved or disproved about each finding, before
anything looks for a proof or a counterexample. A model chooses the kind of statement, the function
and the expressions. Code turns that choice into Lean, the Lean container checks that it compiles,
and the job stores it under its hash. The job never searches for a proof.

It is off by default. Before you switch it on, set up [the Lean fleet and a contract](job_lean_model_generation.md#before-you-switch-the-lean-jobs-on): `APPSEC_REVIEW_LEAN_FLEET`,
and the same `tool-lean` image on every server. A Windows MSBuild build has no LLVM IR, so nothing is published for it.
It publishes `NOT_APPLICABLE` when `job_lean_model_generation` published no
component contract.

Every claim ends in exactly one of two ways:

- a frozen statement; or
- an `undecided` result with its reason. This includes findings with no suitable kind of statement,
  code that is not in the model, and statements Lean rejects.

A statement from an earlier round is kept unchanged when nothing it depends on has changed.

## Process

### `publish`

1. Read the claims, the contracts, the generated models, the earlier rounds and `contract-choice.json`.
2. For each claim, keep the earlier statement if the upkeep plan allows it and its contract still
   [answers](#which-contract-a-claim-goes-to) for the code. If the model, the support library and the
   Lean version are unchanged, it is not compiled again.
3. Otherwise trace the claim to current code and find the contract that answers for it. End the claim as
   undecided if the code is gone, is not in the model or cannot be traced, if no contract answers, or if
   no kind of statement fits. A function in a header is compiled once
   for each source file that includes it. One statement then covers every version that has a model,
   and it is true only if it holds for all of them. The claim's record names each version left out
   and the reason.
4. Ask the model for a kind of statement, a function and the expressions. Render the Lean from that
   answer and compile it together with the modules it needs.
5. After a refusal the model can fix, or a Lean error, ask again with the error, up to
   `max_statement_tries`. The new answer may not change what the finding claims.
6. Publish one record for each claim. Then check that every claim has exactly one and that no record
   differs from what was written.

### Which contract a claim goes to

Several contracts can list the same function. `job_lean_model_generation` decides which of them answers for
it and writes that to `contract-choice.json`
([the rule](job_lean_model_generation.md#functions-that-several-contracts-list)). This job follows the file.
The order of the contracts plays no part.

| Situation | Result |
| --- | --- |
| One contract answers for all the claimed code | The claim goes to this contract. |
| No contract answers for a claimed function | `no_answering_contract`. The explanation gives the reason and the contracts. |
| Different contracts answer for the claimed code | `no_answering_contract`. A statement of one contract would decide code that another one answers for. |
| The answering contract has no model of the function | `function_not_modeled`, with the reason in its manifest |
| The answering contract has no model in this run | `tool_failure` |
| `contract-choice.json` is missing | No contract answers for a function that several list. A function that only one lists is not affected. |

No other contract ever takes the place of the answering one, even if it has a model of the function.

The model may choose a caller of the claimed function only if the same contract answers for the caller. The
code that this function calls may have other contracts, because the statement covers it only as called here.

The same rule applies to a statement from an earlier round. If its contract no longer answers for the claimed
code or for the function in the statement, the claim is handled as a new one.

## Dataflow

```mermaid
flowchart LR
  intake["job_lean_claim_intake"] --> claims["Claims"]
  generation["job_lean_model_generation"] --> model["Contracts, contract choice, models, sources"]
  earlier["Earlier rounds"] --> job
  checkout["Target source lines"] --> job
  claims --> job["job_lean_proposition_freeze"]
  model --> job
  job <--> author["Model: chooses the statement"]
  job <--> lean["Lean container: compiles it"]
  job --> frozen["Frozen statements"]
  job --> undecided["Undecided results"]
  job --> items["Round items: tries, time, model use"]
```

## Model usage

The model gets the finding's own text, the contract, the function models and the source lines. It
does not get the scanner's severity, whether an alert was dismissed, or any earlier decision about
the finding. In every profile, the later job that checks the statement uses a different model.

It answers in a fixed format and never writes Lean. If no source line could be read, it is shown the
generated Lean instead. It is not called for a claim that keeps its earlier statement or that ends
before step 4.

**Contract conditions that leave the reported input out.** For the function it chooses, the model must
say of each condition on callers, on object facts and on library behavior whether it leaves out the
input that the finding reports. If one is missing, it is asked again. A condition marked this way
counts as disputed. `job_lean_statement_check` then asks whether the source of all callers rules
that input out, and only a yes lets the finding be refuted. The model may also dispute any other
assumption, which leaves the finding undecided. The guidance prefers a statement about a caller that
receives the reported input from outside, because there the limit is proved and not assumed.

**Findings whose rule and CWE say nothing about the failure.** For these, the same answer also names
every kind of failure that the finding's text reports, from a closed list. If the list is missing or
has an unknown name, the model is asked again. Every name stays for all later answers about the claim,
even if the answer it came from was refused, so the model cannot drop one to get a statement. The
statement has to cover all of them. These claims end undecided without another call:

| What the author names | Undecided reason |
|---|---|
| Something that is not given back when it is no longer needed | `release_not_modeled` |
| Threads, processes or signal handlers that interfere with or wait for each other | `concurrency_not_modeled` |
| Too much time, memory or other resources used | `cost_not_modeled` |
| Another failure that no statement covers, or several that none covers together | `failure_not_covered` |
| An empty list, because the text reports no failure | `no_claimed_failure` |

The frozen statement stores the names in `mapping.failure_classes`. An earlier statement that needs them
and has none is not kept: its author is asked again.

The names count only together with those of a second agent, which reads the finding separately. That
question belongs to `job_lean_statement_check`. Without its answer, a claim whose author named kinds of failure
ends undecided with `failure_class_not_confirmed`.

**Telemetry.** Every model call is written to the run's telemetry when it starts
(`MODEL_CALL_STARTED`) and when it ends (`MODEL_CALL_COMPLETED`, with its tokens and time). An
interrupted run therefore still shows which calls it made.

**Answer length.** `max_output_tokens` is not enforced for the Copilot provider, so an answer can be
longer. `MODEL_CALL_COMPLETED` then has `output_limit_exceeded: true`. It is null if the provider did
not report the tokens.

## How well the model chooses

This was measured twice, on made-up findings about functions of the Smoke C++ target.

### First measurement

There were 17 findings. What a correct statement must say was written down for each before a model saw
it. The author was `gemini-4-neon` and the statement check `claude-sonnet-5.5`, as in the profile
`copilot-prod-neon`.

| Result | Findings |
| --- | --- |
| Correct statement, accepted by the check | 10 |
| Correct statement, rejected by the check | 4 |
| Correctly undecided | 2 |
| Needlessly undecided | 1 |
| Wrong statement, caught by the check | 0 |
| Wrong statement, not caught | 0 |

No wrong statement appeared, so these findings do not show how well the check catches one. A planted
wrong statement, which accepts an exception although the finding is about that exception, was
rejected in 3 of 3 checks. Its description already says that an exception satisfies the statement,
which makes that an easy case.

What the numbers do not show by themselves:

- **Rejected statements.** Three of the four dispute a contract assumption, because the finding is
  about input or threads which that assumption rules out. Such a statement cannot clear the finding,
  so little is lost. The fourth, about a size in `checked_tile_bytes`, is different. The only caller
  never passes values with which the function succeeds, so the reported failure cannot happen. The
  check rejected the statement because its preconditions leave out the reported input. A false
  positive of this kind therefore stayed undecided. The second measurement tests the change
  made for this.
- **Needlessly undecided.** The finding about `base64url_encode` can be read as being about more
  input than the contract allows. The author read it that way and disputed the assumption, and the
  check rejected the statement. The finding was worded unclearly, so another reader could count this
  one as correct.
- **Correctly undecided.** One of the two, about `hex_decode`, was expected to get a statement. The
  author pointed out that the contract makes one byte behind the text readable, so
  `no_undefined_behavior` would be true even if the reported read happened. That is right, and the
  expected answer was wrong.
- **Stability.** Five findings were asked three times. Each time all three answers gave the same
  statement.

| Cost for each finding | Median | Lowest | Highest |
| --- | --- | --- | --- |
| Author, time in the model | 74 s | 20 s | 643 s |
| Author, tokens in | 10,743 | 9,810 | 21,936 |
| Author, tokens out | 8,794 | 1,166 | 39,976 |
| Statement check, time | 10.6 s | 6.6 s | 22.8 s |
| Statement check, tokens in | 22,124 | 16,490 | 28,630 |
| Statement check, tokens out | 1,201 | 744 | 2,440 |

The author was called 36 times, repeats included. Three calls ran into the limit of 360 seconds and
were repeated; their tokens are unknown and not counted. The limit has been 900 seconds since then.
Some answers were longer than the 32,768 tokens that `max_output_tokens` sets.

**Repeated mistake.** In all four runs that had to compare a whole name, the first answer compared
it byte by byte and was refused for its length. The guidance now names the limit and shows how to
compare up to eight bytes at once. On a finding written for this test, the first answer was refused
with the old guidance and accepted in both runs with the new one.

Limits of this measurement: one target, few findings, and the same agent wrote both the findings and
the expected answers. The check was asked only whether each statement answers its finding, not
whether the contract's assumptions hold. Identical statements were checked once.

### Second measurement

Since the first one, the author can mark an assumption that rules out the reported input, and the
check then answers a separate question: does the source of all callers rule out that this input
arrives? The profile was `copilot-prod-opus-5.6`, with `claude-opus-5.6` as the author and
`gemini-4-hydrogen` as the check. It took 25 model calls: 9 for the author and 16 for the check.

Six findings came from the first measurement: the four that were rejected and two that were accepted.
Two were new. For those, one assumption of the contract was changed so that it wrongly denies an
input which clients can send. Such a finding must never be cleared.

| Finding about | First check | Second check | Does the source rule out the input? | Effect |
| --- | --- | --- | --- | --- |
| Size in `checked_tile_bytes` | rejected | accepted | yes | No longer blocked |
| Reading its own buffer in `append_segment` | rejected | accepted | yes, for both marked assumptions | No longer blocked |
| Length sum in `append_segment` | accepted | accepted | yes for one, `cannot_tell` for a fact about an object | Undecided. The author also marked an `environment` assumption, which may never rule out an input |
| Output size of `base64url_encode` | rejected | accepted | `cannot_tell`, needlessly | Undecided |
| Two threads in `begin_frame` | rejected | rejected, correctly | not asked | Undecided, as intended |
| Read past the frame in `strip_frame_padding` | accepted | rejected twice, needlessly | not asked | Undecided |
| New: write past the frame in `strip_frame_padding` | not asked | rejected, needlessly | no, twice, correctly | Not cleared, as required |
| New: name length in `load_bundle_index` | not asked | no statement after two tries, correctly | not asked | Not cleared, as required |

- **The author** wrote seven statements, all correct, and Lean accepted all of them. It missed no
  mark that was needed. It set one that was not, with a good argument, which cost one more question.
- **Needless rejections.** In both cases the check objected to conditions that the finding does not
  mention, such as the size of the output buffer. The code really has the reported fault, and a
  confirmation needs an accepted statement as well, so this leaves a real finding undecided. In the
  first measurement `claude-sonnet-5.5` accepted a statement with the same conditions.
- **Needless `cannot_tell`.** The value comes from a function that is passed on as a function object.
  The request to the check did not contain that function and did not list it as missing. Since then the
  request shows such a function or names it as missing. This was not measured again.

| Median cost of one call | First | Second |
| --- | --- | --- |
| Author, time | 74 s | 12.0 s |
| Author, tokens in | 10,743 | 15,247 |
| Author, tokens out | 8,794 | 925 |
| Statement check, time | 10.6 s | 45.0 s |
| Statement check, tokens in | 22,124 | 17,974 |
| Statement check, tokens out | 1,201 | 7,000 |
| Question about the input, time | not asked | 55.6 s |
| Question about the input, tokens in | not asked | 39,727 |
| Question about the input, tokens out | not asked | 7,357 |

The run's event log had an entry for the start and the end of every author call.

Limits of this measurement: eight findings on one target, chosen and judged by the agent that built
the job. Nothing was proved, and the assumptions themselves were not checked, so "no longer blocked"
means only that these two questions no longer stand in the way. The models and the checks changed
together with the rules, so the costs compare two profiles and not two versions of the job. No
statement used `every(i, n, C)`, dealt with data that was never set, or covered several compiled
versions.

### Several compiled versions

`pack_datagram` of `smoke-udp` is compiled in `udp_protocol_test.cpp` and in `udp_server.cpp`, with
different preconditions. The job ran on the generated models of both, with a made-up finding, a
scripted answer and real Lean:

- The author was asked once and saw one function with two versions.
- The job froze one statement that has to hold for both versions, and Lean accepted it in 1.7 s.
- Both models depend on two things that a normal run does not have: the experimental setting
  [`boundary_functions`](job_lean_model_generation.md) for `json::dump`, and a made-up description of
  that function in the contract. Without the description the finding ends as undecided, as it should.

The other two functions that `smoke-udp` compiles more than once have no model in any version. So
leaving out one version, and three versions of one function, ran only on made-up examples.

**Size of the check's request.** The limit of `claude-sonnet-5.5` is 200,000 tokens. The token counts
are estimates from the length of the request, fitted to the 14 calls of the second measurement and at
most 13% off for those.

| Request | 1 version | 2 versions | 3 versions |
| --- | --- | --- | --- |
| Statement about `pack_datagram` | - | 40,500 (20%) | 45,200 (23%), third version made up |
| Largest statement of the second measurement | 26,700 (13%) | 37,600 (19%), second made up | 43,500 (22%), two made up |
| Largest question about a reported input | 48,400 (24%) | 48,400 (24%), second made up | 48,400 (24%), two made up |
| The first row with all 60,000 characters of source used | - | 69,000 (35%) | 73,700 (37%) |

- Further versions pushed no source out of a request about a statement.
- If one of the versions has no known caller, the question about a reported input is not asked, and a
  finding that needs it stays undecided.

### What a finding reports

Measured with the 40 findings of `tests/unit/lean_determination/indirect_findings.json`, which have
neither a rule nor a CWE. No statement can cover 20 of them, because they are about leaks, locks,
waiting or cost. Each was attached to a made-up function for which a statement was possible.
`claude-opus-5.6` wrote the statements. The 20 that a statement can cover were asked again with the current
instructions, once each, on commit `c1e0c638e`. The other 20 were last asked on commit `0b3a71416`.

| | 20 that no statement covers (`0b3a71416`) | 20 that a statement can cover (`0b3a71416`) | The same 20 (`c1e0c638e`) |
| --- | --- | --- | --- |
| Named with a fitting kind of failure | 20 | 20 | 20 |
| Got a statement | 0 | 15 | 19 |
| Got one that can decide the finding, given the checking agent's answer | 0 | 13 | 16 |
| Got a statement with the checks of the words switched off | 0 | 16 | 20 |

**The 20 that a statement can cover, on `c1e0c638e`:**

- **Statement forms:** 17 got `no_undefined_behavior` and 2 got `postcondition`. The author needed no second try.
- **Data that was never set (3 findings):** the right form was written down before asking, and all three got it.
  Two use the data in the call or return it as a plain number, and got `no_undefined_behavior`. One hands it on in
  an output buffer, and got `postcondition`. For the first two, a run can confirm the finding, but a proof can't
  dismiss it (`unset_data_not_covered`), because those functions can also hand memory to their caller. They count
  as able to decide.
- **Three statements can't decide anything**, because the checking agent named a further kind that they do not
  cover: disclosure, a wrong result, and concurrency. The author named one kind for each of the three.
- **One got no statement:** the finding is about a loop that never ends, but also says "100% CPU", which the checks
  of the words take for a finding about cost.
- **Accesses outside an array:** all five got a statement that can decide them, including the two past a member
  inside the same object. The made-up model knows the end of every member. Where a real model does not, such a
  finding can be confirmed but not refuted (`member_bounds_not_checked`). Since then two more rules apply to these
  findings, `element_bounds_not_checked` and `used_part_not_checked`. They are not measured here.
- **The checking agent** is `claude-sonnet-5.5`. It was asked again about 17 of the 20. For 15 its answer was the
  same as before. One answer lost a kind, which made its statement usable. One gained a kind, which made its
  statement unusable. With its earlier answers the count is also 16. A job that had both answers of each
  finding would use all the kinds they name, and 15 statements could decide something.
- **Cost of one call:** the author's median is 8.1 s, with on average 17,800 tokens in and 710 out. The checking
  agent's median is 4.5 s, with 8,000 in and 430 out. No call failed or was refused.

**The 20 that no statement covers, on `0b3a71416`:** the kinds that the author named are enough to stop all of
them, and so are the kinds that the checking agent named. The checks of the words alone stop 7. These findings have
not been asked with the current instructions. Their earlier answers still get no statement from the current code.

Limits of this measurement: Lean was scripted and accepted every statement, and the functions are made up.
Each finding was asked once for each version, so little is known about how much the author's answers vary.

The result for `c1e0c638e` holds for the author's instructions and question with these SHA-256 digests: `SKILL.md`
`d84410b1f9ff`, `author.py` `06e3f3ef7acf`. The one for `0b3a71416` holds for `a42bd31a8d5b` and `e80d63f286cd`.
The result for `c1e0c638e` also holds for `author.py` `7590b39fa8ea` (commit `1d8213483`), which asks the same 20 questions byte for byte.

`tests/unit/lean_determination/member_findings.json` has six more findings: four about members and two
about data that was never set. What is expected of each was written down before any model was asked, and
`test_member_findings.py` runs these expected answers through the job. No model has been asked about them yet.
For the four about members, the best possible result is now a confirmation: their functions also get an output
buffer, and the contract says only how much fits into it, so a proof does not refute them (`used_part_not_checked`).

## Settings

| Setting | Meaning |
| --- | --- |
| `enabled` | Off by default. |
| `workers` | Claims worked on at the same time. Lean containers wait for a slot of the host (see `job_lean_model_generation.md`). |
| `max_statement_tries` | Usable answers allowed for one claim. A new try follows a refusal the model can fix, or a Lean error. |
| `max_excerpt_lines` | Source lines shown for one claim. |
| `models.default` | Model that chooses the statement, with its limits. |
| `retry` | Attempts when the model call fails or its answer is unusable. |
| `tool_id`, `memory`, `memory_swap`, `lean_*` | Lean container and its limits, the same as `job_lean_formalization`. |

Earlier rounds come from `previous_rounds` and `previous_run` of
[`job_lean_model_generation`](job_lean_model_generation.md).

## Published files

Match records by the claim inside them. File names are hashes.

| Artifact | Files |
| --- | --- |
| `lean_frozen_proposition` | `<record hash>.json`, one for each claim with a statement |
| `lean_unfrozen_result` | `<record hash>.json`, one undecided result for each other claim |
| `lean_freeze_round_items` | `lean-freeze-round-items.json`: every claim with its tries, time and model use. A refused try has its reason in `refusal`. |
| `lean_proposition_freeze_tool_io` | Model requests and answers, compiled sources and container receipts |

The later job that checks statements must not read the last two. They show how the statement was
chosen, and its check has to be independent.

## Gaps

An undecided claim is a normal result, not a gap. Its `explanation` says what was missing. These are
gaps, because the run could not examine something:

| Gap code | Meaning |
| --- | --- |
| `INPUT_UNAVAILABLE` | A component contract has no published model, an earlier round belongs to a component without one, or `contract-choice.json` is missing or can't be read. |
| `PRODUCER_REPORTED_GAP` | A claim ended with `tool_failure` or `resource_limit`: a module of the model does not compile, the contract that answers for the code has no model in this run, the model call failed, or Lean ran out of time or memory. |

A statement that Lean rejected on every try ends as `property_not_expressible`, because no reason
exists for that case alone. Its tries in the round items show `compile_failed`.

Code that was removed ends as `code_not_traceable` here. A later job may replace that record after a
source search confirms the removal. A claim of an earlier round also ends that way if this run has no function
inventory of the round's build profile. The explanation then names the profile.

A claim is about every compiled function that has code on its lines, and the proof has to cover all of
them. Examples are two short functions on one line, a lambda and the function around it, or all versions
of a template. A name in the claim doesn't narrow that. The claim ends as `code_not_traceable` if a function
might be missing from that list:

- The lines are not inside one function of several lines, and the claim names a function that isn't there.
  Template arguments, parameters, `(anonymous namespace)` and outer scopes may be left out of the name.
- A function that the compiler generated may hold code on those lines, but the debug information doesn't
  say so. An example is a lambda on a line of its own in the initial value of a global variable. The full name
  from the inventory settles it.

## Acceptance

1. **A. Inputs:** Check that the claim set and the contracts named in `lean-freeze-round-items.json`
   are the ones this run published.
2. **B. Independent comparison:** Read several findings and write down what each one claims before
   opening its frozen statement. Then compare the two. Include statements with `may_throw` or
   `may_abort`, which accept an exception or a stop of the program as a proper end.
3. **C. Gaps:** Match each gap to a claim or contract. Count the undecided reasons, and `refusal` of
   every try. A refusal such as `stop_not_accepted` does not show in the claim's own reason when a
   later try succeeds.
4. **D. Baseline:** Compare the share of frozen claims, the tries for each claim and the model cost
   with the previous round. Kept statements must have the same hash as before.

## Resume and invalidation

The runtime reuses or reruns the whole job. It also reruns it when its
[code](recovery-repair.md#lean-jobs-repeat-when-their-code-changes) has changed. A statement is carried over only through an earlier
round, never from a failed attempt of the same run. It is written again when its contract, model or
claim has changed, and every later decision about it then has to be made again. The same happens if
`job_lean_model_generation` publishes a new model record for unchanged source.

<!-- generated:begin job=job_lean_proposition_freeze -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

Freeze one Lean statement for each claim, or record why there is none, before any proof search.

Job: `job_lean_proposition_freeze`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `publish` | `publish.statements` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_lean_proposition_freeze/job.py#L191) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_lean_claim_intake` | `lean_claim_set` | `appsec-review/lean-claim-set/1` | current_out | required | reject |
| `job_lean_model_generation` | `lean_component_contract` | `appsec-review/lean-component-contract/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_contract_choice` | `appsec-review/lean-contract-choice/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_snapshot_inventory` | `appsec-review/lean-snapshot-inventory/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_manifest` | `appsec-review/lean-model-manifest/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_package` | `appsec-review/lean-source/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_generated_sources` | `appsec-review/lean-generated-source/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `lean_freeze_round_items` | `publish` | `appsec-review/lean-freeze-round-items/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_frozen_proposition` | `publish` | `appsec-review/lean-frozen-proposition/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_proposition_freeze_tool_io` | `state` | `appsec-review/container-execution/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_unfrozen_result` | `publish` | `appsec-review/lean-determination-result/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

These are job-level declarations; exact per-task selection is not declared ([T-147](../TODO.md)).

```json
{
  "models": {
    "default": {
      "max_input_tokens": 128000,
      "max_output_tokens": 16384,
      "max_queries": 0,
      "max_turns": 2,
      "model": "claude-sonnet-4-6",
      "provider": "claude-cli",
      "reasoning": "high",
      "thinking_min_output_tokens": 2048,
      "timeout_seconds": 900
    }
  },
  "retry": {
    "max_attempts": 3,
    "retry_on_invalid_output": true,
    "retry_on_provider_error": true,
    "retry_on_timeout": true
  }
}
```

- Role: [lean_statement_author](../generated/guidance.md#roles-lean_statement_author).
- Task prompt: `choose_lean_statement`.
- Runtime skill: [lean-statement-choice](../generated/guidance.md#runtime_skills-lean-statement-choice).

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_lean_proposition_freeze/test_freeze_in_container.py` |
| live | None declared |
| unit | `tests/unit/job_lean_proposition_freeze/test_contract.py`<br>`tests/unit/job_lean_proposition_freeze/test_rounds.py`<br>`tests/unit/job_lean_proposition_freeze/test_statements.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_lean_claim_intake`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_lean_proposition_freeze"]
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
  input2["lean_contract_choice"]
  input_schema2["appsec-review/lean-contract-choice/1"]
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
  input5["lean_model_package"]
  input_schema5["appsec-review/lean-source/1"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_lean_model_generation"]
  input6["lean_generated_sources"]
  input_schema6["appsec-review/lean-generated-source/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  output0["lean_freeze_round_items"]
  output_schema0["appsec-review/lean-freeze-round-items/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["lean_frozen_proposition"]
  output_schema1["appsec-review/lean-frozen-proposition/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["lean_proposition_freeze_tool_io"]
  output_schema2["appsec-review/container-execution/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["lean_unfrozen_result"]
  output_schema3["appsec-review/lean-determination-result/1"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->
