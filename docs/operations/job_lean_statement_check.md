---
title: "Checking what each Lean statement says"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_lean_statement_check"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Checking what each Lean statement says

## Purpose

A correct proof of the wrong statement could dismiss a real issue. `job_lean_statement_check` asks an
independent model about each statement that `job_lean_proposition_freeze` published, before anything
looks for a proof or a counterexample:

- **Each statement:** Does it say that the reported failure cannot happen, at the reported place, for
  every input the finding covers?
- **Each assumption the statements rely on:** Does the source support it? An assumption that several
  findings share is asked about once. This includes assumptions that only the proof of a fact about an
  object relies on. If functions of several components keep such a fact, each of those components gets
  its own questions, even when no statement is about it.
  An overflow in another object, or a write through a dead pointer, is no reason to say that a fact about an
  object is false, because it is a finding of its own. An overflow from one member into another member of the same
  object is one. A description of an outside function is false if it leaves out an exception that the function's
  documentation allows.
  An assumption that only its words restrict to certain calls or states is false too, because proofs use the
  formal text. A library description can name such a limit under
  [`limits`](job_lean_model_generation.md#what-a-library-description-takes-for-granted) instead. The agent then
  takes the limit as true. A limit with names is searched for by code and never asked about, and one about the
  installation gets a question of its own. Text from a contract or library that imitates the line with which the
  request marks such a limit is refused: the question is not asked, so whatever needs its answer stays undecided.
  A condition such as `is_function(p, "f")` names functions by their symbols. The request says which functions of
  the source those are, in every compiled version, and that the condition is false for any function it leaves out.
- **The kind of each assumption:** Is this really something the caller or another named party sees to?
  If it is true only because of what the program stored earlier, it has to be proved as a fact about an
  object, and the answer is `no`. This is not asked about facts that are already filed that way, about
  outside functions, or about what the model generator adds itself, such as the thread assumptions.
- **Each entry function that a failure could start from:** Do the listed conditions rule out every call
  that the program can never make? A missing limit is a `no`, even when it has nothing to do with the
  failure. It is asked once for each function. An entry that nothing is known to call
  is not asked about, and no failure that starts there can confirm a finding.
- **Each condition that a finding disputes:** Can the input that the finding describes arrive after all? A
  finding is a false alarm when no caller ever passes what it describes, and a condition of the contract may
  say so. Then the source has to rule that input out on every path. For a condition about a library, its
  documentation has to. This is asked once for each statement and condition, about duties of callers, facts
  about objects and library behavior only.

Each question gets its own model session. The answer is `yes`, `no` or `cannot_tell`, with a reason.
Only `yes` counts, and the job succeeds whatever the answers are. What each answer is needed for:

| Question | Needed to dismiss a finding | Needed to confirm one |
| --- | --- | --- |
| Statement | Yes | Yes |
| Assumption | Yes | No |
| Kind of assumption | Yes | No |
| Input limits | No | Yes, for the entry where the native run started. Not when the whole program was run |
| Disputed condition | Yes, for every condition that the statement's author marked as disputed | No |
| Kinds of failure in the finding's text | At least one named, if the statement's author had to name them | The same |

**The kinds of failure** are asked about only when the statement's author had to name them. The question has an
agent of its own, with its own instructions and the model of this job. It sees only the finding's text and names
what it reports. It must not be the statement's author. Findings with the same text share one answer. If one text
has several answers, all names in them count, and an answer that names nothing makes the finding undecided. No
answer leaves it undecided too, with `failure_class_not_confirmed`.

The check of the statement itself accepts that a marked condition leaves out what the finding describes, because
that is asked separately. It still answers `no` if an unmarked condition or a limit of the author does so, and
names it. It also answers `no` if a condition assumes that the failure doesn't happen. A condition about something
that the finding doesn't mention is no reason for a `no` while the reported failure can still happen under it.

When a needed answer is missing or is not `yes`, the finding stays undecided.

The job is off by default. Before you switch it on, set up [the Lean fleet and a contract](job_lean_model_generation.md#before-you-switch-the-lean-jobs-on): `APPSEC_REVIEW_LEAN_FLEET`,
and the same `tool-lean` image on every server. A Windows MSBuild build has no LLVM IR, so nothing is published for it.
It publishes `NOT_APPLICABLE` when `job_lean_model_generation` published no
component contract.

## Process

### `check`

One unit, `check.statements`, does all of the work:

1. Read the contracts, inventories, model manifests, object access records, statements and claims of this run,
   and the saved rounds
   that the settings of [`job_lean_model_generation`](job_lean_model_generation.md#settings) name. Without a
   claim set nothing can be asked, and one gap says so.
2. Make the questions of each component and collect the source that each one needs. A question that can't be
   asked is listed with the reason.
3. Keep every earlier answer whose content and checker are unchanged.
4. Ask the other questions in random order, `parallel_questions` at a time, each in its own model session.
   The request is written before the call, and the response and the answer as soon as they arrive.
5. Write the round items of each component. A question that several components need is asked once, and its
   cost counts once.
6. The output check refuses a question without its answer, request or response, and an answer from any other
   agent than the one configured for that question.

## Dataflow

```mermaid
flowchart LR
  freeze["job_lean_proposition_freeze: statements"] --> job["job_lean_statement_check"]
  models["job_lean_model_generation: contracts, inventories, manifests, object access records"] --> job
  claims["job_lean_claim_intake: claims"] --> job
  source["Target source"] --> job
  saved["Saved earlier rounds: answers"] --> job
  job <--> model["One model session per question"]
  job --> answers["Answers, requests and responses"]
  job --> items["Round items"]
  answers --> facts["job_lean_fact_proof"]
  answers --> decide["job_lean_determination"]
```

## Model usage

The model is `models.default`. Each question is one call with a fresh session, and `retry` sets how often a
failed call is repeated. A call sees its instructions and its own request, and nothing else. Two agents share
the model and its settings: the checker, and the one that names the kinds of failure in a finding's text.

### What the model sees

The agent that names kinds of failure sees the finding's title and description, or the failure that the statement's
author chose if the finding has no text, and the list of kinds. The checker sees:

- the finding's own text and location;
- the statement in Lean, and a plain-language reading that code generates from its fields;
- the assumptions;
- source: the claimed lines, the contract function and the target functions it calls. A question about
  callers or input limits also shows every known caller and what those call. A question about other
  threads and signal handlers also shows every function that starts a thread or installs a handler, and
  what those threads and handlers run. Calls into libraries are recognized by name. A question about a
  fact shows the functions that the contracts list for it, the other members of those classes, and
  their callers with what those call. If the compiled code settles who can change the object, it shows those
  functions instead, as described below. A question about a duty of callers shows what those callers call
  first. A question about a disputed condition shows the places the finding names, the condition's sources and
  every known caller. If the build has several compiled versions of the checked function, the request lists
  each one with its callers and says whether the statement covers it;
- a list of what was left out because it did not fit. Calls further down are shown a whole step at a
  time, and the list says how many functions below the last shown step are missing.

Some missing functions are listed by name, because the answer can depend on them:

| List | What is in it | Effect |
| --- | --- | --- |
| `NOT SHOWN, BUT THEY MAY CHANGE IT` | For a fact about an object: functions that can get the object, or for which the source doesn't clearly show that they can't | `yes` is ruled out |
| `NOT SHOWN, BUT THEY CAN CALL THE FUNCTION` | Callers at every step up. For a condition about the direct callers only: just these, and functions that hand the function on | `yes` is ruled out |
| `NO SOURCE HERE, BUT THEY CALL THE FUNCTION DIRECTLY` | Direct callers that the compiler made or that belong to a library, with the target's functions that lead to them. Also text that a shown file takes in with `#include` in the middle of a statement and that isn't shown | For a condition about the direct callers only: `yes` is ruled out. For one about every caller or the whole program: only for such text, or if nothing in the target's source leads to one of the callers |
| `NOT SHOWN, BUT SHOWN CODE CALLS THEM` | Functions that shown code calls | `yes` is ruled out if one of them makes or changes the value in question |
| `NOT SHOWN, BUT THEY CALL ONE OF THE CALLERS` | For a condition about the direct callers only: who calls these. They are named and never shown | `yes` is ruled out unless the model says that no direct caller hands on something the condition depends on |

A condition of callers that is recorded for the whole program gets the same lists, for the functions that rely on it.
The compiler's start-up code for global objects (`__cxx_global_var_init`, `__cxx_global_array_dtor`, `_GLOBAL__?`)
is the one kind of caller that nothing has to lead to. It still rules out a `yes` if the text it was made from isn't
shown: everything outside functions in the unit's own file, in the file where the object is written, in each
header that names something it calls, and in every file that one of these takes in there with `#include`. A function
without source that a pointer can reach as well as start-up code or a named caller rules out a `yes` too, because
nobody knows what such a call passes on.

An `#include` in the middle of a statement, as in `static Handler all[] = {` followed by `#include "handlers.inc"`,
puts part of the program into another file. If a shown line about callers does this, the other file is shown as well.
If it doesn't fit or isn't in the source, the place is added to `NO SOURCE HERE, BUT THEY CALL THE FUNCTION DIRECTLY`,
and a `yes` is ruled out. The same goes if it is not certain which file is meant. A file in angle brackets, or one that isn't beside the including file, counts
only if the build made it or compiled code comes from it. The job finds such lines by reading the text, so an
unfinished statement that a macro hides isn't noticed.

If the contract says that outside code calls a function the condition is about, the question names it with the
contract's description, under `Called from outside the source`. That is a caller like the others: the function has to
make sure of the condition for whatever comes from there. A new way in ends the saved answer.

A library can also call a function that the program gave it, such as the comparison for `qsort` or the start function
of a thread. No list of callers has these calls. If the compiled code takes a function's address, the job therefore
reads the source for places that name the function without calling it. Functions that do so are shown, are named under
`THESE NAME THE FUNCTION WITHOUT CALLING IT, ?` and count as callers, so a `yes` is ruled out if one doesn't fit.
Lines outside every function, such as a table of handlers, are shown and named under `NAMED OUTSIDE EVERY FUNCTION, ?`,
for the model to judge. If nothing names the function, the request says so. The search goes by the last part of the
name, so a variable of the same name is found too. That can cost a `yes`, and never gives one. An operator or a name
that a macro puts together isn't found.

A long list ends in "and N more". An answer that is ruled out is `cannot_tell`, and the refutations that rest on it
stay undecided. Raising `max_source_characters` shows more.

The job doesn't rely on the model for the first two lists, nor for direct callers without source where they rule
out a `yes`. If one of these has an entry, or if a file that belongs to
the program couldn't be compiled, a `yes` is saved as `cannot_tell`, and `said` keeps the model's `yes`. A `no` stays.

A refutation that stays undecided because a direct caller has no source gets a reason of its own,
`caller_without_source`. Code generated during the build counts as library code when its files aren't part of the
target's source.

For a condition about the direct callers only, the model always gets a second question (`caller_question`): does a direct caller hand on something that its
own caller gave it, or that code not shown sets, and that the condition depends on, without making sure that the
condition holds? Its answer is saved as `passes_on`. Only a `no` there lets a `yes` count. With `yes`, `cannot_tell` or
no answer, the `yes` is saved as `cannot_tell` in the same way. The question is asked even if nothing calls the direct
callers yet: the decision isn't reopened when such a function is added later, so each direct caller has to make the
condition true by itself. The same goes for the limit in a check: a check against a member, a global or a computed
constant doesn't make a condition true if another value there could make it false, because nothing records the code
that sets it.

A condition can also record who calls one of the direct callers, as `direct_callers:<that function>`. Then the decision
is reopened when those functions change. The request names such a direct caller under `READ EACH OF THESE AS PART OF
EVERY FUNCTION THAT CALLS IT`, and the model asks the second question about it together with each of its callers. What
that caller sets itself for the call is then decided. A global or a member that neither of the two sets isn't, because
nothing records the code that sets it. The recorded callers have to be shown like any direct caller. A direct caller
is asked about by itself if nothing calls it, if recorded calls lead back to it, if the program takes its address, or if
the contract says that something outside the source calls it.

For the other lists, and for writes by other threads that aren't shown, the model's answer counts. Each saved answer
has `lists`: every list its question had, how many entries were missing and up to 50 of their names. The decision
repeats what was missing for each answer it rests on, and the report shows it next to the answer.

An answer without `lists`, or one about direct callers without the list of those that have no source, is from a
version before these rules. It doesn't count and the question is asked again. A question
is also asked again when source that was missing can now be shown, for example after raising the limit.

For a fact about an object, the source alone rarely shows who can get at the object. The model generation job
works that out by following every pointer in the compiled code of each program, and publishes it as
`lean_object_access`. With such a record the request has two complete lists instead:

| List | What is in it |
| --- | --- |
| `THE ONLY FUNCTIONS THAT CAN CHANGE IT` | Every function that can make, change or free the object, and every function that could not be followed, with the reason |
| `THE ONLY FUNCTIONS IN WHICH THE ORDER MATTERS` | Every function that calls a listed function, or can start one while the fact may not be true |

A function of these lists that did not fit still rules out `yes`. The record is used only for the exact text, code
and listed functions it was made for, and only if nothing stopped the analysis. In every other case, and when
there is no record, the question is asked as without one.

The question whether another thread or a signal handler interferes with a function has the same problem: in a
large program, a second thread can run thousands of functions. The model generation job publishes what it found
as `lean_thread_access`, and the request says it in `omitted`:

| Entry | What it says |
| --- | --- |
| `THREADS AND SIGNAL HANDLERS` | Which programs were followed, and what the entries take for granted. More entries name every thread and handler and the ways to the function |
| `NO WRITE BY OTHERS` | Nothing else writes memory that the function, or anything it calls, uses |
| `WRITE BY OTHERS` | One object that something else can write, with the lines on both sides. Whether a lock or the order of the threads prevents it is for the model to decide from the source shown |
| `NOT KNOWN ABOUT OTHER THREADS` | What could not be followed, so that a write could be missing |

The functions that these entries name are shown first. If one of the programs that contain the function could not be
followed, or there is no record, the request shows what every thread runs, as far as it fits.

The request never contains the finding's ID or where it came from, an earlier decision, another tool's
output, or the reasoning of the model that wrote the statement. The job does not read
`lean_freeze_round_items` or `lean_proposition_freeze_tool_io`, which hold that reasoning.

### Which model to choose

Choose a different model from the one in `job_lean_proposition_freeze`. The same model is allowed, and
each record names both.

`claude-sonnet-5.5` and `gemini-4-hydrogen` were compared on seven questions, five of them made up, each
asked twice. Neither accepted anything wrong. `claude-sonnet-5.5` was right in all 14 answers.
`gemini-4-hydrogen` was right in 12 and twice refused a correct description of an outside function, mainly
because its formal text left out changes to `errno`. Since then every call of an outside function may change
`errno` in the model unless its description says otherwise, and the instructions say so.

In `profiles/copilot-prod-opus-5.6.toml`, `claude-opus-5.6` writes the statements and `claude-sonnet-5.5`
checks them. Both models come from the same vendor, so they may share blind spots.

## Settings

| Setting | Meaning |
| --- | --- |
| `enabled` | Off by default. |
| `max_source_characters` | Source characters shown with one question. The request lists what did not fit. |
| `parallel_questions` | Questions asked at the same time. |
| `models.default` | The checker's model, with its limits. |
| `retry` | Attempts when a model call fails or its answer cannot be read. |

## Published files

| Artifact | Files |
| --- | --- |
| `lean_statement_check` | One file for each answer, including the ones kept from earlier rounds |
| `lean_statement_check_request` | Exactly what the model was shown for each question asked in this run |
| `lean_statement_check_response` | The model's reply to each question, with its cost |
| `lean_statement_check_round_items` | One file for each component: every question, how it ended, and whether its answer was kept |

## Gaps

A question without an answer is a gap. An answer is never one, whatever it says. Each gap names the
statement, assumption or entry function, and only the findings that need that answer stay undecided.
`assumption_kind:<name>` is the question about the kind of that assumption. `reported_input:<name>:<hash>` is
the question about a disputed condition. The hash is missing if the question could not be asked.
`failure_class:finding:<hash>` is the question about a finding's text. The hash is that of the text, so findings
with the same text share the gap.

| Gap code | Cause | What to do |
| --- | --- | --- |
| `producer_reported_gap` with `no answer about` | The call failed, timed out or gave a reply that can't be read, on every attempt. | Read the response file of the question. |
| `producer_reported_gap` with `could not ask about` | The question can't be put, for example because its finding is not in the claim set, or because nothing is known to call the function whose input a finding disputes. | Read the reason in the round items. |
| `input_unavailable` | The run has no claim set. | Turn on `job_lean_claim_intake`. |

## Acceptance

Apply the [four walk checks](../processes/walk-charter.md#5-accepting-a-job-the-four-checks):

- **A. Inputs:** the round items name the claim set, contracts and manifests they are about. They have to be those of
  this run.
- **B. Independent comparison:** answer some of the questions yourself from the request alone, before you open the
  model's answers. Include some that it answered with `yes`, because only those can let a wrong decision
  through.
- **C. Gaps:** each gap has to match a question that ended as `failed` or `not_asked` in the round items, and each
  such question a gap.
- **D. Baseline:** compare the shares of `yes`, `no` and `cannot_tell`, the number of kept answers and the cost with the
  previous round. A kept answer must have the same hash as before.

## Resume and invalidation

Resuming the run reuses the finished job and doesn't ask failed questions again, with two exceptions:

- The [code](recovery-repair.md#lean-jobs-repeat-when-their-code-changes) of the job, its inputs or its settings have
  changed. It then asks all questions again that no earlier round answers.
- It got no answer at all because every call failed or timed out, for example without access to the model. Its gaps
  are retryable, so a resume runs it again once the model can be reached.

An interrupted job starts over and asks its questions again.

From one run to the next, answers are kept through the saved rounds. An earlier answer is kept while the
checked content and the checker are both unchanged. The checker changes when its model, reasoning
setting, role, skill or answer format changes. If one checker answered twice, the worse answer counts. Answers
about a finding's text are all kept, because the names in all of them count.

## Checking outside a run

`appsec-review lean check-statement` asks the same questions about files you give it, with the same
requests, prompt and settings. It can also check test harnesses, which the job does not do. A harness
file names its `engine`:

| `engine` | What it is | Its answers can support |
| --- | --- | --- |
| `cbmc`, `esbmc` | A harness for a bounded checker | Dismissing or confirming |
| `native` | A test that runs the compiled code, for example with a sanitizer | Confirming only |

```bash
appsec-review --profile copilot-prod-neon lean check-statement \
  --contract component-contract.json \
  --manifest model-manifest.json \
  --inventory snapshot-inventory.json \
  --source path/to/target \
  --claims lean-claim-set.json \
  --statement frozen-proposition.json \
  --output new-directory
```

- `--claims`, `--statement`, `--harness`, `--also` and `--earlier` can be repeated.
- `--also CONTRACT MANIFEST` adds another component of the same inventory. It is needed when functions of
  that component keep a fact that a statement relies on. Without it the question about that fact cannot
  be asked. Statements are checked against the component they name, harnesses against the first one.
- `--object-access` takes the `object-access.json` that belongs to the inventory. Without it, questions about
  facts are asked as in a run without that record.
- `--thread-access` takes the `thread-access.json` that belongs to the inventory. Without it, questions about
  threads are asked as in a run without that record.
- `--generated DIR` takes the folder of the build profile in `lean_generated_sources`. It is needed when the
  inventory lists files under `generated_sources`, because the target's checkout does not have them.
- `--earlier` takes the output of an earlier run and keeps the answers that still hold. An interrupted
  run can be continued this way.
- `--requests-only` writes the requests without calling a model.
- The command writes `lean_statement_check/`, `lean_statement_check_request/`,
  `lean_statement_check_response/` and `summary.json`. It also prints the summary.
- It exits with 0 when every question was answered, whatever the answers are. It exits with 1 when a
  question could not be asked or got no readable answer, or when the input is unusable.
- It needs the host's image pins, like every command that loads the configuration. In a checkout
  without them, set `APPSEC_REVIEW_HOST_PINS` to a `host-pins.toml` from this host.

## Limits

The check is one model's judgement and can be wrong. It decides whether a result may be used, and is
not evidence that a finding is or is not an issue.

<!-- generated:begin job=job_lean_statement_check -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

Ask an independent model whether each frozen Lean statement matches its finding and whether the source supports each assumption.

Job: `job_lean_statement_check`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `check` | `check.statement_questions` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_lean_statement_check/job.py#L273) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_lean_claim_intake` | `lean_claim_set` | `appsec-review/lean-claim-set/1` | current_out | required | reject |
| `job_lean_proposition_freeze` | `lean_frozen_proposition` | `appsec-review/lean-frozen-proposition/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_component_contract` | `appsec-review/lean-component-contract/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_manifest` | `appsec-review/lean-model-manifest/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_snapshot_inventory` | `appsec-review/lean-snapshot-inventory/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_generated_sources` | `appsec-review/lean-generated-source/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_object_access` | `appsec-review/lean-object-access/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_thread_access` | `appsec-review/lean-thread-access/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `lean_statement_check` | `check` | `appsec-review/lean-statement-check/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_statement_check_request` | `check` | `appsec-review/lean-statement-check-request/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_statement_check_response` | `check` | `appsec-review/statement-check-response/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_statement_check_round_items` | `check` | `appsec-review/lean-statement-check-round-items/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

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
      "model": "claude-sonnet-5-5",
      "provider": "claude-cli",
      "reasoning": "high",
      "timeout_seconds": 360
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

- Role: [lean_failure_reader](../generated/guidance.md#roles-lean_failure_reader).
- Task prompt: `name_reported_failures`.
- Runtime skill: [lean-failure-classes](../generated/guidance.md#runtime_skills-lean-failure-classes).
- Role: [lean_statement_checker](../generated/guidance.md#roles-lean_statement_checker).
- Task prompt: `check_lean_statement`.
- Runtime skill: [lean-statement-check](../generated/guidance.md#runtime_skills-lean-statement-check).

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_lean_statement_check/test_answers.py`<br>`tests/unit/job_lean_statement_check/test_command.py`<br>`tests/unit/job_lean_statement_check/test_compiled_versions.py`<br>`tests/unit/job_lean_statement_check/test_contract.py`<br>`tests/unit/job_lean_statement_check/test_job.py`<br>`tests/unit/job_lean_statement_check/test_job_gaps.py`<br>`tests/unit/job_lean_statement_check/test_missing_functions.py`<br>`tests/unit/job_lean_statement_check/test_questions.py`<br>`tests/unit/job_lean_statement_check/test_reported_inputs.py`<br>`tests/unit/job_lean_statement_check/test_shared_facts.py`<br>`tests/unit/job_lean_statement_check/test_signatures.py`<br>`tests/unit/job_lean_statement_check/test_thread_sources.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_lean_proposition_freeze`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_lean_statement_check"]
  producer0["job_lean_claim_intake"]
  input0["lean_claim_set"]
  input_schema0["appsec-review/lean-claim-set/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_lean_proposition_freeze"]
  input1["lean_frozen_proposition"]
  input_schema1["appsec-review/lean-frozen-proposition/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_lean_model_generation"]
  input2["lean_component_contract"]
  input_schema2["appsec-review/lean-component-contract/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_lean_model_generation"]
  input3["lean_model_manifest"]
  input_schema3["appsec-review/lean-model-manifest/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_lean_model_generation"]
  input4["lean_snapshot_inventory"]
  input_schema4["appsec-review/lean-snapshot-inventory/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_lean_model_generation"]
  input5["lean_generated_sources"]
  input_schema5["appsec-review/lean-generated-source/1"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_lean_model_generation"]
  input6["lean_object_access"]
  input_schema6["appsec-review/lean-object-access/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_lean_model_generation"]
  input7["lean_thread_access"]
  input_schema7["appsec-review/lean-thread-access/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  output0["lean_statement_check"]
  output_schema0["appsec-review/lean-statement-check/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["lean_statement_check_request"]
  output_schema1["appsec-review/lean-statement-check-request/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["lean_statement_check_response"]
  output_schema2["appsec-review/statement-check-response/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["lean_statement_check_round_items"]
  output_schema3["appsec-review/lean-statement-check-round-items/1"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->
