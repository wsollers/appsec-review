---
title: "Deciding findings with Lean"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_lean_determination"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Deciding findings with Lean

## Purpose

`job_lean_determination` gives every claim in the claim set exactly one result:

| Outcome | Meaning |
| --- | --- |
| `refuted` | A proof shows that the reported failure cannot happen for any input that the stated assumptions allow. |
| `confirmed` | A concrete input makes the model fail, and the compiled code fails in the same way. |
| `code_removed` | The code of a claim from an earlier round no longer exists in any build of this run. |
| `undecided` | None of these. The result says why. |

A missing or failed proof never counts as evidence of a bug, and a search that finds no failing input
never counts as evidence of safety. The rules for each outcome are in
`src/appsec_review/lean/determination/acceptance.py`. No step waits for a person.

The job is off by default. Turn it on together with [`job_lean_fact_proof`](job_lean_fact_proof.md), which
proves the facts about objects that some claims rest on. Before you switch it on, set up [the Lean fleet and a contract](job_lean_model_generation.md#before-you-switch-the-lean-jobs-on): `APPSEC_REVIEW_LEAN_FLEET`,
and the same `tool-lean` image on every server. A Windows MSBuild build has no LLVM IR, so nothing is published for it.
It publishes `NOT_APPLICABLE` when
`job_lean_model_generation` published no component contract.

> **Not ready for real decisions.** Some models still disagree with their compiled code
> ([model comparison](job_lean_correspondence.md)). Until that is solved, use results for measurement
> only.

## Process

### `publish`

The job has one step, `publish.decisions`.

1. **Earlier rounds:** A decision stays when nothing it rests on has changed. If only the model or the
   checker changed, the old proof or failing input is tried again. Otherwise the claim starts over.
2. **Facts about objects:** Statements such as "a buffer never counts more than four packets" come from
   [`job_lean_fact_proof`](job_lean_fact_proof.md), with their proofs. This job proves none itself. It
   compiles the lemmas of that job again and offers them to its own proofs.
3. **Search for a failing input:** Lean runs the model on many inputs. A failure confirms the claim
   only if the native build fails too, and the input limits of the entry function have a `yes` from the
   [statement check](job_lean_statement_check.md). An exception confirms it only if it is shown to end at
   least one program. If the failure depends on what a function outside the target answered, somebody has to
   [say that it can answer that](#failures-that-depend-on-an-outside-function).
4. **Proof search:** This runs only when nothing rules out a refutation in advance. A rejected
   assumption, an untested model or a caller that was not checked would rule it out. A model writes a
   Lean proof in [small pieces](#how-a-proof-is-made), and the proof checker examines it.
5. **Checks on a refutation:** At least one allowed input has to reach the claimed code, and a
   deliberately broken variant of the model has to fail the same statement. If an earlier round
   confirmed the claim and its code is unchanged, the result is `undecided` with
   `conflicting_evidence`.

**A refutation because no caller passes the input:** A condition of the contract may leave out the input
that a finding reports. The refutation then also needs a `yes` to the question whether the source of all
callers rules out that input. It lists the condition and both answers under `ruled_out_inputs`. The list is
empty when no condition left the input out, and a refutation without it is refused. If the answer is missing
or not `yes`, the claim is undecided with `input_not_ruled_out`. Conditions about threads, the environment,
the toolchain or the model can't be excused this way (`disputed_assumption`).

**A finding whose rule and CWE say nothing about the failure:** The author of the statement names the kinds of
failure that the finding reports. A second agent has to name them too, from the finding's text alone. If its
answer is missing or names nothing, the claim is undecided with `failure_class_not_confirmed`. Neither search
runs then, because a failing input would not confirm the claim either. The result lists the answer under
`checks` with the subject `failure_class`.

**A refutation that rests on a fact about an object** holds only if no memory error happened earlier in
the same run of the program. A write that leaves another object, or goes through a dead pointer, could
change the object without any of the functions that the fact covers. The result says so with
`no_earlier_memory_error` under `standing_assumptions`. Nothing checks this, and it doesn't stop the
refutation: such an error is a finding of its own.

Two kernels must accept each proof. A proof that adds axioms or uses `sorry`,
`native_decide` or `bv_decide` is refused.

### Failures that depend on an outside function

When the compiled function calls something outside the target, such as `atoi`, the search may choose its answer. It only
picks answers that the contract's description allows. A description can allow more than the real function ever does, so
such a failure could be impossible.

- **The question:** For each chosen answer, the agent of the [statement check](job_lean_statement_check.md) is asked
  whether the real function can give it. It sees the call with its arguments, the answer and what was written to memory.
  If the function belongs to the target, it also sees its source. It doesn't see the finding or the contract's
  description.
- **When it is asked:** After the search, and only if a `yes` would confirm the claim. Everything else a confirmation
  needs must be there already.
- **The answer:** Every chosen answer needs a `yes`. After a `no` or `cannot_tell` the claim is undecided with
  `outside_answer_not_supported`. If the agent gave no usable answer, the reason is `tool_failure`, and `not_reached`
  if the time of the job was over. The next run asks again only in these two cases.
- **Asked once:** The question is the same for every claim with the same call and answer, so one answer serves them
  all, also in later rounds. The worst answer to a question counts. `lean_outside_answer_check` holds the answers of
  this run, and [`job_lean_round_record`](job_lean_round_record.md) saves each of them with every contract. A renamed
  or new contract gets the earlier answers too.
- **Functions of the target:** An answer about one holds for its code only. When the function or anything it calls
  changes, the next round asks again. Answers about library functions stay valid.

A `yes` can only confirm a claim. It never helps to refute one.

### Descriptions that a real call contradicted

The [model comparison](job_lean_correspondence.md#whether-a-description-fits) checks real calls of outside
functions against what the contracts say about them. The search for a failing input does the same with every call
that the compiled function makes, and publishes what it finds as `lean_broken_description`. No refutation may rest on
a description that such a call contradicted. The claim is then undecided with `description_contradicted`.

- **What counts as resting on it:** The claimed function uses the description itself, through a function it calls,
  or through a fact about an object, also one from another contract.
- **It counts against the description** and not only against the function that made the call. It therefore applies
  in every contract that describes the same function with the same Lean text. The English words don't matter, and
  neither does the type that the function is compiled with, because calls with different arguments give one
  function several types. A description with another Lean text starts without contradictions.
- **How long it counts:** In all later rounds that continue this one, until the Lean text changes. The wrong text
  counts again if it comes back. `kept_description_tests` of the round keeps it. The comparison
  [runs the input again](job_lean_correspondence.md#whether-a-description-fits) with a corrected text, so a call that
  this text doesn't allow either counts against it too. If the input was too long to be kept, the contradiction
  counts against every corrected text, until the function's code changes. The decision and the report say so.
  A later comparison that passes doesn't end it, because the records don't show whether the same call was checked
  again ([T-5294](../TODO.md)). If the comparison itself was at fault, start a run that continues no earlier round.
- **The order of the claims doesn't matter.** What the search for one claim finds also stops the refutations that this
  run decided before or kept from an earlier round. A withdrawn one keeps its proof in the result.
- **A missing record** can hide a contradiction. If a function was compared but has no readable record for a
  description, the claim is undecided with `description_tests_missing`, and a gap gives the number for each
  contract.
- **A corrected text that was not tried** with the input that broke the old one can be just as wrong. If the
  comparison couldn't judge that call, the claim is undecided with `description_tests_missing` too, and
  `calls.unsettled` gives the reason. The gap of the comparison has the same text. It ends when a later comparison
  judges the call. [What counts as an answer](job_lean_correspondence.md#whether-a-description-fits)
- **What the comparisons didn't show** doesn't stop a refutation, but the result says it for each assumption.
  `untried` lists what an outside function may do and never did when the functions of the decision were compared,
  for example `throws (compared: parse)`. `any call` means that no agreed input called it. `calls.unchecked` lists the
  clauses that none of the checked calls could contradict. It is left out when a comparison didn't record them.
- **Calls that were not checked** don't stop a refutation. The result shows them.
- **A confirmation** never depends on these records, because the native code failed as well.

Each result lists the calls for each description it uses, under `calls`. A contradiction found in a later round
reopens an earlier refutation even if none of its own code changed.

### Models that the compiled code contradicted

The search for a failing input runs the compiled function on the same inputs as its model. If they differ, the model
is wrong, and a proof about it shows nothing about the program. The search publishes this as
`lean_model_disagreement`, and no refutation may rest on that model. A call that only
[contradicts a description](#descriptions-that-a-real-call-contradicted) doesn't make the model wrong. If an input
shows both, both are recorded, and each has to be corrected.

| What the search found | The claim it searched for | Every other claim that rests on the model |
| --- | --- | --- |
| The compiled function did something else than the model | `correspondence_disagrees` | `model_contradicted` |
| The language leaves the result open, and the compiled function matched none of the runs that were tried | `native_result_not_modeled` | `native_result_not_modeled` |

The [model comparison](job_lean_correspondence.md) of the same run records such inputs as well, as
`lean_comparison_disagreement`. They count here for every claim, as `model_contradicted`. If one of these records or
their list can't be read, nobody knows which models are wrong. No function of any contract then counts as compared, so
no claim is refuted (`correspondence_missing`), and a gap names what was lost.

- **What counts as resting on it:** The claimed function itself, a function it calls, or a function that a proved
  fact is about.
- **Which models count as wrong:** The model of the function that was run and of every modeled function that ran
  for this input, because nobody knows which of them is wrong. The comparison names the ones that ran if it saw them
  (`traced`), and then only those count. The search doesn't record them, so all that the function can reach count.
- **The order of the claims doesn't matter.** When all claims are decided, the job checks each refutation again,
  also those it kept from an earlier round. A withdrawn one keeps its proof in the result.
- **In which contracts:** In every contract that models one of these functions.
- **How long a difference counts:** Over all later rounds, until the [model comparison](job_lean_correspondence.md)
  has run the same input again, with a new model or a new test program, and both agree. New code or a new model alone
  doesn't end it, because random inputs may not hit the same place twice. `kept_disagreements` of each round keeps the
  record. An agreement counts only for the model that was compared.
- **After a change of the code:** The same input can then lead to other values in the functions that ran, so an
  agreement no longer shows that a function whose own code is unchanged is modeled correctly. It ends the difference
  only for functions whose own code and model are both new, and for those that were cleared before the change (see the
  next point). A new translator or support library alone isn't enough, because the edit may have nothing to do with the
  mistake. Once the code of all functions is as recorded again, an agreement counts for each of them that ran.
- **What to do about a difference:** If the translator, the support library or the test program was wrong, correct it
  **before the code changes**, and let the next round's comparison run the same input again. If both agree, that round
  remembers it for each function that the comparison lists as having run. When the code changes later, the difference
  stays ended for such a function if the input still runs it, both still agree and the text of its own model is the
  same. The result names the comparison that ended a difference, under `ended`, also if it is one of an earlier round.
- **What not to change after such a round:** The translator and the support library, and the test program if that was
  what you corrected. Once the code has changed, each of these edits makes the difference count again: any edit of the
  support library, an edit of the translator that changes the text of the function's model, and any other test program
  than the corrected one. If you need such an edit, make it before the code changes and run another round first.
- **What isn't remembered:** An agreement without a list of the functions that ran, one on code that had already
  changed, and one of a function that has another symbol now.
- **After a change of the code** nothing but new code of the function itself helps if no round had cleared it. The same
  goes for another function with the same code as the one that was run. Starting over with a run that continues no
  earlier round always works. The reason of each undecided claim says this.
- **How long an unmatched result counts:** The same, but a new model of a function also ends it for that function.
  The compiled code may have been right all along, with a value that wasn't tried.
- **New names:** A static function is named after a file that contains it. A lambda or a class inside a function is
  named after its position, which is also in the names of the templates that get it. If a recorded function is no
  longer there unchanged, every function with the same symbol counts as the recorded one. Names that differ only in
  such a position count as the same even if it is there, because another lambda may have the old position now. If no
  build has the recorded function any more, a gap names it, until every function that may be it agreed for the same
  input.
- **Copies:** A function with the same compiled code as a recorded one also counts, for example another instance of a
  template. For a copy of the function that was run, the comparison runs the input as well. The input can't be run
  for a copy of a called function, so it ends together with that function, but only if neither uses variables, both
  have the same types and the models of what both call are equal.
- **What nothing ends:** The claims stay undecided if the input wasn't kept because it is over 4 MiB, if it no longer
  fits the parameters, or if the function that was run is gone. The same holds for a called function if the comparison
  lists the functions that ran and this one isn't among them, or if the code changed and there is no such list. The
  result says which it is. The way out is a run that continues no earlier round.
- **Inputs that couldn't be compared**, for example because the native build lacks a function, are counted in the
  search step with their causes. If that was every input, the claim is undecided with `inputs_not_compared`.
- **A confirmation** never depends on these records, because the native code failed as well.

### Claimed code that no comparison ran

The [model comparison](job_lean_correspondence.md#which-lines-the-inputs-reached) says something about the code that its
inputs ran and nothing about the rest. A model can be wrong there without any sign of it. A finding is therefore
only refuted if inputs on which the model and the compiled function agreed ran all the code that the finding names.
Otherwise it is undecided with `claimed_place_not_compared`, and the search for a proof doesn't start.

- **Which lines count:** Every named line that has code, in every function of the statement that contains it. That
  includes code from a header that the compiler put into the function.
- **A line that ran only in part** counts as not run. In `if (p) free(p);` every call evaluates the condition, but if
  `p` was always null, nothing shows that the model of the call is right. The reason says `ran only a part of` for
  such lines and `no agreed input … ran` for lines that never ran.
- **A finding about a whole function** needs all of the function's recorded lines. It is one that gives no lines, or
  only lines before the first one with code. The line on which a function begins isn't enough, because every call
  reaches it.
- **Code that wasn't recorded** counts as not run. That is a record without `places`, a named line that has no code,
  and code that only runs while an exception passes through.
- **After a change elsewhere in the file** the named lines are found again as long as the function's own text is the
  same. Code from another file can't be found again, so a finding there needs a new comparison.
- **A bounded comparison** needs this too. A model that was proved to do the same as the compiled function doesn't.
- **A confirmation** never depends on this, because the native code failed as well.

What the comparisons left out elsewhere doesn't stop a refutation, but the result shows it:

- `correspondence[].lines` lists for each function the code that no agreed input ran (`not_reached`), the lines of
  which only a part ran (`partly_reached`), files whose lines can't be found again (`unplaced`), and how many inputs
  returned (`returned`). It is left out if nobody recorded it.
- `claimed_lines` is about the finding's own lines. `no_code` are those without recorded code, next to others that
  ran. The field is left out if there are none.

Code that no input can reach looks the same as code that the inputs missed. A finding there stays undecided
([T-5326](../TODO.md#t-5326-refute-findings-about-code-that-no-input-can-reach)).

### Functions that are said never to return

A model stops at the call of such a function, so everything after the call counts as never reached. If the
function does return, the proof has missed that code. The
[model generation job](job_lean_model_generation.md) therefore reads its compiled code, and a refutation may
only rest on the assumption if that code confirms it. Otherwise the claim is undecided:

| Reason | Compiled code |
| --- | --- |
| `description_contradicted` | It can return. |
| `assumption_unconfirmed` | Nothing shows that it can return, but nothing shows either that it ends the program: a loop with no way out, an exception, a jump, or a call that nothing is known about. |

This also applies to functions that the claimed function calls and to facts about an object, including those
of another contract. A function without compiled code in the build, such as `abort` from the C library, has no
such check. The independent check judges its assumption.

### Compiled models

A proof needs the compiled model of every function in its component. The [model generation
job](job_lean_model_generation.md) already compiled them, so this job and `job_lean_fact_proof` take its files over
instead of compiling them again.

- **Why this is checked so strictly:** The two kernels check a proof against the compiled model. They never see
  the source of the model, so they would accept a proof about a wrong compiled file.
- **What has to match:** First each source text is compared with the manifest. A compiled file is then used
  only if it was made from this text and the same imports, by the same Lean image with the same options, and its
  SHA-256 is the one in `compiled-models.json`. The digest of that list comes from `summary.json`, not from the list
  as it lies there.
- **Anything else is compiled:** A missing or different file costs its own module and those that import it. If the
  list itself does not fit, Lean compiles everything. That is not a gap.
- **Where to see it:** `compiled_models` in the job's `result.json` counts the modules that were `compiled` and
  `reused`. `previous_unusable` has the reason if the list did not fit. `<component>/taken-over-models.json` in
  the tool files names each module that was taken over, with the SHA-256 of its file. The log of each proof check has the
  digest of the list and of these names under `taken_over`, or null if nothing was taken over.

### Refutations that trust third-party code

Some descriptions hold only if the program never uses certain functions, such as `fopencookie`. Only the
project's own code has to follow that. A library that does it is assumed to work as documented, and the decision
says so in the assumption concerned:

```json
{"assumption_id": "limit:glibc-2.39/stream-buffers", "support": "searched", "...": "...",
 "third_party": [{"kind": "linked", "name": "libbsd0", "version": "0.12.1-1build1.1",
                  "path": "/usr/lib/x86_64-linux-gnu/libbsd.so.0.12.1",
                  "purl": "pkg:deb/ubuntu/libbsd0@0.12.1-1build1.1", "names": ["fopencookie"]}]}
```

`kind` is `linked` for a library of the build image and `bundled` for a copy in the target's repository, which has
no `purl`. The field is left out if no library does it. To count the refutations that trust third-party code, count
those with this field in at least one assumption. Which uses are third-party is in
[Uses in third-party code](job_lean_model_generation.md#uses-in-third-party-code).

### How a proof is made

A proof consists of groups of lemmas. Each group is about one function and is a Lean module of its own.

1. **The question:** The writer gets the statement, the model of the claimed function, the functions it
   calls, and every lemma that was already proved about them. The code of called functions has 40,000
   characters of room. If some is left, the functions behind the called ones follow, nearest first. Where a
   function already has a lemma, only the functions that the lemma names follow.
2. **Its answer** is one of three:
   - *Lemmas* for the statement or for a loop on the way to it. The job compiles them.
   - *What it needs* to know about a called function. The job asks for lemmas about that function first, in
     the same way, and then comes back. The proof therefore grows from the called functions up to the
     statement.
   - *It gives up*, and says what the statement would have to assume.
3. **A group that compiles is kept.** A group that does not mention the statement serves every later claim
   and fact about the same component. If only some lemmas of a group fail, the others are kept.
4. **A group that fails** goes back to the writer with the errors. If a lemma about a called function turns
   out to be false or too weak, the writer asks for another one. Whatever used the old one is written and
   compiled again.
5. **The final check:** When the statement itself is proved, the proof checker examines the whole proof with
   both kernels. Only this check counts. A group that compiles is no evidence for anything.

Each function has its own `tries_per_function`. If they are used up without a single kept lemma, no further
lemmas about that function are tried in this run, and every claim that needs them stays undecided with that
reason.

## Dataflow

```mermaid
flowchart LR
  claims["job_lean_claim_intake<br/>claims"] --> job["job_lean_determination"]
  models["job_lean_model_generation<br/>models, contracts, inventory"] --> job
  compared["job_lean_correspondence<br/>model compared with compiled code"] --> job
  frozen["job_lean_proposition_freeze<br/>statements"] --> job
  checked["job_lean_statement_check<br/>answers about statements"] --> job
  facts["job_lean_fact_proof<br/>facts about objects, lemmas"] --> job
  job --> search["Search for a failing input<br/>Lean and native build"]
  search --> outside["Checking agent<br/>can an outside function answer that?"]
  outside --> results
  search --> proof["Proof search<br/>model writes, proof checker examines"]
  proof --> results["One result for each claim"]
```

## Model usage

Two agents are asked, in separate sessions: one writes proofs, the other judges answers of outside functions.

**The checking agent** is the one of [`job_lean_statement_check`](job_lean_statement_check.md), with the model and the
tries from that job's settings. Role: `lean_statement_checker`; skill: `lean-statement-check`. It is asked only for
[failures that depend on an outside function](#failures-that-depend-on-an-outside-function). These questions are asked
one after another between the searches. Each is a step `outside_answer` of the claim that asked first, with its cost.

**The writer of proofs:** Role: `lean_proof_writer`; skill: `lean-proof-search`. Each statement gets its
own session, which is never the statement checker's. The model's word counts for nothing: only the
proof checker accepts a proof.

The writer sees the Lean statement and its plain-language reading, the Lean model, the support library,
the checker's errors, and an earlier proof of the same statement if there is one. While it works on a
called function, it sees that function and what the caller needs, but not the statement or the claim. It is
never shown:

- where the claim came from, its label or its earlier decisions;
- results of scanners, reviewers or other checkers;
- the answers of the statement check.

It cannot change the statement, the assumptions or the model. If a proof needs something that is not
stated, the claim stays undecided and the result says what was missing.

The rules, the role, the skill, the support library and the list of proved general lemmas are the same for every
question, about 68,000 tokens. They go into the
[system part of the request](../architecture/bounded-worker-execution.md#fixed-text-in-the-system-part-of-a-request),
which the provider can cache. The files are listed under `lean-proof-writer` in
`pipeline/guidance/fixed-texts.json`. The first question of each job is answered before the others are asked, so that
only one call writes them to the cache.

## Settings

| Setting | Meaning |
| --- | --- |
| `enabled` | Off by default. |
| `workers` | Proof searches that run at the same time. The default is 2, the Copilot profiles set 8. `APPSEC_REVIEW_LEAN_CONTAINERS` limits how many Lean containers it has on the [fleet](../../containers/tools/lean/README.md#where-lean-runs) at once. |
| `tries_per_function` | Answers of the writer for each function of one statement, and for the statement itself. |
| `proof_seconds` | Time for one statement, with all the lemmas it needs. No new answer is asked for after it. |
| `rounds`, `cases`, `seed` | Limits of the search for a failing input. The same seed gives the same inputs. |
| `edits` | Broken variants of the model tried for one statement. |
| `total_seconds` | When this time is over, claims that have not started stay undecided. The default of 4 hours is enough for about 100 claims with 2 workers. The profiles for real runs give each of the two jobs 12 hours. See [How long it takes](#how-long-it-takes). |
| `models.default` | The model that writes proofs, with its limits. Through Copilot, Claude Opus gets at most 32,000 tokens for one answer, its reasoning included, also if more is set here. |
| `retry` | Attempts when a model call fails or its answer cannot be read. |

[`job_lean_fact_proof`](job_lean_fact_proof.md) searches with the same model, tries and limits. Earlier
rounds, the Lean image and its limits come from the settings of
[`job_lean_model_generation`](job_lean_model_generation.md).

## Published files

| Artifact | Files |
| --- | --- |
| `lean_determination_result` | One file for each claim |
| `lean_proof_source` | The Lean text of every proof that a result names, one file for each module |
| `lean_model_disagreement` | One file for each function whose model a search saw to be wrong |
| `lean_broken_description` | One file for each description that a real call contradicted during a search |
| `lean_outside_answer_check` | One file for each question about an answer of an outside function |
| `lean_determination_round_items` | One file for the run: every claim with its steps, time and model use |
| `lean_determination_tool_io` | Model requests and answers, every compiled group of lemmas, checker and native output, container receipts. Protected |

## Reading time and cost

`lean-determination-round-items.json` has a row for each claim. The rows about facts are in
`lean-fact-round-items.json` of [`job_lean_fact_proof`](job_lean_fact_proof.md), with the same kind of
`steps`, `cost` and `lean`.

- `route` says how the claim got its result, for example `kept`, `rechecked`, `searched` or `stopped`.
- `obstacles` lists what ruled out a refutation.
- `steps` lists each search and proof attempt with its result. A proof step has one entry in `tries`
  for each answer of the writer. It names the function and the lemmas that compiled, and its result is
  `accepted`, `kept`, `asked_for_lemmas`, `refused`, `gave_up`, `bad_answer`, `model_failed` or
  `tool_failed`. Lemmas about a called function are listed, with their cost, under the claim or fact that
  asked for them first.
- Each entry in `tries` also has `cache_tokens` and `cache_write_tokens`, the part of its input tokens that the
  provider read from its cache or wrote to it. They are left out if the provider didn't say. The digests of the fixed
  text and its files are under `fixed_text` in `asked.json`.
- `cost` has the wall time, container time, model calls and tokens. `lean` has the Lean runs, their
  time, and how long they waited for other users of the Lean container. The waiting time is an
  estimate.
- `preparation` is work for the whole run, such as compiling the models.

Every model call is also in the run's telemetry as `MODEL_CALL_COMPLETED`, with its tokens.

When the writer reaches the output limit, it continues in a second part. If the first part ended inside
a string, the transport refuses the answer, because a character may be missing there. Lemmas that still
form one complete answer are checked by Lean anyway. The telemetry then shows a failed call, and the entry
in `tries` shows what Lean said.

## How long it takes

Measured before proofs were made in small pieces, with `copilot-prod-opus-5.6`, 2 workers and two Lean
containers, on 14 made-up claims about real models of one Smoke C++ component. The host was busy, so these
are upper bounds.

| Work | Whole time | Lean | Tokens in / out |
| --- | --- | --- | --- |
| A refuted claim | 512 s (189 to 823) | 41 s | 161,000 / 55,000 |
| A claim without a proof attempt | 6 to 71 s | 2 to 49 s | none |
| A proved fact | 304 s (249 to 365) | 37 s | 82,000 / 31,000 |
| A fact for which the writer gave up | about 60 s | 19 s | 52,000 / 2,100 |

Almost all the time is the model writing. If half the claims need a proof, 250 claims take about 9 hours
with 2 workers, plus the facts they rest on. More `workers` shorten this until the Lean containers are
busy, at about 8 workers for one container.

Eight simultaneous calls to `claude-opus-5.6` were all accepted at once and wrote as fast as two. The
Copilot adapter allows 10 calls at a time for all jobs on the host. A call that waits for a free place
loses that time from its `timeout_seconds`.

## Gaps

The job ends with gaps that name each claim that a failure or a limit left open.

- **A model call, a proof check or a container fails:** Only that claim is affected. It is undecided
  because of `tool_failure` and the job goes on. If a question about an outside function fails, that is every claim
  with the same call and answer.
- **A fact is not proved:** The claims that rest on it are undecided because of
  `internal_fact_not_proved`. If `job_lean_fact_proof` published nothing at all although a claim needs a
  fact, this job says so in a gap. That is also what happens after that job crashed twice and the runtime
  published placeholders for it. All other claims are decided as usual.
- **Unproved facts were searched for with other settings:** The gap says that only running
  `job_lean_fact_proof` again tries them with the current ones.
- **Records about descriptions are missing:** The gap gives their number for each contract. Claims that rest on
  such a description can't be refuted. They can still be confirmed.
- **No build has a function any more that ran where a model was wrong:** The gap names it and says which functions
  count as the same one now. If there is none, a changed copy under a new name isn't held back.
- **A record of an earlier job is missing or can't be read:** The gap names the kind of record, the component,
  the number of records and the first error. The record then counts in the way that can't refute anything wrongly:
  - Without exactly one readable statement or result, the claim is undecided because of `tool_failure`. The next
    round does it again.
  - A comparison counts as not made, a fact as not proved.
  - A `lean_comparison_disagreement` can be about any model. So no function of the run counts as compared, and no
    claim of any contract can be refuted. A listed one that wasn't published counts the same.
  - An answer of the independent check may have been a "no". So no answer to the same question counts, not even
    one from an earlier round. If the record doesn't even show which question it answers, no answer counts at all.
  - Without lemmas from the facts job, the proof search starts without them.
  - If the configuration has no settings of `job_lean_model_generation`, nobody knows which earlier rounds exist.
    The job goes on as if there were none.
- **`total_seconds` is over:** The job stops asking, keeps everything that is finished and publishes. A
  claim for which no proof was tried yet is undecided because of `not_reached`, and one whose proof was
  cut off because of `resource_limit`. The next run continues with both. The order in which claims get
  their turn depends only on their IDs, not on the tool or list that reported them.
- **The Lean image cannot be started at all:** The job fails.
- **The claim set, a contract, a model or a named earlier round can't be read:** The job fails. Without them
  it can't say which claims exist, what the statements are about, or which "no" and which contradictions
  earlier rounds recorded.

An `undecided` result alone is not a gap. The result names its reasons.

## Acceptance

1. **A. Inputs:** Each result names the claim, statement, model, contract and checker by hash. Compare
   them with the accepted outputs of the six jobs above.
2. **B. Independent comparison:** Count the claims in the claim set and the results: every claim has
   exactly one. For each `refuted` result, find the modules of its proof in `lean_proof_source`
   and check them again, in the listed order, with the Lean image. Find each fact it names among the proved
   facts of `job_lean_fact_proof`. For each `confirmed` result, run its
   input in the native build again, and find a `yes` for each answer under `scripted`, in
   `lean_outside_answer_check` or in the round that this run continues.
3. **C. Gaps:** Compare the gaps with the claims that ended with `tool_failure`, `resource_limit` or
   `not_reached`.
4. **D. Baseline:** Keep the results and `lean-determination-round-items.json` of the accepted run.
   Compare outcomes, reasons, time and model use with the next run.

## Resume and invalidation

An interrupted job starts over as a whole in a new attempt, like every other job. Nothing is read from
the old attempt, but its model calls stay in the telemetry. A finished job is reused while its inputs,
settings and [code](recovery-repair.md#lean-jobs-repeat-when-their-code-changes) stay the same. So after a rule
is corrected, a resumed run drops the old decisions and decides every finding again.

A repeated job does not prove the facts again, because they belong to `job_lean_fact_proof`. Most changes to the
Lean code repeat that job too.

If you change the search settings of a run, for example the number of tries, this job uses the new values
when it is repeated. The runtime does not repeat `job_lean_fact_proof` because of that. To try the unproved
facts again too, restart from that job.

A new run can keep decisions from an earlier round, as described under [Process](#process). Those come
from the saved round that `job_lean_model_generation` names, not from an earlier attempt.

<!-- generated:begin job=job_lean_determination -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

Decide each claim by an accepted proof or a reproduced failing input, or record why neither exists.

Job: `job_lean_determination`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `publish` | `publish.decisions` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_lean_determination/stage.py#L167) |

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
| `job_lean_fact_proof` | `lean_fact_round_items` | `appsec-review/lean-fact-round-items/1` | current_out | optional | gap |
| `job_lean_fact_proof` | `lean_fact_proof` | `appsec-review/lean-fact-proof/1` | current_out | optional | gap |
| `job_lean_fact_proof` | `lean_fact_lemmas` | `appsec-review/lean-fact-lemmas/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `lean_broken_description` | `publish` | `appsec-review/lean-description-tests/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_determination_result` | `publish` | `appsec-review/lean-determination-result/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_determination_round_items` | `publish` | `appsec-review/lean-determination-round-items/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_determination_tool_io` | `state` | `appsec-review/container-execution/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_model_disagreement` | `publish` | `appsec-review/lean-model-disagreement/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_outside_answer_check` | `publish` | `appsec-review/lean-statement-check/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_proof_source` | `publish` | `appsec-review/lean-proof-source/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

These are job-level declarations; exact per-task selection is not declared ([T-147](../TODO.md)).

```json
{
  "models": {
    "default": {
      "max_input_tokens": 128000,
      "max_output_tokens": 32768,
      "max_queries": 0,
      "max_turns": 2,
      "model": "claude-sonnet-5-5",
      "provider": "claude-cli",
      "reasoning": "high",
      "thinking_min_output_tokens": 4096,
      "timeout_seconds": 600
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

- Role: [lean_proof_writer](../generated/guidance.md#roles-lean_proof_writer).
- Task prompt: `write_lean_proof`.
- Runtime skill: [lean-proof-search](../generated/guidance.md#runtime_skills-lean-proof-search).

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_lean_determination/test_contract.py`<br>`tests/unit/job_lean_determination/test_facts.py`<br>`tests/unit/job_lean_determination/test_job.py`<br>`tests/unit/job_lean_determination/test_measure.py`<br>`tests/unit/job_lean_determination/test_pieces.py`<br>`tests/unit/job_lean_determination/test_proving.py`<br>`tests/unit/job_lean_determination/test_rounds.py`<br>`tests/unit/job_lean_determination/test_shared_facts.py`<br>`tests/unit/job_lean_determination/test_two_jobs.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_lean_fact_proof`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_lean_determination"]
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
  producer13["job_lean_fact_proof"]
  input13["lean_fact_round_items"]
  input_schema13["appsec-review/lean-fact-round-items/1"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_lean_fact_proof"]
  input14["lean_fact_proof"]
  input_schema14["appsec-review/lean-fact-proof/1"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_lean_fact_proof"]
  input15["lean_fact_lemmas"]
  input_schema15["appsec-review/lean-fact-lemmas/1"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  output0["lean_broken_description"]
  output_schema0["appsec-review/lean-description-tests/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["lean_determination_result"]
  output_schema1["appsec-review/lean-determination-result/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["lean_determination_round_items"]
  output_schema2["appsec-review/lean-determination-round-items/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["lean_determination_tool_io"]
  output_schema3["appsec-review/container-execution/1"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["lean_model_disagreement"]
  output_schema4["appsec-review/lean-model-disagreement/1"]
  job --> output4
  output4 -. schema .-> output_schema4
  output5["lean_outside_answer_check"]
  output_schema5["appsec-review/lean-statement-check/1"]
  job --> output5
  output5 -. schema .-> output_schema5
  output6["lean_proof_source"]
  output_schema6["appsec-review/lean-proof-source/1"]
  job --> output6
  output6 -. schema .-> output_schema6
```

<!-- generated:end -->
