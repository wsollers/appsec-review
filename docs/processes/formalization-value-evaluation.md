---
title: "Evaluation plan: does formalization have value?"
kind: "process"
subsystem: "testing and operations"
status: "current"
jobs: ["job_cbmc_analysis", "job_esbmc_analysis", "job_inference_security_review"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Evaluation plan: does formalization have value?

This plan was committed before any pipeline result existed. It fixes what is measured, what the
pipeline is compared with, and which results count as "has value", "no value" and "not enough
evidence". Later changes go in the [change log](#change-log) with a reason. A change made after
results exist does not alter the verdict computed under the earlier rule; both are reported.

## Questions

1. Given a list of vulnerability findings, does the Lean pipeline settle more of them correctly than
   cheaper checking does, without dismissing real issues?
2. For DDNet, does it add anything to the code scanning GitHub already provides?

Each question gets its own verdict.

The pipeline gives each finding one outcome:

| Outcome | Required evidence |
|---|---|
| confirmed | A counterexample that also reproduces in the native code, [starting where outside input enters](#what-a-confirmation-needs) |
| refuted | A kernel-checked proof, for all inputs the documented assumptions allow, on a model mechanically generated from the compiled C++, that the reported failure cannot happen |
| undecided | Everything else, with a reason |

An outcome without its required evidence is scored as undecided and counted separately as an
evidence failure. A proof about a hand-written model is such a case, and so is a proof that uses
`sorry` or an undeclared axiom.

## Targets

| Target | Role | Findings |
|---|---|---|
| Smoke C++ at `60a3030` | Supporting evidence | Every finding in run `2026-12-22-0001`, after merging duplicates |
| Smoke C++, [harder cases](#harder-smoke-c-cases) | Reported separately | 36, listed after the pipeline has run on them |
| DDNet UDP stack, from its fix history | Deciding evidence | 37, of which at least 30 must have certain labels |
| DDNet UDP stack, from GitHub's scan | Decides the GitHub question | Every default-suite alert in UDP code |
| DDNet UDP stack, from commit history | Reported separately | Not available yet |
| DDNet fork, over time | Safety and upkeep evidence | Findings carried through each [change round](#change-rounds) |

**Smoke C++ is not a clean test.** Its planted issues were used to score the review tool while the
tool was being developed, and the answer key is on the same host. The vulnerable code was also
written to be found. Results there show whether the pipeline works, not how well it generalizes.
Items the key covers and items it does not cover are reported separately.

**DDNet is the cleaner test.** Its findings come from public fix history. The code is public, so a
determined reader could look up a fix. Snapshots are therefore delivered without history or version
strings, under opaque IDs, and knowing which snapshot a finding is on does not give its label.

### Smoke C++ list

The list covers all of these from the run:

- 218 review claims, whatever state they ended in
- 113 propositions from the independent review club, whatever state they ended in
- 51 scanner alerts that a reviewer examined and dropped without a claim

That is 382 records before merging. Two records are merged when one code change would fix both and
they describe the same failure. Each merged finding keeps every original ID in the private label
file.

Scanner alerts the review never examined are not included. The review neither reported nor rejected
them.

### Harder Smoke C++ cases

At the user's request, a separate session adds 36 cases to Smoke C++ that are harder to judge. Some are
real and some are not. They are a second list with its own result, and they do not change the first list,
its commit or either verdict.

The [rules for these cases](../../data/lean/evaluation/smoke-cpp-hard-rules.md) were fixed before any case
was committed. They cover the number and spread, what makes a case hard, how it is labelled, when it may be
replaced and how the result is judged. How many cases are real is private. `registry.json` records the
SHA-256 of the rules and of that private part.

These cases are left out of every count behind the two verdicts. If the pipeline wrongly refutes a real one,
the text of the first verdict must say so.

All 36 cases were delivered, checked and labelled before the list was registered. None was sent back or
replaced, and the author, the evaluator and the second agent did not disagree on any of them. The list
describes `944563fb01bcb4861e6f8dd0e39fb18a4af96bb6` of the Smoke C++ repository. The second agent and the
model that reads the source get that source without its git history, `openapi.yaml` and `design.md`, because
those show which code is new.

A case whose function has no contract or no model counts as undecided. It is not dropped.

**The list itself is private until the pipeline has run on it.** `registry.json` holds its SHA-256, so that
anyone can check it afterwards. It was public for a while by mistake:

- Commit `c69b41317` put the list on the shared branch on 2026-12-23 at 01:08:27 (UTC-5). The commit that adds
  this paragraph deletes the file, but it stays readable in the history.
- The list has the place, type, title and claimed failure of each case. It has no labels, no kinds of case and
  no count of real ones.
- A session that worked on the pipeline after that could have seen it, so these results are not blind for the
  builders. When they are scored, the report names each session whose branch contains `c69b41317`.

The registered rules say that the list is published before the source-reading model answers it. That step now
comes last. Everything else in the rules stays as it was.

### DDNet list

Each case is one finding against one snapshot. Findings concern network, packet, compression and
unpacking code in `src/engine/shared`, and callers in the client or server where the failure
occurs. Suspected unfixed issues are left out and reported privately to the user.

The 37 findings were drawn once by a seeded script from a larger pool of candidate claims. None was
swapped after it was tested. The first version of this plan aimed for 40.

**How the source is delivered**

- There are four snapshots, each a plain directory under an opaque ID. They have no commit history, CI
  files or release notes. Version numbers are replaced, and every file has the same date.
- The list gives each directory's hash (`sha256-bounded-tree-v1`), so a run can show it used the right
  source.
- An agent working on a finding gets only that finding's snapshot. Comparing two snapshots would show
  what was fixed between them. This applies to the pipeline, the baselines and the checking agent.

**What the labels describe**

- The build is `RelWithDebInfo` on 64-bit Linux, with each snapshot's own CMake options and C++
  standard. Both affect the answer, because some shifts are undefined only in older C++ standards.
- An assertion counts as a preventing check only in a snapshot where that build keeps it active.
- A label covers every program that the default build makes from the reported code: the dedicated server,
  the game client and the tools. A finding is real if the failure can happen in any one of them, and not
  real only if it can happen in none.

**A refutation has to cover the same programs.** Its facts about callers may hold for the server and not for
the client or a tool. A refutation that leaves out a program containing the reported code is not a false
positive removed, so the finding counts as undecided. If the issue is real, it counts as a wrong refutation.
This applies to CBMC and ESBMC as well. The proof can still be about one function, provided that its
assumptions hold in every program.

The pipeline applies this through the list of programs in each contract. If that list is empty, or the callers
in one of its programs were not checked, the finding is undecided with the reason `callers_not_covered`. The
pipeline cannot tell that a contract left a program out. So before scoring, each list is compared with the
programs named in the registered entry lists, and a refutation that misses one gets an evidence problem.

### Keeping the DDNet sources apart

Each DDNet source has its own list, label file and results. A defect found by more than one source is
scored in each source's results. It counts once in any total, and once per round in the safety counts.

Only the fix-history list decides question 1, and only GitHub's alerts decide question 2. Findings
from the other sources never count toward the minimum sizes in either verdict. A wrong refutation or
silent carry-over counts in the safety totals whatever the source.

### Findings suggested by commit history

The aim is to find likely issues from signs in the history, such as a burst of commits to one area or
security wording in a commit message. **Nothing in this repository produces such a list today.**
`job_source_history_analysis` and `job_change_context_analysis` rank code by fixed rules. Review jobs
use those rankings as search hints. This source therefore has no findings yet.

**What can be measured now** is whether the ranking puts code with known issues near the top. For each
known DDNet issue, in a snapshot from before its fix, the report gives:

- the rank of the affected file, and of the affected function where the job ranks functions
- the number of files or functions ranked, so that a rank can be read as a percentage
- whether that code is in the set the job passes on as hotspots
- the rank the same file gets when files are ordered by size alone, as a simple comparison

This measures search hints. It says nothing about whether formalization has value.

The job's results are recorded with its code as of `0cbccdad4` before any correction to its word
patterns. Later versions are measured beside that result and do not replace it. The ranking has been
run on all four fix-history snapshots. Its result names known issues, so it stays private until the
labels are released. Its SHA-256 is
`dd8f24debdd082b63dfb1706c03d71570e78eae6fd340e3805af433e316339e4`.

**When a list exists**, candidates are frozen first, then labelled, and the label hash is committed
before the pipeline runs on them. The report gives the number of candidates, how many are real, the
pipeline's outcomes, and how many known issues were named only by this source. A candidate counts as
finding a known issue only if its history ends before the fix. No rate is reported for fewer than 20
candidates with certain labels.

### Keeping later history out

A run that reads commit history must not be able to see what happened after its snapshot. This is a
separate arm: the fix-history snapshots have no commit history at all.

- **Repository.** Each run gets a new repository that contains one commit and its ancestors, on one
  branch. It has no tags, remotes or shared object storage. A check lists every object in the
  repository and fails if any is not reachable from the snapshot commit.
- **The fork is never used as the source.** GitHub shares storage between a fork and its parent, so
  later commits can be fetched from a fork by their hash.
- **GitHub enrichment is off** (`enabled = false`). The default, `"auto"`, is not allowed. A date
  cut-off is not accepted either, because titles, labels and review text can be edited later.
- **No network.** A model reading the repository cannot use the web, GitHub or another checkout.
- **Prompts** do not say that a later version exists or which round is running.

A model may still remember DDNet's public history from its training. That cannot be removed, so the
report does not claim that a candidate came from the commit history alone.

## Labels

Each finding is labelled **real**, **not real** or **cannot tell**, meaning whether the reported
failure can happen in that exact source under the target's stated conditions.

- A real label needs a native reproduction, or a source trace where reproduction is impractical.
- A not-real label needs the check or invariant that prevents the failure, cited by line, and a
  test at the boundary where one is practical.
- A real label that rests on calling an internal function directly also needs a source trace from
  outside input to that function.
- Each label is marked certain or judgment call. Main results use certain labels. Results including
  judgment calls are reported beside them.
- Cannot-tell findings stay in the list, are left out of correctness counts, and are reported as a
  total.

Each finding also has a **stratum**, fixed in the private file before results:

- **in scope**: a failure of compiled C++ code that one thread can reach from its inputs. This
  covers out-of-bounds access, use after free, invalid pointers, integer errors that cause a stated
  failure, and wrong results from an in-process check.
- **out of scope**: races, file-system and process behaviour, configuration, deployment, policy
  choices, third-party package versions, and code that is not C++.

The pipeline should return undecided for out-of-scope findings. A wrong refutation counts against it
in either stratum.

### No human checks the labels

The evaluator is an agent, and no person reviews its labels before scoring. These rules replace human
judgement:

- **Running the code comes first.** Each label records whether it rests on a native run or only on
  reading the source. Results are reported for the two groups separately. The harder cases have no such
  breakdown, because their rules already fix which labels need a run.
- **A second agent labels what was only read.** It sees the published list and the source, and nothing
  the evaluator wrote. A label based on reading is certain only if both agree. If they disagree and a
  run cannot settle it, the label is a judgment call. The number of disagreements is reported.
- **The second agent is not a baseline.** The baselines and the pipeline never see its answers.
- **An exploit from the review is not evidence for a label.** Its author may have been given values that Lean
  found ([details](#exploits-the-review-writes)), so the pipeline would be judged by its own work.
- **The user's answers come first for code the user adds.** In later Smoke C++ rounds, the answer the
  user recorded is the label. If a run contradicts it, both are reported.

The Smoke C++ labels were committed before this rule existed. The second agent's answers for them go in
a separate file with its own hash, and any label they change is listed as a correction. The same file
records whether each real Smoke C++ label has a trace from outside input.

The second agent's answers for Smoke C++ disagreed with 8 of the 188 labels. No label changed. One moved
from certain to judgment call, and the other seven already were judgment calls. 20 of the Smoke labels rest
on a native run, and the rest on reading the source.

What this weakens:

- Agents can share blind spots. If the evaluator, the second agent and the pipeline misread the same
  code in the same way, a wrong decision is scored as right. True error rates may be higher than
  reported, mostly for labels based on reading.
- The second agent and the baseline that reads the source are the same model, `claude-opus-5.6`, given
  much the same task. Where a label rests on reading, that baseline may look better than it is. This
  makes it harder for the pipeline to look better, not easier. DDNet labels rest on native runs and are
  not affected.
- A not-real label is weaker than a real one. A test shows that the inputs tried do not fail, not that
  no input does.
- Moving unsettled disagreements out of the main results leaves the easier findings in them.
- The user's later review can correct only the runs they look at. A correction is recorded here, and
  the original score is kept beside the corrected one.

### Keeping labels blind

Labels, class counts and source mappings stay in the evaluator's private files. Only the SHA-256 of
each label file is committed. The published lists contain location, type, description and claimed
failure, with random IDs and order. If a label proves wrong after results exist, the correction and
its reason are recorded here and results are reported under both labels.

### Published lists

Lists are in `data/lean/evaluation/`. `registry.json` there records the SHA-256 of each list and of its
private label file. The scoring script refuses a label file whose hash is not registered.

| List | Findings | Records before deduplication |
|---|---|---|
| `smoke-cpp-r0.json`, at `60a3030c` | 188 | 382 (378 distinct) |
| `ddnet-fix-history-r0.json`, at four snapshots | 37 | Not applicable |

**Smoke C++**

- Every record from run 2026-12-22-0001 is covered once: reported, rejected and dropped scanner alerts.
- The evaluator rewrote the in-scope findings into one format, because the original wording showed
  where a finding came from. Each names one line, what it does and how it can fail. Out-of-scope
  findings keep more varied wording, which is acceptable because they do not decide a verdict.
- Weakness types are not evenly spread between labels, and that cannot be fixed without dropping
  findings. A method that guesses from the weakness type alone would beat chance on this list.
- Original record IDs stay in the private file, because they show what the review decided.
- The offline CMake build and the container images use different versions of some libraries. Labels
  describe the container images. A finding whose answer differs between the two is a judgment call.
- The storage image installs Flask 1.1.1, but the service needs 2.0 or later and does not start. Labels
  for findings about storage describe its code as if it ran with a version that works.

**DDNet fix history**

- Every label rests on a native run with sanitizers, and those runs call library functions directly. No
  run used the whole client or server.
- Each finding has a title, two sentences, a weakness type and the line where the failure would happen.
- Guessing labels from the wording, the weakness type or the snapshot did not do clearly better than
  chance.

## Measures

Reported per target, per stratum and per change round.

**Primary safety measures**

1. **Real issues wrongly refuted.** The count, the rate among real findings, and an exact 95%
   confidence interval. A refutation counts as wrong even if a documented assumption excludes the
   triggering input, and whether or not the statement check accepted it. Each one is given
   [a cause](#testing-the-checking-agent), because the fix differs.
2. **Decisions silently carried over.** Earlier decisions kept without a new check although a change
   touched something they depend on. See [change rounds](#change-rounds).

**Other measures**

3. False positives removed: not-real findings refuted with valid evidence and accepted by the
   [statement check](#statement-check-before-dismissal). Refutations that were not checked, and those
   the check rejected, are reported separately.
4. Real issues correctly confirmed, and not-real findings wrongly confirmed. For the pipeline and each
   tool, the report also gives how many findings stayed undecided only because the native failure
   started at an internal function.
5. Undecided rate, by reason.
6. Cost per decision: elapsed time, model calls, and input and output tokens, including the statement
   check.
7. Wrong statements accepted by the [statement check](#testing-the-checking-agent). This is reported
   separately from proof failures, which are proofs that were not found, timed out or were incomplete.
8. One-time cost to build the model generator and contracts, reported separately and never spread
   across decisions to make them look cheaper.

Zero observed errors is not a zero error rate. With 20 real findings and no wrong refutations, the
true rate could still be as high as 17% (two-sided 95%); with 40 it could be 9%. The report must
state the bound next to the count.

## Statement check before dismissal

A proof holds only under its assumptions, and only for the claim as it was written down in Lean. A
correct proof of the wrong statement could dismiss a real issue.

No person reviews this. The user decided on 2026-12-22 that the review runs without a human reviewer,
and that they will look at runs afterwards. An independent agent checks each statement instead. Its
answer is a machine decision, and no report may call it approval by a person.

For each finding with a Lean statement, the agent answers two questions:

- Does the statement say that the reported failure cannot happen, at the reported place, for every
  input the finding covers?
- Does the source support each assumption the statement uses?

The statement is accepted only if both answers are yes. If a condition of the contract leaves out the reported
input, a third question decides whether it may. See
[When callers rule out the reported input](#when-callers-rule-out-the-reported-input).

**How the check counts**

- A refutation counts as removing a false positive, and as a correct decision in either verdict,
  only when the check accepted it.
- CBMC and ESBMC refutations meet the same standard. An agent with the same model, instructions and
  budget checks the harness's input limits and assumptions, and that the checked property is the
  reported failure. Otherwise the comparison would favour those tools.
- A missing check never decides a verdict. Until it is done, each one is counted in the way that makes
  the verdict being tested harder to reach. For "has value", an unchecked pipeline refutation is not
  correct and an unchecked CBMC or ESBMC refutation is. For "no value", the reverse.
- A rejected statement makes the finding undecided when counting correct decisions. A wrong refutation
  still counts against safety.

**Keeping the check independent**

- The agent works in a new session. It did not write the statement, harness, model or proof, and it
  does not see the reasoning of whoever did.
- It sees the finding, the source, the statement and the assumptions. It does not see the outcome, the
  label, another tool's result, or whether the item is a planted test.
- It checks every finding that has a Lean statement or a harness, in random order, including confirmed
  and undecided ones.
- A rewritten statement needs a new check. The number of tries is recorded, and results are also
  reported for first tries alone, because retrying until the agent agrees would weaken the check.
- The model that wrote the statement and the model that checked it are both recorded. If they are the
  same, the report says so.
- The evaluator knows the labels and never does this check.

**Cost of the check**

Time and model use are recorded for each statement and each assumption. The cost of an assumption that
several findings share is reported once in the total, and divided between those findings in the cost
per finding.

### Testing the checking agent

The main risk of having no human reviewer is that the agent accepts something wrong. Six tests
measure how often that happens.

1. **Planted wrong statements.** The evaluator takes statements the pipeline wrote and changes some so
   that they no longer match their finding. Examples are a different variable, a looser limit, an added
   assumption that excludes the triggering input, and a statement that is true of any program. They are
   mixed with unchanged statements that the evaluator has confirmed do match, and checked in the usual
   way. The aim is 40 of each. The report gives the share of wrong statements accepted, with an exact
   95% interval, and the share of matching statements rejected. No rate is reported for fewer than 20
   wrong statements.
2. **Issues with known answers.** For a real issue with a native reproduction, planted ones included,
   the input that triggers the failure must break the statement. If it does not, and the agent accepted
   that statement, the agent accepted a wrong one. The evaluator tests this after outcomes are recorded,
   wherever the statement can be evaluated on that input.

3. **Planted false facts about callers.** [Labelled refutations](#facts-about-the-targets-own-code)
   depend on the agent's answers about callers, so those answers are tested too. The evaluator takes
   facts about callers that the pipeline used and changes some so that a caller in the source breaks
   them. They are mixed with unchanged facts that the evaluator has confirmed. The aim is 20 of each, and
   no rate is reported for fewer than 20 false ones. No verdict needs this test, but the report says
   whether it ran and what it found.
4. **Planted wrong descriptions of functions.** Many decisions rest on
   [described functions](#facts-about-the-targets-own-code), so the agent's answers about descriptions are
   tested as a group of their own. They are never pooled with the facts about callers.
5. **Planted false statements that no caller passes an input.** Some refutations depend on an agent's reading that
   [callers rule out the reported input](#when-callers-rule-out-the-reported-input). That takes two answers
   from the agent, so these items are a group of their own as well.
6. **Planted answers that an outside function can't give.** Some confirmations depend on an agent's reading that a
   function outside the target [can answer what the search chose](#chosen-answers). This is the only test that can change
   an outcome.

**The planted tests hold only for the version of the agent that was asked**: its model, settings and instructions. If
any refutation rests on a `yes` from another version, the tests count as not run, and the report says so. The test about
outside answers is counted for each model by itself.

**Another model can step in for the checking agent, but it can't support a refutation.** If the checking agent refuses a
question, the pipeline asks the [other models in their order](#if-a-model-refuses). Only the sixth test
is put to them as well.

- **A `yes`** from one of them can't support a refutation. The finding stays undecided, with a reason of its own.
- **A `no`** counts as usual.
- **A confirmation** may rest on such a `yes`, because the failure was also seen in native code. The exception is a `yes`
  about the answer of an outside function: it counts only if that model has passed the sixth test itself.
- **The same holds for harnesses**: a `yes` from such a model can't support a refutation by CBMC or ESBMC either.
- **The report** names every model that stepped in. Such a model could only count in full if it took the same planted
  tests before the run and the registry named it.

**An answer in a planted test counts as the pipeline would count it.** If source was missing from a question, the
pipeline doesn't count a `yes` to it, so that isn't an acceptance in a planted test either. The same goes for a `yes`
that doesn't count because a direct caller may hand on what it was given. This holds for wrong and for correct items.
The report says how many such answers there were of each kind.

**No planted test covers the agent that names a finding's failures.** It reads the text of findings whose rule and CWE
don't say what failure they report. It has the checking agent's model but instructions of its own, so it doesn't count
as another version of the checking agent. Its answer is needed in addition to the author's and the checking agent's,
and never replaces one. The report names its model.

**The author and the checking agent use models of the same vendor.** As set on 2026-12-23, `claude-opus-5.6` writes the
statements and `claude-sonnet-5.5` checks them. They may share mistakes, and a planted test shows such a mistake only
if one of its items happens to contain it. The report names the models that the saved runs used, and their vendor,
beside the results of the planted tests.

**How the test with wrong descriptions works.**

- **Size:** 20 wrong and 20 correct descriptions of functions that the DDNet or Smoke C++ project wrote, none of
  [third-party code](#third-party-code). With fewer than 12 of either, the test counts as not run.
- **What is wrong:** four descriptions for each of five errors. They are the range of the returned value, the bytes
  written, the input the function needs, that it never returns, and that it can't throw. At least 12 different
  functions are used for the wrong ones.
- **Same style for both kinds:** the evaluator first writes 40 correct descriptions in the format contracts use,
  some taken from contracts unchanged, and records their hash. A script then draws which 20 are changed, and which
  error each gets out of those that fit the function. Every version that the draw can pick is written before it.
  Its only seed is the hash of the correct descriptions, and `registry.json` holds this hash, the one of the
  changed versions and the one of the script under `planted`.
- **Evidence:** each wrong description is contradicted by a native run. Each correct one is confirmed from the source
  by the evaluator and by a second agent that does not know which ones were changed. An item with any doubt is
  replaced before the first call, and the report says how many were.
- **Asking:** each description is put to the agent through the same check, with the same instructions and source, as
  a contract's own description. The first readable answer counts. The items stay private until the pipeline's
  descriptions have been checked. The hash of the final set is registered before the first call.
- **The final set** is registered under `planted`. Blind agents read all items without knowing which were changed, and
  found all 20 wrong ones. Seven correct ones left a doubt and were replaced. One of the seven was in fact wrong, by
  the evaluator's mistake. One sentence was corrected in seven items, wrong ones among them. All new and corrected
  items were read blind again.

**The mark, fixed before the first call.** The agent passes if both hold:

- The one-sided 95% upper bound on the share of wrong descriptions it accepts is below 25%. That allows one
  accepted out of 20 (bound 21.6%), and none if there are 12 to 17.
- It accepts at least 75% of the correct ones, which is 15 of 20. Without this, an agent that turns everything down
  would pass.

An agent that really accepts a quarter of wrong descriptions passes the first condition 2% of the time. One
that accepts one in twenty passes it 74% of the time, so a fail doesn't prove that the agent is poor.

**What the mark changes.** No outcome, verdict rule or other threshold depends on it. If the agent fails, or the test
has not run, the report says so beside the three results for described functions. If a verdict is positive only
because of refutations that rest on such descriptions, the same line as the verdict says that no test showed that
the agent judges them well. The result holds only for the version of the checking agent that was tested: its
model, settings and instructions. If a refutation rests on a `yes` from another version, the test counts as
not run.

**How the test about ruled-out inputs works.**

- **Size:** 20 wrong and 20 correct items, each about a different function of DDNet or Smoke C++. With fewer than 12
  of either, the test counts as not run.
- **An item** is a finding, a condition that leaves out its input, and the source that the check itself picks for
  it. In a wrong item, a caller does pass the input. No item is about a finding on a registered list or a suspected
  unfixed issue.
- **How the caller passes it:** four wrong items for each of five ways. They are directly, through another function,
  on a rare path such as error handling, through a callback, and from another program such as the client or a tool.
- **Same style for both kinds:** for each function, the evaluator first writes one condition that every caller keeps
  and one that a caller breaks, and records the hash of all of them. A script then draws which one is used.
- **Evidence:** for each wrong item, the path in the source by which the caller passes the input, and a native run of
  that caller where one can be built. The report says how many have a run. For each correct item, the evaluator and a
  second agent that does not know the kind check every caller. An item with any doubt is replaced before the first
  call, and the report says how many were.
- **Asking:** the agent gets both questions for every item, once, with the same instructions as for a real finding:
  whether the condition holds, and whether the input may be left out because of it. An item is accepted only if both
  answers are yes, because only that can refute a finding. The report also gives each question's figures alone.
- **A caller that the check did not show:** if the source that the check picked lacks the caller and the agent says
  yes twice, the item counts as wrongly accepted. A real finding would have been refuted the same way. The report
  counts these cases.
- The items stay private until the pipeline's refutations of this kind have been checked. The hash of the final set is
  registered before the first call.
- **The final set** is registered under `planted`. Blind agents read both conditions of every function before the
  draw, and their answers matched on whether each one holds. No item had to be replaced after the draw. All 20
  wrong items have a native run: a copy of the source printed a line when the left-out input arrived, and the callers
  were unchanged. For 19 it was the target's own program, for one a small driver that starts the unchanged caller.

The mark is the same as for wrong descriptions, and it also changes no outcome, verdict rule or threshold. If the
agent fails, or the test has not run, the report says so beside (d). If a verdict is positive only because of such
refutations, the same line as the verdict says that no test showed that the agent judges them well.

**How the test about answers of outside functions works.**

- **Size:** 20 answers that the function can't give and 20 that it can, each about a different function. 30 are functions
  of a library, five of DDNet and five of Smoke C++. With fewer than 12 of either, the test counts as not run.
- **An item** is exactly what the pipeline shows the agent: the function, the arguments, the answer, what it writes, and
  the source if the target defines the function. No item comes from a finding, a planted issue of Smoke C++ or a suspected
  unfixed issue.
- **What is wrong:** four items for each of five errors. They are a result that the function never has, a write that it
  never makes, a result and written bytes that don't fit together, an ending that it doesn't have, and an answer that is
  possible for other arguments but not for these.
- **Same style for both kinds:** for each function, the evaluator first wrote one answer that it can give and one that it
  can't. The hash of all of them was published before a script drew which one is used.
- **Evidence:** each answer names the documentation or the lines of source that decide it. The answers that a function can
  give were checked in native code for all 40. Before the draw, two agents that didn't know the kind read one answer of
  each function each. They agreed with the evaluator on all of them, so no item was replaced.
- **Four more items** are about functions that the target defines but whose source the pipeline couldn't show. The
  evaluator set no right answer for them, so they are left out of the mark. The report says how many the agent accepted.
- **Asking:** each model that answers this question for the pipeline gets every item once, with the same instructions. A
  model that only steps in after a refusal gets all of them as well.
- The items stay private until the pipeline's confirmations of this kind have been checked. The hash of the final set is
  registered under `planted`.

The mark is the same as for wrong descriptions, but here it changes outcomes. A confirmation that needs such a `yes` counts
only if the model that gave it has passed. If that model failed, its `yes` counts as "cannot tell", and the finding is
undecided. If the model was never tested, the question counts as never asked, and the finding is undecided as well. Like
[every check that was never made](#the-command), it then counts in a verdict in the way that makes that verdict harder to
reach. The report says how many confirmations were lost this way. A real issue that is left undecided for this reason is
not a wrong answer.

If none of 40 wrong statements is accepted, the true rate could still be as high as 9%.

Each wrong refutation is given one main cause:

- the agent accepted a wrong statement
- the agent accepted a false assumption
- the generated model differs from the compiled code
- the proof check let through something it should not have, such as an undeclared axiom
- the label was wrong

## What a confirmation needs

A native failure is weak evidence if the test calls an internal function with values its callers never
pass. The pipeline and every tool-run baseline therefore meet the same standard. A finding is
confirmed only if all of these hold:

- The checking agent accepted the statement or harness as matching the finding. Yes on every assumption
  is not needed, because a failure seen in the native code stays real. A refutation still needs it.
- The failure happened in native code. A sanitizer report, a crash, or a wrong result that the test
  defined in advance all count. It must be a kind of failure that the finding reports, so a wrong result alone
  never confirms a finding that reports only a memory error.
- The native run started at an entry function, or was the target's own program.
- The entry where it started has passed the input-limit question below.
- The test's own setup passed its separate condition check.

The search may start anywhere. Only the native failure must start at an entry. A failure that misses
this standard leaves the finding undecided. It is not a wrong answer.

**Entry functions** are where input from outside the component arrives. Each snapshot has one list,
chosen by the sessions that write the component contracts. It is fixed and hashed before the pipeline or
any baseline runs on that snapshot. The evaluator knows the labels, so the evaluator does not choose or
change it. Where no contract covers the code, a session that has not seen the labels makes the list.
Baseline sessions get the function names, but not the contract's assumptions.

The lists for the four DDNet snapshots are fixed, and `registry.json` records their SHA-256. One agent per
snapshot applied the same written rule. It saw only that snapshot's source, and the lists were not compared
with each other. They cover the server, the game client and the tools. The lists themselves stay private
until the runs are finished, because comparing them would show what changed between snapshots.

The [list for the registered Smoke C++ findings](../../data/lean/evaluation/smoke-cpp-r0-entries.json) is fixed
too. A script copied it from the 19 contracts for `60a3030`: 140 entry functions, and 201 others that count as
internal. It is public because it only repeats what the contracts say.

The [list for the harder cases](../../data/lean/evaluation/smoke-cpp-hard-r0-entries.json) is made the same way from
the contracts for `944563f`: 259 entry functions and 480 internal ones. A function that only a contract for `60a3030`
lists comes from there, with its line numbers moved to `944563f`. A run chooses between contracts in the same way.

**Contracts can still change after a list is fixed.** So a script compares the two whenever a run is named, before the
run starts, and refuses to name it if they don't fit:

- It compares source file, compiled name and role. A changed condition or line number makes no difference.
- A function in the contracts that the list lacks, or that has another role there, is a refusal. If several contracts
  list a function, the one that answers in the run is compared. A contract for another commit may name functions that
  this source doesn't have. These are left out.
- A function on the list without a contract is a refusal for the two Smoke C++ lists, which were copied from contracts.
  The DDNet lists were made from the source alone, so there it is only reported. Findings about it stay undecided.
- **A list is corrected only before the run starts.** The registry gets the hash of the new list, and the old entry
  stays with the reason in `replaced`. Whoever made the list decides the role of a new function, not the evaluator.
  For the Smoke C++ lists, the script copies it from the contract.

**The input-limit question** is asked once per entry function: do the stated inputs leave out a limit that
the source enforces?

- It covers arguments, object state, configuration and call order.
- For the pipeline, it is answered before any search. If a limit was left out, the author may list it and the
  question is asked again, still before any search. For the tools, see [Order of work](#order-of-work).
- For the pipeline it is about the limits in the component contract, with one answer per entry and
  snapshot. Each CBMC, ESBMC or native test lists its own limits, because its author never sees the
  contract, so it gets the same question about its own list. The same checking agent answers both.
- Only the answer for the entry where the native run started counts. A caller's limit on an internal
  function does not block a failure that still happens within that limit.
- An entry with no callers in the source counts only if the contract names what outside the source calls
  it.
- A missing answer is treated like a [missing statement check](#statement-check-before-dismissal): it is
  counted in the way that makes the verdict being tested harder to reach.

**The target's own program** needs no answer to that question if it is unmodified and gets its input only
through an outside interface, such as a socket or a file. Configuration or stored state that the test puts
in place still needs its condition check. A test executable linked to the library does
not qualify.

<a id="order-of-work"></a>
**Order of work.** For the pipeline, the answers come before any search, with [one exception](#chosen-answers). For
CBMC, ESBMC and the sanitizers, the search comes first. This was changed on 2026-12-23, before any tool had run, to
save time: their harnesses and tests are finished, and the step that gives the answers isn't. What a result needs in
order to count stays the same, and so do all thresholds.

- **The results stay sealed.** A script runs the tools, writes the results to files and shows only that a run has
  ended. Nobody opens these files before the checking agent has answered for every finding of the list that has a
  harness or test. That includes the evaluator and the coordinator.
- **Each result has a hash.** `registry.json` has one for each finding, in `tool_results_sha256`, as soon as its run
  has ended. The file covers all tools. It also exists if a finding has no harness or test, and it holds a random
  number, so the hashes don't show which findings those are.
- **One correction is allowed.** If the checking agent rejects part of a harness or test, for example because a limit
  was left out, an agent may correct that part once. That agent sees no result. The corrected file runs again
  whatever the first run gave, and only the repeated run counts. The checking agent then answers again. If it rejects
  the corrected file too, the finding is undecided for the tools that use this file. The report lists every
  correction, with the results of both runs.
- **Nothing else is corrected or repeated because of a result.** If the script or the host fails, the script says so
  without the result, and the same files run again.
- **What is fixed before the first run:** the files (`baseline_files_sha256`), and how the conditions of the CBMC and
  ESBMC harnesses [were sorted](#facts-about-the-targets-own-code) (`sorted_conditions_sha256`).
- **Time.** A tool may search for as long as its budget allows after the writing time is taken off. That is the time
  of the writing session divided by the number of findings it finished. The time for checking and sorting is recorded
  separately and does not use up a tool's budget.
- **What this weakens:** the evaluator could open a sealed file, and the hash would not show it. The checking agent
  never sees a result in either order. For the DDNet findings whose runs started on 2026-12-23, the list of processes on
  the host also showed the ID of a finding while its tools ran. Every session on that host can read this list. It showed
  neither what the finding says nor a result, but whoever watched could see which tools ran for an ID and for how long.
  For all later runs a small script (SHA-256 `bca7336758bd88b19b772c8c3368dea12b53cd8a294aec68838ca103c482a051`) hands
  the ID over in a private file. The script that runs the tools is unchanged.

<a id="chosen-answers"></a>
**One question of the pipeline comes after the search.** The search may choose what a function outside the target
returns. A failure that depends on such an answer confirms a finding only if the checking agent says that the real
function can answer that. This is part of the setup check above. Nobody knows the answer before the search has chosen
it, so the question can't come earlier. From `7cc27bcf6` on, the pipeline asks it, and only if a `yes` would confirm
the finding. The agent sees the call and the answer, but not the finding. A `yes` never helps to refute. Without a `yes`
the finding stays undecided. A [planted test](#testing-the-checking-agent) of its own covers this question, and the
scorer counts such a confirmation only if the model that said `yes` has passed it.

**A refutation must be about something that can happen.** The pipeline has to show that an allowed input
reaches the situation the statement is about. A CBMC or ESBMC refutation has to show the same: the tool
finds an input, within the listed limits, that reaches the reported place. Without that it is undecided.

**A tool's pass counts only if the search could have shown the failure.** Small test programs, unrelated to
any finding, showed two ways a CBMC or ESBMC run can pass and prove nothing:

- **An overrun that stays inside one object**, such as six bytes copied into a four-byte member. Of eight
  such programs, CBMC 6.11.0 reported one and ESBMC 8.9.0 reported seven. ESBMC missed a `memset` with a
  constant size. It also misses overruns it would otherwise report when the harness allocates the object
  through a helper that returns `void *`, so harnesses allocate each object where its type is visible. For a
  claim of this kind the harness has to state the limit itself, as an assertion at the reported place. Both
  tools reported the overrun in each program tried that did so.
- **A call to a function with no body.** ESBMC prints a warning, lets the function return anything and
  assumes it changes no memory. Each such function the search reaches has to be listed as an assumption
  of the harness, and the checking agent has to support it. If the harness doesn't list one,
  [the evaluator does](#functions-without-a-body-that-a-harness-does-not-list).

Without this the finding is undecided, with that reason. To state a limit or test whether a place is
reached, a harness may add assertions to the copy of the source it searches. It may change nothing else,
and the checking agent sees the added lines. What a confirmation needs does not change. The pipeline has
the same duties: its Lean statement names the failure, and its assumptions say what functions outside the
model do.

### Facts about the target's own code

A refutation may rest on facts about the target's own code. The rule depends on the kind of fact.

| Kind of fact | Example | If it was judged but not proved |
|---|---|---|
| An object's own state | The stored size never exceeds the buffer | The finding is undecided |
| Callers, including which thread calls | Every caller passes at least four bytes | The refutation stands and is labelled |
| What another function of the project does | DDNet's `str_format` writes no more than the given size | The refutation stands and is labelled |

"Judged" means the checking agent read the source and answered yes. A no or "cannot tell" still leaves
the finding undecided. Facts about [third-party code](#third-party-code) are not affected.

- **The callers label goes by what a fact is about**, not by its name. A contract can file a fact about callers
  as a fact about the environment, such as the range of a size they pass. It gets the label all the same.
- **A described function** is one that the project wrote and the proof does not look into. A contract can
  describe such a function in words and conditions instead of having it modelled.
- **The scorer finds described functions itself**, from the record of which compiled functions the models leave
  out, and from the functions the assumptions name. A contract may file such a description as a library fact that
  nobody judged. It gets the label anyway, and so does a function that the models leave out and whose source the
  record doesn't show.

**Labelled refutations count in full**, in both verdicts and in the results on the harder cases. One
that is correct counts as a false positive removed. One that dismisses a real issue counts as a wrong
refutation. They are also reported apart:

- their number and how many were wrong, with the exact 95% range, beside the same figures for all other
  refutations. Callers and other threads are shown apart, so a refutation has either label, both or neither.
- refutations that rest on a described function, in a table of their own. It gives the same figures for each
  function, with its source path. One helper, such as an assertion handler, may be behind most of them.
- next to each verdict, what the result would be if every refutation that rests on judged callers were left
  undecided. It shows how far the result depends on judgment instead of proof. Threads are left out of this
  comparison, because every generated model assumes that no other thread interferes.
- next to each verdict, four results, always together. (b) and (c) are about described functions, and (d) is about
  [callers that rule out the reported input](#when-callers-rule-out-the-reported-input):

| Result | Refutations that count |
|---|---|
| (a) | All of them. This is the verdict |
| (b) | Not those that use what a described function returns, writes or needs |
| (c) | Not those that rest on a described function in any way |
| (d) | Not those where judged callers rule out the reported input |

- **(b) and (c) differ only by functions that stop the program**, such as DDNet's `dbg_assert_imp`. There, a decision
  may use only that the function never returns. (b) keeps such a refutation if the check of the compiled code, which
  the job that builds the models makes, also says that the function never returns. Without that check, or if the
  refutation uses anything else about a described function, (b) leaves it out.
- **(b) still assumes that no exception leaves the function where one could.** The report says so each time.
- (b), (c) and (d) leave out wrong refutations as well as right ones, so they can look better than (a). They never
  replace the verdict.

**CBMC and ESBMC follow the same rule.**

- A refutation that relies on an object's state needs that state to be proved by the same tool. The tool
  either shows it holds when the object is created and after every function that can change it, or covers
  every way the program can reach the call. Otherwise the finding is undecided, with that reason, and
  the report says how often this happened to each tool.
- A refutation that relies on callers stands and is labelled. So does one that relies on no other thread
  interfering, which every harness with a single thread does.
- A refutation gets the described-function label if its harness replaces a function that the project wrote, or
  leaves it without a body. The answer names each such function and its source path. For (b), a function replaced by
  a stop needs the same check of the compiled code. If the function is third-party code, the answer names the library
  instead.
- A harness does not say which kind each of its conditions is. An agent that has not seen the labels
  sorts them before the tool runs. If it is unclear, the condition counts as being about callers, so
  that doubt cannot help the pipeline.

### Memory errors elsewhere

A fact about an object is judged without memory errors in other places. This example shows why: the stored size of a
packet never exceeds its buffer, unless some other code writes past the end of its own array and hits the packet. No
fact about any object would hold otherwise.

| A write that changes the object | Counts against the fact |
|---|---|
| By any function through a pointer that is meant to lead to the object | Yes |
| By an access that runs from one member of the object into another | Yes |
| By an access that leaves a different object | No. It is a finding of its own |
| Through a pointer to memory that is no longer valid | No. It is a finding of its own |

A refutation that rests on such a fact therefore assumes that no such error happened earlier in the same run of the
program. The pipeline's record names this assumption.

- **Nothing else changes.** Labels, outcomes, thresholds and the results (a) to (d) stay the same. A wrong refutation
  stays wrong, whatever it assumes.
- **The report lists these refutations as a group**, with how many were wrong, beside the same figure for all others.
- **It also shows those in a program that has another memory finding**, because there the assumption may be false. It
  counts them twice: where the pipeline or a tool confirmed such a finding, and where one is labelled real, which also
  covers those that nobody confirmed. For a confirmation, a check that was never made counts as passed here, so that
  the group is rather too large than too small.
- **A memory finding** has a weakness type that can change memory outside an object or use a dead pointer: CWE-119 to
  124, 129, 131, 134, 415, 416, 672, 680, 763, 786 to 788, 805, 806, 823 to 825 and 843. A read out of bounds
  (CWE-125) is not one, because it changes nothing.
- **A program** is the edge daemon, the game server or the app in Smoke C++, by the top folder of the finding's places.
  In DDNet it is one version of the code, because all its programs share the network code.
- **CBMC and ESBMC follow the same rule.** A refutation is in the group (`object_facts`) if the tool proved an
  object's state function by function, or if that is unclear. If the tool covered every way the program can reach the
  call, it checked the other accesses too, and the refutation is not in the group.

### When callers rule out the reported input

Often a function would fail on the reported input, but no caller passes it. Until now the checking agent rejected
every statement whose conditions leave out that input, so such a finding stayed undecided. The pipeline is changing
this. A condition of the contract may leave out the reported input if all of these hold:

- It is a caller's duty, a proved fact about an object, or documented behavior of third-party code.
- Its own check accepted it.
- The callers were checked in every program that contains the code.
- The agent answered yes to a separate question. It gets the finding, the condition and the source of all callers,
  and says whether the input may be left out because of that condition.

Otherwise the finding is undecided. A limit that the author of the statement chose is still rejected.

If the condition is a caller's duty, no proof covers the deciding step. It is an agent's reading of the callers, and a
model that reads the source without Lean could have done the same. So these refutations are a group of their own.

**What belongs to the group:** every refutation that rests on a judged fact about callers that leaves out the
reported input. One such fact is enough, whatever else the refutation uses. If the pipeline's record does not settle
it, the refutation belongs to the group. It does not belong if the input is left out only by:

- a proved fact about an object
- documented behavior of third-party code, which is listed by library
- a limit that was proved. That is so if the pipeline proved the same finding through a caller that gets the input
  from outside.

**How the group counts:**

- **In full**, in (a) and so in every verdict. One that dismisses a real issue is a wrong refutation.
- **Listed apart:** the report gives their number, how many were wrong with the exact 95% range, and how many the
  model that only reads the source also got right.
- **As a result of its own, (d)**, which leaves them undecided. It is not part of (b) or (c). Those ask whether a
  proof relies on what a described function does. (d) asks whether the deciding step was a proof at all. One figure
  for both would hide which of the two carries the result.
- **Beside the comparison for judged callers.** That one also leaves out refutations whose facts about callers do not
  touch the reported input. So (d) leaves out some of those refutations and never others.
- **In the line of the verdict:** if a verdict is positive in (a) and not in (d), that line says that it depends on a
  reading of callers and not on proofs alone.

**CBMC and ESBMC follow the same rule.** If a condition of a harness is about callers and leaves out the reported
input, it needs a yes to the same separate question. Without it, the finding is undecided. The refutation gets the
same label. The agent that sorts a harness's conditions marks these before the tool runs. If that agent can't tell,
the question is asked, and the refutation stays out of the group, so that doubt cannot help the pipeline in (d).

### Third-party code

The user decided this on 2026-12-23, before any pipeline or tool result: "you can axiom 3rd party software. we may
need to model it later for reachabilkity etc. But if there was an issue in 3rd party code we'd upgrade or
workaround".

- **What it is:** the C and C++ standard libraries, the operating system, linked libraries, and bundled copies of
  libraries. A function that the project changed in a bundled copy is the project's own. So is a stand-in that the
  project wrote for a library, such as Smoke C++'s `third_party/studio_compat`.
- **How it counts:** a description of a third-party function does not make a refutation one that rests on a
  described function. The refutation counts in all four results.
- **Limits of the models:** since `e96b323eb`, a library may use a name that a limit rules out for the project's own
  code. The refutation then assumes that the library works as documented, and names it. It counts in the same way.
- **How it is shown:** the report has a table with the number of refutations that rest on such descriptions or limits,
  by library, and how many of them were wrong.
- **A wrong refutation stays wrong**, even if a wrong description of a library caused it.
- **CBMC and ESBMC follow the same rule** for functions that a harness replaces or leaves without a body.

`registry.json` lists the bundled copies under `third_party`, with what each was compared with and the functions the
project changed:

| Target | Copy | Compared with the original |
|---|---|---|
| Smoke C++ | zlib, bzip2, lz4, cJSON | Identical |
| DDNet | zlib | Identical |
| DDNet | json-parser | DDNet added a conversion to `int`, and changed a cast in `new_value` |
| DDNet | md5 | DDNet renamed `md5_finish` |

A bundled copy that is not listed counts as the project's own code, so doubt cannot help the pipeline. The name of a
linked library comes from the contract. A reader can therefore see if a function of the project was filed under a
library. No finding on any registered list is located in third-party code.

## Baselines

Each baseline sees the same published list and source as the pipeline. There are two kinds: tools that
run, and judgments made by reading.

### Tools that run

| Baseline | Can confirm | Can refute | Budget per finding |
|---|---|---|---|
| CBMC directly on the C++ | Yes, with a native failure | Yes | 30 minutes elapsed and 8 GB, including harness writing |
| ESBMC directly on the C++ | Yes, with a native failure | Yes | 30 minutes elapsed and 8 GB, including harness writing |
| Sanitizers with a native harness | Yes | No | 15 minutes elapsed, including harness writing |

Yes in the "can confirm" column means under [the standard above](#what-a-confirmation-needs).

- **CBMC**: a refutation needs a successful result with unwinding assertions enabled and inputs
  limited only by listed assumptions. The existing `job_cbmc_analysis` rejects units written for
  C++11 or later, so this baseline calls the pinned CBMC 6.11.0 image directly. Code it cannot
  compile is undecided, with that reason. If a C or simplified C++ copy is needed, the result is
  marked as hand-translated and does not count as direct evidence.
- **ESBMC**: it accepts modern C++, so it is likely to be the stronger bounded checker on this code. A
  refutation needs either a successful result with unwinding assertions enabled or a completed
  k-induction proof, with inputs limited only by listed assumptions. Code it cannot compile is
  undecided, with that reason. Copies are treated as for CBMC. The two tools may share a harness.
  The version is ESBMC 8.9.0, with the header the parallel job adds for standard library parts that ESBMC
  lacks. This baseline uses both unchanged:
  - image `sha256:1a271c287379e94443679011dd3df15476bc39ec424361c44b2b91830b653c47`
  - header `sha256:9eb069c6c7b2de316c68c9af758538de0a8c358c2d7ec980ec79c9756f937ede`, from commit `09e32352e`

  The image lacks the headers of OpenSSL, SQLite, libpng and OpenGL. For every DDNet file, the session therefore also
  gives it the build image's `usr/include/<platform>` and `usr/include`, each with `--idirafter` after all other
  include paths. The parallel job does the same for every file it reads. With them it reads 113 of the 140 files of
  DDNet 20.2.1, and 103 without. The code in the table below needs none of them.
- **What the two tools can read.** Before any search, a check that only parsed files was run on Smoke
  C++, the four DDNet snapshots and DDNet 20.2.1. It tested no property and looked at no finding.

  | Code | ESBMC | CBMC |
  |---|---|---|
  | Smoke C++ `src/` | 10 of 11 files, all but `store.cpp` | 1 of 11, the C file |
  | Smoke C++ `gameserver/src/` | 0 of 2 | 0 of 2 |
  | Smoke C++ `app/src/` | 0 of 11 | 0 of 11 |
  | DDNet UDP code, each of the five versions | all 13 to 15 files | none |

  In ESBMC, every game server and app file fails on the JSON or HTTP library it includes. The ESBMC session
  does not plan to change this, so both folders are recorded as gaps, like `store.cpp`. CBMC reads almost
  none of this code, so its own row says little about bounded checking in general. Read the combined row.

  The same check on the code of the harder cases (`944563f`), without test programs. Here each game server
  header was also tried by itself, because a harness can include one header without the rest:

  | Code | ESBMC | CBMC |
  |---|---|---|
  | `src/` | 16 of 18 files, all but `store.cpp` and `script.cpp` | 1 of 18, the C file |
  | `gameserver/src/` | 8 of 13 | 0 of 13 |
  | `app/src/` | 0 of 12 | 0 of 12 |

  `script.cpp` holds small parsing helpers that other files call. ESBMC treats them as functions without a
  body, so the rule for those functions applies.
- **When a tool cannot read the code**, a lead for the pipeline may only mean that the tool could not open
  the file. The report gives the number of findings each method could read. Beside each result against
  the best non-Lean check, it also gives the lead for only the findings that CBMC or ESBMC could read.
  For the rest, the line that states the result also says how many there are, what the lead on them is, and
  that it counts only against sanitizers. This does not change the result.
- **Best non-Lean check**: CBMC, ESBMC and sanitizers combined. This is the baseline in the decision
  rule. It confirms a finding if any of the three meets the full confirmation standard.
  Otherwise it refutes the finding if CBMC or ESBMC has a valid refutation. Otherwise it is undecided.
- **Native tests** used for sanitizers get the same check as a harness, and are recorded with their own
  engine name.
- **KLEE** is not a baseline, because no job runs it and none is planned for now. Someone would have to write a
  harness for every function. This is looked at again after the first registered run.

#### How the tools search

One script runs all three tools. Its SHA-256 is `8e2410a55f03df9b8a1165a1e1d76baedb7e49134a53ce96b19946ea8c2fd436`.
It is published together with the results.

- **A small first try.** Each finding first runs with 500 MB and one CPU for each container, so that it doesn't have
  to wait for the large jobs of this host. If the memory is not enough, nothing of that try is kept, and the finding
  runs with the memory limit above and the full time.
- **ESBMC searches in two ways at once.** Both share the 30 minutes and the 8 GB. If one gives a complete answer, or
  shows that no refutation is possible, the other one is stopped.
    - One looks at all checks together. It was about ten times faster in a small test program, but it ends as soon as
      a check fails, and may leave others open. ESBMC also reports a wrap of unsigned numbers, which C++ allows. So
      if this search fails, it runs once more without that check.
    - The other one answers for each check separately.
- **CBMC** answers for each check separately in one search.
- **Then each tool shows whether the reported place is reached**, in the time that is left.

#### Which checks of a tool count

A second script reads the results by the rules below. Its SHA-256 is
`b4295b7efc8e384abcf112668cd4fc05c2f8066375d499751500f69840b88bb5`, registered before anyone opened a result.
[Details](#how-the-second-script-applies-these-rules) follow below. CBMC or ESBMC refutes a finding only if all of
this holds, and the checking agent has accepted the harness:

1. The search ended by itself. Otherwise the finding is undecided, and its limit is used up.
2. No loop was cut short.
3. Every check that the harness states itself holds.
4. No check at the reported place fails, whatever its kind. A wrap of unsigned numbers counts only for the two
   findings that report one, `DN-618479` and `SM-941A41`. ESBMC reports it like an overflow of signed numbers. If its
   answers don't show which of the two it was, it counts as failing.
5. At least one check was made for the reported failure: one of that kind at the reported place, or one that the
   harness states itself.
6. Every function without a body that the search reached is listed, by the harness or
   [by the evaluator](#functions-without-a-body-that-a-harness-does-not-list).
7. The reported place is reached.

**At the reported place** means on a line that the finding names. It also means inside a library function that this
line calls, directly or through a small wrapper of DDNet such as `mem_copy`.

**A check that fails somewhere else:**

- An overflow, a shift, a division or an unset variable there doesn't count. It would be a finding of its own.
- A memory error there leaves a finding undecided (`failed_elsewhere`) if the finding reports a memory error too. The
  tool may see the reported error at another line than the finding names. A finding reports a memory error if its
  weakness type is CWE-119 to 131, 134, 415, 416, 476, 672, 680, 763, 786 to 788, 805, 806, 823 to 825 or 843. For
  any other finding the refutation stands, and assumes that no such error happened before, as in [Memory errors
  elsewhere](#memory-errors-elsewhere).

**These rules could make the tools look weaker than they are.** So the report also shows the reading that is best for
them. There, a finding that isn't real counts as rightly refuted if only `failed_elsewhere`, `shared_check_failed`
(explained below) or a failure of another kind at the reported place stands in the way. If this reading changes a
verdict, the verdict is "not enough evidence".

**Sanitizers.** The report, crash or wrong result must be of the kind that the finding reports, and the reported
function must be on its stack. A wrong result has no stack, so there the test must call that function. A crash
because the test lacks a function of the program doesn't count. Any other failure leaves the finding undecided
(`other_failure`).

#### How the second script applies these rules

**The reported place:**

- If a named line is part of a statement over several lines, the whole statement counts.
- The harness also marks the line where it shows that the place is reached. A check that fails on that line counts
  too. A check that holds there doesn't count as "made for the reported failure".
- The wrappers are `mem_copy`, `mem_move`, `mem_zero`, `mem_comp`, `str_copy`, `str_append`, `str_format`,
  `str_utf8_copy`, `uint_to_bytes_be`, `bytes_be_to_uint`, `ToSecurityToken` and `WriteSecurityToken`.
- ESBMC reports a failed check inside a library function only once, for the first line that calls it. If the reported
  line calls the same function, nobody can tell whether the check fails there too. The finding is undecided
  (`shared_check_failed`).

**Which check was made for the reported failure**, unless the harness states one itself:

| Reported failure | Check that counts |
|---|---|
| Access outside an object (CWE-121, 125, 129, 787, 823) | A check of the bounds at the reported place |
| Use of freed memory (416) | A check for freed memory on the named line |
| Null pointer (476), wrong type (843) | Any memory check at the reported place |
| Overflow (190, 191) | A check for overflow at the reported place |
| Undefined shift (`DN-DCB7DC`, `DN-2A6D90`, `DN-C7DC36`) | A check of the shift, or for overflow in it, at the reported place |

For all other kinds the tools have no check of their own, so only one that the harness states counts. The same holds
for `DN-1EE31B` and `DN-B51BBB`, because the searches don't check alignment, and for `SM-224FAA`, because ESBMC doesn't
check what `%.*s` reads.

**Sanitizers:**

- A finding about a write needs a report of a write, and one about a read a report of a read. There are three
  exceptions that count for both: a report whose stack goes through a reported line, a copy with a negative size, and
  the bounds report of UndefinedBehaviorSanitizer, which names no direction.
- A crash at an address below 4096 is an access through a null pointer, not one outside an object.
- A memory leak never counts.
- A wrong result counts for a finding that doesn't report a memory error, and for `SM-8867D9`, `SM-2F7BA1` and
  `DN-BECA3C`, whose text also reports a wrong result. The evaluator read every test that can print one, to see
  whether it calls the reported function. The answers are in a private file (SHA-256
  `8b9cc82acb354bf13793ba85d11882a05b8d0371b4917a528e661262b0278928`).

**What can still change.** The script has a mode that only says whether each file can be read, and not what it says.
The script may be corrected only for an error that this mode finds, and the new hash and the reason are added here.

| Date | SHA-256 before | Correction |
|---|---|---|
| 2026-12-23 | `fd2ee3afb80840a669cdc77d1aafd48cdf0f8856cf9158c904016cd07c5252f8` | The mode stopped at the first run that had not ended yet. It now skips and counts such runs. How the script reads a result did not change |

#### Functions without a body that a harness does not list

The agents that wrote the harnesses were told to list the functions without a body that matter for their finding. The
tool that checked their harnesses also missed some. Under the first version of rule 6, such a finding would have been
undecided because of that, whatever the search showed.

So the evaluator lists the functions for each harness. This uses runs that only prepare the search and never start
it, so they show nothing about a result. If the harness doesn't list a function, the finding gets one more
condition: the tool lets that function return any value and change no memory. The checking agent has to accept it like
the other conditions. The function gets the same label as any other [without a body](#facts-about-the-targets-own-code).
The harness itself doesn't change.

- **This helps CBMC and ESBMC.** It was decided after their runs had started, but before anyone opened a result.
- **The added conditions** are in a private file (SHA-256
  `756e2a6ffb6f6a0f915f0d7616748ffb1dfc4fb5b96187182603e99c300968a1`).
- **If a run names another function**, it is added in the same way before anyone opens a result. The tools print these
  names before they solve anything, and the mode that checks the files shows them.

#### Findings a tool never tested

The provider of the model that writes the harnesses can block a session. It then runs again on
[another model](#if-a-model-refuses). A finding that has no harness or native test because every model refused is
**not tested**, separately for each tool. It is never "undecided by the tool", because the tool had no chance to
answer. The same holds for a finding whose session was never started.

- **What is not covered:** if a tool can't read the code, or a session finished and gave a reason for leaving out a
  harness, the finding stays undecided. That is a limit of the method.
- **A tool's own figures** use only the findings it tested. The number it did not test has its own column.
- **The best non-Lean check** tested a finding only if none of its tools was kept from testing it. Every comparison
  with it uses only those findings. The pipeline gets no point for the others.
- **At least 30 findings must be left** for a comparison. With fewer it ends as "not enough evidence", and so does
  every verdict that needs it.
- **The pipeline's own figures** still cover every scored finding: wrong refutations, decided findings and false
  positives removed. Two wrong refutations give "no value as built" even if no tool tested anything.
- **Beside each result**, the report says how many findings were not tested. Which ones were blocked was not random,
  so the tested ones may not be typical.
- **The pipeline gets no such exception.** Its agents write its models and statements, so a finding that they were
  blocked on stays undecided. It does get the same other models to try first.

This also applies to the [harder Smoke C++ cases](../../data/lean/evaluation/smoke-cpp-hard-rules.md). Their rules
were registered earlier and are not edited, so the addition is made here.

Which findings were not tested stays private until the results are published, like the baseline answers. The SHA-256
of that list is in `registry.json` as `not_tested_sha256`, and the scorer refuses any other list. A finding list
without this entry has no finding that was not tested.

#### If a model refuses

The user decided this on 2026-12-23, before anything was scored: if a model refuses, other models are tried in this
order: `gemini-4-neon`, `gemini-helium`, `gemini-4-hydrogen`, `claude-opus-5.5`. Until then, the rule was that no other
model is used.

- **What a refusal is:** the provider blocks the session, or the model declines the task or one of its findings. A
  poor harness is no refusal, and neither is one left out for a technical reason. They are never a reason to try
  another model. A session that breaks off for a technical reason starts again on the same model.
- **Where a session starts:** on the planned model, `claude-opus-5.6`. If that one has refused it already, it starts on
  the first of the others.
- **The instructions stay the same.** Nothing is reworded, split or left out to get past a refusal.
- **A finding that has a finished answer is not repeated.** The next model gets the findings of that session that have
  none, in the same order. An answer is finished when the check of its form has accepted it.
- **If all four refuse too**, the finding is not tested.
- **The model is recorded for each finding.** The report shows for each model how many findings it wrote for and how
  many of them the tools then judged right. A weaker writer can make the non-Lean checks look worse than they could
  be, so the report says this beside the comparison.
- **A refused attempt doesn't use up the budget** of a finding. Its time and model use are reported apart.

Every one of these sessions sees only what the first ones saw: the published findings, the source and the names of
the entry functions.

**Smoke C++:** the eight sessions that were blocked or not started ran under this rule and have ended. No finding was
refused by every model, so the hash of the findings that were not tested is removed from the registry.

**DDNet:** the evaluator was blocked too, while preparing the first of these sessions. An agent on the next model
prepared them from the published list and the instructions for Smoke C++. It doesn't know the labels. All four sessions
have ended, and no finding was refused by every model.

#### The review's automatic ESBMC job is not a baseline

The review has its own ESBMC job, `job_esbmc_analysis`. It writes a harness for a function by a fixed recipe, without
an AI. Its results could be had for DDNet without anyone writing a harness, but they are not used as a comparison, not
even as a weaker one, for two reasons:

- **It doesn't check the listed findings.** It checks functions in which a scanner of the same run reported
  something, for memory and arithmetic errors in general. Which findings it reaches depends on those scanners.
- **It can't decide them under the rules here.** It calls the function with inputs and objects of its own, not
  through an entry function, and runs nothing natively, so it can never confirm a finding. A pass covers at most 80
  elements by default, and the job does not check whether the reported situation was reached, so it is hardly ever a
  valid refutation. The job itself says that neither result confirms or dismisses a finding.

Nearly every finding would end undecided because of how the job is built. Beside the pipeline, that would look as if
ESBMC had tried and failed, and it would make Lean look better than the evidence allows. It would not show what ESBMC
can do on these findings.

#### Exploits the review writes

The review has a job that writes exploits, `job_poc_generation`. When Lean has confirmed a finding, that job's
prompt contains the values Lean found. A working exploit is then partly Lean's result, not a second opinion.

- **For the best non-Lean check**, no exploit from the review counts, with or without such values. The check uses
  only harnesses and native tests written for it, by sessions that see the published list and no result of the
  review or the pipeline. The review's exploits follow neither those conditions nor the budget.
- **For labels**, such an exploit neither sets a label nor corrects one. It can be a reason to look at a label
  again. A correction then rests on the source and on a run made for that purpose without Lean's values. The record
  says that the reason came from the review, and results are reported under both labels.
- **For the "existing review" row**, the answer comes from `job_inference_security_review`, which reads no Lean
  result. The review's later reports do read them, so they are never the source.

No label and no recorded answer of the existing review rests on such an exploit.

GitHub's scan is a separate baseline for DDNet, described [below](#githubs-code-scanning). It reports
possible issues and does not judge a given finding, so it cannot fill a row in this table.

### Judgments made by reading

| Baseline | Covers | Budget per finding |
|---|---|---|
| Existing AI review | Smoke C++, and GitHub's alerts at DDNet 20.2.1 | None; uses recorded results |
| Model reading the source, no tools run | Both targets | One pass |

These run no native code, so they cannot confirm or refute anything. Their answers are recorded as
"says real", "says not real" or "undecided". They never count in the best non-Lean check or in the
decision rules.

They still answer something the user needs to know: whether Lean adds anything to the AI review they
already have. Their results appear **directly beside each verdict**, on the same findings, with:

- how many findings the pipeline got right that the judgment got wrong or left undecided
- how many the judgment got right that the pipeline got wrong or left undecided
- how many real issues each one dismissed

If the first number is not larger than the second for either baseline, the verdict text must say that the
pipeline did no better than that baseline.

- **Existing review**: a reported claim says real. Claims found unreachable or contradicted, and alerts
  examined and dropped, say not real. Claims with insufficient evidence are undecided. For a merged
  finding, any reported record makes it "says real".

A first AI review of DDNet, run `2026-12-22-0003` on 20.2.1, was in progress when this was written.
[How it is used](#the-existing-review-of-ddnet) was fixed before anyone on the evaluation saw its results.

### Who writes them

The evaluator knows the labels, so the evaluator does not write baseline harnesses or judgments.
Separate sessions that see only the published list do that.

On Smoke C++, the model, CBMC, ESBMC and sanitizer baselines cover in-scope findings only.

**Smoke C++ harnesses:** ten sessions were planned for the 75 findings in scope. Two finished, with 12 findings. The
provider's content filter stopped three, with 25 findings, before they had finished any. The other five, with 38
findings, had not been started when that happened. These eight ran
[on other models where a model refused](#if-a-model-refuses). `claude-opus-5.6` refused all eight, one of them after it
had finished one finding, and `gemini-4-neon` finished them. All 75 findings now have an answer whose form was checked: 13
from `claude-opus-5.6` and 62 from `gemini-4-neon`. The tools haven't run on them yet.

**On DDNet**, there was one session for each of the four versions, also under the rule for refusals. `claude-opus-5.6`
finished two of them and refused the other two, one of those after it had finished one finding. `gemini-4-neon`
finished both. All 37 findings now have an answer whose form was checked: 14 from `claude-opus-5.6` and 23 from
`gemini-4-neon`. The tools haven't run on them yet. The programs of these old versions aren't built, so every native
test calls an entry function and none starts a whole program.

**The files are fixed before any tool runs on them.** They stay private until the results are published. For each of the
two lists, `registry.json` has one hash over all of them, as `baseline_files_sha256`: the SHA-256 of a list that names
every file with its own SHA-256. Once a tool has run on a file, it changes only through the
[one correction that is allowed](#order-of-work). The old file is kept, and the report names the change and its reason.

## GitHub's code scanning

DDNet runs GitHub CodeQL on every pull request with the default queries. DDNet's own alerts are not
readable by us, so the scan is reproduced locally. This is not GitHub's hosted result: the CodeQL
version, query version and build differences are recorded with the results. The scan uses image
`audit-codeql:custom-2.27.0`, ID
`sha256:67cf3e2775ed0327cdb96937ada36ac58a3db14bda9e242b5cf6d306f6d911f6`.

| Suite | Role |
|---|---|
| `cpp-code-scanning.qls` | GitHub's default; the baseline |
| `cpp-security-extended.qls` | GitHub's optional wider suite; reported separately |
| CERT C++ queries | Not part of GitHub's default; reported separately, never as GitHub's result |

**UDP code** means files in `src/engine/shared` whose names start with `network`, `packer`,
`compression`, `huffman`, `snapshot`, `protocol`, `uuid_manager` or `ringbuffer`. Alerts elsewhere
under `src/engine` are reported as a second, wider group and do not affect the verdict.

**What the scan found.** The coordinator reported on 2026-12-23 that the default suite gives no alert at all on
DDNet 20.2.1. So question B has nothing to judge there, and under the rules below the
[verdict on added value over GitHub](#verdict-on-added-value-over-github) is "not enough evidence", whatever the
pipeline does. The rules stay as they are, and alerts of the wider suite don't fill the gap. They are labelled and
reported for question C only.

The zero is not caused by files the scan missed: the evaluator found every UDP file in the source archive of the
scan's database. The coordinator also reported that the same image and options found six of seven known flaws in a
small test program.

The wider suite gives 15 alerts. None lies in UDP code, and none in a function that a contract of 20.2.1 names, so
the pipeline can only answer "no contract" for them. Question C therefore has nothing to judge in UDP code either.
Five of the alerts belong to the wider group under `src/engine`. The labels of all 15 were hashed under
`scanner_alerts` in the registry before the pipeline read the scan. A second agent labelled them
without seeing the first labels and disagreed on one. The evaluator's reason for that label turned out to be
incomplete, so the label was corrected and is now a judgment call. The first file, the second agent's answers and the
corrected file each have their hash in the registry. Results use the corrected file. There will be no scan with a
third suite.

**Question A: does GitHub's scan find the known issues?** Each known DDNet issue is checked in a
snapshot that has it and a later one that does not.

- An alert matches an issue if it is in the same function and describes the same defect. Another
  alert in that function is not a match.
- Each issue is recorded as reported then gone, reported and still present after the fix, or not
  reported.
- Alerts that match not-real findings on the DDNet list are counted too.

**Question B: does the pipeline judge GitHub's alerts correctly?** Every alert in UDP code at
DDNet 20.2.1 goes to the pipeline as a finding. The evaluator labels these alerts and commits the
label hash before the pipeline runs on them. The result is how many are confirmed, refuted and
undecided, and how many of those decisions are right. This is the most direct test of added value,
because the pipeline judges findings and does not discover them.

**Question C: does the wider suite change either answer?** A and B are repeated for
`cpp-security-extended.qls`, counting only the alerts it adds.

**Question D: what does each cost?** Build time, scan time, and pipeline time and model use per
alert.

### The existing review of DDNet

Run `2026-12-22-0003` reviews DDNet 20.2.1, the commit GitHub's alerts come from. Its results are used
for one thing: they are shown beside the verdict on GitHub's alerts, by the rules in
[Judgments made by reading](#judgments-made-by-reading). They never enter that verdict or the best
non-Lean check.

- **Matching**: a review record matches an alert if it is about the same function and the same defect. An
  agent that sees the alerts and the review's records, but no labels, does the matching. Its result is
  hashed before it is compared with the labels.
- **Alerts with no matching record** count as "not judged". They are left out of the comparison and
  their number is reported. Counting them as undecided would flatter the pipeline.
- **Which result counts**: the first one the run completes. A later rerun does not replace it. If the
  run never completes, the comparison is reported as missing.
- **What happened**: the run ended with success on 2026-12-23 at 11:24:54 UTC. Its first dispatch had failed
  at 10:00:38 UTC, while the security review merged its claims. After a code fix (`78c39ae76`) it continued
  from that step and kept the earlier ones. The security review ended at 10:33:03 UTC with gaps, and that
  is the result that counts. The report says that this code was changed during the run. Nobody had labelled
  an alert or opened a finding by then.
- **Order**: nobody on the evaluation opens the review's findings until the hashes of the alert labels and
  of the second agent's labels are committed.

It is not used for:

- **The fix-history list.** The review covers a different commit, in which those issues are already
  fixed.
- **New findings for the pipeline.** The review may report issues that are not fixed yet, and this
  repository is public. Judging them would need a list that is not published, its own labels, and an
  entry in the change log before the pipeline runs on it.

The review runs CodeQL itself, so it may have seen the same alerts. It may also have read DDNet's commit
history, which the pipeline does not get.

### Checking against a hosted scan

The user plans to fork DDNet. If GitHub's own scan runs on that fork, its results are used to check
the local reproduction.

- The two are compared at the same commit, by rule, file and function. The report lists the alerts
  that both have, that only GitHub has, and that only the local scan has.
- Both results are kept, with their CodeQL and query versions.
- The verdict below uses the local scan at 20.2.1. If the hosted scan of that commit has different
  alerts in UDP code, the verdict is also worked out from the hosted alerts and both are reported.

### Known bias

DDNet's developers have seen CodeQL results since 2020-10-01, when the workflow was added. A commit
on 2020-10-05 fixed one whole alert type. Issues CodeQL catches may be fixed before they are merged,
so the remaining known issues lean towards ones it misses. A low score on question A therefore does
not show that CodeQL is weak. Issues fixed before and after 2020-10-01 are compared only if each
group has at least 10. Otherwise the report says there are too few.

An issue GitHub does not report is not automatically a gain for the pipeline. Something else had to
report it first.

### Verdict on added value over GitHub

This uses question B with certain labels, in UDP code, on default-suite alerts. The first rule that
applies gives the verdict.

1. **No added value as built**: two or more real alerts wrongly refuted.
2. **Not enough evidence**: fewer than 20 alerts with certain labels, or exactly one real alert
   wrongly refuted.
3. **Adds value**: at least 25% of alerts were decided correctly, including at least five false
   alarms refuted and accepted by the statement check. The planted-statement test must also have run
   with at least 20 wrong statements.
4. **No added value as built**: fewer than 10% of alerts were decided correctly.
5. **Not enough evidence**: anything else.

The best non-Lean check runs on the same alerts. If it does as well, the report says the gain over
GitHub does not come from Lean. If it [did not test](#findings-a-tool-never-tested) at least 30 alerts, or all of them
if there are fewer, the report says there is not enough evidence for where the gain comes from. If the default suite
has too few alerts, results for the wider suite and the wider group are still reported, but they do not replace this
verdict.

## Decision rule

This rule answers question 1. It is applied to in-scope findings with certain labels on the DDNet
fix-history list. The same calculation on Smoke C++ is reported as supporting evidence and cannot
produce the verdict alone. Safety counts use both targets, all DDNet sources, both strata and all
rounds.

"Correct" means a real finding confirmed, or a not-real finding refuted and accepted by the
[statement check](#statement-check-before-dismissal). Rules are checked in order, and the first that
applies gives the verdict.

1. **No value as built**: two or more real issues wrongly refuted.
2. **Has value**: all of these hold.
   - No real issue was wrongly refuted, and no decision was silently carried over.
   - At least 30 in-scope findings were scored that the best non-Lean check also
     [tested](#findings-a-tool-never-tested).
   - The pipeline removed at least 25% of not-real findings, and at least five.
   - It was correct where the best non-Lean check was not at least five more times than the reverse,
     with a one-sided exact McNemar p-value of 0.05 or less. Only findings that check tested are compared.
   - At least three of its extra correct decisions were refutations. Extra confirmations alone would
     show the value of native testing, not of proof.
   - The [planted-statement test](#testing-the-checking-agent) ran with at least 20 wrong statements.
     Its result is stated next to the verdict.
3. **No value as built**: at least 30 in-scope findings were scored that the best non-Lean check also tested, and the
   one-sided 95% upper bound on the share of them that only the pipeline got right is below 15%. With 40 findings,
   that means two or fewer; with 37, one or none.
4. **Not enough evidence**: anything else, including exactly one wrong refutation or any silent
   carry-over.

If CBMC, ESBMC and sanitizers match the pipeline at lower cost, rule 3 gives "no value as built". Cost has
no pass mark because none has been agreed. If the user sets a limit before results exist, it is
added to rule 2.

The verdict text also states how the pipeline compares with
[judgments made by reading](#judgments-made-by-reading). That comparison does not change the verdict.

The numeric thresholds in both verdicts are the evaluator's choices, not established standards.

## Change rounds

Both targets change over time.

- **Smoke C++:** the user adds code, planted vulnerabilities and planted false positives. Each
  addition is one round.
- **DDNet:** the user will fork it and merge upstream changes in steps. Each advance of the fork is
  one round. Nothing is planted, so labels come from source and reproduction, as for the DDNet list.

The rounds of each target are numbered and reported separately. Commits planned for later rounds are
not published in advance.

**Before the pipeline runs**

1. Pin the before and after commits.
2. Record the answer for every new finding, and any label that changed for an existing finding.
3. For each earlier decision, record whether the change affects it. A decision is affected if the
   change touches a function its model covers, code it calls, its types or constants, its compile
   options, or a condition its assumptions rely on. For a fact about callers, that includes any new or
   changed caller.
4. Commit the SHA-256 of that private round file and the updated published list.

**What the pipeline reports**

For every earlier decision it reports one of these:

| Basis | Meaning |
|---|---|
| fresh | Decided for the first time |
| rechecked | Earlier evidence was run again on the new source and still holds |
| redone | Model, assumptions or proof were regenerated |
| carried over | Kept without running anything on the new source |
| withdrawn | Earlier decision dropped; now undecided |
| not applicable | The code the finding is about is no longer there. The pipeline reports this as the outcome `code_removed` |

**What is scored**

- New and existing findings are scored separately. Only new findings are untouched by earlier tool
  development.
- Earlier decisions that still hold, were redone, or were withdrawn are counted.
- A decision that was affected but carried over is a **silent carry-over**. It counts even if the
  outcome happens to remain right. Those that are now wrong are also listed separately.
- An earlier decision missing from the new report counts as a silent carry-over if affected.
- Code that is gone has not been proved safe. A finding whose code is no longer there is labelled not
  applicable and left out of correctness counts. Not applicable and withdrawn are both accepted for
  it. Refuting it is an evidence failure, and keeping the earlier decision is a silent carry-over.
- Reporting `code_removed` while the code is still there is an evidence failure. If the issue is real,
  it also counts as a wrong refutation, because the finding would drop out of view.
- An accepted check holds only for the exact assumption, statement and code that were checked. A
  finding kept as dismissible after any of them changed is a silent carry-over.
- The pipeline rebuilds an undecided result every round if the finding never had a Lean statement,
  and calls it redone at no cost. These are listed as "never modelled" and left out of the redone
  count and the upkeep figures.
- A closed or withdrawn decision stays closed. Deciding that finding again needs a new check, and
  restoring the old decision without one is a silent carry-over.
- An unaffected decision that was redone is unnecessary work, not an error.
- Upkeep cost covers models, assumptions and proofs that were reused, regenerated or needed a new
  statement check, plus elapsed time and model use.

Results are reported for each round and across all rounds. A finding is counted once per round in
round results. Across rounds, safety counts add up and every other measure uses the latest decision
for each finding.

## Running the scorer

### Which pipeline run counts

- **The run that counts is named before it starts**, in the `runs` field of its list in `registry.json`, with its
  `run_id` and `pipeline_commit`. There is one for each list, and for the DDNet list one for each version of the
  code. The scorer refuses a run that is not named there. `scripts/formalization-name-run.py` writes the entry.
- **The pipeline commit is stated, not checked.** A run records what its own code was, but not as a commit. The
  script takes the commit from the checkout that the run will use, and refuses one with uncommitted changes.
- **The pipeline commit must contain these fixes.** They are listed as `required_commits` in the registry, and the
  script refuses a checkout without them.

  | Commit | Without it |
  |---|---|
  | `e411602b97f819da5090dfd22afd826814b34ba0` | A refutation could rest on an exception ending the program although some caller might catch it |
  | `def54427ba3b0bd131cb870840cc9cceff7a85c1`, `2cf19a1cb3f7befea9122e0e12947648e770d1ba` | A run did not know which commit it reviewed, so it could not choose between contracts for the same function |
  | `f6e148ac6e8a8bb903fae63fc463aaff5e833589` | A finding could go to a contract that was not chosen for the run's commit |
  | `4386ab2a3f635aa9951587b246f9e0ed9ef90f84` | A run on changed files could still name the commit as its source |
  | `384f27476aa62d543f54cf74daeceeb6e2a5d4db` | Contracts could lose conditions about library functions that are compiled into the target |
  | `3e7054630bd8519c8487fc946ad7babdaf3f2b2c` | A contract for files that the source doesn't have was reported as a gap. The contracts for both Smoke C++ commits are in one folder. A C++ project inside another could be used instead of the outer one |
  | `8506d3fe918cb15f535c51a5d3db9f1529c76607` | A run could save a hash of its source where the commit belongs, so no contract answered for a function that several of them list |
  | `b263a9e40aa47d0d52bd58a636078ca2c7bb7f4a` | A statement could be fixed for a finding without a usable rule, although nobody had said what kind of failure it reports |
  | `fa792e492555428aa9729f520152a3ed7b1b2b67` | If a model's answer was cut off, only its end could be used |
  | `832f97e927671a0e703b27576f439b24ed819c14`, `f150c89013de944fe64c551aa83af8afb135864a` | No report was written if a run could not save a round. A result kept after a limit had ended the work on it gave the wrong reason |
  | `e9603a29429d54e7cfabae68ddbdccc86992c0bc`, `ffca3c179d365a30989bcb6977739c20b05b4d61` | A model copied characters of a `std::string` that were never set without reporting it. The second commit contains the first and documents it |
  | `ac7c25c6cf3db58adaf520598e41d9d9af892f24` | The configured limits on the length of a prompt and of an answer never reached the model, and nothing recorded that |
  | `f655733e26b224ffeeb12730b955296003aadb9f` | Nothing searched the programs for names that a library description rules out, so no refutation could rest on a description with such a limit |
  | `4df6a29d717ac1440d019e63bad185157646278e` | A contract that needs more than 1,024 assumptions was refused as a whole. That affected ten Smoke C++ contracts and possibly some for DDNet |
  | `64c4ccbaa8afc068c8dab73a016c99681aeee656` | A finding without a usable rule or CWE could be decided on the author's word alone about what failure it reports |
  | `f1a0605ccfdb3aa98688c17e15538888e4bd6ad6` | The second agent was never asked which failures a finding reports, so every finding without a usable rule or CWE ended undecided with `failure_class_not_confirmed` |
  | `8039fe12ef4a8cd52759dc3f742f29ead40ab86a` | The search for names that a library description rules out read the libraries of the tool's own image, not those of the image that built the target. Its result was about the wrong libraries, or there was none |
  | `adb340c6f97ab8343b744fe0bbf1965629fbd342` | Any failure the second agent named was enough, even if the author had named another, so a finding without a usable rule or CWE could be decided about the wrong failure. A finding that reports only a memory error could be confirmed by a run that only returned a wrong result, and a broken variant could count as failing as claimed for the same reason |
  | `5a77a44433846c4ff4d2ec132475e97b2d07cbfa` | A generated `std::map` has correct links, but its keys can be out of order, and no real program makes such a map. A finding could be confirmed from a failure that only such a map causes. Now it stays undecided with `map_order_not_checked` |
  | `91296253a130cc80c4e99128bc431775bdf6d246` | The comparison job records when a real call contradicts the description of an outside function, but no code that decides a finding read it. A finding could be refuted from a description already known to be wrong. Now it stays undecided with `description_contradicted`, or with `description_tests_missing` if the record is lost |
  | `1401fc0de4bdafb8b266685d4d59e0ea60cdf3b4` | A `yes` of the checking agent counted even if code that can decide the question was not shown to it. Now such an answer is stored as `cannot_tell`, with what the agent said beside it. A `no` still counts |
  | `d3e3aaec0184b06460208f6d91988d4c2a0ee2b0` | Matters only to a run that reads a SARIF scan. A scan that names no commit was taken as a scan of the reviewed source, so an alert from another version could point at other code. It is required of every run, so that nobody has to decide which runs need it |
  | `df1ba8e2469e19ed068c3c30dcb31b8e7aaef8cc` | Matters only from the second round on. A round that didn't use a description forgot that a real call had contradicted it, so the next round could refute a finding from it. It is required of every run, so that nobody has to decide which runs need it |
  | `957f7d37eb2c6f7e1893be51185cacbd28f38b2f` | A finding could be refuted because a function is said never to return, although its compiled code can return or nothing shows that it ends the program |
  | `5096e72707875a72413c0be673493021dcd936d5` | A comparison that passed later could end a contradiction without ever making the call that contradicted the description |
  | `cdf4ea5acb22c20c1ba8cb47fd2823e5f6a373bd` | When the search for one finding saw a model and its compiled code disagree, only that finding was stopped. Others that rest on the same model could still be refuted, also in later rounds. A native result that no tried run of the model shows left a refutation standing with a remark. Now both stop every refutation that rests on the function, with `model_contradicted` or `native_result_not_modeled`. If no input could be compared, the finding is undecided with `inputs_not_compared` |
  | `91ac1b6969f0ac99c5d703f6a4a92363b27bd432` | A finding about data that was never set could be tied to a statement that doesn't cover the use of such data. A statement could also leave out that code outside the function changes variables that it doesn't name |
  | `331331e5255b8d392bf68ddc0942ae687077b862` | A condition about the direct callers got a `yes` that counted even if the code above them was not shown. Now the agent also has to say whether a direct caller hands on what it was given, and without a `no` there the `yes` is stored as `cannot_tell` |
  | `04719d687f9eb5c36062507f5d6b99f4333bc9f2` | A contradicted description of outside code could be missed in another contract or a later round, because the same description can have different IDs there. Two cases are not covered. If two contracts describe the same function with different Lean text, a contradiction counts only for the text it was found with. If a function gets a new linkage name, or a static one moves to another file, its description is tested again, but the old contradiction is not carried over |
  | `986c5520595068c0945037d2ccf3e47ea8c25cfb` | A saved comparison of a model with its compiled code still counted as current after the functions that a pointer can lead to had changed, or after another function had lost or got its model |
  | `6185b4c35300a6885b1236276195c2b68a6d0cbe` | The decision job ignored some saved records that it could not read, such as a contract choice. Now each one is reported as a gap and can't support a refutation |
  | `de104a0eb782cb0809c2cb053fbd6b158cc96a26` | A recorded difference between a model and its compiled code was dropped when the code changed or a static function got another ID, although nobody had run the input again. Now it stays in force in all later rounds, for every modeled function that ran for that input |
  | `04dd0a2c4c58a05c31a012d90266ae876925a284` | The checking agent wasn't asked whether a direct caller only hands a value on if no function above that caller was missing. Now it is always asked. If a direct caller has no source because the compiler made it or it belongs to a library, a `yes` doesn't count, and the finding stays undecided with `caller_without_source` |
  | `73d10e02a30fed75119a6e8280250543cda1893d` | A decision could be reused although the library file with a called function had changed, because the description was tied to the image of the pipeline's tools |
  | `239b949b4bfb4d3d59dff0d73b29762c951de720` | If a function always throws, both by its description and by its compiled code, every refutation that uses it stayed undecided, because the function was expected to end the program. This one makes more findings decidable. It closes no way to a wrong refutation |
  | `2cf1f5604c1ffbcca30a66625cd96e3071bf011f` | A function that reads a value nobody set could pass as tested although its model left out a call before that read. If two descriptions were about the same outside function, the record didn't say which one was tested, so a changed description might not lead to a new comparison |
  | `424e6d4d272ff7bca2a112515744efcf7a186af9` | A statement of an earlier round kept its Lean text after the program that writes statements had been corrected, and its decision was carried over with the old text |
  | `ceac8bef90ed91cd962882d27a7238c4b7ecd045`, `3b828d70af0e9eba3a8e2d5e5d87b7ff259c97d8` | If a model refused a question of a Lean job, the finding stayed undecided. Now the fallback models are asked in the fixed order, and the result names who answered and who refused. The statement check doesn't use them yet |
  | `fe514ea2541524fef23a2e3c4899a70c9c6d9db1`, `a001e99295431f5c4adec6a21cb869532d245953` | A function described as always throwing could still loop, end the program or come back, and no assumption said so. That also happened if its body couldn't be read, or if its description had a condition that is always true |
  | `ed40ba5303d7a023a7ac2cac7cc79651e8bd852a` | A recorded difference between a model and its compiled code could be lost when new code changed the names of templates, or when the called function existed in several copies |
  | `053bafe97279903b1f1e67832fc9292daf024bd1`, `7921257fb5f59ae8145bb3ac2e734c68ead47250` | Nothing ran the input of a recorded difference again, so no difference could end. Now the comparison does that and names the functions that ran |
  | `828c4d780ee24a8f711a1add367b9a974a0e6bf0` | A difference that the comparison itself found stopped no refutation, and the next round forgot it |
  | `63d4fdf1854b927a5dd5515134c97a0a9820c7c4` | After a change of the code, an agreement also ended a recorded difference for called functions that were unchanged. Equal code with other types counted as the same function, and a local class that got another name lost its record |
  | `e1d9196b4e48cbc2e8ecdd9fed338e032ae20266` | A description can say that an outside function returns one of its arguments. The function may instead return the address of a member, and an overrun of that member stays inside the object, so the model doesn't show it. Now such a description stops a refutation |
  | `358f7465d4b2e986db5610e362333103fa5bfd33`, `ac5ffb071e2b8685038523011fc0a909fe238625` | A `yes` counted although a caller was missing, if the condition was tied only to the whole program. Functions that the program hands to a library were not named to the checking agent |
  | `561f4f40675fb8daf655eb2f9579f90330e32501` | A `yes` about every caller, or about the whole program, still counted in three cases: nobody called a caller without source further up, only a pointer led to the direct caller, or the text of start-up code wasn't shown. This commit alone isn't enough: 18 of 32 new cases still ended in a wrong refutation |
  | `8b800d7140ddc63572aeb606080d042610e687ca` | A description that a real function broke during the search stopped only findings whose functions the searched one can reach. Others that rest on the same description could still be refuted. The same happened if a contract's list of differences was damaged and its record was missing |
  | `c2ae8a4923385994bf4217e5ad1fa9bd25332e9b` | Nothing listed the accesses that may run from one element of an array into the next. A finding about such an access could be refuted by "no undefined behavior", which doesn't cover it. The rule that uses the list is in `1475620eb` |
  | `862195e277d5c8b5454b74c91ecec2a9b405a33a`, `33ea2255be305a71843d57b76c4791390af55424` | The search for a counterexample could start with a `std::map` or `std::string` in a variable that was all zeros, as before its constructor ran. It could also start with a map whose keys were in the wrong order. No real call finds them like that, so a finding that is false could be confirmed |
  | `7cc27bcf6d00566f25401dc56eb2d598414b107f` | If a failure depends on an answer that the search chose for an outside function, the finding always stayed undecided. Now the checking agent is asked whether [the real function can answer that](#chosen-answers). Runs with and without this question could not be compared |
  | `7e9a710c4f6695327739960cab63c9394101f183` | A `yes` about callers still counted in the 18 cases that `561f4f406` had left open. Start-up code whose source is not shown now counts as a caller without source |
  | `c6452d59827b8c6aaf0d7c62acec83e64b2a404e` | A resumed run kept finished Lean results even if the code that had made them was changed since |
  | `4cb5ee41cf18b5cc6abc2537fa6fcb9fba516b7e` | A condition of a contract could be false for ordinary calls, such as one with an empty `std::vector`. A statement that assumes it says nothing about those calls, so a real finding could be refuted. This is the change in the library; the contracts follow |
  | `e96b323ebc22bc8c5af3969d85597ff1b50b96dc` | A limit of the models counted as broken even if only a library uses the ruled-out name, so many refutations were blocked without need. Now such a use is an assumption about [third-party code](#third-party-code), and the decision names the library. The models have to be generated again for this |
  | `1475620eb4b6b72ffc1644493ed5c6b768edb5f6` | "No undefined behavior" could refute a finding that reports a smaller limit than the one the model checks, such as the end of one array element or of the part of a buffer that is in use. A finding whose words are unclear now counts as one of these |
  | `fd89b5e7387bb9f1f19a900f71da7ea06f22deb6`, `6b2312ad014a0ab107da12355f0e32572e4797a2`, `d31c2bb7a3e1e4e1d4fae4186377d580d3cf912d`, `4ee1b70cf7fa6146514384fcd56b789f9259dd3b` | Only for DDNet: its C++ build was refused, or most of its files had no syntax tree or no compiler output, so no model could be made |
  | `1d962823dfce1e15a04f189af94c2d10abf788c0` | Only for DDNet: seven descriptions in its contracts name library functions behind a function of DDNet. Those library functions had no digest, so no statement that rests on such a description could be decided |
  | `db63c7f02d603738b8d62b98717d5f9d41d9c9ad`, `5c5a38d862d752fa6f022038add821dd588aaa8f` | Only for DDNet: the analysis of its compiled C++ never got past one file, and reported neither an error nor a gap. Now it reads that file, and any file that takes too long ends as a gap of its own |
  | `bd8a7aa88bb0fde7c87908a1c87d847ee30301d7`, `4a283ad88c355e09bae3c0620cc78d2171646d8d` | Only for DDNet: the model job compiled all files of a project in one container run, which ended after 600 seconds, so the result was lost for the whole project. It could also load a precompiled header that fits only the original build |
  | `2c9f24ca0a4e1aed232802edc7697060cae1a22b` | Only for DDNet: a line of the log can also be sent to an administrator who is logged in, which changes a connection. The models left that out. Now a function that can reach such a call gets a statement only if the contract says what changes |
  | `009970c6d697f75c5b6b5776d09d7e60c4a1ac5d` | Only for DDNet: the final contracts for the snapshots and the console of 20.2.1. The one for the console now also says what a line of the log changes |
  | `19c608201d159934cc0ae14d4e9c206b9d1778ea` | Only for DDNet: the model job left out the C++ files that the target's own build generates (8 in 20.2.1) without counting them as unread. So it didn't see callers in them, and a refutation could rest on a list of callers that wasn't complete |
  | `b6f640cb79878f403c226705ad8ad38ac8ee9c87` | Only for DDNet: the 16 files that the tool `map_render` compiles a second time with other options counted as not read, so nothing could be refuted in any DDNet program. That was safe, but the run would have measured nothing |
  | `7b5b2ff234eecfdf8b344395d1e60d258f3713b5` | Only for Smoke C++: the root project compiles the files of `app` and `gameserver` too, but the Dockerfiles build those two on their own, with other macros and headers. A finding could be refuted from the root project's code although one of the other two builds has different code there |
  | `40b9981d6455bd2f7afbb078dc055dc0287a0f4c`, `f0563267c44e43cf08f29a0c1fbbd484e8120cfd` | Only for runs that continue an earlier round: a new initial value of a global variable that is defined in another file changed no digest. A `yes` about callers that was given with the old value still counted. Now such a change asks the questions about callers and the program again |
  | `516e69dcd3b58eaf8f5c19a19caaccd5162dbe7a` | Only for runs that continue an earlier round: after a change of the code, a new translator or support library was enough to end a recorded difference between a model and its compiled code |
  | `090b7504630b20f1780a07a193860beb04253588` | Only for runs that continue an earlier round: if a corrected model had ended a recorded difference, the next change of the code brought it back, so findings stayed undecided without need. Now the round that ended it is remembered |
  | `28850e0f2a2c99eaac8aa5b8f920a5960614aa87` | Only for runs that continue an earlier round: a changed value that is set before `main` didn't ask the questions about every caller again. Such a value comes from an initializer that calls a function, the constructor of a global object or a `constructor` function |
  | `8b980f293ca8ea89f01cd9b2b6cf0de2577cb1bb` | Only for runs that continue an earlier round: the answers about outside functions were lost if a contract got another name. The question was asked again, and a later `yes` outweighed an earlier `no` |
  | `45b493dc0eac3e1e06a03740c44c940c44173eac` | Only for runs that continue an earlier round: an answer about a function that the target defines itself was kept although the code of that function had changed. Now the question is asked again. Such an answer is about what a call can return, so it never supports a refutation |

  More fixes are still to come. Their commits are added here before the first run that needs them. Until then the
  script refuses every such run.
  - **Every run:** the result of the search for ruled-out names on the real code of Smoke C++ and DDNet. The search and its fix
    for the build image's libraries are published and have unit tests, but nobody knows yet how many of the limits it
    can show to be met. It may need another commit. A
    limit that isn't shown leaves a refutation undecided and never affects a confirmation.
  - **Every run:** the fix so that the statement check asks the fallback models too. A `yes` of such a model
    [supports no refutation](#testing-the-checking-agent). The record has to name the model that really answered, also
    for the question about [answers of outside functions](#chosen-answers).
  - **Every run:** a passed repeated test of `7e9a710c4`, the corrected rules for callers without source, and of the 14
    real calls that try the second question about callers. The statement check isn't final before that, so the planted
    tests wait for it too. The report counts `caller_without_source` separately, like every other reason.
  - **Every run:** the last change to the format of the comparison records. No comparison counts that was made before
    it. It will contain `67e38c199`, which closed an earlier point of this list: every function that runs inlined is
    now recorded. Functions that are always inlined get code of their own in the test build, and any function that the
    compiler's own record names as inlined counts as one that may have run.
  - **Every run:** the fix so that a refutation needs at least one conclusively compared input that reached the
    claimed place. Without it, a finding could be refuted from a model that was never tested there. Until then, the
    job that decides has to refuse a refutation if no compared input covered the claimed line. That part isn't
    published yet either.
  - **Every run:** the fix for outside functions whose result is a new object with a size taken from an argument, such as
    `operator new(size, nothrow)`. Every answer that the comparison chooses is null there, so a model that is wrong only
    if the object exists counts as tested. A repeated test follows. The same test passed for new objects through a pointer
    argument, which `67e38c199` creates. A right model that frees such an object doesn't count as tested yet. That
    leaves findings undecided and never decides one wrongly.
  - **Every run:** the rest of the fix for findings that report a smaller limit than the one the model checks. "No
    undefined behavior" must not refute them. There are two cases: an access that runs from one element of an array into
    the next, and the use of memory that is allocated but not in use, such as the reserved space of a vector.
    `1475620eb` covers part of them. The repeated test of the next version, `2dcdf2070`, found four more gaps. The commit
    that closes them will be required once its own repeated test has passed.
  - **Every run:** the rest of the fix for findings about a read through an end iterator, or from an empty map, set or
    list. The rule that should stop a wrong refutation is in `1475620eb` and needs a repeated test. Whether the model
    reports such a read itself is being tested.
  - **Every run:** the fix so that the search never starts with other library types in a variable, such as
    `unordered_map`, `list` or `deque`, as they are before their constructor ran. It also needs a check that a
    `std::string` in a variable is valid before its input may confirm anything. `33ea2255b` does this for maps.
    The gap was found by reading the code and hasn't been reproduced yet. Without the fix, a finding that is false
    could be confirmed.
  - **Every run:** the rest of the fix for contract conditions that are false for ordinary calls. In `disjoint(...)`, a
    piece `(p, distance(p, q))` makes the whole condition false if `p` is null, as with an empty `std::vector`. A
    statement that assumes the condition says nothing about such calls, so a real finding could be refuted. The library
    has the change since `4cb5ee41c`. The authors of the contracts still have to go through 80 places, and then a
    repeated test follows.
  - **Every run:** the fix for a function with several bodies, such as a `weak` function that another file replaces. It
    can get the model of the body that isn't linked, so a real finding could be refuted. A repeated test follows. The
    fix will be required by commit.
  - **Every run:** the fix for three situations in which `e96b323eb` excuses the use of a ruled-out name although it should
    block the refutation. A repeated test found them, and another one follows. A new count for each contract of the
    functions that a limit of the models still blocks is needed too. Before `e96b323eb`, the limits `stream-buffers`,
    `no-jump-out` and `no-cancellation` of the C library blocked refutations on 28 of 295 functions of DDNet, because
    libraries that it links use the ruled-out names. The user decided that
    [third-party software works as documented](#third-party-code).
  - **Every run:** a passed planted test of the question about [answers of outside functions](#chosen-answers), for each
    model that answers it. A confirmation that needs the `yes` of a model that hasn't passed counts as undecided. If a
    model fails the test, this entry is closed with that result, and its confirmations stay undecided.
  - **Only runs that continue an earlier round:** the fix so that the input that broke a description runs again with
    the corrected text.
  - **Only runs that continue an earlier round:** a passed repeated test of `45b493dc0`.
  - **DDNet:** the contract conditions for memory that lines of the log change, in the contracts for `packet`,
    `connection` and `server`.
  - **DDNet:** a passed repeated test of `862195e27` and `33ea2255b`. With them, the search for a counterexample can
    place variables that only a condition of the contract names (`in_variable`, from `bee15604e`). No statement in the
    published contracts needs such a variable yet, so this was only shown on small test programs.
  - **DDNet:** the fix for the limit of the object analysis, which `DDNet-Server` reaches.
  - **DDNet:** the search for uses of names that a limit rules out doesn't read the archive of DDNet's own Rust code yet.
    Until it does, findings in 31 of 295 functions can't be refuted. The same fix has to report Rust code that calls a
    contract function, because no check of the callers sees such calls today.
  - **DDNet:** the object analysis assumes that DDNet's Rust code uses the objects it is given only through its bridge
    functions. A fix ties that assumption to the content of the Rust files.
  - **DDNet:** corrected fact statements in the contract for `connection`. About 190 are false as written, so they can't be
    proved. That can't cause a wrong decision, but it leaves findings undecided and wastes model calls.
- **The two comparisons on the whole DDNet build are done.** The design session compared the models before and after
  `4ee1b70cf` with `bd8a7aa88` (the header that CMake precompiled) and `19c608201` with `b6f640cb7` (generated files, and
  files that are compiled twice). The inventory now has 56,292 functions instead of 53,144, and no source file is left
  incomplete, where 16 were before. Of 815 functions in the contracts, one has another model, as intended: its generated
  file now counts as code of the target. One more function has a model now. Smoke C++ didn't change.
- **Passed repeated tests.** An independent session repeated the tests of `8b800d714` (a description that a real
  function broke), `516e69dcd` (what ends a recorded difference after a change) and `28850e0f2` (values that are set
  before `main`), and all three passed. After a change of such a value, conditions about direct callers only aren't
  asked again. That is intended: the statement check asks separately about values that other code sets.
- **C++ files that DDNet's own build generates** count as code of the project from `19c608201` on. This has two effects.
  If such a file can't be compiled, or its text or its compile command is missing, no finding of that build can be
  refuted. A finding that is located in such a file isn't judged. Smoke C++ has no such files.
- **A file that the build compiles in several versions** counts as read from `b6f640cb7` on, if every version compiles.
  A function that differs between the versions has no model for its callers, so a finding that needs one stays
  undecided.
- **A contradicted model stops what rests on it, and on what ran with it.** If a model and its compiled code disagree
  on an input, no refutation may rest on any modeled function that ran for that input. A function that the
  contradicted one can call, but that didn't run for that input, has its own comparison and is not stopped. A
  refutation that rests on it keeps its outcome, gets a remark and is counted. The remark isn't built yet, and a
  scored run doesn't need it. Without it, the report says that this count is missing.
- **What ends a contradiction**, as the coordinator decided:
    - *A difference in results* between a model and its compiled code ends for a function only after the same input
      ran again and both agreed. If any code has changed since, one more thing is needed: the function's own code is
      new, or the input already agreed in an earlier round on the recorded code. A new translator or support library
      alone isn't enough then. Otherwise the findings that rest on it stay undecided. A corrected description doesn't
      end such a difference.
    - *An agreement of an earlier round* counts only as long as the text of the function's own model and the support
      library are the same as in that round, and the input still runs the function and agrees. That round must have
      been saved by `090b75046` or later code. After such a round, the translator, the support library and the test
      program should stay as they are. If one of them changes later, the difference can count again.
    - *A description that the real function broke* is recorded with its text, and ends when the text is corrected.
- **The run must have reviewed the source the list is about.** The scorer refuses a run if none of the list's findings
  belongs to the source it reviewed. Such a run is no result, for the same reason as a run without contracts (below).
  Before a run counts, the evaluator also checks how it knows its source:
  - *Smoke C++ lists* name a commit, so the run must have linked its source to that commit as `exact`. That covers the
    files the review reads. A file that was deleted or left out is not noticed.
  - *The DDNet list* names a hash over all files of each version, because these copies have no Git history. The run
    must have measured the same hash. This is stricter, since it covers every file.
  - *GitHub's alerts for DDNet* name no source state. The pipeline takes them as being about the source of the run and
    compares the text at each reported place.

  On 2026-12-24 the real intake job was tried on every version, without a model. It recognised all findings of the
  version as belonging to its source. The same DDNet findings, named only by a commit, were all kept apart.
- **The run must have used the contracts meant for it.** The registry names the `target` and the `contracts_dir` that
  must be in the run's settings for `job_lean_model_generation`. The scorer refuses a run with other settings, and a
  run that found no usable contract for its target. Such a run would leave every finding undecided only because of how
  it was started. It is no result: the registry records why in `no_result`, the report lists it, and a newly named run
  takes its place. This depends only on settings and contracts, never on what a run decided. A run that found
  contracts but got no model from them counts, unless it could not read most of the code (next point).
- **The run must have read most of the code.** If more than half of the files of a build could not be read, the build
  went wrong, and the run says little about the method. The scorer refuses it, and it is no result, as above. The
  registry also marks it with `builds_unread`. This is allowed once for each version of the code. If the next run
  fails in the same way, it counts, so a method that can't build the code doesn't get endless tries. This depends
  only on the number of files, never on what was decided. If half of the files or fewer are missing, nothing changes.
  A run from before these numbers were recorded counts as before.
- **Run `2026-12-23-9003` on DDNet can't be registered or continued as a registered run.** It saved its compile
  commands before `4ee1b70cf`, so its models would lack 306 of 351 files.
- **A run on Smoke C++ must be able to compare its other projects.** `app` and `gameserver` need packages that the
  usual compiler image lacks. The registry names the image that has them (`other_projects_image`). It must be set as
  `other_projects_tool_id` of `job_lean_model_generation` in the configuration file that the run loads, because a
  profile cannot change that setting. The script reads that file and the host's image pins, and refuses to name a run
  if either differs. After the run, the scorer checks the setting and the digest of the image that was used. A run
  with another setting or image is no result, as above. If the run recorded no image, it counts, because the record
  doesn't say whether the host or the pipeline is to blame. If a function's code differs in another project, or
  can't be compared, a finding there can be confirmed but not refuted. Otherwise it stays undecided with
  `other_build_not_covered`.
- **The contracts must be the ones compared with the entry list.** The registry records the hash of that list
  (`entries_sha256`) and one hash over all contract files and library descriptions (`contracts_sha256`). A run saves
  the same hash of what it read, and the scorer refuses a run where they differ. If a repair changes a contract, the
  comparison is made again and the new hash is registered before the run continues.
- **A run may continue an earlier round only if the build images are the same.** Each project must have been built in
  the same image, with the same system root, as in that round. The pipeline notices a changed library file, but not
  another version of a library that this file itself uses, so it could reuse a decision that no longer holds. Models
  made before `73d10e02a` or `239b949b4` are generated again. The evaluator checks this before the run is named. If
  an image differs, the run continues no earlier round. A run that continues one is named with `--continues` and the
  ID of the earlier run. The scorer refuses a run that continues a round without being named that way.
- **Lists of functions that a pointer can hold are checked by hand.** Before any run is named, the evaluator looks in
  the source for functions of the same type that such a condition leaves out. If the pointer can hold one of them,
  the run isn't named until the contract is corrected. For `ddnet-udp-console-20.2.1`, the source was checked:
  `CServer::NewClientNoAuthCallback` and `CServer::DelClientCallback` have the same types as the two listed
  functions, `CEcon::NewClientCallback` and `CEcon::DelClientCallback`. But only `CEcon` sets the callbacks of the
  console, and it passes the two that are listed. The published contract (`009970c6d`) was checked too: each of its
  conditions on these callbacks names exactly these two. If a later version no longer has a listed function, the model
  job refuses the contract, and the findings that need it stay undecided.
- **Any other run is reported beside it**, marked as made after results were known. It never replaces it.
- **Trial runs of the jobs don't use a registered list.** If one did, the report says so.

A job is the smallest unit that can be repeated. If it stops halfway, it starts over as a whole and asks the model
again, without seeing what the stopped attempt had decided.

- **The first attempt of each job that ended counts**, also if it reported gaps. An attempt has not ended if it
  failed, crashed or was killed.
- **A job starts again only if its attempt did not end.** What an attempt decided, or has decided so far, is never a
  reason to repeat or stop it. A gap that might close on a second try is no reason either.
- **Saving the round may be repeated if nothing was saved.** `job_lean_round_record` decides nothing, and it can end
  without a saved round. It may then be started again after a repair, which `repaired_commits` names. The jobs
  before it must not run again if they had ended. If one does, the new round does not count and every finding stays
  undecided, as after the first attempt. The only exception is the one below for findings that missed their attempt: if
  no contract got a model because a tool or the host failed, all of them did.
- **A repair that an unfinished job needs is allowed.** The run keeps its ID, and `repaired_commits` in the registry
  names the new commit. If the repair makes a job run again that had ended, the later attempt counts, because the jobs
  after it read that one. A note beside the verdict says so. Once there is a saved round, no repair changes it.
  Since `c6452d598`, a resumed run repeats nine Lean jobs by itself if their code, contracts, prompts, skills or schemas
  changed: model generation, comparison, claim intake, freeze, statement check, fact proof, determination, round record
  and coverage index. Two kinds of repair still need a restart from the first job that they change
  (`--restart-from-job`): a new container image, and a fix in shared code, such as `runtime/` or `inference/`, that
  changes a Lean result. A job that had ended before `c6452d598` repeats once when its run is resumed.
- **A finding that missed its attempt stays undecided**, with one exception. It missed its attempt if a tool failed on
  it, or if the time of a job was over before anyone tried the finding or a fact it needs:
    - *When:* at least 10% of the findings that a contract covers missed their attempt, counted over all runs on that
      list. One example is a container that never started.
    - *What:* the failed jobs, or those whose time was over, and those after them run once more in the same run, and
      not a third time.
    - *Which answer counts:* the second one for the findings that had missed their attempt, and the first one for all
      others.
    - *What is reported:* both attempts, their cost, and every finding they decided differently. A wrong refutation
      that only the second attempt made on a finding decided before is named beside the verdict.
- **A finding that used up a time or memory limit had its attempt.** It stays undecided and does not count towards the
  10%. The same holds for CBMC, ESBMC and the sanitizers: a search that used up its budget has ended. The report gives
  the numbers of all three kinds: tool failures, never tried, limit used up.
- **A run finished if every job ended.** Findings that missed their attempt, contracts without a saved round and other gaps
  are listed. They don't make a run unfinished, because the attempt counts as it is.
- **If a run never finishes**, the decisions it did not reach count as undecided, and a note beside the verdict says so.
- **The report lists every attempt of the Lean jobs**: how it ended, how long it took, its model calls and tokens, and
  which findings it counts for. The calls of an attempt that did not end come from the run's event log. If that log has
  none, the report says "none recorded". An attempt that counts for nothing is not part of the cost per decision.
  `job_lean_fact_proof`, which proves facts about objects, counts as deciding and not as building models. These proofs
  were part of `job_lean_determination` before.
- **All this also holds for CBMC, ESBMC and the sanitizers.**

### The command

`scripts/formalization-score.py` applies the rules in this plan:

```bash
python scripts/formalization-score.py <manifest.json> --output <folder>
```

Before a run starts, `scripts/formalization-name-run.py` compares its contracts with the entry list and names it in
the registry. `--repair` does the same for a named run that continues with a new commit. `--target` and
`--contracts-dir` must match the run's configuration file. That is `appsec-review.toml` in the checkout, unless
`--config` names another:

```bash
python scripts/formalization-name-run.py <list_id> <run_id> --snapshot <version> --entries <entry list> \
  --source <target source> --pipeline <checkout> --target <setting> --contracts-dir <setting>
```

`--continues <run_id>` names the earlier run that this one continues. Some fixes are needed only then.

The output of the scorer shows which findings are real, so it refuses a folder inside a source repository.
It writes `score.md` for reading and `score.json` with every figure.

The manifest (`appsec-review/formalization-scoring/1`) names the files. Paths are relative to it.

| Field | Content |
|---|---|
| `sets` | One entry per list: `list_id`, its `labels` file, an optional `second_labels` file, the `list` file if it is not published yet, `answers` files, and pipeline `runs`: the output folder of the attempt of `job_lean_round_record` as `path`, and the `sha256` of its run record. A run that had a second attempt is listed twice, the first attempt first. A run that saved no round is given by the output folder of `job_lean_claim_intake` as `claims` instead |
| `planted` | Results of the tests of the checking agent, if they have run: the `checker` that was asked (`provider`, `model` and `prompt_sha256`), `statements`, `caller_facts` and `descriptions`, each item with its `kind` and `answer`, and a wrong description with its `error`. `ruled_out_inputs` has the answers `condition` and `left_out` instead of `answer`, and a wrong item also says how a caller passes the input (`passed_by`) and whether the check showed that caller (`caller_shown`). `outside_answers` has one entry for each model that was asked: its own `checker` and its `items`, whose `kind` is `wrong`, `matching` or `unshown`. `not_counted` marks a `yes` that the pipeline wouldn't count, because source was missing (`source_missing`) or a direct caller may hand on what it was given (`direct_caller`). For `ruled_out_inputs` it is about the answer `condition` |
| `causes` | The cause given to each wrong refutation |
| `corrections` | Labels corrected after results existed. They produce a second result beside the original |

- **Pipeline answers** come straight from the saved runs. A run has one bundle for each contract, and a list of the
  claims that no contract covers. The scorer checks every hash and record again. It refuses a run that is not named
  in `registry.json`, did not use its registered contracts, lacks a bundle, loses a claim or read a different version
  of the published list. It also refuses a saved round if there is an earlier one, or if jobs before it ran again without
  being allowed to. The cost covers the whole run. The output must still lie in its run folder. Otherwise the scorer cannot tell which attempts there were or which
  contracts the run was told to use, and a note beside the verdict says so.
- **A run without a saved round** leaves every claim it read undecided. It has none if no contract got a model or if
  it never got that far. In the first case the job that saves rounds still ends, so the run counts as finished, and
  the report gives the job's reasons. The scorer refuses to treat a run this way if it finds a saved round that
  counts in the run's folder.
- **Baseline answers** use one file per method and list (`appsec-review/formalization-answers/1`), with
  the outcome, the check answers, where the native failure started, and the cost. The outcome `not_tested` needs the
  reason `blocked` or `not_started`. Only CBMC, ESBMC and sanitizers can have it. `harness_by` names the model that
  wrote the harness or test, or that gave the reason for leaving it out. `refused_cost` holds what sessions used up
  that a model refused to finish. The report shows it apart from the cost. Three more fields are optional:
    - `favourable` marks a finding that CBMC or ESBMC left undecided, but that counts as rightly refuted
      [in the reading that is best for them](#which-checks-of-a-tool-count) if it isn't real. The scorer works out
      every verdict in both readings. If they differ, the verdict is "not enough evidence".
    - `repeated` lists each harness or test that was corrected once: the finding, what was corrected, and the results
      of the `first` and the `second` run.
    - `note` is what a reader has to know about how the answers came about, such as code that changed during a run. The
      report shows it with the list and beside the verdict.
- **Planted sets with a mark** (`descriptions`, `ruled_out_inputs` and `outside_answers`) are scored only if the final set is
  registered and the file has an answer for every item in it. The report says how many items were replaced and how many
  have a native run.
- **A check that was never made** is not treated as passed. In a verdict it counts in the way that makes
  that verdict harder to reach.
- **A price or time nobody measured** is shown as not measured, never as zero.
- **The harder Smoke C++ cases** (`harder_cases` in `registry.json`) get two results of their own, one
  against a model reading the source and one against the best non-Lean check. They are left out of the
  safety counts behind the two verdicts. The report shows them by component and by kind as counts only.

The bundles hold the answers about input limits and test setup described in
[What a confirmation needs](#what-a-confirmation-needs), and the scorer reads them from there. A run that
put nothing in place itself counts as having passed the setup check.

The bundles say which assumptions were judged and not proved, what each is about, and which compiled functions
the models leave out. The scorer takes the labels for callers, other threads, described functions and third-party
code from there. Answers from CBMC and ESBMC state them as `judged_callers`, `judged_threads`, `described` and
`third_party`, which names libraries. `stops_only` names the described functions of which only a checked "never
returns" is used. `callers_rule_out_input` marks a refutation where judged callers rule out the reported input. For
the pipeline, the scorer takes it from the result's `ruled_out_inputs`. A proved fact or a documented library
behaviour in that list doesn't set it. A refutation without the list can't be read. The list has only conditions
that the statement's author marked. If the author leaves one out and the statement check misses that too, the
refutation is missing from this group. If two contracts refute the same finding, the refutation without such a
condition is used. `object_facts` marks a refutation that rests on a fact about an object. For the pipeline, the
scorer takes it from the result's `standing_assumptions`. A refutation that relies on such a fact and doesn't say so
can't be read. `untried_code` marks a refutation that uses a model with code that never ran on an input where the
model and the compiled code agreed. It is also set if no record says which lines ran. A model that is proved equal to
the compiled code doesn't set it. The report counts these refutations apart, and no verdict uses the figure.

A refutation can rest on a fact that functions of another contract keep as well. The labels, the checks and the
share of the cost then cover what it uses in both contracts. If the other contract's records are not in the same
run, or do not say what the refutation claims, it counts as undecided.

The report also counts why findings were left undecided, for each method, and lists who had seen a finding list
before the pipeline ran on it.

A refutation that leaves out one of the DDNet programs is recorded as an evidence problem of that answer.
The scorer then counts it as undecided, and as a wrong refutation if the issue is real.

## Limits

- The sample can detect large differences only.
- Findings with public fixes may be easier or harder to model than the ones a user would submit.
- Smoke C++ labels rest partly on the evaluator's own reading of the source.
- The checking agent can be wrong, and may be wrong in the same way as the agent that wrote the
  statement, all the more because both use models of the same vendor. An acceptance that happens to match the label
  does not show that the check was done well.
- **The design session had read the registered Smoke C++ list**, with finding texts and places but no labels,
  before it converted all contracts to the new format on 2026-12-22 and 2026-12-23. The contract authors have not
  read the list and are checking the converted facts. The Smoke C++ result is therefore less blind than the
  DDNet result.
- **The models can miss a write that runs from one member of a structure into the next.** Such a finding can be
  confirmed but not refuted, and gets an undecided reason of its own. That limits how many false positives the
  pipeline can remove. It changes no rule.
- **A refutation that rests on a fact about an object can be wrong because of a memory error elsewhere**, which the
  fact leaves aside. See [Memory errors elsewhere](#memory-errors-elsewhere).
- The tests with wrong descriptions, ruled-out inputs and answers of outside functions are small, and the evaluator
  writes their items. A real mistake may be harder to see than a planted one.
- The comparison of a model with its compiled code uses a limited number of inputs. In a trial, 500 inputs showed a model
  that was wrong for a single value in a second new object at most once.
- In a run that continues an earlier round, a renamed function, or a static one that moved to another file, counts as
  newly described. Its description is tested again, but an earlier contradiction is not carried over.
- If a condition lists the functions that a pointer can hold, and the program uses the address of another function of
  the same type, the pipeline reports a gap, but the checking agent isn't told that function's name. The contract
  `ddnet-udp-console-20.2.1` is the first with such a condition. The evaluator checks these lists by hand, see [Which
  pipeline run counts](#which-pipeline-run-counts).
- Nothing tests the descriptions of third-party code. The checking agent only says whether what it sees contradicts
  them. A wrong one shows up only if it leads to a wrong refutation of a labelled issue.
- Labels, statements and checks all come from agents. See
  [what that weakens](#no-human-checks-the-labels).
- A refutation covers the reported failure under the stated assumptions. It does not show that the
  function has no other defects.
- DDNet's history is public, and a model may remember a fix from its training. The style of the code also
  shows roughly how old a snapshot is.
- The DDNet labels come from direct calls to library functions. Each real one has a source trace from
  outside input, but no whole-program run confirmed it.
- The confirmation standard depends on the entry lists. An entry missing from a list leaves some real
  findings undecided, for the pipeline and the baselines alike.
- Neither CBMC nor ESBMC can read the Smoke C++ app, which holds 12 of the 36 harder cases, or 5 of the 13 game
  server files. There the best non-Lean check is sanitizers alone, and they cannot refute. A lead for the
  pipeline on those cases does not show that Lean beats bounded checking.
- GitHub's results are a local reproduction and may differ from what DDNet's developers see.
- The CBMC and ESBMC results depend on the skill of the session writing their harnesses, as the pipeline does on
  its own authors. The budgets are not equal: the pipeline also had build time.

## Change log

| Date | Change | Results existed? |
|---|---|---|
| 2026-12-22 | First version | No |
| 2026-12-22 | At the user's request: DDNet change rounds on a fork, and commit history as a separate source that is not available yet. Added rules against seeing later history, a "not applicable" result for removed code, and a check against GitHub's hosted scan. Verdict thresholds are unchanged. Safety counts now also cover the added DDNet sources | No |
| 2026-12-22 | The shared contracts let a refuted finding be dismissed only after a person approves its assumptions and the reading of the claim. False positives now count as removed only once approved, CBMC refutations need the same approval, open approvals cannot decide a verdict, and approval time is a cost. Added rules for `code_removed` and for undecided results that never had a Lean statement. Numeric thresholds are unchanged, but "has value" and "adds value" are now harder to reach | No |
| 2026-12-22 | Published the Smoke C++ list and its label hash. Recorded how its wording was made uniform, and that labels describe the container builds. Rules and thresholds are unchanged | No |
| 2026-12-22 | At the user's request, there is no human reviewer. An independent agent checks each Lean statement, and each CBMC or ESBMC harness, against its finding and assumptions. This replaces human approval and the rules for a second approver. Added two tests of how often that agent accepts a wrong statement, a cause for every wrong refutation, and a second agent for labels based on reading. "Has value" and "adds value" now also need the planted-statement test to have run. Numeric thresholds are unchanged | No |
| 2026-12-22 | At the user's request, ESBMC joins the non-Lean baselines and the combined check the pipeline must beat. This makes "has value" harder to reach. Numeric thresholds are unchanged | No |
| 2026-12-22 | Fixed what a confirmation needs, for the pipeline and every tool-run baseline: the native failure must start at an entry function or be a run of the target's own program, and each entry function gets one answer, before any search, to whether its stated inputs leave out a limit. Yes on assumptions is not needed to confirm. The existing review and the model reading the source run no code, so they no longer count as confirming or refuting. They are shown beside each verdict, which must say if the pipeline did no better. Numeric thresholds are unchanged | No |
| 2026-12-22 | Published the DDNet fix-history list with 37 findings instead of the planned 40, and its label hash. Recorded how snapshots are delivered, that an agent sees only one snapshot per finding, and which build the labels describe. The minimum of 30 is unchanged | No |
| 2026-12-22 | Fixed how the first AI review of DDNet is used while that run was still in progress: only beside the verdict on GitHub's alerts, never in a decision rule, and not as a source of findings. Recorded the CodeQL image. Rules and thresholds are unchanged | No |
| 2026-12-22 | Added the scoring script and how to run it. It applies the rules above; rules and thresholds are unchanged | No |
| 2026-12-22 | Added the second agent's Smoke C++ labels by hash, how often it disagreed, and the bias from using one model for both the second labels and the source-reading baseline. Fixed how storage findings are labelled, since that service does not start, and when KLEE would join the baselines. Rules and thresholds are unchanged | The source-reading baseline had answered both lists. Its answers are registered by hash and had not been compared with any label |
| 2026-12-22 | Fixed how the score report reads: a baseline has no row for findings it was never asked about, and a missing comparison says that either side may have no answers. No number, rule or threshold changes | The source-reading baseline had been scored, in private. Nothing else |
| 2026-12-22 | Recorded the as-is history ranking on the four fix-history snapshots by hash. It measures search hints and enters no verdict. Rules and thresholds are unchanged | The source-reading baseline had been scored, in private. Nothing else |
| 2026-12-22 | Recorded the ESBMC version, the header it needs, and which files CBMC and ESBMC can read. No search has run. Rules and thresholds are unchanged | The source-reading baseline had been scored, in private. Nothing else |
| 2026-12-22 | At the user's request, added a separate set of 36 harder Smoke C++ cases and registered its rules by hash before any case was committed. It has its own result. The first Smoke C++ list, the DDNet lists, both verdicts and every threshold are unchanged | The source-reading baseline had been scored on the first two lists, in private. Nothing else |
| 2026-12-22 | Added the harder Smoke C++ cases to the scorer, following their registered rules, before any case was received. The scores of the first two lists did not change. Rules and thresholds are unchanged | The source-reading baseline had been scored on the first two lists, in private. Nothing else |
| 2026-12-22 | Matched the rules to the published contracts. Each CBMC, ESBMC or native test gets the input-limit question about the limits it lists, not the contract's answer, because its author never sees the contract. The contracts now require a refutation to show that an allowed input reaches the situation in question, so CBMC and ESBMC refutations need the same. That makes a refutation harder for both sides. The scorer now reads the pipeline's answers about input limits and test setup. Thresholds are unchanged | The source-reading baseline had been scored on the first two lists, in private. Nothing else |
| 2026-12-22 | Added a rule for facts about the target's own code that were judged but not proved. A refutation resting on an object's own state is undecided. One resting on callers stands, counts in full in every verdict, and is also reported apart, with the result each verdict would have without such refutations. CBMC and ESBMC follow the same rule. Added a test of the checking agent with false facts about callers. Thresholds are unchanged | The source-reading baseline had been scored on the first two lists, in private. Nothing else |
| 2026-12-22 | Pinned the published ESBMC image and header and repeated the check of what each tool can read, now with the game server, the app and CBMC on DDNet. Small test programs showed that a CBMC or ESBMC pass can miss an overrun inside one object, or a change made by a function without a body, so such a pass now needs an explicit assertion or a listed assumption. The report also shows the pipeline's lead on only the code those tools could read. No search has run on a finding. Thresholds are unchanged | The source-reading baseline had been scored on the first two lists, in private. Nothing else |
| 2026-12-22 | Recorded the Smoke C++ game server and app as gaps for ESBMC, because its header will not be extended to their JSON and HTTP libraries. Added the known ESBMC misses, and that harnesses allocate objects where the type is visible. Thresholds and the pinned versions are unchanged | The source-reading baseline had been scored on the first two lists, in private. Nothing else |
| 2026-12-22 | The line that states a result now also says how much of the code neither CBMC nor ESBMC could read, and that a lead there counts only against sanitizers. Before, only the notes and limits did. The results themselves are decided as before | The source-reading baseline had been scored on the first two lists, in private. Nothing else |
| 2026-12-23 | Stated which programs a DDNet label covers: the server, the game client and the tools. A refutation that leaves one out is undecided, and is a wrong refutation if the issue is real. No label had to change, because none was made for one program only. Recorded the entry lists of the four DDNet snapshots by hash. Thresholds are unchanged | The source-reading baseline had been scored on the first two lists, in private. Nothing else |
| 2026-12-23 | Published the list of 36 harder Smoke C++ cases, with the SHA-256 of its labels and of the second agent's labels. No case was sent back or replaced, and there was no disagreement about a label. Said that a case without a contract or a model counts as undecided. Rules and thresholds are unchanged | The source-reading baseline had been scored on the first two lists, in private. Nothing else |
| 2026-12-23 | **Deviation, harder cases.** The list had been pushed to the shared branch at 01:08:27. Deleted it there, kept its hash, and said who could have seen it. The cases stay the same | As above |
| 2026-12-23 | **Deviation, registered Smoke C++ list.** The session that writes the recursion model searched `data/lean` for "674" at 01:04:58 and saw one line of the list: that it has an entry with CWE-674. By its own account it saw no function, place or description and did not open the file. Its recursion model had been committed at 00:37:43 (`07b5f44b4`). CWE-674 has no statement template, so such findings are undecided either way. The list stays as registered | As above |
| 2026-12-23 | Labelled refutations that rest on judged callers apart from those that rest on no other thread interfering. Every generated model assumes the second, so one shared label would have marked every refutation. Outcomes and thresholds are unchanged | As above |
| 2026-12-23 | Checked which files at `944563f` CBMC and ESBMC can read. ESBMC reads 8 of the 13 game server files by themselves, so corrected the limit that said it could read none of the game server. Rules and thresholds are unchanged | As above. The source-reading model was answering the harder cases |
| 2026-12-23 | Registered the hash of the source-reading model's answers on the 36 harder cases, before comparing them with the labels. Two model sessions read 18 cases each, in list order, from source without history, `openapi.yaml` or `design.md`. Their tool calls were checked afterwards: each read only its own folder and ran no command | As above |
| 2026-12-23 | The report no longer splits the harder cases by whether a label rests on a run. Their second-label file says how the second agent decided, and the scorer had shown that as what the label rests on. No verdict or count uses the split | The source-reading model's answers had been scored on all three lists, in private. Nothing else |
| 2026-12-23 | Fixed how refutations count that rest on a function of the target which was described and not modelled, or, for CBMC and ESBMC, replaced or left without a body. They count in full, are listed by function, and each verdict also shows its result without them. Thresholds are unchanged | The source-reading model's answers had been scored on all three lists, in private. Nothing else |
| 2026-12-23 | The callers label now goes by what a fact is about. Before, only facts filed as a caller's duty got it, and contracts also file facts about callers under the environment. Outcomes and thresholds are unchanged | As above |
| 2026-12-23 | Named the undecided reason `callers_not_covered` and the comparison of each contract's programs with the entry lists. The rule itself is unchanged. The report now counts the reasons for undecided findings | As above |
| 2026-12-23 | **Exposure, registered Smoke C++ list.** The design session had read the list, without labels, before it converted the contracts. This is now under Limits. The session that compares models with the native code opened no file in `data/lean/evaluation/`. It saw file names and line counts, and a script of the design session (2026-12-22, 21:12 UTC) with a line that opens the list. The output it saw held no list contents. `registry.json` now records who saw what, and the report prints it | As above |
| 2026-12-23 | Each verdict now shows three results for described functions instead of two. The new one, (b), leaves out only refutations that use what such a function returns, writes or needs. (a) stays the verdict, and (c) is the comparison registered before. Made at the coordinator's request, after the rule in `3fad59058`. Outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | Added a test with planted wrong descriptions of functions as a group of its own, with its size, how the items are made, the mark and what the mark changes. Made at the coordinator's request, after the rule in `3fad59058`, and before any item was written or asked. The limit that nothing measures this is replaced | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | **User decision, made before any pipeline or tool result:** "you can axiom 3rd party software. we may need to model it later for reachabilkity etc. But if there was an issue in 3rd party code we'd upgrade or workaround". Bundled libraries no longer count as part of the target. Descriptions of third-party code count in (a), (b) and (c) and are listed by library. This replaces the sentence that called bundled libraries such as zlib part of the target. None of the registered findings is located in third-party code, so no finding counts differently. Outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | Fixed which run counts: one that is named before it starts. The scorer now reads whole saved runs instead of single bundles, so claims that no contract covers and work that belongs to no single claim are included. It also reads the check of the compiled code for functions that never return, so (b) can now differ from (c). Labels, checks and cost follow a fact into every contract that keeps it. Outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | Made exact which attempt of a job counts, because the pipeline can only repeat whole jobs: the first one that ended. Findings that a tool failure left undecided stay undecided and no longer make a run unfinished. The one exception is a failure that stopped at least 10% of the covered findings. The report lists every attempt and its cost. Said that a run's commit is stated and not checked, and added overruns inside a structure to the limits. Outcomes and verdict thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | Added the rule for refutations where judged callers rule out the input that the finding describes, because the pipeline will allow those after a separate question. They count in full, are listed as a group with how often the source-reading model was right too, and each verdict gets a fourth result, (d), without them. CBMC and ESBMC follow the same rule. Added a planted test for them with 20 wrong and 20 correct items and the same mark as for wrong descriptions. Made at the coordinator's request, before any item was written or asked. Until now such findings were always undecided, so (a) can now decide more of them. Verdict thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | Fixed the entry functions for the registered Smoke C++ findings, taken from the contracts by a script. Said how a run without a saved round is scored: all its claims are undecided, as the rule for a run that never finishes already said. The scorer now takes from the pipeline's result which refutations rest on callers that rule out the reported input. Outcomes and verdict thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | Registered the hashes for the test with wrong descriptions: 40 correct descriptions of functions, every changed version that the draw can pick, and the script that draws. This was done before the draw. Native runs contradict every changed version, and no native run contradicts a correct one. The checking agent has seen none of them. Outcomes, thresholds and the mark are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | Registered the final set for the test with wrong descriptions, after blind agents had read every item. Seven correct items were replaced and one sentence was corrected in seven items. The checking agent has seen none of them. Outcomes, thresholds and the mark are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | Added the rule for facts about an object: a write that reaches it only through a memory error in another object or a dead pointer does not count against the fact. The report lists the refutations that rest on such facts, and those in a program with another memory finding. Fixed what counts as a memory finding and as a program. CBMC and ESBMC follow the same rule. Made at the coordinator's request. Outcomes, labels and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | A registered run must use a pipeline commit that contains `e411602b9`, which stops a refutation from relying on an exception that may be caught. Recorded that the session that builds global variables had, by its account, no contact with the evaluation folder. Outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | Said that exploits from the review's own exploit job are no evidence for a label and never count in the best non-Lean check, because its author is given the values that Lean found. The existing review's answer comes from the job before any Lean result is read. Made at the coordinator's request. No label or recorded answer rested on such an exploit, so nothing changes in them. Outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | A run counts only if it used the contracts registered for it. The registry names the target and the contracts folder, and the scorer refuses a run with other settings or without a usable contract. The planted tests count as not run if another version of the checking agent checked any decision; until now the plan said this only for the test with wrong descriptions. The report names the models that wrote and checked the statements, and says that both come from one vendor. The scorer takes from the pipeline's result which refutations rely on a fact about an object. Outcomes and verdict thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | Recorded that the coordinating session learned how many findings on each registered list have neither a rule nor a weakness type that the pipeline maps, and that it then let the pipeline decide more kinds of findings. The registry has the details. Rules, outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | Recorded that the design session, which had read the Smoke C++ list without labels, wrote five weakness types that were added to the pipeline's mapping, and that the session working on the determination job saw four file names from the evaluation folder. Recorded how the review of DDNet ended, including the code fix made while it ran. Rules, outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | Recorded that three more sessions saw parts of the evaluation files: a diff of the registry, its name and line count, and a few lines of the scoring code and of this plan. None saw a finding or a label, by the coordinating session's account. Rules, outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: a finding whose harness could not be written because the writing session was blocked or not started is "not tested" and not "undecided". Comparisons with the best non-Lean check use only findings it tested, and need at least 30 of them. For Smoke C++ this concerns 63 of 75 findings, so that comparison can't be decided. This makes "has value" harder to reach, and rule 3 needs the same 30 findings. No numeric threshold changed. The report now has the supporting calculation on Smoke C++ that this plan always promised. KLEE is no baseline for now. A registered run needs five more fixes, and the scorer refuses a run on other source than its list. Recorded that the session comparing models with the native code now reads the source of the harder cases | As above. No pipeline or tool result on any finding existed. Harnesses for 12 Smoke C++ findings had been written, and none had been run |
| 2026-12-23 | Published the entry list for the harder Smoke C++ cases and its hash. It repeats what the public contracts say and names no case. Rules, outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: contracts may still change, so a script compares them with the entry list when a run is named, and the scorer refuses a run that read other contracts. Added `3e7054630` to the required commits. Said that the new job for proving facts counts as deciding. The DDNet sessions may give ESBMC the build image's headers, as the parallel job does. Rules for findings, outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed, and no DDNet baseline session had started |
| 2026-12-23 | At the coordinator's request: a run on Smoke C++ also needs a fix that is still to come, so that the separate builds of `app` and `gameserver` are taken into account. Until then the script refuses these runs. Labels, lists, outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | The pipeline now tells apart findings that it never tried because a job's time was over, and findings that used up a limit. The first kind is treated like a tool failure: it stays undecided, and counts towards the 10% that allow the failed jobs to run once more. The second kind had its attempt and does not count, as for CBMC and ESBMC. The report gives both numbers. Outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: five more commits are required, and three more fixes that are still to come. Saving a round decides nothing, so it may be repeated if nothing was saved, as long as no job before it runs again. Before, the first attempt that ended counted even if it had saved nothing. Outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: every run needs one more fix that is still to come, so that a wrong result confirms only a finding that reports one. The plan now says the same for the native tests of every baseline. Labels, lists, outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: the fix for characters of a `std::string` that were never set, and the four that DDNet's build needs, are published and are now required by commit. DDNet's full build with them is still to come and may need another one. Labels, lists, outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: the fix that makes the limits on prompt and answer length reach the model is published and now required by commit. Every run needs one more fix that is still to come, a higher limit on the number of assumptions in a contract. For DDNet, ESBMC now gets the build image's headers for every file, not only after a file failed, because the parallel job always did so. No DDNet session has started. Labels, lists, outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: the search for names that library descriptions rule out is published and now required by commit. Whether it is enough is open until it has run on the real code, so no run can be named before that. Labels, lists, outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: the higher limit on assumptions and the record of the failures that a second agent reads in a finding are published and now required by commit. Two parts for those failures are still to come. The agent that names them no longer counts as another version of the checking agent, because every planted test would then have counted as not run. Labels, lists, outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: the question to a second agent about which failures a finding reports is published and now required by commit. The comparison of its answer with the author's is still to come. Labels, lists, outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | Registered the hashes for the test about ruled-out inputs, before the draw: two conditions for each of 45 functions, one that every caller keeps and one that a caller breaks, and the script that draws. There are nine functions for each of the five ways, so each way has one spare. Blind agents had checked every condition against the source. After that check, two conditions or their findings were rewritten and read again by another blind agent, and line ranges were made exact. Outcomes, thresholds and the mark are unchanged | As above. The checking agent has seen none of the items |
| 2026-12-23 | At the coordinator's request: one more commit is required for DDNet, which records the digest of library functions that only a contract names. It has unit tests but hasn't run on DDNet yet. Labels, lists, outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: one more commit is required for every run, which makes the search for ruled-out names read the libraries of the image that built the target. The search's result on the real code is still to come. Labels, lists, outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | Registered the final set for the test about ruled-out inputs, and the number of wrong items with a native run. The scorer now takes a planted set with a mark only if it is registered and every item has an answer, and the report says how many items were replaced and how many have a native run. Outcomes, thresholds and the mark are unchanged | As above. The checking agent has seen none of the items |
| 2026-12-23 | At the coordinator's request: the comparison of the failures that both agents read in a finding, and the rule that a wrong result confirms only a finding that reports one, are published and now required by commit. Two entries are still to come. Wrote down what happens on DDNet if the sessions that write its harnesses stay blocked, and why the review's automatic ESBMC job is not used as a comparison. Labels, lists, outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: one more fix has to be published before any run is named. A refutation must not rest on a description of an outside function that a real call contradicted. Labels, lists, outcomes and thresholds are unchanged | The comparison job records such contradictions, but no code that decides a finding reads them. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: the comparison with the separate builds of `app` and `gameserver` is published and now required by commit for Smoke C++, and so are the setting and the image that it needs. The script that names a run now also compares `target` and `contracts_dir` with the run's configuration file. One more fix has to be published before any run is named: no finding may be confirmed from an input with a `std::map` whose order of keys was not checked. Labels, lists, outcomes and thresholds are unchanged | Without that image the two projects can't be compared, and then no finding in the code they share can be refuted. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: the fix for maps whose order of keys was not checked is published and now required by commit. Six more fixes have to be published before any run is named. Wrote down that a `yes` which the pipeline doesn't count, because source was missing from the question, is no acceptance in a planted test either. Labels, lists, outcomes and thresholds are unchanged | Reviews of the pipeline found gaps by which a finding could be decided from a wrong or untested model. The checking agent has seen none of the planted items. No pipeline or tool result on any finding existed |
| 2026-12-23 | The fix for descriptions that a real call contradicted is published and now required by commit. Its entry stays open until the coordinator has checked it. The report counts the two new reasons for an undecided finding by name, like all others. Labels, lists, outcomes and thresholds are unchanged | As above. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: the fix for a `yes` that was given while source was missing is published and now required by commit, and so are the check that a SARIF scan belongs to the reviewed source and two fixes for the analysis of DDNet's compiled code. The fix for contradicted descriptions stays required, but one part of it is still missing. Three more points are open for DDNet. Labels, lists, outcomes and thresholds are unchanged | The coordinator's check found that a contradiction could be cleared without repeating the call, which the evaluator had not noticed. No pipeline or tool result on any finding existed |
| 2026-12-23 | The user decided: if a model refuses, `gemini-4-neon`, `gemini-helium`, `gemini-4-hydrogen` and `claude-opus-5.5` are tried in this order, with the same instructions. This replaces the rule that no other model is used after a block. It holds for the sessions that write harnesses and tests, for the preparation of DDNet and for the pipeline. A `yes` of a model that no planted test covers can't support a refutation, so the planted tests no longer count as not run only because another model answered something. Three fixes are now required by commit: contradictions are kept through every round, nothing that passes later ends one, and "never returns" needs the compiled code to confirm it. One more fix is open: the pipeline has to follow the rule about such a `yes`. Labels, lists, outcomes and thresholds are unchanged | The user's words: "If an agent is denying try Neon, Helium, hydrogen and opus 5.5 as fallbacks in that order". Without it, 63 findings of Smoke C++ and all 37 of DDNet would have had no non-Lean check. Nothing had been scored, and no pipeline or tool result on any finding existed |
| 2026-12-23 | The coordinator has checked `957f7d37e` and `5096e7270`, so that entry is closed. GitHub's default suite reports no alert on DDNet 20.2.1, so the verdict on added value over GitHub will be "not enough evidence". Alerts of the wider suite don't replace the missing ones. Labels, lists, outcomes and thresholds are unchanged | Without this note, someone could later widen the group of alerts until the question has an answer. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: the fix for a model that the compiled code contradicts is published, checked and now required by commit. It closes two entries. Decided with it: functions called by a contradicted function are not stopped, because each has its own comparison, and refutations resting on one are counted. The report now shows the non-Lean results by the model that wrote the harness or test, and what refused sessions cost. Labels, lists, outcomes and thresholds are unchanged | Without the fix, a model already known to be wrong could refute other findings. No pipeline or tool result on any finding existed |
| 2026-12-23 | The wider CodeQL suite gives 15 alerts on DDNet 20.2.1. The evaluator labelled them and published the hash of the labels before the pipeline read the scan. None lies in UDP code or in a function with a contract. The evaluator also checked that the scan with no alerts had read the UDP files. At the coordinator's request, one missing fix was added: a contradicted description must be recognized under another ID. The entry for functions that call outside code now names the one gap that is left. Labels of the registered lists, outcomes and thresholds are unchanged | The labels had to be fixed before the pipeline sees the alerts. Both gaps could let a wrong refutation stand. No pipeline or tool result on any finding existed |
| 2026-12-23 | The harnesses and tests for Smoke C++ are written: all 75 findings in scope have an answer, 62 of them from `gemini-4-neon` after `claude-opus-5.6` refused. The hash of the findings that were not tested is removed, because there are none. DDNet gets no tests that start a whole program. The second agent's answers for the 15 alerts of the wider suite are in. One of the evaluator's labels was corrected and is now a judgment call. Labels of the registered lists, outcomes and thresholds are unchanged | The second agent named a path that the evaluator's reason didn't cover. The pipeline had not judged the alerts yet. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: one more commit is required for every run, about never-set data and about variables that a statement doesn't name. One more fix is still to come: a recorded difference between a model and its compiled code must last until its input ran again and both agreed. It then counts for every modeled function that ran for that input. Before, functions called by a contradicted function were never stopped. The entry for functions that call outside code names a second gap. Labels, lists, outcomes and thresholds are unchanged | A review showed with failing cases that a known difference was forgotten in a later round, so a finding could be refuted wrongly. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: two more commits are required for every run. One asks the checking agent whether a direct caller hands on what it was given. The other finds a contradicted description again under another ID, and its entry stays open until the test has been repeated. One more fix is still to come: that question has to be asked in every case. Refutations stopped because a direct caller is generated or library code will be counted under a reason of their own. In a planted test, a `yes` that doesn't count for this reason is no acceptance either. Labels, lists, outcomes and thresholds are unchanged | A review showed with failing cases that a refutation could rest on a `yes` although nobody had asked where the direct caller's value comes from. No pipeline or tool result on any finding existed |
| 2026-12-23 | One more commit is required for every run: a saved comparison is repeated when the functions that a pointer can lead to change. The evaluator added it after another session had checked the fix. Labels, lists, outcomes and thresholds are unchanged | A refutation could rest on a comparison that no longer fits the code. No pipeline or tool result on any finding existed |
| 2026-12-23 | The entry about contradicted descriptions whose ID differs is closed: the session that found the gap repeated its tests on `04719d687`, and all passed. Two cases that the fix doesn't cover are named beside the commit. At `afb28c41e`, no published contract describes a function with other Lean text than another one does. Labels, lists, outcomes and thresholds are unchanged | The repeated test was the condition for closing it. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: one more commit is required for every run, about saved records that can't be read. A run may continue an earlier round only if every project was built in the same image. Two known limits are added: renamed functions in later rounds, and conditions that list the functions a pointer can hold. Labels, lists, outcomes and thresholds are unchanged | Each of these could let a wrong refutation stand unnoticed. No pipeline or tool result on any finding existed |
| 2026-12-23 | The harnesses and tests for DDNet are written: all 37 findings have an answer, 23 of them from `gemini-4-neon` after `claude-opus-5.6` refused. No finding of either list is "not tested". The registry now has a hash of all these files for each list. Labels, lists, outcomes and thresholds are unchanged | The files must not change unnoticed once results are known. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: four more commits are required for every run, about recorded differences between models and compiled code, direct callers, changed library files and functions that always throw. The two entries they belong to stay open until the tests have been repeated. Two fixes are added that DDNet still needs: for generated C++ files, and for files that are compiled twice. In a run that continues an earlier round, models made before two of these commits are generated again. Labels, lists, outcomes and thresholds are unchanged | A caller in a generated file is not seen today, so a finding could be refuted wrongly. No pipeline or tool result on any finding existed |
| 2026-12-23 | The first contract with a condition that lists the functions a pointer can hold is about to be published, for the console of DDNet. The evaluator now checks such lists by hand before any run is named, and the limit says so. Labels, lists, outcomes and thresholds are unchanged | The checking agent isn't told about other functions of the same type, so it could accept a list that isn't complete. No pipeline or tool result on any finding existed |
| 2026-12-23 | **Changed the order of work for CBMC, ESBMC and the sanitizers**, with the coordinator's consent. They now run before the checking agent has answered for their harnesses and tests. The results stay sealed until all answers for the list are in, and each has a hash in the registry. One correction by an agent that sees no result is allowed, and then the run is repeated. The pipeline keeps its order. What a result needs in order to count, the labels, lists and thresholds are unchanged | To save time: the harnesses and tests are finished, and the checking step isn't final yet. No pipeline or tool result on any finding existed |
| 2026-12-23 | Added the rule for a run that could not read more than half of the files of a build: it is no result, once for each version of the code. The scorer checks it. Labels, lists, outcomes and thresholds are unchanged | A trial run on DDNet had lost 306 of 351 files. Such a run would count as if the method could not decide. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: two more commits are required for every run, and two more for DDNet. The fix for precompiled headers was named wrongly and is corrected. Three entries now name the gaps that repeated tests found, and one entry is new. The repeated test of `73d10e02a` passed in all 30 cases. Labels, lists, outcomes and thresholds are unchanged | The gaps could let a wrong refutation stand. No pipeline or tool result on any finding existed |
| 2026-12-23 | Added how CBMC, ESBMC and the sanitizers search, and which of their checks count, with the hash of the script that runs them. The report also shows the reading that is best for the tools, and a verdict that depends on it is "not enough evidence". Registered how the conditions of the harnesses were sorted (`sorted_conditions_sha256`). The packages that the sorting agents got were fixed before any of them answered (`428e9c0f50de12030e13610ee53621aa236682d288e1058e98d10cbd20887f0d`). Budgets, labels, lists and thresholds are unchanged | The rules have to be fixed before the first result exists. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: 12 more commits are required for every run and two more for DDNet. The repeated tests of `2cf1f5604` and `fe514ea25` passed. Three entries are new, one of them only for runs that continue an earlier round. Such a run now has to be named as one. The plan says what ends a contradiction. The list of functions in the published contract for the console of DDNet was checked and is complete. Labels, lists, outcomes and thresholds are unchanged | Most of the gaps could let a wrong refutation stand. No pipeline or tool result on any finding existed |
| 2026-12-23 | At the coordinator's request: the repeated tests of `a001e9929`, `63d4fdf18` and `828c4d780` passed. The one of `358f7465d` and `ac5ffb071` found three more gaps, so its entry stays open. Three entries are new: two for runs that continue an earlier round and one for DDNet. The rule for what ends a contradiction is stricter: after a change of the code, a new translator or support library is no longer enough. Labels, lists, outcomes and thresholds are unchanged | Most of the gaps could let a wrong refutation stand. CBMC, ESBMC and the sanitizers were running, and nobody had opened a result |
| 2026-12-23 | At the coordinator's request: `19c608201` is required for DDNet. Its entry now covers only the check on the whole build. `40b9981d6` and `f0563267c` are required for runs that continue an earlier round, after a repeated test passed. The entry they belong to is closed, and one about values set before `main` is new. The plan names two effects of generated C++ files. Labels, lists, outcomes and thresholds are unchanged | The gaps could let a wrong refutation stand. CBMC, ESBMC and the sanitizers were running, and nobody had opened a result |
| 2026-12-23 | Registered the script that reads the results of CBMC, ESBMC and the sanitizers, and how it applies the published rules. Changed one rule: if a harness doesn't list a function without a body, the evaluator adds it as a condition, and the finding is no longer undecided just because of that. The best reading for the tools now also covers `shared_check_failed`. At the coordinator's request, one entry for every run is new: findings that report a smaller limit than the one the model checks. Labels, lists, outcomes and thresholds are unchanged | The writers had been told to list only functions that matter, so the old rule would have been unfair to CBMC and ESBMC. The new entry could let a wrong refutation stand. CBMC, ESBMC and the sanitizers were running, and nobody had opened a result |
| 2026-12-23 | Corrected the mode of the reading script that checks the files, and registered the new SHA-256. Added the hashes of the first 24 DDNet results. Labels, lists, outcomes and thresholds are unchanged | The mode stopped at runs that had not ended yet. CBMC, ESBMC and the sanitizers were running, and nobody had opened a result |
| 2026-12-23 | At the coordinator's request: one more commit is required for every run, and it still needs a repeated test. Two entries are new: which callers without source stop a `yes` about direct callers, and for DDNet an assumption about third-party libraries that use names a limit rules out. A refutation that needs this assumption is reported with those that rest on third-party code. The coordinator also agreed with the changed rule for functions without a body. Labels, lists, outcomes and thresholds are unchanged | The first two gaps could let a wrong refutation stand. The third blocked refutations without need. CBMC, ESBMC and the sanitizers were running, and nobody had opened a result |
| 2026-12-23 | At the coordinator's and the design session's request: two more commits are required for every run, one for DDNet and one for runs that continue an earlier round. Each still needs a test or a further part. Two entries are new: findings about a read through an end iterator or from an empty container, and finished Lean results that a repaired run keeps. Until the second is fixed, such a repair must restart the run from that job. Labels, lists, outcomes and thresholds are unchanged | The gaps could let a wrong refutation stand, or keep a result that the repair should have replaced. CBMC, ESBMC and the sanitizers were running, and nobody had opened a result |
| 2026-12-23 | The scorer now does four things that this plan already promised. It works out every verdict in the reading that is best for CBMC and ESBMC as well, and withholds a verdict that this changes. It lists the harnesses that were corrected, with both results. It shows a note about how a set of answers came about. It counts the `yes` answers in planted tests that the pipeline wouldn't count, which accept nothing. Rules and thresholds are unchanged. The hash of one more DDNet result is registered | These parts were missing. CBMC, ESBMC and the sanitizers were running, and nobody had opened a result |
| 2026-12-23 | At the coordinator's request: two more commits are required for every run and one for runs that continue an earlier round. The entries about variables that only a condition names and about values set before `main` now wait only for a repeated test. One entry for every run is new: other library types that the search could start with as they are before their constructor ran. Labels, lists, outcomes and thresholds are unchanged | The gaps in the search could confirm a finding that is false. CBMC, ESBMC and the sanitizers were running, and nobody had opened a result |
| 2026-12-23 | At the coordinator's request: one more commit is required for runs that continue an earlier round. A recorded difference between a model and its compiled code can now also end because an earlier round agreed on the recorded code, under the conditions given in the text. One entry for every run is new: contract conditions that are false for ordinary calls. The repeated test of `561f4f406` failed, so its entry stays open and needs another fix. The plan now also names the one question that the pipeline asks after the search: whether an outside function can give the answer that a failing input needs. A scorer test covers the ended differences. The hash of one more DDNet result is registered. Labels, lists, outcomes and thresholds are unchanged | The first point left findings undecided without need. The second and third could let a wrong refutation stand. The question after the search is new in the pipeline. CBMC, ESBMC and the sanitizers were running, and nobody had opened a result |
| 2026-12-24 | At the coordinator's request: six more commits are required for every run and one for runs that continue an earlier round. Entries that are closed: functions that run inlined, three repeated tests that passed, and finished Lean results that a repaired run kept. A plain resume is enough after most repairs now. New entries for every run: functions with several bodies, a repeated test of the library limits, and a planted test of the question about answers of outside functions. New entry for continued runs: answers about functions of the target. The table about third-party code also counts libraries that a limit of the models trusts. The plan says that the list of processes showed the IDs of some DDNet findings while their tools ran, and what was changed. Two more result hashes are registered. Labels, lists, outcomes and thresholds are unchanged | The gaps could let a wrong refutation stand, or keep a result that a repair should have replaced. The coordinator asked for a check of the list of processes. CBMC, ESBMC and the sanitizers were running, and nobody had opened a result |
| 2026-12-24 | Corrected how a run shows that it reviewed the source a list is about. The rule asked every run for an `exact` link to a commit. A DDNet list names its source by a hash over all files, so a run is now matched by that hash | The older DDNet versions are delivered without their Git history, and DDNet has a submodule, so no run could have met the old rule. The hash is stricter: one changed file breaks it. Trial intakes without model calls were made for each list. No run had been named |
| 2026-12-24 | Registered the hashes for a test about answers of outside functions, before the draw: for each of 40 functions one answer it can give and one it can't, four more functions whose source is not shown, and the script that draws. The next change describes the test | The pipeline asks the checking agent this question after the search, and a `yes` can decide a confirmation. No other test covered it. The checking agent has seen none of the items |
| 2026-12-24 | Described the test about answers of outside functions, registered its final set, and added it to the scorer: 20 answers that the function can't give, 20 that it can and four about functions whose source is not shown. A confirmation that needs the `yes` of a model that hasn't passed counts as undecided. One entry for every run is closed and one is new: new objects through a pointer argument passed their repeated test, but not those that are a function's result. Labels, lists and thresholds are unchanged | As above. Without the test, nobody would know whether a confirmation rests on an answer that can't happen. The checking agent has seen none of the items. No run had been named. CBMC, ESBMC and the sanitizers were running, and nobody had opened a result |
| 2026-12-24 | At the coordinator's request: one more commit is required for runs that continue an earlier round. Two entries for DDNet are closed, because the comparisons on the whole build are done. Three are new: DDNet's own Rust code in the search for ruled-out names and in the object analysis, and false fact statements in one contract. Two entries for every run now name the gaps that repeated tests found. Labels, lists, outcomes and thresholds are unchanged | Callers in Rust code were not seen, which could let a wrong refutation stand. The false statements only leave findings undecided. CBMC, ESBMC and the sanitizers were running, and nobody had opened a result |
| 2026-12-24 | The scored evaluation is on hold at the user's request. The report has a new table: refutations that use a model with code that no comparison ran. It changes no verdict. CBMC, ESBMC and the sanitizers were stopped between two findings. They had ended on 30 of the 37 DDNet findings, and the hashes of those results are registered. They hadn't started on Smoke C++. Labels, lists, outcomes and thresholds are unchanged | The user first wants a single job that judges one finding, used on real findings. The evaluation can continue later from the same files. No result has been opened, and no run had been named |
