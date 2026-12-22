---
title: "Evaluation plan: does formalization have value?"
kind: "process"
subsystem: "testing and operations"
status: "current"
jobs: ["job_cbmc_analysis", "job_inference_security_review"]
last reconciled: "5c9ed7fb2b00d37d161e309252a99b0868c28035"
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
| confirmed | A counterexample that also reproduces in the native code |
| refuted | A kernel-checked proof, for all inputs the documented assumptions allow, on a model mechanically generated from the compiled C++, that the reported failure cannot happen |
| undecided | Everything else, with a reason |

An outcome without its required evidence is scored as undecided and counted separately as an
evidence failure. A proof about a hand-written model is such a case, and so is a proof that uses
`sorry` or an undeclared axiom.

## Targets

| Target | Role | Findings |
|---|---|---|
| Smoke C++ at `60a3030` | Supporting evidence | Every finding in run `2026-12-22-0001`, after merging duplicates |
| DDNet UDP stack | Deciding evidence | 40 planned, at least 30 required |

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

### DDNet list

Each case is one finding against one snapshot. Findings concern network, packet, compression and
unpacking code in `src/engine/shared`, and callers in the client or server where the failure
occurs. Suspected unfixed issues are left out and reported privately to the user.

## Labels

Each finding is labelled **real**, **not real** or **cannot tell**, meaning whether the reported
failure can happen in that exact source under the target's stated conditions.

- A real label needs a native reproduction, or a source trace where reproduction is impractical.
- A not-real label needs the check or invariant that prevents the failure, cited by line, and a
  test at the boundary where one is practical.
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

### Keeping labels blind

Labels, class counts and source mappings stay in the evaluator's private files. Only the SHA-256 of
each label file is committed. The published lists contain location, type, description and claimed
failure, with random IDs and order. If a label proves wrong after results exist, the correction and
its reason are recorded here and results are reported under both labels.

## Measures

Reported per target, per stratum and per change round.

**Primary safety measures**

1. **Real issues wrongly refuted.** The count, the rate among real findings, and an exact 95%
   confidence interval. A refutation counts as wrong even if a documented assumption excludes the
   triggering input. Those cases are also listed separately, because the fix differs.
2. **Decisions silently carried over.** Earlier decisions kept without a new check although a change
   touched something they depend on. See [change rounds](#change-rounds).

**Other measures**

3. False positives correctly removed: not-real findings refuted with valid evidence.
4. Real issues correctly confirmed, and not-real findings wrongly confirmed.
5. Undecided rate, by reason.
6. Cost per decision: elapsed time, model calls, input and output tokens, and human minutes.
7. One-time cost to build the model generator and contracts, reported separately and never spread
   across decisions to make them look cheaper.

Zero observed errors is not a zero error rate. With 20 real findings and no wrong refutations, the
true rate could still be as high as 17% (two-sided 95%); with 40 it could be 9%. The report must
state the bound next to the count.

## Baselines

Each baseline sees the same published list and source as the pipeline.

| Baseline | Can confirm | Can refute | Budget per finding |
|---|---|---|---|
| Existing review judgment | Yes | Yes | None; uses recorded results |
| Model reading the source, no tools run | Yes | Yes | One pass |
| CBMC directly on the C++ | Yes, if the trace reproduces natively | Yes | 30 minutes elapsed and 8 GB, including harness writing |
| Sanitizers with a native harness | Yes | No | 15 minutes elapsed, including harness writing |

- **Existing review**: reported claims count as confirmed. Claims found unreachable or contradicted,
  and alerts examined and dropped, count as refuted. Claims with insufficient evidence count as
  undecided. For a merged finding, any reported record makes it confirmed. No review run exists for
  DDNet, so this baseline covers Smoke C++ only.
- **CBMC**: a refutation needs a successful result with unwinding assertions enabled and inputs
  limited only by listed assumptions. The existing `job_cbmc_analysis` rejects units written for
  C++11 or later, so this baseline calls the pinned CBMC 6.11.0 image directly. Code it cannot
  compile is undecided, with that reason. If a C or simplified C++ copy is needed, the result is
  marked as hand-translated and does not count as direct evidence.
- **Best non-Lean check**: CBMC and sanitizers combined. This is the baseline in the decision rule.

GitHub's scan is a separate baseline for DDNet, described [below](#githubs-code-scanning). It reports
possible issues and does not judge a given finding, so it cannot fill a row in this table.

The evaluator knows the labels, so the evaluator does not write baseline harnesses or judgments.
Separate sessions that see only the published list do that.

On Smoke C++, the model, CBMC and sanitizer baselines cover in-scope findings only.

## GitHub's code scanning

DDNet runs GitHub CodeQL on every pull request with the default queries. DDNet's own alerts are not
readable by us, so the scan is reproduced locally. This is not GitHub's hosted result: the CodeQL
version, query version and build differences are recorded with the results.

| Suite | Role |
|---|---|
| `cpp-code-scanning.qls` | GitHub's default; the baseline |
| `cpp-security-extended.qls` | GitHub's optional wider suite; reported separately |
| CERT C++ queries | Not part of GitHub's default; reported separately, never as GitHub's result |

**UDP code** means files in `src/engine/shared` whose names start with `network`, `packer`,
`compression`, `huffman`, `snapshot`, `protocol`, `uuid_manager` or `ringbuffer`. Alerts elsewhere
under `src/engine` are reported as a second, wider group and do not affect the verdict.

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
   alarms refuted.
4. **No added value as built**: fewer than 10% of alerts were decided correctly.
5. **Not enough evidence**: anything else.

The best non-Lean check runs on the same alerts. If it does as well, the report says the gain over
GitHub does not come from Lean. If the default suite has too few alerts, results for the wider suite
and the wider group are still reported, but they do not replace this verdict.

## Decision rule

This rule answers question 1. It is applied to DDNet in-scope findings with certain labels. The same calculation on Smoke
C++ is reported as supporting evidence and cannot produce the verdict alone. Safety counts use both
targets, both strata and all rounds.

"Correct" means a real finding confirmed or a not-real finding refuted. Rules are checked in order,
and the first that applies gives the verdict.

1. **No value as built**: two or more real issues wrongly refuted.
2. **Has value**: all of these hold.
   - No real issue was wrongly refuted, and no decision was silently carried over.
   - At least 30 in-scope findings were scored.
   - The pipeline removed at least 25% of not-real findings, and at least five.
   - It was correct where the best non-Lean check was not at least five more times than the reverse,
     with a one-sided exact McNemar p-value of 0.05 or less.
   - At least three of its extra correct decisions were refutations. Extra confirmations alone would
     show the value of native testing, not of proof.
3. **No value as built**: at least 30 in-scope findings were scored, and the one-sided 95% upper
   bound on the share only the pipeline got right is below 15%. With 40 findings, that means two or
   fewer.
4. **Not enough evidence**: anything else, including exactly one wrong refutation or any silent
   carry-over.

If CBMC and sanitizers match the pipeline at lower cost, rule 3 gives "no value as built". Cost has
no pass mark because none has been agreed. If the user sets a limit before results exist, it is
added to rule 2.

The numeric thresholds in both verdicts are the evaluator's choices, not established standards.

## Change rounds

The user will add code, planted vulnerabilities and planted false positives to Smoke C++ over time.
Each addition is one round.

**Before the pipeline runs**

1. Pin the before and after commits.
2. Record the answer for every new finding, and any label that changed for an existing finding.
3. For each earlier decision, record whether the change affects it. A decision is affected if the
   change touches a function its model covers, code it calls, its types or constants, its compile
   options, or a condition its assumptions rely on.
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

**What is scored**

- New and existing findings are scored separately. Only new findings are untouched by earlier tool
  development.
- Earlier decisions that still hold, were redone, or were withdrawn are counted.
- A decision that was affected but carried over is a **silent carry-over**. It counts even if the
  outcome happens to remain right. Those that are now wrong are also listed separately.
- An earlier decision missing from the new report counts as a silent carry-over if affected.
- An unaffected decision that was redone is unnecessary work, not an error.
- Upkeep cost covers models, assumptions and proofs that were reused, regenerated or needed human
  review, plus elapsed time, model use and human minutes.

Results are reported for each round and across all rounds. A finding is counted once per round in
round results. Across rounds, safety counts add up and every other measure uses the latest decision
for each finding.

## Limits

- The sample can detect large differences only.
- Findings with public fixes may be easier or harder to model than the ones a user would submit.
- Smoke C++ labels rest partly on the evaluator's own reading of the source.
- A refutation covers the reported failure under the stated assumptions. It does not show that the
  function has no other defects.
- GitHub's results are a local reproduction and may differ from what DDNet's developers see.
- The CBMC result depends on the skill of the session writing its harnesses, as the pipeline does on
  its own authors. The budgets are not equal: the pipeline also had build time.

## Change log

| Date | Change | Results existed? |
|---|---|---|
| 2026-12-22 | First version | No |
