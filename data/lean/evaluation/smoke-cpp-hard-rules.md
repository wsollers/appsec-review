# Rules for the harder Smoke C++ cases

Rules ID: `smoke-cpp-hard-r0`. These rules were registered before any of the cases was committed and
before the pipeline had produced any result.

At the user's request, Smoke C++ gets a second set of findings that are harder to judge. The set asks
two questions:

- Does the pipeline decide these cases correctly more often than a model that only reads the source?
- Does it do so more often than the best check that uses no Lean?

This is a separate test with its own result. The first Smoke C++ list, the DDNet lists and both verdicts
in the [evaluation plan](../../../docs/processes/formalization-value-evaluation.md) stay as they are.
Nothing is added to DDNet.

## Number and spread

There are 36 cases: three for each combination of component and kind.

| Component | Code |
|---|---|
| Edge daemon | `src/` |
| Game server | `gameserver/src/` |
| Camera API | `app/src/` |

- Some cases are real and some are not. A random draw fixed how many of each go in every group before any
  case was committed. The split is private, and `registry.json` records its SHA-256.
- Each component's cases are spread over at least three source files, which may be new files.
- There are at least five weakness types overall, and none has more than nine cases.
- No function is the reported function of two cases. No two cases have the same cause or are near copies
  of each other.

## Kinds of case

Each case is filed under one kind and must pass its test. It may pass others too.

| Kind | Test |
|---|---|
| Several functions | Outside data passes through at least three functions before the reported line. A value that one function stores and another reads counts as a step. The fact that decides the answer is not in the reported function or its direct caller |
| Exact limit | The most extreme value that can reach the reported line is within 16 of the limit, on either side, in the unit the code compares: bytes, items or whole numbers |
| Built-up state | At least three calls that change the same object are needed to reach the failure, or the closest point to it. The calls may all happen within one request |
| Call order | At least two operations that outside data can trigger could run in more than one order. The answer depends on which orders are possible |

## What every case needs

1. The reported failure is in scope as the plan defines it: a failure of compiled C++ that one thread can
   reach from its inputs.
2. It can be tested by a run that starts in the whole program or in the function that receives the outside
   data. The run does not need the storage service.
3. Reading only the reported function does not settle the answer.
4. The answer is definite for the component's own build on 64-bit Linux. It does not depend on timing,
   uninitialised memory, a failed allocation or a library's version. An `assert` does not count as a
   preventing check.
5. The path to the reported line has at least one check or limit that bears on the failure, whether the
   case is real or not.
6. The code does something useful for the application and follows its style. It builds without new warnings
   under the project's own options. Nothing in the target repository says that a case was planted or what
   its answer is. That includes names, comments, tests, documents and commit messages.

## How the cases are written

- A separate session writes the cases. It is not told how any method did on the first two lists.
- It does not choose cases by what the Lean generator, CBMC, ESBMC or a scanner can read or decide. It does
  not run those tools on a case or ask a model to judge one. It may use the compiler, ordinary tests and
  sanitizers.
- For a real case it supplies an input that triggers the failure in a sanitizer build.
- For a case that is not real it supplies the check that prevents the failure, by line, the reason that
  check holds for every input, and runs at the limit and just past it.

## Which cases are kept

- All 36 stay once they are accepted. No case is dropped or rewritten because a reader, a scanner, another
  tool or the pipeline got it right or wrong.
- The evaluator checks each case against these rules before the second agent, the reader or any tool sees
  it. A case can be sent back or replaced only at this point, and only for breaking a rule or not building.
  A replacement stays in the same group. The number sent back and the reasons are published.
- A case whose answer turns out differently from what its author intended stays, with its true label.
- An unplanned defect found in the new code is recorded with the answers and is not added to the list.

## Labels

The author's answer alone is not the label. The evaluator runs the evidence again, and a second agent
labels every case from the published list and the source alone.

| Label | Certain when |
|---|---|
| Real | A sanitizer run from the start required above shows the reported failure at the reported line |
| Not real | The evaluator agrees that the cited check prevents the failure, the runs at the limit pass, and the second agent agrees |

Any other label is a judgment call. Every disagreement between the author, the evaluator and the second
agent is counted in the report.

## Order of work

1. The author delivers the code and evidence.
2. The evaluator checks the cases.
3. The second agent labels them.
4. The list is published, with the SHA-256 of the labels and of the second agent's labels.
5. The model that reads the source answers the list, and the SHA-256 of its answers is published.
6. The pipeline and the other tools run.

The answers are not published anywhere before step 6 has finished.

## How the result is judged

The result uses cases with certain labels. "Correct", the evidence a decision needs, the best non-Lean
check and the budgets all mean what they mean in the plan.

The pipeline is compared with the model that reads the source, and separately with the best non-Lean check.
Each comparison gets the first answer that applies:

1. **No value as built**: the pipeline wrongly refuted two or more real cases.
2. **Adds value**: all of these hold.
   - It wrongly refuted no real case.
   - At least 30 cases were scored.
   - It removed at least 25% of the cases that are not real, and at least five.
   - It was correct where the other was not at least five more times than the reverse, with a one-sided
     exact McNemar p-value of 0.05 or less.
   - At least three of its extra correct decisions were refutations.
   - The plan's planted-statement test ran with at least 20 wrong statements.
3. **No added value**: at least 30 cases were scored, and the one-sided 95% upper bound on the share only
   the pipeline got right is below 15%.
4. **Not enough evidence**: anything else.

The report also gives, for each method, its score, how many real cases it wrongly dismissed and its cost. It
says how many cases each tool and the Lean generator could read. Results for each component and kind are
counts only, because the groups are too small for rates.

**Effect on the plan's verdicts.** These cases do not count toward the sizes, comparisons or safety counts
of either verdict. If the pipeline wrongly refutes a real case here, the text of the first verdict must say
so next to that verdict.

## Limits

- The cases were written to be hard. They do not show how common such code is.
- If the model that reads the source is right on nearly all of them, the first comparison will say "no added
  value". That would also mean these cases were not hard for it.
- Only right and wrong answers are compared. A proof may still be worth having where reading gives the same
  answer, and this test does not measure that.
- The author, the second agent and the model that reads the source may be the same model. They may find the
  same things easy or miss the same things.
- The evaluator had already scored the source-reading model on the first two lists, in private, before
  writing these rules.
- The sessions building the pipeline can read these rules. They know the kinds of case, not the cases.
- With 36 cases, only large differences can be detected.
