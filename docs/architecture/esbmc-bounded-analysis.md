---
title: "Finding-seeded ESBMC bounded analysis"
kind: "architecture"
subsystem: "code intelligence"
status: "current"
jobs: ["job_esbmc_analysis", "job_inference_security_review", "job_review_data_indexing", "job_review_package_assembly"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Finding-seeded ESBMC bounded analysis

`job_esbmc_analysis` asks one question for each function that holds a scanner finding: **can ESBMC
find a small input that breaks a memory or arithmetic rule in this function?** The answer is context
for the finding. The [job page](../operations/job_esbmc_analysis.md) covers settings, the switch and
every gap.

## Why a second checker

[CBMC](cbmc-bounded-analysis.md) reads C and C++98/03. ESBMC uses a Clang front end and reads C++98 to
C++23, so it can check code that CBMC refuses. The two jobs run side by side with separate settings,
switches and results.

| | `job_cbmc_analysis` | `job_esbmc_analysis` |
| --- | --- | --- |
| Default | Off | Off |
| Languages | C, C++98/03 | C99 to C23, C++98 to C++23 |
| Image | Required when the job is on | Optional: a missing image is a gap |
| How a function is called | CBMC's own function entry | A generated harness |
| What grows between checks | Loop limit | Input size and loop limit |
| Branch count after a pass | No | Yes |
| Known ways to miss an error, stored in the result | No | Yes |

Both jobs share input verification, finding selection, compile-command admission, source staging,
budgets, receipts, publication and the join to findings. `Checker` in
`src/appsec_review/jobs/job_cbmc_analysis/job.py` holds what differs. ESBMC's own code is its command
line and output parser (`protocol.py`), the harness generator (`harness.py`), the engine rules
(`analysis.py`) and a header that fills gaps in ESBMC's library models (`compat.py`).

```mermaid
flowchart LR
    CPP["Accepted C/C++ source<br/>and compile commands"]
    SAST["Accepted scanner findings"]
    SELECT["Shared selection:<br/>findings to source files"]
    CBMC["job_cbmc_analysis<br/>off by default"]
    ESBMC["job_esbmc_analysis<br/>off by default"]
    INDEX["Indexed results and coverage,<br/>one set per checker"]
    JOIN["Join to each finding by<br/>observation ID, hash and lines"]
    REVIEW["Review packages, dossiers<br/>and reports"]
    LEAN["Lean decisions"]
    CPP --> SELECT
    SAST --> SELECT
    SELECT --> CBMC --> INDEX
    SELECT --> ESBMC --> INDEX
    INDEX --> JOIN --> REVIEW
    INDEX -. "context only, never proof" .-> LEAN
```

## How a function is checked

1. **List the file.** ESBMC parses the original file with its accepted compile options, and searches the
   build image's headers last. Its listing gives each function's location, branches, parameters and callees.
2. **Build a harness.** The harness includes the original file, creates symbolic arguments and calls the
   function once.
   - A pointer gets a buffer of up to the input limit. An integer length next to it sets the buffer's
     size.
   - Objects are allocated with their own type. ESBMC needs the type to notice an overrun from one
     struct member into the next.
   - A method is called on a newly constructed object first. If that passes, it is called on an object
     in any state.
3. **Check with growing limits.** The defaults are inputs of 4, 16 and 80 elements with 6, 20 and 84 loop
   iterations. A counterexample ends the function. A pass moves on to larger limits until every branch
   has been reached or the limits run out.
4. **Count the branches.** After a pass, a second ESBMC run counts which of the function's branches the
   inputs reached.

ESBMC checks array and heap bounds, pointer validity, division by zero, signed overflow, undefined
shifts, uninitialised variables and complete loop unwinding. Signed overflow isn't checked when the
file is built with `-fwrapv`. Memory leaks are never checked.

The harness ends with an assertion that must fail. If it doesn't, no input got through the function,
and the check counts as undecided rather than as a pass.

## Judgments

- **`counterexample_candidate`**: a failure in the target's code with a trace. Its basis is recorded:
  `direct`, `external_variable`, `stubbed_callee` or `arbitrary_object_state`. It isn't proof that an
  attacker can reach the function with that input.
  Lengths are matched to pointers by name and position. An unrelated count can therefore make a buffer
  too small and cause a false candidate; `input_limits` shows the match.
- **`bounded_pass`**: every check passed and the end of the function was reached, within the recorded
  limits.
- **`inconclusive`**: a timeout, an unfinished loop, a parse failure or a failure ESBMC can't explain
  with a trace. If only the new object passed and the general case is undecided, the function is
  undecided.
- **`not_attempted`**: no image, no possible harness, or a limit was reached first.

Some failures are odd but don't show an invalid access on their own: comparing or moving a pointer
outside its object, floating-point overflow and access through an incompatible type. They are recorded
as gaps and never become candidates.

## When a pass can be wrong

A pass never reads as "safe". Its text says so, and each result that isn't a counterexample stores
this list in `false_safe_conditions`:

- **Limits:** larger inputs, more iterations and deeper recursion weren't examined.
- **Missing callees:** a function without a body returns any value but changes no memory it was given.
- **Buffer sizes:** a pointer without a length gets a buffer as large as the input limit. A length that
  counts bytes makes the buffer larger than a real caller's.
- **Overruns inside a struct:** ESBMC doesn't report a `memset` of constant size that runs from one
  struct member into the next. An object that the target itself allocates through a function returning
  `void *` hides the same error in `memcpy`.
- **Unreached branches:** nothing after them was examined.
- **Library models:** ESBMC's C and C++ libraries are simplified. Its documentation also warns that
  errors in constructor and destructor ordering can make a faulty program pass.
- **Program state:** globals start from their initial values, not from a state that earlier calls left.
  A static class member that another file defines is zero instead of its initial value.
- **Code that wasn't seen:** other build options, inline assembly and other threads.

## Limits of ESBMC 8.9

- **C++ libraries:** nlohmann-json and cpp-httplib don't parse, because ESBMC's own `<utility>`, `<map>`
  and `<mutex>` models lack what they use. Files that include them get `parse_error`. `<ranges>`,
  `<format>`, coroutines and `std::thread` with a capturing lambda have no model either. Neither do
  `std::static_pointer_cast`, the conversion from `std::unique_ptr` to `std::shared_ptr`, and
  `std::this_thread::sleep_for`.
- **Functions without a harness:** constructors, destructors, overloaded functions, templates, lambdas
  and `main`.
- **Old C:** files built as C89 or C90 are checked as `gnu99`, and the result lists the original flag.

## Evidence rules

- Results use the `review_signal` entity kind, which is indirect evidence for every claim. They don't
  become new scanner leads.
- A result reaches a finding only through its observation ID, source hash and line range.
- Neither a pass nor a counterexample can confirm, dismiss or re-rate a finding by itself.
- The Lean lane may read a result as context. It can never replace a theorem or its check.
- The job runs unattended. Everything it couldn't do is a recorded gap.

ESBMC runs in the same executor as CBMC: no network, non-root, read-only, with limits on memory, CPU,
processes and output.
