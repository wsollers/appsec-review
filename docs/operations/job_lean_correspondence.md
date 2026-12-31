---
title: "Comparing Lean models with their native code"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_lean_correspondence"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Comparing Lean models with their native code

## Purpose

`job_lean_correspondence` measures how far each Lean model from
[`job_lean_model_generation`](job_lean_model_generation.md) can be trusted. It runs the model and the
compiled C or C++ function on the same inputs and compares the results. It publishes one record for
each modeled function. It reads no claims, propositions or results, and decides nothing about a
finding.

It also checks what the assumptions say about functions outside the model against the calls that the
compiled code really made.

It is off by default and needs `job_lean_model_generation` enabled. Before you switch it on, set up [the Lean fleet and a contract](job_lean_model_generation.md#before-you-switch-the-lean-jobs-on): `APPSEC_REVIEW_LEAN_FLEET`,
and the same `tool-lean` image on every server. A Windows MSBuild build has no LLVM IR, so nothing is published for it.
It publishes `NOT_APPLICABLE`
when no component contract is about the target.

## What a record says

| Level | Meaning |
| --- | --- |
| `tested` | Every compared input agreed, and the comparison noticed every deliberately wrong model that behaved differently. |
| `none` | One input disagreed, a wrong model went unnoticed, the function cannot be compared, or the comparison did not finish. `reason` says which. |

This job never reports `bounded` or `proven`. A `tested` record is evidence and not a proof: it covers
the inputs that were tried. Three lists of wrong models show how strong that evidence is:

- `undetected_controls`: they behaved differently on an input that could be judged, and the comparison did not
  notice. One of these is enough for `none`.
- `unexercised_controls`: they behaved the same on every input.
- `unjudged_controls`: they behaved differently, but only on inputs that could not be judged or in a way that
  no input could show. Nobody knows whether the comparison would notice such an error.

A wrong model usually replaces one rule of the function's model, such as an addition that subtracts. Where
no rule fits, as in a function that returns its argument, the wrong models run the right one and then
return something else or change a byte of an object that the function was given. A function with no
result and no such object gets none and stays at `none`.

`unfinished` is true when the comparison did not run to its end: it failed, the time ran out, or it
could not start. Such a record says nothing about the function, and the next round compares it again.

### What is compared

- **How the function ends:** a return with its value, an error, a stop of the program, or an exception
  with its type. A class derived from `std::runtime_error` or `std::logic_error` also has its message
  compared, if the model describes that text. A stop by `abort`, `std::terminate` or a failed assertion
  differs from one by `exit` or `_exit`. The exit status is not compared.
- **Memory** that the caller can still reach through the arguments, the result and global data. This also
  holds where the function stops the program, for example in a failed assertion or with `_exit`.
- **What the function leaves behind:** heap storage that nothing reaches any more, and how many exceptions are
  still being handled. A handler that never ends, or a model that forgets to free something, is visible only
  here. Storage counts if the function requested it with `new`, `malloc`, `calloc` or `realloc`, or if an outside
  function handed it over. What an outside function allocates and keeps for itself is on neither side.

The last part can't be compared when the function makes more than 4,096 allocations, or when it ends with an
exception whose destructor is the project's own. If the model has storage that nothing reaches any more, freed or
not, such an input is inconclusive.
A program that ended itself doesn't show what it had freed. A wrong model that only forgets a `free` before that
point is therefore listed under `unjudged_controls`, unless something still leads to the storage.

### Which lines the inputs reached

A comparison can agree on every input and still never have come near the line that a finding is about. A record
with results from the native program therefore says where the inputs went:

- `places` has one row per source file. `reached` lists the lines that an input ran on which the model and the
  code agreed. `not_reached` lists the lines that have some code which no such input ran. A line with several
  parts, such as `if (a && b)`, can be in both lists.
- `returned` counts the agreed inputs on which the function returned normally: without an error, an exception
  or a stop of the program.
- `written_at` names the file, the first and last line and the digest of the function's text when the record
  was written. The line numbers in `places` and `uncovered` are from that time.

An input that ends in an agreed error reached the lines up to the error and nothing after it. If the place of the
error is not certain, or the function called itself, the record leaves lines out rather than claim them. Code that
runs only while an exception passes through the function is never listed as not reached. The lists only cover
the compared function, including code that the compiler put into it from elsewhere, for example from a header.

The lines come from the address build. Clang writes down the source lines of each part of the program that it
counts, and the native program reports which parts ran and in what order. `places` is missing if that table does not
fit the program, or if the function has too many lines. Nobody knows then what was reached.

A finding is only refuted if its own lines are in `reached`. See
[Claimed code that no comparison ran](job_lean_determination.md#claimed-code-that-no-comparison-ran).

If text is inserted above a function, the function moves but its record stays as it was. The reader has to shift
the lines by the difference between `written_at` and the present inventory. If the function's own text changed, even
only in a comment, the job compares it again.

### Functions that call code outside the model

A model has no code for a function outside it. The compiled program runs the real function, and the
comparison records what each call wrote, created, released and returned. The model gets these answers in
the same order. `replaced` in the record lists every outside function that the model can call and how often it
answered on the inputs that agreed. **A function with 0 answers is not part of the evidence:** no such input called
it, or its calls cannot be answered. The record can still be `tested`, from inputs that took another way.

At each call the arguments and the memory behind them must agree:

- **Bytes that were never set** count too, also in local variables. If the program stored a value and the model
  did not, that is a disagreement. A zero byte in a local variable that the model never set can be padding, which
  the compiler may clear. Such an input is inconclusive.
- **Pointers.** If the model does not show the block behind a pointer, the compiled program must not have a null
  pointer or another object there.
- **Exception objects** that the function threw, in every byte that the model knows. If a library threw the object,
  the model knows none of them, and the input is inconclusive.
- **A structure passed by value.** The compiled code passes on its own copy, so the copy counts and not the
  original. If the program does not show the copy, the input is inconclusive.
- **Bytes of a library**, for example a pointer to storage that only the library knows. The model has no value for them.
  The program must have the same kind of byte there: one of such a pointer, or one that was never set.
- **The number of calls**, also before an error. Only errors that the compiled program cannot notice, such as an
  index past the end of an array inside a structure, may stop the model after fewer calls. The model may never
  make more calls than the program.
- **The calls before a value that was never set is read.** The build with AddressSanitizer runs on after such a
  read, so the build with MemorySanitizer counts here. It records its calls too. If it makes one that the model
  leaves out, that is a disagreement, although both sides then report the same error. If it makes fewer calls, the
  input is inconclusive: this build reuses freed storage, and an outside function may answer it differently.

An outside function can also change memory that the call does not lead to, because it kept a pointer from an
earlier call. The answer then says nothing about the change, so the input is inconclusive. Changes to memory of the
library that the program cannot name are left out of the answer. If the function later uses such memory, the model
stops there and the input is inconclusive.

The deliberately wrong models of such a function always include three about the outside code: its answer is off
by one, what it writes is lost, and it gets a changed argument.

Some functions are never run, because they use the network, files or time, start programs or run other code of the
target, as `exit` does with its handlers.
If a function calls one of them by name, all its outside functions get **chosen answers** instead:

- The model runs first. For each call it picks an answer that the assumption about that function allows: a
  result, changes to the memory it may write, new objects, a release, or the end of the program. Success and
  failure both occur.
- In the compiled program a stand-in takes the place of the real function. It checks that the call is the same
  as in the model and gives the same answer. The wrong models get these answers too.
- `replaced` counts these answers as `chosen` and not as `recorded`.

Such a record says that the model and the code agree when the outside functions behave as the assumptions say. It
says nothing about whether they really do, so their descriptions keep `not_run`.

The numbers in the answers are random, come from the assumption, are arguments of the call, or are ones that the
function itself compares with, because a wrong comparison shows only there. The size of a new object comes from the
assumption too: a number, or what it calculates from the arguments of the call. If the assumption allows it, an answer
can hand over new objects as the result, behind an argument or in a variable, link up to 4 of them to a list, and
release a whole list. For such a description, every second call looks first for an answer with a new object. Never
chosen are an exception, an object that a library keeps for itself, and what a call reads. A change behind two
pointers may never be chosen either. `untried` in `replaced` lists the clauses of the assumption that possibly no
answer used, so the record says nothing about how the function goes on after them. An input is inconclusive if no
allowed answer is found or a run makes more than 64 calls. A function stays at `none`, with the reason, if one of
its outside functions has no description that this works with. The stand-ins change only memory that the call can
reach through its arguments, so the comparison says nothing about code that depends on other changes.

Sometimes only a pointer can lead to an outside function that is never run, or whose arguments or result an answer
cannot hold, such as a `double`. (An assumption about such a function is never tested, which affects no other
function.) The comparison then uses the real answers for the others. The compiled program
stops at a call of such a function, and `replaced` lists it with 0 answers:

- If the model makes that call too, the input says nothing.
- If the model goes on without the call, that is a disagreement.
- The compiled program cannot be stopped at a `static` function of the target. Such a function is only listed.

`_exit`, `_Exit` and `quick_exit` may run. A call that ends the program this way has no answer, so it counts
neither for nor against a description.

If the function asks for `errno`, every input sets it first, and both sides must leave the same value. That
last value is not compared if the function also calls a library function whose real code may set `errno`,
because the model does not describe that.

### Whether a description fits

An assumption `external:...` can say in Lean what such a function does. Every recorded call is checked against it:
the return value, the memory it may change, the objects it creates or releases, and whether it returns.
`lean_description_tests` has one record for each assumption and each modeled function whose code can make the call.

| Field | Meaning |
| --- | --- |
| `checked` | Calls the description covers. |
| `not_covered` | Calls it says nothing about, because `requires` does not hold or it leaves out exceptions. |
| `undecided` | Calls that reach bytes whose value the model does not know. They count neither for nor against it. |
| `contradictions` | Up to 20 calls that broke a clause, with the function, the input, the clause and what was seen. |
| `not_run` | Why no call was checked, for example `no compared input called it`, or because the description names a program variable that the function's model does not use. |
| `repeated` | Inputs that broke an earlier text of the description and had to run again, each with the reason if its calls could not be checked. `no_call` says that the input ran to the end and led to no such call. |

One contradiction means that the assumption is wrong. This job only publishes it. The deciding jobs
[refuse every refutation](job_lean_determination.md#descriptions-that-a-real-call-contradicted) that rests on
this description, in any contract. They also refuse one if a record is missing, so this job writes a record for
every description that a function's code can use, even if nothing was run. Calls that all fit are evidence from
tests and not a proof. A record with `not_run`, or with undecided calls only, says nothing.

When the Lean text of a description changes, the inputs that broke the old text run again, and their calls are checked
against the new one. A call that breaks both counts against the new text as well. Some inputs give no answer. A gap
then names the description, the function and the input, in every later round.

| Why there is no answer | Effect |
| --- | --- |
| The call could not be judged, the comparison did not run, stopped or did not report on the input, or the input does not fit the function any more. | No finding is refuted with the new text (`description_tests_missing`), until a later comparison judges the input. |
| The input ran to the end and led to no such call, although the function's code is the same. | The same. |
| The input ran to the end and led to no such call, and the function's code has changed. | None, only the gap. |
| The function no longer calls it, or no compared model has the function. | None, only the gap. |

An input over 4 MB is never kept. Its contradiction counts against every later text of the same description, because
nothing can show that the text allows the call. That ends when the function's code changes, or with a new contract if
the description is not from a library. If the function is gone, nobody can tell, and it keeps counting.

The checks use the answers as the model received them, in a run in which it goes on after errors that the compiled
program cannot notice. A call after such an error is therefore checked too.

`basis` names the description, the contract, the function, its code and the comparison that the record is about.
A record without it, or with another one, is made again.
The function keeps its level, because its model got the real answers and not those of the assumption. The one
exception are [chosen answers](#resume-and-invalidation).

### Checking a C function for every input within bounds

The library `src/appsec_review/lean/extract/bounded.py` goes further than single inputs for some C functions. No job
runs it yet. It prints the form that the Lean model is made from as C, next to the original function, and
[CBMC](../architecture/cbmc-bounded-analysis.md) searches every input within the bounds for one where the model
reports no error and the function breaks a rule of C, returns something else or leaves other memory.

| Function of Smoke C++ (`src/util.c`, `944563f`) | Largest object | Result | Wrong rules noticed | Time |
| --- | --- | --- | --- | --- |
| `checked_tile_bytes` | 8 bytes | no difference | 8 of 8 | 108 s |
| `legacy_copy` | 8 bytes | no difference | 2 of 3 | 69 s |
| `valid_flat_name` | 6, 10 and 52 bytes | not decided | not looked at | over 600 s each |
| `frame_fill` | 80 bytes | not decided | not looked at | over 1,300 s |

The third wrong rule for `legacy_copy` drops the limit of an array member, and that function has none. The check also
lists every way through a function that no input within the bounds takes. `checked_tile_bytes` has one, `total == 0`
after its factors were checked, which can never be true.

- **It is slow for loops and copies.** With 16 bytes `legacy_copy` was not decided in 90 seconds, and
  `valid_flat_name`, a loop over the characters of a name, not in ten minutes even with 6 bytes. When time or memory
  runs out, the result says "not decided" and never "no difference".
- **It does not check the Lean text or the Lean library.** The C text is a second reading of the same form, so it
  finds errors made before that form, such as a wrong operator, size or offset.
- **It does not show that an error the model reports is real.** Those inputs are left out.
- **Left out as well:** pointers to memory that is gone, read-only memory, alignment, C++ and every function with
  a statement that has no C version here. The check refuses such a function and names the reason.
- **One known difference:** the model allows `memcpy` with the same address twice, as LLVM does. The C standard
  does not, so a finding about that alone cannot be decided with the model.

### Inputs on which they differ

`lean_comparison_disagreement` keeps such inputs, because another seed or number of inputs may not produce them again.
Each comparison adds up to 5 for each function: the smallest input of every path through the code on which the two
sides differ. If there are more paths, those that differ in another way come first. A record has the input, what
differed, and the modeled functions that ran. A function that the compiler left out of the native build, or put
into a caller, counts as run if one that calls it ran. If the build cannot show what ran, `traced` is false and the
record lists everything that the function can call.

The deciding jobs hold back every refutation that uses one of these functions, also in later rounds and in other
contracts. To end this, the same input has to run again. Each comparison therefore also runs the inputs of all saved
rounds on which this function, or the same one under an earlier name, differed before. The record lists the
result in `rechecked`:

| Result | What is published |
| --- | --- |
| Both sides agree now | A row with the modeled functions that were seen to run. |
| The input no longer fits, or nobody can tell | A row with the reason in `problem`. The function stays undecided. |
| They still differ | No row, but a new `lean_comparison_disagreement`. |

An input does not fit if the function has other parameters or a structure has another size. Members that moved
or changed their meaning within the same size are not noticed.

### Which build is compared

The native side is an unoptimized test build and never the shipped program. Both sides come from the same
source and the same compiler arguments, those of the project's own build. If these optimize, `-O0` is added
after them, for the model and for the native side. The comparison then adds:

- AddressSanitizer and UndefinedBehaviorSanitizer in one build, and MemorySanitizer in a second one. If the model
  stops because a value was never set, MemorySanitizer must confirm the place and the calls before it. If the
  other build stopped at another error, which may have come first, the input is inconclusive.
- A fixed pattern in all memory that was never set: new heap storage, and local variables whenever their lifetime
  starts or ends. A byte that only one side has set is therefore visible.
- `-D__always_inline__=__unused__` and `-Dalways_inline=__unused__`, which give functions code of their own when the
  source asks for them to be compiled into their callers. The compiler still lists every function that it put into
  a caller anyway, as it does for a caller marked `flatten`.
- A changed setting of the C++ library that compiles `std::string` into the program. The installed library
  has it precompiled, where a sanitizer doesn't see a wrong access.

`native_build` in each record holds the compiler, all arguments, the image and the hash of the
AddressSanitizer binary. A `tested` record therefore says that the model does what the unoptimized code
does. That an optimized program does the same is the separate assumption `model:front-end-ir`, and this job
does not test it.

The shared C++ library has no checks of its own, so the sanitizers miss errors inside it. For the trees under
`std::map` and `std::set` the harness therefore has its own copy of each step in `native_tree.h`, which reports
null, misaligned, freed and uninitialized nodes and [the end of the tree](job_lean_model_generation.md#the-end-of-a-map-or-set)
where only an entry is allowed. A small header adds the same check to the library's own access to an entry. The build with AddressSanitizer runs the library's function on
the same nodes as well, and a difference between the two is an error of the harness. For `strcpy`, `strncat` and
`atoi` the MemorySanitizer build checks the characters that they read before it calls them.

Where C and C++ fix only the sign of a result, or only whether it is zero, as for `memcmp` and `isdigit`,
the model allows every such value. The model runs with -1, 0 or 1, and the native functions are made to
return the same.

`float` and `double` values must agree in every bit, and `0.0` differs from `-0.0`. Any two NaNs count as
equal, because the bits of a NaN that a calculation produces are not fixed.

A structure with unused bytes in a register (`Held n`) is compared byte by byte. A member's byte must have the
same value on both sides, or have none in the model and be uninitialized in the MemorySanitizer build. The
other bytes are not compared. Reading the whole structure into the register is no error in the model, so the
MemorySanitizer build does not check those reads either. It still reports a member without a value where the
code uses it.

A structure in two registers can have unused bytes too, such as the last four of a pointer and an `int`. The
model reads each member there, and a member without a value is an error at that read. The MemorySanitizer
build checks the same bytes at the same read and leaves out only the unused ones.

Some functions cannot be called directly by the comparison: those that take a structure partly in registers
and partly on the stack, and those that return one in registers of different kinds. They run only as part of a
function that calls them, and have no record of their own that says `tested`.

Some inputs cannot decide anything. They are counted as inconclusive with the reason, never as agreement:

- The model stops because it does not describe the step, for example the text of a NaN, or a multiply and
  add whose result depends on whether the processor rounds once or twice.
- The model reports an uninitialized value in an atomic update or in printed text, or text printed over its
  own arguments. The sanitizers do not check these.
- Neither side finishes. Each input gets 5 seconds of processor time, 10 seconds in all, and 100,000 steps of the
  model. After 3 inputs that ran into the time limit, the other inputs of the same function get 1 second, and after
  10 of them half a second. For such an input the model gets only 5,000 steps, and the wrong models don't run.
  If a loop of the model needs more memory than there is before its steps run out, Lean starts again with the next
  input. If only one side finishes, the function has no level.
- Both sides call the same outside function, and it does not come back.
- A null pointer to an object becomes a pointer to a base class further into it, as in `map.find(key)->second` for a
  missing key. The model stops there. No sanitizer checks this step, so the program goes on and crashes near
  address 0 at the first use. If that is at the same line, both sides agree on the error. Otherwise nothing says
  which came first.

## Settings

| Setting | Meaning |
| --- | --- |
| `enabled` | Off by default. |
| `total_seconds` | Time for all comparisons of the run. Each component first gets an equal share of what is left, the smallest component first. Time that is left at the end goes to the components that still have functions to compare. Nothing new starts after it. Preparing a component and comparing a group are not interrupted, so the job can take longer by one of them, which is several minutes on a busy host. |
| `group_size` | How many functions of one source file are compared together. Each group waits for its turn to run Lean and compiles the source file again, so larger groups are faster. A group that fails or runs out of time is compared again in halves, down to single functions. Its size therefore does not change what is recorded, only the time that a failure costs. |
| `cases` | Inputs for each function. |
| `seed` | Start value of the input generator. |
| `controls` | The most wrong models tried for each function. |

Changing `cases`, `seed` or `controls` makes every earlier record out of date. The Lean image and its
limits come from the settings of `job_lean_model_generation`. The compiled functions that an assumption
describes instead of a model come from `boundary_functions` in the manifest, so both jobs always use the
same ones.

### Time and size to expect

On Smoke C++, with groups of six and 2 CPUs on a busy host, a measured run took 77 seconds for each function that ran.
About 65% of this was waiting, mostly for the turn to run Lean. Each function writes about 80 KiB of transcripts and
receipts. Larger groups wait less often, but how much time this saves has not been measured in a whole run. Compiling
and running the models of a group share one turn, unless that takes longer than nine minutes. Then the job gives the
turn back and waits for the next one. A round in which nothing changed took 10 seconds for two components, started no container and wrote no transcript.

The default `total_seconds` is meant for a run on top of a saved round. It is far too short for a first run
over all contracts. In a measured run on a busy host, 128 of 1,428 modeled functions had a result after two
hours, and one component got no time at all. Since then the translator also follows library code, so one contract
can have thousands of models.

| Run | `total_seconds` | What to expect |
| --- | --- | --- |
| On top of a complete saved round | 7200, the default | Enough for about 90 new or changed functions at the measured rate. |
| First run over all contracts | 86400, the maximum | About 1,100 functions at the measured rate. The job ends when it is done, so a high limit costs nothing. |

A model that several contracts use is compared once (see
[Comparisons that count for several contracts](#comparisons-that-count-for-several-contracts)). Eight contracts of
Smoke C++ have 20,444 models together, which need 4,649 comparisons. All its contracts need about 5,200, by a
calculation from the calls. That is more than one run can do at the measured rate. Name the saved
round of each run in `previous_rounds` of the next one, which then continues with the functions that are still missing.

**A function that was not compared cannot support a dismissal.** This also holds for every modeled function that it
calls, directly or through others: a claim stays undecided with `correspondence_missing` until all of them are
compared, and no proof is attempted. The job therefore completes the functions that a contract names one after the
other. A failing input that the native code reproduces can still confirm the claim.

So make one complete comparison first. Let each run finish, so that `job_lean_round_record` saves it. Later runs
then only compare what changed. A new compiler, image or Lean version, or another value of `cases`, `seed` or
`controls`, makes a new complete comparison necessary.

## Process

The [job](../../src/appsec_review/jobs/job_lean_correspondence/job.py) decides what to compare and
publishes the records. The [comparison library](../../src/appsec_review/lean/compare/) makes the inputs,
runs both sides and judges the results. No AI model is used.

### `compare`

1. Stop with `NOT_APPLICABLE` when `job_lean_model_generation` published no component contract.
2. For each component, load the contract, the inventory, the manifest and the saved round.
3. Keep every earlier record that still holds (see [Resume and invalidation](#resume-and-invalidation)), and take
   over what was compared for another contract in this run.
4. Give `none` with a reason to each function that cannot be compared, for example because it takes a
   value the input generator cannot make.
5. Translate the saved compiler output again and check that the models are the ones the manifest names.
6. Compare the other functions in groups of one source file. A function that the contract names is compared together
   with everything it calls, and the one with the fewest models left to compare is always next. A round that runs out
   of time so leaves as many named functions complete as it can. For each group:
   1. Generate the inputs, add those on which the function differed before, and choose deliberately wrong models.
   2. Build the native code twice, once for each group of sanitizers, and run every input in both builds.
      The static initializers of the target do not run, because each case sets the variables that its model reads.
      Record the answers of functions outside the model.
   3. Run the model and the wrong models on the same inputs and answers in the Lean container.
   4. Compare returned values, exceptions, memory, and the kind and place of every reported error.
   5. Check each recorded call against the assumptions about the called function.
7. When a group fails or lacks a part of the evidence, compare each half of it, down to single functions, so that
   one failure does not cost the others anything.
8. Once every component had its share of the time, take over again: a later component can have compared what an
   earlier one still needs. Then use the time that is left for the components with functions to compare, those with the
   fewest first.
9. Write one record for each function, those about the assumptions, the transcripts and the receipts. Check
   that all of them are there and unchanged.

### Comparisons that count for several contracts

Several contracts often use the same function. Its comparison counts for all of them if everything that can change
the result is the same:

- the function in the same build, and its model with those of everything it calls
- the generator of the models, its support library and the Lean toolchain
- the comparison code, the compiler, the image and the three comparison settings
- the functions that the contract names for its callbacks
- what the contract says about the functions outside the model that it calls. Who else calls these does not matter.
- the compiled functions that get no model, if a pointer in the inputs can lead to a function
- the inputs of earlier rounds that have to run again, because the two sides differed or a call broke a description

If one of them differs, the function is compared again. A comparison is not used for another contract if the function
could not be compared, an input failed, or a part of the evidence was missing, such as the memory sanitizer build.

Each contract still gets its own record and its own results about assumptions. The reason in
`correspondence-round-items.json` names the contract that the comparison was made for and the folder with the
transcript. The time counts there only.

A record kept from a saved round is not used for other contracts. A contract that is new in a run therefore has
functions compared again that another contract kept.

## Dataflow

```mermaid
flowchart TD
  models["job_lean_model_generation: contract, inventory, manifest, saved compiler output"] --> job_lean_correspondence
  round["Saved round: earlier records"] --> job_lean_correspondence
  job_lean_correspondence --> holds{"Does the earlier record still hold?"}
  holds -- yes --> kept["Keep it with the same hash"]
  holds -- no --> same{"Compared for another contract in this run?"}
  same -- yes --> records
  same -- no --> inputs["Generated inputs and wrong models"]
  inputs --> native["Native code: address and memory sanitizer builds"]
  inputs --> lean["Lean container: model and wrong models"]
  native -- answers of outside functions --> lean
  native --> judge["Compare results, memory and errors"]
  lean --> judge
  judge --> records["lean_function_correspondence: one record per function"]
  kept --> records
  judge --> described["lean_description_tests: do the calls fit the assumptions?"]
  judge --> differ["lean_comparison_disagreement: inputs on which they differ"]
  round -- inputs that differed or broke a description before --> inputs
  judge --> io["lean_correspondence_tool_io: transcripts and receipts"]
  holds --> items["lean_correspondence_round_items: what happened to each record"]
```

## Gaps

| Gap | Cause | What to do |
| --- | --- | --- |
| `PRODUCER_FAILED` | The comparison of one function failed, also when it was tried alone. | Read the reason and the receipts. The next round tries again. |
| `TRUNCATED` | Functions were not reached in time. Each function that the contract names goes first, together with everything it calls. Claims about the others cannot be dismissed. | Raise `total_seconds`, or name the saved round of this run in `previous_rounds` of the next one, which then continues with the functions that are left. |
| `PRODUCER_BLOCKED` | No comparison could start for a component, or its functions could not be compared because an image is missing, is not the pinned one, or has another Lean version than the models were made with, or because the Lean fleet gave no result. | Restore the image or the [fleet](../../containers/tools/lean/README.md#where-lean-runs), or rerun `job_lean_model_generation` when the new image is wanted. Then resume the run. |
| `PROVENANCE_UNAVAILABLE` | The model that would be tested is not the one the manifest names. | Rerun `job_lean_model_generation`. |
| `PRODUCER_REPORTED_GAP` | The library cannot compare some functions, a part of the evidence is missing, such as the memory sanitizer build, or an assumption could not be checked against any call. Also inputs that broke an earlier text of an assumption and don't show whether the text in its place is right. The reason says if nothing is refuted because of them. | Each record says why. |
| `INPUT_UNAVAILABLE` | The inputs or the earlier round of one component could not be read, or the inputs of any contract's round on which a model and its code differed or that broke a description. | Fix the named input. The other components are not affected. Without those inputs the functions stay undecided. |

A disagreement or a contradicted assumption is a result and not a gap. A disagreement can be a fault of the model or of the
comparison, so the reason gives one example, and the transcript lists every input that disagreed. A `tested` record can
also rest on few inputs when the rest could not be judged: compare `compared` with `inconclusive`.

The job fails only when contracts exist and none of them could be handled.

A resume repeats a finished job that has a retryable gap, and every job after it. A gap is retryable in two cases:

- An image was missing or not the one it should be, or the Lean fleet gave no result. This has nothing to do with the functions, so the gap is
  retryable even when other functions have a result. The gap says how many functions it affects and why.
- No comparison could start for any component.

All other gaps are not retryable. Those functions are tried again in the next round, or when the job is rerun on purpose.

The native code is built in the image the models were made from. That image is named by the saved
capture and checked by its ID. When image signing is `required`, that image needs a signature too.

## Acceptance

Apply the [four walk checks](../processes/walk-charter.md#5-accepting-a-job-the-four-checks):

- **A. Inputs:** the contract, inventory and manifest are those of the current `job_lean_model_generation`
  attempt, and each record names the model hash from that manifest.
- **B. Independent comparison:** for a few functions, call the native code by hand with inputs from the
  transcript and compare the results. Include one `tested` function and every kind of disagreement. For a
  disagreement, read the machine code that ran before blaming either side.
- **C. Gaps:** every modeled function has exactly one record. Compare the reasons of all `none` records and
  the gap causes with the expected ones. A `tested` record with few compared inputs or unnoticed wrong
  models is weak evidence.
- **D. Baseline:** record the levels of all functions with the commit, the seed and the number of inputs.
  On the next run, explain every function whose level changed, in either direction.

## Resume and invalidation

`previous_rounds` in the settings of `job_lean_model_generation` names the saved round of each contract.
A record is kept unchanged, with the same hash, while all of these are the same:

- its function, including the text of its source, and its model;
- the functions that the contract names as possible targets of a pointer (`is_function` in the function's
  preconditions, in the assumptions behind them, in the invariants it keeps, or in a description of an outside
  function), and the code of these functions;
- the list of functions without a model, because no input leads a pointer to one of them;
- the Lean toolchain, the compiler, the image and the three comparison settings.

It is also not kept if an [input on which the function differed](#inputs-on-which-they-differ) has not run with the
present model and test program, for example one that a search for a counterexample found.

Otherwise the function is compared again, and the new record has a new identity. A later job then has to decide
again everything that used the old one.

Other changes to the text of an assumption do not change a record whose answers came from the real functions. For a
kept record, the job also keeps what its calls said about the same assumption. If that is missing from the saved
round, the function is compared again, because a missing result does not mean that the calls fit. The record stays as
it was in all but two cases: the model and the code disagree this time, or the function could not be compared before
and now can. The second case happens when a new assumption makes chosen answers possible.

A record with chosen answers is not kept if the Lean text they were chosen from has changed, or if the saved round
does not say what the text was. The new result replaces it, even if that is `none`. Several assumptions can be about
one function, because files declare it with different types. `replaced` then names all of them in `assumption_ids`,
and the record is not kept if one of them changed, was added or was removed.

`correspondence-round-items.json` lists what happened to every record and why. The transcript behind a
kept record stays with the run that made it.

The saved round holds claim IDs and earlier outcomes for other jobs. This job loads only the contract,
the inventory, the correspondence records, the results about assumptions and the inputs on which a model and its code
differed, and does not check the rest of the round. It reads those inputs from the saved rounds of all contracts.

Within one run, the job is repeated as a whole, also when its
[code](recovery-repair.md#lean-jobs-repeat-when-their-code-changes) has changed. A repeated job still keeps the records of the earlier round,
but not those of its own earlier attempt: these comparisons are made again. After a complete saved round
that is little work. In a first run over all contracts it can be many hours, so check the images before it starts.

## Published files

| Artifact | Files |
| --- | --- |
| `lean_function_correspondence` | `<component>/<hash of the function ID>.json` |
| `lean_description_tests` | `<component>/<hash of tests_id>.json` |
| `lean_comparison_disagreement` | `<component>/<hash of disagreement_id>.json` |
| `lean_correspondence_round_items` | `<component>/correspondence-round-items.json`, which also lists the hashes of those inputs |
| `lean_correspondence_tool_io` | `<component>/transcripts/<transcript hash>.jsonl`, `<component>/receipts/`, and `<component>/notes.json` |

The transcript hash is the one the record names. The transcript of a comparison made for another contract is in the
folder of that contract.

<!-- generated:begin job=job_lean_correspondence -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

Compare generated Lean models with their native code and keep the records that still hold.

Job: `job_lean_correspondence`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `compare` | `compare.function_correspondence` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_lean_correspondence/job.py#L262) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_lean_model_generation` | `lean_component_contract` | `appsec-review/lean-component-contract/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_snapshot_inventory` | `appsec-review/lean-snapshot-inventory/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_manifest` | `appsec-review/lean-model-manifest/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_generation_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `lean_comparison_disagreement` | `publish` | `appsec-review/lean-model-disagreement/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_correspondence_round_items` | `publish` | `appsec-review/lean-correspondence-round-items/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_correspondence_tool_io` | `state` | `appsec-review/container-execution/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_description_tests` | `publish` | `appsec-review/lean-description-tests/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_function_correspondence` | `publish` | `appsec-review/lean-function-correspondence/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_lean_correspondence/test_comparing.py`<br>`tests/unit/job_lean_correspondence/test_contract.py`<br>`tests/unit/job_lean_correspondence/test_correspond.py`<br>`tests/unit/job_lean_correspondence/test_described.py`<br>`tests/unit/job_lean_correspondence/test_job.py`<br>`tests/unit/job_lean_correspondence/test_shared.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_lean_model_generation`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_lean_correspondence"]
  producer0["job_lean_model_generation"]
  input0["lean_component_contract"]
  input_schema0["appsec-review/lean-component-contract/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_lean_model_generation"]
  input1["lean_snapshot_inventory"]
  input_schema1["appsec-review/lean-snapshot-inventory/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_lean_model_generation"]
  input2["lean_model_manifest"]
  input_schema2["appsec-review/lean-model-manifest/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_lean_model_generation"]
  input3["lean_model_generation_tool_io"]
  input_schema3["appsec-review/container-execution/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_cpp_compiled_analysis"]
  input4["cpp_case_material"]
  input_schema4["application/octet-stream"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  output0["lean_comparison_disagreement"]
  output_schema0["appsec-review/lean-model-disagreement/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["lean_correspondence_round_items"]
  output_schema1["appsec-review/lean-correspondence-round-items/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["lean_correspondence_tool_io"]
  output_schema2["appsec-review/container-execution/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["lean_description_tests"]
  output_schema3["appsec-review/lean-description-tests/1"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["lean_function_correspondence"]
  output_schema4["appsec-review/lean-function-correspondence/1"]
  job --> output4
  output4 -. schema .-> output_schema4
```

<!-- generated:end -->
