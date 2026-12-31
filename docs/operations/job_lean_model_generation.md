---
title: "Generating Lean models from compiled C and C++"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_lean_model_generation"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Generating Lean models from compiled C and C++

## Purpose

`job_lean_model_generation` turns the functions a component contract names into Lean models, so
that later jobs can prove or disprove statements about them. It also lists every assumption the
models rest on, and says what changed since the previous round. It decides nothing about a finding.

It is off by default, and [the Lean fleet has to be set up](#before-you-switch-the-lean-jobs-on) before you switch it
on. It needs an accepted C or C++ build from `job_cpp_compiled_analysis`. It
publishes `NOT_APPLICABLE` when no contract in `contracts_dir` is about the target, or when the source has none
of the files that the contracts name. If the contracts are for a similar target name, it reports a gap instead,
because the setting [`target`](#settings) is probably missing.

## Before you switch the Lean jobs on

The jobs in the table are off by default, and nothing below is needed while they are off: no job, readiness check or
gap mentions it. Switch them on only if all three conditions hold:

1. **The Lean fleet is set up.** These jobs run Lean only on a fleet of servers and have no local fallback.
   `APPSEC_REVIEW_LEAN_FLEET` has to name the folder with the fleet client, which holds `fleet.py` and
   `spool/`. For Dagster it belongs in `deploy/dagster/.env`, followed by `lifecycle.py reload`. Every server of the
   fleet must hold the `tool-lean` image with the same image ID as this host's pin
   ([Where Lean runs](../../containers/tools/lean/README.md#where-lean-runs)).
2. **The target has a build with LLVM IR.** That is an accepted Linux C or C++ build of `job_cpp_compiled_analysis`.
   A Windows MSBuild build gives no LLVM IR today, so there is no model for it, and every later job in the table that
   needs a model publishes nothing for that code.
3. **There is a component contract for the target** in `contracts_dir`. Without one the jobs end as
   `NOT_APPLICABLE`.

| Job | Needs on as well | Runs Lean | Calls a model |
| --- | --- | --- | --- |
| [`job_lean_claim_intake`](job_lean_claim_intake.md) | - | no | no |
| `job_lean_model_generation` | - | yes | no |
| [`job_lean_proposition_freeze`](job_lean_proposition_freeze.md) | `job_lean_claim_intake`, `job_lean_model_generation` | yes | yes |
| [`job_lean_statement_check`](job_lean_statement_check.md) | `job_lean_proposition_freeze` | no | yes |
| [`job_lean_correspondence`](job_lean_correspondence.md) | `job_lean_model_generation` | yes | no |
| [`job_lean_fact_proof`](job_lean_fact_proof.md) | `job_lean_proposition_freeze`, `job_lean_determination` | yes | yes |
| [`job_lean_determination`](job_lean_determination.md) | `job_lean_proposition_freeze`, `job_lean_fact_proof` | yes | yes |
| [`job_lean_round_record`](job_lean_round_record.md) | `job_lean_claim_intake`, `job_lean_model_generation` | no | no |
| [`job_lean_coverage_indexing`](job_lean_coverage_indexing.md) | any job above whose results it should list | no | no |

Each is switched on with `enabled = true` under `[jobs.<job>.settings]` in `appsec-review.toml` or in a profile.
`job_lean_history` needs none of the three conditions: it compares submitted metadata and runs no Lean.

## Process

### `generate`

One unit, `generate.component_models`, does all of the work:

1. Take the target's name and commit from the run: from its acquisition record or, without one, from its source
   history. Then read the contracts about this target and the shared library descriptions.
2. Find the [C++ project of each contract](#which-c-project-a-contract-belongs-to). Components of the same build
   profile share one build, so they have to be in the same project.
3. For each build profile, compile every file of the project to unoptimized LLVM IR with the build's own
   flags. Nothing is linked or run. The inventory of its functions comes from this IR.
4. For each component, translate the contract's functions and everything they call from that IR to Lean.
   Nobody writes a model by hand. The published contract gets the line numbers and digests of this code.
   Then [compare each modeled function with the build's code](#whether-the-build-has-the-same-code).
5. Compile every module in the Lean image. A function whose module Lean rejects is listed as not modeled.
   Components often call the same library functions. The job compiles a module once if its text, its imports,
   the options and the Lean version are the same, and links the result into the folder of each component.
   With `previous_models` it also [takes over what an earlier run compiled](#compiled-models-of-an-earlier-run).
6. If the settings name an earlier round of the component, [compare with it](#what-is-kept-from-an-earlier-round).
7. Write the documents and `summary.json`, and a gap for everything that has no model or is in doubt.

## Dataflow

```mermaid
flowchart LR
  build["job_cpp_compiled_analysis: C++ build"] --> job["job_lean_model_generation"]
  history["job_source_history_analysis: commit of the target"] --> job
  contracts["Component contracts"] --> job
  libraries["Shared library descriptions"] --> job
  saved["Saved earlier rounds"] --> job
  job <--> compiler["Compiler image: LLVM IR"]
  job <--> lean["Lean image: compiled modules"]
  job --> published["Contract, inventory, manifest and models"]
  job --> items["Round items"]
  job --> tools["Tool records"]
  published --> later["Later Lean jobs"]
```

## Which C++ project a contract belongs to

A target can have several C++ projects, one inside the other or side by side. The job takes the project that has
most of the contract's source files. If several have the same number, it takes the one whose folder contains the
others, because its build usually includes theirs. If none contains the others, the component gets no model, and
the gap names the projects.

A contract can also name files that the source of this run does not have, for example because they were added in a
later commit. If none of its files exist, the contract is not applicable. It is then listed in `not_applicable` in
`summary.json` with the names of the files, and not in `components`. This is not a gap, and later jobs do not
report the contract. It does not hide a build that failed: the job says that a file does not exist only if a
project that was built has its folder and does not list the file. Otherwise the component has no model, and that
is a gap.

### Other projects that compile the same files

The models describe the code of one project. Another project of the target can compile the same file with other
macros, options or headers. In Smoke C++, the review builds the top folder, while the Dockerfiles build `app` and
`gameserver` on their own. A proof about one version says nothing about the other, so the job compares them.

**Which projects.** Every C++ project that the build plan has or left out:

- One that the review built is compiled again with the commands of its build.
- Another CMake project inside the main one is configured but not built. That gives its compiler commands.
- A project that the main build adds with `add_subdirectory` is already part of that build. It is compared only if
  the contract's functions run its code and it can also be configured alone. Otherwise `summary.json` has a note.
- Test programs do not count. A program is one if CTest runs it, it is not installed and one of its source files
  has `test` in its name. If that is unclear, the program counts.

**What is compared.** The files that contain or may include code of the contract's functions are compiled to LLVM IR.
A function is the same if its own code, everything it runs and the layout of the types in it are the same.
Functions that the contract describes instead of modeling have to be the same too, down to the last one they call.
So do the library files behind outside functions. The optimization level alone is no difference, but the other
code that it selects in headers is.

**The result.** `other_builds` in the manifest has one row for each function that another project compiles in a
file of the manifest:

| Field | Meaning |
| --- | --- |
| `project`, `build_unit_id` | the other project |
| `source_path`, `start_line`, `end_line`, `qualified_name` | the function there. Without lines and name, the row is about the whole file |
| `code_elsewhere` | more lines that the function runs, such as the default value of a member, and the line of its closing brace if another function begins there |
| `function_ids` | the functions of the manifest it was compared with. Empty if the row is only about its lines, for example because only the other project has code there |
| `result` | `same`, `different` or `not_compared` |
| `reason` | the nearest difference, or why there was no comparison. Null for `same` |
| `main_paths` | the project's files with a `main`, also those that its build generates. Empty if they are not known |

- **`different` or `not_compared`:** a finding at this place, or one whose proof uses one of these functions, cannot
  be refuted. It stays undecided with `other_build_not_covered`. It can still be confirmed, and the decision then names
  the project whose code failed.
- **More than one version:** the main build can have several versions of a function, for example from a header that two
  files compile with other macros. If the other project has one that is not in the manifest, that counts as `different`.
- **`same`:** the refutation holds for both. If it rests on the callers, every file in `main_paths` also has to be a
  program of the contract. Otherwise the finding is undecided with `callers_not_covered`.
- **An empty list** means that no other project compiles these files. A manifest without the list, such as one from an
  earlier version of this job, supports no refutation.

**If a project can't be configured,** for example because a package is missing, every manifest file that it may
compile gets a row for the whole file with the error. To find these files, the job follows `#include` lines and
compares only the last part of the path. It finds too many files rather than too few. A file that only the build writes counts as one that can
include every header. A single file that does not
compile, or was built with another compiler than Clang, is treated the same way.

**The image.** Projects are configured in the compiler image, or in the image that the setting
`other_projects_tool_id` names. Nothing is installed during a run, so a project that needs more packages than
the compiler image has needs an image with them in the container catalog. The catalog has no such image yet.

`other_projects` in `summary.json` names the image and its digest, and for each project what was compiled, what was
not, and which test programs were left out.

**What this does not show:**

- The image has its own package versions and Clang. The Dockerfiles of Smoke C++ use Debian and older Ubuntu packages
  and `g++`. A difference that only those bring is not found.
- Clang sometimes writes the same call in two ways, for example with or without a path for exceptions, depending on
  what it compiled before in the same file. Such a function counts as different.
- A function that asks the compiler whether a value is constant, such as `std::advance`, counts as different if that
  project's build is optimized, because the optimizer gives the answer. In Smoke C++ this affects `sha256` in `gameserver`.
- Library files are compared by their digest. If the compiler image and the image for the other projects have different
  versions of libstdc++ or libc, nearly every function counts as different. Update both images together.
- In Smoke C++, most functions of `app` are different, because its own build uses the real `cpp-httplib`, `OpenSSL`
  and JSON headers and the top folder uses replacements. Findings there can be confirmed but mostly not refuted.
  Generated functions of the route handlers can be the same, but a finding on their line stays blocked by the
  handler. The known way out is to make `app` the main build of the `smoke-app-*` contracts, so that the models
  describe the code that its Dockerfile builds. That is not done yet (T-5293).

## What a model covers

An optimized build gets `-O0` after its own flags. The compiler follows the last `-O`, so the
arguments in the manifest show both levels. The assumption `model:front-end-ir` states that the
shipped program does what the unoptimized code does.

A build can compile one file more than once, for example for a server and for its test program. The job
runs every such command. If they all give the same code, the file counts once. Differences that only number or
order the debug information don't count. Otherwise each version is a unit of its own:

- The version whose object file comes first by name keeps the path of the source file. Every other one gets a suffix
  made from the names of its object files, such as `src/a.cpp+1f0c2d3e`.
- `file_versions` in `snapshot-inventory.json` lists the versions of each such file, with their object files and the
  programs that these are linked into, also through a static library.
- A function with the same code in every version is one function, as before. If its code differs, each version has its own row
  with its `unit`, and the contract has to say which one it means. A call to such a function has several possible targets,
  so its caller gets no model.
- If one of the commands fails, the whole file counts as not compiled.

The calls in every version are in the call graph. So a caller that exists in only one program is a caller for
the statement check too.

A contract lists the programs that it speaks for. For each contract the job looks at the code that is only in other
programs of the build, and reports every function and every variable there that uses a function of the contract. The gap says
`does not list uses its functions`. It blocks nothing, but an exclusion that says the opposite is wrong.

A model has to describe the program that was built. A file therefore counts as not compiled if a command
of the build has an option that loads code into the compiler or takes more options from a file, such as
`-fplugin=`, `-mllvm`, `-specs=`, `--config` or `@file`. The gap shows the option. This includes options
that `job_cpp_compiled_analysis` left out of the command. A response file (`@file`) is not expanded, even
if the build capture saved its contents, so a build that uses response files gets no models for those files.

A file that CMake built with a precompiled header is compiled with the text of the headers that this was made
from, in the same order and with the file's own options. The precompiled file itself fits only the build's
options: Clang refuses one made with `-O2` in a compile without optimization. `job_cpp_compiled_analysis` puts
the headers into the command ([C++ compiled analysis](cpp-compiled-analysis.md)). A command that it published
before it did so names CMake's wrapper, whose headers can't be found here, and the file then counts as not
compiled. Repeating `job_cpp_compiled_analysis` corrects that. A file also counts as not compiled, with the
reason in the gap, if its command loads a precompiled header without naming the header it was made from.

For every other header that a command includes with `-include`, Clang gets the text too, even if a precompiled
file (`.pch` or `.gch`) lies next to it.

### Files that the build generated

Many builds write C or C++ files themselves and compile them, such as the network messages of DDNet. This code belongs
to the program, and it can be the only caller of a function. The job therefore puts the text files that
the build left into its copy of the source, at the place where the build had them, and compiles
the generated sources with the build's own commands. In the inventory they are code of the target, with paths such as
`build/src/generated/protocol.cpp`. Functions in generated headers are code of the target too.

The target's checkout does not have these files. The job publishes the text of those that a document names as
`lean_generated_sources`, and the jobs that show or check source read it from there. `generated_sources` in the
inventory lists them with their digests.

A generated source counts as not compiled, like any other file, in these cases:

- The build compiled it, but its text or its command was not kept.
- The build folder lies outside the project's folder.
- The build wrote another text over a file of the target. The checkout then does not show what was compiled.
- It does not compile here.

`left_out_sources` in `summary.json` lists the sources that were left out on purpose. These are the files that CMake
writes to make a precompiled header, if they contain no code.

A finding on a line of a generated file is not judged, because the claim intake looks for findings in the checkout.

The files of a project are compiled in as many container runs as they need. The image ends a run after 600
seconds, so a run begins no other file after 240, and the next run does the files that are left.

### Whether the build has the same code

An option can change the source text and not only how it is optimized. `-O2` defines `__OPTIMIZE__`, and the
C library then supplies other code for calls such as `htons` or `atoi`. The job therefore compiles each file
with a modeled function twice more at the build's own level: once as the build does, and once with the macros
of a build without optimization. It compares the LLVM IR of each function before any optimization.

A modeled function can have other code in the build in three ways:

- its own code differs;
- it uses a function that differs and has no model, such as `atoi`;
- its file cannot be compared. This holds for every function of the file. It happens if the file does not
  compile this way, if the build used another compiler than Clang, if no record names the compiler, or if
  `job_cpp_compiled_analysis` left out an option that the tool image cannot repeat, such as `-isysroot`.

Such a function keeps its model only if the contract lists a difference with the ID `compiler` or `build`
that covers its file or has no paths. The decision about a finding then shows that difference. Otherwise the
function gets no model, and neither do its callers. The manifest and the gap name the file and the options.

`summary.json` says for every component which files were compared, in `compared_with_build`:

| Field | Meaning |
| --- | --- |
| `path` | the file |
| `same` | `true` if the build has the same code for every function of the file |
| `options` | the options that the build has and the model's command does not |
| `reason` | why the file could not be compared, or `null` |
| `functions` | the modeled functions that may have other code, each with the differences in `covered_by` |
| `others` | how many functions with other code no model describes or uses |

The comparison has limits:

- It does not show what the optimizer does with the code. The assumption `model:front-end-ir` is about that.
  Models report most undefined behavior themselves, but not access through a pointer of another type, which
  `-fstrict-aliasing` lets the optimizer use.
- A file that defines no modeled function is not compared.
- The tool image has its own Clang and C library. The build's versions are not compared with them.
- The image has no 32-bit headers, so files built with `-m32` do not compile there and get no models.
- Output of `job_cpp_compiled_analysis` from before it recorded `build_compiler` cannot be compared. Contracts
  that list no `compiler` or `build` difference get no models from it.

### What has no model

A function that cannot be translated stays in the manifest with its reason and does not fail the job.
A model of a function that calls code outside the model takes `ext : Ext` as its first argument, then
`fuel`. The manifest lists the parameters of each model.

`fuel` is a limit that the shipped program does not have. It bounds how often a loop repeats and how
deep functions that call themselves, directly or through each other, may nest. A model that reaches
the limit ends with `outOfFuel`, which is neither a return nor an error of the program, so a limit that
is too low never proves a statement. Functions that call each other in a circle share one Lean module.
If one of them cannot be translated, none of them has a model.

The model has no stack, so it never says that nested calls fit in the stack of the shipped program.
Every model that can reach such a function rests on the assumption `model:nested-calls:<function>`,
which says exactly that. A finding about running out of stack cannot be refuted with a model.

A thrown exception is one of the ways a model can end, next to a return, an error and a stop of the
program. Handlers and `throw;` are translated with the rules of the C++ runtime:

- The first handler that fits takes the exception: one for its class, one for a class it is derived from, or
  `catch (...)`. If none fits, the exception goes on to the caller.
- A handler that ends destroys the exception and runs its destructor. `throw;` passes the same exception on.
- An exception that leaves the function is an outcome with the type that was thrown.

A function that uses exceptions still has no model in these cases, each with its own reason:

- it catches a pointer that was thrown, as in `catch (const char* text)`;
- it has a list of the types it may throw;
- it contains `throw;` but no handler, so its effect depends on what its caller is handling.

Some exceptions end the model as `stuck`, which decides nothing:

- one that comes from outside the model, unless it has a class of the standard library;
- one whose class has several bases or a virtual one, when a handler for another class has to be decided;
- one whose destructor has no model, when its last handler ends;
- one thrown by a function that was called through a pointer, when a handler for another class has to be
  decided or its destructor has to run;
- `throw;` when only a caller can have a handler, as in a function that sorts exceptions for its callers;
- one that the standard library throws, when a handler reads its text.

### Numbers with a fraction, atomic accesses and printed text

These follow the compiled code exactly. A case without an exact rule leaves the function listed with
its reason.

| Feature | In the model | Not covered |
| --- | --- | --- |
| `float`, `double` | A bit pattern of type `CxxModel.Fp`, with IEEE 754 results rounded to nearest, ties to even. The proof checker can compute them, unlike Lean's `Float`. | `long double`, vectors and code compiled with `-ffast-math`. A function such as `sin` is outside the model |
| NaN | One value `nan` without bits, because LLVM leaves its sign and payload open. A model stops where these bits would matter, such as in `memcmp`. | |
| Number to integer | Undefined behavior `floatCast` when the result does not fit. | |
| `a * b + c` | The compiler may round once or twice. The model stops when the two results differ. | |
| Atomic accesses, fences and `volatile` | Ordinary accesses. This rests on `model:one-thread:<function>`, which every model has. | `compare_exchange_weak`, because it may fail for no reason. `exchange` and `compare_exchange` of a pointer get a model, but it stops there: Clang compiles them as integer operations on the address, which the model does not describe. |
| `printf` formats | `%s` with an optional precision, `%c`, `%d %i %u %x %X` with a width and zero padding, and `%e %f %g` with all three. `std::to_string` of such a number uses the same rule. A format that is not a constant is read from memory when the model runs. | Other flags and letters, and the text of a NaN |

A model that rounds or prints such a number also rests on `model:float-environment`: nothing has
changed the processor's rounding mode or made it drop very small numbers.

## Compiled functions without a model

Some library functions cannot be translated, and then neither can the functions that call them. The
contract can describe such a function instead: if it has an assumption `external:<linker name>` and the
build compiles that function, the function is left out of the model. So is everything that only it calls.
Models of its callers rest on the assumption.

For example, `inflate_frame_block` in `smoke-edge-codec` has a model because the contract has the
assumption `external:uncompress`, which says what `uncompress` of zlib does.

This is meant for bundled libraries and for thin wrappers around the operating system. For the project's own
code it is a weaker result, because the assumption then stands in for code that could have been checked.
Every decision that rests on such an assumption has to carry a label that says so.

- `boundary_functions` in the manifest and in `summary.json` lists these functions. `source` is `contract`,
  or `setting` for a function that only the setting of that name adds. `assumption_ids` are the assumptions
  about it.
- `bodies` in the same row has one entry for each compiled version of the function: its `key` in the
  inventory, its file as `source_path`, and `outside`. `outside` is null when the file is in the target.
  The job does not guess whether that file is the project's own or a bundled library. The path shows it.
- An assumption cannot replace a function of the contract itself. The component then fails, and the gap
  names the function.
- Sometimes a function has no model only because of functions outside the contract. Its reason then names
  them with their files and says where they belong. For `main` in `smoke-edge-main` that is `serve_once`,
  which is part of the target and so belongs in this contract or in another one. `blocked_by` in
  `summary.json` lists the same functions with their `bodies`.
- A function without a compiled body never stops a model. The job writes an assumption about it.
- An outside function can also return a structure in two registers, such as the iterator and the `bool` of
  `std::map::insert`. Its assumption then reads `compiled as {ptr, i8} (...)`, and a description gives both
  parts with `Val.pair`. If a structure has more or fewer than two parts, the call is refused.
- A name that the build does not define has no body to leave out. It stays an ordinary outside function.

Several files can each have their own function of one name if it is not exported, such as a `static`
function or a member of a class in an anonymous namespace. The assumption about such a function has the
form `external:<linker name>@<file>`, and only calls to that file's function rest on it. An inline
function from a header has the first file that uses it, for all of them. The row in `boundary_functions`
then has the file in `unit`, which is null for exported functions. Nothing can take the place of a function
with a `unit` when the native code is linked. `job_lean_correspondence` does not need that today: it does
not compare a model that rests on an outside function.

A long name is shortened in the ID. To get the ID of a function, take `assumption_id` from its entry in
`blocked_by`, or name the function in the `boundary_functions` setting once and copy the ID from its row
in the manifest.

### Which variables such a function can change

A call of a function that is not in the model can change variables of the program. For a compiled one the
job finds out which. It reads the function's code and everything that code calls, and follows the addresses
of variables that are passed on or stored.

- `changed_variables` in its row of `boundary_functions` lists those of the model's variables that it can
  write. A statement takes the model's other variables to stay the same, but not a variable that the model
  doesn't name: a pointer that the function gets can lead into one. A contract rules that out with
  `not_in_variable(p)`, or [names the variable](#naming-variables-that-a-model-does-not-use). A variable that the
  contract names is on the list too if the function can write it.
- If that cannot be told, `changed_variables` is null and `changed_reason` says why, for example because the
  function calls through a pointer or a file did not compile. A statement then lets every variable change
  that is not constant.

A description that knows more says so in its formal text, for example
`ensures unchanged(variable(<name>), 4)`. Only the job's own analysis can say that a variable stays without
such a text.

Such a text is often needed for functions that write a log line. DDNet's logger calls through a pointer, so
`dbg_msg`, `net_udp_send` and every other function that can log may change every variable. A proof that needs
the value of a variable after such a call fails unless the description says that the variable stays.

### Naming variables that a model does not use

A model has the variables that its code uses by name. A contract sometimes has to talk about others. A caller may
pass a pointer into a static buffer, or a log function may depend on whether a file is open. Any condition of the
contract can name such a variable with its linker name:

```text
not_in_variable(pReason) ∨ in_variable(pReason, variable(<name>))
ptr(variable(<name>)) = null
```

The description of an outside function can also say `keeps variable(<name>)`: the call does not change this variable.

- **Name:** the linker name. A variable that only one source file can use (`static`, or inside an unnamed namespace) is
  written as `<name>@<path of the source file>`, as in the model's own list. In that path `%` is written `%25` and a
  space `%20`.
- **What the job does:** it looks the variable up in the compiled program and lists it under `named_variables` in
  the manifest with its type and size. No model gets it. The job also finds out which of the described functions can
  change it.
- **What is refused:** `in_variable` and `keeps` stop the component if the program has no writable variable of this name
  that a source file defines, for example a constant or a thread-local variable. Any other condition with an
  unknown name is left alone here, and the statement that uses it is refused later.

### What variables hold when the program starts

A model never says what a variable holds, because other code may have run before. What it holds before any
code of the program has run is known, though. `variable_starts` in the manifest has a row for each variable of
the models that is not constant, and for each variable that one of these leads to:

- `module` is a Lean module with the start contents, for example `ModelStart.g_requests`. Its `block` is what
  the compiler put there: zeros, numbers, addresses of variables and functions, and bytes without a value.
- If the contents are not known, `module` is null and `reason` says why: the variable is only declared, each
  thread has its own, the linker may take another definition, or the files disagree. More than 4096 bytes are
  given only if all of them are zero.
- `refers_to` lists the variables whose addresses are in the contents. An address in a constant is not
  followed, so what is behind it stays unknown.
- `written_before_main` lists the functions that can change the variable before `main` runs, such as
  constructors of global objects. It names the function that writes the variable or passes its address on,
  and the functions that call it. If that cannot be told, it is null and `writers_reason` says why.

No model depends on these modules, and no assumption mentions them. A statement about the start of the program
imports the ones it needs. The job writes them next to the models, and does not compile them.

### Functions that are said to end the program

A model stops at the call of a function that never returns, such as DDNet's `dbg_assert_imp`, so nothing
after that call is checked. If the function can return after all, the model misses real behavior. The job
therefore reads the function's compiled code and everything it calls, and compares the result with the
assumption.

An assumption says that a function never returns if the function is declared `noreturn`. The job does not
interpret free text in a contract. A function that is not declared `noreturn` returns in every model,
whatever the text says.

Every row of `boundary_functions` has the result:

- `never_returns` is true if every way through every compiled version stops at a call that ends the program.
  These are `llvm.trap`, `abort`, `_exit`, `_Exit`, `std::terminate`, and compiled functions that pass the
  same check. `exit` does not count, because it first runs functions that the program registered.
- `said_to_end` lists the assumptions that say it never returns. A description that starts with `throws` isn't
  one of them if an exception is the only way out that the code shows. It is one of them if part of the code
  can't be read, for example inline assembly or a jump to a computed address.
- `contradicted` is true if `said_to_end` is not empty and the code can return.

Each entry of `bodies` has the details:

- `never_returns` is the result for this compiled version. `reasons` says with file and line what speaks
  against it:

  | `kind` | Meaning |
  | --- | --- |
  | `returns` | It returns to its caller. |
  | `runs_off_end` | It gets to a point that the compiler only assumes is never reached. |
  | `endless_loop` | It has a loop or a recursion with no way out. The program goes on. |
  | `throws` | A way through it ends with an exception. |
  | `jumps` | The program goes on elsewhere, for example after `longjmp`. |
  | `unknown` | It calls a function that nothing is known about, or the code cannot be read here. |

- `exceptions` lists the calls through which an exception could leave the function. This is separate from
  `never_returns`: an assertion can end the program and still let an exception of its handler through. An
  empty list means that none was found, not that the function cannot throw.

If the assumption is contradicted, the job reports a gap that starts with `Contradiction:`. If the code can
do neither (a loop, an exception, something unknown), the gap starts with `Nothing confirms`. The models are
published in both cases, but [no refutation may rest on the assumption](job_lean_determination.md#functions-that-are-said-never-to-return).
A confirmation still can, because the native code fails as well.

A compiled function of the target that ends through `exit` also counts as `unknown`: `exit` first runs the
functions registered with `atexit`, and nothing shows that they end.

Not covered: a loop that has a way out counts as ending, even if the program never takes that way. The
check also leaves out the traps that the job itself adds to find undefined behavior.

### Functions that several contracts list

The job takes every contract with the name of the target, whatever commit it was written for. Several of them
can therefore list the same function. Then only one of them, or none, answers for it:

- The contract written for the commit of this run answers.
- If there is no such contract or more than one, or if the commit of the run is unknown, no contract answers.
  The job reports a gap with the functions, the contracts and their commits.

The other contracts keep their models of the function, because the models of their other functions may call
it. A contract that is the only one to list a function answers for it, whatever its commit is.

`contract-choice.json` has the commit of the run, the original commit of every contract and, for each function
that several contracts list, who answers for it. The published contracts have the commit of this run instead of
their original one. `contract_choice` in `summary.json` has the same content.

The job decides this before it opens the build:

- Two entries are the same function if they have the same source file and the same linker name. A function
  whose file was renamed between two commits is not recognized. Neither are two versions of a template.
- A contract that answers may turn out to have no model of the function, or may be unusable, for example
  because a library file is missing. No other contract takes its place.
- A file that cannot be read at all takes no part, because nobody knows what it lists.

If several files have the same contract ID, only the one written for the commit of this run is used. If there
is no such file or more than one, none of them is used.

`job_lean_proposition_freeze` follows this file. See
[Which contract a claim goes to](job_lean_proposition_freeze.md#which-contract-a-claim-goes-to).

### Functions whose exceptions end the program

If nothing catches an exception, C++ ends the program where the exception is thrown. No other code of the
program runs, not even destructors. The description of such a function can leave out the calls that throw:
it says `returns or ends` and has `ends_by_exception`. Proofs about its callers are then much shorter.

Whether this is true depends on the program and not only on the function. For each program that the
contract lists, `uncaught_exceptions` in the manifest answers it for every function of the contract and for
every function that an assumption describes. The job reads the compiled code of everything that can be on
the call stack above the function, up to `main` or the start of the thread. `ends_at_once` is true if
nothing there holds up an exception. Otherwise `reasons` has the closest reasons, at most five, with file
and line:

| `kind` | Meaning |
| --- | --- |
| `handler` | A function further up handles exceptions from this call. Library code in the build counts too: `std::map` catches an exception of a constructor, frees the node and throws it again. |
| `ends_late` | The program ends, but destructors run first. This happens below a `noexcept` function, and most destructors are `noexcept`. |
| `unknown_caller` | Its address is used, so something that the job cannot name may call it. Virtual functions and callbacks are examples. |
| `not_called` | Nothing in this program calls it. |
| `terminate_handler` | The program sets its own function with `std::set_terminate`. |
| `unread` | A file, a function or assembly on the way cannot be read. |
| `callers_not_checked` | The contract does not say that the callers of this program were checked, or the build has no such `main`. |

Every reason counts as a no, including those that only say that something is unknown. A handler counts even
if it handles only some types. If a contract uses `ends_by_exception` for a function that has another
reason than `not_called`, the job reports a gap for it. The models are still published. A contract
without programs gets no answers.

The determination is stricter than this gap. It accepts a refutation that leaves out exceptions only if
`ends_at_once` is true in every program of the contract, so `not_called` and a missing answer prevent it too.
A description with `ends_by_exception` has to start with `returns or ends`. Otherwise the contract or the
library file is refused.

A contract can take descriptions of library functions from the shared files in `data/lean/libraries`,
one per library version, by naming a file and its hash under `libraries`. The published contract has a
copy of each description that a model uses. A component gets no model when its library file is missing,
has changed, or gives another compiled type for a function than the build calls it with.

Not covered: a library that is not part of the build and calls a function of the target by its name. The
job knows this only for `malloc`, `operator new` and their relatives.

### What a library description takes for granted

Some descriptions are only true if the rest of the program leaves something alone. `fclose` runs code of
the program if the program made the stream with `fopencookie`, for example. No expression about one call can
say that. The library file names it under `limits`, and each description that needs it refers to it:

```json
"limits": [
  {"limit_id": "no-own-streams", "statement": "The program makes no stream with functions of its own.",
   "documentation": "fopencookie(3)",
   "not_used": [{"name": "fopencookie",
                 "except": [{"library": "libexample.so.1", "sha256": "<digest of the file>",
                             "why": "It does so only for a stream that it closes itself."}]}]},
  {"limit_id": "no-own-allocator", "statement": "The program does not define an operator new of its own.",
   "documentation": "[new.delete.single]", "not_used": [], "not_defined": ["_Znwm", "_Znam"]},
  {"limit_id": "no-debug-allocator", "statement": "The machine does not preload a debugging allocator.",
   "documentation": "mallopt(3)", "not_used": []}
],
"functions": [{"entry_id": "fclose", "limits": ["no-own-streams"], "...": "..."}]
```

- **With names in `not_used`,** the limit is about the program, and code decides it. It holds only if the project's
  own code uses none of the names in any program of the contract, as a function or as a variable. The names are
  linkage names. Calling the function, taking its address and naming the variable all count.
- **Third-party code is assumed to work as documented,** so its uses don't count. The decision names the libraries
  instead. See [Uses in third-party code](#uses-in-third-party-code).
- **`except` lists builds of libraries** that somebody inspected and whose use changes nothing. Only the digest
  counts, so another build of the same library is judged like any other. The program's own code can't be excepted.
- **With names in `not_defined`,** code decides it too. It holds only if no program of the contract has a definition
  of its own for any of the names. Calling them is fine. A limit can have both lists, and then both have to hold.
- **With neither,** the limit is about the installation. It becomes an `environment` assumption, and
  the independent check answers it.
- **In the contract,** each limit is an assumption with the ID `limit:<library_id>/<limit_id>`. Only decisions
  that use a description with that limit rest on it. The words, both lists and the exceptions of a limit are part of the
  hash of every description that names it.
- **An assumption that the contract states itself** and that has no `lean_expr` still counts for every decision
  of the contract, even if a description names it under `limits`.
- **If a limit is not shown to hold,** no refutation can rest on the descriptions that need it. The finding is
  undecided with `assumption_unconfirmed`, and the text names what was found and where. Confirmed findings are
  not affected.

**The generator's own rules** have limits too. Every rule that gets memory from `operator new` takes for granted
that nobody calls `std::set_new_handler`, because the function set there would run when memory has run out. The
manifest then has the assumption `limit:model/no-new-handler`, and the search decides it in the same way. A
contract that describes such a function in its own words doesn't get this limit from it.

A program is identified by the source file whose compilation gives its `main`, which is the contract's `main_path`.
The text of `main` can be in a header that this file includes, as with `src/tools/config_store.cpp` in DDNet. Two
programs that include the same header are still two programs, each with its own `main` in the inventory.

The job searches every program of the contract. The manifest has the result under `searches`, one row for each
program, with every use found and everything that could not be read. The result for `not_defined` is in
`definitions` of the same row. If a limit is not met, the job also reports a gap that names the program, what was
found and the descriptions concerned.

**What is searched for a use:**

- Every function that can run: what `main` reaches, what runs before and after it, functions whose address one
  of these takes, and the functions of the contract with what they reach. Code that nothing calls doesn't
  count, for example an unused part of a bundled library.
- What the variables these functions name hold at first, such as a table of function pointers. Names in inline
  assembly count too.
- The libraries that a program linked in the project's build image would get, together with the libraries those
  need. The library that defines a name doesn't count as using it.

**What makes this search incomplete,** so that no limit with `not_used` is met in that program:

- A file did not compile, or one has assembly outside its functions.
- The contract does not say that the callers of this program were checked, or the build has no such `main`.
- The program uses `dlopen`, `dlmopen`, `dlsym` or `dlvsym`.
- No library of the image has an outside function that the program uses, or a needed library is not there.
- The image that the project was built in is gone or can't be used, or the project has its own system root and
  its build receipt names no image.

**Not covered:** a library that another library loads while the program runs, a library that the build links
although no code that can run names anything from it, and an outside function whose name is only put together
in assembly.

#### Uses in third-party code

A use doesn't count against a limit if it is in one of these:

- **A library of the build image that a package of the image owns.** `package` in the row under `searches` names it.
  A file that no package owns may belong to the project, so its use counts.
- **A copy in the target's repository that the contract lists under `bundled`,** if somebody compared it with the
  release. In a copy with changed functions, only uses in the unchanged functions are left out. Variables, templates
  and shortened names can't be found in the list of changed functions, so they count.

Each decision that needs the limit lists these libraries under `third_party` of the assumption, with the names they
use. Another version of the library, or another library with such a use, reopens the decision.

**Some names count in every library,** because they change what the project's own calls do:
`std::set_new_handler`, `register_printf_function`, `register_printf_specifier`, `register_printf_modifier`,
`register_printf_type`, `fcloseall` and `std::locale::global`. Definitions (`not_defined`) count in every library
too, because they replace the function for the whole program.

**Code loaded while the program runs** isn't covered by this. A program whose own code names `dlopen`, `dlmopen`,
`dlsym` or `dlvsym` still can't be searched completely, even if it only loads a third-party library.

**Not noticed:** A package that the project built itself and installed in the build image counts as third-party.

#### Jumps

`longjmp`, `_longjmp`, `siglongjmp` and `__longjmp_chk` in the project's own code count only if a signal handler
can reach them. Descriptions rule them out because a jump out of a handler abandons the call that the signal
interrupted. A jump from an error callback back to its `setjmp` doesn't do that. The search reads which functions
the program passes to `signal` and what these call. The row then has `outside_handlers`. The jump still counts if
any of this is true:

- The program uses `sigaction`, `sigset`, `sigvec` or `syscall`, or keeps the address of `signal`.
- The handler isn't written directly in the call of `signal`.
- A handler calls through a pointer, has inline assembly, or calls an outside function other than `signal`.

**Not noticed:** a library that sets a handler of its own and calls the project's code from it.

**What is searched for a definition.** A definition replaces the library's in the whole program even if no code
names it. So this search also covers code that nothing calls, and it reads what the build linked:

- Every function, alias and variable of the project that other files can see, except in a file with another
  program's `main`. A definition in a file that this program doesn't link counts too.
- The symbol tables of the finished programs with this `main`, and of the project's own shared libraries that
  they load.
- The libraries of the build image that those files ask for, together with the libraries these need. The library
  that a symbol comes from anyway, such as libstdc++ for `operator new`, doesn't count. Another allocator or a
  sanitizer's library does.

It is incomplete if a file did not compile or has assembly outside its functions, if the build left no finished
program with this `main`, if a finished file was changed since or has no full symbol table, or if the image does
not have a library that one of them asks for. A finished program that has the standard library built in counts as
defining the name, because its symbol table doesn't say where a function came from. `libraries.json` lists the
files read, with their digests.

**Not covered here:** a library that somebody preloads with `LD_PRELOAD`, and a deployed program that is linked
in another way than the analysed one. The second is a build difference, which the contract lists.

### Showing that a library's descriptions are possible

Descriptions that contradict each other would make every statement true that uses them. So a library file
with types or questions needs a stand-in: a small implementation in Lean, with a proof that it meets all
descriptions of the file at once. `stand_in` in the file names it:

```json
"stand_in": {"files": ["data/lean/stand_ins/Objects/Steps.lean", "...", "data/lean/stand_ins/StudioJson/StandIn.lean"],
             "theorem": "JsonStandIn.possible"}
```

- **What is proved** comes from the library file and is never written by hand: `stand_in_statement` in
  `library_module.py` prints it. It says that some meaning of the library and some behaviour of its functions
  fit every description, that objects with any answers and with other objects around them can exist, and that
  each function that may return or throw can do both. A call whose condition no object meets counts as a
  contradiction too.
- **The files** are read in the given order. Each may import the ones before it, as `AppsecReviewProof.` and its
  path below `data/lean/stand_ins` with dots. The last one has the theorem. In `import` and `open` lines they
  write `STATEMENT` and `LIBRARY`, because the names of these two modules contain hashes. `stand_in_proof` in
  `stand_in.py` replaces them.
- **`data/lean/stand_ins/Objects`** has what stand-ins for any library can use: a memory layout for objects that
  hold other objects, and lemmas about calls that make, change and end them.
- **It is checked like any proof,** with both kernels and only Lean's standard axioms, through `prepare_alone` and
  `check` of the proof checker.
- **The library's hash leaves out `stand_in`.** Adding a stand-in or shortening its proof makes no contract
  outdated.
- **The proof is about the sizes of one build.** Another build, in which an object of the library has another
  size, has another statement and needs a proof for it. The stand-in for `studio-json-3.7.3` has the sizes of the
  project's own header, 136 bytes for a JSON value.
- **A stand-in says nothing about the real library.** Whether the descriptions fit the library is judged from its
  documentation and by comparing recorded calls.

`tests/integration/lean_determination/test_stand_ins_lean.py` checks every stand-in, and that descriptions which
contradict each other can't have one.

A library file without types or questions needs no stand-in. For those files `test_library_files_compile.py`, in the same
folder, only has Lean compile a statement that assumes every description. That shows that the texts are well formed,
not that they fit together.

### Library files of outside functions

`linked_libraries` in the manifest names the library file in the project's build image that has each outside
function the models use, with its SHA-256 and its Debian package. Nothing is linked, so this is what a
build in that image would link, and no reading of the shipped program. The rule has three steps:

1. A function that one of the libraries of every program exports, such as `libc.so.6` or `libstdc++.so.6`,
   comes from there. Other files export some of the same names to stand in for them, for example the
   runtimes of the sanitizers.
2. Any other function comes from the one library that `-l` can name in the image and that exports it.
3. If several do, or none does, the function is in no row. The same holds for functions that become part of
   the program from a static library of the compiler.

The libraries are read in the image that the build receipt of the project names, without a network and with
the image's own compiler. The job finds the image by its ID, because the tag may name another image by now.
It never rebuilds the image, and no other image answers for it. Only a project whose receipt names no image
and that has no system root of its own is answered from the tool image. If the libraries cannot be read, a
gap says so and the models are published without this list.

`<build profile>/libraries.json` in the job's tool output records which image was asked, and the path and
SHA-256 of every library file that was read.

The `library` pins of the assumptions, and of the contract's descriptions, have the SHA-256 of that library file. So
an assumption about `puts` has to be checked again when the project gets another C library, and stays valid when
only the image around it was built again. If a function is in no row of `linked_libraries`, the pin is the ID of
the image that was asked. If nobody recorded that image, there is no pin, and no refutation can rest on the
assumption. Two changes don't show in these pins:

- Another version of a library that the named file itself uses.
- A prebuilt library that belongs to the project and not to its image. Its functions are in no row.

## Which functions can change what a fact says about an object

A contract can state a fact about an object that several functions share, for example that a counter never
goes above 4. Such an assumption has `keepers`, the functions that keep it true. This job follows the pointers of
each program that the contract names and lists every compiled function that can write, release or create such an
object. The [statement check](job_lean_statement_check.md) needs that list. Each manifest repeats the answers about
its own contract in `fact_access` (null if nobody looked), because a member of the object's class that cannot change
the object then needs no proof.

Code outside the build is not followed. What such a function does with memory comes from a hand-written rule in
`lean/extract/pointers.py`, also for memory it keeps and uses in a later call, such as the buffer given to `setvbuf`
or a value that SQLite releases later. A function without a rule counts as able to change everything it can reach.
The arguments that `main` gets in `argv` belong to the program: C keeps what the program last stored in them, so outside
code changes them only if it is given their address. The environment (`envp`) counts as memory of the library.
Files, directory entries, times, results of `getenv`, requests of curl, and connections and statements of SQLite are
memory of the library too, but hold no address of the program unless the program stores it there itself. What the
program gives a library for later, such as an option of curl, is in the rules.

It is worked out once for all contracts of a build profile, and only if one of them has such a fact. An answer
belongs to the exact text of the fact. It has `obstacles` where something could not be followed, for example a file
that did not compile, assembly, or a program that is too large. Then the answer clears no function. `object_facts`
in `summary.json` says for each build profile how many facts there are, how many have an answer without obstacles,
and what the obstacles are. Obstacles are no gap of this job, except for a program that could not be followed. If the
whole step fails, that is a gap too, and the models are published as usual.

Each program is followed in a process of its own. One that is too large stops after a fixed number of steps, which is
the same on every host. `program_seconds` and `program_memory_mb` only make sure that the job goes on if a program
needs more than that. Whatever stops it, the other programs keep their answers, a gap names the program and the
reason, and every fact and every function of that program counts as unknown.

## What other threads can write

A model runs one thread, so each statement assumes that nothing else changes the memory its function uses. For
every function of a contract and every program that the contract names, this job lists what could: the threads and
signal handlers of the program, the ways each can get to the function, and each object that the function uses and
something else can write. The [statement check](job_lean_statement_check.md) decides with that list whether the
assumption holds. It comes from the same step as the list above, and a contract without `programs` gets none.

- **Counted as a possible write:** a write to the same place in an object whose address another thread can find in a
  variable, in what it was given at the start, or in memory of a library. Every thread can run at any time, because
  locks and the order in which threads start and end are not followed.
- **Not counted:** objects that only their own thread can reach, `thread_local` variables and constants.
- **Unknown:** what could not be followed is named, and then the list says nothing about writes that could be missing.

`thread_facts` in `summary.json` says for each build profile how many programs were followed, why others were not, and
for how many functions nothing else can write what they use.

## Calls through pointers

A function pointer, a virtual function and a `std::function` lead to a function that the calling code does
not name. The model never guesses which one it is. It looks at the address in the pointer:

| What the pointer holds | What the model does |
| --- | --- |
| The address of a function in the table | Runs the model of that function, or the library rule for it |
| The address of a function in the table that has no model | Ends as `stuck`, with the reason |
| The address of any other function | Calls `ext` with that function's name, like a call to outside code |
| Null | Undefined behavior: `nullDeref` at the call |
| Anything else | Ends as `stuck` |

Without an assumption about it, an outside function is `stuck` as well. A statement about a function is false
if a run ends as `stuck`, so a missing table entry can leave a finding undecided but cannot refute it.

The table belongs to one modeled function. It lists the functions whose type fits one of its calls through
pointers and whose address appears in code or constants that the function can reach. For virtual calls these
are the entries of the vtables that this code uses.

- **Which name to use:** A function with calls through pointers has two definitions. `<Module>.run` leaves
  these calls open. `<Module>.Closed.run` includes the table, and `model_symbol` in the manifest names this
  one. Its hash, callees, assumptions and possible errors cover the functions in the table too. So do the
  variables the model reads, and an address in the initial value of such a variable can add a function.
- **Endless chains:** Each call through the table uses up one unit of depth. A chain that is too long ends as
  `outOfFuel`, like a loop, and never counts as safe.
- **Pointers to member functions** consist of the function's address and a number that is added to the address
  of the object. The model keeps both. A pointer to a virtual member function holds an offset into the vtable
  instead of an address. Creating one is refused, and calling one that comes from memory ends as `stuck`.
- **Refused:** calls with variable arguments, and calls that pass or return a structure in registers or on the
  stack.
- **Pointer of a different type:** Calling a function through a pointer of another C++ type is undefined. If
  the number or size of the arguments differs, the model never runs that function. If only the C++ types
  differ, it runs the function and reports nothing.
- **Handlers from outside the function:** If a caller hands over a callback or an object, nothing in the
  function says what it can be. The table is then often empty, and every such call goes to `ext`, unless the
  contract names the functions.

### Naming the functions that a pointer can hold

A contract names them in the formal text of a condition:

```text
is_function(ptr(this_ + 8), "_ZL6on_popPv@src/ring.cpp", "free")
```

This is true if the pointer is the address of one of these functions, and false for null and everything else.
It says nothing about what the function does or which memory it needs. The job puts the same names into the
table, so the condition and the table cannot differ. Only the condition can be wrong. It is an assumption like
any other, with its own proof or check:

| Where the pointer is | Kind of assumption | What shows that the list is complete |
| --- | --- | --- |
| In an object | `data_invariant` with `keepers` | A proof for each function that sets or keeps it. The proof fails if one stores a function that is not on the list. |
| In an argument | `caller_obligation` | The check of the callers in every program. |

An assumption that is not proved or confirmed leaves the finding undecided, like every other one. So does a
listed function that has no model.

**How to write it**

- **Name:** the linker name, or `<linker name>@<file>` for a function that only its own file can call, with
  `%20` for a space in the file. 1 to 16 names in double quotes. The job refuses a contract with a name that
  the build does not have, that is a variable, or that is a second name of another function. The message
  says which name to use instead.
  A function that the build defines in several different ways is accepted, but a call to it stays undecided.
- **Null:** if the pointer can also be null, write `ptr(p) = null ∨ is_function(ptr(p), ...)`.
- **Data for the callback:** put it into the same condition. A `std::function` is 32 bytes with GCC's library:
  the captured data at 0, the manager at 16 and the invoker at 24. If it can hold two different handlers, each
  gets its own bracket, so that no manager is paired with the data of the other:

  ```text
  ptr(p + 16) = null
  ∨ (is_function(ptr(p + 16), "<manager A>") ∧ is_function(ptr(p + 24), "<invoker A>") ∧ readable(ptr(p), 8))
  ∨ (is_function(ptr(p + 16), "<manager B>") ∧ is_function(ptr(p + 24), "<invoker B>"))
  ```

- **Where to write it:** in a precondition of the function, or in an assumption that a precondition names or
  that the function has to keep. It then also holds for the calls in functions that this one calls.
  Names in the description of an outside function (`external:`) count for every function of the contract.
- **Functions without code in the program:** `free` or a function of another library can be on the list. If the
  model has a rule for it, the rule runs. Otherwise the call counts as outside code, and the contract has to
  describe it with `external:<name>`.

Naming a callback adds everything it calls to the model. The function that calls it can then need descriptions
(`external:<name>`) for library functions that it did not reach before.

`named_functions` in the manifest lists every name with the program's definitions of it in `keys`. For a
function that the program only declares, `keys` is empty. No statement can name a function that is not there.

**What it does not cover**

- Virtual functions of an object that the caller hands over. The pointer in such an object leads to a vtable,
  which this condition cannot name.
- Pointers to member functions, and the calls listed above as refused.
- Naming a function does not show that calling it is allowed. If the C++ type is wrong but the arguments have
  the same number and sizes, the model runs it.

## Structures with unused bytes in a register

The compiler passes a small structure in a register as one number. Some structures have bytes that belong to
no member, such as the three bytes after the `bool` in `std::pair<bool, int>`. C++ does not say what a copy
puts there, and `std::optional<int>` without a value has no number in its value either. Reading such a register
as a number would report an error that the C++ code does not have.

The model therefore passes these structures as `Held n`, the `n` bytes as they are. A structure in which
members use every byte stays a number.

- **Copying reports nothing.** A member that was never set stays that way, and the model reports it where the
  code uses the member.
- **Bytes without a member** count as never set as soon as the structure is in a register, even if the code
  cleared the memory before.
- **Which bytes belong to a member** comes from the debug information. The compiled type does not show it,
  because for some classes it lists the unused bytes as a member. In a union, every byte that one of its
  parts uses counts, because copying a union copies all of them.
- **`registers` in the manifest** has an entry for each parameter and result of this type, with the name, C++
  type, offset and size of each member. `parameter` is null for the result. `variant` marks a part of a union,
  which need not have a value. The hash of the model covers these entries.
- **In Lean,** `h.int offset size` is the number in a member, or `none` if a byte of it was never set or is part
  of a pointer. `h.isSet offset size` says whether every byte of it was set.
- **In a condition of a contract or a statement,** a member is read by its name in `registers`:
  `x.size.toNat`, `result.at.y.toInt` or `result.steps[2].toNat`. A condition that reads a member without a
  number is false. `is_set(x.size)` asks whether a member was set, and `is_set(x)` asks it of every member that
  isn't part of a union. The code of a function can use a member as a number only if it is one, so a
  precondition for that is `x.size.toNat ≥ 0`, not `is_set(x.size)`.
- **Returning a structure with an unset member is no error by itself.** A finding about it needs a claim such as
  `is_set(result) ∧ (result.ok.toNat = 1 → is_set(result.value))`.
- **Refused:** any other use of such a register, such as arithmetic, a call to an outside function or a call
  through a pointer.
- **Still read as numbers:** structures with bit-fields, and those returned in two registers. For them the
  model can report an error that the C++ code does not have.

## Structures passed by value and bit counts

These also follow the compiled code exactly. Any other form leaves the function listed with its reason.

| Compiled code | In the model | Refused |
| --- | --- | --- |
| A structure passed by value in memory | The called function gets the address of its own copy. For a function outside the model the copy ends with the call, so using its address later is an error. The assumption shows the type as `ptr to a copy of %struct.Name`. | A call of an outside function that has a handler for its exceptions |
| A structure of up to 16 bytes that is read as a pair of numbers | Two numbers. A member without a value is reported at this read. | A structure with unused bytes, a pair of vectors, and an address whose member the code does not name |
| A structure with one pointer, passed as a number because the registers for pointers are used up | The pointer | Any other conversion of a number to a pointer |
| `__builtin_clz`, `__builtin_ctz` and `std::countl_zero` | The count. For zero, which has no defined count, undefined behavior `libPrecondition`. | The form of the instruction that has a result for zero |
| `abs` | The absolute value. For the smallest number, undefined behavior `signedOverflow`. | The form of the instruction that wraps around |

## Library functions with a rule

`extract/contracts.py` lists the functions of the C and C++ libraries that a written rule replaces. Each rule
adds a `library:` assumption that says what it takes for granted. A rule checks what the standard demands of
the caller and gives only results that the standard or the named version of the library fixes.

| Functions | What the rule says | What it leaves out |
| --- | --- | --- |
| The steps of the tree under `std::map` and `std::set`: next, previous, insert and erase | The same reads and writes of the nodes, in the same order, as libstdc++ 14.2. A missing link is `nullDeref`, a link without a value `uninitRead`. | Links that form a circle never end. The model runs out of steps, which is never read as safe. |
| `strncmp`, `strncat` | A text needs its terminator only if it is shorter than the limit. `strncmp` gives only the sign. | `strncat` with a source inside the text that it extends: the model stops |
| `isalnum`, `isdigit`, `tolower` | The argument must be `EOF` or an `unsigned char`, otherwise undefined behavior `libPrecondition` | Any locale but the C locale |
| `std::string`: copying, assigning, appending, inserting and replacing text | Copying exactly one character without a value is `uninitRead`, because libstdc++ loads it. It copies longer texts with `memcpy`, which no sanitizer reports, so there the C++ standard is broken but the program goes on: `libPrecondition`. | Nothing: a proof needs a condition that the copied text is set, also if it comes from another string |
| `atoi` | White space, a sign and digits. A number that does not fit an `int` is undefined behavior `libPrecondition`. | Any locale but the C locale |

## The end of a map or set

`end()` of a `std::map` leads to a part of the map object that is laid out like the start of a node. So
`m.find(k)->second` for a missing key reads or overwrites the map itself or the members behind it. That memory is
there, so without a check a model would report nothing, and neither would the sanitizers.

The models therefore check that a node is not the end of its tree before they use it. A wrong use is undefined
behavior `noElement`, which counts as invalid pointer arithmetic. The manifest says so with `tree_end` in
`container_checks`. A manifest without it comes from a generator without the check.

| Use of `std::map`, `multimap`, `set` or `multiset` | Reported |
| --- | --- |
| `*it` and `it->` at `end()`, also as `begin()` of an empty map, after `find`, `lower_bound` or a move, and in a node handle | `noElement` |
| `++it`, `erase(it)` and `extract(it)` at `end()` | `noElement` |
| `--it` at `begin()` | `noElement`, or `nullDeref` in an empty map |

A node counts as the end if it is red and is its parent's parent, or if it is red, has no parent and is its own left
neighbor. In a valid tree only the end is like that, because the root is black. A node at the start of a memory block
is never the end. So the check doesn't report correct code, wherever the nodes come from.

It doesn't cover these:

- **`std::list` and `std::forward_list`:** nothing in memory tells the end of a list with entries from a node. The end
  of a `forward_list` is a null pointer, so its use is reported anyway.
- **A map that no longer exists** in an object that still does, such as `(*o).begin()->second` after `o.reset()` for a
  `std::optional<std::map<...>>`: its memory may hold anything.
- **Links that aren't those of a valid tree.** A contract that uses the word `map` rules them out.
- **C++98 and other libraries than libstdc++.** For C++98 the models have the check, but the sanitizer builds don't, so
  such an input shows up as a disagreement.

## Accesses that may leave a member

A model checks every access against the whole object. It checks the end of a member only where it knows for which
member the pointer was made. `unchecked_limits` in the manifest lists the other accesses of a function and of what
it calls. While the list is not empty, no out-of-bounds finding about the function can be refuted. Accesses that
only leave an element of an array have [a list of their own](#accesses-that-may-run-into-the-next-element-of-an-array).

| Access | Not in the list if |
| --- | --- |
| `memcpy`, `memcmp` and other library functions with a length, called through a wrapper such as `mem_copy(to, from, n)` | The caller passes an array member itself: the model then takes its size along and reports a longer access as `subobjectOob`. Or the length that the caller passes is constant or bounded, and fits. |
| Loop over an array member, such as `for (char &c : row.name)`, or the loop with which the compiler builds, copies or destroys its elements | The pointer starts and ends at constant distances from the same address, the loop stops when it equals the end, and every element in between is inside the member. |
| The last member of a class that a parameter of the function points to, such as `name` in `rename(Row *row, unsigned i)` | The member ends exactly where the class ends. A proof also covers memory in which only this one object exists, and there the end of the member is the end of the memory. The same goes for a first member and an access before it. |
| Call through a pointer that gets a part of an object | No function with an assumption and no library rule has the type of the call. A modeled function behind the pointer has a list of its own. Any other address ends in a call without an assumption, about which nothing can be proved. |
| Call of a function outside the model that gets a pointer into a member, or could find one in memory | The contract describes the function, and each range that the description names after `requires`, `changes`, `releases`, `format` or `scan` stays in the member that its pointer was made for. A length counts if it is constant or bounded at the call. A call that ends the program has to get no pointer into a member. |

A length also counts as constant if it comes from a modeled function that returns the same number every time, such as
`std::array::size()`.

The rule for the last member holds only while the contract says nothing about bytes outside that one object. So `own_objects`
in the manifest names each such parameter with the size of its class. If the contract does describe other bytes there, or
an amount that is not known, no out-of-bounds finding about the function can be refuted either.

These stay in the list even if they are fine:

- a length that may be negative, because it becomes huge as an unsigned number
- a pointer that was moved before it was passed on, or that points to a member that is no array, if the length is
  not known
- the last member of a class if padding follows it, because a derived class may use the padding
- a member of a parameter of a *called* function, because its caller may pass a part of a larger object
- anything passed on inside functions that call each other in a circle, or by a function that is only called
  through a pointer
- a loop that stops at `p < end` instead of `p != end`, or whose end is not constant
- a call of an outside function whose description names a text with an unknown end, such as `terminated(arg1)`, or memory
  behind a pointer that it reads from memory, such as `ptr(arg1 + 8)`, while a pointer into a member may be there
- an access through a pointer that an outside function returned or stored, if the function could reach a member. Memory
  that it changes may hold such a pointer unless the description says `plain` about it or it is shorter than a pointer

### Accesses that may run into the next element of an array

`unchecked_elements` lists each access that starts in one element of an array and may run into the next one, for
example `memset(&rows[i], 0, n)`. The model reports no error there while the access stays in the array, so a finding
such as "writes past row `i`" can only be refuted if this list is empty too. Other out-of-bounds findings don't need
it. The rows look like those of `unchecked_limits`, and a place that is on that list isn't repeated. If the function
has `own_objects`, both lists hold only under the condition described above. A manifest from
before this list has no such field, which means that nobody looked.

Only elements that are objects or arrays count, not single numbers, characters or pointers. A pointer declared as
`Row *` can always lead to one of many rows.

| Access | In the list |
| --- | --- |
| Library function with a length, also in a called function, such as `memcpy(&rows[i], from, n)` | Unless the length is constant or bounded, and fits into the rest of the element |
| Access through a pointer of another type that was made from the element, such as `((char *)&rows[i])[j]` | Unless the distance is constant or bounded, and fits |
| Call of a function outside the model that gets a pointer to an element | Unless the contract describes the function, and each range it names fits into the element |
| Moving by whole elements, such as `(&rows[i])[1]`, or a loop with `++p` | No, the code means the other element |
| Library function that starts at the array itself and has exactly its size, such as `memset(rows, 0, sizeof rows)` | No, the code means the whole array |
| Access through a named part of the element, such as `rows[i].name[j]` | No. It can only leave the element by leaving that part, which the model reports or `unchecked_limits` lists. |
| An object that is certainly alone in its memory, such as a single variable | No, the model reports what leaves it |

These are in the list even if they are fine:

- several elements at once if the code doesn't name an array, such as `memset(rows, 0, n * sizeof(Row))` with `Row *rows`
- an access through a pointer in memory after a call of an outside function that may have stored a pointer to an element
- a conversion to a derived class that has no variable and no method in the file

The list can't show these, so they need the reader's attention:

- **Rows without a type:** in `long cells[64]` used as 8 rows of 8, nothing in the compiled code says where a row ends.
- **A plain pointer from outside:** a `char *` or `void *` that the function receives may lead into an element of
  its caller. Only a claim about the caller shows that place.
- **A conversion to a derived class** is taken at its word: `static_cast<RowNode *>(node)` counts as a whole `RowNode`.
  If the pointer was made from a member that is smaller, the access is in `unchecked_limits`. If it comes from memory
  that the function received, as in a list of the target's own whose end is no whole node, nothing shows it. A
  contract that says how many bytes are readable there has to say so for the end too.

### Memory of which only a part may be in use

A buffer of 1,500 bytes may hold a packet of 20, and a vector may have room for more than `size()` elements. A model
reports no error in the rest, because it is allocated. `unchecked_use` is the place in the manifest for a list of
accesses to such memory. The generator doesn't write it yet, which means that nobody looked. So a statement that nothing
undefined happens can't refute a finding about reading or writing behind the part in use.

### Pointers that come from memory

`uses_stored_pointers` says whether the function, or anything it calls, uses memory through a pointer that it reads
from memory, makes from a number, or gets from outside the model. It is `false` only when every access goes through a
parameter, a variable, or memory that the code creates itself. When in doubt it is `true`:

- a pointer that the code kept in memory itself and reads back, unless the compiler's `mem2reg` step removes that
- text of a `std::string`, except when the string is only built, measured or released
- the text of a `std::runtime_error` or `std::out_of_range` that is destroyed, and the end of any `catch` block, because
  the library counts the owners of that text in front of it
- any call out of the model that gets a pointer, and any function that a pointer can lead to
- a function with an entry in `unchecked_limits`

Releasing memory through such a pointer does not count, because it uses no bytes.

## What is kept from an earlier round

`previous_rounds` names the saved round of each contract. `model-round-items.json` then has one row
for each model and assumption:

| Disposition | Meaning |
| --- | --- |
| `reused` | Everything it rests on is unchanged. A function that only moved to other lines is unchanged. |
| `invalidated` | The text is the same, but something it rests on changed, so its earlier check no longer counts. |
| `regenerated` | It is different now. |
| `generated` | The previous round does not have it. |
| `retired` | It is gone. |
| `untraceable` | It cannot be matched to one function of this build. |

Models are always generated again and then compared, so a kept record is never out of date. The same
source, build and tools give a manifest with the same digest. For that reason the time each component
took is in `summary.json` and not in the manifest.

An assumption about the whole program, such as `model:one-thread:<function>`, is invalidated by any code change.
So is one about the callers of a function that can be reached through a function pointer, because any
code could be such a caller.

An assumption about every caller also depends on the code that runs before `main`, such as constructors of global
objects, because this code can set the variables that the callers use. The inventory lists in `before_main` what the
program loader starts. Any change to one of these functions, or to a function that they use or pass on, invalidates the
assumption, even if it sets another variable. An inventory without the list counts as different. The list doesn't show:

- code in assembly outside a function, and code of installed libraries that runs before `main`
- the order between files: the linker decides which of two files with the same priority starts first
- functions that choose another function when the program is loaded (`ifunc`)

A file that does not compile has the same effect on everything that rests on code, because the unread
file could call or replace any of it.

A library function that is not compiled into the program has the digest of its
[library file](#library-files-of-outside-functions), so another version of the library invalidates every
assumption that names it. If a description of a compiled function also names a library function, such as `sendto`
behind `net_udp_send`, the compiled code must really call it. A name without such a call gets no digest, and a
[gap](#gaps) says so.

### What happened to each function

The list `functions` in the same file has one row for each function of the target that the component has
now or had in its previous round. The table above says which records still count. This list says what
changed in the source:

| `change` | Meaning |
| --- | --- |
| `unchanged` | Its code, the types it works on and everything it calls are the same. It may have moved to other lines. |
| `changed` | One of these is different, or it cannot be told. `causes` and `reason` say what. |
| `added` | The previous build does not have it. |
| `removed` | The build does not have it any more. If another function may be its new name, `reason` says so. |
| `newly_refused` | It had a model and has none now. `reason` starts with what the translator cannot model. |
| `newly_modeled` | It is in the previous round without a model and has one now. |

| Cause | What is different |
| --- | --- |
| `representation` | its own compiled code |
| `types` | the layout of a type in its code |
| `interface` | the type of a parameter, its result or a variable it uses, including members and enumeration values |
| `build` | the compiler or its options |
| `callee` | a function it calls, directly or through others. `changed_callees` names up to 10. |
| `pointer_call` | the functions that a call through a pointer can reach |
| `normalization` | how inventories describe code, so nothing can be compared |

- **Calls through a pointer:** the inventory does not say which function such a call reaches, so any other
  function whose address is taken puts the caller in doubt. It is `unchanged` only if it has the same model
  as before, because the model covers the functions that the call can reach. Otherwise it is `changed`.
  `summary.json` counts these functions apart, as `changed:pointer_call`.
- **Copies of library functions:** the inventory can choose another compiled copy of a library function
  when a file is added. If the copy has the same content, its callers are unchanged.
- **Older rounds:** a round saved before inventories had `interface_sha256` does not say which types a
  function used. All its functions count as changed once, with the cause `interface`.
- **New code outside the components:** `new_functions_outside_components` in `summary.json` lists the
  functions of the target that the previous rounds did not have and that no contract names. A gap names
  the first 20.

### Compiled models of an earlier run

Compiling takes Lean about a third of this job's time on Smoke C++: 34 of 113 minutes for 6,184 modules. So the job
lists every module it compiled in `lean_model_generation_tool_io/compiled-models.json`, and a later run can take
over the modules that are still the same. The setting `previous_models` names that folder and the SHA-256 of the list.

- **What counts as the same:** the text, everything it imports, the Lean options and the Lean image. A changed
  function costs its own module and those of the functions that call it, directly or through others.
- **What it saves:** all 831 functions of Smoke C++ at `944563f` need 8,345 modules. These numbers count changed
  modules, not time:

  | Earlier version | To compile again | Share of the text |
  | --- | --- | --- |
  | The same without `src/protocol.cpp` | 25 | 1% |
  | The same without `app/src/economy.cpp` | 516 | 30% |
  | The same without `app/src/api.cpp` | 1,372 | 60% |
  | `60a3030`, which had 404 functions | 3,442 | 70% |

- **What is checked:** the list has the SHA-256 of each compiled file, and a file with another content is not used.
- **The results are the same with and without it.** Models are generated and compared as always. If the earlier
  folder is gone, damaged or from another Lean image, the job compiles everything and reports no gap.
  `compiled_models` in `summary.json` counts the modules that were `compiled` and `reused`, without those that Lean
  rejected. `previous_unusable` has the reason if nothing could be reused.
- **The files are copies.** The earlier run can be deleted afterwards.

The jobs that prove facts and claims take over this job's modules
[in the same way](job_lean_determination.md#compiled-models). They get the SHA-256 of the list from
`compiled_models.index_sha256` in `summary.json`.

## Settings

| Setting | Meaning |
| --- | --- |
| `enabled` | Off by default. |
| `contracts_dir` | Folder of component contracts, inside the repository. |
| `target` | Target name the contracts use, when it differs from the run's own target name. See the example below. |
| `previous_rounds` | One entry for each contract with an earlier round: `contract_id`, `path` and the SHA-256 of its `bundle.json`. `path` is the round's folder or that file. |
| `previous_run` | The record of the run those rounds are from: `path` and the SHA-256 of its `run.json`. `path` is the record's folder or that file. Not set by default. It has the claims that no contract covers. |
| `previous_models` | What an earlier run compiled: `path` and the SHA-256 of its `compiled-models.json`. `path` is the folder or that file. Not set by default. It [only saves time](#compiled-models-of-an-earlier-run). |
| `other_projects_tool_id` | Image for configuring and compiling the [other projects of the target](#other-projects-that-compile-the-same-files). It has to be built on `tool-native-cpp`. Empty by default, which means `tool-native-cpp` itself. |
| `program_seconds`, `program_memory_mb` | Limits for [following the pointers of one program](#which-functions-can-change-what-a-fact-says-about-an-object): processor time, and memory in addition to what the job has already loaded. By default 1800 seconds and 4096 MB. The process may wait three times as long. |
| `boundary_functions` | For experiments: more compiled functions to leave out of the model, without changing the contract. One entry for each contract: `contract_id` and `functions`, a list of linker names. |
| `tool_id`, `memory`, `memory_swap`, `lean_*` | Lean container and its limits, the same as `job_lean_formalization`. |

A run without a repository name calls its target like the folder of the checkout. For DDNet this is for example
`ddnet-20.2.1`, but the contracts say `ddnet`. Such a run needs this setting:

```toml
target = "ddnet"
```

Without it, no contract is used, and the later Lean jobs have nothing to work with. The job never chooses
contracts by a similar name. It reports a gap if the run's name begins with the name in a contract, whatever
the case of the letters. Whenever there are contracts but none is for the target, `no_contract` in `summary.json`
says so in a sentence. `run_target_names` has the names that the job looked for, and `contract_target_names`
those in the contracts.

Set `previous_run` and `previous_rounds` from the same earlier run. A saved run comes with a file `next-run.toml` that has them
ready to copy, together with `previous_models`. The other Lean jobs read them here too, and refuse rounds that leave out some claims of
their run.

```toml
previous_run = { path = "runs/?/out/lean_run_record", sha256 = "?" }
previous_models = { path = "runs/?/out/lean_model_generation_tool_io", sha256 = "?" }
previous_rounds = [
  { contract_id = "smoke-udp", path = "runs/?/out/lean_round_bundle/smoke-udp", sha256 = "?" },
]
```

Leave `boundary_functions` empty in normal runs, because the contract decides. The setting shows what a
model would look like before anyone writes the assumption. A name that the build does not have, or that is
a contract function, fails the component.

```toml
boundary_functions = [
  { contract_id = "smoke-udp", functions = ["_ZNK8nlohmann4json4dumpB5cxx11Ev"] },
]
```

The environment variable `APPSEC_REVIEW_LEAN_CONTAINERS` limits how many Lean containers of these jobs
and of the development sessions on one host run at once on the
[fleet](../../containers/tools/lean/README.md#where-lean-runs). The default is 8, and 1 allows one at a
time. Sixteen proof checks took 64 seconds with 4 at a time, 45 with 8 and 43 with 16 on two servers.
Each running container holds a lock on `/tmp/appsec-lean-fleet.lock`, `/tmp/appsec-lean-fleet-2.lock` and so
on, so a script can take part with `flock`. The Dagster containers have their own `/tmp`, so the stack counts
separately from the host.

## Gaps

Each failure loses only its component or build profile. The gap names it, and `failures/` keeps the
full error.

| Gap code | Cause | What to do |
| --- | --- | --- |
| `input_unavailable` with `no usable contract is for target` | The run's target name begins with the target name of some contracts, but is not the same. No model is published. | Set [`target`](#settings) to the name in the contracts if it is the same target. |
| `producer_reported_gap` | Functions have no model. | Read the reasons in the manifest. If a second gap names functions outside the contract, add those of the target to this contract or to another one. Describe only library code with an assumption. |
| `producer_reported_gap` with `that the previous round did not have` | The target has new functions that no component names. | Read `new_functions_outside_components` in `summary.json`. Add those that matter to a contract. |
| `producer_reported_gap` with `Contradiction:` | The contract relies on a function that never returns, but its compiled code can return. | Read `reasons` in the row of `boundary_functions`. Correct the declaration in the target, or take the assumption out so that the function is modeled. |
| `producer_reported_gap` with `Nothing confirms` | The code of such a function has a loop, an exception, a jump or a call that nothing is known about. | Read `reasons`. Findings in its callers can be confirmed, but not refuted. |
| `producer_reported_gap` with `leaves out exceptions` | The contract says that exceptions of a function end the program, but in one program something may handle them first. | Read the reason. Describe the function with `returns or throws` instead, or list only programs where it is true. |
| `producer_reported_gap` with `no contract answers for` | Several contracts list a function, and not exactly one of them was written for the commit of this run. Claims about the function stay undecided. | See [Functions that several contracts list](#functions-that-several-contracts-list). Write one contract for this commit, or take the function out of the other contracts. |
| `producer_reported_gap` with `are not on the list` | A `caller_obligation` names the functions that a pointer can hold. The program uses the address of other functions of the same type. A function without debug information is not noticed. | Look at the callers. Add the functions that they can pass, or leave the list if they pass only the listed ones. |
| `producer_reported_gap` with `no call by that name` | An assumption describes a compiled function and names library functions behind it, but the compiled code never calls one of them. | Correct the name in `describes`, or take it out. |
| `producer_reported_gap` with `of the target also compiles its code` | Another project compiles the same files, and its code is different or could not be compared. No finding there can be refuted. | Read `other_builds` in the manifest. If a package is missing, set [`other_projects_tool_id`](#other-projects-that-compile-the-same-files) to an image that has it. A real difference stays. |
| `producer_reported_gap` with `through a pointer stay undecided` | The contract names a function that the model cannot run. | Read the reason. Add the function to the contract, or describe it with the `external:` assumption in the gap. |
| `producer_reported_gap` with `have the same ID` | Several files in `contracts` have the same contract ID. | If the gap says that none is used, set the commit of one file to that of this run after checking its text, or give the files different IDs. |
| `producer_reported_gap` with `nothing is known about who changes an object` | The pointers of one program could not be followed. Facts about shared objects and the question about other threads stay undecided there. | Read the reason. If a time or memory limit stopped it, raise [`program_seconds` or `program_memory_mb`](#settings). |
| `producer_reported_gap` with `does not list uses its functions` | Code that is only in programs which the contract does not list calls one of its functions or stores its address. | Read `unlisted_programs` in `summary.json`. If an exclusion of the contract says that these programs don't use its code, correct it. If the contract should speak for such a program, add it to `programs`. |
| `producer_failed` with `files did not compile` | A file did not compile, or its command has an option that can change the program. For a file that the build compiles several times, one failed command is enough. There is one gap for each build profile, with the number of files and the first reason. `incomplete_units` in `snapshot-inventory.json` has all of them. | Fix the build, or build that file without the option. Until then nothing that rests on code can be kept. If most files are missing, look for one cause first, such as a header that only the build container has. |
| `input_unavailable` with `no accepted C++ project` | No C++ project that was built contains the contract's files. | Look for a gap about a project that was not built, and fix that build. |
| `input_unavailable` with `fits several C++ projects` | Several projects have the same number of the contract's files, and none contains the others. | Give each project its own contract. |
| `input_unavailable` | A contract file, the C++ build output or the previous round cannot be used. Without the previous round the models are still published, but no round items. | Fix the named file or setting. |
| `output_missing` | A component has no model, for example because Lean rejected the support library or two components of one build profile are in different C++ projects. | Read `failures/`. |

## Acceptance

Apply the [four walk checks](../processes/walk-charter.md#5-accepting-a-job-the-four-checks):

- **A. Inputs:** the published contract and inventory name the source of this run. `summary.json` has a row for every
  contract about the target in `components` or `not_applicable`, and `capture/` has the command of every file of the build.
- **B. Independent comparison:** take a few functions of the inventory, look them up in the source, and compare lines and
  callees. Read one short model next to its source. `job_lean_correspondence` later compares models with the
  compiled code by running both.
- **C. Gaps:** each function under `not_modeled` has to have a reason that fits its source. No gap that starts with
  `Contradiction:` may stay open.
- **D. Baseline:** with an earlier round, compare the round items with the code change. A change to one function must not
  leave a model that calls it `reused`. Without a code change and with the same tools, the manifest has the
  same digest as before.

## Resume and invalidation

Because of a gap, a resumed run repeats this job only if no component has a model and a tool or the host is the
cause, for example a missing image. One extra gap with `retryable: true` says so. All other gaps are final for the run,
because a repeat would make all models again and every later Lean job would run again too. To try again
after a fix, start a new run or use a [targeted restart](recovery-repair.md#targeted-parent-re-execution)
from this job.

When a contract file, a shared library description or the
[code](recovery-repair.md#lean-jobs-repeat-when-their-code-changes) of the job changes, a resumed run makes the
models again. Only models that the change affects are then `regenerated`. The code includes the rules in
`lean/determination/` that decide which models of an earlier round still hold.

The job also runs again when its settings or the C++ build have changed. An interrupted job starts over.

## Published files

A build profile or component gets its own folder. Read the `id` inside a document, not the
folder name.

| Artifact | Files |
| --- | --- |
| `lean_component_contract` | `<component>/component-contract.json`: the contract with this run's snapshot, line numbers and dependency digests |
| `lean_contract_choice` | `contract-choice.json`: the original commit of every contract, and which one answers for a function that several list |
| `lean_snapshot_inventory` | `<build profile>/snapshot-inventory.json`: every function of the build and what it calls |
| `lean_generated_sources` | `<build profile>/<path>`: the text of [files that the build generated](#files-that-the-build-generated) |
| `lean_object_access` | `<build profile>/object-access.json`: [which functions can change what a fact says about an object](#which-functions-can-change-what-a-fact-says-about-an-object). Missing if no contract has such a fact |
| `lean_thread_access` | `<build profile>/thread-access.json`: [what other threads and signal handlers can write](#what-other-threads-can-write) of the memory a contract's functions use. Missing if no contract names a program |
| `lean_source_regions` | `<build profile>/source-regions.json`: lines that `#if` and `#ifdef` removed from the build |
| `lean_model_manifest` | `<component>/model-manifest.json`: every function, its model or the reason there is none, and the generated assumptions |
| `lean_model_package` | `<component>/**/*.lean`: the models, the `CxxModel` library they import, and what variables hold at the start (`ModelStart/`) |
| `lean_model_source_map` | `<component>/model-source-map.json`: the source line of each check in a model |
| `lean_model_round_items` | `<component>/model-round-items.json`: [what is kept from the previous round](#what-is-kept-from-an-earlier-round), and what happened to each function |
| `lean_model_generation_tool_io` | `summary.json`, `compiled-models.json`, `<build profile>/capture/`, `<build profile>/libraries.json`, `<component>/lean/`, `failures/` and receipts |

`capture/` has the IR and the exact command of every file. `lean/` has the compiled modules. It is complete for
its component, but components can share files as hard links, so never change a file in place. The output of Lean is
in the folder of the first component that used the module.
`job_lean_correspondence` uses both, so that it tests the published model and not a new one.
`summary.json` has one row for each component whose files the source has. Its `lines_not_updated` names contract functions that
are gone, or that have no lines in the target any more. Its `several_versions` names those that the
build contains more than once. The contract then has to say which `unit` it means. Its `not_modeled`
lists the contract functions without a model, with the reason and `blocked_by`. Its `since_previous_round`
counts the functions by what happened to them, and is null without a previous round. `other_projects` says for each
build profile what happened with the [other projects of the target](#other-projects-that-compile-the-same-files).
`left_out_sources` names the [generated files without code](#files-that-the-build-generated).
`unlisted_programs` of a component has the `programs` of the build that its contract does not list, and under `uses` what in them
uses its functions. `units_without_program` counts the compiled files for which the build doesn't show which program they
are in. These are not searched. It is null if the contract lists no programs.

<!-- generated:begin job=job_lean_model_generation -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

Generate Lean models from compiled C and C++ for contracted components and keep what did not change.

Job: `job_lean_model_generation`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `generate` | `generate.component_models` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/lean/fault_barrier.py#L761) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | current_out | required | reject |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | current_out | required | reject |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `lean_component_contract` | `publish` | `appsec-review/lean-component-contract/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_contract_choice` | `publish` | `appsec-review/lean-contract-choice/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_generated_sources` | `publish` | `appsec-review/lean-generated-source/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_model_generation_tool_io` | `state` | `appsec-review/container-execution/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_model_manifest` | `publish` | `appsec-review/lean-model-manifest/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_model_package` | `publish` | `appsec-review/lean-source/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_model_round_items` | `publish` | `appsec-review/lean-model-round-items/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_model_source_map` | `publish` | `appsec-review/lean-model-source-map/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_object_access` | `publish` | `appsec-review/lean-object-access/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_snapshot_inventory` | `publish` | `appsec-review/lean-snapshot-inventory/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_source_regions` | `publish` | `appsec-review/lean-source-regions/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_thread_access` | `publish` | `appsec-review/lean-thread-access/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_lean_model_generation/test_boundary.py`<br>`tests/unit/job_lean_model_generation/test_contract.py`<br>`tests/unit/job_lean_model_generation/test_job.py`<br>`tests/unit/job_lean_model_generation/test_other_projects.py`<br>`tests/unit/job_lean_model_generation/test_project.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_cpp_compiled_analysis`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_lean_model_generation"]
  producer0["job_review_intake"]
  input0["review_intake"]
  input_schema0["appsec-review/review-intake/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_source_history_analysis"]
  input1["history_documents"]
  input_schema1["appsec-review/source-history-analysis/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_target_analysis_plan"]
  input2["analysis_plan_documents"]
  input_schema2["appsec-review/target-analysis-plan/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_cpp_compiled_analysis"]
  input3["cpp_plan_and_summary"]
  input_schema3["appsec-review/cpp-compiled-analysis/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_cpp_compiled_analysis"]
  input4["cpp_case_material"]
  input_schema4["application/octet-stream"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  output0["lean_component_contract"]
  output_schema0["appsec-review/lean-component-contract/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["lean_contract_choice"]
  output_schema1["appsec-review/lean-contract-choice/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["lean_generated_sources"]
  output_schema2["appsec-review/lean-generated-source/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["lean_model_generation_tool_io"]
  output_schema3["appsec-review/container-execution/1"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["lean_model_manifest"]
  output_schema4["appsec-review/lean-model-manifest/1"]
  job --> output4
  output4 -. schema .-> output_schema4
  output5["lean_model_package"]
  output_schema5["appsec-review/lean-source/1"]
  job --> output5
  output5 -. schema .-> output_schema5
  output6["lean_model_round_items"]
  output_schema6["appsec-review/lean-model-round-items/1"]
  job --> output6
  output6 -. schema .-> output_schema6
  output7["lean_model_source_map"]
  output_schema7["appsec-review/lean-model-source-map/1"]
  job --> output7
  output7 -. schema .-> output_schema7
  output8["lean_object_access"]
  output_schema8["appsec-review/lean-object-access/1"]
  job --> output8
  output8 -. schema .-> output_schema8
  output9["lean_snapshot_inventory"]
  output_schema9["appsec-review/lean-snapshot-inventory/1"]
  job --> output9
  output9 -. schema .-> output_schema9
  output10["lean_source_regions"]
  output_schema10["appsec-review/lean-source-regions/1"]
  job --> output10
  output10 -. schema .-> output_schema10
  output11["lean_thread_access"]
  output_schema11["appsec-review/lean-thread-access/1"]
  job --> output11
  output11 -. schema .-> output_schema11
```

<!-- generated:end -->
