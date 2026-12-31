---
title: "Binary evidence"
kind: "architecture"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_linked_binary_index", "job_program_reachability"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Binary evidence

The source analysis leaves some calls open: it can't tell where a function pointer or a virtual call goes. The linked binary
sometimes can. `binary-evidence` turns an index of one binary into the
[evidence that the reachability store loads](reachability-core.md#evidence-from-binaries).

In a review of a Windows build, [`job_linked_binary_index`](../operations/job_linked_binary_index.md) runs the tool and
[`job_program_reachability`](../operations/job_program_reachability.md#binary-evidence) converts and loads the result. By hand:

```text
peelf-index export --image server.dll --debug server.pdb --output INDEX
python -m appsec_review.reachability binary-evidence --index INDEX --store STORE --windows-paths --output server.jsonl
python -m appsec_review.reachability load --export EXPORT --build server --output NEW_STORE \
    --evidence server.jsonl --binary-of-build SHA256_OF_SERVER
```

The index is made by `peelf-index`, a separate tool, in `audit` mode and with schema 3. Index each binary of the build alone, and
write one evidence file for each. If the tool ends with exit code 3, the index is finished but has gaps. It can be used, see
[An index with gaps](#an-index-with-gaps). `--windows-paths` treats upper and lower case as the same.
`--export` names the export that the store was made from. The converter takes `full_name`, `column` and `linkage_name` from its
`functions` file, if that has them. The current export writes the first two. The summary counts the functions without them, because
fewer functions can then be matched.

| Module | What it knows |
|---|---|
| `reachability/peelf_index.py` | the tool's schema, and nothing about the store |
| `reachability/recorded_index.py` | the small file that a review keeps of an index |
| `reachability/binary_index.py` | how functions are matched and which rows may be written |

**The recording.** An index of a large program has more than 10 GB. A review reads it once, in the container of the tool, and writes
everything that the converter asks for into one packed file of less than a hundredth of that size. The converter gives the same rows
from the recording as from the index. What the index can't be used for (see [below](#which-index-is-refused)) is refused there already.

Converting the recording of a DLL of 212 MB took two and a half minutes and 2.1 GB of memory. The DLL has 2 million calls, and the
store 1.2 million functions. Loading that store again with the evidence took half an hour and 2.3 GB on a
busy host. The new store is 6% larger, and a query of 1,000 places took 11% longer (225 instead of 203 seconds).

## Matching functions

Function keys are read from the store and never built from the binary's names. For each function of the binary:

1. A linkage name that exactly one store function has decides. If name or place then disagree, there is no match.
2. Otherwise the file, the line and the qualified name must fit exactly one store function. The instances of a template have
   the same three, and `full_name`, which has the template arguments, tells them apart. If the binary's name lacks outer
   scopes, or the other way round, the match counts as weak, and all rows from it are candidates.
3. A function that fits several store functions, or two functions of the binary that fit one, have no match. They are counted.

A plain name alone is never a match, even if the store has only one function of that name: a library can have its own `init`,
and a call from there would then count as a call from the wrong function.

**Joined functions.** A linker can give several equal functions one address. A call to it is a candidate for all of them, never
proven. In optimised builds the debug data may give such functions no file and line. They can then only be found by linkage name.

**Lambdas** have no name in the source, and PDB files don't hold their column. If both sides know the column and it gives every
lambda of the binary on that line a function of its own, it decides. Otherwise the lambdas of one line in one function are a group
and are never paired by order. A fact counts for all of them if both sides have equally many lambdas there *and* it holds for each
one. If not, it's an incomplete candidate, and nothing is said about callers or absence. The summary counts such groups as
`not_settled`.

## What the rows say

| Fact in the index | Row |
|---|---|
| direct call or jump, also through a linker stub | `call_targets`, proven. Complete if every target has a key and no open call is on the same line |
| value that the pointer's memory has in the file | candidate, not complete |
| address that the code itself loads for a call through a pointer | proven if the index has no doubt about it, else a candidate. Never complete |
| value that reaches the call on a path that the index followed: a selection, a table, a parameter, a return value, a field, a variable | candidate, not complete |
| value that some code stores in the same field of the class, maybe of another object | candidate, not complete, with a basis of its own |
| virtual call | candidates: the index's own set for the object's class, its place in that class and the slot. A set whose place isn't known isn't used, those of the call's other types are |
| other call through a pointer | candidates: functions with the signature of the call whose address is used, not complete |
| direct call whose caller has a match, but whose line is unknown, not the caller's, or one of several | `call_targets` without path and line, not complete |
| direct call whose caller has no certain match | `call_targets` with a made-up caller, see below, not complete |
| direct call whose target has no certain match, but may be functions of the store | a candidate for each of them, not complete, see below |
| direct call without an address, or to an address that nothing names | `open_call` for its caller |
| direct call to a function that starts in the code of others | proven for the function that starts there, and a candidate for each of the others. If that code also belongs to a function that nothing names, an `open_call` too |
| any call that would be an `open_call`, but whose caller may be no function of the store | counted in one `open_calls_without_caller` row, also beside `open_call` rows |
| call through a pointer that the export doesn't have as an open call at its place, with or without known targets | `open_call`, one row per caller with the number of calls, beside the row with the targets |
| jump into another function, at its start or in the middle, also a conditional one | candidate for the function that has the address, not complete. For joined code each of its functions |
| jump whose target nobody knows, or is no code of a known function | `open_call` with a basis of its own, see [Jumps out of a function](#jumps-out-of-a-function) |
| import | as a direct call to a function with that linkage name. By number only: `open_call`, because nothing names the function |
| call to a function that can't be any of the store | no row, only counted |

Calls in inlined code belong to the inlined function and to the function around it: this copy runs only as a part of that one, and the
store may not have the call from one to the other. The row of the function around it has no line. Unproven targets of a pointer call have
rows only for the inlined function, or for the one around it if the inlined one has no certain match. The open call counts for both.
Lists that several calls share are written once as a `target_set`.

A pointer call is `complete` only if its targets are proven, the index says that they are all, every target has a key, and
nothing else on that line could be meant. Candidates are never complete.

## Calls that only the binary shows

The source analysis can miss a call through a pointer. Its caller then looks like a function whose calls are all known, and a
[pair](reachability-core.md#pairs) with it could be `not_reachable` although the call may lead there. So every such call that the
store doesn't have as an open call leaves an `open_call` row for its caller:

- also if its line is unknown or isn't in the caller, and if the store has a call at that place that it did resolve
- if the caller has no certain match, for each function that it [may be](#functions-that-it-may-be)
- for a call in inlined code, for the inlined function and for the function around it

The row has no place, so nothing closes it. A direct call without a known target is treated the same way, and so is a call to a function
that only checks a pointer and then calls it.

**Code that the store doesn't have can make such a call too**, such as a library that is linked into the binary. The program may run that
code, and the call can be to any function. So the file gets one `open_calls_without_caller` row with the number of these calls, and
the store a [gap of the same name](reachability-core.md#gaps): what nothing leads to is `unknown`, for the program and for every pair. The
same goes if the caller only may be a function of the store. Nobody works out whether the program really runs the library function. A
runtime library nearly always has such calls, so with a binary that contains one, expect no `not_reachable`.

## Jumps out of a function

The index lists a jump as a call only if it looks like a call at the end of a function. Every other jump that can leave its function also
runs other code, so the reader goes through all of them:

| Jump | Row | Count in `index.jumps` |
|---|---|---|
| to the start of another function | candidate | `to_function_start` |
| into the middle of another function | candidate for the function that has the address | `into_function` |
| to a stub that leads to an imported function | candidate | `to_imported_function` |
| to such a stub, but the import has no name | `open_call` | `to_import_without_a_name` |
| to another place in the same function, also to a part of it that the compiler put elsewhere | none for that function. If the place belongs to other functions too, a candidate for each of them | as for another function |
| to code whose function the index doesn't name | `open_call` | `to_code_without_a_function` |
| to an address outside all code that the index knows | `open_call` | `outside_known_code` |
| to a target that the index doesn't have | `open_call` | `without_target` |
| through a register or a table (`dispatch`), and any jump to a function that only checks a pointer | `open_call` | `through_register_or_table` |
| instruction that the index couldn't read | `open_call` | `not_read` |

- The code of functions can overlap. A jump out of code that several share is one of each, and stays inside only for those that have both ends.
  If it leads to other code and one of them starts there, it can still be a call of that one by the others, so they get a candidate.
  The index calls some of these jumps `intra_body_jump`; the reader compares the owners of both ends all the same.
- A known target needs no open call. The index has no line for a jump, so its rows have none, and they are never proven.
- A part of a function that was put elsewhere has its owner in `instance.parent_id` (kind `fragment`). A jump to such a part of another
  function is a call of its owner. If the owner is null, the jump is an open call. Code can belong to a known function and to an unknown one: a
  jump there gives both rows, and an open call in that code counts for the known function and as one without a caller. The index doesn't have the owner of code that only the
  unwind data shows, not even if that data names one.
- **Every `dispatch` is an open call, a `switch` too.** The index has no field that says which targets a jump table has and that these are
  all. It has a gap for some tables that it couldn't resolve. The others have none, but that doesn't prove anything.
- The code of a caller that only has a public name counts as the function with that linkage name.
- A jump in inlined code belongs to every function whose inlined copy has the address, since the index names the innermost one only for calls.
  From there, a jump to the start of the function around it counts as a possible call of that function by the inlined ones: it's a loop or a
  call that became a jump, and the index doesn't say which. A jump to another place of the function around it is no call.
- `without_caller` counts the jumps of code without a known function. If the target is known, it gets the row of a
  [caller without a match](#callers-without-a-match), else it is one of the `open_calls_without_caller`.
- `call_into_function` and `call_to_code_without_a_function` count direct calls, not jumps: those to a function that starts in the code of
  others, and those to code that also belongs to a function that nothing names. Their extra rows are the same as for a jump.
- Jumps of a linker stub aren't counted: the calls that go through it have rows of their own.

`open_calls_added_by_basis` in the summary of the store counts these open calls by reason, and `by_source` the added possible calls.

## Functions that it may be

A function of the binary without a certain match can still be in the store: two store functions fit it, its line is missing or wrong, its
file has another path, or a macro made its name. Leaving out a call to it, or a call that it makes, could rule out a path that exists. So these
functions of the store count as possible:

1. all with its linkage name
2. those with its name at its place. If there are some, only they count
3. otherwise all that contain its line, whatever their name, and all with the same last name, wherever they are. If the binary has only a
   linkage name, every name that is spelled out in it counts. In an Itanium name such as `_ZN2v14stepEv` a name can end with a
   digit and the length of the next one follows, so every digit counts as the possible start of a length

A direct call gets a candidate for each function that its target may be, with a basis that ends in `the called function may be any of
these, or none`. Functions that only have the name in common are one list for all calls with that name. The list can hold functions of
the same name that have nothing to do with the call. That only makes an answer less certain.
A call to what can't be any function of the store is only counted, and doesn't make other answers `unknown`: nearly all of those are
libraries. What such a function calls itself has rows of its own.

## Callers without a match

A direct call always has a caller, so leaving it out would make its target look like a function that nothing calls. The row
names the place in the binary instead of a caller:

```text
binary|bin/server.dll 3f2a9c0d1e4b|0x18004c2f0|lib::Pool::run
```

That is the binary with the start of its SHA-256, the address of the call, and the function that calls, if the binary names it.
Keys of store functions start with their version (`k2|`), so none can be the same. The loader finds no such function and gives
the target the gap `caller_not_named_in_binary` ([Callers without a name](reachability-core.md#callers-without-a-name)), so the
target can't be `not_reachable`. The text of the gap has the binary and the number of calls. To find the calls themselves, search
the evidence file for the target's key.

- `basis` says why there is no match. The summary counts the calls by the same reasons, as `unnamed_caller_*`.
- A caller that the store may or may not have gets this row too: joined code, and as a candidate a template instance or lambda.
- There is one row for each call. The format has no field for a count, and the loader counts the rows. If the target isn't certain
  either, there is one row for each list of possible targets and each reason.
- The rows are written while the calls are read, so they aren't kept in memory.
- A linker stub is no caller. The calls that go through it have rows of their own.

## Several binaries

The loader closes a call or lifts a gap only if every binary of the build has its own complete row. A binary that doesn't contain
the function needs a row with an empty list. The converter writes one only if the index *proves* the absence, for example with a
linker map:

- `no_other_callers` with empty `references`, and `not_in_binary`
- an empty, complete `call_targets` for each open call in the function, if there is no inlined copy of it either

A shared library that the build only links has its own copies of the inline functions in its headers, and its own calls of them.
So the gap of such a function lifts only if each header lists all `shared_libraries` that its binary loads, and each of them
is a binary with evidence of its own. Only the file names are compared. A library that the program loads by itself, for
example with `dlopen`, has to be in the list too. System libraries are normally not binaries of the build, so this rarely
lifts such a gap. The converter doesn't write the field yet.

"No body was found" is no proof: names may differ, or symbols may be missing. Those functions are only counted, as
`functions_without_a_body_here`.

## What the index can fill today

The reader supports schema 3 of the tool and refuses any other. For some pointer calls the index says that it knows all targets,
but only under assumptions, for example that no other binary changes the memory. So it isn't taken over. Today:

- direct calls are proven. A pointer call is proven to reach an address that its own code loads, and otherwise gets candidates only
- there are no `no_other_callers`, `not_in_binary` or empty rows
- **no open call closes and no `callers_not_recorded` gap lifts.** The evidence only adds calls: certain
  ones (`binary_direct_call`) for direct calls, possible ones (`binary_call`) for the rest.
- one target of a pointer call never means that it's the only one, and a missing target proves nothing
- a function with a pointer call of which the export knows nothing gets an open call, so no pair is ruled out through it
- a target whose direct caller has no match gets the gap `caller_not_named_in_binary`
- an open call in code that may be no function of the store makes everything `unknown` that nothing leads to (`open_calls_without_caller`)
- **some calls stay hidden.** A function whose name and place both differ from those in the export can't be found there, so a call to it
  is only counted. The same is true for an import with a name that the store lacks: another binary can call back into this one, and the
  index has no place in the source for an import. A function that runs into the next one without a jump has no row. Nor has a jump within
  code that functions with different starts share, not even one to the start of one of them. A call or jump through a linker stub has
  a row only for the function behind the stub, even if the code there belongs to others too. A function that only runs as an inlined copy
  gets no call from the code around it. If a copy is in another copy, a call in the inner one has rows for the innermost function and the
  outermost one, but none for those between.

The converter can write the other rows already; an index that proves more only needs a change in `peelf_index.py`. A function without a
caller in the index is no proof that nothing calls it.

### The virtual sets of the index

The reader takes the targets of a virtual call from the index. It no longer works them out from the vtables:

| Earlier check of the reader | What the index does now |
|---|---|
| the table's class is the object's class or derived from it, compared by names | the same with the unique names, so it also works for templates and local classes |
| the table is for the right part of the derived class | the place of the object in its class (`adjustment`) is a part of the set. Virtual bases count too |
| the table address wasn't read from the stack (`rsp`, `rbp`) | a call gets a slot offset only if its code really read the slot from a table. An object pointer that was kept on the stack for a while now counts too |

The place of the object can be null, which means unknown and not zero. A set then counts only if the type can't have such a field
(DWARF, or a pointer that is no member function's object) and the set itself is for place 0.

A call can have several types of object, each with its set. What is known about one of them stays a possible target, whatever the
index lacks for another:

| The index lacks | Targets of the call | Count |
|---|---|---|
| the place of the object for one of its sets | those of its other sets. The slots that the index lists for all sets together aren't used, because they don't say which set they are from | `calls_with_unplaced_object` |
| a set for one of its types | those of its sets | `calls_with_a_type_without_a_set` |
| a table, a slot or a target of a set. This includes `subobject_not_identified`: a class for which no table was identified | those that the set has | `virtual_targets_missing` |

In each case the basis says that some may be missing, and the call stays open.

### An index with gaps

Nearly every index has gaps, and the tool then ends with exit code 3. Such an index is used. Its gaps, and the reasons why its calls
are open, are in the field `index` of the summary. A gap can't make a result safer, because no pointer call is complete anyway. A
reason or a kind of candidate that this version doesn't know counts as `unknown`, and such a candidate is kept as an additional
target with a basis of its own.

### Which index is refused

- another schema, a mode other than `audit`, an export that didn't finish, or one without the needed families or tables
- **an early build of schema 3**, without `debug_signature.receiver_adjustment` or `virtual_set.adjustment`. It can give a call one wrong
  target and not say so. The schema number is the same, so the reader looks for the columns
- several binaries in one index, or an index about another binary than its manifest
- unmerged parts (`shard-*.sqlite` without `index.sqlite`)
- fewer or more gaps than the manifest says
- two rows for one call or one stub, or for one virtual set. Sets that differ only in `adjustment` are two sets
- a call that uses a set that isn't there, or a call or jump of an unknown kind. Leaving such a call out would hide a caller.
  A jump of a known kind in the list of calls is no reason: it counts as a jump

Stores and evidence files that were made from an older index can still be read. That doesn't make their answers safe:

- an **evidence file** without `open_calls_listed` in its header may leave out calls that only the binary has. A store that is loaded with it
  gets the gap `open_calls_not_listed` and rules nothing out ([Format](reachability-core.md#format)). Convert the index again.
- a **store** that was built from such a file before has no such gap, so a pair can still be `not_reachable` there although the binary has a call.
  Load the export again. `job_program_reachability` does it by itself: the stores depend on this code, so after an update it builds
  each of them once more. The CodeQL results stay valid and aren't made again.

## The summary

The command prints counts as JSON:

| Field | Content |
|---|---|
| `index` | what the index says that it doesn't know, see below |
| `functions_of_binary` | matched, matched by a part of the name, in a lambda group, ambiguous, and unmatched by reason |
| `lambda_groups` | lines with several lambdas, and how many couldn't be settled |
| `calls` | see below |
| `unnamed_callers` | see below |
| `open_calls` | places where the store has an open call; those with a row, and with at least one target |
| `rows` | rows by kind |
| `functions_without_a_body_here` | store functions that only have inlined copies, or no match at all |
| `missing_in_export` | store functions with a body for which `--export` gave no `linkage_name`, `column` or `full_name`; all of them without `--export` |

Unmatched functions are normal: most belong to libraries that the store doesn't have.

| Field in `index` | Content |
|---|---|
| `schema`, `complete` | the schema, and whether the tool says that the index has no gaps |
| `gaps` | the tool's gaps by family and code |
| `open_calls` | pointer calls for which the index doesn't claim to know all targets, by its reason |
| `settled_calls_kept_open` | pointer calls for which it does. They stay open here |
| `jumps` | jumps that can leave their function and aren't in the list of calls, [by kind](#jumps-out-of-a-function) |
| `virtual_targets_missing` | tables, slots and targets that the virtual sets lack, by reason. `in_another_binary`: the target is an import |
| `calls_with_unplaced_object` | calls for which at least one set wasn't used, because the place of the object in its class isn't known |
| `calls_with_a_type_without_a_set` | calls that have a set, but not for each type of object |
| `candidates_without_code`, `candidates_of_unknown_kind` | candidates without an address or with a place on the stack, which aren't used, and candidates of a new kind, which are |
| `pointer_targets_in_other_binaries` | candidates that are imports |

| Counter in `calls` | Calls |
|---|---|
| `direct`, `indirect`, `import`, `jump` | all calls of that kind. A jump counts once for its targets and once if it is an open call too. `jump` also has what a direct call adds for others that share the code of its target |
| `direct_without_place`, `jump_rows` | rows with a matched caller and no line, for calls and for jumps. A caller can have a certain and a possible one for the same target. The store then keeps the certain one only |
| `unnamed_caller_*` | direct calls whose caller has no certain match, by reason |
| `target_*` | direct calls and imports to code that has no certain match, by reason. `target_partly_in_store`: joined code, of which some functions have one. They have a row if the target may be in the store |
| `direct_without_target` | direct calls for which the index has no address. Each is an open call of its caller |
| `left_out_*` | pointer calls whose targets got no row, by reason. The call itself may still be in an `open_call` row |
| `import_without_name` | imports by number. Each is an open call of its caller |
| `open_calls_without_caller` | pointer calls, and direct calls, imports and jumps without a target, whose caller may be no function of the store. They have one row together. Only there if there are some |
| `rows_*` | rows by certainty and completeness |

`unnamed_callers` helps to judge how many functions are open only because of such calls:

| Field | Content |
|---|---|
| `functions` | functions of the binary without a certain match that call a store function directly |
| `name_once_in_export` | how many different names of these exactly one store function has |
| `targets` | store functions with such callers, by kind of caller. `library`: only callers whose source file isn't in the export or that have no source. `compiler_generated`: only code that the compiler made, such as initialisers of globals. `without_owner`: only code without a function. `other`: only callers with a place in the export's files. `several`: more than one kind |
