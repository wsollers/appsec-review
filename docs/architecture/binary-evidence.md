---
title: "Binary evidence"
kind: "architecture"
subsystem: "scanners and evidence collection"
status: "current"
jobs: []
last reconciled: "f12350cc378f3d2fae4c6aec9b1de5fa48d9febb"
---
# Binary evidence

The source analysis leaves some calls open: it can't tell where a function pointer or a virtual call goes. The linked binary
sometimes can. `binary-evidence` turns an index of one binary into the
[evidence that the reachability store loads](reachability-core.md#evidence-from-binaries). No job runs it yet.

```text
peelf-index export --image server.dll --debug server.pdb --output INDEX
python -m appsec_review.reachability binary-evidence --index INDEX --store STORE --windows-paths --output server.jsonl
python -m appsec_review.reachability load --export EXPORT --build server --output NEW_STORE \
    --evidence server.jsonl --binary-of-build SHA256_OF_SERVER
```

The index is made by `peelf-index`, a separate tool, in `audit` mode. Index each binary of the build alone, and
write one evidence file for each. `--windows-paths` treats upper and lower case as the same.
`--export` names the export that the store was made from. The converter takes `full_name`, `column` and `linkage_name` from its
`functions` file, if that has them. The current export writes the first two. The summary counts the functions without them, because
fewer functions can then be matched.

| Module | What it knows |
|---|---|
| `reachability/peelf_index.py` | the tool's schema, and nothing about the store |
| `reachability/binary_index.py` | how functions are matched and which rows may be written |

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
| virtual call | candidates: the slot at this offset in the tables of the object's class and of classes derived from it. Not used if the table address was read from the stack (`rsp`, `rbp`), because the offset is then that of a stack variable |
| other call through a pointer | candidates: functions with the signature of the call whose address is used, not complete |
| direct call whose caller has a match, but whose line is unknown, not the caller's, or one of several | `call_targets` without path and line, not complete |
| direct call whose caller has no certain match | `call_targets` with a made-up caller, see below, not complete |
| import, pointer call without a line or a caller, call to a function without a match | no row, only counted |

Calls in inlined code belong to the inlined function, not to the one around it. If the inlined function has no certain match, they
belong to the function around it, because this copy runs only as a part of that one. Lists that several calls share are written
once as a `target_set`.

A pointer call is `complete` only if its targets are proven, the index says that they are all, every target has a key, and
nothing else on that line could be meant. Candidates are never complete.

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
- There is one row for each call. The format has no field for a count, and the loader counts the rows.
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

The reader supports schema 2 of the tool and refuses any other. That schema doesn't say whether a list of targets is complete,
whether all callers of a function are known, or whether a function is provably absent. So today:

- direct calls are proven, and pointer and virtual calls get candidates only
- there are no `no_other_callers`, `not_in_binary` or empty rows
- **no open call closes and no `callers_not_recorded` gap lifts.** The evidence only adds calls: certain
  ones (`binary_direct_call`) for direct calls, possible ones (`binary_call`) for the rest.
- a target whose direct caller has no match gets the gap `caller_not_named_in_binary`
- **some callers stay hidden.** A direct call to a function that has no match itself is only counted (`target_*`). If that
  function is in the export after all, for example because two store functions fit it, nothing marks it. The same is true for
  imports, which can lead to another binary of the build, and for a function that only runs as an inlined copy in code that the
  export doesn't have.

The converter can write the other rows already; a later schema only needs a change in `peelf_index.py`. A function without a
caller in the index is no proof that nothing calls it.

## The summary

The command prints counts as JSON:

| Field | Content |
|---|---|
| `functions_of_binary` | matched, matched by a part of the name, in a lambda group, ambiguous, and unmatched by reason |
| `lambda_groups` | lines with several lambdas, and how many couldn't be settled |
| `calls` | see below |
| `unnamed_callers` | see below |
| `open_calls` | places where the store has an open call; those with a row, and with at least one target |
| `rows` | rows by kind |
| `functions_without_a_body_here` | store functions that only have inlined copies, or no match at all |
| `missing_in_export` | store functions with a body for which `--export` gave no `linkage_name`, `column` or `full_name`; all of them without `--export` |

Unmatched functions are normal: most belong to libraries that the store doesn't have.

| Counter in `calls` | Calls |
|---|---|
| `direct`, `indirect`, `import` | all calls of that kind |
| `direct_without_place` | rows with a matched caller and no line |
| `unnamed_caller_*` | direct calls whose caller has no certain match, by reason |
| `target_*` | direct calls to code that has no match, by reason. `target_partly_in_store`: joined code, of which some functions have one |
| `direct_without_target` | direct calls for which the index has no address |
| `left_out_*` | pointer calls without a row, by reason |
| `rows_*` | rows by certainty and completeness |

`unnamed_callers` helps to judge how many functions are open only because of such calls:

| Field | Content |
|---|---|
| `functions` | functions of the binary without a certain match that call a store function directly |
| `name_once_in_export` | how many different names of these exactly one store function has |
| `targets` | store functions with such callers, by kind of caller. `library`: only callers whose source file isn't in the export or that have no source. `compiler_generated`: only code that the compiler made, such as initialisers of globals. `without_owner`: only code without a function. `other`: only callers with a place in the export's files. `several`: more than one kind |
