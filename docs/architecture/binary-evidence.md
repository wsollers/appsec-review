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
3. A function that fits several store functions, or two functions of the binary that fit one, get no row. They are counted.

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
| import, call without line, caller without a match | no row, only counted |

Calls in inlined code belong to the inlined function, not to the one around it. Lists that several calls share are written once
as a `target_set`.

A pointer call is `complete` only if its targets are proven, the index says that they are all, every target has a key, and
nothing else on that line could be meant. Candidates are never complete.

## Several binaries

The loader closes a call or lifts a gap only if every binary of the build has its own complete row. A binary that doesn't contain
the function needs a row with an empty list. The converter writes one only if the index *proves* the absence, for example with a
linker map:

- `no_other_callers` with empty `references`, and `not_in_binary`
- an empty, complete `call_targets` for each open call in the function, if there is no inlined copy of it either

"No body was found" is no proof: names may differ, or symbols may be missing. Those functions are only counted, as
`functions_without_a_body_here`.

## What the index can fill today

The reader supports schema 2 of the tool and refuses any other. That schema doesn't say whether a list of targets is complete,
whether all callers of a function are known, or whether a function is provably absent. So today:

- direct calls are proven, and pointer and virtual calls get candidates only
- there are no `no_other_callers`, `not_in_binary` or empty rows
- **no open call closes and no `callers_not_recorded` gap lifts.** The evidence only adds possible calls (`binary_call`).
- a call whose caller has no match gets no row, so the loader can't give its target the gap `caller_not_named_in_binary`
  ([Callers without a name](reachability-core.md#callers-without-a-name)). Such calls are only counted, in `calls`.

The converter can write the other rows already; a later schema only needs a change in `peelf_index.py`. A function without a
caller in the index is no proof that nothing calls it.

## The summary

The command prints counts as JSON:

| Field | Content |
|---|---|
| `functions_of_binary` | matched, matched by a part of the name, in a lambda group, ambiguous, and unmatched by reason |
| `lambda_groups` | lines with several lambdas, and how many couldn't be settled |
| `calls` | calls by kind, those left out by reason, and rows by certainty |
| `open_calls` | places where the store has an open call; those with a row, and with at least one target |
| `rows` | rows by kind |
| `functions_without_a_body_here` | store functions that only have inlined copies, or no match at all |
| `missing_in_export` | store functions with a body for which `--export` gave no `linkage_name`, `column` or `full_name`; all of them without `--export` |

Unmatched functions are normal: most belong to libraries that the store doesn't have.
