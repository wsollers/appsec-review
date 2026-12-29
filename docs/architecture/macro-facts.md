---
title: "Macro expansion facts"
kind: "architecture"
subsystem: "code intelligence"
status: "current"
jobs: []
last reconciled: "7ba17b10a54020273d2c4236117edfdf6eca0680"
---
# Macro expansion facts

For a list of C and C++ macro uses, this tells which definition the compiler front end expanded there and what that generated.
It reads finished CodeQL databases and doesn't emulate the preprocessor. An operator runs it; it isn't a job of the review graph.

- Query: `rules/codeql-macro-facts/cpp/macros.ql`, only for the asked lines and names, because all macro uses of a large program
  are too many.
- Join: `python -m appsec_review.codeql.macro_facts`, which writes one JSON line for each asked place. Its function `row`, with
  `entry`, decides the format.

## Running it

The asked list has one JSON object per line: `path` (relative to the source root), `line`, `column`, `macro` and `builds`. Lines
and columns start at 1 at the first character of the name, and a column counts characters. Other keys are ignored.

```bash
python -m appsec_review.codeql.macro_facts places --asked asked.jsonl --output places.csv
codeql query run --database=DB --external=askedPlaces=places.csv --output=macros.bqrs rules/codeql-macro-facts/cpp/macros.ql
codeql bqrs decode --format=csv --result-set=TABLE --output=RESULTS/TABLE.csv macros.bqrs   # for each name in TABLES
python -m appsec_review.codeql.macro_facts join --asked asked.jsonl --build NAME DB RESULTS --output facts.jsonl
```

`--build` is given once for each build. CodeQL writes into the database folder, so use a copy of a database that a run owns.

## Rows

A row has `schema`, `path`, `line`, `column`, `macro` and one entry in `builds` for each asked build:

| Key | Meaning |
| --- | --- |
| `state` | `expanded`; `no_invocation`: the file is in the database, without a use at this place; `not_in_database`; `incomplete`: compile errors, or a place that can't be told. `incomplete` comes first and keeps the expansions |
| `source_sha256` | The file in the source archive of the database |
| `extraction_errors` | Lines with compile errors in this file, plus one if a compilation of it stopped. Null if unknown |
| `units` | How many translation units compiled the file, and how many of them expanded the macro. Null unless exactly one can have read the file: the database doesn't say which unit a record is from |
| `reasons` | Each limit below that applies |
| `expansions` | Each different result, never only one of several |

An expansion has its `definition`, the `nested` macros that were expanded inside it, outermost first, and `generated`. The `origin` of a
definition is `file`, `command_line`, `compiler`, or `outside_source` for a system or library header, whose path and text are left out.

`generated` counts statements and expressions and names the functions that are called: `calls` for those in the text of a macro,
`argument_calls` for those written in the arguments, and `never_run_calls` for those in `sizeof` or behind a constant condition such
as `if (0)`. `calls_through_pointer` says that there is a call without a known function. `generated` is null if it can't be told.

A row proves what the front end expanded in the recorded build. It doesn't prove that something is logged: a called function can be
empty, or drop the message.

The macros that are built into the compiler, as `__LINE__`, aren't listed in `nested`: the extractor records them without a
name, and only in some of the equal records of a place.

## Reasons

| Reason | Meaning |
| --- | --- |
| `compile_errors`, `compilation_failed` | An error in this file, or a compilation of it that didn't finish. Code may be missing |
| `ambiguous_file`, `no_archived_source`, `other_source_text` | The path has several files, the archive doesn't have it, or the name isn't at the asked place there |
| `switched_off` | `#if` skips the line in all units |
| `switched_off_in_some_units` | `#if` skips the line in at least one unit, so the expansions don't hold for all of them |
| `function_or_variable` | The name is a function, a variable or a parameter of a template in this line, in at least one unit |
| `definition` | The place is the `#define` itself |
| `only_tested_by_directive` | `#ifdef` and the like only look the name up |
| `not_expanded_in_argument` | Another macro drops, joins or quotes the argument with this name |
| `part_of_another_word` | The asked text is only the end of a longer word, as the suffix of `1.0F` |
| `macro_not_defined` | No unit processed a definition of the name. `#if` may have skipped it |
| `in_text_of_another_macro` | The place is in the text of a `#define`; the expansions are those of all its uses. `generated` is null |
| `uninstantiated_template` | Only the text of a template has the code. `generated` is null |
| `part_of_code` | The macro leaves only a part of a statement or declaration. `generated` is null |
| `nothing_recorded` | The macro has text, but the database has no code for it: text of a template that the extractor left out, a type or specifier, code with an error, a macro of the command line, or an intrinsic that the compiler drops, as `__noop`. `generated` is null |
| `unexplained` | There is no use, and none of these reasons applies. Often the units that read this file have no such macro, but others do |

`units` is null for nearly every header. A place there isn't settled for all units if `switched_off_in_some_units` or
`function_or_variable` applies. Errors of a header aren't attributed to the files that include it.

## Cost

With a warm cache the query took 24 to 35 seconds and at most 6 GB on each of two large programs, for up to 5,000 to 6,000 asked places.
An earlier version took about two minutes when the cache was mostly empty. The cache in the database folder grows to about 1.4 GB.

## Tests

`tests/unit/test_macro_facts.py` checks the join. `tests/test_live_macro_facts.py` builds a small program and runs the query on it; it
needs the CodeQL image and is only run by hand.
