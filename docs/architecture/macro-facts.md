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
python -m appsec_review.codeql.macro_facts seal --places places.csv --database DB --results RESULTS
python -m appsec_review.codeql.macro_facts join --asked asked.jsonl --source-root SOURCE --build NAME DB RESULTS --output facts.jsonl
```

`--build` is given once for each build, and all builds use the same list. CodeQL writes into the database folder, so use a copy of a
database that a run owns.

`seal` writes `manifest.json` with the hashes of the list, the database and the tables; call it right after the query. `seal` and
`join` refuse a table with another header, a cut row or another number of rows than the query counted. `join` also refuses changed
tables, another database and another list. Without `--source-root`, nothing is settled.

## Rows

A row has `schema`, `path`, `line`, `column`, `macro` and one entry in `builds` for each asked build:

| Key | Meaning |
| --- | --- |
| `state` | `expanded`; `no_invocation`: the file is in the database, without a use at this place; `not_in_database`; `incomplete`: errors that can affect the place, or a place that can't be told. `incomplete` comes first and keeps the expansions |
| `settled` | True if the entry proves one definition for all units of this build and the reviewed source |
| `not_settled_because` | Everything that prevents that: the state, `several_expansions`, `units_unknown`, `units_differ`, `source_not_compared`, `source_differs`, and all `reasons` |
| `source_sha256`, `source_matches` | The file in the source archive of the database, and whether the reviewed source has the same. Null if there is nothing to compare |
| `extraction_errors` | Lines with compile errors in this file. Null if unknown |
| `errors` | `in_file` is the same number. `in_units` counts the compilations that can have read this file and have an error in another one, such as an included header. `elsewhere` counts the other compilations with errors: they don't change the state. `other_files` names the files with the errors of `in_units` |
| `units` | How many translation units read the file, and how many of them expanded the macro. Null unless exactly one can have read it: the database doesn't say which unit a record is from |
| `reasons` | Each limit below that applies |
| `expansions` | Each different result, never only one of several |

A consumer that needs a proven definition uses `settled` and nothing else.

An expansion has its `definition`, the `nested` macros that were expanded inside it, outermost first, and `generated`. The `origin` of a
definition is `file`, `command_line`, `compiler`, or `outside_source` for a system or library header, whose path and text are left out.

`generated` counts statements and expressions and names the functions that are called:

| Key | Calls |
| --- | --- |
| `calls` | In the text of a macro, and not known to be dead |
| `argument_calls` | Written in the arguments |
| `never_run_calls` | Only in `sizeof` and the like, or behind a constant condition such as `if (0)`, `for (;0;)` or `0 && x` |
| `calls_virtual` | Those of the calls above where the object decides which function it is |
| `calls_through_pointer` | True if there is a call without a known function |

Code after a `return` and conditions that only a data flow analysis finds constant aren't looked at, so such a call is in `calls`.
`generated` is null if it can't be told.

A row proves what the front end expanded in the recorded build. It doesn't prove that something is logged: a called function can be
empty, or drop the message.

The macros that are built into the compiler, as `__LINE__`, aren't listed in `nested`: the extractor records them without a
name, and only in some of the equal records of a place.

## Reasons

For the file and the build:

| Reason | Meaning |
| --- | --- |
| `compile_errors` | An error in this file. Code may be missing |
| `errors_in_unit` | An error in another file of a unit that can have read this one. It can change a condition or a definition |
| `some_compilation_stopped` | A compilation of the build didn't finish. It may have read the file without a trace of it |
| `only_in_archive` | The archive has the file, but no compilation is known to have read it |
| `ambiguous_file`, `no_archived_source`, `other_source_text` | The path has several files, the archive doesn't have it, or the name isn't at the asked place there |
| `ambiguous_column` | The line has text that isn't ASCII, and nothing shows whether the front end counted characters or bytes in this file |

For a place with or without a use:

| Reason | Meaning |
| --- | --- |
| `switched_off` | `#if` skips the line in all units |
| `switched_off_in_some_units` | `#if` skips the line in at least one unit, so the expansions don't hold for all of them |
| `function_or_variable` | The name is a function, a variable, a type or a parameter of a template in this line, in at least one unit |

For a place with a use:

| Reason | Meaning |
| --- | --- |
| `not_expanded_in_some_units` | In at least one unit, another macro drops, joins or quotes the argument with this use |
| `in_text_of_another_macro` | The place is in the text of a `#define`; the expansions are those of all its uses |
| `uninstantiated_template` | Only the text of a template has the code |
| `part_of_code` | The macro leaves only a part of a statement or declaration |
| `nothing_recorded` | The macro has text, but the database has no code for it: text of a template that the extractor left out, a type or specifier, code with an error, a macro of the command line, or an intrinsic that the compiler drops, as `__noop` |
| `partly_recorded` | Only some of the equal records have code. The others can be a unit that drops it, or only the text of a template |
| `calls_differ` | Units or instances of a template disagree on which calls there are, or on which of them run |
| `label_in_dead_code` | A call is behind a constant condition, but a jump to a label or a `case` can go around that |

The last seven, from `in_text_of_another_macro`, make `generated` null. They don't put the definition in doubt.

For a place without a use:

| Reason | Meaning |
| --- | --- |
| `definition` | The place is the `#define` itself |
| `only_tested_by_directive` | `#ifdef` and the like only look the name up |
| `not_expanded_in_argument` | Another macro drops, joins or quotes the argument with this name |
| `part_of_another_word` | The asked text is only the end of a longer word, as the suffix of `1.0F` |
| `macro_not_defined` | No unit processed a definition of the name. `#if` may have skipped it |
| `unexplained` | None of the reasons for the place applies. Often the units that read this file have no such macro, but others do |

## Headers

`units` is null for nearly every header, so its places aren't settled. Equal records of several units are merged in the database, and
a header with one known reader can have more: a precompiled header, or an option such as `-include` or `/FI`. The query counts those,
but when the extractor got the options from a response file it recorded only a pipe or that file. As long as one compilation of the build
hides its options, `units` is known only for a file that is compiled itself. That assumes that no option includes such a file.

For the same reason, `compiler` and `command_line` can be mixed up in such a build.

## Cost

On each of two large programs the query took 30 to 60 seconds and at most 6 GB, for up to 5,000 to 6,000 asked places. An earlier
version took about two minutes when the cache was mostly empty. The cache in the database folder grows to about 1 GB.

## Tests

`tests/unit/test_macro_facts.py` checks the join. `tests/test_live_macro_facts.py` builds small programs and runs the query on them; it
needs the CodeQL image and is only run by hand.
