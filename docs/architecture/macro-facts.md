---
title: "Macro expansion facts"
kind: "architecture"
subsystem: "code intelligence"
status: "current"
jobs: []
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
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
python -m appsec_review.codeql.macro_facts join --asked asked.jsonl --source-root SOURCE \
  --configuration runs/RUN/data/configuration/resolved.json --build NAME DB RESULTS --output facts.jsonl
```

`places` and `join` also take `--files files.jsonl`, for [the branches of whole files](#branches-of-a-file): one JSON object per line
with `path` and `builds`, whatever other keys it has. `join` writes their rows to `--files-output`.

`--build` is given once for each build, and all builds use the same list. CodeQL writes into the database folder, so use a copy of a
database that a run owns.

`seal` writes `manifest.json` with the hashes of the list, the database and the tables. `seal` and `join` refuse a table with another
header, a cut row, an unknown value or another number of rows than the query counted. `join` also refuses changed tables, another
database and another list.

**Run the query, the decoding and `seal` in one step, for one build.** The query has nothing that tells two builds of the same source
apart, so `seal` can't notice tables that are from the other build.

`--source-root` is the reviewed source. `join` compares each file under the source root that the database archived with it, and prints for
each build how many are the `same`, `differ` or are `missing` there. Without it, nothing is settled. `--configuration` is the resolved
configuration of the run. It tells which of the missing files the review leaves out; `join` prints how many it explains and how many it
doesn't, with the first 20 paths of those. Without it, no missing file is explained.

## Rows

A row has `schema` (`appsec-review/macro-expansion/2`), `path`, `line`, `column`, `macro` and one entry in `builds` for each asked build:

| Key | Meaning |
| --- | --- |
| `state` | `expanded`; `no_invocation`: the file is in the database, without a use at this place; `not_in_database`; `incomplete`: errors that can affect the place, or a place that can't be told. `incomplete` comes first and keeps the expansions |
| `settled` | True if the entry proves one definition for all units of this build and the reviewed source |
| `not_compiled` | `{"directive": line}` if this build is recorded to leave the line out, with the line of the `#if`, `#elif` or `#else` that is recorded to do so, the innermost one if there are several. Null if that isn't known. See [lines that aren't compiled](#lines-that-arent-compiled) |
| `not_settled_because` | Everything that prevents that: the state, `several_expansions`, `units_unknown`, `units_differ`, all `reasons`, and those of [the reviewed source](#the-reviewed-source) and of [headers](#headers) |
| `source_sha256`, `source_matches` | The file in the source archive of the database, and whether the reviewed source has the same. Null if there is nothing to compare |
| `extraction_errors` | Lines with compile errors in this file. Null if unknown |
| `errors` | `in_file` is the same number. `in_units` counts the compilations that can have read this file and have an error in another one, such as an included header. `elsewhere` counts the other compilations with errors: they don't change the state. `other_files` names the files with the errors of `in_units` |
| `units` | How many translation units read the file, and how many of them expanded the macro. Null unless exactly one can have read it: the database doesn't say which unit a record is from |
| `reasons` | Each limit below that applies |
| `expansions` | Each different result, never only one of several |

A consumer that needs a proven definition uses `settled`. It may also accept an entry if `not_settled_because` has no other reasons than
`included_source_not_reviewed` and `definition_source_not_reviewed`, one or both, with a weaker claim: this build used this definition
here. It isn't proven that the reviewed source alone gives the same result. `settled` stays false for it, and with any other reason in
the list the entry can't be accepted. With `definition_source_not_reviewed`, these conditions hold too, also for a nested definition:

- The evidence and the answer name the file of the definition and say that it lies in source that was left out of this review. They don't
  call that source third-party or safe.
- The entry can support that a call logs, or does nothing, in this build. It can't be the only basis of `not_applicable` for a security
  control about the source that was left out.
- If the record doesn't have the text of the definition (`body` is null), the definition stays possible and isn't accepted.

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

The destructor of a variable that a macro declares runs at the end of the block. It is only listed if that is in the macro too.

Code after a `return` and conditions that only a data flow analysis finds constant aren't looked at, so such a call is in `calls`.
`generated` is null if it can't be told.

A row proves what the front end expanded in the recorded build. It doesn't prove that something is logged: a called function can be
empty, or drop the message.

The macros that are built into the compiler, as `__LINE__`, aren't listed in `nested`: the extractor records them without a
name, and only in some of the equal records of a place.

## Lines that aren't compiled

A missing use alone doesn't show that `#if` skips a line. `not_compiled` is only set if the front end recorded that it skipped the
branch around the line, or an outer one, and no compilation of the file in this build is recorded to have taken that branch. It stays null:

- if some compilations took each branch around the line and others didn't (only `switched_off_in_some_units`), or nothing is recorded;
- if no compilation of the build is known to have read the file, or an error or an unfinished compilation can hide one that took the branch;
- for a header, since a compilation can have read it without a trace;
- if the reviewed source differs from the compiled one, in this file or in another one that can change the condition;
- if the database has a use, a definition or a test of any name in the line, or in the lines of that branch if they are recorded
  (`switched_off_contradicted`, counted in the summary of `join`);
- if the archived line of the `directive` isn't an `#if`, `#elif` or `#else` of any form (`directive_not_found`). The front end then counts
  the lines of this file in another way, as with a lone CR.

Errors that are only counted in `errors.elsewhere` don't matter here. They are in compilations that aren't known to have read this file, and
only a compilation that reads a file can take a branch of it. For a file that is compiled itself those are known, except as told in
[Headers](#headers). An error in one of its own compilations does count, as does any compilation of the build that didn't finish.

The other reasons that such an entry can have are `no_invocation`, `units_unknown`, `units_differ`, `macro_not_defined`,
`included_source_not_reviewed`, and `switched_off_in_some_units` for another branch around the line. The claim is: this build leaves this
line out. It says nothing about another build.

## Branches of a file

For questions about code without an asked macro, such as a whole function, `--files-output` has one line for each file and build:

| Key | Meaning |
| --- | --- |
| `schema`, `path`, `build` | `appsec-review/compiled-branches/1`, and the file and build |
| `source_sha256`, `source_matches` | As above |
| `compiled` | How many compilations of the build have the file as their text: 0 for a header, null if it isn't in the database |
| `not_compiled` | The lines that no compilation of this build took: `first`, `last` and the line of the `directive`. Null if that isn't known for the file |
| `contradicted` | Such lines that aren't in `not_compiled`, as the database has a use, a definition or a test of a name in them. The summary of `join` counts them; there should be none |
| `reasons` | Why it isn't known, with the names below. Only `included_source_not_reviewed` can come with a list, with the weaker claim above |
| `branches` | What is recorded for each `#if`, `#elif` and `#else`, also if the file has reasons: `directive`, `first`, `last`, and `taken`, which is `yes`, `no`, `both` or `unknown` |

`first` and `last` are the lines between two directives. What is nested in a skipped branch has no record of its own, or is `unknown`; the
range around it covers it. `both` can be two compilations, or two times that one unit reads a header. If an include guard is around all of
a header, the front end doesn't read it again in the same unit, so the guard has `yes`.

The rule for `not_compiled` is that of the places above. An empty list means that nothing is recorded as left out, and a line outside of
all ranges isn't proven to be compiled. Only `not_compiled` tells what is left out, not a `no` of `branches`. Each recorded directive, and
the one that ends its lines, must be in the archived source; otherwise the whole file has `directive_not_found`.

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
| `switched_off_contradicted` | `#if` skips the line in all units, but another record is from the same lines. Only in `not_settled_because` |
| `directive_not_found` | The archived source has no such directive in the recorded line. Only in `not_settled_because`, or in `reasons` of a file |
| `switched_off_in_some_units` | `#if` skips the line in at least one unit, so the expansions don't hold for all of them |
| `function_or_variable` | The name is a function, a variable, a type or a parameter of a template in this line, in at least one unit |

For a place with a use:

| Reason | Meaning |
| --- | --- |
| `not_expanded_in_some_units` | In at least one unit, another macro drops, joins or quotes the argument with this use |
| `in_text_of_another_macro` | The place is in the text of a `#define`; the expansions are those of all its uses |
| `uninstantiated_template` | Only the text of a template has the code |
| `part_of_code` | The macro leaves only a part of a statement or declaration |
| `nothing_recorded` | The macro has text, but the database has no code for it: text of a template that the extractor left out, a type or specifier, code with an error, or a macro of the command line. A use that leaves only `__noop` isn't one of these: the compiler drops it with its arguments, so `generated` has only zeros |
| `partly_recorded` | Only some of the equal records have code. The others can be a unit that drops it, or only the text of a template |
| `calls_differ` | Units or instances of a template disagree on which calls there are, or on which of them run |
| `label_in_dead_code` | A call is behind a constant condition, but a jump to a label or a `case` can go around that |
| `part_of_call` | The macro declares a variable, but its constructor call or its `for (x : range)` isn't only from the macro, or isn't recorded |

The last eight, from `in_text_of_another_macro`, make `generated` null. They don't put the definition in doubt.

For a place without a use:

| Reason | Meaning |
| --- | --- |
| `definition` | The place is the `#define` itself |
| `only_tested_by_directive` | `#ifdef` and the like only look the name up |
| `not_expanded_in_argument` | Another macro drops, joins or quotes the argument with this name |
| `part_of_another_word` | The asked text is only the end of a longer word, as the suffix of `1.0F` |
| `macro_not_defined` | No unit processed a definition of the name. `#if` may have skipped it |
| `unexplained` | None of the reasons for the place applies. Often the units that read this file have no such macro, but others do |

## The reviewed source

The facts are those of the files that the build read. A place is only settled if the reviewed source has the same text in the asked
file and in every other file under the source root that its unit can have read, by `#include`, by a known option or in a precompiled
header. These are only in `not_settled_because`:

| Reason | Meaning |
| --- | --- |
| `source_not_compared`, `source_differs` | The reviewed source doesn't have the asked file, or has another text |
| `definition_source_not_compared`, `definition_source_differs` | The same, for a file with one of the definitions, also of a nested macro |
| `definition_source_not_reviewed` | The reviewed source doesn't have the file with such a definition, and all missing files of the build are explained: source not reviewed |
| `included_source_differs` | The reviewed source has another text of another file that the unit can have read. It can define a name that an `#if` tests |
| `included_source_missing` | The reviewed source doesn't have such a file, and at least one missing file of the build isn't explained |
| `included_source_not_reviewed` | The reviewed source doesn't have such a file, and all missing files of the build are explained: source not reviewed |
| `source_differs_elsewhere` | Another file of the build differs, and an option that isn't known can include it |
| `unknown_includes` | A file was read, but no known option and no `#include` explains that, or the asked file was compiled without a record of what its unit starts from |

A missing file is explained if both of these hold:

- The configuration of the run names it: in `[exclusions]`, or as `vendored` or `sdk` in the `source_dispositions` of
  `job_inference_security_review`. The patterns are matched as in the run, with the path as the build wrote it.
- The reviewed source has no file at all in its top-level folder. A file in the root folder is never explained.

One file that isn't explained, such as a deleted `config.h`, gives `included_source_missing` in the whole build.

Not noticed: files that only the reviewed source has, which `__has_include` or the order of the include folders can find; system headers
outside the source root; and a missing header that a hidden option includes in this unit, while another unit includes it normally.

## Headers

A place in a header is never settled: it has the reason `header`, and `units` is null. Equal records of several units are merged in the
database, and a header with one known reader can have more: a precompiled header, or an option such as `-include` or `/FI`. The query
counts those, but not `-includefile.h` in one word or the options in the variable `CL`, and when the extractor got the options from a
response file it recorded only a pipe or that file. `units` is known for a file that is compiled itself and that no other unit reads. That
assumes that no hidden option includes such a file.

For the same reason, `compiler` and `command_line` can be mixed up in such a build.

## Cost

On each of two large programs the query took 30 to 60 seconds and at most 6 GB, for up to 5,000 to 6,000 asked places. An earlier
version took about two minutes when the cache was mostly empty. The cache in the database folder grows to about 1 GB.

## Tests

`tests/unit/test_macro_facts.py` checks the join. `tests/test_live_macro_facts.py` builds small programs and runs the query on them; it
needs the CodeQL image and is only run by hand.
