---
title: "Reachability core"
kind: "architecture"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_input_route_index", "job_program_reachability"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Reachability core

`appsec_review.reachability` answers one question for every finding: can code that handles untrusted input reach
the function that holds it? SAST leads and hunt findings that are scored high or critical are meant to be asked this
question before anything else reads them. `reachable` ones go on. `not_reachable` ones aren't vetted, but listed and
counted. An `unknown` one is neither: a model reads its best path and the source, and only a clear answer with cited
evidence sets it aside. The core also answers whether one function can reach another, which attack chains use as the
link between two findings.

The package uses the Python standard library only and imports nothing else from this repository.
[`job_program_reachability`](../operations/job_program_reachability.md) makes the stores and `job_inference_security_review` asks them.
[`job_input_route_index`](../operations/job_input_route_index.md) makes an [index of the routes](#routes-of-outside-input) for the reviewers.
`callers.py` reads the callers of one function from them for `job_owasp_control_assessment`, which decides nothing by reachability; it only asks first about places that network input reaches.
`input_routes.py` works out once, for all reviewers, [where outside input enters and what it gets to](#routes-of-outside-input).
The binary call graph is a separate change that builds on this page.

## The three answers

| Answer | Meaning |
|---|---|
| `reachable` | An unbroken chain of certain edges leads from a function that handles untrusted input to this function. |
| `unknown` | Not shown either way. `reasons` says why, and `path` shows the best chain if there is one. |
| `not_reachable` | Nothing in the program leads here, from any starting point over any edge, no gap could hide a caller, and no code that may run has an unresolved call. |

`reachable` means that control gets there from code that handles untrusted input. **It doesn't prove that the bytes
arrive unchanged**, that no check stops them, or that the finding is right. `basis` says how strong the evidence is:

- `data_flow`: a producer proved that untrusted data gets into this function.
- `call_path`: only the calls are shown.

Being reachable from `main` alone never counts as reachable. A gap never improves an answer.

**A build with compile errors usually has no `not_reachable` at all.** Lost code can use any macro, so one file or one compiler
argument that can't be read leaves every caller open. "What a clean build needs" under [Whole-program export](#whole-program-export)
has the remedy.

## Method

Nothing is searched per finding. One pass over the program visits every function once, in the order below, and
keeps the step it came from. A finding is then a lookup.

| Order | Starts at | Follows | Answer |
|---|---|---|---|
| 1 `data` | `untrusted_input` roots with basis `data_flow`, and what gets input from any `untrusted_input` root over `input_returned` | `input_returned` | `reachable`, basis `data_flow` |
| 2 `certain` | every `untrusted_input` root, and 1 | certain edges | `reachable`, basis `call_path` |
| 3 `possible` | 2 | certain and possible edges | `unknown` |
| 4 `handed_back` | callers that may run of functions that hold input, over any number of levels | certain and possible edges | `unknown` |
| 5 `program` | every other root | certain and possible edges | `unknown` |
| 6 `uncovered` | functions whose callers may be missing | certain and possible edges | `unknown` |
| - | everything left | | `not_reachable`, or `unknown` if a gap applies to all functions, code that may run has an unresolved call, or the build doesn't have the code |

**Which path is shown.** The one with the fewest assumed returns, then the fewest possible edges. Among those a short
one is taken, and ties go to the smaller function key. The order of the rows has no influence.

### Input that is handed back

A function that reads input often doesn't process it. It hands the data back, and a function that isn't below it
calls the parser. A walk down from the reader alone would miss the parser. There are three ways, and they repeat over
any number of levels:

| `via` | Example | Edge |
|---|---|---|
| `return` | `buffer = read_all(socket)` | reader to caller |
| `argument N` | `net_udp_recv(socket, &address, &data)`, where the return value is only a length | reader to caller |
| `field NAME` | `net_tcp_recv(m_Socket, m_aBuffer, size)`, and another method reads `m_aBuffer` later | function that writes the field to each function that reads it |

- **Proved** by a producer (`input_returned`): certain.
- **Suggested** by a producer (`input_returned_possible`): possible. A field belongs here unless the flow was proved.
- **Assumed** by the core (`input_returned_assumed`): possible. In order 4 the core assumes that each function that holds
  input hands it to every caller, and those to theirs. It can't guess field readers.

Input that comes back starts nothing. A caller that no root, no gap and no code outside the program leads to never runs,
so it never gets the input, and order 4 leaves it out. That depends only on calls: whether the input really comes back
doesn't matter for it. Without a known start (`no_program_roots`), or with a gap that applies to all functions, every
caller counts.

Order 4 covers most of a program that reads input anywhere, so it only ever gives `unknown`. `assumed_returns` in the
answer counts the assumptions: a path with one is a better candidate than a path with twelve.

A function that shares a caller, at any distance, with an input-reading function is always found in order 4, and its
path goes up to that shared caller and down again. So for `input_path_not_shown` there is no input-reading function with
a shared caller to report.

## Edge kinds

An edge goes from the function that calls to the function that is called; `input_returned...` goes the way of the data.

| Kind | Class | Use it for |
|---|---|---|
| `input_returned` | certain | data flow proved that untrusted data from the source gets to the target |
| `direct_call` | certain | plain call of a known function, including a lambda that is called where it is made |
| `constructor_call` | certain | constructor, also implicit |
| `destructor_call` | certain | destructor, also implicit |
| `virtual_call_single` | certain | virtual call that can have one target only |
| `inlined_call` | certain | the target was inlined into the source |
| `import_call` | certain | call through an import slot, joined to the export of another binary |
| `thread_start` | certain | starts a thread whose function is known |
| `binary_direct_call` | certain | only a linked binary shows it, and there it is proven: see [evidence from binaries](#evidence-from-binaries). `load` writes it, not a producer |
| `input_returned_possible` | possible | untrusted data may get from the source to the target |
| `virtual_call` | possible | one edge per override that a virtual call may choose |
| `pointer_call` | possible | one edge per function that a call through a pointer may choose |
| `callback` | possible | the function is passed to code that may call it |
| `address_taken` | possible | the source takes the address, including a lambda that is stored or passed on |
| `thread_start_possible` | possible | starts a thread; this is one of several possible functions |
| `data_table` | possible | the source refers to a table or vtable that holds the function |
| `binary_call` | possible | only a linked binary says so, and it isn't proven. `load` writes it, not a producer |

Two more names have a special use. `virtual_call_by_site` is for producers that write one row per possible target: the
builder stores `virtual_call_single` if the call line has one target and `virtual_call` if it has more.
`input_returned_assumed` appears in answers only.

## Program store: for producers

One SQLite file describes one build. Write it with the builder, not with SQL:

```python
from appsec_review.reachability import Builder

with Builder(path, build="server-linux", producer="codeql-program/1", origin=database_sha256) as builder:
    builder.add_functions(rows)   # (key, name, path, start_line, end_line, has_body, is_virtual, parameters, variadic, generated)
    builder.add_edges(rows)       # (source_key, target_key, kind, path, line, via)
    builder.add_unresolved(rows)  # (caller_key, target_text, path, line, kind, arguments)
    builder.add_outputs(rows)     # (function_key, via, source, path, line)
    builder.add_roots(rows)       # (function_key, kind, basis, source, detail, path, line)
    builder.add_gaps(rows)        # (kind, function_key, path, name, detail, line)
    metrics = builder.finish(complete=True)
```

Every method takes any iterable, and can be called any number of times and in any order. Rows are plain tuples, or the
named tuples `Function`, `Edge`, `Unresolved`, `Output`, `Root` and `Gap`, which have defaults. Use `""` and `0` for what
isn't known. Nothing has a row limit. `finish` sorts, removes duplicates, writes the content hash and publishes the file
atomically. Leaving the block without it leaves nothing behind.

- **Function key**: any text that is stable and unique in the build, such as mangled name plus defining file. The same
  key may be added many times; the row with a body wins.
- **`is_virtual`**: `True`, `False` or `None` for not known. Please provide it: see "Unresolved calls".
- **Paths**: relative to the target root, in one spelling. Separators and `./` are normalised. With `Builder(...,
  windows_paths=True)` a lookup may ignore case if only one file matches.
- **Edge to an unknown key**: the function is kept, without a body. Nothing is dropped.
- **Edge path and line**: the call. The same edge from several lines keeps the first.
- **Outputs**: "the data that this function hands back through `via` is proved to be untrusted". The function becomes an
  `untrusted_input` root with `data_flow`, and for `return` and `argument N` the builder adds the edges to its callers:
  `input_returned` for certain calls, `input_returned_possible` for the others and for `virtual_call_by_site`. For a
  field, add the edges to the readers with `add_edges`.
- **`complete=True`** states that every function, direct call, virtual call with its overrides, address-taken function
  and unresolved call of the build was exported, apart from the gaps listed. Without it nothing is ever `not_reachable`.

### Roots

| Kind | Meaning |
|---|---|
| `untrusted_input` | handles untrusted input. `basis` is `data_flow` if untrusted data was proved to be in this function, otherwise `call_path`. `source` is `network`, `ipc`, `file`, `command_line`, `environment` or empty; `detail` is free text such as `recv, argument 1`. |
| `main`, `entry_point` | the program or library starts here |
| `export` | callable from other binaries |
| `thread_start` | thread function |
| `static_initialiser` | runs before `main` |
| `address_in_global_data` | the address is in a global table, so any code may call it |
| `local_input` | reads input that isn't counted as untrusted, such as the command line |

Functions that the operator listed become roots too; see [below](#functions-that-the-operator-listed).

A function can have several roots. **Don't make `main` an `untrusted_input` root because it reads its arguments**:
everything below it would become `reachable`. The source of an `input_returned` edge must be a root or be reachable
from one.

### Gaps

The kinds are a closed list, and each is also a reason in the answers.

| Kind | Names | Use it when | Becomes `unknown` |
|---|---|---|---|
| `source_file_not_compiled` | path | the file isn't part of this build | findings in that file. It hides no caller of anything else. |
| `callers_not_recorded` | function, path or name | calls to it may be missing. `path` and `line` say where such a call may be; a function or a name says to what. | those functions, and what they call |
| `caller_not_named_in_binary` | function | a binary shows a caller of it that has no name here. `load` writes this one from evidence (see "Callers without a name"). | as `callers_not_recorded` |
| `caller_files_missing` | path or nothing | a file is part of this build, but its functions couldn't be exported | every function that nothing leads to |
| `caller_files_missing` | name | a text search found the name in such a file. If all such files were searched, give these rows **instead of** the path rows: the gap stays small. | functions with that name, and what they call |
| `calls_cut_by_limit` | function, path or nothing | rows were cut | every function that nothing leads to; if a function is named, only if it may run |
| `pointer_targets_missing` | nothing | the possible targets of calls through pointers are missing or partial | nothing new for an item, because the core follows every address that is taken; for a pair, functions whose address is taken (see "Unresolved calls") |
| `input_facts_missing` | nothing | a query about untrusted input is missing or didn't finish, such as `input_returned` | nothing new; added to `input_path_not_shown` (see "Missing data flow") |
| `producer_gap` | anything | everything else, with `detail` | as `calls_cut_by_limit` |
| `open_calls_not_listed` | anything | the evidence of a binary has no `open_calls_listed` ([Format](#format)); `detail` names the binary | as `calls_cut_by_limit` |
| `open_calls_without_caller` | nothing | a binary has calls with unknown targets in code that may be no function of the store. `load` writes this one from evidence; `detail` has the binary and the number of calls | every function that nothing leads to, for the program and for each pair |

### What a gap does to an item

A gap that names what may be called can be judged. One that doesn't means that the
export is really incomplete, and there is nothing to show about it:

| Gap | Effect | Can a model settle it? |
|---|---|---|
| `callers_not_recorded` with a function or a name; `caller_files_missing`, `calls_cut_by_limit` and `producer_gap` with a name | a possible way into those functions | yes, by the question about the gap or about the item |
| `callers_not_recorded` with only a path | a possible way into the functions of that file. The file itself is damaged, for example by a compile error, so an item in it is kept in. A row that also has a function or a name doesn't say this about its file: that is the file of the call, and it may be whole. | what they call: yes. An item in the file: no |
| `caller_not_named_in_binary` | a possible way into that function | what it calls: yes. An item in the function: no, because there is no code of the caller to show |
| `caller_files_missing`, `calls_cut_by_limit`, `open_calls_not_listed` and `producer_gap` without a name (with a function only if it may run), and a store without `complete` | anything may be called from code that nobody has seen | no: items that no certain path reaches pass unasked |
| `open_calls_without_caller` | as an open call in code that runs (see "Unresolved calls"): what nothing leads to is `unknown` | yes, as if the store had the open call. It keeps no item in |
| `source_file_not_compiled` | none, except for an item in that file | no: the item isn't in this build |
| a function without a body | none for other functions. An item in it isn't in this build | no |
| no `main`, `entry_point` or `export` root | `not_reachable` isn't given, because unused code can't be told apart. Other roots don't show where the program starts: in a library with one listed handler, everything else would count as unused. | yes, by the question about the item |
| `input_facts_missing`, or no `untrusted_input` root | nothing is ruled out by the steps alone | yes, by the question about the item |
| `pointer_targets_missing` | none for items | - |

### Unresolved calls

An unresolved call in code that may run could call a function that seems unused. **As long as there is one such call, no function of
the program is `not_reachable`.** What nothing leads to is `unknown` with `open_calls_in_running_code`, whatever the kind of the call.
"May run" means everything that the pass visits: over certain calls, over possible ones, and through a gap. Nobody knows the target,
and the facts that would narrow it down can be missing too, such as the place that takes the address of a function. So most real
programs have no `not_reachable` at all. That costs a question, and never hides a finding.

**This also holds for a build without any evidence from a binary.** Older versions said `not_reachable` for a function there if its address wasn't taken in
code that may run, although open calls were left. Such a function is `unknown` now. `job_program_reachability` depends on this code, so it builds
each store once more after the update.

Code that the store doesn't have can have such calls too. If a binary shows some, the store has the gap `open_calls_without_caller`. It
counts like an open call of a function that runs, and for a pair whatever its first function is.

The core still works out where such a call can lead. That gives a better reason and a path to ask about. It is also what an answer of a
model is measured against: `open_calls_in_running_code` doesn't count for a function that the pass found, because the edges below show
if an open call can get there. It depends on the `kind`:

- **`pointer` and `thread`**: only a function whose address is taken: the target of an `address_taken`, `callback`,
  `pointer_call`, `data_table` or `thread_start...` edge, or an `address_in_global_data` root. The core follows those edges
  from the code that takes the address, and those roots, in any case. So such a function is `unknown` as soon as the code
  that takes its address may run, and an address that is only taken in code that never runs opens nothing. This is
  part of the same pass, so it also holds if that code itself can only be reached through a pointer.
- **`virtual` and `template`**: every function with the name at the call that is virtual, or for which that isn't known, or,
  for a template, any function with the name. Overrides of a destructor have other names; they are found through the
  call to the destructor of the base class that each of them has. A virtual destructor without such a call always fits, and
  if no destructor has the name at the call, every virtual one fits. The
  store doesn't know classes, so methods of the same name in unrelated classes fit too. These calls are possible edges of the kind
  `call_by_name`. An unresolved call of this kind without a name may call anything: if its function may run, what nothing leads to is `unknown` with
  `unresolved_calls`.

**Numbers of arguments.** A call through a pointer with n arguments fits a function with n parameters, and a variadic one
with at most n named parameters. If either number isn't known (-1), it fits. The filter is used for what a question shows and for
the path that a pair shows. It never makes anything `not_reachable`.

**Code outside the database** can call exported functions, addresses in global data, the targets of `callback` edges, and
overrides of its own virtual functions. The store can't say whether an override belongs to a class of a prebuilt library,
so **a virtual function that nothing leads to is `unknown` with `unresolved_calls`, never `not_reachable`**. What it calls
is `unknown` with `caller_not_covered`.

Unresolved calls in code that the pass doesn't visit don't count.

### Missing data flow

Data flow over a whole program may need more time or memory than there is. The queries that import `Page.qll` can run in
parts: put a part's number and the number of parts into a copy of that file, run each part, and join the rows. The job does
this by itself. Even without all of it the store is useful, because the calls don't depend on it. Load the rows that were found, and name what is missing or partial:

- **`input_returned` missing**: the core assumes that input goes back to every caller. Such code is `unknown` with
  `input_return_not_proved`. It would have been `reachable` with the proof.
- **`input_parameters` or `inputs` missing**: code that runs is `unknown` with `input_path_not_shown` and
  `input_facts_missing`. Without any `inputs` nothing is `reachable`.
- **Pointer targets missing**: `pointer_targets_missing`, as above. A function whose address is taken stays `unknown`.

Missing input facts don't touch `not_reachable`: that answer means that nothing calls the function, whatever the data does.

### Tables

Ids are the rank of the key, or of the path, so the same facts give the same file.

| Table | Columns |
|---|---|
| `meta` | `key`, `value` (JSON): `format`, `build`, `producer`, `origin`, `windows_paths`, `complete`, `counts`, `content_sha256` |
| `files` | `id`, `path`, `folded` (lower case) |
| `vias` | `id`, `text` |
| `functions` | `id`, `key`, `name`, `short` (name without scope and arguments), `file`, `start_line`, `end_line`, `has_body`, `is_virtual` (-1 for not known), `parameters` (-1 for not known), `variadic`, `generated` (the compiler wrote it; -1 for not known) |
| `calls` | `source`, `certain` (how many of the targets are certain), `targets`, `kinds`, `sites` |
| `unresolved` | `function`, `short` (empty for `pointer` and `thread`), `target`, `file`, `line`, `kind` (`pointer`, `virtual`, `thread`, `template`; NULL for not known), `arguments` (-1 for not known) |
| `roots` | `function`, `kind`, `basis`, `source`, `detail`, `file`, `line` |
| `gaps` | `kind`, `function` (-1 for none), `file` (0 for none), `name`, `detail`, `line` (0 for not known) |
| `evidence` | `id`, `binary`, `binary_sha256`, `symbols_sha256`, `tool`, `tool_version`, `file_sha256`; this table and the next five are for [evidence from binaries](#evidence-from-binaries) |
| `target_sets` | `id`, `targets` (as in `calls`) |
| `set_calls` | `function`, `target_set`, `file`, `line`, `via`: the function may call every function of the set |
| `closed_calls` | the columns of `unresolved` without `short`, and `via` |
| `lifted_gaps` | `function`, `via` |
| `not_in_binary` | `function`, `inlined_at` (as `targets`; NULL for not known), `via` |

The code reads only stores of its own `format`. It refuses any other one and says so, because the same rows can mean
something else to another version. The export stays usable: load it again. A review whose published store has another format
[stops before its first model call](filtered-issue-stream.md#when-reachability-cant-be-decided) and says so.

`calls` has one row per source. `targets` is a list of little-endian 32-bit ids, `kinds` one byte per target (the position
in the table of edge kinds, from 0), `sites` a file id, a line and a `via` id per target. Targets are sorted by kind, then
id. One row per edge would make the pass several times slower.

### Whole-program export

The query pack `rules/codeql-program-calls/cpp` reads a finished CodeQL database: every function and call, no seed, no row
limit. [`job_program_reachability`](../operations/job_program_reachability.md) does this in a review: it runs the pack on a copy of each
database, makes the store and publishes it. By hand, two steps turn the results into a store, and the
third makes the stores of all builds available to the reviews that use the database:

```text
python -m appsec_review.reachability export --results RESULTS --source-root SOURCE --database-sha256 SHA \
    --compile-list compile_commands.json --source-archive DATABASE/src.zip --output EXPORT
python -m appsec_review.reachability load --export EXPORT --build NAME --output STORE [--declared ENTRIES.toml] \
    [--evidence BINARY.jsonl ... --binary-of-build SHA256 ...]
python -m appsec_review.reachability publish --store STORE [--store STORE ...] --database-identity SHA --metadata-root METADATA
```

`SHA` is `database_identity` in `summary.json` of the CodeQL job, and `METADATA` the metadata folder beside the runs.
`RESULTS` holds one `QUERY.RESULTSET.csv` per result set and one `QUERY.json` with the `exit_code` per query. Add
`--windows-paths` to both commands for a program that was built on Windows. `functions`, `calls`, `roots` and `gaps` must be
there. The other queries may be missing or partial, and `warnings` in the manifest says what that costs. Without a finished
`shapes` the export isn't `complete`: nobody knows then which functions a library calls, so nothing is `not_reachable`.
The same holds if `functions` has no function with a body, or `calls` or the files of `gaps` have no row: every program has some, so
the query lost its results. In a program with 1000 or more functions of its own with a body, `pointer_calls`, `input_parameters` and
`input_returned` must have rows too. There are two exceptions: `inputs` found only kinds that the last two are known not to follow (a
warning then names the tables and the kinds), or the operator accepted the empty table for this database
([how](../operations/job_program_reachability.md#empty-tables-in-a-large-program)). `rows` in the manifest has the size of every table,
also 0. `load` also refuses to call a store `complete` if no function is known where the program starts or gets input.
A store with one of these faults, or without any other query or part of one, can still show that code is reachable. A run never uses
it to hold a finding back: `published_stores` returns a gap that names the queries.

**Order and cost of the queries.** Run them one after another on one writable copy of the database: `gaps`, `functions`,
`calls`, `roots`, `shapes`, `pointer_calls`, `input_parameters`, `inputs`, `input_returned`. The later ones reuse what the
earlier ones leave in the cache of the database. That matters most for `inputs`: it ran into a limit of 60 minutes before
`pointer_calls` and `input_parameters` had run. Measured on a 2.6 GB database with 1.2 million functions, one query at a time:

| Query | Seconds | Peak memory |
|---|---|---|
| `gaps` | 109 | |
| `functions` | 134 | |
| `calls` | 418 | 15.4 GB with a limit of 20 GB; fails with 12 GB |
| `roots` | 66 | |
| `shapes` | 161 | |
| `pointer_calls` | 3,019 | 12.9 GB |
| `input_parameters` | 460 | |
| `inputs`, after the two above | 193 | 9.6 GB with a limit of 20 GB |
| `input_returned` | stopped after 2 hours | the copy of the database grew by about 80 GB per hour |
| `export` | 2,700 | 237 MB |
| `load` | 1,196 | 704 MB |

These numbers are from before two changes that remove the largest intermediate results: code without a function was
matched with functions by position, which gave 113 million call rows, and `input_returned` paired every returned value with
every member of every class. Two other programs of this size had 2.2 and 4.1 million call rows, in about 70 seconds,
once code without a position was no longer matched.

**Function keys** have the form `k2|file:line:column:name<template arguments>(parameter types) qualifiers`. A function without a
body has no place in its key, so that every file that declares it gives the same key. A lambda, a local class and a class in an
unnamed namespace carry their own place, and ` in ...` names the function or the classes around them. Two functions share a key only
if one place defines both and nothing in their types tells them apart, such as one header that is included twice with
different macros. No call is lost then. `k2` is the version of the key. `export` and `load` refuse results with another version or with none: run
all queries again with one version of the pack. The column `signature` is the name with parameter types that people read and that
[listed functions](#functions-that-the-operator-listed) are matched with. A lambda is `enclosing::lambda_LINE(...)`.

**Code that belongs to no function in the database.** CodeQL leaves out the function around the body of
`for (auto &[a, b] : container)`. The queries find it through the variables that the body uses. If they allow several functions, for
example instances of one template, the body gets a row of its own in `functions` with the kind `shared_code` and
`has_body = false`. Each of these functions may run it (`virtual_call`), and it hands input back to each of them
(`input_returned_possible`). So the number of rows grows with instances plus calls, not with their product. A finding in such a
loop gets the answer of the functions around it. If nothing tells the function, the code is lost: what it calls gets
`callers_not_recorded`. If it may call an unknown function, or reads input, there is a `producer_gap` without a name, and nothing
in this build is `not_reachable`. `manifest.json` counts such code in `source_files` (`places_of_lost_code`,
`functions_called_by_code_without_function`). The data-flow queries can't look into such a body. An input function that is
called there still counts as input, but a value that it passes on may be missed. That leaves `unknown` instead of `reachable`.

**Functions that the database has twice.** CodeQL joins a declaration in one file with the body in another by the mangled name.
If the database has no complete mangled name for them, CodeQL keeps two functions: one has the body, and the calls from every
file that only sees the declaration go to the other. The body then looks as if nothing calls it. `functions.same_function` names such pairs, and
`export` writes one function with the body's key, which gets everything that any table says about the declaration. Two functions are
one if they have the same qualified name, template arguments, parameter types (without the `const` or `volatile` of the
parameter itself, which C++ ignores), qualifiers and kind of linkage, and only one key with this text has a body. Static functions
outside a class and everything in an unnamed namespace stay as they are, because each file has its own. If several bodies fit, or
the complete mangled names differ, nothing is joined. Then the calls stay with the declaration, so `export` gives
`callers_not_recorded` to every function with a body that has the plain name (without template arguments) and the number of parameters of such
a declaration with callers (`functions_with_a_declaration_not_joined` in the manifest). A virtual call of one of the two may run what overrides the other. `left_out.declarations_of_functions_with_a_body` counts the pairs. Results of a query pack without this table still convert,
but the export isn't `complete`, so nothing is ruled out.

**Classes with compile errors.** An error in a header can cost a class its base, and then the database doesn't show that a function of the
class overrides another, also if the function's own file has no error. `gaps.faulty_classes` names the members of every class that a
file with errors defines, and of every class derived from one, with the line of that class. Each gets `callers_not_recorded`
(`functions_of_classes_with_errors` in the manifest), unless every error of the file has a place, and none is in the head or a function
declaration of this class. If a compilation failed and no error has a place, every file that it includes counts as one with errors.
Results without this table still convert, but the export isn't `complete`.

**What a virtual call can run.** The rows of a virtual call are the function that it names, unless that is pure virtual, and every
function that overrides it, with three limits that follow from C++:

- The object has a class. A function stays only if some class of the program is, or is derived from, both the class of the object at the
  call and the class of the function. An explicit cast around the object counts. If this leaves nothing, the limit isn't used.
- If the object is a variable of a class type, not a pointer or reference, only the named function can run. The same is true for calls on
  `this` in a constructor or destructor.
- A function of a derived class with the same name and number of parameters, which the database links to no function that it
  overrides, counts as an override. That happens if the database has a class or function more than once.

If the program has no function for a call, for example for an interface of the operating system, the row names the declaration. It has
no body, so it is `unknown`. Classes are compared by their qualified name, which can only join too many.
A call with exactly one row has the kind `virtual_single` in `calls.jsonl` and is certain, also if other calls are on its line.

**Functions without a row.** Every function with a body must have a row in `functions`. If a key with a place appears in another
table only, the export isn't `complete`, and a `producer_gap` names one such function.

**What the database can't show** (`outside.py`). The answers are for the reviewed build, so the build's own compile list
decides about the source files that the database doesn't have. `--compile-list` takes `compile_commands.json` or a text file
with one path per line, may be repeated, and may use the paths of the build container. If the database compiled a file that
no list has, the lists aren't the whole build and count as "no compile list" in this table:

| File without a compiled copy in the database | Effect |
|---|---|
| neither in the compile list nor in the database; Java, Kotlin, C# | `source_file_not_compiled`: not part of this build. It blocks nothing. |
| in the compile list; any C or C++ file if there is no compile list | `callers_not_recorded` for every function that its code names, comments left out |
| a header, while a listed file is missing or there is no compile list | the same |
| assembler, Rust, Go, Swift, D | the same, but only for functions with C linkage and for C++ names in the linker's form |
| in the compile list, but not in the source | `caller_files_missing`: nothing can be ruled out |
| compiled with an error, also in a library | its own row, and `callers_not_recorded` for every function that the code around the errors can call, see below. If the errors have no such place: for every function that the file names. The text comes from the source, or from the archive in the database (`--source-archive`) if the file is outside it. |
| with a type whose size the program computes, in `sizeof`, a cast or `va_arg`, such as `sizeof(int[count()])` | as after a compile error, because the database has no row for the call of `count` |
| one of the last two, but its text is in neither | `caller_files_missing`: nothing can be ruled out |
| any of these whose names have to be read, but nobody can: NUL bytes, or names in an unknown encoding | the same (`files_that_nobody_can_read`). UTF-8, and UTF-16 or UTF-32 with a byte order mark, are read. |

**What a compile error can hide** (`damage.py`). An error costs the expression or declaration that has it, and every expression that uses
the damaged type or variable. The compiler gives no message for such a use, which can be in any file, but the database has an
error expression there, or an expression whose type is made from the error. `gaps.damage` lists all these places, each with the function, class or declaration around it. A function gets
`callers_not_recorded` if that code can call it:

- its name is in that code, or in a macro that the code uses (with every definition of the macro), and the lost code can use what
  the function belongs to: its class, or its namespace. A virtual function also runs for a name of its base class
- the code can call it without its name: constructors, destructors, conversions, operators whose sign is there, suffixes of
  literals, default arguments and member initialisers of a class that it can use; also those of the members and bases. In a
  coroutine also what `co_await`, `co_yield` and `co_return` call, and in `auto [a, b] = ...` the function `get`

A macro or a second name for a namespace can be in any file, and the database doesn't have them. So if there are errors,
every file must be read for them (`macros.py`). The reader only accepts what it knows. All else makes the file unread, and
one unread file gives a `caller_files_missing` gap (`files_with_unknown_macros`), so **nothing in the program is
`not_reachable`**. The gap has the reason. A file is unread if

- its text isn't known, has a NUL byte, or has comments or literals about which compilers can disagree
- it has a form feed, a vertical tab or another control character, a line that ends in a carriage return only, blanks after a
  backslash at the end of a line, or a trigraph (`??/` and `??'` also in a comment)
- it has an unknown directive, `#` or a backslash outside of directives, an unusual macro definition, a backslash in a macro
  outside of literals, a raw string that goes on after a backslash at the end of a line, `/*` in the name of an included file, or
  a line that starts with `import` or `export import`
- `##` can make the word `namespace` in it, from what a statement gives a macro
- it includes a file that the compiler couldn't open, or the compiler stopped early or had an error without a place, so that it
  can have left files out
- it uses the word `namespace` in a way that isn't `namespace a::b {`, `using namespace a` or `namespace a = b::c;`, or a macro
  gives one of the names in it. A macro may be the word itself, as in `#define SPACE inline namespace`, or have `namespace a {`,
  but not `namespace a = b`. If the name is an argument, as in `#define OPEN(x) namespace x {`, every use must give only names
- it is in an unknown code page, and has letters of it in a macro, in another name for a namespace, before a backslash, or in
  any name if it also has templates. Such letters anywhere else change nothing

The macros of the build's command lines count too (`gaps.command_macros`). CodeQL doesn't open a file with arguments (`@name`), so
one such argument has the same effect as an unread file, and so has any other form that can hide a macro, such as
`--define-macro` and `-Wp,`. Arguments from environment variables of the compiler, such as `CL`, aren't in the database at
all, and nothing tells that they are missing.

**What a clean build needs.** The remedy is a new database without compile errors, not a wider reader:

- No compile error in any file that the build compiles, including the headers of libraries. What counts is what CodeQL's own
  compiler front end reports: a build can succeed and still have errors in the database.
- All of them have to go. Fixing some makes fewer places lose code, but as long as one is left, one unread file or argument
  file keeps the gap for the whole program.
- No type whose size the program computes in `sizeof`, a cast or `va_arg`: such a place counts like an error (see the table above).

The export then has `places_of_errors`, `files_with_errors_that_count_whole` and `files_with_unknown_macros` at 0 in
`manifest.json`, and files and arguments that can't be read don't matter any more. This is necessary, but not sufficient: the
export must also be `complete`, have every file of the compile list, and have a root that shows where the program starts. Any other
gap still keeps its own functions `unknown`, for example those that a prebuilt library may call.

Only the lost statement needs classes, operators and templates. The other statements around it are in the database with their
calls, because the compiler goes on after the statement with the error; for these the names are enough. A statement ends at `;` or at
a block. The head of an `if`, a loop or a constructor takes the whole code that belongs to it with it, and an error in a
class takes one member. An error in the name of a declaration also takes the lines before it that belong to it.

`gaps.named_types` says for each name which class a use of it can give, and what else the code needs for that. The search
starts with the names in the lost statement and stops when nothing new comes in:

- a member counts if the code can use its class, and an instance of a template if it can use the classes in its arguments
- the code around a use can be in the class (`place_classes`). That makes the members usable, but an object of the class only
  exists for `this`, for its name, and if the error is in a constructor's head or in the class itself
- where the lost code is an instance of a template, the source has other names for the classes in its arguments, so these
  always count
- a lost `return` makes what the functions around it return
- an operator or conversion that the code can call gives another class (`result_types`), and makes one for each parameter
  (`parameter_types`). A value can be converted only once, so the constructor for that parameter adds no classes of its own
  parameters, unless the lost code has a `{` with values
- of a template with a name from the lost statement, the text counts as lost too, because the database has no instance that only lost
  code would make: its default arguments (`template_heads`), its virtual functions, and its other functions if they are named
- the names in a namespace (`gaps.namespaces`) count if one of its classes is usable, if its name or another name for it is in the
  text, if the file declares it, or if the file or any header has `using namespace` for it. The namespaces around it, and inline
  and unnamed ones in it, count with it. A `using` for a single name makes that name count everywhere

Everything else in the file is as in a file without errors. Some errors can change code that isn't around them. Then the whole text
of the file counts, and the file gets a row of its own, so everything in it is kept (`files_with_errors_that_count_whole`):

- syntax errors, errors of the preprocessor, and a failed `static_assert`
- an error without a place (not one that is only an argument of a class template without any code, like the
  `Checked<sizeof(Failed<false>)>` of many assertion macros: there the declarations with that type are the places), 1,000 or more errors in one compilation (CodeQL stops there), or a compilation that ended early
- a place whose code is not clear: brackets that don't match, `#include` in the middle, coroutines, a file whose text isn't known, or
  a comment, a literal or a letter that isn't ASCII before the place in its line, because then its column can mean another character

`places_of_errors`, `names_at_places_of_errors`, `functions_named_at_places_of_errors` and `functions_called_there_without_name` in the
manifest count the rest. If there are errors and the results are from a query pack without one of these
result sets, the export isn't `complete`, so nothing is `not_reachable`.

One effect leaves no trace in the database: a class that lost a member has another size, so a template argument, constant or
`static_assert` condition computed from `sizeof` of it can choose other code. So can a template that tests
whether the class has the damaged member, and an instance that only lost code uses, if a name in it comes from a
specialisation that nothing else uses. Dropped branches of `if constexpr` are found; another specialisation isn't.

A failed `static_assert` counts whole, although the assertion itself loses no code. If the compiler
accepted the assertion, CodeQL decided its condition differently, for example because it spells a type differently in
`__PRETTY_FUNCTION__`. The same condition can choose a branch or a specialisation, and then the calls of the wrong one are
recorded. Without an assertion nothing shows such a difference.

Code that isn't in the database can also call these, whether or not a file names them: every function with C linkage, also one
that has a caller in the database, because that caller may be unused; and an override whose base method a library calls and
whose class has no known constructor. The database also has no call for some uses of a constructor, a destructor or an
assignment that does nothing: `CItem aItems[4];` runs `CItem() = default` four times without one. So each of these that calls
nothing, or only others that call nothing, counts as well (`special_members_that_call_nothing` in the manifest, and
`special_members_that_call_only_such` of them call another one). And the database never says that a virtual destructor calls
the `operator delete` of its class, or that a `new` whose constructor throws does. So every `operator delete` and
`operator delete[]` of a class counts (`deallocation_functions`), also one with callers, because those may be unused. Each of these
functions gets `callers_not_recorded` with its key. An `operator new` or `operator delete` of the whole program, also those for
arrays, gets it as well, because every library uses the one that the program writes. Nobody has to call the start of a program, so roots never get this gap. Exports are roots, also those that only a `.def` file (Windows) or
`#pragma comment(linker, "/EXPORT:...")` names.

**Libraries that call their own inline functions** (`prebuilt.py`). A library that is linked prebuilt was compiled with its own
headers and with those of other libraries, and the database doesn't have that code. So a function with a body in such a
header, also a free one or a template, gets `callers_not_recorded` with its key, whatever the database says about its callers.

*Is there such a library?* Yes, if the program calls a function that has no body, or takes the address of one that isn't
virtual. A virtual call counts if it has no other target. Code that the database lost, or a listed file that it doesn't have,
uses every such function that it can name or call. A destructor, an assignment, a comparison and a default, copy or move
constructor don't count, because they may be `= default`. These are no body of the function:

- one that only its own file knows (`static`, or in an unnamed namespace), and a C++ function for a C one, or the other way
  round (`gaps.linkages`)
- a C++ function whose types aren't the same in the whole signature: `init(int)` of the program for `init(net::Ctx *)`
- the template, or another instance, for an explicit instance that is only declared

A C function that an assembler file of the build's own compile list defines has its body there (`name PROC`, or a label
with `.globl`). A file with conditions or macros proves nothing, and neither does a `.weak` name or what follows `END`.

*Which headers can it have?* All of them, except those that provably are the program's: a compiled file lies in the same folder,
or a compiled file has the body of a member function of one of the header's classes (`gaps.member_definitions`). That proof doesn't
count for these headers:

- each with a declaration of a function whose body the database doesn't have, used or not (`gaps.undefined`). A pure
  virtual, defaulted or deleted function, and a private one that copies or moves its class, don't count, and an instance has
  the body of its template. But a pure virtual destructor counts, because every derived object runs it, and an explicit
  specialization needs a body of its own. A template that nothing instantiates has its body although the database has no
  code for it. Only a member that is declared `inline` and never defined can't be told from one with a body, so it doesn't
  count, and that can leave a function `not_reachable`. It is the same for an unused member of a class template that has
  instances
- every file that declares the used function (`gaps.declared_in`), and the other headers in its folder
- all headers in the largest folder around it that has no compiled file, not even further down
- what a header of the last two kinds includes, directly or not (`gaps.includes`)

A source file that only headers include counts as a header. A member of the same class as the used function counts wherever its
header is.

*What can it call besides?* A function that the program writes for it: one with its body anywhere in the program that a header of
the library declares (`gaps.declared_in`), such as a callback with a fixed name. Here a header is one of the library's if it is
in that list. If the database didn't join the declaration with a body, every body with the same name and
number of parameters counts. If the header only declares a template, that is every body the program writes for some arguments
of it, matched by the name without template arguments, and every instance of a body that the program has for the template. `functions_written_for_these_libraries` in the manifest counts these functions and the
`operator new` and `operator delete` above.

An instance of a template with a type of the program gets no gap, because the library can't have made it. The type has to be in
the written-out template arguments, and every file that declares a class with its name has to be the program's
(`gaps.class_declarations`). A function's own name has no namespaces in its arguments, so it proves nothing. The library can
still have another instance of the same lines. So each template gets one more function without a body and with the gap, and
the answer for a line of the template includes it. `functions_of_libraries_without_code`, `headers_of_these_libraries`,
`functions_that_these_libraries_may_call` and `templates_that_these_libraries_may_use` in the manifest count all this. Without one
of these six result sets the export isn't `complete`.

A `no_other_callers` row for every binary lifts this gap like any other. If the library is a shared one, the list of binaries
has to have it too, because it holds its own copy of the function.

Nearly every program uses the C library, so nearly every program has such a library. A header of the program with only inline
code, and no compiled file beside it, then leaves its functions `unknown`: nothing in the database tells it from a header
of a library.

What the program compiles counts as its own. So these can still be `not_reachable` although a library calls them: a function in a
file that the program compiles from the source of a library, if a prebuilt library was built with the same file; one in a header
of a library that was copied into a folder with compiled files of the program, if all that the header declares without a body is
pure virtual (but no destructor), or private and copies or moves its class, or an `inline` member of a class template that
nothing uses, or a free function template that is declared `inline` and never defined; and one in a header beside compiled files that only a header of the first kind in the list above includes.

Left out, with the number in `left_out`: unresolved calls in a template that is never instantiated, and calls through a
pointer that a library filled.

**Code that never runs** (`CompileTime.qll`). The operands of `noexcept(...)`, `decltype`, `sizeof`, `alignof` and
`static_assert`, those of `typeid` for a type without virtual functions, and `requires` have no rows in `calls`,
`pointer_calls` and `gaps`. A function that is only named there has no caller. Where the language or the database leaves a
doubt, the row stays: `sizeof` and `decltype` of an expression whose type has a size that the program computes, `typeid` of a
class that has virtual functions or no definition, and the body of a lambda. Template arguments, conditions of
`if constexpr` and the values of `constexpr` variables also stay.

`compile_time` in the manifest counts the rows by what they are part of and by kind: `left_out`, `kept`, and
`outside_functions` for expressions that no function has. A `null` there means that the results are from a version of the
pack that didn't count. Results of such a version with the same version of the keys stay valid. Their extra rows only add
callers. To lose those rows, only `calls` has to run again, then `export` and `load`. `gaps` has to run again only for the
gap of `sizeof(int[count()])` above.

`appsec_review.reachability.export.load_export(directory, store, build=...)` reads the export and is the only place that knows
its format. The directory holds `manifest.json` and one JSON-lines file per table. The manifest has `database_sha256`, `key_version`, `complete` (see above; it covers the calls and functions, not the
data flow) and `finished`: which of `inputs`, `input_returned`, `input_parameters` and `pointer_targets` (the
`function_pointer` rows) ran to the end. **What isn't in `finished` counts as partial**, or as missing if there is no file,
and becomes a gap. A row is an object with the names below, or a list in this order:

| File | Columns | Becomes |
|---|---|---|
| `functions.jsonl` | `key`, `name`, `path`, `start_line`, `end_line`, `has_body`; optional `is_virtual`, `parameters`, `variadic`, `signature`, `generated`, `column`, `full_name` | functions. The store doesn't keep the last two. |
| `calls.jsonl` | `caller`, `callee`, `kind`, `path`, `line`, `target_text`; optional `arguments` | `direct`: `direct_call`; `virtual`: `virtual_call_by_site`; `virtual_single`: `virtual_call_single`; `function_pointer`: `pointer_call`; `lambda`, `address_taken`: `address_taken`; `thread_start`: `thread_start`; `callback`: `callback`; `shared_code`: `virtual_call` to the shared code and `input_returned_possible` back; `possible_call`: `virtual_call`; `unresolved_pointer`, `_virtual`, `_thread`, `_template`: unresolved call of that kind; `unresolved` or an empty callee: unresolved call |
| `roots.jsonl` | `function`, `kind`, `path`, `line` | roots; `winmain` is `main`, `dllmain` is `entry_point`, `static_initializer` is `static_initialiser` |
| `inputs.jsonl` | `function`, `source`, `api`, `argument`, `path`, `line` | `untrusted_input` with `call_path` for network, pipe or IPC, and file; `local_input` for command line and environment. `untrusted_sources` changes that. |
| `input_returned.jsonl` | `function`, `output`, `source`, `path`, `line` | outputs. `output` is `return`, a parameter index or a member name |
| `input_parameters.jsonl` | `function`, `parameter`, `source` | `untrusted_input` with `data_flow` |
| `gaps.jsonl` | `kind`, `path`, `reason`; optional `name`, `function`, `line` | gaps; an unknown kind becomes `producer_gap` |
| `build_files.jsonl` (optional) | `path` | every file of the build, also one without a function |

A row for a member gives the gap `input_facts_missing`, because the format doesn't say who reads the member. Any
other missing file is an error.

`column` and `full_name` are there for functions with a body, to compare them with a linked binary. `column` is where the
function starts in `start_line`; for a lambda, that is its parameter list, or its body if it has none. It is empty if the row
and the key are about different definitions of the function. `full_name` is the name with all template arguments, parameter
types and enclosing functions, without the place. The linker's name of a function isn't in the export, because a finished
database only has a number for it and no text.

### Functions that the operator listed

In a large program, the path from `recv` to the message handlers often breaks at a queue, a callback or a table. The
host's private list names such handlers ([format](../../src/appsec_review/config/declared_entry_points.py)).
`appsec_review.reachability.declared` turns it into roots:

```python
found = declared_roots(entries, functions, windows_paths=True)   # functions: the Function rows with their full names
builder.add_roots(found.roots)
builder.add_gaps(found.gaps())
```

| Entry | Root | Answer for what the function calls |
|---|---|---|
| certain | `untrusted_input`, basis `call_path`, source `network` | `reachable` |
| `certain = false`, or `sender = "local_user"` | `local_input` | `unknown` with `input_path_not_shown`, unless something else proves more |

`detail` says who declared it, the sender and the parameter:
`declared by the operator; sender: logged_in_user; parameter: the object itself`. Names match from the end in whole
`::` parts, so `Basket::Read` also matches `shop::Basket<int>::Read(int)`, but not `MyBasket::Read`. Only functions
with a body become roots.

`found.problems` lists every entry that didn't work out, with the reason:

| Reason | Roots |
|---|---|
| `no_such_function`, `only_declared` | none |
| `file_not_in_build` | none. This is no gap of the store, because another build may have the file. The caller has to look for entries that have this reason in every build. |
| `too_many_matches`: more than 5000 definitions | all of them, as `local_input` |
| `overload_not_known`: `parameter` is a name, several functions of the name are in the file, and `parameter_type` is missing | those, as `local_input` |
| `parameter_type_not_checked`: the name of the function in the store has no parameter list | those, as `local_input` |

So an export should give names with their parameter types: `shop::PlaceOrder::Execute(const shop::Customer &)`.

`load --declared FILE` does this for one build. `FILE` is a TOML file with the `[declared_entry_points]` table of the private
list, and `declared_problems` in the output has the entries that didn't work out.

### Evidence from binaries

Another tool can read the linked binaries of a build with their debug symbols, and find calls and callers that the source
analysis couldn't. `load` puts these facts into the same store, so every answer uses them.
[`binary-evidence`](binary-evidence.md) writes such a file from the index of a Windows binary.

```text
python -m appsec_review.reachability load --export EXPORT --build server --output STORE \
    --evidence server.jsonl --evidence plugin.jsonl \
    --binary-of-build SHA256_OF_SERVER --binary-of-build SHA256_OF_PLUGIN
```

**What evidence may do.** It adds calls: a `proven` one is certain (`binary_direct_call`) like a call in the source, any other is
possible (`binary_call`). So a function can become `reachable` by it. A certain call says that it happens, not that input comes back
from it, and a binary doesn't show that. So the caller gets the input back only by assumption (`input_returned_assumed`), as with a call in the source. It closes an open call or lifts a function's
`callers_not_recorded` only if every binary of the build proves it. If a binary has a caller of a function that nobody can name,
the function gets a gap. If a binary has a call through a pointer that the export lacks, the caller gets an open call. If the file doesn't say that it lists those calls, the store gets a gap. Evidence never removes a call of the export. If two sources
disagree, all their calls stay, the open call or the gap stays too, and the summary counts it.
The tool is trusted to be honest about what it doesn't know: a row that says `complete` and isn't can't be detected in general.

#### Format

One file per binary, `appsec-review/program-evidence/1`, one JSON object per line. Function keys are those in the export's
`functions`. An example for a small server:

```jsonl
{"schema": "appsec-review/program-evidence/1", "build": "server", "key_version": "k2", "database_sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", "tool": "example-reader", "tool_version": "1.0", "binary": "bin/server", "binary_sha256": "1111111111111111111111111111111111111111111111111111111111111111", "symbols_sha256": "2222222222222222222222222222222222222222222222222222222222222222", "open_calls_listed": true}
{"kind": "target_set", "set": "void (Message *)", "targets": ["k2|src/chat.cpp:10:6:on_chat(Message *)", "k2|src/move.cpp:12:6:on_move(Message *)"]}
{"kind": "call_targets", "caller": "k2|src/net.cpp:40:6:dispatch(Message *)", "path": "src/net.cpp", "line": 52, "target_set": "void (Message *)", "complete": true, "certainty": "candidate", "basis": "address-taken functions of this type"}
{"kind": "call_targets", "caller": "k2|src/timer.cpp:8:6:tick()", "path": "src/timer.cpp", "line": 11, "targets": ["k2|src/timer.cpp:20:6:save()"], "complete": true, "certainty": "proven", "basis": "the pointer has one constant value"}
{"kind": "call_targets", "caller": "k2|src/timer.cpp:8:6:tick()", "path": "src/timer.cpp", "line": 14, "targets": ["k2|src/timer.cpp:30:6:log()"], "complete": false, "certainty": "candidate", "basis": "values found in one caller"}
{"kind": "no_other_callers", "function": "k2|src/admin.cpp:5:6:reset(int)", "references": ["k2|src/admin.cpp:30:6:admin_menu()"], "inlined_at": [], "without_key": 0, "image_gaps": 0, "basis": "all references to the function's address"}
{"kind": "not_in_binary", "function": "k2|src/old.cpp:3:6:unused()", "inlined_at": null, "basis": "no symbol"}
{"kind": "open_call", "caller": "k2|src/net.cpp:40:6:dispatch(Message *)", "calls": 2, "basis": "calls through a pointer that the export doesn't have"}
{"kind": "open_calls_without_caller", "calls": 5, "basis": "calls through a pointer in a library"}
{"kind": "end", "rows": 8}
```

Every field is required, except for `shared_libraries` and `open_calls_listed` in the header. No other field is allowed.

| Row | Meaning |
|---|---|
| header, the first line | `build` as given to `load`; `key_version` and `database_sha256` as in the export's manifest; `binary_sha256` and `symbols_sha256` in lower case, `symbols_sha256` may be `null`. `shared_libraries` may be left out: the names of all shared libraries that the binary loads. `open_calls_listed` may be left out: `true` if the file has a row for every open call, see below |
| `target_set` | a list that several `call_targets` rows share. It must come before them. `set` is a text or a whole number. |
| `call_targets` | the functions that calls through a pointer or virtual calls at this caller, `path` and `line` may run: `targets`, or `target_set` with the name of a set |
| `no_other_callers` | `references`: every function in the binary that calls this function or takes its address. `without_key`: how many references belong to no function with a key, such as one in a table or a vtable. `image_gaps`: how many parts of the binary couldn't be read. `inlined_at`: the functions that hold a copy of its code, `null` if that isn't known |
| `not_in_binary` | the binary has no code of its own for this function. The functions in `inlined_at` hold a copy of it, so they become possible callers. The row closes and lifts nothing. |
| `open_call` | the caller has, or may have, this many calls (`calls`, at least 1) whose target isn't known and that the export doesn't have as open calls. They have no place, so nothing closes them |
| `open_calls_without_caller` | the binary has this many such calls (`calls`, at least 1) in code that is, or may be, no function of the export. Nothing closes them either |
| `end`, the last line | how many rows are between the header and this one, so that a file that was cut off is noticed |

`complete: true` says that the list has every function that *any* call through a pointer on that line of that caller can run,
in the whole process. If a target has no key, the row must say `complete: false`. `certainty` is `proven` if
**each** of the targets is run from there: by a direct call, or because the pointer has this value on some path. It is
`candidate` if they only fit, or if only one of several is right and the tool can't say which. **Candidates never close a call**, whatever `complete` says: a
list by type leaves out a function of another type that a cast put into the pointer.

**A tool must write `open_call` for every call through a pointer that it sees and the export doesn't record**, whether it knows a
target or not, and for every function that may be the caller. If the caller may also be a function that the export doesn't have, the call counts in an
`open_calls_without_caller` row too. The same goes for a direct call without a known target, and for
every jump that may leave its function to a place that the tool can't tell, such as one through a table that isn't proven to stay in it. `load` can't
notice that such a row is missing: a `call_targets` row at a place without an open call only adds its targets. So the header has
`"open_calls_listed": true` if the tool did this. If it is missing or `false`, as in files from before these rows, the store gets the
gap `open_calls_not_listed`: nothing that isn't found is `not_reachable`, for the program and for pairs. A warning names the binary.
Convert its index again.

`basis` names the method, not the place: at most 500 characters, and at most 1,000 different texts per file.

#### The binaries of a build

`--binary-of-build` names every binary that the build consists of, by its SHA-256. **Without this list nothing is
closed or lifted**, because nobody knows whether another binary calls the function. With it:

- each binary needs a file. If one is missing, nothing is closed or lifted, and a warning says which one. A file for a binary
  that the list doesn't have is refused.
- each binary needs its own row for the function or the call. A binary that doesn't have the function says so with
  `"references": []` in a `no_other_callers` row, and one that doesn't have the call with `"targets": []` and `"complete": true`.
  `not_in_binary` isn't enough: other code of that binary may still refer to the function.
- a pointer can come from another binary. If two binaries give lists that differ, the call stays open with the targets of both.

The list is the operator's statement. A plugin that isn't on it, or that is loaded later, isn't covered.

#### What is refused and what is counted

`load` stops with the file and line, and writes no store, if a file could be about something else or could hide a row:

- another schema, build, key version (such as `k1`) or database; an export that doesn't say its key version
- a line that isn't JSON; an unknown kind of row; a missing, unknown, repeated or wrongly typed field
- a set that is used before it is defined, or defined twice; no `end` row or a wrong number in it
- two files for one binary; a file for a binary that isn't on the list; the list without any file

A store that an older version of the code loaded with evidence may lack the gap for callers without a name. Opening it is
refused; load the export and the evidence again. Stores without evidence aren't affected.

It counts the rest and goes on with less:

| Case | Effect | Count |
|---|---|---|
| the function of a row isn't in the export | the row is ignored | `rows_ignored` |
| the caller of a call isn't in the export | no call is added; each target gets the gap `caller_not_named_in_binary` | `rows_ignored` and `functions_with_unnamed_callers` |
| a target, a reference or a function in `inlined_at` isn't in the export | the others are added; nothing is closed or lifted | `unknown_keys` |
| the export has no open call at that place | the calls are added | `call_rows_without_open_call` |
| the caller of an `open_call` isn't in the export | its calls count as `open_calls_without_caller` | `rows_ignored` and `open_calls_without_caller` |
| the function has no such gap | the calls are added | `functions_without_that_gap` |
| the binaries may have callers of the function without a name | the function gets that gap | `functions_with_unnamed_callers`, by what says so |
| the row or the rows of all binaries don't prove enough | the calls are added; the call or gap stays | `open_calls_left_open` and `gaps_kept`, by the first reason that applies |

| Reason for an open call | Meaning |
|---|---|
| `several_open_calls` | more than one open call on the line, so nobody knows which one the row is about |
| `not_a_pointer_or_virtual_call` | the start of a thread, or a call in a template |
| `complete_lists_differ` | two complete lists aren't the same. This is a disagreement. |
| `not_complete`, `unknown_target`, `candidate` | see above |
| `binaries_not_listed`, `binary_without_row` | see above |
| `no_targets` | every list is empty |
| `source_call_not_listed` | the export has a target for a pointer call on this line that isn't in the list. This is a disagreement. |
| `other_calls_on_the_line` | the export has a virtual call on this line that it did resolve |

| Reason for a gap | Meaning |
|---|---|
| `listed_twice` | a file has two rows for the function |
| `without_key`, `image_gaps` | the number isn't 0 |
| `unknown_reference`, `inlined_copies_unknown` | a key isn't in the export; `inlined_at` is `null` |
| `binaries_not_listed`, `binary_without_row` | see above |
| `inlined_copies_differ` | a `not_in_binary` row of the same file has other functions in `inlined_at`. This is a disagreement. |
| `source_call_not_referenced` | the export has a function that calls this one or takes its address, and no binary has it in `references` or `inlined_at`. A `call_targets` row doesn't make up for that. This is a disagreement. Code that the optimizer removed looks the same, so the gap stays then too. |
| `target_without_reference` | a `call_targets` row lists the function as a target, but nothing refers to it. This is a disagreement. |
| `shared_libraries_not_listed` | only for a function in a header of a library: a header has no `shared_libraries`, or one of them has no evidence. The library has its own copies of such a function, and its own calls. |
| `unknown_caller` | a `call_targets` row lists the function as a target, and its caller isn't in the export |

#### Callers without a name

A function can have a caller in a binary that nobody can name: the export doesn't have the caller, or the tool found no key for it.
Such a function gets the gap `caller_not_named_in_binary`. It and what it calls become `unknown` instead of `not_reachable`, with
or without `--binary-of-build`. These things give the gap:

| What | From |
|---|---|
| `unknown_caller`, `unknown_caller_candidate` | a proven or candidate `call_targets` row whose caller isn't in the export; each target gets the gap |
| `unknown_reference`, `unknown_copy` | a key in `references` or `inlined_at` that isn't in the export |
| `without_key` | references without a key. Not for a virtual function, see below. |
| `image_gaps`, `inlined_copies_unknown` | a `no_other_callers` row with unread parts, or with `inlined_at: null`. They show no caller but can't rule one out. Not for a virtual function. |

A function has one such gap, however many rows and binaries say so. Its `detail` starts with the build and the number of references,
calls and copies without a name, and then lists each binary with its counts. A call that a tool lists as a call and as a
reference counts twice.

The vtable refers to every virtual function, so `without_key` is rarely 0 for one. That is no caller, and the gap isn't needed: a
virtual function that nothing leads to is `unknown` in the program anyway, because a library may call it. The format doesn't say
whether a reference without a key is code or data. A tool that knows that it is code should put a key for that code in
`references`, even if the export doesn't have it. That gives the gap for a virtual function too, which matters for
[pairs](#pairs), where a virtual function isn't always open.

#### In the store and in answers

A closed call isn't in `unresolved` any more. It is in `closed_calls`, and its targets are the only functions that it may run.
Other calls of the same function or type stay as they were. A target set is stored once, and each call that uses it is one row in
`set_calls`, so calls and targets are never multiplied. Only a proven call with a set of at most 64 targets gets a row for each
target, because it is certain; one with a larger set stays possible. The gaps stay in `gaps`, and `lifted_gaps` says which functions they no
longer count for.

Each of these has a `via` that names its source, such as
`bin/server sha256 1111... (example-reader 1.0), candidate: address-taken functions of this type`. After the bracket comes
`proven`, `candidate`, `reference`, `inlined copy` or `not in the binary`. The export's calls always stay. If the export
has a call from the same function to the same target, the binary's isn't added when the export's is certain. A `binary_call`
isn't added either when the export's is in the same place, or when the binary has only a reference and the export takes the
address there. Otherwise both stay, and a question to a
model about the pair names both.

Both kinds are used last: a path has one only if no path of the same strength does
without, and `binary_edges` in the answer counts them. `callers_known_from` cites the evidence that lifted the
gap of the function itself. `not_reachable` can also rest on calls and gaps of other functions that evidence closed, so a report
that cites it should add the store's `evidence` summary.

`summary` prints that as `evidence`: the binaries with their hashes and tool, `binaries_of_build`, `rows_used`, `edges_added`
(calls that the export doesn't have), `calls_with_target_set`, `open_calls_closed`, `open_calls_added` (calls in
`open_call` rows; the store keeps one per caller), `open_calls_added_by_basis` (the same by the text of the row), `open_calls_without_caller` (calls in code that may be
no function of the export), `gaps_lifted`, `disagreements`, the counts above, `by_source` (what each `via` changed) and `warnings`.

#### What a binary can't prove

- **Folded functions.** A linker may keep one copy of functions with the same code. A reference to that address may
  mean any of them. The tool must list it for each of them, and for a call give all of their keys.
- **Inlined copies.** They run without a call and leave no reference. Only debug symbols show them, and not always. Without them
  `inlined_at` must be `null`.
- **Tail calls.** A call at the end of a function can be a jump, and the caller is missing from a call stack. Jumps out of a
  function count as references.
- **Jump stubs.** Incremental linking, import tables and long branches put a jump in between. The tool must follow it: a
  reference to the stub is one to the function.
- **Patched and exported entries.** An exported function, a hook, a hot patch or a lookup by name at run time (`GetProcAddress`,
  `dlsym`) needs no reference in any binary. An exported function counts in `without_key`. The rest can't be seen.
- **Data.** An address in a table, a vtable or relocation belongs to no function, so it counts in `without_key`.
- **Computed addresses and unread parts.** Code that couldn't be told from data, or that is unpacked or generated at run time,
  counts in `image_gaps`.
- **Another build.** Other options, versions or platforms can have other calls. The facts are about these files only.

## Answers: for consumers

```python
from appsec_review.reachability import query, query_pairs

metrics = query([server_store, client_store], items, output_path, cache=cache_directory, progress=None)
metrics = query_pairs([server_store, client_store], pairs, output_path, progress=None)
```

`items` is any iterable of `{"item": "<id>", "function": "<key>"}` or `{"item": "<id>", "path": "...", "line": 12}`. If
an item has both, the key is used, and path and line only if the key isn't in the build. The output has one JSON line
per item, in the order of the input. No item is ever left out.

```json
{
  "schema": "appsec-review/reachability-answer/1",
  "core_version": "reachability-core/1",
  "item": "lead-17",
  "result": "reachable",
  "basis": "call_path",
  "reasons": [],
  "reachable_in": ["server"],
  "meaning": "Control reaches this function from code that handles untrusted input. This does not prove that the bytes arrive unchanged.",
  "builds": [
    {
      "build": "server",
      "program_sha256": "...",
      "result": "reachable",
      "basis": "call_path",
      "reasons": [],
      "function": {"key": "k3", "name": "parse", "path": "net/parse.cpp", "start_line": 40, "end_line": 90},
      "matched": {"reachable": 1, "unknown": 0, "not_reachable": 0},
      "root": {"kind": "untrusted_input", "basis": "call_path", "source": "network", "detail": "recv", "path": "net/io.cpp", "line": 12},
      "path": [
        {"key": "k1", "name": "on_packet", "path": "net/io.cpp", "line": 8, "edge": null, "certain": null, "via": null, "call_path": null, "call_line": null},
        {"key": "k3", "name": "parse", "path": "net/parse.cpp", "line": 40, "edge": "direct_call", "certain": true, "via": null, "call_path": "net/io.cpp", "call_line": 15}
      ],
      "possible_edges": 0,
      "assumed_returns": 0,
      "binary_edges": 0,
      "callers_known_from": []
    }
  ]
}
```

- `path` runs from the root to the function. `edge`, `certain`, `via`, `call_path` and `call_line` describe the step into that
  function. For `input_returned_assumed` the line is where the function calls the one before it.
- `binary_edges` counts the calls on the path that only a linked binary shows; if it is 0, the source shows every step.
  `callers_known_from` cites the [evidence](#evidence-from-binaries) that every caller of the function is known.
- **Every `unknown` has its best path** if one exists. For `input_path_not_shown` it starts at a program root, for
  `caller_not_covered` at the function with the gap (root kind `coverage_gap`). `path` and `root` are `null` if nothing leads
  to the function.
- **Several builds**: `reachable` in one build is `reachable`, and `reachable_in` names the builds. Otherwise one `unknown`
  makes the answer `unknown`. A build that doesn't have the code (`source_file_not_compiled`, `function_without_body`,
  `file_not_in_program`), or has no function at that line (`line_not_in_a_function`, `compiled_file_without_function`), doesn't
  count if another build has it.
- **Code that no build has**: the answer is `unknown` with `in_no_build: true`, and `meaning` says that nothing was checked
  and that this doesn't make the place safe. The metrics count these items as `in_no_build`. A header that was compiled but has
  no function gets the same answer from a store without the list of its build's files. The review holds an item only if every build
  says `source_file_not_compiled` for its C or C++ file (`file_not_built`, below).
- **A line outside every function**, such as a macro or a table: the file is in the build, so `in_no_build` isn't set. The
  answer is `unknown` with `line_not_in_a_function`, and `meaning` says that this doesn't make the place safe either.
- **A file without any function**, such as a header with only macros: if the store has the list of all files of its build
  (`build_files`), the reason is `compiled_file_without_function`, and the place is treated like a line outside every function.
  If no build has the path in its list, the reason is `path_unknown_to_every_build`: the file isn't compiled, or the builds
  write its path differently. A store without the list, made by an older version or from an unfinished query `gaps`, can't tell
  these apart and says `file_not_in_program`, as before.
- **The line of a type**: the compiler writes constructors, destructors and assignments that carry the line of their class.
  An unused copy constructor says nothing about a finding on the class. So a line that holds nothing but one-line members of
  this kind also gets `line_not_in_a_function`, unless the store says that one of them was written by hand (`generated`). An
  item that names such a function by its key gets that function's answer.
- **Path and line**: the innermost function that holds the line. On the first and last line of a lambda or a function of a local
  class, a finding may be about it or about the function around it, so both count. Template instances of one function count as that
  function, and the best answer is given. If different functions are there, for example from a macro, and their answers differ,
  the answer is `unknown` with `several_functions_match`. `matched` counts them.

### Judgments

`query(..., judgments={program_sha256: Judgments(returns, calls, gaps)})` takes what a model said about possible steps:
`returns` says for a function whether it hands its input on, `calls` says for a pair of functions whether the first can
call the second, and `gaps` says for a function whether a caller that isn't recorded may give it untrusted input. These are judgments and never proof:

- an item that is reached with a confirmed step has the basis `model_judged`, which ranks below `call_path`. Each step
  on its path has one more field, `judged`: `true`, `false`, or `null` for a certain step and a step without an answer.
- a step that was ruled out is no longer used to reach a function. A function that has no other way in is `unknown`
  with the reason `ruled_out_by_model`. It never becomes `not_reachable`.
- a no about a gap closes that way into the function, and only that one. A yes changes nothing: the way was open.
- a certain step can't be ruled out, and no judgment makes up for an incomplete export.

The hash of the judgments is part of the name and the content of the cached sweep.

### Questions to a model

The questions are off by default (`enabled = false`). On two large C/C++ targets a no removed almost no high or critical
issue, and some of the noes were wrong. Items that stay `unknown` go on to the review. The rest of this section describes the
step when it is on.

`appsec_review.review.reach_judgments.judge_reachability` asks a small model about the items that stay `unknown`. It
takes the program stores and the items in scope, runs the queries itself, and writes one decision per item. It works in
rounds:

1. For each unknown item, find the first step on its best path that nobody proved. Many items share such a step, so it is
   asked about once. The question is either "does this function hand untrusted input on, and through what?" or "can this
   call happen?". It shows the functions' source, where the input comes from, and the source that decides the step (see
   "What decides an answer is shown"). Steps that most items wait for go first.
   An item that an incomplete export keeps in, that no build has, or that is outside every function stays in scope whatever
   the answer, so a step that only such items wait for isn't asked about; `steps_only_for_items_with_gaps` counts these
   steps. The last two kinds get a question of their own afterwards (see "Issues outside functions"), except for an item in a
   C or C++ file that every build records as not compiled: that one is held (`file_not_built`, below). An item of a type that
   input doesn't decide, or on a line that isn't confirmed, stays in scope in the same way (see "Items that no answer is
   about").
2. Give the answers to the core as judgments and sweep again. A yes about a function makes its callers the next step.
3. When no such step is left, ask about the gaps: "may a caller that isn't recorded give this function untrusted input?" It
   shows each file and line where a call may be missing, and the code around it. Functions with exactly the same places
   share one question. These questions are only asked if there are no more of them than items that wait for them;
   otherwise the next question shows the same places with less effort. A place without a line, or whose source can't be
   read, can't be shown, so that gap isn't asked about.
4. An item that is still unknown gets one question about its own function. It shows every caller, the places where a
   caller may be missing, whether code outside the program may call it, and every call through an unknown pointer that fits.
   A no must hold for all of them. If they don't all fit into one request, the question is asked in parts (below). If one
   can't be shown, the item isn't asked about and stays in scope with the status `evidence_shortened`. The same holds if the
   list of callers may be incomplete (see "Callers outside the builds"). Source on the way to the caller that doesn't fit is named
   in `source_not_shown_of`. There is no limit on rounds or questions.
   If evidence was missing for an open step that input may come through to the item, a no about the item doesn't count: what a
   model says about the item's own function can't make up for that. The question says so (`about_open_steps`) and lists at the
   step what wasn't shown (`undecided_because_not_shown`). A yes counts. After any other answer the item stays `unknown`, with
   `evidence_shortened` as the first reason.
   "May come through" covers all that the analysis assumes behind such a step: recorded calls and returns; input that a function
   gives back to its callers, and they to theirs, at any depth; calls through an unknown pointer that fit; and overrides and
   callbacks that a library function without source may run. Not covered is input that gets to the item through stored data (reason
   `input_path_not_shown`): that belongs to the question about the item.

A `yes` or `no` must cite a line that was shown and isn't empty, or it counts as `cannot_tell`. A `no` counts only if the
source was shown whole and a second request, which doesn't mention the first one, also says `no`. For a question in parts
that holds for every part. If the model can't be
reached, the budget is spent or an answer is invalid, the items that wait stay `unknown` and in scope; the summary counts
them in `unanswered`. The same holds, with the cause `stopped`, if the caller's time is over (`stop`): no question starts
after that. Answers are stored by the content of the question, so a restart doesn't pay for them again.

A question's text is made once to plan it (id, hashes, token count) and dropped. It is made again when a model slot is
free, and dropped with the answer, which goes to a temporary file beside the output. So at most slots × `batch_size`
questions are in memory with their text, however many items wait. If the source changed in between, the question isn't
asked (`source_unreadable`) and its items stay in scope.

**What decides an answer is shown.** The program store and the source index often have what a step depends on, so a question
shows it from the start:

- "Does this function hand input on?": the functions of the same file that it calls, and each variable that it uses and doesn't
  declare, with every line in the source that names the variable. What a macro in it uses is looked up, too.
- "Can this call happen?": the functions that the call line or the place where the address is taken passes the pointer to,
  with what they call in the same file, and the variables and members that the pointer goes through, with every line that
  names them.

If the answer is still `cannot_tell`, the names in its reason are looked up in all stores and in the source index: a function's
body, who runs that function, or every line that names a variable, member, type or macro. If that gives something that wasn't
shown, the question is asked again with it (`also_shown`), and so on until an answer names nothing new. A question about an item
or a gap is only asked again if everything that its answer named was found, because otherwise a no couldn't count. The other two
are also asked again with a part of it, and then only a yes counts.

**What a no needs.** A no counts only if nothing that belongs to the evidence is missing. This holds for what is shown from the
start and for what is looked up later:

- Source lines are shown whole, however long they are. A line that no request can hold ends in `...[line cut]`, and the block says so.
- All ways in, callers and places are listed as far as they fit. What doesn't fit is counted (`left_out`), and the question says
  that there are more.
- If the answer names `A::f`, a function `f` of another class isn't taken for it. Functions of that name without source are
  listed in `without_source`, unless their declaration shows that they are pure virtual.
- "Every line that names a variable" means every file that may hold code. Only files with a known ending for documents or data are
  left out. If a file can't be read, the list isn't complete.
- Every name that the function or the call line uses is shown or listed in `not_shown`. Not listed are its own local variables,
  the function itself, and names of the standard library that the source doesn't define. If a name is both a type or
  macro and a variable, its lines count, not only the definition. A variable whose declaration isn't clear, a name that only a
  header of the system has, and a member of an object are listed: other code can set them under another name.
- Code can also change a variable without its name on that line. So each mention of a variable counts as handed on, and is listed in
  `may_also_change_it`, unless it is one of a short list of plain uses: the value in a calculation, comparison, condition or index,
  a copy to a number, the variable set by the line itself, an argument whose declared type is a value or `const`,
  and a few functions and methods of the standard library. A `const` method of the source isn't one of them, because it can
  change `mutable` members and what its object points at. A function counts as one of the standard
  library only if the source has none with its name, and a method only if the variable is declared with a type of `std`. A form that
  the check doesn't know counts as handed on (`reach_judgment_writes.py`). A no doesn't count while anything is listed there, also
  if the source of the function that gets the variable is shown.
- An object can give itself away where it is declared, such as one that registers itself in its constructor. So a variable is
  listed with the line of its declaration unless its type is plain: a number, a pointer, an `enum`, a `struct` that has only
  variables of plain types and no base, constructor or method, a `typedef` or `using` of one of these, or a type of `std` that
  owns its value, such as `std::string` or `std::vector<int>`. A `struct` isn't plain if a default value in it has `(`, `this` or
  `&`. A `std` container is only plain if it holds numbers, enums or other plain types of `std`, because a pointer in it, or in a
  `struct` that it holds, refers to something else. The same goes for `std::string_view`, `std::span`, smart pointers and
  iterators. If the source doesn't show what a type is, it isn't plain. This also holds for `const`
  objects and for `static` variables of the function (`reach_judgment_types.py`).
- The functions that the main source calls are shown if they fit, also those of other files, or listed in `not_shown`. Common
  functions of the C library, such as `strlen`, aren't listed if the source has none with the name.
- If the code calls a type by its name, as in `CCheck(4)`, the type is listed unless it is plain: its constructor, destructor and
  conversions can run without their name.

Two limits remain, and the summary of each run names them in `limits`. What a called function uses itself, such as a global
variable, is only looked up if a model names it. A constructor, destructor, operator or conversion that runs without a name in
the source is only listed for a type that is called by its name, so not for `CLock lock(mutex);` or `a + b`.

If one of these isn't met, a no about a step ends as `evidence_shortened`. A question about an item or a gap isn't asked at all if
its own evidence is incomplete; if only a step on the way to the item lacked evidence, it is asked for a possible yes (step 4 above).
The judgments file has `looked_up`, `not_shown` with the reason for each name that couldn't be shown, `local` for names that are
local variables of shown code and so weren't looked up, and `left_out`.

**Callers outside the builds.** The stores only know the callers in files that were compiled. So the question about an item also
searches the source index for the function's name in the files that no build has, or that a store names only because of a
gap. It also searches the parts of compiled files that `#if` may have left out. The lines found are shown as
`named_outside_the_build`. Only a line that is clearly a comment or a declaration is dropped. The lines are evidence and don't
decide anything: a call that only a test makes is for the model to weigh. If the index is incomplete or a file can't be read,
the question isn't asked. Data and configuration files (`.xml`, `.json`, `.ini`, `.yaml`) aren't searched. Not searched for are `main` and its variants, lambdas and operators that convert to a built-in type,
because no call has their name. The search doesn't see names that a macro puts together with `##`, macros defined on the command
line, or a constructor called without its name. The summary of each run names the search limits for data files and for `##` in `limits`.

**A question in parts.** There is no limit on the lines of a function: it is shown whole if it fits into the model's
input. If it doesn't, the question is asked in parts. Each part shows the beginning of the function and a piece of the
rest, and pieces overlap. Callers and other places are spread over parts, too, with the function's own source, or only its beginning if it is long.
The parts together show every line and every place. A yes to one part is a yes to the question. A no needs a confirmed no to every
part. Any other answer to a part leaves the item in scope. Parts are asked in groups of 1, 2, 4 and so on, and the rest isn't
asked as soon as the answer is known. If the callers or places need more than 8 requests, or one of them fits into none, the
question isn't asked (`evidence_shortened`), and `left_out` has the number of those that didn't fit.

Two builds can give the same question while only one of them has everything that a no needs. Then these are two questions, and the
ID of the second one ends in `-cut` or `-whole`.

| `state` | `decision` | Meaning |
|---|---|---|
| `reachable` | `goes_on` | shown by the code, or by a name that its owner can point at something else (`movable_reference`) |
| `model_judged` | `goes_on` | reached with at least one cited yes |
| `unknown` | `goes_on` | not settled; `reasons` and `open` say why |
| `set_aside_by_model` | `set_aside` | confirmed noes closed every way in, or the item's own question got one. Never for an item that an incomplete export keeps in, or that no answer is about. An item that no build has, or that is outside every function, can only get it from its question in "Issues outside functions". |
| `no_route_found` | `held` | the core's `not_reachable`, for a line that a second parser puts in the same function, while `[vetting] not_reachable_is_proof` is `false` |
| `missing_fact` | `held` | with the same setting: the core's `unknown` whose every path lacks a named fact; `reasons` has the names. Not for the types in "Items that no answer is about" |
| `file_not_built` | `held` | every store says `source_file_not_compiled`, and nothing else, for the item's C or C++ file. With either value of the setting, but not with `[vetting] allow_files_not_built = true` |
| `file_not_parsed` | `held` | tree-sitter has no usable output for the item's file (`line_check_file_not_parsed`), and no path to it is proven. With either value of the setting, and also if questions are switched off |
| `not_reachable` | `set_aside` | the same as `no_route_found`, with `not_reachable_is_proof = true` |

A held item isn't vetted and gets no question ([held issues](filtered-issue-stream.md#held-issues)).

Beside the output are `<name>.estimate.json` (written before the first call), `<name>.judgments.jsonl` (each question with
all answers and their citations, or its `parts`) and `<name>.summary.json` (among others `questions_in_parts` and
`asked_again_with_more`). The settings are in
`[jobs.job_inference_security_review.settings.reach_judgments]`. With `enabled = false` the decisions are the core's answers,
with the check of the line below, and no call is made; that is also what runs with an older configuration get.

A row's `judgments` name every answer that decided it, also if another item asked the question. A `set_aside_by_model` row
has the proof with it: `ruled_out_by` lists each question that closed a way in, with both noes, the lines that they cite and
the model. Each way is followed from the item's function back to its first no.

If one of these answers isn't known, the row isn't set aside. It goes on as `unknown` with the reason
`ruled_out_without_proof`, and the other rows are written as usual. The review doesn't stop, because the stored answers would
stop it again after every restart. An error is logged, and `kept_in_by_reason` has the number of such rows: in the summary, in
the event `INFERENCE_REVIEW_REACHABILITY_CHECKED` and in the run's totals. If the reason appears there at all, this step has a
fault: report it. All of this also holds for issues outside functions.

To see the numbers before anything is paid for, pass `estimate_only=True` (then `infer` can be `None`), or run:

```bash
python -m appsec_review.review.reach_judgment_estimate --profile <profile> --store server.sqlite --store client.sqlite \
    --items items.jsonl --source-root <source folder> --output estimate/decisions.jsonl
```

This writes the core's answers and the estimate and stops, without a model call, even if the step is switched off. The
first questions are listed with the status `not_asked`. Give it an output of its own. The estimate has the count of each
answer (`states`), the unknown items that no build has (`items_in_no_build`), those in C and C++ files without a function at
their place, by [kind](filtered-issue-stream.md#held-issues) (`places_without_a_function`), those that an incomplete export
keeps in (`items_kept_in_by_gaps`), those that no answer is about (`items_kept_in_by_type_or_line`), the reasons of both in
`kept_in_by_reason`, the most questions about gaps, the questions, calls and tokens of the first level, and the most
questions about single items that can follow. `level_1_questions_in_parts` and `level_1_requests` say how many of the first
level are asked in parts and how many requests all of it takes. Questions that are asked again with more aren't in the
estimate. Later levels depend on the answers, so the first level is a lower bound. If
`level_1_without_source` is high, `--source-root` is probably not the folder that the paths in the stores start from.
`--syntax` takes the SQLite files of the run's `job_tree_sitter_ast`. Without them every line counts as confirmed, so the
estimate has more questions than a review asks.

Two answers of one model can share a mistake, and a citation shows which line an answer rests on, not that it is right.
`set_aside_by_model` rows therefore carry their questions with both answers and can be checked.

### Items that no answer is about

"Can untrusted input get here?" doesn't help with every item. Two free checks find these before the first question. Such an
item gets no question, and a no about its function, also a stored one, never sets it aside: it goes on as `unknown` with
the check's reason. A proved path or a yes still makes it `reachable` or `model_judged`.

The second check, the one of the line, also covers items that the core calls `not_reachable` and those that lack a named
fact, even with `enabled = false`: these go on as `unknown` as well, and the row's `answer` keeps the core's result.

The type of weakness changes nothing about `not_reachable`, because then nothing shows that the code runs. An item that lacks
a named fact isn't held if it has one of the types, also with `enabled = false`. It goes on as `unknown`, with
`missing_fact_kept_for_type` beside the type's reason, and `kept_in_by_reason` counts these items. With a doubt about the
line it goes on for that alone and doesn't have this reason.

**The type of weakness.** `review/without_input.py` has one table of CWE types that do harm without any input. An item's
`weaknesses` are looked up there; one match is enough.

| Reason | Types |
|---|---|
| `wrong_whatever_the_input_is` | certificates that aren't checked, missing or weak encryption, values that can be guessed, passwords and keys in the program, unprotected secrets, permissions and defaults that give too much, libraries and programs loaded from a place that somebody else can write to |
| `depends_on_who_can_run_it` | missing authentication or authorization, and debug, admin or hidden functions. The question for these would be who can make the code run. No step asks it yet, so they have a reason and a count of their own. |

An issue with types from both groups gets the first reason. "Issues outside functions" uses the same table, except for
dependencies: their question is whether the package is used, not whether input reaches it. Passwords and keys
that lie open (`SECRET_TYPES` in `review/without_input.py`: CWE-256, CWE-259, CWE-312, CWE-321, CWE-522, CWE-798), findings
of the secret scanners and the claims about them never get this far: the gate in `review/issue_gate.py` passes them on
without asking the core.

**The line.** A model that is asked about the wrong function says no with good reason. That happens when the store lacks a
function: the line then counts as one of the function around it. The store comes from CodeQL, so tree-sitter's parse of the
same file (`job_tree_sitter_ast`) has to agree. The innermost function or lambda around the line must end on the same line
as the store's function, and start on the same line or before. On the first and last line of a lambda, the lambda and
the function around it must both be in the store. If not, the reason says why:

| Reason | Meaning |
|---|---|
| `line_check_other_function` | tree-sitter finds other functions at the line: a lambda or a member of a local class that has no row in the store |
| `line_check_no_function` | tree-sitter finds none: a macro makes the function |
| `line_check_macro_definition` | the line is in a `#define`, whose code runs somewhere else |
| `line_check_conditional_code` | the line is under an `#if` inside the function, and the store has no call of that function from the same side of it, so the build may have left it out |
| `line_check_parse_incomplete` | a syntax error around the line, or a file that was parsed only in part |
| `line_check_file_not_parsed` | tree-sitter has nothing for this version of the file, such as generated or third-party code. The item is held (`file_not_parsed`) |

A lambda in the body of a macro isn't seen where the macro is used, and a condition with nothing but assignments under it is
never confirmed.

### Issues outside functions

A workflow, a Dockerfile, a lock file, a script or a declaration has no function in the program, so `judge_reachability`
leaves an issue there `unknown`. `appsec_review.review.reach_outside_code.judge_outside_code` takes its rows with the same
items and decides these. "Reachable" means here that input can get to it: anything that isn't fixed in the shown code, whoever
supplies it, also a file of the project itself, a command line or a download. A row is taken if it is
`unknown`, no build found a function for it, and its only reasons are `file_not_in_program`, `path_unknown_to_every_build`,
`compiled_file_without_function`, `source_file_not_compiled`,
`function_without_body`, `line_not_in_a_function` and `item_has_no_location`. In a file that isn't C or C++,
`callers_not_recorded` is accepted too, because its calls are never recorded. All other rows are copied as they are. So C and
C++ files that every build records as not compiled only get a question with `[vetting] allow_files_not_built = true`;
otherwise their issues are held (`file_not_built`), and their rows are copied, too. A place without a function in a file that
a build has, or that no store says anything about, gets its question with either value.

**Without a model:** if the issue's line names a GitHub action, a reusable workflow or a container image by a tag, a branch
or a short commit hash, the issue is `reachable` with the basis `movable_reference`: the owner can point the name at other
code. This is read from the file, not from the rule's name. A full commit hash or digest, an action or image of the project
itself, and a name with a variable in it don't count, and such an issue gets a question.

**One question** for each other issue, by kind. Issues with the same question share it.

| Kind | What the question shows |
|---|---|
| `workflow`, `container_image`, `config` | the file, its movable references, and every place that names the file |
| `dependency` | the package's entry in `Cargo.lock`, the packages that need it, the advisory, and every place in that Rust project that names the package or the direct dependency that brings it along |
| `program` | a script, or code that no build has: the file, and every place that names the script or the function |
| `declaration` | the file, and every place in the code that names what the line declares; for a macro call also its definition |
| `no_place` | nothing: there is no path in the reviewed source, so it isn't asked. The reason is in `open[].no_place` (below) |

A file of more than 600 lines is shown as the function that holds the line, or as the 20 lines before and after a
declaration. If there is no such function, all of the file is shown. Evidence that doesn't fit into one request is asked about
in parts, by the rules above. A place is shown with 8 lines before and after it. An answer counts as described above: only two noes that
cite shown lines give `set_aside_by_model`, with the reason `ruled_out_by_model`, and that never means that the issue is
false or the code safe. A yes gives `model_judged`. Everything else stays `unknown` and goes on.

A no must also name its ground in `through`: `fixed_values`, `not_used` or `not_passed_on`. With `supplier` (the input is
trusted, or an attack unlikely), any other word or none, it counts as `cannot_tell`: who would attack is for the later review
to judge. The record then has `given: no` and `refused: not_about_the_path`, and the summary counts it in
`noes_not_about_the_path`. The same happens to a no that cites only comments, empty lines or brackets, with
`refused: citation_not_found`. A model can still name the wrong ground, so the reason is stored beside it.

A no about part of the evidence would mean nothing. So an issue isn't asked about, and goes on, if something is missing.
`open` then has one of these statuses:

| Status | Meaning |
|---|---|
| `item_has_no_location` | the issue has no path in the reviewed source; see below for the reasons |
| `issue_text_missing` | the item has no `statement`, `rule` or `advisory` |
| `source_unavailable` | the file or the line can't be read |
| `not_about_input` | a secret in the source does harm without any input |
| `wrong_whatever_the_input_is`, `depends_on_who_can_run_it` | the type of weakness, see "Items that no answer is about" |
| `uses_not_followed` | it isn't clear what names the subject, the search didn't see every file, or the lock file isn't a `Cargo.lock` |
| `evidence_shortened` | the places that name the subject don't fit into 8 requests, or one place fits into none |

An issue without a path keeps the reason `item_has_no_location`, and `open[].no_place` says why it has none. The summary counts
them in `no_place`. The model never sees this.

| `no_place.reason` | Meaning |
|---|---|
| `outside_reviewed_source` | the tool named a file outside the accepted source, such as a header of a dependency or a file that the build made. `file` has its name and `line` the line. Its text is never read |
| `file_not_matched` | the tool named a file that matches none, or more than one, of the reviewed files |
| `built_file` | the finding is about a built program or library |
| `library` | the finding is about a package as a whole |
| `bytecode_without_source` | the finding is about bytecode whose source isn't in the review; `detail` names it |
| `tool_names_no_place` | the tool gave none, for example because a protection is missing in the whole app |

The search reads the source index. Files that the run excluded and binary files aren't in it. Any gap of the index other
than the version-control folder makes the search incomplete. The index holds only the first 131,072 characters of a file,
so longer files are read whole. The search goes one step: it shows who names the function, not who calls that code.

Each row it decided has `outside` with the `kind` and, if there is one, the `reference`. `library` takes the rows of the
library check's `vulnerabilities.jsonl`; they are noted in `outside.library_check` on the issue with the same CVE. They
decide nothing and aren't shown to the model, whatever their status is.

The files beside the output, the settings, the stored answers and `estimate_only` are those of `judge_reachability`. With
`enabled = false` only the movable references are decided. If the model can't be reached for long, the summary says why in
`stopped`. That takes 30 failed requests in a row, which fewer than about 20 questions don't always make, so with a small
number of issues look at `unanswered` too. For the estimate, add `--outside estimate/outside.jsonl` to the command above.

The question hasn't been tried on a real model yet.

### Pairs

A pair is `{"item": "<id>", "from": {...}, "to": {...}}`; each end has `function`, or `path` and `line`. The answer has the
same fields, except that:

- the schema is `appsec-review/reachability-pair/1`, `basis` is always `call_path` for `reachable`, and `reachable` means that
  certain calls lead from the first function to the second. It says nothing about untrusted input.
- `from` and `to` in each build hold the function that was found, or `null`. `root` has the kind `pair_source`.
- only calls are followed. Input that is handed back isn't a call, so two findings can share data without a call path.
- the gap rules are the same, but unresolved and cut calls count only in code that the first function may reach. `open_calls_without_caller` counts for
  every pair, because nobody knows from where that code runs.
- **a pair is never `not_reachable` if the first function has an unresolved call, or may lead to a function with one**: over certain or
  possible calls, or through a gap, such as a function whose callers aren't recorded. That holds for every kind of call and every second function: nobody knows all that is called there. The
  reason is `unresolved_calls`. If the function fits the call, because its address is taken and its number of parameters
  fits, `root` and the path also show it.
- if the first function reaches code without a body, that code may call back: virtual functions and the targets of
  `callback` edges stay `unknown`.

Pairs are grouped by their first function, and each group is swept once. The search stops when every second function of
the group is found. Pairs are held in memory, and the output keeps the order of the input.

### Reasons

This list is closed and stable. A name keeps its meaning; a new cause gets a new name and a new core version.
`ruled_out_by_model` appears only in answers that were made with judgments (see "Judgments").

| Reason | Meaning |
|---|---|
| `only_through_possible_calls` | the best path uses a call that may go elsewhere |
| `input_return_not_proved` | the best path needs a function to hand its input to another one, which nobody proved |
| `input_path_not_shown` | the code runs, but no path from untrusted input is known; it could get input through stored data, a queue or another thread |
| `no_untrusted_input_roots` | no function of this build is marked as handling untrusted input |
| `input_facts_missing` | a query about untrusted input is missing or didn't finish |
| `caller_not_covered` | a function that leads here may have callers that aren't recorded |
| `unresolved_calls` | a call without a known target may call this function |
| `open_calls_in_running_code` | nothing leads here, but code that may run has calls whose targets aren't all known |
| `pointer_targets_missing` | the targets of calls through pointers are missing or partial, and such a call may call this function |
| `caller_files_missing` | functions of this build that may call this function couldn't be exported |
| `callers_not_recorded` | the producer says that calls to this function may be missing |
| `caller_not_named_in_binary` | the binary shows a caller of this function that it can't name, or can't rule one out |
| `calls_cut_by_limit` | the producer cut calls that may lead here |
| `calls_incomplete` | the producer didn't state that the store is complete |
| `no_program_roots` | no `main`, entry point or export of this build is known, so unused code can't be told apart |
| `producer_gap` | another gap that the producer reported |
| `open_calls_not_listed` | the evidence of a binary doesn't say that it lists every call whose targets aren't known |
| `open_calls_without_caller` | nothing leads here, but a binary has a call whose targets aren't all known in code that may belong to no function of the store, such as a library |
| `source_file_not_compiled` | the file isn't part of this build |
| `ruled_out_by_model` | a model ruled out every step that leads here from untrusted input, and nothing else leads here |
| `function_without_body` | only the declaration is in the program |
| `function_not_in_program` | the key isn't in the store |
| `file_not_in_program` | no function of that file is in the store, and no gap says why. This doesn't show that the file isn't compiled |
| `path_unknown_to_every_build` | no build has a file with this path: it isn't compiled, or the path is written differently there |
| `compiled_file_without_function` | the build has this file, such as a header with only macros, but no function of it |
| `line_not_in_a_function` | the file is known, but the line is outside every function |
| `path_ambiguous` | several files differ only in case |
| `several_functions_match` | different functions hold this line, and their answers differ |
| `item_has_no_location` | the item has neither a key nor a path and line |

`file_not_in_program` also means that no gap says why. It doesn't show that the file isn't compiled.

### What unknown functions wait for

`unknown` covers two different situations. `summary` splits them in its field `unknown` (`unknowns.py`). The stored states, the
answers and the reasons don't change. Counts are for functions with a body; `without_body` counts the others.

- `possible`: a path from a place where the program starts exists on which every uncertain step has a list of targets. No fact is
  missing; the code has several legal targets.
- `missing_fact`: every path has a step where a fact is absent.

What a complete path may use, from strongest to weakest. A function counts for the strongest level that reaches it:

| Level | Steps |
|---|---|
| `certain_calls` | only certain calls. The function runs; whether untrusted input gets there isn't shown |
| `virtual_calls` | also virtual calls, each with the overrides that the type of the object allows |
| `taken_addresses` | also calls through pointers: such a call in reached code can run each function that takes as many arguments and whose address is in global data or is taken by reached code |

The lists hold the program's own classes and functions. A class or function of a prebuilt library isn't in them.

A program starts at `main`, exports, thread starts, static initialisers, local input and untrusted input. `possible_from_input` counts
functions with a complete path from untrusted input, `possible_from_another_start` those that only have one from another start. A path
from another start shows that the code can run, not that input gets there.

`missing_facts` ranks what is absent, for functions without a complete path from any start. `missing_facts_from_input` does the same
for paths from untrusted input only, so it also has the functions of `possible_from_another_start`.

| Field | Meaning |
|---|---|
| `fact`, `tool` | the absent fact, and what could supply it (`FACTS` in `unknowns.py`) |
| `functions` | each function counts once: for the first absent fact on a path with the fewest absent facts |
| `each_path_needs_it` | functions where every path needs this fact. Without it they can't be settled; with it alone they may still need another one |
| `sites` | different places in the source where the fact is absent on such a path. For a fact about a function: the functions. For compile errors: the places in the code that have them, or the source file if it counts whole |

## Routes of outside input

Reviewers ask two things that a judged finding doesn't need: where does outside input come in, and how does it get to the code
I am reading. `input_routes.py` answers both from a file that is made once per store, before the reviews start.
[`job_input_route_index`](../operations/job_input_route_index.md) makes it. The file has

- every entry place: a function that holds outside data, where the data comes from, and the file and line. `read` is a call that
  brings the data in, `declared` is a function that the operator named, and `passed_on` is one where a data flow was shown to get
  to. Only the first two say where the input comes in from outside.
- for each function the one before it on the best known way, and the number of steps. A route is put together when it is asked
  for; none is stored in full.
- the callers of each function, for more than one route.

Four ways are kept for a function. The first is the one that the [issue gate](filtered-issue-stream.md) has, from the same pass
(`sweep.run`). It often starts at a `passed_on` place, because that is the strongest evidence. The second is the best way from
where the input comes in. These two prefer established steps, also when that makes them longer. The other two are the
shortest ones, from a network, another process or an unknown source, and from a file, the command line or the environment. Another
route goes through each other caller that has one. An answer looks at no more than 500 callers and says so if there are more.

A step is **established** if it is a direct call or a thread start. A virtual call, a call through a pointer, and input that may be
handed back to a caller are **possible**: a known target needn't be the only one. A route is established if all its steps are.

What isn't there is unknown. A function without a known route can still be reached by outside input, because no store has all
calls, and nothing that reads this file may conclude otherwise. The two words of the gate for "no" (`PROGRAM`, `CLOSED`) aren't
passed on. A route shows the calls that lead to a function; it doesn't show that the same data takes this way, or that no check
stops it.

The same store always gives the same bytes. The file names the SHA-256 of its store and is refused with any other one.

## Cache

With a cache directory, the finished pass is kept as `<content hash>.<core version>.sweep`. It is written atomically and
has its own checksum. A file that is damaged, was cut, or belongs to another store or version is built again. The
checksum finds damage; it isn't a signature. When a pass is built, the content hash of the store is checked too, and a
store that doesn't match is refused. Pair sweeps aren't kept.

The inference review makes many passes in one process. Its passes share `VerifiedGraphs`: each store is verified and its
graph built once, before the first use, also when a finished pass is in the cache. Every pass opens the store itself. If the
file is no longer the one that was verified (another inode, size or time), it is verified and read again first. A store that
fails isn't kept, so the next pass checks it again.

A process reads a published store once to check it. The review finds a store by the hash that publishing recorded for its file,
and publishing records it only for a file whose content it has verified. If the file has this hash, its content isn't verified
again. If the file changes (another inode, size or time), the next use reads it all again.

A file system dates a write only to its last clock tick, so another write of the same size right after the first one can leave
size and time as they were. Nothing is therefore kept about a file that was written to in the last three seconds, neither here nor
in `VerifiedGraphs`: it is read each time until it is older.

## Cost

There is no limit on functions, edges, depth or items. Measured once on a made-up program with 1 million functions and
10 million edges, on a shared machine with a load of about 13:

| Step | Seconds | Peak memory | Disk |
|---|---|---|---|
| Build the store, including making up the rows | 217 | 593 MB | 487 MB |
| First query, 10,000 items | 34 | 213 MB | 5 MB cache |
| Next query, 10,000 items, from the cache | 4 | 63 MB | |
| Pairs, 10 first functions with 20 pairs each | 38 | 197 MB | |

Memory grows with functions and edges, not with items. Pairs cost about 3 seconds per first function at this size, so
hundreds of them take many minutes. Larger programs weren't measured. Paths are written in full: a path of 100,000
steps needs about 250 MB.

Unresolved calls by name are kept once per name, not as pairs of callers and functions: many methods are called `get`,
`size` or `operator()`. Measured once on another made-up program with 1 million functions, 1.8 million edges, 120,000
unresolved calls (about 38,000 functions named `operator()`) and 2,500 gaps:

| Step | Seconds | Peak memory |
|---|---|---|
| Build the store (149 MB), including making up the rows | 46 | 427 MB |
| First query, 10,000 items | 17 | 169 MB |
| Pairs, 5 first functions with 20 pairs each | 22 | 210 MB |
| `judge_reachability` with a stand-in for the model, 1,000 items, 1,004 questions asked and 451 not (no source, or not everything fits) | 73 | 270 MB |

Loading evidence from a binary, measured once on a made-up program with 1.3 million functions, 3.5 million direct calls,
200,000 open pointer calls and 600,000 functions with `callers_not_recorded`, also with a load of about 13:

| Evidence | Load | Peak memory | Store | `summary`, no cache |
|---|---|---|---|---|
| none | 49 s | 731 MB | 548 MB | 41 s |
| 803,000 rows with 3.3 million keys (509 MB), 3,000 target sets for the 200,000 calls | 117 s | 779 MB | 598 MB | 53 s |
| 800,000 rows with 21.8 million keys (2.3 GB), 100 targets written out for each call | 320 s | 777 MB | 1,013 MB | 63 s |

The peak for the evidence depends on functions, not on rows. No evidence from a real binary was measured.

The [routes of outside input](#routes-of-outside-input) of two real programs, built from their stores and then asked:

| Functions | Entry places | Functions with a route | Seconds | Peak memory | File |
|---|---|---|---|---|---|
| 950,000 | 12,400 | 55 % | 11 | 243 MB | 14 MB |
| 1,113,000 | 14,000 | 50 % | 13 | 266 MB | 15 MB |

The routes to one function take 1 to 20 ms, and the first 5,000 functions that an entry place leads to about 0.1 s.

## Command line

```bash
python -m appsec_review.reachability summary --store server.sqlite --cache sweeps
python -m appsec_review.reachability query --store server.sqlite --store client.sqlite \
    --items items.jsonl --output answers.jsonl --cache sweeps
python -m appsec_review.reachability pairs --store server.sqlite --items pairs.jsonl --output links.jsonl
```

They print the metrics as JSON: functions, edges and roots by kind, answers and reasons, functions without coverage,
seconds and peak memory per phase, and whether the pass was reused. For a store with
[evidence from binaries](#evidence-from-binaries), `summary` also has its totals under `evidence`. `summary` also has `functions_by_reason`: how many
functions of the whole build have each reason, whether or not an item asks about them. One function can have several. Its field `unknown`
says [what the unknown functions wait for](#what-unknown-functions-wait-for). The stores are opened read-only.

`import` takes over a published store from another host, see [the job's page](../operations/job_program_reachability.md#take-over-a-store-from-another-host).
