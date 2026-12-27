---
title: "Reachability core"
kind: "architecture"
subsystem: "scanners and evidence collection"
status: "current"
jobs: []
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Reachability core

`appsec_review.reachability` answers one question for every finding: can code that handles untrusted input reach
the function that holds it? SAST leads and hunt findings that are scored high or critical are meant to be asked this
question before anything else reads them. `reachable` ones go on. `not_reachable` ones are set aside, listed and
counted. An `unknown` one is neither: a model reads its best path and the source, and only a clear answer with cited
evidence sets it aside. The core also answers whether one function can reach another, which attack chains use as the
link between two findings.

The package uses the Python standard library only and imports nothing else from this repository. No job calls it
yet: the filter, the export that feeds it and the binary call graph are separate changes that build on this page.

## The three answers

| Answer | Meaning |
|---|---|
| `reachable` | An unbroken chain of certain edges leads from a function that handles untrusted input to this function. |
| `unknown` | Not shown either way. `reasons` says why, and `path` shows the best chain if there is one. |
| `not_reachable` | Nothing in the program leads here, from any starting point over any edge, and no gap could hide a caller. |

`reachable` means that control gets there from code that handles untrusted input. **It doesn't prove that the bytes
arrive unchanged**, that no check stops them, or that the finding is right. `basis` says how strong the evidence is:

- `data_flow`: a producer proved that untrusted data gets into this function.
- `call_path`: only the calls are shown.

Being reachable from `main` alone never counts as reachable. A gap never improves an answer.

## Method

Nothing is searched per finding. One pass over the program visits every function once, in the order below, and
keeps the step it came from. A finding is then a lookup.

| Order | Starts at | Follows | Answer |
|---|---|---|---|
| 1 `data` | `untrusted_input` roots with basis `data_flow`, and what gets input from any `untrusted_input` root over `input_returned` | `input_returned` | `reachable`, basis `data_flow` |
| 2 `certain` | every `untrusted_input` root, and 1 | certain edges | `reachable`, basis `call_path` |
| 3 `possible` | 2 | certain and possible edges | `unknown` |
| 4 `handed_back` | callers of functions that hold input, over any number of levels | certain and possible edges | `unknown` |
| 5 `program` | every other root | certain and possible edges | `unknown` |
| 6 `uncovered` | functions whose callers may be missing | certain and possible edges | `unknown` |
| - | everything left | | `not_reachable`, or `unknown` if a gap applies to all functions |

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
| `input_returned_possible` | possible | untrusted data may get from the source to the target |
| `virtual_call` | possible | one edge per override that a virtual call may choose |
| `pointer_call` | possible | one edge per function that a call through a pointer may choose |
| `callback` | possible | the function is passed to code that may call it |
| `address_taken` | possible | the source takes the address, including a lambda that is stored or passed on |
| `thread_start_possible` | possible | starts a thread; this is one of several possible functions |
| `data_table` | possible | the source refers to a table or vtable that holds the function |

Two more names have a special use. `virtual_call_by_site` is for producers that write one row per possible target: the
builder stores `virtual_call_single` if the call line has one target and `virtual_call` if it has more.
`input_returned_assumed` appears in answers only.

## Program store: for producers

One SQLite file describes one build. Write it with the builder, not with SQL:

```python
from appsec_review.reachability import Builder

with Builder(path, build="server-linux", producer="codeql-program/1", origin=database_sha256) as builder:
    builder.add_functions(rows)   # (key, name, path, start_line, end_line, has_body, is_virtual)
    builder.add_edges(rows)       # (source_key, target_key, kind, path, line, via)
    builder.add_unresolved(rows)  # (caller_key, target_text, path, line)
    builder.add_outputs(rows)     # (function_key, via, source, path, line)
    builder.add_roots(rows)       # (function_key, kind, basis, source, detail, path, line)
    builder.add_gaps(rows)        # (kind, function_key, path, name, detail)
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
| `source_file_not_compiled` | path | the file isn't part of this build | findings in that file |
| `callers_not_recorded` | function, path or name | calls to it may be missing | those functions, and what they call |
| `caller_files_missing` | path or nothing | a file is part of this build, but its functions couldn't be exported | every function that nothing leads to |
| `caller_files_missing` | name | a text search found the name in such a file. If all such files were searched, give these rows **instead of** the path rows: the gap stays small. | functions with that name, and what they call |
| `calls_cut_by_limit` | function, path or nothing | rows were cut | every function that nothing leads to; if a function is named, only if it may run |
| `pointer_targets_missing` | nothing | the possible targets of calls through pointers are missing or partial | functions that can be called indirectly (see "Unresolved calls"), and what they call |
| `input_facts_missing` | nothing | a query about untrusted input is missing or didn't finish, such as `input_returned` | nothing new; added to `input_path_not_shown` (see "Missing data flow") |
| `producer_gap` | anything | everything else, with `detail` | as `calls_cut_by_limit` |

### Unresolved calls

An unresolved call in code that may run could call a function that seems unused. It can't call just any function, though.
If at least one such call exists, these functions, and everything they call, become `unknown` with `unresolved_calls`
unless something else leads to them. With the gap `pointer_targets_missing` the same functions become `unknown` with that
reason, whether or not an unresolved call is listed:

- functions that are virtual, or for which `is_virtual` is `None`;
- functions that are the target of a `virtual_call`, `pointer_call`, `callback`, `address_taken`, `thread_start_possible` or
  `data_table` edge;
- functions with the name that is written at the call.

Other functions can still be `not_reachable`. Unresolved calls in code that never runs don't count.

### Missing data flow

Data flow over a whole program may need more time or memory than there is. The store is still useful, because the calls
don't depend on it. Load the rows that were found, and name what is missing or partial:

- **`input_returned` missing**: the core assumes that input goes back to every caller. Such code is `unknown` with
  `input_return_not_proved`. It would have been `reachable` with the proof.
- **`input_parameters` or `inputs` missing**: code that runs is `unknown` with `input_path_not_shown` and
  `input_facts_missing`. Without any `inputs` nothing is `reachable`.
- **Pointer targets missing**: `pointer_targets_missing`, as above.

Missing input facts don't touch `not_reachable`: that answer means that nothing calls the function, whatever the data does.

### Tables

Ids are the rank of the key, or of the path, so the same facts give the same file.

| Table | Columns |
|---|---|
| `meta` | `key`, `value` (JSON): `format`, `build`, `producer`, `origin`, `windows_paths`, `complete`, `counts`, `content_sha256` |
| `files` | `id`, `path`, `folded` (lower case) |
| `vias` | `id`, `text` |
| `functions` | `id`, `key`, `name`, `short` (name without scope and arguments), `file`, `start_line`, `end_line`, `has_body`, `is_virtual` (-1 for not known), `parameters` (-1 for not known), `variadic` |
| `calls` | `source`, `certain` (how many of the targets are certain), `targets`, `kinds`, `sites` |
| `unresolved` | `function`, `short`, `target`, `file`, `line`, `kind` (`pointer`, `virtual`, `thread`, `template`; NULL for not known), `arguments` (-1 for not known) |
| `roots` | `function`, `kind`, `basis`, `source`, `detail`, `file`, `line` |
| `gaps` | `kind`, `function` (-1 for none), `file` (0 for none), `name`, `detail`, `line` |

`calls` has one row per source. `targets` is a list of little-endian 32-bit ids, `kinds` one byte per target (the position
in the table of edge kinds, from 0), `sites` a file id, a line and a `via` id per target. Targets are sorted by kind, then
id. One row per edge would make the pass several times slower.

### Whole-program export

The query pack `rules/codeql-program-calls/cpp` reads a finished CodeQL database: every function and call, no seed, no row
limit. Two steps turn its results into a store:

```text
python -m appsec_review.reachability export --results RESULTS --source-root SOURCE --database-sha256 SHA \
    --compile-list compile_commands.json --output EXPORT
python -m appsec_review.reachability load --export EXPORT --build NAME --output STORE
```

`RESULTS` holds one `QUERY.RESULTSET.csv` per result set and one `QUERY.json` with the `exit_code` per query. Add
`--windows-paths` to both commands for a program that was built on Windows. `functions`, `calls`, `roots` and `gaps` must be
there. The other queries may be missing or partial, and `warnings` in the manifest says what that costs. Without a finished
`shapes` the export isn't `complete`: nobody knows then which functions a library calls, so nothing is `not_reachable`.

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
| compiled with an error | its own row, and `callers_not_recorded` for every function that its code names |

Code that isn't in the database can also call these, whether or not a file names them: every function with C linkage, also one
that has a caller in the database, because that caller may be unused; and an override whose base method a library calls and
whose class has no known constructor. Each gets
`callers_not_recorded` with its key. Nobody has to call the start of a program, so roots never get this gap. Exports are
roots, also those that only a `.def` file (Windows) or `#pragma comment(linker, "/EXPORT:...")` names.

Left out, with the number in `left_out`: unresolved calls in a template that is never instantiated, and calls through a
pointer that a library filled.

`appsec_review.reachability.export.load_export(directory, store, build=...)` reads the export and is the only place that knows
its format. The directory holds `manifest.json` and one JSON-lines file per table. The manifest has `database_sha256`, `complete` (see above; it covers the calls and functions, not the
data flow) and `finished`: which of `inputs`, `input_returned`, `input_parameters` and `pointer_targets` (the
`function_pointer` rows) ran to the end. **What isn't in `finished` counts as partial**, or as missing if there is no file,
and becomes a gap. A row is an object with the names below, or a list in this order:

| File | Columns | Becomes |
|---|---|---|
| `functions.jsonl` | `key`, `name`, `path`, `start_line`, `end_line`, `has_body`; optional `is_virtual`, `parameters`, `variadic`, `signature` | functions |
| `calls.jsonl` | `caller`, `callee`, `kind`, `path`, `line`, `target_text`; optional `arguments` | `direct`: `direct_call`; `virtual`: `virtual_call_by_site`; `function_pointer`: `pointer_call`; `lambda`, `address_taken`: `address_taken`; `thread_start`: `thread_start`; `callback`: `callback`; `unresolved_pointer`, `_virtual`, `_thread`, `_template`: unresolved call of that kind; `unresolved` or an empty callee: unresolved call |
| `roots.jsonl` | `function`, `kind`, `path`, `line` | roots; `winmain` is `main`, `dllmain` is `entry_point`, `static_initializer` is `static_initialiser` |
| `inputs.jsonl` | `function`, `source`, `api`, `argument`, `path`, `line` | `untrusted_input` with `call_path` for network, pipe or IPC, and file; `local_input` for command line and environment. `untrusted_sources` changes that. |
| `input_returned.jsonl` | `function`, `output`, `source`, `path`, `line` | outputs. `output` is `return`, a parameter index or a member name |
| `input_parameters.jsonl` | `function`, `parameter`, `source` | `untrusted_input` with `data_flow` |
| `gaps.jsonl` | `kind`, `path`, `reason`; optional `name`, `function`, `line` | gaps; an unknown kind becomes `producer_gap` |

A row for a member gives the gap `input_facts_missing`, because the format doesn't say who reads the member. Any
other missing file is an error.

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
      "assumed_returns": 0
    }
  ]
}
```

- `path` runs from the root to the function. `edge`, `certain`, `via`, `call_path` and `call_line` describe the step into that
  function. For `input_returned_assumed` the line is where the function calls the one before it.
- **Every `unknown` has its best path** if one exists. For `input_path_not_shown` it starts at a program root, for
  `caller_not_covered` at the function with the gap (root kind `coverage_gap`). `path` and `root` are `null` if nothing leads
  to the function.
- **Several builds**: `reachable` in one build is `reachable`, and `reachable_in` names the builds. Otherwise one `unknown`
  makes the answer `unknown`. A build whose only reason is `source_file_not_compiled` doesn't count if another build
  has the function.
- **Path and line**: the innermost function that holds the line. Template instances of one function count as that
  function, and the best answer is given. If different functions are there, for example from a macro, and their answers differ,
  the answer is `unknown` with `several_functions_match`. `matched` counts them.

### Judgments

`query(..., judgments={program_sha256: Judgments(returns, calls)})` takes what a model said about possible steps:
`returns` says for a function whether it hands its input on, `calls` says for a pair of functions whether the first can
call the second. These are judgments and never proof:

- an item that is reached with a confirmed step has the basis `model_judged`, which ranks below `call_path`. Each step
  on its path has one more field, `judged`: `true`, `false`, or `null` for a certain step and a step without an answer.
- a step that was ruled out is no longer used to reach a function. A function that has no other way in is `unknown`
  with the reason `ruled_out_by_model`. It never becomes `not_reachable`.
- a certain step can't be ruled out, and no judgment removes a gap.

The hash of the judgments is part of the name and the content of the cached sweep.

### Questions to a model

`appsec_review.review.reach_judgments.judge_reachability` asks a small model about the items that stay `unknown`. It
takes the program stores and the items in scope, runs the queries itself, and writes one decision per item. It works in
rounds:

1. For each unknown item, find the first step on its best path that nobody proved. Many items share such a step, so it is
   asked about once. The question is either "does this function hand untrusted input on, and through what?" or "can this
   call happen?". It shows the functions' source and where the input comes from. Steps that most items wait for go first.
   An item that a gap keeps in stays in scope whatever the answer, so a step that only such items wait for isn't asked
   about; `steps_only_for_items_with_gaps` counts these steps.
2. Give the answers to the core as judgments and sweep again. A yes about a function makes its callers the next step.
3. Stop when a round changes no judgment. There is no limit on rounds or questions.
4. An item that is still unknown, and that no gap keeps in, gets one question about its own function. It shows every
   caller. If they don't all fit into one request, a no couldn't count: the item isn't asked about and stays in scope with
   the status `evidence_shortened`.

A `yes` or `no` must cite a line that was shown and isn't empty, or it counts as `cannot_tell`. A `no` counts only if the
source was shown whole and a second request, which doesn't mention the first one, also says `no`. If the model can't be
reached, the budget is spent or an answer is invalid, the items that wait stay `unknown` and in scope; the summary counts
them in `unanswered`. Answers are stored by the content of the question, so a restart doesn't pay for them again.

A question's text is made once to plan it (id, hashes, token count) and dropped. It is made again when a model slot is
free, and dropped with the answer, which goes to a temporary file beside the output. So at most slots × `batch_size`
questions are in memory with their text, however many items wait. If the source changed in between, the question isn't
asked (`source_unreadable`) and its items stay in scope.

| `state` | `decision` | Meaning |
|---|---|---|
| `reachable` | `goes_on` | shown by the code |
| `model_judged` | `goes_on` | reached with at least one cited yes |
| `unknown` | `goes_on` | not settled; `reasons` and `open` say why |
| `set_aside_by_model` | `set_aside` | confirmed noes closed every way in, or the item's own question got one, and no gap keeps it in |
| `not_reachable` | `set_aside` | the core's own answer |

Beside the output are `<name>.estimate.json` (written before the first call), `<name>.judgments.jsonl` (each question with
both answers and their citations) and `<name>.summary.json`. The settings are in
`[jobs.job_inference_security_review.settings.reach_judgments]`. With `enabled = false` the decisions are the core's answers
and no call is made; that is also what runs with an older configuration get.

To see the numbers before anything is paid for, pass `estimate_only=True` (then `infer` can be `None`), or run:

```bash
python -m appsec_review.review.reach_judgment_estimate --profile <profile> --store server.sqlite --store client.sqlite \
    --items items.jsonl --source-root <source folder> --output estimate/decisions.jsonl
```

This writes the core's answers and the estimate and stops, without a model call, even if the step is switched off. The
first questions are listed with the status `not_asked`. Give it an output of its own. The estimate has the count of each
answer (`states`), the unknown items that gaps keep in, the questions, calls and tokens of the first level, and the most
questions about single items that can follow. Later levels depend on the answers, so the first level is a lower bound. If
`level_1_without_source` is high, `--source-root` is probably not the folder that the paths in the stores start from.

Two answers of one model can share a mistake, and a citation shows which line an answer rests on, not that it is right.
`set_aside_by_model` items are therefore listed with their questions and can be checked.

### Pairs

A pair is `{"item": "<id>", "from": {...}, "to": {...}}`; each end has `function`, or `path` and `line`. The answer has the
same fields, except that:

- the schema is `appsec-review/reachability-pair/1`, `basis` is always `call_path` for `reachable`, and `reachable` means that
  certain calls lead from the first function to the second. It says nothing about untrusted input.
- `from` and `to` in each build hold the function that was found, or `null`. `root` has the kind `pair_source`.
- only calls are followed. Input that is handed back isn't a call, so two findings can share data without a call path.
- the gap rules are the same, but unresolved and cut calls count only in code that the first function may reach.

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
| `pointer_targets_missing` | the targets of calls through pointers are missing or partial, and such a call may call this function |
| `caller_files_missing` | functions of this build that may call this function couldn't be exported |
| `callers_not_recorded` | the producer says that calls to this function may be missing |
| `calls_cut_by_limit` | the producer cut calls that may lead here |
| `calls_incomplete` | the producer didn't state that the store is complete |
| `no_program_roots` | the store has no root besides untrusted input, so unused code can't be told apart |
| `producer_gap` | another gap that the producer reported |
| `source_file_not_compiled` | the file isn't part of this build |
| `ruled_out_by_model` | a model ruled out every step that leads here from untrusted input, and nothing else leads here |
| `function_without_body` | only the declaration is in the program |
| `function_not_in_program` | the key isn't in the store |
| `file_not_in_program` | no function of that file is in the store |
| `line_not_in_a_function` | the file is known, but the line is outside every function |
| `path_ambiguous` | several files differ only in case |
| `several_functions_match` | different functions hold this line, and their answers differ |
| `item_has_no_location` | the item has neither a key nor a path and line |

## Cache

With a cache directory, the finished pass is kept as `<content hash>.<core version>.sweep`. It is written atomically and
has its own checksum. A file that is damaged, was cut, or belongs to another store or version is built again. The
checksum finds damage; it isn't a signature. When a pass is built, the content hash of the store is checked too, and a
store that doesn't match is refused. Pair sweeps aren't kept.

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

## Command line

```bash
python -m appsec_review.reachability summary --store server.sqlite --cache sweeps
python -m appsec_review.reachability query --store server.sqlite --store client.sqlite \
    --items items.jsonl --output answers.jsonl --cache sweeps
python -m appsec_review.reachability pairs --store server.sqlite --items pairs.jsonl --output links.jsonl
```

They print the metrics as JSON: functions, edges and roots by kind, answers and reasons, functions without coverage,
seconds and peak memory per phase, and whether the pass was reused. The stores are opened read-only.
