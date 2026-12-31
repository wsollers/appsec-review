---
title: "Known vulnerabilities in bundled libraries"
kind: "architecture"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_dependency_intelligence", "job_library_reachability", "job_openvex_export"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Known vulnerabilities in bundled libraries

Native products carry libraries as source folders, static archives and prebuilt binaries. No package manager
lists them, so package-level advisory matching misses them. `job_library_reachability` answers, for each
library that is really in the product:

1. which library and version is it, and how do we know;
2. how is it linked into each binary;
3. which known CVEs apply to that version;
4. which function is vulnerable, and is it in the binary;
5. who calls it, seen from the binary and seen from the source;
6. does attacker-controlled data get there, and what score follows.

It extends [dependency intelligence](dependency-intelligence.md): the CPE range lookup, version comparison and
feed verification are the functions of `job_dependency_intelligence/native_advisories.py`, not a second copy.

## Decisions

| # | Decision | Reason |
|---|---|---|
| 1 | One package, `appsec_review.library_reachability`, does the work. The job and the operator command both call it. | A sealed run and a new run give the same answer. |
| 2 | The job runs after `job_threat_model_generation` and before `job_review_data_indexing`. | Every input is accepted by then; nothing before it becomes stale; the AI review can see the result. |
| 3 | It ships switched off (`settings.enabled = false`), and the frozen-configuration check knows that default. | Runs frozen before the job existed restart unchanged. |
| 4 | Own small PE, PDB, ELF and x86-64 readers in plain Python. | The application image has no disassembler. No new dependency means no image rebuild. |
| 5 | Binaries and PDBs are read directly. The sealed symbol index is not scanned. | The index hashes some names and is far larger than the PDBs. |
| 6 | Call edges go to one SQLite file per binary, keyed by the content of binary, PDB and reader version. | Work resumes and is shared by all CVEs. |
| 7 | The walk back has no depth limit. It visits each function once and stops only when nothing is left. Only the number of example paths that are written out is limited. | A limit that drops paths silently would look like "not reachable". |
| 8 | Before the walks, the caller lists of each graph are written once as plain arrays, in the same order as the rows of the SQLite file. All workers map the same files. | Most vulnerable functions of a binary lead back to the same large part of it. Reading it from SQLite again for each of them would make this step take more than an hour on a large product. |
| 9 | What the public fixes changed is read by a separate, online refresh and pinned in the repository. The check itself stays offline. | The same input gives the same answer, and nothing about a product leaves the machine. |
| 10 | Missing data never improves a status. `not_present` needs complete symbols. | A gap isn't evidence of safety. |

## Data flow

```
captured build source ─┐
build outputs, imports ├─> inventory ─> linkage ─> harvest ─> vulnerable functions
PDB modules, strings ──┘                             │                 │
                         local feeds (CPE, NVD, OSV, EPSS, KEV)        │
                                                                       v
binaries + PDB/ELF symbols ─> call graph per binary ─> walk back ─┐
captured source + code graph ─> source call graph ──> walk back ──┴─> join ─> ends ─> status and score
```

### 1. Inventory

Sources, strongest first: version macros in the compiled source, a `<library>/<version>` or
`<library>-<version>` folder, a version string in a binary, PDB module and archive names, import names, results
of the existing scanners and the native SBOM. Every entry keeps all its evidence.

The unit is an **instance**: one copy of a library in one binary. A product can hold its own copy of a library
and an older one inside a UI framework, so there is no "version of the product". A source copy (one folder)
is tied to a binary by the source paths of its PDB modules or by its functions. Without a source copy, the few
functions that identify a library show some of its modules; the other modules in the same library folder belong to it too.

Every version belongs to one binary and says how it is known:

| Value | Evidence |
|---|---|
| `proven` | Inside this binary: a string that only this library writes, or the version resource of the library's own file. An imported file passes its proven version on |
| `from_source_copy` | The version macro of the source copy that this binary's debug information or file name points to |
| `guessed` | A folder or file name, functions that fit a copy, or one of several version strings |
| `weak` | A number next to the library's name in the binary |
| `unknown` | Nothing in the binary tells |

A version that contradicts the binary is never `proven`. The table knows for some functions with which release they came
or went (`since`, `until`). A binary with a newer function than its version allows gets the gap
`functions_contradict_version`. The same functions give the lower bound `version_at_least` when the version is unknown.
A source copy never gives its version to a binary that doesn't name it: a UI framework can hold a much newer copy of
the same library. A bare `X.Y.Z` in a binary is not used: object identifiers and other data look the same. Versions
with a letter (`1.0.2k`, `9e`) are compared as such.

`signatures.json` holds what can't be derived: CPE product names, macro names, marker functions and version
strings for well-known libraries. A library outside the table is still found by its folder and macros.

A folder that the build compiled and the target copy doesn't hold is the gap `compiled_folder_not_in_target`.
A folder of bundled code that has neither a version nor a row in the table is `bundled_code_not_identified`: its
CVEs can't be looked up. Prebuilt libraries in the build's workspace are read like build outputs. An operator can
add a folder with the files that really ship (`--shipped`); only those count as shipping binaries.

### 2. Linkage

One value per library and binary:

| Value | Evidence |
|---|---|
| `compiled_in` | object files or functions of the library, not from an archive |
| `static_lib` | PDB module from a `.lib`, or functions of an `.a` of the build |
| `dynamic_import` | import table or `DT_NEEDED` |
| `delay_load` | delay-import table |
| `runtime_load` | the file name as a string, plus an import of a loader function |
| `headers_only` | the debug information names its headers, but no source file or function of it |
| `recipe_only` | the link inputs of this binary name it, but complete symbols show nothing of it |
| `string_only` | only a name or version string |
| `not_linked` | complete symbols, and none of the above |
| `unknown` | none of the above, and the symbols are missing or partial |

Evidence ranks as symbols and import tables first, then link inputs, then the recipe. A recipe is never
proof of linkage. A binary with strings of a library but none of its functions keeps the gap
`library_string_without_its_functions`: the library may be there under changed names.

A single name or string doesn't put a library into a binary. It takes object files of a copy, an archive with several
functions, enough functions of a copy, at least two of the functions that the table lists, or the library's own file. Only plain names count: `Reader::inflate` is a method
of the product and not the library's `inflate`. Some builds give all functions of a copy a prefix or suffix, such
as `z_inflate`. If at least two listed functions share one, the copy is found under that spelling (`function_spelling`), and
its vulnerable functions are looked up the same way. If only a few files of a folder with the library's name are there and none of
its main functions, the gap is `only_part_of_the_library`; without a version the linkage stays `unknown`, because the folder
may be the product's own binding to it.

**Variants.** Linkage can depend on platform and configuration. Each instance records the variant that was
analysed and the conditions under which the build recipe links the library. Lines that only declare or configure
it don't count. If the recipe names it only
for developer variants, the score says so and marks it unproven until a shipping binary was checked. The
status doesn't change.

### 3. Harvest

CPE ranges come from the verified cve-bin-tool database, full descriptions from the NVD index, symbols and fix
references from OSV by alias, then EPSS and KEV. All offline. The result names each feed, its snapshot and
date. A missing feed is a gap for every library, never an empty list.

### 4. Vulnerable functions

Taken from reviewed rows and OSV symbols, then from the description text, then from the public fix. A name counts only if the library's source or a binary
that holds the library has it. Each CVE is analysed at the best level available: `function`, `file` (every
function of a named source file) or `library` (every function of the library that outside code calls). The level
is part of the result. Only the function level can give a `reachable` status.

An advisory about a use after free often names the function that releases the memory next to the faulty one. Nearly every
program calls the first, so a path to it proves nothing. It is recorded in `also_named` and not followed, unless the advisory
names nothing else.

Some advisories affect only programs that call another function ("only applications that call X", "via X()"). The
walk then starts at X, and the record says so.

**Functions of the fix.** Most advisories name no function. `fix_commits.jsonl` holds, per CVE, the fix commits, their files,
and the functions that they changed under the name from before the fix, with a hash of each function before and after. It
holds no upstream code. A commit counts only if a public source names it and the library's own repository has it.

| Rule | Reason |
|---|---|
| A changed function is a `candidate_vulnerable_function` with the basis `fix_commit` | A fix often changes a caller or a helper too |
| Each candidate is traced on its own. The best answer gives the status, and the row lists all of them with low confidence | One reachable helper must not hide which function was reached |
| More than 8 changed functions give no candidate | None of them stands out |
| Tests, documentation, new functions and the library's own programs give no candidate | They aren't the faulty code in the product |
| No fix commit, or none that exists in the repository, leaves the row unknown with that reason | A guess would look like an answer |

A name that the description mentions without calling it the faulty function gives way to the functions that the fix changed,
and goes to `also_named`. A general helper such as `BIO_pop` is called by nearly everything, so its callers say nothing
about the fault. If none of the candidates is in the binary, the row stays unknown (`candidate_functions_absent`).

The hashes also tell whether the compiled source has the function from before the fix, from after it, or neither. Comments,
spacing and version texts don't count.

**Does the advisory's code exist in this copy?** A matching version range isn't enough: old releases can
predate the code that an advisory describes. `code_patterns.json` holds reviewed rows per CVE (file,
function, expression, or just the functions when the advisory names none); an operator can add a file of the same format. If the compiled source is complete and the
pattern, or every function that the advisory names, isn't there, the status is `version_match_code_absent`, with
the pattern, the files searched and their hashes. That isn't `affected`, and it isn't "not affected" either.

**Does the fault need something that this build lacks?** Some faults exist only on a big-endian processor, on another
system, or in a part of the library that can be left out. `preconditions.json` holds reviewed rows with the text of the
advisory. A row counts only if the binary itself disproves the condition: its header names the processor and the format, or
its PDB describes the library's code and has none of the functions of that part, or shows that nothing outside the library
calls the function that switches the part on. A pointer to that function, a shared address or an export could be such a call,
so each of them leaves the row undecided. The status is then `condition_not_met`,
with the condition and the evidence. It holds for this binary only, and OpenVEX still says `under_investigation`.

Whether a call passes a certain value isn't checked, so a mode that is chosen by an argument stays open.

**Was it patched?** The copy's files are compared with the official release, if the operator has put that release
under `data/library-releases/<library>/<version>/`. Line endings are normalised first. Result: `unmodified`,
`modified` with the changed files and whether the vulnerable function is in one of them, or `unknown`.
A release is never downloaded.

**Is it switched on?** The `#if` conditions around the function are recorded. The symbols of the binary decide;
without them the conditions stay an open question.

### 5. Binary call graph

Function ranges come from `.pdata`, the PDB or the ELF symbol and unwind tables. Each range is decoded along
its control flow, then the bytes not reached (jump-table cases) are swept. In swept bytes, which may be data, a branch counts only
if a known function starts at its target.

**Names.** A target gets a name only if a symbol starts exactly there. Everything else is a function of its own,
`sub_<address>`. A jump stub, such as an entry of the table for incremental linking, is replaced by the function that it leads to. The
parts of a split function are one node. If one part jumps into bytes of another part that were only swept, these are
decoded again as code.

**Shared addresses.** A linker can merge functions with equal code. All names of such an address are kept, and edges to
it have the kind `folded`: the call may mean any of them. A path over a `folded` edge doesn't make a function reachable. If
there is no other path, the status is `present_reachability_unknown` with the reason `shared_address_only`.

Edge kinds:

| Kind | Meaning |
|---|---|
| `direct` | call or tail jump to a known function |
| `import` | call through an import slot, joined to the export of another binary in the run |
| `table` | the function address is in a data table or vtable that the caller refers to |
| `inferred` | the caller takes the function's address |
| `inline` | the PDB records an inlined copy in the caller |
| `folded` | several functions share the target's address |

Data tables are nodes of the graph. A table that points to another table keeps the chain. A table without a symbol size ends
at its last pointer, so a constant behind it isn't part of it. Calls through a register or an
unknown pointer are counted as unresolved per function; they are the reason why "no path found" stays
`present, reachability unknown`.

Only x86-64 is decoded. Other machines, managed code and files without function ranges are named gaps.

### 6. Source call graph and join

Library functions and calls are read from the captured source. Product calls come from the code graph and, where
it has none, from the captured source too. Calls are matched by name, so a source edge is weaker evidence than a direct
binary edge. The join marks every edge and path `both`, `binary_only` or `source_only`. A call that only the
source shows may be inlined, compiled out or dead. If the binary was followed and nobody calls the function there, the
callers in the source belong to other binaries, and the row stays unknown (`no_caller_found`).

**Pointers.** A function whose address the product only keeps, for example in a callback, has no known caller. A path
through such a step stays unknown (`only_possible_callers`), and the row names the step in `open_steps`, because a person
can often settle it at once. An
address in a table is different: the caller refers to that table, so the edge counts, with at most medium confidence.

### 7. Ends of a path

For each path: the first product function that calls the library, the function where the walk ends, and any function on
the way that receives data from outside. Two sources name such functions: the security tags, and the operator's list of
[declared entry points](../operations/job-tuning.md). Binaries are grouped as client, server,
tool, test or unknown, with the reason.

Everything in a library's own file belongs to the library, and so do its plugins (`plugins` in the library table). If one
public function of the library calls another, that says nothing about the product, so only callers in other binaries count.

**Declared entry points.** Each entry is looked up by function and path in the captured source, then in the binaries. A
symbol counts as sure only if its module was built from that file or no other function has the name. The entry's `sender`
decides: `local_user` is trusted input, everything else is untrusted. An entry with `certain = false`, or one that can't be
tied to one symbol, is only a possible input: the path stays `reachable_input_unproven`. An entry that is found nowhere is a
gap.

This step answers only "was untrusted input shown to arrive". It has no answer for the opposite: functions that read
input often return it to their caller, so a path without a receive function proves nothing. Such a path is
`reachable_input_unproven`.

**Whole-program store.** The shared reachability core sweeps forward from untrusted input over the program's source. Its
store is an optional input of the operator command (`--program-store`). If the core reaches a function that the CVE is
about, the row becomes `reachable_attacker_input`. Any other answer of the core is recorded in `program_answer` and changes
nothing, because the store may not cover the library's code. This package doesn't build a second forward sweep.

### 8. Status and score

| Status | Rule |
|---|---|
| `reachable_attacker_input` | a path passes a function that receives untrusted data, or the whole-program store shows one |
| `reachable_input_unproven` | a path from product code exists, input not shown |
| `reachable_trusted_input` | the only input functions on the paths are declared with the sender `local_user` |
| `present_reachability_unknown` | the code is there, no path was shown, or data is missing |
| `condition_not_met` | the fault needs a processor, system or part of the library that this binary provably lacks |
| `version_match_code_absent` | the range matches, but the advisory's code isn't in the compiled source |
| `not_present` | this binary has complete symbols, the compiled copy defines the function, and the binary has neither it nor an inlined copy |
| `fixed` | the compiled source has the reviewed pattern of the fix |

"Passes a function" is control flow. The record says so: it doesn't claim that the bytes arrive unchanged.

The record carries the CVSS base score and vector, the changes to exploitability with their reasons, EPSS, KEV, a
confidence and a one-sentence reason. The CVSS base score is never rewritten.

`unknown_because` names the one reason for a `present_reachability_unknown`, so that they can be counted. An advisory about
big-endian machines without a reviewed row gets low confidence, because all binaries that can be read are little-endian. Its
status stays: a word in the text isn't a reviewed condition.

The machine output has one row per CVE and binary. The report has one line per CVE and library version, with the best
result first and the binaries that have it.

## Consumers

- `job_review_data_indexing` puts the observations in the index, so review packages and agents can query them.
- `job_openvex_export` turns reachable CVEs into `affected` and the rest into `under_investigation`. This job
  never causes `not_affected`.
- The final report and the operator command print the same table.

All three behave as before when the artifact is absent.

## Restarts of older runs

A run frozen before this job has no configuration section for it. The comparison fills in the shipped, switched-off
section, so the configurations are equal and the graph is the frozen one. Switching the job on is a
configuration change: do it for new runs, not while an older frozen run still needs a restart. For a sealed
run use the operator command. It reads the run and writes elsewhere.

## Telemetry

Each step writes one event with elapsed time, peak memory, bytes read, items in and items out. The sealed summary holds
the counts described in the operations page. The share of CVEs with an answer other than
"unknown" is the figure to watch.

## Limits

- Name-based source edges can join two functions with the same name.
- A table edge shows that the address is available to the caller, not that the call happens.
- Release PDBs without private symbols have no inline records, so an inlined copy can't be excluded.
- A fix can repair a function other than the faulty one. That is why its functions stay candidates.
- Projects don't publish a fix commit for every CVE. Those rows need a reviewed row or a person.
- Without the official release, a fix backported without a version change can't be seen. A CVE id in the
  library's source is reported as a hint, not as proof.
- Which variant ships can't be derived from a build. It takes a shipping binary.
