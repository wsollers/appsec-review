---
title: "Known vulnerabilities in bundled libraries"
kind: "architecture"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_dependency_intelligence", "job_library_reachability", "job_openvex_export"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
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
| 9 | Missing data never improves a status. `not_present` needs complete symbols. | A gap isn't evidence of safety. |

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
is tied to a binary by the source paths of its PDB modules or by its functions, and gives that binary its version.

A version is `proven` (version macro of the copy that was compiled into this binary, or a marker string that
only this library writes), `guessed` (folder name, scanner), `weak` or `unknown`. A bare `X.Y.Z` in a binary is
not used: object identifiers and other data look the same. One next to the library's name is `weak`; it lowers the
confidence of everything that follows from it. Versions with a letter (`1.0.2k`, `9e`) are compared as such.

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
| `recipe_only` | the link inputs of this binary name it, but complete symbols show nothing of it |
| `string_only` | only a name or version string |
| `not_linked` | complete symbols, and none of the above |
| `unknown` | none of the above, and the symbols are missing or partial |

Evidence ranks as symbols and import tables first, then link inputs, then the recipe. A recipe is never
proof of linkage. A binary with strings of a library but none of its functions keeps the gap
`library_string_without_its_functions`: the library may be there under changed names.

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

Taken from OSV symbols, then from the description text. A name counts only if the library's source or a binary
that holds the library has it. Each CVE is analysed at the best level available: `function`, `file` (every
function of a named source file) or `library` (every function of the library that outside code calls). The level
is part of the result. Only the function level can give a `reachable` status.

Some advisories affect only programs that call another function ("only applications that call X", "via X()"). The
walk then starts at X, and the record says so.

**Does the advisory's code exist in this copy?** A matching version range isn't enough: old releases can
predate the code that an advisory describes. `code_patterns.json` holds reviewed rows per CVE (file,
function, expression, or just the functions when the advisory names none); an operator can add a file of the same format. If the compiled source is complete and the
pattern, or every function that the advisory names, isn't there, the status is `version_match_code_absent`, with
the pattern, the files searched and their hashes. That isn't `affected`, and it isn't "not affected" either.

**Was it patched?** The copy's files are compared with the official release, if the operator has put that release
under `data/library-releases/<library>/<version>/`. Line endings are normalised first. Result: `unmodified`,
`modified` with the changed files and whether the vulnerable function is in one of them, or `unknown`.
A release is never downloaded.

**Is it switched on?** The `#if` conditions around the function are recorded. The symbols of the binary decide;
without them the conditions stay an open question.

### 5. Binary call graph

Function ranges come from the PDB, `.pdata` or the ELF symbol and unwind tables. Each range is decoded along
its control flow, then the bytes not reached (jump-table cases) are swept. Edge kinds:

| Kind | Meaning |
|---|---|
| `direct` | call or tail jump to a known function |
| `import` | call through an import slot, joined to the export of another binary in the run |
| `table` | the function address is in a data table or vtable that the caller refers to |
| `inferred` | the caller takes the function's address |

Data tables are nodes of the graph. A table that points to another table keeps the chain. Calls through a register or an
unknown pointer are counted as unresolved per function; they are the reason why "no path found" stays
`present, reachability unknown`.

Only x86-64 is decoded. Other machines, managed code and files without function ranges are named gaps.

### 6. Source call graph and join

Library functions and calls are read from the captured source. Product calls come from the code graph and, where
it has none, from the captured source too. Calls are matched by name, so a source edge is weaker evidence than a direct
binary edge. The join marks every edge and path `both`, `binary_only` or `source_only`. A call that only the
source shows may be inlined, compiled out or dead.

### 7. Ends of a path

For each path: the first product function that calls the library, the function where the walk ends, and any function on
the way that the security tags mark as a remote entry for untrusted data. Binaries are grouped as client, server,
tool, test or unknown, with the reason.

This step answers only "was untrusted input shown to arrive". It has no answer for the opposite: functions that read
input often return it to their caller, so a path without a receive function proves nothing. Such a path is
`reachable_input_unproven`.

One function, `ends.attacker_input`, holds this step. The shared reachability core, which sweeps forward from
untrusted input over the whole program, replaces its facts when it is available. This package doesn't build a
second forward sweep. Its graphs keep what the core needs: binary, function, address, module source files and edge kind.

### 8. Status and score

| Status | Rule |
|---|---|
| `reachable_attacker_input` | a path passes a function that receives untrusted data |
| `reachable_input_unproven` | a path from product code exists, input not shown |
| `reachable_trusted_input` | reserved for the shared core's answer that only trusted input arrives; not given today |
| `present_reachability_unknown` | the code is there, no path was shown, or data is missing |
| `version_match_code_absent` | the range matches, but the advisory's code isn't in the compiled source |
| `not_present` | this binary has complete symbols, the compiled copy defines the function, and the binary has neither it nor an inlined copy |
| `fixed` | the proven version is outside every affected range |

"Passes a function" is control flow. The record says so: it doesn't claim that the bytes arrive unchanged.

The record carries the CVSS base score and vector, the changes to exploitability with their reasons, EPSS, KEV, a
confidence and a one-sentence reason. The CVSS base score is never rewritten.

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
- Without the official release, a fix backported without a version change can't be seen. A CVE id in the
  library's source is reported as a hint, not as proof.
- Which variant ships can't be derived from a build. It takes a shipping binary.
