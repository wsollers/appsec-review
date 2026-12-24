---
title: "C/C++ compiled-analysis operations"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_clang_static_analysis", "job_codeql_analysis", "job_cpg_analysis", "job_cpp_compiled_analysis", "job_cpp_symbol_index", "job_language_build"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# C/C++ compiled-analysis operations

`job_cpp_compiled_analysis` consumes the accepted `job_language_build` handoff and discovers native
projects from accepted generic build receipts at any normalized target-relative root, retaining
unsuccessful planned projects as blocked coverage. There is no
repository-specific project list, required `projects/` prefix, or expected count. Each project keeps
the generic build-unit identity and
independent checkpoints inside project-batched graph tasks.

The real Dagster graph is:

```text
accepted generic language-build handoff
  -> verify native workspace manifests, artifacts, recipes, images, and source mappings
  -> copy accepted source/build products into analysis scratch
  -> normalize compile/link records and catalog objects/libraries/executables
  -> compiled index | Clang AST | LLVM IR | Infer | binary/symbol index
  -> verified composite manifest and accepted handoff
     -> (independent consumers) job_cpp_symbol_index (clangd) | job_cpg_analysis (Joern)
```

The generic native executor described in [`language-build.md`](language-build.md) owns the accepted
build. The compiled-analysis job does not rerun that build for AST, IR, Infer, or binary analysis.
The clangd symbol index and the Joern CPG run as independent jobs over this job's accepted handoff;
see [`cpp-index-jobs.md`](cpp-index-jobs.md). The separate cross-language `job_codeql_analysis` owns traced rebuilds and CodeQL
evidence for this and every other supported language; see
[`codeql-analysis.md`](codeql-analysis.md). The pipeline never runs target executables or tests.

Materialized native receipts must bind a capture-backed `native_compile_database`; a build-system
`compile_commands.json` alone is not the current admission contract. Mixed-family native components
use their captured database through the same analysis path. Missing capture on a materialized
native receipt is rejected; an explicitly empty capture produces blocked coverage.
Compiler logs are not heuristically parsed. Normalization accepts only bounded compilation
semantics needed by Clang replay, removes output/dependency-generation actions, maps source paths,
and binds every unit to the case, source snapshot, command hash, compiler image, and source hash.

Normalization also removes options that make a compiler load or run something the build supplied:
compiler plugins, configuration, specs and response files, `-mllvm`, and replacements for the
compiler's own programs (`-B`, `-wrapper`). `compiler_options.py` holds the list. Each dropped option
is recorded once per project, with the number of commands that had it, under
`dropped_compiler_options` in `cpp-compiled-summary.json`; the project catalog has the same record.
The record lists at most 50 options and cuts long ones, and `distinct_options` keeps the full count.
Each normalized command also lists its own under `dropped_options`.

Every other option is handled in one of three ways:

| Option | What happens |
|---|---|
| Macros, include paths, forced headers, `-std`, `-x`, `-target`, `-ansi`, `-undef`, `-pthread`, and everything starting with `-f`, `-m` or `-W` | Repeated. This includes options that change what the code means without a macro, such as `-fwrapv`, `-fno-delete-null-pointer-checks`, `-funsigned-char` and `-m32`. |
| Outputs, messages, debug information, profiling and link options | Not repeated and not recorded, because they do not change what a source file means. |
| Everything else, such as `-O2`, `-isysroot`, `-nostdinc` and any option the job does not know | Not repeated, and recorded as left out. |

Left-out options are recorded like dropped ones, under `left_out_compiler_options` in the summary and
the project catalog, and under `left_out_options` in each normalized command. The replay runs without
optimization, so any level except `-O0` is recorded. It matters because a level sets macros such as
`__OPTIMIZE__`, which select other code in the system headers; `_FORTIFY_SOURCE`, for example, has no
effect in the replay. `build_compiler` in each command and `build_compilers` in the summary name the
compiler the build ran. The replay always uses Clang 18, as C++ when the build ran a C++ compiler or
the source file has a C++ suffix. The build's compiler version is not known.

An option that can carry macros or include paths (response, configuration and specs files, `-Wp,`
lists, `-B`, `-isysroot`, `-nostdinc`, `-stdlib`) leaves a gap when it is dropped or left out, because
the replay may see different code. The gap gives the number of affected commands, the job finishes
`COMPLETED_WITH_GAPS`, and the compile, AST, IR and Infer coverage is partial. Any other dropped or
left-out option is not a gap by itself; nearly every build has an optimization level. If a source file
cannot be replayed without an option, that file gets the usual replay gap. The seeded replays, Infer,
Clang static analysis, clangd and Joern all use the normalized commands.

Compiles captured from other families (phpize under `buildenv-php`, setuptools under
`buildenv-python`) keep their absolute system include directories, such as
`/usr/include/php/20230831/main` and `/usr/include/python3.12`. `tool-native-cpp` installs the same
PHP and Python development packages at the versions those build environments pin, so these paths
resolve to the same headers in the replay; see `containers/tools/native-cpp/README.md`. Joined
`-isystem`, `-iquote` and `-idirafter` forms are retained like `-I`.

A target that uses CMake's `target_precompile_headers` is built with a generated wrapper
(`cmake_pch.h` or `cmake_pch.hxx`) and a precompiled file next to it. Neither works in a replay: the
wrapper names headers by their path in the build container, and the precompiled file only fits the
options of the original build. Normalization therefore replaces the wrapper with one `-include` for
each header it names. The source sees the same headers in the same order, but not as system headers,
so their warnings are no longer hidden. The replacement happens only when the wrapper has exactly the
form CMake writes and every absolute path in it lies in the accepted source or build tree; any other
forced header stays as the build named it. Every job that replays the normalized commands gets the
result: the AST, IR and Infer replays, the symbol index, the code property graph, Clang static
analysis, alias analysis, CBMC, ESBMC and Lean model generation. PoC generation compiles in the build
image from the captured command, where the wrapper's paths exist, so it keeps the wrapper and leaves
out only Clang's precompiled file.

The AST and IR replays write a per-unit receipt. When only some units fail, the job indexes the
others and records one gap per failed unit: a missing header is named
(`<path>: ast replay header not found in tool-native-cpp: php.h (...)`), and other failures carry
the exit code and the first compiler error line. A missing header is never read as an empty or
clean unit.

A build that forces shared headers into every file makes the AST replay print hundreds of megabytes
per file. The replay reads that dump as text, decodes only the selected declarations and runs up to
four files at a time. Its time limit grows with the number of files it runs: 20 seconds per file, at
least 30 minutes and at most 2 hours. Each file also has its own limit of 180 seconds, and a file that
exceeds it costs only that file. If the replay reaches its own limit, the finished files are kept and
a gap gives how many of how many were completed.

Ordinary build or analysis-tool failures have branch/project gap fallbacks; an active
execution-safety stop can prevent those fallbacks from publishing. Corrupt source mappings,
escaped paths, changed artifact hashes, duplicate shards and invalid manifests stop publication.
Malformed produced compile databases have an explicit `INVALID_COMPILE_DATABASE` fallback, rather
than being uniformly classified as accepted-input integrity exceptions, while `tool-native-cpp`
binary inspection receipts (`"tools"` mappings) and replay/catalog `compile_unit_id` bindings fail
closed into explicit gaps on missing or non-mapping entries rather than producing empty clean
shards.

## Infer decision

Infer 1.3.0 is an enabled compiled-analysis branch. Its immutable MIT-licensed Linux release is
hash-pinned in `containers/tools/infer/assets.lock.json`, packaged without build-time network
access, and executed under the central scanner boundary. The adapter rewrites the normalized
compilation database to stable read-only container paths and uses Infer's bundled LLVM/Clang 21
frontend. It does not rerun the target build or execute target binaries. That frontend parses each
unit against the system C/C++ headers, so the Infer image is built `FROM`
`appsec-review/tool-native-cpp:1.0.0` (catalog dependency `tool-native-cpp`;
`containers/tools/infer/Dockerfile`), the C/C++ replay image, which also carries the PHP and Python
development headers the build environments compile against. Infer therefore resolves the captured
compiles' includes, extension headers included, exactly as the replays do, rather than on the bare
Ubuntu base, where every unit failed with `'stdio.h' file not found`.
`containers/tools/infer/tool.toml` names the same base as its `dependency`;
`tests/test_container_builds.py` checks every tool manifest's `dependency` against its
Dockerfile's final base.

The producer retains Infer's JSON report, execution receipt, compilation database, and log as
run-owned artifacts. Each observation resolves through the accepted source mapping and is indexed
as tool evidence rather than an adjudicated finding. A capture-count mismatch, invalid report,
timeout, OOM, nonzero exit, or unmapped result path is an explicit coverage gap.
Infer may report `/target/source/<path>` or project-relative `source/<path>`. Both resolve
only through the prepared source mapping and its verified source hash; foreign roots,
bare paths and traversal do not acquire authority. The Infer adapter identity is included
in both branch checkpoints and index fingerprints, so a mapping repair cannot reuse an
old empty observation index.

## Blind evaluation boundary

The target is scanned without evaluator answers. Target-specific ground truth, expected detections,
source-to-sink mappings, and remediation notes live only in the separate evaluator-guide
repository, outside the target and `runs/` roots. The framework retains only the repository
and commit of each in
[`../reviews/native-evaluator-guide.lock.json`](../reviews/native-evaluator-guide.lock.json).
Tests reject answer-bearing target paths or prose and reject evaluator-guide material in run-owned
artifacts. Evaluators may read the guide only after a blind run completes; it is never mounted into
review workers, tool containers, retrieval indexes, MCP, or prompts.

The Linux calibration workspace is an original, concept-only implementation informed by the
hash-pinned CMU SEI CERT Secure Coding Standards revision recorded in the external guide. No source
example was copied, and no MISRA Example Suite or CodeQL test source was used. No rule identifiers,
weakness labels, or local defect map is present in the scan root.

## Joern status

Joern is deprecated and shipped disabled (`jobs.job_cpg_analysis.settings.enabled = false`), so it
is absent from the default graph; `job_clang_static_analysis` and `job_cpp_symbol_index` are the
consumers of this handoff that run by default. When enabled, the independent `job_cpg_analysis` consumes this job's
accepted handoff, runs the pinned `tool-joern` c2cpg frontend per accepted project, and retains each
CPG as run-owned evidence. General CPG/PDG coverage is still unavailable: the shard retains a
`BLOCKED` evidence marker and zero security observations. The enabled seeded path can additionally
publish bounded per-function export facts with partial coverage; retaining a CPG binary alone does
not provide those facts. See [`cpp-index-jobs.md`](cpp-index-jobs.md) and
`containers/tools/joern/README.md`.

## Seeded mode

With `jobs.job_codeql_analysis.settings.export_queries.mode = "seeded"` (the central default) the IR and
AST branches replay only the translation units that contain a finding location, publish only the
call-graph neighborhood of the seed functions (depth and seed limit from the same setting) and add a
flow summary per function (blocks, edges, dominators, post-dominators, def-use). A third replay, `native.py cfg`
(`clang --analyze` with `debug.DumpCFG`), is parsed by `clang_cfg.py` into a source-level `clang::CFG` per
function and attached to the matching flow row as `source_cfg` (short circuits, loops, `switch` and
destructors as blocks; blocks carry no line numbers, named `source_cfg_no_block_lines`; overloads are
`source_cfg_ambiguous`; a failed replay is `source_cfg_unavailable` and costs only the CFG). Bounds are in
`[jobs.job_cpp_compiled_analysis.settings.seeded_bounds]` (`function_limit`, `unit_limit`, `block_limit`,
`include_scan_files`); every bound hit is a named gap. Zero seeds is a nonexecuted scope with a gap and the job
is `COMPLETED_WITH_GAPS`; a failed replay is a gap on the seeds that unit carried. `mode = "whole_program"`
keeps the previous behavior. The `native.py` change alters the `tool-native-cpp` image identity: rebuild
and re-pin it. Contract: `docs/architecture/seeded-neighborhoods.md`.

Seeded IR neighborhood, seed-ledger, range and unit-handoff keys are opaque
`<compile_unit_id>:<linkage_name>` identities, not display names. The handoff's `functions`
map retains display names and compiler linkage separately. Direct calls use `callee_linkage`:
the definition in the calling TU wins; otherwise only a unique external-linkage definition in
the project is eligible. Multiple external definitions remain a named ambiguity and a TU-scoped
declaration, never an arbitrarily selected definition. Internal-linkage definitions cannot bind
calls from another TU. Equal innermost source ranges leave the seed unresolved. Missing debug
definition lines produce unlocated IR entities and no range entry, not exact line-one locations.
AST name filters are only compiler queries; reported `mangledName` values exclude unrelated
overloads. A declaration without linkage metadata retains a named membership uncertainty rather
than a display-name identity join.

AST locations use Clang `loc` or `range.begin`, including file elision in dump order. They resolve
only through a unique accepted source mapping whose original bytes still match its hash.
Byte offsets (or validated line/column positions) locate the reported token; UTF-8 bytes and CRLF
are not normalized. Header nodes retain header provenance, not the including TU's path.
Missing, conflicting, unmapped or macro spelling/expansion locations retain raw Clang metadata
and TU identity with an `ast_location_unresolved` gap and no fabricated normalized location.
These repairs invalidate prior seeded checkpoints and AST index/checkpoint identities; they
require no tooling image rebuild.

## Evidence and recovery

Bulk products live under ignored `runs/<run-id>/`. Accepted `build`, `compiled`, `analysis`, and
`observations` shards are queryable through the existing bounded MCP `search`, `find`,
`read_excerpt`, `trace`, `resolve_evidence`, and `coverage` interfaces. Build artifacts and tool
observations are evidence, not adjudicated findings.

The acceptance task writes `cpp-compiled-summary.json` (schema
`appsec-review/cpp-compiled-analysis/2`, described by
[`../schemas/cpp-compiled-analysis.schema.json`](../schemas/cpp-compiled-analysis.schema.json)).
It records `branch_count` 5 and one `<case-id>:<branch>` disposition per project and branch, either
`SUCCEEDED` or `COMPLETED_WITH_GAPS`; a project blocked upstream is recorded as
`COMPLETED_WITH_GAPS` with its named gap. A planned native unit that was never built (a `BLOCKED`
or failed language-build receipt without a workspace) becomes a blocked project whose gap names the
unit, the upstream failure and the job that failed; `job_clang_static_analysis` and
`job_cpp_symbol_index` carry that gap as an unavailable scope, so all three are
`COMPLETED_WITH_GAPS`. Only a target with no native unit leaves the plan step `NOT_APPLICABLE` with an
empty disposition map. A project whose `CMakeLists.txt` is at the target root has root `.`.

The job handoff separately publishes structured per-project, per-branch dispositions for resume
planning. Incomplete branches that are not checkpointable carry `disposition = "GAP"` and prevent
accepted-attempt reuse. Checkpointable seeded coverage limitations remain reusable; the summary's
disposition map is unchanged.

Use the admitted recovery path for the same frozen application run. Re-executing preparation
recreates the case root and the project's local branch checkpoints; branch reuse therefore depends on
the prepared case surviving. Checkpoints are kept in the attempt's `checkpoints/<project>/` folder,
outside the case root that the tool containers can write to. The [canonical job page](job_cpp_compiled_analysis.md) records these
selective boundaries and the distinction between branch-declared gaps and shard coverage.
Generic build reuse is decided upstream from source, recipe, dependency, image, probe,
executor, capture, and handoff identities. An Infer image or adapter change affects Infer
fingerprints only; a compile identity invalidates the dependent compiled, AST, IR, Infer, and binary
branches, and, through the accepted scope identity, the independent clangd and Joern jobs. Cross-language CodeQL has its own database and query checkpoints.

The job runs the checkout's `containers/tools/native-cpp/native.py`, not the copy in the image, so that file's
SHA-256 is the job's input identity. A change to it alone makes the resume plan show `RUN` with the reason
`input identity changed`, also for a run whose accepted attempt was recorded without this identity.


## Tuning and whole-job recovery: `job_cpp_compiled_analysis`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.seeded_bounds.block_limit` | `2000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.seeded_bounds.function_limit` | `400` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.seeded_bounds.include_scan_files` | `4000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.seeded_bounds.unit_limit` | `64` | coverage | positive integer; exact parser/cross-field bounds† |

† The [executing job/parser](../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.plan.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.prepare.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.catalog.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.compiled.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.ast.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.ir.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.infer.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.binary.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.acceptance.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
