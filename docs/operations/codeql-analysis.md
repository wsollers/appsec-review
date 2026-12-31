---
title: "Cross-language CodeQL analysis"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_code_graph_index", "job_codeql_analysis", "job_evidence_collection", "job_language_build", "job_project_build", "job_review_data_indexing", "job_review_prioritization"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Cross-language CodeQL analysis

`job_codeql_analysis` is the sole CodeQL producer. Its trimmed predecessor barrier runs immediately
after `job_artifact_indexing`, `job_cpp_symbol_index`, and `job_tree_sitter_ast` (plus consumed
`job_target_catalog`, `job_language_build`, `job_cpp_compiled_analysis`, and
`job_evidence_collection` outputs, without waiting on unconsumed `job_clang_static_analysis`,
`job_debug_symbol_indexing`, `job_artifact_security_analysis`, `job_post_build_security_assessment`,
or `job_change_context_analysis`), in Dagster's `wave1_review`. Up to `settings.concurrency` (4 in the
base recipe) database, query and export actions run at once, as far as the resource budget admits them: with the
shipped budget only one graph export runs at a time. The job never
discovers a second target snapshot: it plans from declared `Job.consumes` `Artifact` inputs
(`src/appsec_review/jobs/artifacts.py`, including `BUILD_WORKSPACES` with `kind="dir"`) and
verifies every source hash before use. The shared implementation lives in `src/appsec_review/codeql/`
and `src/appsec_review/jobs/job_codeql_analysis/`; language-specific jobs do not own a second
CodeQL runtime, SARIF normalizer, or retrieval schema.
The [canonical job page](job_codeql_analysis.md) links generated step, input and `Artifact`
declarations (`CODEQL_DATABASE` with `kind="dir"` and schema `appsec-review/codeql-database-dir/1`,
`CODEQL_OBSERVATIONS`, `CODEQL_GRAPH_EXPORT`, and `CODEQL_PLAN_AND_SUMMARY`). The configured job has
three steps, and its execution step schedules internal actions rather than separate configured steps:

1. `plan.inventory` validates the pinned runtime live and partitions accepted target/build scopes.
2. `execution.scopes` preflights runtime declarations, then advances each ready scope concurrently
   (bounded by resource admission and execution-safety policy; an active fail-stop policy may stop
   before a scope-local fallback is published) through database creation/reuse, zero-copy read-only
   `database_source` query profiles, bounded SARIF normalization and optional graph export.
3. `acceptance.publish_handoff` composes the retrieval manifest and publishes scope, query and
   export dispositions inside the immutable instance directory (`current/out/`).

If one of these steps faults, it is retried once. A second fault fails the job and the run
(`Job.stop_on_fault`), so a planning or publication defect is fixed and restarted rather than sealed
as an empty analysis. A scope whose database, query set or export fails is still a named gap.

Input admission requires the accepted target-catalog, language-build, artifact-indexing and
C++-compiled-analysis handoffs, plus the catalog-document and language-build receipt datasets
that the loaders always read. Missing mandatory inputs are rejected before execution. Other
declared inputs remain optional and retain gaps when absent; optionality never permits invalid,
changed or unsupplied bytes to stand in for accepted evidence. Scheduling edges alone grant no reads.

Checkpoint and cache identities bind target and file hashes, accepted handoffs, build receipt and
protected argv, environment image, dependency identity, declared CodeQL/extractor/runner/query
releases, limits, query profile, database tree, and normalizer release; supplied platform trees are
not customer-evidence fingerprints. Query profiles have independent checkpoints and SARIF
artifacts, so changing or failing a custom suite does not invalidate the database or erase the
default-suite result.

## Supported coverage

The pinned Linux x86-64 runtime is inventoried live before planning. C/C++, Go, Java/Kotlin, and
C# are centrally configured as `build` and use `manual` executor databases that replay the exact
protected configure/build argv captured by `job_language_build`. JavaScript/TypeScript and Python
and Ruby are configured as `source` and use `none` executor databases. Rust uses the pinned
source/no-build extractor layered onto the accepted Rust build image so the semantic analyzer can
load Cargo metadata without replaying or executing the target build; missing Cargo manifests,
lockfiles, accepted Rust images, or semantic-analyzer coverage are explicit gaps.
GitHub Actions is analyzed only when accepted `.github/workflows/*.yml` or `.yaml` files exist.

The job-level typed default is `auto`, with fixed per-language overrides in the checked-in TOML that
preserve the behavior above. Valid configuration values are `build`, `source`, `auto`, and
`disabled`. Legacy `manual` and `none` input values normalize one way to `build` and `source`, so
the immutable resolved configuration uses only the canonical vocabulary. The deterministic
evaluator selects `build` only when the accepted descriptor and materialized build receipt
(`SUCCEEDED` or `COMPLETED_WITH_GAPS` with a retained workspace and replayable command set, carrying
any upstream build gaps into the planned scope) declare
the build capability; it selects `source` only for a declared source/no-build capability.
`disabled` records `SKIPPED_POLICY`, unsupported languages with positive accepted evidence record
`SKIPPED_NA`, and missing extractors, replayable commands, toolchains, databases, SARIF, or required
evidence remain `GAP`. The planner reconciles all accepted C/C++, Go, Java/Kotlin and C# source
identities against receipt-backed scopes and decisions. Files without a matching receipt retain
an explicit missing-build-inventory decision and gap (or `SKIPPED_POLICY` when disabled). They never
get an autobuild scope. Only C# has a fallback without a build, and it is an explicit decision (see
[C# without a build](#c-without-a-build)).
Any `GAP` decision, retained plan/publication gap, failed scope or incomplete export makes
`acceptance.publish_handoff` and the job `COMPLETED_WITH_GAPS`, including plan-only Visual Basic,
F# and Swift coverage gaps. Zero observations or zero runnable scopes do not erase missing coverage.

Auxiliary build evidence such as package-catalog commands is never replayed as compilation. When
the accepted producer labels commands, CodeQL selects only the ordered `configure` and `build`
commands and requires their role sequence and arity to match the accepted recipe. A roleless
command inventory is usable only when its complete ordered sequence has exactly the recipe's
configure/build arity; the roles are then derived from that immutable recipe order. Extra, missing,
or mixed-role inventories are rejected as gaps instead of guessed. Replay uses the protected argv,
working directory, and environment that the accepted build actually executed, not reconstructed
recipe text.

Visual Basic and F# are not implied by C# coverage. PHP and raw WebAssembly are recorded as
`SKIPPED_NA`. Swift remains an explicit platform gap. Ruby source analysis is accepted only when
the live pinned runtime reports the Ruby extractor and the locked official Ruby query pack; a
missing extractor or pack is a coverage gap, never clean Ruby coverage.

### C# without a build

`build` stays the first choice for C#. With `settings.csharp_source_fallback = true` (the default), the
C# files that no usable build covers are put in one source-only scope: executor mode `none`, CodeQL
`--build-mode=none`. Files of a successful build stay in their build scope, and no file is in two scopes.

- `plan.json` has the decision `source:csharp` and, under `source_fallbacks`, the file count, the reasons
  (for example no matching build receipt) and the image. The published summary repeats `source_fallbacks`.
- The database and each query result carry a gap: the results come from source-only extraction, package,
  framework and generated-code references may be unresolved, and missing results are not evidence of
  safety. For example, SQL queries through an unresolved database library are not reported.
- With the [Windows analysis container](#windows-analysis-container) on, the scope runs there. Its image has the
  .NET runtime, and the library types of .NET, ASP.NET Core and .NET Framework 4.8.
- On other hosts it runs in the runtime of the `dotnet` build image, because the extractor needs `dotnet`. If that
  image has no pinned ID, or the declared component releases are missing, the files stay a gap. This image has
  no .NET Framework types: SQL injection through `System.Data.SqlClient` is then not found.
- The container has no network. The extractor tries a package restore for each project; a failed restore
  is not an error, and the references of that project stay unresolved.
- If the build replay of a C# scope fails, times out or captures no source file, a second source-only scope takes
  exactly its files, except files that another C# scope has in a finished database. The plan is written before
  the replay, so this scope is not in `plan.json`: `source_fallbacks` in the published summary has its reason and
  the replaced scope IDs, and `graph-exports.json` lists it under `fallback_scopes`. With
  `csharp_source_fallback = false`, a failed C# replay stops the review as for the other languages.
- A failed extraction is a gap that counts the files as not assessed. It does not stop the other scopes.
- A failed or timed-out query set, or graph export, on a source-only scope is a gap with the scope and the file
  count. The results of the other query sets are kept. The same holds for results that are malformed or, after
  reduction, still over their limits. Every other fault stops the review: a link or a replaced file in the
  output, an export whose hash differs from its manifest, a changed target snapshot, a fault of the container or
  its volumes, and any error the job does not know. Every query failure on a built scope also stops it.
- The same rule holds for the database step and for a build replay with a fallback. Only a non-zero exit, a
  timeout or an extraction that captured no file is a gap or starts the fallback.
- A Windows analysis image built before the .NET runtime was added fails with a gap that says to rebuild it. The
  scope does not move to the Linux image.
- A review without builds (`no_build`) keeps C# as `SKIPPED_POLICY`, because the package restore evaluates the
  target's project files.

### Threat models for C#

CodeQL's default threat model covers remote input only. `settings.csharp_threat_models` names the CodeQL threat
models that the C# queries add to it, for built and source-only scopes. The default is `["file"]`: programs often
open files that other people made. The command line, environment and registry are not sources, so a
command-line tool can have no results although it passes its arguments to a shell.

- Allowed values are `local` and its parts `commandargs`, `database`, `environment`, `file`, `stdin` and
  `windows-registry`. An empty list keeps remote input only.
- The added models are in the query policy of each C# result and in the identity of its query checkpoint. Other
  languages keep their arguments and identities.
- CodeQL 2.27.0 knows `File`, `FileInfo` and `FileStream` as file sources, but not `new StreamReader(path)`.
- The setting is not written to the frozen configuration of a run unless it is configured, so sealed jobs stay
  reusable. If `job_codeql_analysis` runs again, only its C# queries are new work.

## Runtime and checkpoints

The licensed base image is operator-provided. No proprietary payload is committed. The configured
`audit-codeql:custom-2.27.0` source image adds the release-pinned CERT C++ coding-standards pack to
that base. The supplied asset lock describes CLI/extractor/query capabilities; the customer review
does not hash the lock, license, installed trees or supplied packs. Runtime reuse instead requires
operator-declared component releases under `[review_policy.releases]`. Missing declarations disable
reuse rather than trigger payload hashing. Configuration and capability incompatibilities still
fail explicitly. Required image layering uses the separately configured
[bounded builder](performance-assurance.md#scheduling-and-limits); an unavailable backend cannot
be replaced by an uncustomized base image. A derived image layers that payload onto each accepted build image and runs as a distinct non-root
user on Docker's bridge network so manual builds can restore declared dependencies,
read-only root filesystem, dropped capabilities, bounded memory/CPU/PIDs, and bounded head/tail
logs. The source-only C# scope has no network. Builds need that egress until a dependency proxy is hosted (see [TODO](../TODO.md)).

The runtime `/tmp` tmpfs is `noexec`, except for a database replay that runs Gradle (a `gradle` or
`gradlew` launcher, or a recorded `GRADLE_USER_HOME`). The accepted build environment keeps the
Gradle user home under `/tmp`, and Gradle and the Android plugin's AAPT2 run native binaries they
extract there, so those replays get an executable `/tmp`. The execution receipt records
`tmp_executable`. A Go build whose accepted `GOFLAGS` includes `-mod=mod` on a dependency-bearing
image writes modules to `/tmp/appsec-go-mod` and reads the image's read-only module cache first as a
`file://` `GOPROXY` before the network.

### Explicit preinstalled runtimes

An operator records at most 128 exact preinstalled-runtime declarations in the host-owned
`deploy/dagster/host-pins.toml` `preinstalled_runtimes` array. The loader injects that array into
resolved `jobs.job_codeql_analysis.settings.preinstalled_runtimes`; putting the array in base,
profile or overlay configuration is rejected. Follow
[the host-pin procedure](image-pin-verification.md#host-procedure).
With the host array empty, the bounded-layer preparation
path is unchanged and `preinstalled_undeclared` has no effect. Once any declaration exists,
resolution of a requested (build environment image, effective user) pair follows these rules:

- **Declared environment.** When at least one declaration names the requested `build_image_id`,
  exactly one of those declarations must match the effective user, and it is used. Missing,
  duplicate or conflicting mappings for a declared environment fail with
  `CodeQL preinstalled runtime requires one exact environment/user declaration` rather than using
  a different tag or silently preparing a layer; `preinstalled_undeclared` never applies to it.
- **Wholly undeclared environment.** When no declaration names the requested `build_image_id`,
  the string setting `jobs.job_codeql_analysis.settings.preinstalled_undeclared` decides:
  - `"fail"` (the typed default) refuses it with the same error (preinstalled-only resolution);
  - `"derive"` uses the bounded derived-image path: `containers/tools/codeql/Dockerfile` layers the
    pinned `/opt/codeql` payload and `codeql_runner.py` onto the accepted build image and runs as
    its non-root runtime user. This needs the commissioned
    [bounded image builder](performance-assurance.md#scheduling-and-limits) and costs build time
    and image disk on first use of each environment/user pair. Later resolutions reuse that image
    only when `review_policy.releases` declares `codeql` and `codeql_runner`.

Any other value is a configuration error. The shipped `appsec-review.toml` sets
`preinstalled_undeclared = "derive"`. Which environments use preinstalled runtimes is determined
by the selected host's frozen declarations, not a universal mapping committed in the recipe.
Any wholly undeclared build environment, including per-run
customized project images produced by `job_project_build` image repair (whose IDs cannot be
declared statically), derives. `CODEQL_RUNTIME_RESOLVED` records which path each scope took as
`preparation_kind = "preinstalled"` or `"derived"`, with `image_build_performed` and
`checkpoint_reused`.

The setting is frozen with the rest of the resolved run configuration. A frozen configuration
that predates the key resolves to the `"fail"` default, so resuming such a run keeps refusing
undeclared environments; for example run `2026-10-29-0002`, which faulted on undeclared
environments, cannot be resumed into `"derive"`. Start a fresh run to apply the shipped policy.

Each declaration has six required string fields: `source_image_id`, `build_image_id`,
`runtime_image_id`, `runtime_user`, `codeql_release_id`, and `runner_release_id`. The only optional
field is `runner_source`, either `image` (default) or `application`. All image fields
are full immutable `sha256:` image IDs. The source ID must match the configured licensed source;
both release IDs must match the frozen `[review_policy.releases]` values `codeql` and
`codeql_runner`. The user is a non-root numeric `UID:GID` and must match the effective application
user. Selection uses the existing `application_runtime_user` translation of the caller's nominal
user before requiring an explicit matching declaration. On an ordinary host running as `1000:1000`,
nominal source/build users such as `10001:10001` therefore require a declaration for `1000:1000`;
no source/build profile override is needed. The selected effective user is bound into runtime,
database and predecessor identities; execution rejects subsequent user drift. This does not
change legacy derived-image identity semantics.

The central policy remains separate from the host observations:

```toml
[review_policy.releases]
codeql = "operator-codeql-release"
codeql_runner = "operator-runner-release"

[jobs.job_codeql_analysis.settings]
# "fail" (default) or "derive"; applies only to environments no declaration names.
preinstalled_undeclared = "fail"
```

Each host mapping must match the image in the actual accepted build receipt and the effective
application user selected from its nominal user, including its dependency
environment; a generic C++ image is not authorization for a different dependency-bearing image.
Under `preinstalled_undeclared = "fail"`, inventory needs the source-environment mapping and every
additional accepted environment needs its own entry. Under `"derive"`, an environment without any
entry derives its runtime instead; an entry for the image but not the effective user still fails.
When `job_codeql_analysis` is enabled and no `[review_policy.image_builder]` is configured,
`review-start`, `review_run.py submit`, and `stepwise.py launch` run `verify_codeql_runtimes` at
preflight: they refuse the launch if the pinned `source_image_id` has no matching
`preinstalled_runtimes` declaration for the effective runtime user (or if its `runtime_image_id` is
missing locally), and print a warning for each undeclared compiled build profile (`native`, `java`,
`go`, `dotnet`).
A source-only runtime does not establish compiled CodeQL coverage.

Preinstalled resolution inspects source/build tag bindings and the selected runtime by immutable ID
each time, and execution independently inspects that ID again. It applies the configured signature
policy to source, environment and preinstalled runtime images; for an authenticated runtime-derived
project environment, its recorded pinned base supplies the signature boundary. No missing identity
or required signature is waived. Preinstalled selection does not scan installed payloads,
read an old image manifest to establish trust, pull/tag/build images, or bypass execution
reservations, target verification, protected build replay or cleanup. The operator declaration
asserts runtime compatibility and installed release provenance; tool inventory and real
compilation/query failures remain visible rather than being assumed successful from that assertion.
With `runner_source = "image"`, the image must already supply the compatible
`/opt/appsec/codeql_runner.py`: capability-only
inventory with platform-payload verification excluded; protected manual replay and source-only
mode separation; staged database export/query handling; and, when enabled, compile/export actions
with availability-only checks on supplied packs. Customer-generated databases, command identities
and BQRS/SARIF outputs remain verified. The interpreter, CLI, extractors, query packs and precompiled
queries must be usable by the declared non-root user on the existing constrained filesystem.
An old schema2 image is not presumed compatible. An unknown installed runner is an unmet operator
prerequisite, even when the image ID is present; this declaration neither installs nor repairs it.

For ordinary (non-native) execution, `runner_source = "application"` instead mounts the current
application's fixed `containers/tools/codeql/codeql_runner.py` read-only at
`/opt/appsec/codeql_runner.py`. The existing application-asset lookup supports both the trusted
source checkout and installed deployment layout; existing host-bind translation selects the
engine-visible path. A containerized application must already expose that asset through a host
mount; an image-only application asset cannot be translated and fails explicitly.
There is no configurable host path, target-selected wrapper, copying into
target/evidence, payload hash or fallback to the image wrapper. Missing, symlinked or escaping
assets fail before tool launch. Keep that application release and its declared `codeql_runner`
release frozen throughout the run; this is operator provenance, not detection of undeclared edits.
The image still supplies its pinned CodeQL/tools/dependency environment and interpreter, while
provenance explicitly identifies the application-supplied wrapper instead of claiming it lives in
the image. Changing the runner-source mode changes runtime/database identity; execution also
rejects a declaration that no longer matches its resolved image record.

Application-supplied wrappers are explicitly unsupported in native execution in this slice.
The option does not widen broker mount grants or bypass them. Native preinstalled runtimes with
the default image-supplied wrapper retain their existing operator-grant requirements.

Distinct `appsec-review/codeql-preinstalled-image/1` records under metadata
`codeql-preinstalled-images/` and run-owned scope `image.json` identify `preinstalled = true`,
`image_build_performed = false`, `reused = false`, `runner_source`, and no builder receipt. Repeated selection is
still not a cache hit or saved build. The selected runtime ID participates in that environment's
database identity; changing it invalidates the database and downstream work without invalidating
unrelated environment mappings. Legacy derived manifests are neither upgraded nor adopted.

The `codeql.runtime_resolution` span measures selection time, including failures.
`CODEQL_RUNTIME_RESOLVED` records preinstalled/derived provenance, runner source/release, nominal
and effective users, and whether a build occurred. Tool receipts also record runner source/release.
Successful preinstalled spans report `preinstalled_runtimes = 1` and `builder_launches = 0`;
actual database/query work and its reuse remain separately measured. This support does not
provision images, license CodeQL, fill missing target dependencies or authorize a review launch.

Both derived-image build paths normalize bundled payload permissions with `chmod -R a+rX` before
selecting the non-root runtime UID. This preserves precompiled query contents while making
owner-only upstream `.qlx` files readable across UIDs; otherwise CodeQL falls back to compilation
after `AccessDeniedException`, potentially exhausting query memory or time limits. A Dockerfile
change requires the operator to update its declared component release; review execution does not
fingerprint that Dockerfile.
The live `precompiled_queries` regression in `tests/test_live_codeql_toolchains.py` checks both
image paths as non-root users, not as the build-time root user.

Database and query checkpoints are separate. Each applicable scope runs a `default` query profile;
Go, C# and Rust also run independently hash-pinned `security-extended` profiles (each configured
under `languages.<language>.additional_queries` and present with the same suite hash in
`containers/tools/codeql/assets.lock.json`), and C/C++ runs the discovered `cert-cpp` custom
profile. The C/C++ default profile uses
`cpp-code-scanning.qls`, while the custom profile uses `cert-cpp-default.qls`. Database identities
exclude all query inputs, so a query-suite change leaves a verified database valid, while a build
recipe, dependency, environment, extractor, source, or runtime change invalidates it. Checkpoints
belong to one attempt: a new attempt creates its databases again unless the predecessor path below
supplies them.
Each scope publishes its database as an immutable zero-copy `CODEQL_DATABASE` (`codeql_database`,
`kind="dir"`, `appsec-review/codeql-database-dir/1`) directory clump under
`jobs/job_codeql_analysis/<scope_instance>/current/out/codeql_database/database`, without per-file
directory-manifest hashing or artificial database file-count or byte-size truncation caps
for AAA scale. Query and export containers receive `database_source` via
`_stage_readonly_database_mounts` (`src/appsec_review/codeql/runtime.py`, recording
`database_storage = "readonly-clump-bind"`): `src.zip` and `db-<lang>/default/*` relation
directories are bind-mounted read-only into `/scratch/...` alongside a lightweight writable
`db-<lang>/default/cache/` directory, eliminating multi-gigabyte whole-database directory copies
across parallel profiles. SARIF and profile-specific query artifacts are retained per scope under
`queries/<profile-id>/`.

Creating a database clears that scope's folder first, so when a database is created again within an
attempt, the scope's earlier query and export results are redone. The query and export steps accept
only what our own steps wrote: anything the database step leaves at a name they use fails that scope
with a named gap. A reused database clears nothing. If the published database is missing, the scope's
checkpoints are discarded and the database is created again.

After the database step, `source_coverage.py` compares the scope's expected source files with the
files in the database's source archive (`src.zip`). A build can finish while the extractor saw only
part of it, and queries then return few or no results without an error.

- For C/C++ the expected files come from the captured compile commands. Other build scopes, and C/C++
  without that list, use the compiler inputs that the build captured. A scope that runs no build
  expects all of its accepted source files.
- If some expected files are missing, the scope gets a gap with the counts and the first five paths,
  and so does every query result from that database. If all are missing, the scope is `FAILED`.
- If no list names the expected files, or the archive's index is over 32 MB, the status is
  `not_checked` and the scope gets a gap that says so.
- First-party source files that the accepted build was not seen compiling, and that are not in the
  database, get their own gap. They never fail the scope. Files for another platform show up here.
- Files that CodeQL's extractors skip by default are not expected, only counted: minified JavaScript,
  `node_modules` and `bower_components`; Python `.pyi` files, `site-packages` and built `build/lib`
  copies; Go `vendor` folders; and Java `package-info.java`.

Each query's results are also compared with the source archive when its profile lists the files it
extracted, which `cert-cpp` does not. Files missing from that list are a gap; if none are listed, the
query is `FAILED`. The published summary keeps both records for each scope as `source_coverage` and
`results_coverage`. An older reused database is checked again, and is created again if it holds none
of its expected files.

This check shows that files are present, not that their contents are right. A build that writes
plausible but false database contents is still not detected, because the build and the extractor run
in the same container.

A different query release requires a new frozen run, not an edit to an existing configuration.
The explicitly authorized [predecessor DB path](performance-assurance.md#explicit-predecessor-database-reuse)
re-admits only selected compatible databases into new-run custody. Current queries then run under
the new declaration. This is not a global cache or permission to import retained operational data.

Normalization can rerun with a mixture of reused and fresh query scopes. The shared SQLite
index builder constructs each candidate shard in a private temporary directory and reuses an
existing shard only when its complete bytes match the candidate's SHA-256. It does not overwrite
or delete existing indexes, including shards left by a partially completed normalization step.
Different content at the same identity, corrupt files, and symlinks fail publication explicitly.
New shards are published with an atomic, non-replacing hard link on the same filesystem
(supported by native WSL ext4 and Windows NTFS); an unsupported filesystem fails rather than
falling back to overwrite. Temporary files belong to one builder and are cleaned on success or
failure. Regression tests cover repeated and mixed-scope normalization, integrity rejection, and
concurrent publication in `tests/test_codeql_analysis.py` and `tests/test_retrieval_core.py`.
Byte comparison includes SQLite's serialized format, so replay retained shards with the pinned
deployment runtime; a host Python using a different SQLite version can produce different bytes
for the same logical records and is not a valid byte-identical recovery check.

Ordinary producer failures have scope-local coverage fallbacks. An active execution-safety policy
can stop execution before that fallback publishes; it does not promise every sibling continues.
Changed accepted handoffs, source bytes, protected argv, image identities, database manifests,
checkpoints, or SARIF identities are framework-integrity failures and stop publication.

Source-mode workspace staging copies only manifest-pinned regular files at their canonical paths.
Relative npm file aliases and workspace-directory aliases (for example,
`node_modules/@northwinds/frontend -> ../../frontend`) are validated and omitted, not followed or
recreated. Directory targets must be inside the workspace, not ancestors of the link, and contain
manifest-backed files; the complete file inventory and hashes must still match. Absolute links
remain rejected except the existing exact container-owned `/opt/project/.../node_modules` alias.
Escaping, dangling, cyclic, and unpinned links still fail; manifest paths cannot traverse aliases.
Integrity errors identify the scope and offending link. No target or retained build workspace is
modified. Regression coverage lives in `tests/test_codeql_analysis.py`.

## Windows analysis container

A host with a Windows Docker engine can run the CodeQL steps in a Windows container. The job, queries,
coverage checks, receipts and outputs are the same as with the Linux image. Each step's files are copied
into a new container with no internet access and the results are copied back; the container is then removed.

It covers databases imported from a Windows build, databases that need no build (for example Python and
JavaScript), the tool inventory, all query sets, and graph export with its query compilation. A database
captured by a Windows build script of `job_project_build` is imported without further settings; other
finished databases are listed under `settings.external_databases`
([declaration](job_project_build.md#windows-build-script-declarations-and-imported-codeql-runs)). A scope that
replays a captured Linux build stays on the Linux image, because its compiler runs there. The Linux image is
therefore still required.

Turn it on for one host in the untracked `APPSEC_REVIEW_EXCLUSIONS_FILE` (`data/local-exclusions.toml`):

```toml
[jobs.job_codeql_analysis.settings.windows_analysis]
enabled = true
docker_context = "windows-codeql"
docker_network = "appsec-build-offline"
docker_image = "audit-codeql-windows-analysis:custom-2.27.0"
docker_image_id = "sha256:<image ID on this host>"
```

| Setting | Default | Meaning |
|---|---|---|
| `isolation` | `process` | Windows container isolation: `process` or `hyperv` |
| `concurrency` | 1 | Windows CodeQL containers at the same time |
| `cpu_count` | 0 | CPUs per container; 0 uses the step's thread count |
| `memory_overhead_mb` | 3072 | Memory added to CodeQL's own `ram_mb` |
| `disk_gb` | 120 | Container disk size, and the free space needed per container |

The settings may change when a run is restarted; the change is recorded as a `coverage` change. `review-start`
refuses if the Windows engine, image ID, network, memory or free disk is not as configured.

Windows and WSL share the host's memory, and WSL keeps files it has read in memory. Set
`APPSEC_REVIEW_WSL_CACHE_LIMIT` in `deploy/dagster/.env` and run `scripts/configure-wsl-cache-limit.sh` so that
WSL gives this memory back when Windows runs short of memory, earlier while Windows containers run.

## Graph export step

The export action inside `execution.scopes` runs the supplied graph export pack
on each successful database without fingerprinting supplied pack files. Each database immediately
makes its query profiles eligible; its export waits for that scope's query normalizations so it
can include their observations as seeds. Other scopes need not finish first. With global execution
safety inactive, an export admission timeout records a scoped failed export and retains usable
SARIF results. Active fail-stop and cancellation still propagate instead of publishing a fallback.
The job-level topology is planning, ready-scope execution, then acceptance. An action starts only when
its CPU, memory and staging space can be [reserved](performance-assurance.md#scheduling-and-limits), so
fewer than `settings.concurrency` may run. An action in the Windows container reserves only the transfer
on the Linux side. Its design is
[code-graph precomputation](../architecture/code-graph-precomputation.md) section 7. C/C++, C#,
Go, Java/Kotlin, JavaScript/TypeScript, Python, Ruby and Rust have pinned packs. Every other
language (Swift, Actions, and any language without a pin) records the export disposition
`NOT_APPLICABLE` with the reason "no hash-pinned CodeQL graph export pack for `<language>`". This
is a named disposition, not a failure and not a clean result. An export that did not finish
`SUCCEEDED` or `NOT_APPLICABLE`, or that carries a gap, keeps the job's terminal status at
`COMPLETED_WITH_GAPS` (`publication_status`).

Configuration lives in `appsec-review.toml`:

- `[jobs.job_codeql_analysis.settings.export_queries]` sets `enabled`, `row_limit` (rows decoded
  per export query), `max_bytes` (total export bytes per scope) and `timeout_seconds` (the runner
  `export` action). The base recipe sets 200000, 268435456 and 7200.
- `[[jobs.job_codeql_analysis.settings.languages.<language>.export_queries]]` must equal
  `export_query_packs.<language>` in `containers/tools/codeql/assets.lock.json` field for field.
  At most one pack is allowed per language. `cpp`, `csharp`, `go`, `java`, `javascript`, `python`,
  `ruby` and `rust` declare one; `swift` has a pack but no pin, because CodeQL extracts Swift only
  on macOS, so its scopes take the "no hash-pinned pack" disposition. Planning stops with a
  framework-integrity failure when any language's block differs from its lock entry. Runtime
  reads the declared pack, column and catalog contracts for execution; it does not fingerprint
  the supplied lock, pack tree, suite or runner. Relevant operator release declarations determine
  reuse, and missing declarations disable it.

For each exportable scope, the job stages lightweight scratch under `scopes/<scope-id>/export/` in the
execution step's folder of the attempt and passes the scope's immutable `CODEQL_DATABASE`
(`codeql_database`, `kind="dir"`) directory as `database_source`. `_stage_readonly_database_mounts`
bind-mounts `src.zip` and `db-<lang>/default/*` relations read-only into the container scratch
wrapper (with a writable `cache/` directory, never copying the database tree),
beside the pack, `columns.json` and the asset lock. The runner checks declared execution
compatibility, not supplied payload integrity, inside a `--network none` container and writes
`exports/<query_id>.json` plus `exports/export-manifest.json`. The scratch wrapper is then deleted.
`load_graph_exports` re-verifies the directory against its manifest and the export contract. The
manifest's language, pack identity and bounds must equal the configuration.

The export checkpoint is `export-checkpoint.json`
(`appsec-review/codeql-export-checkpoint/2`). Its identity binds the database identity and tree,
the effective export contract, the manifest schema, the bounds and declared export/runner releases.
A database, declared pack release, bound or declared runner release change reruns the export only. A query-suite or catalog change
does not. On reuse the exports are re-verified, and a changed, extra or missing export file is a
framework-integrity failure. A timeout, a non-zero exit or an invalid fresh export is a scope gap.
A failed database is the gap "export skipped because database creation failed". A truncated query
is a named gap. Any of these gaps makes the execution step, acceptance publication and job
`COMPLETED_WITH_GAPS`, while sibling scopes keep their exports. The execution output publishes
per-scope export dispositions; a failed export prevents accepted-attempt reuse on resume. Successful
bounded exports with named limitations, and policy skips such as a scope with no seeds, do not
become retriable failures solely because they carry a gap.

Raw exports are the `codeql_graph_export` dataset (`artifact_only`). Their rows hold CodeQL
internal ids and are never served; `job_code_graph_index` normalizes them. Consumers find them in
the accepted handoff in three places:

- `outputs["execution.scopes"].graph_export_artifact` points to the attempt's `out/codeql_graph_export/graph-exports.json`
  (`appsec-review/codeql-graph-exports/1`), with one record per scope. The handoff preserves this
  reference and binds its path and SHA-256 in `artifacts`. Readers also accept the legacy
  `outputs["export.scopes"].artifact` reference.
- The `graph_exports` list in the acceptance summary (`outputs["acceptance.publish_handoff"].artifact`)
  holds the same records.
- Every export manifest and file appears with its SHA-256 in the handoff `artifacts`.

A succeeded record carries `export_status`, `export_identity`, `export_reused`, `export_pack`,
`export_manifest` and `export_files`, each `{path, sha256, size_bytes}`, plus row counts and
`truncated_queries`. Other records carry `export_status` (`FAILED`, `SKIPPED` or
`NOT_APPLICABLE`) and the gaps or reason. The plan is `outputs["plan.inventory"].plan` in the
handoff's `result.json`; `job_code_graph_index` reads that plan and current `execution.scopes`
export publication through handoff-bound identities. It checks the graph catalog's declared
release against frozen `review_policy.releases.graph_catalog`, not a freshly hashed supplied
catalog payload. The older `export.scopes` reference is an explicit legacy read path only.

Verification status: the export step runs offline in `tests/test_codeql_export_step.py` and, inside
the real job with an injected executor, in `tests/integration/test_code_graph_end_to_end.py`. Both
play back recordings: the C/C++ native recording is copied from a live export, and the per-language
synthetic recordings are hand-authored. Every pack except Swift has compiled and run in
`audit-codeql:custom-2.27.0` built from this repository on a Linux (WSL 2) Docker host; the
per-language live results are in
[`rules/codeql-graph-export/README.md`](../../rules/codeql-graph-export/README.md#live-verification).
`tests/live/test_codeql_graph_export_live.py`, `tests/live/test_codeql_graph_export_<language>_live.py`
and `tests/live/test_code_graph_live.py` are the operator tiers that refresh and verify the
recordings; the JavaScript/TypeScript tier runs in the `node` build profile because the TypeScript
extractor needs Node.js. The native fixture has no sources or sinks,
so `test_codeql_graph_export_live.py` also compiles the synthetic fixture
(`tests/fixtures/graph/codeql_export/synthetic/source/synthetic.cpp`) and requires the live export to
meet every row in its `expected-facts.json` (two paths to one sink, dominating, non-dominating and
macro guards, unknown ranges, sign-changing conversions, virtual and unresolved dispatch). The
offline `tests/graph/test_synthetic_export_expectations.py` holds the hand-authored recording to the
same file.

### Query precompilation

Compiling the export pack is the slow part of a first export: a cold `codeql query compile
--threads 8` over the nine export queries took 599 s through `build.py query-packs --warm` and
1053 s through the runner's `compile` action (`--ram 8192`, run alongside other host load) on
Zarathustra (the first query, `CallSites`, takes the longest at 10 minutes because it compiles the
shared libraries; the smallest, `Seeds` and `Neighborhood`, about a minute), and 25-33 s when the
compile cache is warm. After the payload was rebuilt as `sha256:4e6f3afa...2bee` the volume
`appsec-codeql-compile-6152bec784c6efd0` compiled cold in 735 s (two duplicate `--warm` runs shared
the volume and the host load stayed near 12, so this is an upper bound) and then warm in 25 s. An earlier measurement of seven queries took 887 s, and compiling the first
query and then the rest in separate concurrent processes was slower (1144 s: 522 s, then about 10
minutes of contended processes), so the `compile` action uses a single multi-threaded invocation. Evaluation does not recompile: the seeded export binds `exportScope` and
`exportSeed` with `--external` at evaluation time, so compiled queries are independent of the
project, the database and the scope.

- **Cache.** `$HOME/.codeql/compile-cache` is persisted in the docker volume
  `appsec-codeql-compile-<sha256(declarations)[:24]>`, mounted at `/codeql-cache` and linked by
  the runner. Its namespace is the declared CodeQL release and the runtime user (the runner
  release is not part of it: the runner contributes nothing to compiled QL), so it is shared
  across runs and queries recompile only when the CodeQL distribution or the query bytes change
  (CodeQL's cache is content addressed by query and library bytes).
  Native mode keeps its cache directory under the run. Missing component declarations disable
  cache use explicitly.
  Initialization is single-flight under a process-safe per-volume lock, recording
  `data/codeql/cache-initialization/<volume>.json` and `.lock` (`codeql_cache_initialization`,
  `appsec-review/codeql-cache-initialization/1`). Only the volume root
  is chowned; existing cache contents are not recursively traversed. A Docker volume creation
  timestamp binds the initialization record so a recreated volume is initialized again.
  Initialization helpers are named, CPU/memory/PID bounded and tracked by the action's resource
  lease. Unconfirmed container death quarantines the lease; initialization failure is a named
  action failure, not a silent cold-cache fallback.
- **`compile` action.** `codeql_runner.py compile` compiles the whole pack with
  `codeql query compile --threads` into the cache and writes nothing else. It has its own
  timeout, CPU and memory limits (`compile_timeout_seconds` 3600, `compile_threads` 8,
  `compile_ram_mb` 8192 in `[jobs.job_codeql_analysis.settings.export_queries]`) so a cold compile does
  not consume the export timeout. These settings do not enter the export identity.
- **Job behaviour.** `job_codeql_analysis` runs the `compile` action once per pack identity per
  process (per-key lock, in-memory memo) before the first export action. A compile that fails or
  times out makes that export `FAILED` with a named gap; it is never read as "no flows".
  Events use tool id `codeql-graph-export-compile`.
- **Platform warm compile.** `scripts/compile-codeql-queries.sh` (a wrapper over
  `python containers/build.py query-packs --warm`) compiles every
  warm-registered pack into the same volume review runs mount (the name is derived from the
  declared CodeQL release in `appsec-review.toml` and the uid that reads it), so after a CodeQL
  release change one warm step, not the first review run, pays the cold compile. Its checks are
  platform maintenance and never count as customer-review assurance. See
  [Compiling CodeQL queries](#compiling-codeql-queries).
- **Cache sharing trade-off.** The job's compilation cache is shared by every run of the same
  user and declared releases. It holds only compiled QL derived from repository-owned packs and
  the image's libraries (evaluation binds the scope and seeds with `--external`, so no project
  data enters it), but it is writable state that outlives a run.
- **Other CodeQL packs.** `cert-cpp-coding-standards` is type-checked, not warmed: every one of its
  117 queries ships a precompiled `.qlx` in the image (checked in `audit-codeql:custom-2.27.0`),
  which `database analyze` loads, so the registry sets `warm = false` with a `warm_skip_reason`.
  Its `--check-only` verification took 48 min 36 s on the rebuilt payload, so the registry gives it
  a 7200 s timeout. Its dependencies ship inside the
  `cert-cpp-coding-standards.tgz` member of the licensed zip, so the image needs no other member
  packs.
- **Detecting a cold cache.** A compile event longer than a couple of minutes, or an export that
  fails with a compile timeout, means the volume was empty or the payload changed.

### Compiling CodeQL queries

Run `scripts/compile-codeql-queries.sh` (Windows: `scripts\compile-codeql-queries.ps1`) on the
review host before starting review runs whenever:

- the CodeQL image or `review_policy.releases.codeql` changes: the compile-cache volume name is
  derived from the release and the runtime uid, so a new release starts with an empty volume;
- any QL, `qlpack.yml` or suite under `rules/codeql-graph-export/<language>/` changes (also re-pin
  the pack as described in
  [Changing the pack or catalog](../../rules/codeql-graph-export/README.md#changing-the-pack-or-catalog));
- the cache volume was removed or recreated.

What it compiles, and what it skips on purpose:

- **Compiled:** every CodeQL pack registered with `warm = true` in `rules/registry.toml`, which is
  the repository-authored graph-export packs (`cpp`, `java`, `csharp`, `javascript`, `python`,
  `ruby`, `go`, `rust`). Each takes about 2-4 minutes cold at a 7 GB budget. `swift` is deferred
  because CodeQL cannot extract Swift on Linux.
- **Skipped:** the standard query packs in the image (`/opt/codeql/qlpacks/codeql/*-queries`) and
  the licensed CERT pack (`/opt/codeql/custom-queries/cert-cpp`) ship precompiled `.qlx` files, and
  `codeql database analyze` loads those (`Loaded .../Xxe.qlx`, zero compiles). Never warm them:
  compiling the C/C++ analyze suites took 2.8 hours and produced nothing analyze uses.
- Non-CodeQL packs are skipped; they have nothing to compile.

The compile is idempotent: CodeQL's cache is content addressed, so a pack already in the volume is
a cache hit and takes seconds.

Memory: the review host runs these containers in one cgroup
(`appsecreview.slice/appsecreview-actions.slice`, `memory.max` 10 GB) shared with other sessions.
Two compiles at 6-7 GB each are OOM-killed, and a 3 GB budget thrashes the garbage collector. The
script therefore compiles one pack at a time with `--ram 7000 --threads 8` by default, and refuses
(exit 3) while another compile container (`appsec-review-warm-*` or `warm-*`) is running unless
`--allow-concurrent` is given.

```bash
scripts/compile-codeql-queries.sh --dry-run              # list the packs and docker commands
scripts/compile-codeql-queries.sh                        # compile everything that needs it
scripts/compile-codeql-queries.sh --language go,java     # only some languages
scripts/compile-codeql-queries.sh --ram 6000 --threads 4 graph-export-cpp
```

```powershell
.\scripts\compile-codeql-queries.ps1 -DryRun
.\scripts\compile-codeql-queries.ps1 -Language go,java -Ram 7000 -Threads 8
```

Everything runs on Linux Docker. On Windows the PowerShell twin always runs the bash script inside
WSL (`-Distro`, else the distribution of a `\\wsl.localhost\<distro>\` checkout, else the WSL
default); this script does not use Windows-native Docker. The [Windows analysis
container](#windows-analysis-container) has its own compile cache and compiles the graph-export pack in its first
review, in a few minutes. Under `pwsh` on Linux it runs the bash script
directly. Per-pack logs go to `runs/container-builds/<timestamp>-packs-<pid>/logs/<pack>.warm.log`.
Exit codes: `0` compiled or cached, `1` a pack failed, `2` usage error, `3` refused because another
compile is running.

### Seeded export

By default the export is seeded from finding locations instead of running over the whole program
([design](../architecture/seeded-codeql-neighborhoods.md)). Additional `export_queries` settings:

- `mode`: `seeded` (default) or `whole_program`.
- `seed_depth`: call-graph steps (callers and callees) from each seed function; default 3,
  `0` exports the seed functions only, capped by `max_seed_depth` (8). A scope where that reaches
  more than 25,000 functions is exported at a smaller depth, with a `seed_depth_reduced` gap. Seed lines in heavily
  instantiated templates are left out when that is still too many (`broad_seeds_left_out`).
- `seed_limit`: maximum distinct seeds per scope (default 400); the overflow is a named gap. The first
  and last step of every critical and high flow CodeQL reported are seeded before anything else, so an
  export with a `seed_limit_exceeded` gap still covers both ends of those flows. Ends that do not fit
  are counted by severity in a separate `flow_ends_left_out` gap.

The export may use as many `threads` and as much `ram_mb` as the query sets, because it repeats the
same program-wide analyses; too little memory makes CodeQL write its working data to disk and read
it back. All queries first share one process for 90% of `timeout_seconds`. If that is not enough,
finished results are kept and the unfinished queries share one second process for the remaining
time. Queries still unfinished are named gaps.

Seeds combine accepted upstream observations with the current scope's own normalized CodeQL
observations; prior seeded-producer observations are excluded from the upstream pass. Structural
hotspots, CFG functions and catalog symbols from admitted manifests fill remaining `seed_limit`
slots. This structural fallback is explicitly enabled by the job, not a separate typed policy
switch. Global missing-database counts use all planned scopes, while each export receives only
its selected seeds and its own current observation shards. The job
writes `scope.csv` and `seeds.csv` next to the staged database and the runner binds them with
`--external`. Mode, depth, limit and the seed set are part of the export identity, so changing any
reruns the export under the appropriate frozen-run/admission boundary. A scope with no selected
seeds does not run the export: it records `SKIPPED` and downstream unavailable coverage with the
no-seed reason. Selected seeds that resolve to no function are instead reported by the executed
export's seed ledger; they are not the pre-execution no-seed branch. Each export record carries a `seeded` section with the seed ledger
(`resolved`, `unresolved`, `file_not_in_database`, `over_limit`), the neighborhood function count
and the per-depth histogram. `job_code_graph_index` publishes one database card per scope; models
list the cards with `list_codeql_databases` and expand one with `query_codeql_neighborhood`.

Seed sources explicitly retain observation/structural `origin`, selection `tier` and `entity_kind`.
Structural sources have no fabricated severity; their old scanner-like labels are compatibility
labels, not evidence of a scanner finding. The execution attempt prepares shared candidates once
(one observation pass and one structural pass), preserving real admitted reads, then merges each
scope's current observations before applying the unchanged seed limit. This removes repeated
shared extraction, not all per-scope in-memory ranking work.

Ledger `accounting` labels these as query seeds, not findings. Its shared and additional-input
identities and counts are non-additive: shared counts repeat across scopes, and the two input sets
can overlap. The graph-export index's `seed_accounting` records shared preparation once.
Compact records and graph cards retain bounded origin/accounting metadata. Do not infer a
final-report overcount from repeated scope counters alone.

## Execution telemetry

Every CodeQL action emits a telemetry event with `action` (`database`, `analyze`, `compile`,
`export`), `language`, `source_languages`, `build_mode`, scope and build unit, and the query pack
identity (`query_pack`/`query_pack_version`/`query_suite` for analysis, `export_pack`/
`export_pack_version`/`query_suite` for graph export). Fresh executions emit
`TOOL_INVOCATION_STARTED`/`COMPLETED` with `disposition`, `duration_ms`, `timed_out`,
`result_count`, `gap_count`, `truncated`, and the hash identity of the execution receipt. Reused
checkpoints emit `checkpoint_reused=true` and count as `REUSED`. An analyze or export skipped
because its database failed (or a seeded export without seeds) emits `CODEQL_ACTION_SKIPPED`; a
producer exception emits `CODEQL_ACTION_FAILED` with the same identity, so neither is dropped.
Languages and packs are read from scope and configuration, never enumerated, so new export packs
are covered automatically. `appsec-review metrics` aggregates these into the `codeql` section of
the run summary ([review metrics](metrics.md)).

Per-query metrics are written beside each execution receipt as
`executions/<action>/query-metrics.json` (`appsec-review/codeql-query-metrics/1`) and referenced by
hash from the event's `query_metrics` field, or a `query_metrics_gap` reason:

| Action | Source | Per-query data | Limits |
| --- | --- | --- | --- |
| analyze | Runner `query-timings.json` (`appsec-review/codeql-query-timings/1`), parsed from `database analyze` progress lines (`[N/M eval T] Evaluation done`, `Found in cache`), plus accepted SARIF | evaluation ms per query path (cache hits are `REUSED`); result count per rule id | runtimes are keyed by query path and result counts by rule id, which are not joined; at most 5000 timing rows; a failed or timed-out analyze, or an older runner, yields a named gap |
| export | Accepted `export-manifest.json` | `evaluate_ms + decode_ms`, row and exported counts, truncation per query id; failed and timed-out queries are listed as `FAILED` or `TIMED_OUT` | a manifest row without `evaluate_ms` is a named gap |
| compile | Runner compile summary on stdout (`appsec-review/codeql-compile/1`) | compile ms per query file | cache hits report no time and are named as a gap |
| database | — | not applicable | — |

The analyze timing source needs a runner that writes `query-timings.json`. The current supplied
runner supports it; derived images copy the repository runner, while each host's preinstalled
declaration selects its own `runner_source`. Record the actual frozen runner release and source
rather than assuming every host uses an application-mounted wrapper. Wholly undeclared
environments derive under the shipped `preinstalled_undeclared = "derive"` policy.
A runtime that still carries an older runner yields
analyze rows with the gap "runner wrote no query-timings.json". If an exception escapes after an action's
`COMPLETED` event, the isolated wrapper also emits `CODEQL_ACTION_FAILED`, so that action is counted
twice.

## Evidence and retrieval

SARIF 2.1 results, rule metadata, severities, fingerprints, suppressions, baseline state, locations,
and code-flow steps are normalized into immutable `observations` shards. Each step records its
SARIF `code_flow` index (normalizer `appsec-review/codeql-sarif-normalizer/4`), so alternative paths
for one result stay separable; `job_review_prioritization` keeps the shortest flow per source and
sink as a verified semantic path. Exact path matches are
distinguished from suffix matches; ambiguity and unmapped locations remain gaps. Exact admitted
relative paths, including scope-root-relative paths, take precedence over compatibility aliases:
literal `workspace/` and `scratch/workspace/` source directories cannot be stripped to bind a
different file. Benign `./` segments do not change that identity. Known absolute workspace
prefixes still map into the source scope; relative workspace-prefix aliases are used only when
no exact relative identity matches. Meaningful filename dots are preserved, including `.github`
and hidden-source hashes. Parent traversal, foreign authorities and unrecognized
absolute paths do not bind to accepted source files. The publisher's
manifest lists this job's own observation shards and references the current accepted manifest and
the accepted sibling manifests as verified `upstream_manifests`; it does not copy their shards into
its own list. Later publishers compose onto it, and shards it dropped from the accepted list are
restored from their producers' completed outputs by `job_code_graph_index` (clangd, IR and AST
shards) and `job_review_data_indexing` (every producer, consolidated into `INDEX_MANIFEST`
`appsec-review/retrieval-manifest/2`).

The producer creates databases with source root `/scratch/workspace[/<scope-root>]`; planned
files are restricted to that scope, but nested names can still collide (`project/a.cpp` versus
`project/project/a.cpp`). Without a URI base, two exact target-relative/scope-relative candidates
remain ambiguous rather than choosing one hash.

For relative artifact locations with `uriBaseId`, primary and flow normalization resolve the
referenced `run.originalUriBaseIds` directory chain into a known absolute workspace root
(`/scratch/workspace/` or `/workspace/`, whether or not the declared base URI carries a trailing
slash) and then require an exact accepted source identity. When CodeQL emits `uriBaseId` as
`%SRCROOT%` or `SRCROOT` with `originalUriBaseIds` omitted, unmapped for that symbol, or declared as
an abstract SARIF root without `uri`/`uriBaseId`, normalization resolves it against the database
source root `/scratch/workspace[/<scope-root>]`; an explicit malformed, cyclic, foreign, or
traversal-containing `%SRCROOT%` entry still fails closed. Other missing base IDs, cycles,
malformed, foreign, or traversal-containing bases remain unmapped gaps, and an unresolved base never
falls back to an unrelated bare path or suffix match. Unbased container system-header transit steps
in `codeFlows` (for example `file:///usr/include/...`) remain unmapped (`path = null`) without
emitting false unmapped-source gaps, while primary result locations outside accepted sources still
record a location gap.

Use the `query_codeql` MCP tool to filter accepted observations by language, original source
language, scope, build unit, rule, severity, path, or CodeQL shard.

The [interchange provenance upgrade](../architecture/job-interchange.md) retains the original SARIF
file and resolves each normalized observation to its original RFC 6901 result pointer, parser,
execution receipt, and retained byte identity. Common metadata supplements SARIF rules, flows,
suppressions, fingerprints, and source locations rather than replacing them. The normalizer upgrade
uses `appsec-review/codeql-sarif-normalizer/4`; historical results retain their recorded version.
Database and query checkpoint schema/identity are unchanged. A normalizer/provenance-only
change invalidates derived observations, not an otherwise valid CodeQL database checkpoint.
SARIF ingestion is not a new external exporter, and raw SARIF bodies are not added to inference.

#### Which rules run

Every query set runs only the rules rated at or above `minimum_codeql_query_level` (default `HIGH`), less
a short curated list of rules left out by name. The choice is made before evaluation and published as
`query_selection`; it is a policy, not a coverage gap. [CodeQL rule triage](codeql-rule-triage.md) has the
rating rules, the list and how to change either.

#### Results over the size limits

One rule that matches most of a large code base can push a query set over `sarif_bytes_limit` or
`result_limit`. The set then still succeeds, with fewer results from its largest rules:

- `src/appsec_review/codeql/sarif_bounds.py` reads the file in small pieces, so memory use does not
  grow with its size. Files up to 64 times each limit are accepted.
- Results in code that is not first-party are counted and left out first, as normalization would do.
- If that is not enough, every rule gets the same maximum share, starting at 1/20 of each limit and
  halved until the results fit. A rule within its share keeps everything; a larger one keeps an
  evenly spread sample. No rule is named in the code or configuration.
- The bounded file is `sarif/results.sarif`. CodeQL's own file stays beside it as
  `results.unbounded.sarif`, bound by hash and size.
- `sarif_reduction` in the query checkpoint and the published scope lists, for each rule, how many
  results CodeQL wrote and how many were left out, kept and dropped. Query metrics report the counts
  CodeQL wrote. If any first-party result was dropped, a `sarif_reduced` gap names the rules and counts.

CodeQL writes SARIF only after every query of a set has finished, so one endless query would lose the
whole set. Each query action therefore runs `codeql/query_runner.py`, staged into its scratch folder,
which loads the image's own runner and replaces only the analyze step (Linux and Windows alike, with no
image rebuild):

- It first narrows the set to the rules that should run (see above).
- It stops the set when no other query has finished for an hour, or when the set is close to
  `query_timeout_seconds` (a quarter of the limit, at most an hour, is left for writing results).
- It then writes SARIF for the finished queries with `codeql database interpret-results`, which never
  evaluates a query.
- The set succeeds with a `queries_unfinished` gap that names the queries that did not finish.
  `unfinished_queries` in the query checkpoint and the published scope records them and the reason.
- A set in which no query finished fails as before. No query is named in the code or configuration.

A SARIF file within both limits is used unchanged. A damaged file, or one that cannot be reduced, fails the
query set with the reason, and CodeQL's file is kept.

When a failed action left bounded SARIF, it is retained as incomplete diagnostic evidence with no
normalized finding observations; an oversized failed report is an explicit native-output gap.
Missing query execution receipts and unresolved source locations produce provenance gaps.
Source locations are safely resolved and checked against accepted hashes, not trusted from a
scanner-supplied path.

## Acceptance checklist

For a fresh `appsec-multi-vuln` run, verify:

1. the live extractor inventory matches `containers/tools/codeql/assets.lock.json`;
2. every applicable scope reports separate database and per-profile query identities;
3. every successful C/C++ database reports both `default` and `cert-cpp` query profiles;
4. every successful Go, C# and Rust database reports both `default` and `security-extended` profiles;
5. each supported language present has a real database and query execution or a precise gap;
6. the accepted manifest contains profile-specific `codeql-*` observation shards;
7. `query_codeql` returns the same accepted observations; and
8. deployment verification reports per-language and per-profile execution, SARIF, observation,
   and gap counts; and
9. every exportable successful database has a bound successful export or an explicit failed,
   disabled or no-seed disposition with its coverage cost; no-pack languages report
   `NOT_APPLICABLE`. A separately authorized live graph check is still required; this checklist
   does not assert it ran.

## Live acceptance

The current pre-Dagster Rust fixture gate creates a real source/no-build database in the derived
Rust/CodeQL image, confirms successful semantic extraction of the fixture source, and executes both
the default `rust-security-and-quality` suite and `rust-security-extended`. Both runs retain SARIF
and normalized observation files with verified hashes. The benign fixture currently produces zero
observations; this is a verified zero-result execution, not evidence that an arbitrary Rust target
is clean. Rust compiler-native AST and IR coverage are outside CodeQL and remain unsupported.

The previously recorded bounded acceptance report is
`deploy/dagster/verification/codeql-cross-language-live-acceptance.json`. Dagster run
`0958c6ff-907d-43fc-b82a-004243f3a573` executed all seven selected steps successfully for
application run `2026-10-09-0007` and reused accepted CodeQL attempt `attempt_0006`. The producer
execution for that attempt was Dagster run `e596f2f0-3b47-4263-973e-e0bc0362fe5a`. It records
37 profile scopes,
30 successful database/query executions, 37 resolved observation shards, 30 normalized
observations, and 26 explicit gaps. The successful scopes comprise Actions 1/1, C/C++ 2/2,
Java/Kotlin 7/7, JavaScript/TypeScript 12/12, and Python 8/8. All seven Go scopes truthfully failed
database creation because the exact accepted recipes only downloaded modules and never compiled
source. C# and Rust remain planning gaps for unavailable accepted .NET environments and missing
Cargo locks, while PHP and raw WebAssembly are `NOT_APPLICABLE`.

The producer retry reused 29 previously successful database/query checkpoints and executed the
formerly blocked Java scope after bounded derived-image locking was fixed; the final exact-tree run
then verified whole-job reuse. `query_codeql`
resolved Java and JavaScript findings from accepted manifest
`cc436fe9611a8182b7de4073c95995c738998e8de89ceb96ac09b5990e195b57`, including normalized
code-flow-bearing observations.


## Tuning and whole-job recovery: `job_codeql_analysis`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.concurrency` | `4` | execution | 1..16 |
| `settings.database_timeout_seconds` | `7200` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.export_queries.compile_ram_mb` | `8192` | execution | positive integer; exact parser/cross-field bounds† |
| `settings.export_queries.compile_threads` | `8` | execution | positive integer; exact parser/cross-field bounds† |
| `settings.export_queries.compile_timeout_seconds` | `3600` | execution | positive integer; exact parser/cross-field bounds† |
| `settings.csharp_source_fallback` | `true` (not in the base recipe) | coverage | boolean |
| `settings.csharp_threat_models` | `["file"]` (not in the base recipe) | coverage | list of CodeQL [threat models](#threat-models-for-c) |
| `settings.export_queries.max_bytes` | `268435456` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.export_queries.row_limit` | `200000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.export_queries.timeout_seconds` | `7200` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.inventory_timeout_seconds` | `300` | execution | positive integer; exact parser/cross-field bounds† |
| `settings.minimum_codeql_query_level` | `HIGH` (not in the base recipe) | coverage | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `ALL` |
| `settings.output_bytes` | `8388608` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.query_timeout_seconds` | `14400` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.ram_mb` | `8192` | execution | >=2048 MiB |
| `settings.result_limit` | `100000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.sarif_bytes_limit` | `268435456` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.threads` | `4` | execution | 1..32 |

† The [executing job/parser](../../src/appsec_review/config/codeql.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | CodeQL unit/step workers are fixed at 1; use settings.concurrency. |
| `settings.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.max_paths` | Changes query path/seed scope, extractor inventory or pinned query/tool identity; not an execution resource. |
| `settings.export_queries.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.export_queries.seed_depth` | Changes query path/seed scope, extractor inventory or pinned query/tool identity; not an execution resource. |
| `settings.export_queries.max_seed_depth` | Changes query path/seed scope, extractor inventory or pinned query/tool identity; not an execution resource. |
| `settings.export_queries.seed_limit` | Changes query path/seed scope, extractor inventory or pinned query/tool identity; not an execution resource. |
| `settings.languages.cpp.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.languages.cpp.extractor_file_count` | Changes query path/seed scope, extractor inventory or pinned query/tool identity; not an execution resource. |
| `settings.languages.go.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.languages.go.extractor_file_count` | Changes query path/seed scope, extractor inventory or pinned query/tool identity; not an execution resource. |
| `settings.languages.java.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.languages.java.extractor_file_count` | Changes query path/seed scope, extractor inventory or pinned query/tool identity; not an execution resource. |
| `settings.languages.csharp.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.languages.csharp.extractor_file_count` | Changes query path/seed scope, extractor inventory or pinned query/tool identity; not an execution resource. |
| `settings.languages.javascript.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.languages.javascript.extractor_file_count` | Changes query path/seed scope, extractor inventory or pinned query/tool identity; not an execution resource. |
| `settings.languages.python.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.languages.python.extractor_file_count` | Changes query path/seed scope, extractor inventory or pinned query/tool identity; not an execution resource. |
| `settings.languages.ruby.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.languages.ruby.extractor_file_count` | Changes query path/seed scope, extractor inventory or pinned query/tool identity; not an execution resource. |
| `settings.languages.rust.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.languages.rust.extractor_file_count` | Changes query path/seed scope, extractor inventory or pinned query/tool identity; not an execution resource. |
| `settings.languages.actions.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.languages.actions.extractor_file_count` | Changes query path/seed scope, extractor inventory or pinned query/tool identity; not an execution resource. |
| `steps.plan.workers` | CodeQL unit/step workers are fixed at 1; use settings.concurrency. |
| `steps.execution.workers` | CodeQL unit/step workers are fixed at 1; use settings.concurrency. |
| `steps.acceptance.workers` | CodeQL unit/step workers are fixed at 1; use settings.concurrency. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
