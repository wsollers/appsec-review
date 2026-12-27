---
title: "Generic language-build operations"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_build_environment_analysis", "job_build_iteration", "job_language_build", "job_project_build", "job_sanitizer_build"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Generic language-build operations

**Graph/2 source admission:** actual dispatch, local build caches, task checkpoints, direct
workers and workspace reconstruction require the same accepted recipe-bound refinement.
Selected promoted recipes cannot reuse an old recipe/image result. Native retained roles and
producer/consumer axes are checked independently of capture success; Windows import libraries
are not interchangeable with runtime DLLs. Go metadata that cannot be parsed or contradicts
accepted settings/binary machine/class fails typed successful publication. Produced Go facts
currently admit only Linux ELF with matching selected OS; Windows-claimed ELF is rejected,
and PE metadata remains unparsed rather than assumed compatible. Graph/1 artifacts
remain inspection-only. These controls are authored source, not a claim of unit/live acceptance
or acquired native compiler metadata.

Recipes with unresolved operation/selection or required-interface blockers do not become ready
dispatches; language publication preserves the upstream reason and empty commands/artifacts.
Missing static compiler metadata alone is not native execution proof or a blanket refusal:
the native adapter measures the running image and verifies captured target evidence before
accepting its outputs. Visual C++ without an admitted MSBuild/VCBuild
capability remains blocked. Captured Gradle settings beside the selected driver bind declared modules;
a captured Android managed/bytecode module is not blanket-classified as native.

Product-dependent generic/JVM/Wasm execution requires the admitted shared workspace and exact
retained producer interfaces; those interfaces also participate in private cache identities.
Retained native bytes are checked for machine/class and bounded archive-member closure, in
addition to the seven-axis product contract. A runtime DLL cannot satisfy an import-library
requirement. Unsupported native containers/closure and Go PE build settings remain named gaps.

`job_language_build` takes its build dispatches from the completed `job_project_build` `Artifact`
outputs (`src/appsec_review/jobs/artifacts.py`). Revalidating their immutable plan also reads the
plan-bound `job_build_environment_analysis` outputs declared in `Job.consumes` (and inherited by
internal build iterations). These declarations admit the pinned read; they do not turn advisory
environment facts into compiler proof.
The optional [native MSVC lane](windows-msvc-build.md) consumes a Windows-specific project
dispatch. A Windows compile and protected MSBuild log do not imply Linux compiler capture,
CodeQL readiness, or that a PDB matches a particular PE.
A [Windows build script](project-build.md) that `job_project_build` ran in the Windows CodeQL
container is not built again here. Its receipt joins the native or .NET family. For a successful
script this job hashes the products again and binds them to a new manifest under
`out/build_workspaces/<build-unit-id>/windows_script/`. The receipt carries no Linux enforcement
record and no MSVC product attestation.
The other execution implementations include Linux native, Rust/Cargo, JVM/Java/Kotlin, Go,
Node/JavaScript/TypeScript, Python packaging, PHP/Composer, Linux-capable .NET SDK projects and
solutions, and WebAssembly output producers. Accepted Windows-only and .NET Framework projects
publish explicit `NOT_APPLICABLE` receipts.
Unity engine builds are performed once in `job_project_build` by its provisioned engine
executor, not by replaying generated `.csproj` files through the .NET SDK. The .NET lane carries
the accepted engine receipt, outputs and named coverage gaps into this job's publication and build
index without rebuilding it. Engine identity supplements rather than replaces `family = "dotnet"`;
see [Unity builds](unity-build.md). An engine build output or successful Editor process does not
establish complete compiler capture or runtime shipment.
A planned unit whose project-image preparation failed (for example its build image is
unavailable) is never an absent lane: its family publishes a `BLOCKED` receipt with
`upstream_failure` (`job_id`, `terminal_status`, `reason`) and a gap naming the unit, the failure and
`job_project_build`, so the job is `COMPLETED_WITH_GAPS`. A family with no planned units is
`NOT_APPLICABLE`; a platform-specific unit may also be `NOT_APPLICABLE` with explicit Windows/
.NET Framework/toolchain evidence, empty commands and named gaps. That is not successful Linux
compilation and must not satisfy a producer requirement. Proven native MSVC/VCBuild-only drivers
remain explicit unavailable capabilities; missing platform evidence is not a guessed Windows label.
Bundler is intentionally not an execution lane: an accepted `Gemfile` produces a named gap stating
that no pinned Ruby build profile or executor exists and that gem installation, lifecycle hooks,
packaging, and native extensions were not run. Ruby source-mode Tree-sitter and CodeQL coverage do
not imply Bundler or target-code execution.
The global iteration controller validates the accepted graph/dispatch before family publication.
Handoff hashes, target snapshot, workflow envelopes, unique build-unit identities, recipes,
descriptors and image dependencies remain resolving integrity checks. Ordinary unavailable units
retain explicit receipts; malformed shared authority is not silently downgraded to an absent lane.
Every nested language-build receipt, including controller-generated `BLOCKED`/`FAILED` receipts
for missing releases, images, dependencies, or unsupported/unresolved topology, carries
`appsec-review/language-build-receipt/1`. Controller gaps retain the accepted source fingerprint,
unit identity, family, root and reason, with empty command and artifact lists. A worker failure or
rejected product commit publishes no accepted artifacts; its immutable prepared receipt remains
available for diagnosis. Not-applicable and policy dispositions remain explicit, not successful
compilation.

**Receipt status, build outcome and gap classes.** Three fields answer three different questions
(`src/appsec_review/jobs/build_outcome.py` states the rule once):

- `terminal_status` describes the *receipt*. It comes from the closed `ProducerStatus`
  vocabulary and any named gap makes it `COMPLETED_WITH_GAPS`; native target enforcement that
  cannot prove the build's target flips a `SUCCEEDED` receipt the same way and moves its
  artifacts to `rejected_artifacts`.
- `build_outcome` describes the *build*: `built` (the family's build commands ran to completion
  and the bound products exist: the protected compile database and workspace manifest for native,
  their equivalents for the other families), `failed` (the build started but did not complete) or
  `not_run` (blocked, skipped, not applicable, never dispatched). It is decided from the build's own
  result before provenance and enforcement gaps are appended and is kept when enforcement later
  flips `terminal_status`. Every published receipt carries it; a controller or engine receipt that
  set none receives the status-derived value at family publication.
- a gap record's `code` classifies the gap. `provenance_unavailable` marks the gaps about where an
  output ships (`delivery_fact_unavailable`), how a build-output root was classified
  (`build-output-heuristic`) and what the execution capture could not establish about the compilers
  it saw (`unknown_compiler_in_capture`, `capture_empty`, `mixed_targets_in_capture`);
  `producer_reported_gap` and `producer_failed` mark gaps that mean the build is incomplete or its
  target is not permitted (`cross_target_not_permitted`). Delivery facts merged from a receipt's
  `delivery_gaps` are published as unit-scoped `provenance_unavailable` records.

So the receipt of run `2026-11-16-0003`, which compiled and linked every target under CMake's
compiler-identification probes, reads: `terminal_status: COMPLETED_WITH_GAPS`,
`build_outcome: built`, 17 `provenance_unavailable` gaps, artifacts rejected. Consumers that need
the build products (the PoC build context in `job_poc_generation`, the `job_sanitizer_build`
replay guard, the C++ compiled-analysis mixed-unit check, the processing-decision `succeeded`
test and the execution reader's cache-action guard) read `build_outcome`, falling back to their
former `terminal_status` test for receipts written before the field existed; consumers that need
a clean receipt (accepted artifacts for indexing, product interfaces for dependent units,
checkpoint reuse) keep reading `terminal_status`. Rejected artifacts stay rejected either way: an
unproven target is a provenance consequence, never a build failure, and never a reason to widen
enforcement.

Successful build workspaces and iteration outputs are published as immutable `BUILD_WORKSPACES`
(`build_workspaces`, `kind="dir"`, `disposition="protected"`) directory clumps under
`jobs/job_language_build/<instance>/current/out/build_workspaces/` (sealed read-only under
`appsec-review/immutable-directory/1`, alongside `LANGUAGE_BUILD_RECEIPTS` and `BUILD_ACTIONS`
carrying `appsec-review/language-build-handoff/2`), rather than duplicating files into a shared
object store. Artifact indexing and downstream consumers (`job_codeql_analysis`,
`job_sanitizer_build`, `job_cpp_compiled_analysis`, `job_artifact_indexing`) resolve
`BUILD_WORKSPACES` through `Job.consumes`, requiring the receipt-bound workspace manifest to map
each logical `workspace_path` to its artifact digest. Missing schema, mismatched source or manifest
identities, changed hashes/sizes, noncanonical locations and symlinks fail closed; an existing
same-bytes file at an arbitrary run-relative path is not a valid retained artifact.

Native, Rust, and .NET commands share one captured-build driver and the generic
`reconcile_captured_build` successful-exec reconciliation through `CapturedBuildDescriptor`
instances; the descriptors classify observed tools and map language-specific inputs, outputs,
artifacts, and metadata. Go runs under the same executor/collector boundary and standardized
syscall capture records but reconciles them in its own `go.capture_invocations`, with the same
authority rule: only successful process-exec events establish that a tool ran.
The shared reconciler keeps identical compiler argv in different observed working directories
distinct, including their input/output mappings. Wrapper records without a working directory
cannot disambiguate those execs: they remain unmatched secondary evidence with a named gap.
Optional link metadata only enriches a captured row from the same working directory.

**Source-integrated:** the
[topology and bounded-iteration architecture](../architecture/build-topology-and-iterations.md)
identifies the initial Windows/canonical WSL source publication and independently tested
execution commit. `iterations.dispatch` schedules one global,
serial dependency-aware production graph through separate registered `job_build_iteration`
invocations before family load/publication. Family adapters use one shared complete source/install
generation; family execution steps consume those receipts without rebuilding the graph. Unity's
existing single execution remains separate. These source/unit facts are not deployment, live
compiler/review or accepted-SPDX proof.

## Conditional-capture operator flow

The authoritative control semantics and fixture matrix live in
[`../architecture/build-environments-and-execution-capture.md`](../architecture/build-environments-and-execution-capture.md).
The tri-state build-capture and compiler-artifact controls described there are implemented in the
typed central configuration and frozen resolved-run snapshot. Build capture defaults to `required`
and can be overridden only for `job_project_build` or `job_language_build`. Compiler-artifact
collection defaults to `required` in `job_language_build` and accepts overrides only for the fixed
language families documented in the configuration reference. The runtime applicability evaluator
applies the two controls independently:

1. For `required`, run the applicable capture or collection path. Unavailability, failure, or
   incomplete evidence is a coverage gap and cannot be reported as clean.
2. For `disabled`, do not run it and record `SKIPPED_POLICY` with the exact resolved configuration
   identity.
3. For `auto`, evaluate only the bounded accepted manifests, recipe, classifier, and toolchain
   facts. If they establish package hooks, generation, transpilation/bundling, native extensions,
   or compiler/linker work, run the applicable path.
4. For an interpreted project with only a syntax command (`python -m py_compile`, `php -l`, or
   `node --check`), record evidence-supported `SKIPPED_NA`; do not treat the syntax check as a
   material build.
5. For an interpreted project with a package lifecycle, build hook, generator, transpiler,
   bundler, or native extension, treat the lifecycle as material and apply `required` or `auto` as
   resolved. A skip or not-applicable result is never a clean-security claim.

CodeQL central configuration uses `build`, `source`, `auto`, and `disabled`. The executor retains
`manual` for exact accepted build replay and `none` for source/no-build creation; the evaluator
selects that capability before execution. `auto` is descriptor-driven and `disabled` produces
`SKIPPED_POLICY` without creating a database.

The reason codes operators will see are `POLICY_REQUIRED`, `POLICY_DISABLED`,
`MATERIAL_BUILD_CONFIRMED`, `MATERIAL_BUILD_ABSENT`, `INVENTORY_UNAVAILABLE`,
`ARTIFACT_CAPABILITY_CONFIRMED`, `ARTIFACT_CAPABILITY_ABSENT`, `CODEQL_BUILD_SELECTED`,
`CODEQL_SOURCE_SELECTED`, `CODEQL_NOT_APPLICABLE`, `CAPABILITY_UNSUPPORTED`,
`TOOLCHAIN_UNAVAILABLE`, `PROCESSING_FAILED`, `EVIDENCE_INCOMPLETE`,
`ARTIFACT_VALIDATION_FAILED`, and `PROCESSING_SUCCEEDED`. Inventory/configuration identity errors
are framework-integrity failures; ordinary unavailable tools and failed processing remain `GAP`.

Native dispatches retain validated accepted command/source authority. Image-only repairs have
their closed package/environment/manager/manifest vocabulary; separate evidence-backed detached
recipe candidates may revise validated commands, phase cwd and product paths. Neither permits
arbitrary source roots, shell scripts or product-interface changes (see
[`project-build.md`](project-build.md)).

For every native node the job revalidates source, accepted graph/preparation, recipe,
dependency hashes, build-unit root, immutable image, compatible variants and producer products.
The complete target is at `workspace/build/target`, mounted at `/workspace`; the shared mutable
prefix is `workspace/build/install`, mounted at `/install`. Node readiness passes verified
include/library/tool/pkg-config/CMake interfaces to execution; it does not merely announce an
upstream Boolean. There is no fresh source-only copy for each production node.
Commands use accepted phase directories, checked by the common production/replay source/driver
guard immediately before every launch, then execute without an introduced shell.
Generic native execution selects network `none`; other production families select Docker's
`bridge` network so declared package-manager dependencies can be downloaded. Containers run
non-root with dropped capabilities and `no-new-privileges`, a read-only root, and PID, timeout,
tmpfs and output bounds. Ordinary Docker build argv does not set fixed CPU/memory limits;
the opt-in native adapter does. Runtime resource admission is a separate boundary.
Target applications and test suites are not run; admitted build generators/hooks can execute.
The capture driver creates a fresh owner-only scratch directory inside the run-owned workspace for
each command and binds `TMPDIR`, `TMP`, and `TEMP` to it. Compiler and build-system temporaries,
including MSBuild response files, therefore remain inside the workspace boundary until capture can
retain their bounded content. MSBuild's tool-temporary preservation switch prevents it from deleting
response files before that snapshot. A target collision cannot select this directory because creation is
atomic; a response path outside the verified workspace/install roots, an over-limit or removed
response file, or malformed
response identity is an explicit coverage gap or integrity failure rather than silently omitted
provenance.

### Raw strace retention (debug period)

`build_capture.retain_raw_traces` (shipped `true` globally and in both build jobs' overrides) keeps
each command's raw per-process `strace` files instead of discarding them after normalization. They
are copied to `raw-traces/trace.<pid>` beside `record.json` in the run-owned
`execution-capture/command-NNN/` directory, up to `build_capture.raw_trace_bytes_limit` bytes per
command (shipped 512 MiB for both build jobs; 1 byte to 4 GiB). A file that crosses the bound keeps only whole lines below
it, and every later file is listed as not retained; each entry in `record.json`'s `raw_traces`
records the source size, retained bytes and lines, a `truncated` flag and, when retained, its
SHA-256 (taken after redaction). Values of `envp_redact_names` variables are redacted on copy, and
each full raw trace is part of the capture's gitleaks corpus; a finding (or a failed scan) redacts the
retained copy through the same path as the other retained capture files. Raw traces are debug
material, never evidence: truncation is not a coverage gap. A collector row the normalizer cannot
parse is still a named coverage gap and now names its location, for example
`unparsed openat row: trace.21:2 (retained as raw-traces/trace.21 line 2)`, or says why the raw
trace was not retained. Set `retain_raw_traces = false` to return to discarding raw traces.

Receipts catalog generated sources, compile databases, objects, static/shared libraries,
executables, LLVM bitcode/IR, debug data, and link maps. Loader dependencies of ELF executables and
shared libraries are read from the dynamic section by a bounded in-repository parser that loads and
executes nothing. Every name must terminate inside the `DT_STRSZ`-declared string table, and the
interpreter inside its `PT_INTERP` segment; a file it cannot parse that strictly is a named gap, never
a resolved dependency list. Successful process-exec syscall events are the only authority that a
native compiler, assembler, linker driver, linker, archiver, generator, post-link tool, or build
driver executed. Validated compile databases and link files may enrich input/output mappings only
after an exact argv match to such an event; they never establish tool provenance. Every command
carries argv/envp/connect capture and a gitleaks receipt. Capture loss, a redacted exec, an unmatched
wrapper call, or an unobserved compiler is a named gap, makes provenance incomplete, and prevents
checkpointing. Exact recipe and compiler/linker argv are retained only under
the unit's `protected-commands/` directory; searchable records retain argv hashes, sanitized
environment facts, resolved inputs/outputs, artifact hashes, and mapping confidence. A complete committed generation and durable artifact copies protect downstream references;
accepted evidence cannot depend only on a mutable workspace path.

Every catalogued artifact's `kind` comes from one typed vocabulary,
`ArtifactKind` in `src/appsec_review/jobs/artifact_kinds.py`; a kind outside it fails the receipt.
A kind names the artifact's role (`object`, `executable`, `shared-library`, `static-library`,
`jvm-class`, `dex`, and so on), never a raw format tag. Machine-code roles come from bounded header
bytes rather than the file name: the ELF `e_type` and `PT_INTERP` program header (so a PIE
executable and `libx.so.1` are told apart), the `ar` magic, PE characteristics, and the Mach-O file
type. Build bookkeeping is left out of the catalog and counted instead: CMake compiler
identification, ABI detection, `try_compile` and Find-module probe trees (in every family), and,
for Rust, Cargo fingerprints, incremental caches, dependency-info files and build-script records.
The receipt's `excluded_bookkeeping` (`appsec-review/build-bookkeeping-exclusions/1`) gives the
count per typed reason with up to five example paths, and native compile databases omit CMake probe
compiles the same way (`src/appsec_review/jobs/build_bookkeeping.py`). Files inside a configured
`[build_outputs]` exclusion or a classified dependency tree are not bookkeeping-counted, so a
FetchContent target reports lower CMake bookkeeping counts than before; see
[Build-output dispositions](#build-output-dispositions).

Captured tool rows name the command whose execution capture observed them (`parent_command_id`,
from the row's `execution-capture:command-NNN` origin), and their relative output paths resolve
against the working directory the kernel recorded for that exec (`make -C`, the CMake build tree, a
Cargo member package), not the recipe directory. An output a row names therefore resolves to its
producing action in [`artifact-indexing.md`](artifact-indexing.md); an artifact no row names stays an
ambiguous producer mapping and a gap.

The JVM adapter accepts Maven, Gradle, and direct `javac` recipes, including mixed Java/Kotlin
sources assigned to one accepted build topology. `mvnw` and `gradlew` recipe names are resolved to
the pinned system Maven or Gradle in the verified image; repository wrapper payloads are never
executed. Maven commands must explicitly disable tests, and Gradle application/test/check tasks are
rejected. Real builds remain non-root and may resolve declared dependencies over the network.

Android application descriptors using `com.android.application` are a deterministic specialization
of that JVM path. Nested Gradle modules collapse into the accepted root unit; bounded descriptor
facts select the dedicated `android` profile before inference. The request carries that required
profile, the bounded descriptor contents, and the validator-derived Gradle task policy. Project-build
then preserves the accepted inferred recipe and resolves the dedicated Android image. The immutable
profile is locked by image ID and
contains JDK 17, Gradle 8.9, Android command-line tools, Platform 35, Build Tools 35.0.0, and
platform-tools. JVM instrumentation prepends its wrappers to the configured path for the accepted
profile, so Android retains the pinned Gradle and SDK directories rather than inheriting the generic
Java path. Gradle and Android mutable homes live on the Android executor's writable executable
`/tmp` mount; the image root and dependency cache remain read-only. Successful acceptance
requires a non-empty ZIP-valid APK containing `AndroidManifest.xml` and `resources.arsc`.
Android intermediate and output metadata are cataloged without executing the application.
Project-build acceptance and language-build execution use the same Maven/Gradle command-policy
validator. The Android profile's only accepted task suffixes are `assemble` and `assembleDebug`.
Test, connected-test, install, run, and non-APK Gradle tasks remain rejected before execution.

The existing Java/Kotlin CodeQL path layers its pinned payload onto that accepted Android image;
CodeQL is not installed in the build image. Manual replay receives fresh run-owned Gradle/Android
caches, then the configured default and security-extended suites operate on the Java database.

The adapter instruments available `javac`, `kotlinc`, annotation/code-generator, archiver, and
related JVM tools and retains exact nested argv only in a protected trace. Each wrapper exec writes
its own record file under `/appsec-jvm-evidence/invocations.d/`, so parallel compilations never
interleave. For every readable, non-symlink `@argfile` the record also keeps the file's path, the
directory the tool ran in, and its first 1 MiB of contents with NUL bytes stripped, because Maven
and Gradle delete their argument files once the compiler exits. One javac-compatible tokenizer
expands them. Relative arguments resolve against that recorded `/workspace` directory, or else
against the recipe source directory. `javac` rows add hash-resolved class outputs
(`javac-derived-class`, including nested and anonymous classes) derived from `-d` and each source's
package and types. A missing argfile or an unreadable source is a named gap. Argfile contents stay in
the protected record, and receipts carry `argfile_sha256` and `expanded_argv_sha256`.
Maven compilation is forked through the PATH `javac` wrapper.
It catalogs class files, generated Java/Kotlin sources, resources and dependency metadata, Kotlin
module/source-map data, DEX files, APK packages, and JAR/WAR/EAR packages. When a build tool
performs compiler or packaging work in-process and no nested invocation is observable, the receipt
reports a provenance gap instead of inventing a command.
Acceptance composes each receipt's actual `jvm-<build-unit-id>` provenance shard with the aggregate
`language-build` shard and inherited indices, verifying hashes, shard metadata, target snapshot,
and relation closure before publishing the manifest. JVM index fingerprints include commands,
observed invocations, declared compilations, artifact mappings, status, and gaps; equal artifact
bytes alone cannot reuse stale provenance.
Before publishing the receipt set, acceptance compares that fingerprint with the final receipt.
Late qualifications or product/transaction rejection rebuild the sanitized shard from the final
artifact set, status, and gaps after verifying the original shard. Failed products therefore do not
reappear through precommit provenance, and late gaps cannot retain complete coverage. The separate
execution-evidence verification manifest is diagnostic, never an accepted ancestor. The replacement
also overrides an inherited shard for the same unit while preserving other units and original bytes.
The generic and JVM executor identity revisions also invalidate older family checkpoints, so
previously accepted receipts cannot bypass these policy/provenance repairs through cache reuse.

Gradle compiles Java and Kotlin inside its own JVM, so every language-build Gradle command (plain
and Android) runs with a run-owned init script,
`/appsec-jvm/gradle/appsec-provenance.init.gradle`, generated from
`job_language_build/gradle_provenance.py`. The accepted tasks are validated first. Execution then
appends only options: `--no-daemon`, `--no-build-cache`, `--no-configuration-cache`,
`-Pkotlin.compiler.execution.strategy=out-of-process`, and `--init-script <path>`. It removes recipe
`--daemon`, `--build-cache`, and `--configuration-cache` flags, because a reused daemon, a cache hit,
or a configuration-cache replay would hide compilation. The command receipt's `instrumentation`
field records the operator-declared instrumentation release and every added or removed argument,
not a hash of the supplied script.

Supplied wrappers and scripts live in the reserved run-owned JVM unit's `instrumentation/`
directory, mounted read-only at `/appsec-jvm`.
Generated execution records have a separate writable mount at `/appsec-jvm-evidence`; the
executor closes that write window on completion or failure. Neither mount overlaps `/workspace`.
Target snapshots therefore retain target-owned lookalike paths without hashing the supplied
instrumentation. Generated records remain verified evidence; transient JDK mirrors are removed
and excluded from review payload hashing. The adapters' retained private-cache path requires
declared platform, validation, build-toolchain and `jvm_instrumentation`/`wasm_instrumentation`
releases; it is bypassed for shared production execution. Active iteration reuse instead verifies
the global binding, frozen settings/releases and durable products described below; neither path
uses supplied-file hashes as a substitute for declared implementation identity.

- **Java (`JavaCompile`, including AGP's `compile*JavaWithJavac`).** Each task's `javaCompiler` is
  replaced lazily by a mirror of the JDK the task would have used: an explicit task toolchain, the
  `java` extension toolchain, or the Gradle JVM. The mirror, under `/appsec-jvm-evidence/jdk/<id>/`,
  links every entry of that JDK except `bin/javac` and `bin/java`, which are the recording wrappers.
  Gradle therefore probes a complete JDK of the same version, and its fork-executable validation
  (which compares the canonical home of `forkOptions.executable` with the `javaCompiler` home)
  passes. The replacement uses Gradle's own internal `SpecificInstallationToolchainSpec`.
  - *When it is replaced.* `JavaCompile` declares `javaCompiler` `finalizeValueOnRead`: the first
    read fixes the value, and later changes fail with `IllegalStateException`. The task graph reads
    it, so `taskGraph.whenReady` is always too late. AGP reads it too, inside the configure action of
    its lazily registered variant task (it chooses the JDK whose `jlink` builds its JDK image from
    it), and that action runs at task realization, after `projectsEvaluated`. A replacement made only
    after evaluation therefore found AGP's toolchain already final: the task compiled in-process, and
    AGP's `jlink` ran from the real JDK. The init script now replaces the toolchain twice. The first
    replacement is registered from `gradle.beforeProject` through `plugins.withId('java-base')`, so
    it runs right after java-base sets its `javaCompiler` convention and before the configure action
    of any task a plugin registers later (Gradle runs configure actions in registration order). The
    second runs after all projects are evaluated and wraps an explicit toolchain a build script set
    later. Wrapping a mirror again is a no-op. The task record lists the phases that took effect
    (`replacement_phases`) and the phases that found the value final (`replacement_errors`).
  - *Forking.* Immediately before the task's own compile action, after every build-owned `doFirst`
    action, the task is set to `fork = true` with `forkOptions.executable` set to the mirror `javac`.
    A target action that resets the fork options therefore cannot undo it. If Gradle's internal task
    action cannot be identified, the hook falls back to `doFirst` (`pre_compile_hook` records which).
    Gradle then runs the command-line compiler with its exact `@argfile`, and that compilation is an
    observed exec. The mirror is removed after the build.
  - *What cannot be observed.* A plugin that sets `javaCompiler` explicitly and reads it in the same
    configure action, or that calls `finalizeValue()` or `disallowChanges()` on it before the first
    replacement, leaves no point at which the toolchain can be replaced. Forking to the mirror `javac`
    without replacing the toolchain fails Gradle's validation, and the real JDK cannot be
    instrumented in place. Such a task compiles in-process. It is recorded as `fork-unavailable`, with
    the `reason` that the toolchain was final before it could be replaced, and stays a declared
    record with a named gap.
  - The pinned Gradle 8.9 and Gradle 8.14 were verified offline. On another version the fallback
    below applies.
- **Kotlin (KGP `KotlinCompile`, including kapt stub tasks).** The init script sets
  `compilerExecutionStrategy` to `OUT_OF_PROCESS`. When the Kotlin toolchain is the Gradle JVM,
  which means the `java` extension toolchain is unset or has the same major version, the init script
  points `kotlinJavaToolchain` at the mirror. The `java ... K2JVMCompiler @argfile` exec is then
  recorded and typed as an observed `kotlinc` invocation with `launcher: java`. A different
  toolchain version is left untouched and reported.
- **Declared task records.** Every compile task and every Android D8/R8 dex task
  (`com.android.build.*` `Dex*`/`D8*`/`L8Dex*`/`R8*` tasks) also writes a JSON record to
  `/appsec-jvm-evidence/gradle-tasks.jsonl`. A record holds the task path and type, configured compiler
  arguments, sources, destination, classpath count, release/target settings, toolchain home,
  instrumentation outcome, and `did_work`. Records are bounded by the JVM `trace_bytes` and
  `provenance_count_limit` settings. They become receipt `declared_compilations` rows with
  `evidence_kind: build-tool-declared`, `mapping: gradle-init-script-task-record`, and confidence
  0.5. Observed rows in `tool_invocations` carry `evidence_kind: observed-exec` and confidence 1.0.
  A declared row is linked to an observed exec only through the same parent command, compiler, and
  resolved `-d` destination (`observed_invocation_ordinals`). Exact declared arguments stay in the
  protected invocation file, and the receipt keeps only their hash.

The following are named gaps: a compile task that did work without a matching observed exec (for
example, when forking or the toolchain replacement was unavailable); a Gradle command whose init
script never reported; and every Android dex task. D8 and R8 run in-process in Gradle workers, so
the receipt records their declared outputs and input count, never an invocation. Artifact-transform
dexing of external libraries is not recorded at all. An Android build that dexes therefore completes
with gaps. NO-SOURCE and up-to-date tasks (`did_work: false`) compiled nothing and are not gaps.
`tests/unit/job_language_build/test_gradle_provenance.py` covers this with fakes. It also runs a real offline build of a
synthetic java-library and application project, with and without `--parallel`, when
`APPSEC_GRADLE_HOME` names a Gradle distribution. That build includes two modules that configure a
`JavaCompile` the AGP way, without AGP (which needs the network). One reads its toolchain during
late realization and resets the fork options in configuration and in a `doFirst` action; it must
still fork through the mirror. The other sets and reads its toolchain in one configure action; it
must remain a declared record with a named gap.
Maven/Gradle build-driver commands and their separate stdout/stderr artifacts always retain
hashes, original and retained sizes, configured bounds, truncation and diagnostic-tail state,
exit/timeout state, duration, image, command, and attempt identities.

The Go adapter preserves the accepted module/workspace root, package targets, build tags, and cgo
choice. It prefers an existing vendor tree when present and otherwise permits module resolution.
Recipes may run `go build`, `go generate`, and `go mod download|verify|vendor`; toolchain or tree
substitution (`-toolexec`, `-exec`, `-overlay`, `-C`, `-modfile`, also through `GOFLAGS`) and an
output path outside the build unit are refused before execution. Every accepted command and the
bounded `go list -deps -json` package catalog run under the standardized execution capture
described in
[`../architecture/build-environments-and-execution-capture.md`](../architecture/build-environments-and-execution-capture.md);
each command receipt carries a hash-verified `execution_capture` identity and its gitleaks findings
identity. Successful process-exec syscall events at image-owned paths, reconciled with PATH
tool-call records, are the only evidence for compiler, assembler, linker, cgo, C-driver, and
package-builder execution. `-x` is still added, but its stderr trace is a retained diagnostic
stream and is not parsed for provenance. Exact argv stays in protected artifacts; receipts and
retrieval keep hashes plus sanitized facts. The package catalog records package/module
relationships without running packages or tests. The Go build ID, toolchain version, module
dependencies, and the status of embedded debug data are read from each ELF output by a bounded
in-repository parser; no produced file is executed or handed to a toolchain command. Module and
workspace files, vendored metadata, generated Go/assembly sources, archives, and ELF outputs are
hash-bound to the workspace manifest. Capture caps, scanner failure, redacted or argv-truncated
exec events, unreconciled tool-call records, an unobserved compiler, an executable without an
observed linker, an unparseable catalog, and an unparseable output are named gaps; a unit with an
incomplete capture or incomplete tool provenance is not checkpointed.

**Vendored Go modules.** A recipe that runs `go mod vendor` writes a `vendor` tree and its own
installer record, `vendor/modules.txt`, into the workspace. Scope for that tree comes only from
that record, never from directory names, `go.mod` or `go.sum`
(`src/appsec_review/jobs/job_language_build/go_vendored.py`; the catalog side is `VendoredCatalog`
in `go.py`, called from the generic `_catalog` for the `go` family). The contract is the
installed npm dependencies contract described below, with the differences named here.

- **Which trees.** The catalog finds at most 32 prefixes: directories holding a real (non-symlink)
  `vendor` directory with a `vendor/modules.txt` entry or a regular `go.mod` or `go.work` beside
  it. Go vendor trees are not descended. A `vendor` directory with neither belongs to another tool
  and is ignored. Only a record the build wrote is used: a `vendor/modules.txt` whose digest equals
  the pre-build snapshot is committed target content, so its tree is not classified and gets no
  record row and no gap; its unchanged files produce no rows and its changed files stay per-file,
  as before. A `vendor` tree with no record is reported only when the build added a file to it.
- **Record format.** A regular file of at most 16 MiB, UTF-8, with lines of at most 4,096 bytes,
  at most 20,000 module lines and 200,000 package lines. The accepted forms are the ones
  `go mod vendor` writes: `## workspace` as the first line; `# <module> <version>`, optionally
  followed by `=> <directory>` or `=> <module> <version>`; `# <module> => <directory>` or
  `# <module> => <module> <version>` for a replacement that provides no package; one
  `## explicit`, `## explicit; go <version>` or `## go <version>` line directly after its module
  line; and one import path per vendored package. The go command ignores lines it does not
  understand; the parser does not. Any other line, a blank line, a duplicate module or package, a
  package outside its module's path or inside a deeper listed module, or an undecodable byte makes
  the whole record unavailable.
- **Verification.** `modules.txt` has no content digests and Go 1.17 and later strip each
  dependency's `go.mod`, so there is no installed manifest to compare a name and version with.
  A module that lists packages is verified structurally: it is not replaced by a directory; its
  `vendor/<module path>` and every listed `vendor/<import path>` are real directories reached
  through no symlink; every listed package directory holds a regular `.go` file; and no other
  directory of the module's tree, outside nested listed modules, holds a `.go` file. The walk
  visits at most 500,000 directory entries per record. The bytes of a verified module are not
  compared with anything. A module or replacement line with no package copied nothing and gets no
  row and no gap.
- **Rows.** Each verified module becomes one `package-metadata` row. With no manifest to anchor
  on, the anchor is the first `.go` file, by name, of the module's first package. `package_metadata`
  has `format` `go-source-file`, `role` `installed-dependency-package`, `ecosystem` and `manager`
  `go`, `name` (the module path), `version`, `replacement` (`{"path", "version"}` or null),
  `explicit`, `go_version`, `packages` (a count), `install_path`, and `files`, `bytes` and
  `retained_files`. `delivery_evidence` is `{"kind": "go-vendor-modules-record", "workspace_path":
  "<prefix>/vendor/modules.txt", "sha256": "<record sha256>", "entry": "<module path>"}`. The record
  names no build-only module (`## explicit` says only that `go.mod` requires the module directly),
  so every verified module is `runtime_dependency`; no Go row is `build_dependency`. The record is
  a `resolved-dependency-metadata` row with `dependency_metadata`
  `{"format": "modules.txt", "manager": "go", "role": "installed-dependency-record"}`. Both are in
  the supply_chain lane. Executables and shared and static libraries under a verified module keep
  their own rows with the module's role and evidence (`keep_linked`, at most `max_kept_per_root`).
  Every other file under a verified module gets no row. If the anchor's digest changes between
  verification and cataloging, the catalog fails with
  `vendored Go module anchor changed during cataloging`.
- **Dispositions.** Each verified module is a `supply_chain` root with basis `installer-record`,
  confidence `fact`, name `go-vendored-module`, reason `verified against vendored packages`,
  `evidence_ref` `<record path>#<module path>` and `bound_group` `<prefix>/vendor`. An unverified
  module inside a verified one is a `per_file` root named `go-unverified-module`.
- **Gaps.**
  - `dependency-content-summarized: <N> modules (<F> files, <B> bytes) recorded by <prefix>/vendor/modules.txt routed to supply_chain review; per-file target review not performed`,
    with `; <U> files under vendor not covered by the installer record remain per-file` when such
    files exist;
  - `<prefix>/vendor: Go installer record unavailable (<reason>); dependency files cataloged per-file in the target lane`,
    where `<reason>` is `missing`, `unreadable`, `bound-exceeded:record-bytes`,
    `bound-exceeded:line-bytes:<line>`, `bound-exceeded:modules`, `bound-exceeded:packages`,
    `invalid-encoding:<line>`, `line-invalid:<line>`, `duplicate-module:<line>`,
    `duplicate-package:<line>` or `package-outside-module:<line or import path>`;
  - for the first 50 unverified modules,
    `<install_path>: vendored module is not verified against the Go installer record (<reason>); cataloged per-file`,
    where `<reason>` is `local-replacement`, `install-path-missing`, `package-missing:<import path>`,
    `package-empty:<import path>`, `unrecorded-package:<directory>`, `tree-unreadable`,
    `anchor-unreadable` or `bound-exceeded:tree-entries` (target text bounded to 200 characters),
    then `<n> further unverified Go modules cataloged per-file`;
  - `<prefix>/vendor: Go installer record covers no vendored module; <U> files under vendor remain per-file`
    when an available record verifies nothing and files exist; and
  - `Go installer record discovery bound reached; remaining prefixes cataloged per-file`.

Files that no verified module covers keep the generic per-file rows (a new `.go`, `.c` or `.h`
file is `generated-source` in the target lane). The Go capture identity is
`appsec-review/go-build-capture/4`. Artifact security analysis has no scan-once presentation for
this record: its npm rule is keyed on npm's own record and evidence kind
([the TODO](../TODO.md#follow-ups-from-the-scanner-launch-reduction)). Go target admission is
unchanged and still inspects every `executable` row, so a prebuilt executable inside a vendored
module fails the unit as it did before.

The Rust adapter accepts bounded Cargo workspace/package, target triple, profile, feature,
`--locked`, and `--offline` choices. Central policy permits dependency download and can still
require a lockfile when configured. Cargo incremental compilation is disabled for probes and builds:
its owner-only session locks would be unreadable to the orchestrating user that hashes the workspace. Recipes requesting tests, examples, benchmarks, `cargo run`, or installation are
rejected before execution. Cargo metadata and every accepted Cargo command run under the
standardized execution capture described in
[`../architecture/build-environments-and-execution-capture.md`](../architecture/build-environments-and-execution-capture.md);
each command receipt carries a hash-verified `execution_capture` identity and its gitleaks findings
identity. Successful process-exec syscall events, reconciled with PATH tool-call records, are the
evidence for rustc, linker-driver, linker, archiver, and build-script/code-generator execution;
the generated `cargo metadata` command receives lock/offline/feature policy but no build-only
target or profile options. Target/profile and diagnostic-format options apply to compilation
commands; Cargo fetch receives no profile or feature options.
Cargo output is retained as a diagnostic stream and is not parsed for provenance. Cargo metadata
identifies proc-macro targets, workspace packages, and exact resolve relationships. Generated Rust
sources, rlib/rmeta files, static/shared libraries, binaries, and debug/dependency metadata are
cataloged without executing target programs. A captured `rustc` row names its outputs the way rustc
names them, from `--crate-name`, `--crate-type`, `--emit`, `-C extra-filename`, `--target`, and
`--out-dir` or `-o` (rlib, rmeta, static or shared library, executable, dependency info). Cargo's
uplifted copy outside `deps/` is named as the same row's output only when its digest equals rustc's
output (`cargo-uplift-identical-digest`). A tool-call record without a matching successful
process-exec event is never tool provenance. Capture caps, scanner failure, redacted exec events,
unreconciled tool-call records, and an unobserved compiler are named gaps; a unit with an
incomplete capture or incomplete tool provenance is not checkpointed.

Each build-driver command stream is a complete run-owned protected file with its SHA-256, byte
count, exit/timeout state, duration, image, command, and attempt identities. The configured
`output_bytes` value limits only an in-memory parser/event preview; the receipt records that preview
limit and whether the preview omitted bytes, while `truncated` remains false for the complete file.
Failure handling reads a bounded diagnostic tail from the complete file on demand. Neither stream
bytes nor exact argv are placed in pipeline events, retrieval shards, or MCP responses.

The Node adapter accepts npm, pnpm, or Yarn when `package.json` is present; a single matching
lockfile is used when available. Dependency installation may occur in the derived image or the
network-enabled build sandbox with lifecycle scripts disabled. Build lifecycle scripts are untrusted target code and keep
the same non-root, read-only-root, capability, PID, CPU, memory, timeout, and stream limits as every
other build. Install, test, start, publish, `npx` download, and direct Node application commands do
not enter this path.

Before any Node command runs, the lifecycle policy resolves the whole package-script graph the
recipe's commands reach and classifies every script body with the same rules at every depth. The
graph follows npm, pnpm, and Yarn script runs (`run <script>`, the bare pnpm/Yarn script form,
and `test`/`start` aliases), directory changes (`--prefix`, `--dir`, `-C`, `--cwd`), workspace
members (npm `-w`/`--workspace`/`--workspaces`, `pnpm -r` and `--filter` name, path, and `...`
dependency selectors over `pnpm-workspace.yaml`, `yarn workspace <name>`,
`yarn workspaces foreach`/`run`), `run-s`/`run-p`/`npm-run-all` groups, and the `pre`/`post` hooks
of every script it reaches (for every package manager, which is stricter than pnpm and Yarn
defaults). A simple command that runs `node`, `tsx`, or `ts-node` without `--check` blocks the
unit with `package lifecycle script <script> may execute a target application`, and a test runner
blocks it with `... requests a test runner`. Each gap names the full chain from the requested
script to the command, for example
`package.json#scripts.build → backend/package.json#scripts.build → node scripts/copy-assets.mjs`,
so a workspace root is blocked for the same repository code as the member that contains it. A
cycle, a chain deeper than eight scripts, more than 256 script visits, an unknown workspace or
filter, a directory that escapes the workspace, or an unparseable script is its own named gap,
never a pass. Commands outside these forms are classified as leaves; they are not followed.

Successful direct commands and simple package-script invocations retain exact argv only in
protected command artifacts. Diagnostic traces additionally capture compiler, transpiler,
code-generator, bundler, native-addon, assembler, linker, archiver, package-builder, and post-link
commands when the invoked tool emits them. The catalog records generated JavaScript/TypeScript and
declarations, bundles and assets, source maps with bounded source relationships, packages, native
addons, and native intermediates. Complex shell-composed scripts or tools that do not emit nested
invocations produce explicit provenance gaps; they are never inferred as observed.

**Installed npm dependencies.** A recipe that runs its own `npm install` writes a real
`node_modules` tree into the workspace, and the catalog walks it. Scope for that tree comes only
from npm's own installer record, never from directory names
(`src/appsec_review/jobs/job_language_build/node_installed.py`). The catalog finds at most 32
install prefixes, which are directories holding a real (non-symlink) `node_modules`. It does not
descend into dependency trees. For each prefix it parses `node_modules/.package-lock.json`:

- The record must be a regular file of at most 64 MiB holding a JSON object with
  `lockfileVersion` 2 or 3 and at most 50,000 `packages` entries.
- Every key must be a canonical relative path with no empty, `.` or `..` segment. The root entry
  (`""`), `"link": true` entries, and keys with no `node_modules` segment (workspace folders, which
  stay target source) are skipped.
- In every other key, each `node_modules` segment must be followed by exactly one package name
  (`name` or `@scope/name`). The entry needs a non-empty `version`, an optional valid `name`
  (aliased installs), string `resolved` and `integrity` when present, and Boolean `dev`,
  `optional` and `devOptional` when present. One invalid entry makes the whole record
  unavailable; a partially trusted record is never used.
- An entry is verified only when its install path is a real directory (not a symlink) whose regular
  `package.json`, at most 4 MiB, parses to an object with the expected name and version.
- The project `package-lock.json` describes intent rather than what was installed and is never
  used for coverage.

Each verified package becomes one `package-metadata` row anchored on its installed `package.json`.
`package_metadata` has `role` `installed-dependency-package`, `ecosystem` and `manager` `npm`, the
entry's `name`, `version`, `resolved`, `integrity`, `dev`, `optional` and `dev_optional`, its
`install_path`, and `files`, `bytes` and `retained_files` counts (a nested install path with its own
entry is counted by that entry). `delivery_evidence` is
`{"kind": "npm-installed-record", "workspace_path": "<prefix>/node_modules/.package-lock.json",
"sha256": "<record sha256>", "entry": "<key>"}`. Packages with `dev` or `devOptional` get scope role
`build_dependency`; all others get `runtime_dependency`. Both are in the supply_chain lane with
delivery `not_established`: being in npm's production tree does not prove that a package ships
(see [delivery scope roles](performance-assurance.md#delivery-scope-roles)). The record itself is a
`resolved-dependency-metadata` row whose `dependency_metadata` is
`{"format": ".package-lock.json", "manager": "npm", "role": "installed-dependency-record"}`, in the
supply_chain lane. If an installed manifest's digest changes between parsing and cataloging, the
catalog fails with `installed npm package manifest changed during cataloging`.

Artifact security analysis presents that record to Syft, Grype and osv-scanner as
`package-lock.json` and scans it once. Syft and Grype then skip each anchor that the scanned record
lists, recording it as `SKIPPED_NA` with reason code `INSTALLER_RECORD_COVERED`, so these
scanners launch once per record rather than once per package. Grype and osv-scanner findings in
the record are attributed to the matching anchors (see
[installed npm packages](artifact-security-analysis.md#installed-npm-packages-one-scan-per-installer-record)).
The catalog row contract above is unchanged.

Under a verified install path, `native-addon`, `shared-library`, `native-symbols` and `package`
files keep their own rows with the package's role and evidence, so install-time native code (for
example `node-gyp` output) stays visible to supply-chain scanners. A retained `native-addon` or
`shared-library` row of a production (`runtime_dependency`) package also reaches `blint`; the
same row of a dev-only (`build_dependency`) package does not (see
[produced-artifact security analysis](artifact-security-analysis.md)). Members of an accepted `npm pack`
archive (at most 256 pack facts and 4,096 members per archive) are never summarized and keep their
`shipped_dependency` or `deliverable` upgrade. Every other file under a verified install path gets
no row, keeping per-file target catalogs focused on target outputs while workspace discovery and
artifact cataloging remain unbounded for AAA scale without per-unit artifact-count or workspace
file-count truncation caps. The catalog reports:

- one gap per available record with at least one verified package:
  `dependency-content-summarized: <N> packages (<F> files, <B> bytes) recorded by <prefix>/node_modules/.package-lock.json routed to supply_chain review; per-file target review not performed`.
  `F` and `B` cover every file the walk counts under the verified install paths, anchors
  included, minus retained per-file rows. When files under that `node_modules` are not covered
  by a verified entry, it appends
  `; <U> files under node_modules not covered by the installer record remain per-file`;
- one gap per prefix whose record is unavailable:
  `<prefix>/node_modules: npm installer record unavailable (<reason>); dependency files cataloged per-file in the target lane`,
  where `<reason>` is `missing`, `unreadable`, `invalid-json`, `unsupported-lockfile-version:<v>`,
  `bound-exceeded:record-bytes`, `bound-exceeded:packages` or `entry-invalid:<key>` (target text
  bounded to 200 characters). A nested prefix with no record of its own whose `node_modules` a
  parent record describes gets no `missing` gap;
- for the first 50 unverified packages,
  `<install_path>: installed package does not match npm installer record (<reason>); cataloged per-file`,
  where `<reason>` is `install-path-missing`, `manifest-missing`, `manifest-invalid`,
  `name-mismatch` or `version-mismatch`, then `<n> further unverified npm packages cataloged per-file`
  for the rest; and
- `npm installer record discovery bound reached; remaining prefixes cataloged per-file` past 32
  prefixes.

Files that no verified entry covers keep per-file rows by artifact kind, unless a configured
`[build_outputs]` exclusion removes them (see below). This includes files under unavailable
records, files of unverified packages, and `node_modules` files outside any package directory.
Files under `node_modules` are kept even when the build did not change them.
These rows get the default roles: most kinds are `unknown` in the target lane with a
`delivery_fact_unavailable` gap, while manifests and lockfiles default to `build_chain`. The Node
capture identity is `appsec-review/node-build-capture/3`. In the Node family only npm is covered;
pnpm and Yarn trees stay per-file. Go vendor trees are covered (see vendored Go modules above), and
so are Composer vendor trees (see installed Composer packages below); the remaining ecosystems'
installed trees stay per-file (see
[the TODO](../TODO.md#summarize-installed-dependencies-for-the-remaining-ecosystems)).

**Build-output dispositions.** `node.catalog` takes its rows from the shared build-output
disposition walk, `BuildOutputDispositions.walk()` in
`src/appsec_review/jobs/build_output_scope.py`. The language build passes the unit's recorder,
which carries the configured `[build_outputs]` policy. A caller that passes none gets a recorder
with the default policy, which has no exclusions. Before the walk, the catalog registers each
verified package with `classify_tree` as a root with:

- disposition `supply_chain`, basis `installer-record`, confidence `fact`, name
  `npm-installed-package` and reason `verified against installed manifest`;
- the package's scope role;
- `evidence_ref` `<record path>#<entry>`, for example
  `node_modules/.package-lock.json#node_modules/a`. The record SHA-256 stays in the row's
  `delivery_evidence`;
- `keep` set to the anchor `package.json` and the retained files;
- `bound_group` set to the package's outermost `node_modules` directory, for example
  `node_modules` or `backend/node_modules`.

`max_layout_roots` (2048 by default) counts one slot per bound group, so an install tree of any size
uses one slot. An unverified package inside a verified one is registered as a `per_file` root named
`npm-unverified-package`, with its mismatch reason. The walk counts files under a `supply_chain`
root with `stat` and does not hash them. It yields only the root's kept files, at most
`max_kept_per_root` (4096) per root. The package row's `files` and `bytes`, and the summary gap's
counts, come from the walk's root counts.

If `classify_tree` refuses a package because the root bound is exhausted, the package's files stay
per-file target rows. The package gets no package row and is left out of the summary gap, and the
recorder names
`build-output-root-bound-exceeded: <n> roots beyond max_layout_roots stay per-file target content`.
A root that a conflict between fact-level bases leaves `per_file` also stays per-file.

The shipped `node-bundler-cache` exclusion removes `node_modules/.cache` and `node_modules/.vite`,
at the workspace root and in nested workspace packages, by name. Those files get no rows and do not
count toward the summary gap's uncovered-files suffix; the receipt records them under
`configured_exclusions`. The catalog appends the recorder's `named_gaps()`, which name conflicts and
kept-bound and root-bound overruns. The `[build_outputs]` table, the receipt's
`build_output_dispositions` field and its `appsec-review/build-output-dispositions/1` document,
including the optional `bound_group` key on root documents, are described in
[native build-output discovery](../architecture/native-build-output-discovery.md#configuration)
and its [receipt section](../architecture/native-build-output-discovery.md#receipt-and-telemetry).

The Python adapter accepts package builds rooted by `pyproject.toml`, `setup.py`, or `setup.cfg`.
Poetry, Pipfile, and requirements inputs may bind dependency resolution in the derived image;
real builds may download declared dependencies and PEP 517 build-isolation dependencies.
Only package frontends, `compileall`, and bounded legacy setuptools build verbs are accepted—module
imports, application entry points, tests, and arbitrary Python scripts are rejected. Build hooks
remain untrusted target code inside the same pinned, non-root container boundary.

Receipts record the selected build backend, wheel and sdist contents, generated sources, package
metadata, bytecode, native extensions and intermediates, and declared package/workspace
relationships. Package-builder and backend invocations are exact by construction; compiler,
transpiler, generator, assembler, linker, and archiver commands are retained when the package tool
emits them. Exact argv and stream bytes stay protected, while the `build` retrieval shard exposes
only hashes, outcomes, bounded stream facts, and artifact identities.

.NET restore may resolve packages declared by the accepted project inputs; build, publish, and pack
commands may perform their normal implicit restore. The adapter never runs tests or target
applications. Frozen `allow_publish`, `allow_pack`, and `allow_aot` settings are checked before
executor resolution, including explicit MSBuild targets/properties and selected native-AOT
operations from the accepted topology. Project-qualified solution targets such as `App:Publish`
and `App:Pack` obey the same publish/pack settings. A prohibited operation produces a blocked receipt with
no executed commands; permitted operations retain the existing capture and target-admission rules.
It catalogs C#/VB/F# assemblies, portable PDBs, generated sources, NuGet packages,
dependency/runtime configuration, native/AOT outputs, project/package/reference topology, and
compiler, generator, resource, linker/trimmer, AOT, packaging, and native-tool invocations established
by successful process-exec syscall events. Managed SDK tools hosted by `dotnet`, including Roslyn
compiler DLLs, are classified from the argv of that observed host exec. Wrapper records add status
and stream hashes only after reconciliation to a successful exec; diagnostic output is never tool
provenance. Each command carries hash-verified syscall/envp/connect evidence and a gitleaks result.
Capture loss, a redacted exec, an unmatched wrapper record, or an unobserved compiler is a named gap
and prevents a checkpoint. Exact argv, envp values, syscall rows, and stdout/stderr remain protected
run artifacts. A sanitized `build` retrieval shard exposes command and capture hashes, status,
bounded stream metadata, provenance counts, and artifact identities without exposing those protected
bytes.

Rust command, artifact, Cargo-package, and dependency evidence is published through the same
sanitized `build` shard, together with the capture record, event, and findings hashes. Raw Cargo
output, exact argv, syscall events, tool-call records, environment values, and diagnostic tails
remain run-owned protected artifacts and are never returned through retrieval or MCP.

The pre-Dagster Rust fixture gate uses a fixed reviewed Cargo recipe for capture acceptance and a
separate configured-model test for recipe inference. The fixed path verifies dependency-image
egress, Cargo metadata and build execution, successful rustc/linker/build-script process-exec
evidence, complete streams, standardized records, envp redaction, gitleaks findings, executable and
intermediate artifacts, loader facts, and checkpoint-safe hash identities. Model output never enters
the fixed capture test. The configured-model test remains opt-in through
`APPSEC_RUN_LIVE_INFERENCE=1` because it sends bounded target planning metadata to the configured
authenticated model transport.

The JVM suite has a matching opt-in Android inference diagnostic. It prints every model recipe,
requires a valid accepted Android-profile recipe, and runs before
project-build selects the recipe's Android image. This makes recipe-selection drift visible
without confusing a model proposal with the command ultimately executed.

The PHP adapter requires `composer.json`; `composer.lock` is used when present. With frozen
`require_lockfile=true`, the source directory's exact lock path must be declared in the recipe,
hash-bound in accepted dependency inputs, and present with matching bytes in the workspace before
executor resolution. Manifest-only resolution remains available when this policy is false.
Composer dependency
installation may occur while deriving the pinned project image or during the network-enabled build,
with plugins and scripts disabled. Central policy controls Composer plugins and
scripts independently. Plugins default to disabled; enabled scripts remain untrusted target build
code and receive the same non-root, read-only-root, capability, resource, timeout, and stream
bounds as every other accepted command. Application entry points and tests are never run.

Receipts retain Composer package/version metadata, lock content identity, root and transitive
dependency relationships, script definitions as hashes, generated autoload files and PHP sources,
distributable archives, native extensions, and observed top-level build-tool provenance. Exact argv,
environment values, stdout/stderr, and diagnostic tails remain protected. The sanitized `build`
retrieval shard exposes only command hashes and outcomes, bounded stream facts, package/artifact
identities, and dependency relationships. In the receipt's `composer.packages`, taken from
`composer.lock`, a `packages` entry is `runtime_dependency` and a `packages-dev` entry is
`build_dependency`; both are in the supply_chain lane with delivery `not_established`, and no
per-package delivery gap is written.

**Installed Composer packages.** A recipe that runs `composer install` or `composer update` writes
a `vendor` tree and Composer's own installer record, `vendor/composer/installed.json`, into the
workspace. Scope for that tree comes only from that record, never from directory names,
`composer.json` or `composer.lock`
(`src/appsec_review/jobs/job_language_build/php_installed.py`; the catalog side is
`InstalledCatalog` in `php.py`, used by `php.catalog`). The contract is the installed npm
dependencies contract described above, with the differences named here.

- **Which trees.** The catalog finds at most 32 prefixes: directories holding a real (non-symlink)
  `vendor` directory with a `vendor/composer/installed.json` entry or a regular `composer.json`
  beside it. Vendor trees are not descended. A `vendor` directory with neither belongs to another
  tool and is ignored, and a project that renames its vendor directory (`config.vendor-dir`) is
  not found. Only a record the build wrote is used: an `installed.json` whose digest equals the
  pre-build snapshot is committed target content, so its tree is not classified and gets no record
  row and no gap, and its files keep the per-file rows they had. A `vendor` tree with no record is
  reported only when the build added a file to it.
- **Record format.** A regular file of at most 64 MiB holding UTF-8 JSON in one of two layouts:
  Composer 1's list of package objects, or Composer 2's object with a `packages` list, an optional
  boolean `dev` and an optional `dev-package-names` list of strings. At most 20,000 packages. Each
  package needs a `name` in Composer's `vendor/package` grammar and a non-empty `version`;
  `version_normalized`, `type`, `dist` and `source` are optional, and every retained string is at
  most 1,024 characters with no control character. `install-path` (Composer 2) is resolved
  lexically from `vendor/composer`; without it the package is at `vendor/<name>`. A null
  `install-path`, or a `metapackage` without one, installs no directory and gets no row and no
  gap. Any other shape, a wrongly typed or over-long field, a duplicate name (compared without
  case) or install path, or an `install-path` that is absolute, has a backslash or an empty or
  control-character segment, leaves the prefix, or names the prefix, `vendor` or `vendor/composer`
  itself makes the whole record unavailable.
- **Verification.** The record carries a dist reference and sometimes the downloaded archive's
  checksum, never a digest of the installed files. A package is verified when: it does not come
  from a path repository (`dist.type` `path`); its install path is below `<prefix>/vendor`; that
  path and every directory from `vendor` down to it are real directories, not symlinks; and it
  holds a regular `composer.json` of at most 4 MiB that is a JSON object whose `name` equals the
  recorded name, compared without case. Installed manifests rarely carry a version, so the version
  is the record's and is not compared. The bytes of a verified package are not compared with
  anything.
- **Rows.** Each verified package becomes one `package-metadata` row anchored on its
  `composer.json`. `package_metadata` has `format` `composer.json`, `role`
  `installed-dependency-package`, `ecosystem` and `manager` `composer`, `name`, `version`,
  `version_normalized`, `package_type`, `dev`, `dist` (`{"type", "reference", "shasum"}` or null),
  `source` (`{"type", "reference"}` or null), `install_path`, and `files`, `bytes` and
  `retained_files`. `delivery_evidence` is `{"kind": "composer-installed-record", "workspace_path":
  "<prefix>/vendor/composer/installed.json", "sha256": "<record sha256>", "entry": "<name>"}`. A
  package that Composer 2's `dev-package-names` lists is `build_dependency`; every other verified
  package is `runtime_dependency`. The Composer 1 layout records no dev marking, so all of its
  verified packages are `runtime_dependency`. The record is a `resolved-dependency-metadata` row
  with `dependency_metadata`
  `{"format": "installed.json", "manager": "composer", "role": "installed-dependency-record"}`.
  Both are in the supply_chain lane. Executables and shared and static libraries under a verified
  package keep their own rows with the package's role and evidence (`keep_linked`, at most
  `max_kept_per_root`); a `.so`, `.dll` or `.dylib` is `native-extension`, so a production
  package's reaches `blint` and a dev package's does not. Every other file under a verified package
  gets no row. If the anchor's digest changes between verification and cataloging, the catalog
  fails with `installed Composer package manifest changed during cataloging`.
- **Dispositions.** `php.catalog` now takes its rows from the shared disposition walk, so
  configured `[build_outputs]` exclusions for the `php` family apply to it. Each verified package
  is a `supply_chain` root with basis `installer-record`, confidence `fact`, name
  `composer-installed-package`, reason `verified against installed manifest`, `evidence_ref`
  `<record path>#<name>` and `bound_group` `<prefix>/vendor`. An unverified package inside a
  verified one is a `per_file` root named `composer-unverified-package`.
- **Gaps.**
  - `dependency-content-summarized: <N> packages (<F> files, <B> bytes) recorded by <prefix>/vendor/composer/installed.json routed to supply_chain review; per-file target review not performed`,
    with `; <U> files under vendor not covered by the installer record remain per-file` when such
    files exist. Composer's own `vendor/autoload.php` and the files directly in `vendor/composer`
    are not dependency content: they keep their rows and are not counted in `<U>`;
  - `<prefix>/vendor: Composer installer record unavailable (<reason>); dependency files cataloged per-file in the target lane`,
    where `<reason>` is `missing`, `unreadable`, `bound-exceeded:record-bytes`,
    `bound-exceeded:packages`, `invalid-json`, `unsupported-structure`, `dev-flag-invalid`,
    `dev-package-names-invalid`, `entry-invalid:<name>`, `duplicate-package:<name>` or
    `duplicate-install-path:<name>` (target text bounded to 200 characters);
  - for the first 50 unverified packages,
    `<install_path>: installed package is not verified against the Composer installer record (<reason>); cataloged per-file`,
    where `<reason>` is `path-repository`, `install-path-outside-vendor`, `install-path-missing`,
    `manifest-missing`, `manifest-invalid` or `name-mismatch`, then
    `<n> further unverified Composer packages cataloged per-file`;
  - `<prefix>/vendor: Composer installer record covers no installed package; <U> files under vendor remain per-file`
    when an available record verifies nothing and such files exist; and
  - `Composer installer record discovery bound reached; remaining prefixes cataloged per-file`.

Files that no verified package covers keep the per-file rows (a changed `.php` file is
`generated-source` in the target lane; a `composer.json` is `package-metadata`). A package that a
Composer installer plugin placed outside `vendor` is one of them (`install-path-outside-vendor`).
The PHP capture identity is `appsec-review/php-composer-build-capture/3`. Artifact security
analysis has no scan-once presentation for this record: its npm rule is keyed on npm's own record
and evidence kind ([the TODO](../TODO.md#follow-ups-from-the-scanner-launch-reduction)).

## Bounded iterations and recovery

The global controller schedules actual producer-to-consumer edges before family partitioning,
serializing production writes. Registered `job_build_iteration` (`build_iteration`,
`execute.node`) executes one immutable request/node transaction per distinct in-process Dagster
invocation/UUID. Display labels `build_cpp`, `build_cpp1`, etc. use same-family traversal positions,
not a persistent retry counter; attempt/request/UUID identities distinguish retries.
Static work and image preparation retain their independent scheduling.

The accepted graph accounts for independent/contained/unsupported/unresolved units and typed
`requires_product`/`order_only` edges. Incomplete topology discovery remains a named gap.
Readiness requires successful producers, exact declared interfaces and retained product
verification. Six variant fields (`configuration`, `target_arch`, `execution_role`, `linkage`,
`toolchain`, `abi`) come only from explicit descriptor/configuration evidence. Unknown required
compatibility blocks consumers. Graph/2 checkpoint reuse validates recipe-bound refinement,
required product roles/axes and retained bytes, not blanket completeness of every legacy
nullable variant field.

Reuse additionally binds source, structural graph, frozen configuration, recipe revision,
image/toolchain, exact upstream products, execution/capture and `[build_outputs]` identities,
and the `platform`, `build_toolchain`, `validation` releases. `platform` and `validation` are
operator-declared; `build_toolchain` is the declared value or, when no layer declares it, the
host-pinned native build image ID
([release IDs](performance-assurance.md#operator-declared-releases)). Every retained receipt
and artifact must verify. Missing products or changed bindings are explicit misses. A missing
release is more than a reuse miss here: when any of the three is absent (or is the literal
`undeclared`), the iteration controller dispatches no build for the unit and publishes a `BLOCKED`
receipt naming `missing release evidence: <ids>`; dependents are blocked with it. A variant that
names a `toolchain` must name the resolved `build_toolchain` ID, or the unit is refused the same
way. Unrelated query-pack declarations are not substitutes for release proof. The mutable ledger
is an index, not success authority.

Successful A commits a content-addressed workspace generation and product record. Failed B may
overwrite/delete A's target or install files: recovery restores committed bytes, modes/mtime and
removes failed-only writes before retry. It verifies A instead of accepting an old success label
or recompiling A merely because B failed. A changed B recipe invalidates B and its descendants;
retained independent checkpoints keep their original provenance during recomposition. Admission
verifies old custody against its immutable request and completion, separately from comparison with
the new selected binding. Multiple changed bindings are invalidated together before recomposition;
corrupt retained evidence remains a refusal, not permission to rebuild over untrusted state.

`data/build/iterations/pending.json` records in-flight requests; `prepared/` supports a result
committed before ledger publication; exact-name `leases/<attempt-id>/` support worker cleanup.
`pending-invalidation.json` points to an immutable invalidation intent before generation/ledger
recomposition. Recovery verifies expected generations and before/after ledger states. Uncertain
cleanup or tainted state is unfinished, never reusable success.

Failure blocks dependent nodes while unrelated ready nodes may continue; family/aggregate results
can be `COMPLETED_WITH_GAPS` when a prepared receipt and confirmed cleanup permit rollback.
If a successful command receipt fails product verification or commit, the rollback publishes a
failure context for that exact transaction, retaining the original receipt unchanged, the prepared
record and the transaction error. It replaces any older failure pointer for that node.
Pre-receipt command-custody refusals and unconfirmed cleanup can still stop the controller;
see [T-092](../TODO.md#t-092-decide-whether-a-refused-build-command-fails-one-unit-or-the-whole-language-build).
There is no durable `AWAITING_RECIPE` state or mandatory whole-review
pause. Image preparation, a completed invocation, or an intermediate successful node does not
establish overall target/SPDX completion.

### Detached recipe selection

The CLI consumes JSON reference objects for `--context`, `--trial`, `--prepared-image`, and
`--iteration-request`; product/candidate arguments are JSON file paths:

```text
appsec-review build-failure-context --run-id <id> --node-id <B> --products <products.json>
appsec-review replay-build-recipe --run-id <id> --context <reference-json> --candidate <candidate.json>
appsec-review promote-build-recipe --run-id <id> --context <reference-json> --trial <reference-json>
```

The failure context pins the original failed request/generation and evidence. A selected current
generation is permitted only with identical input identity, every original accepted product
retained, and compatible source/graph/configuration bindings. It records both generation
identities; compatible unrelated successes do not force rollback of accepted A. Producer
interfaces and products are verified again in the reconstructed full-context replay tree.

`RecipeCandidate` (`appsec-review/build-recipe-candidate/1`) supplies the full validated recipe,
bounded accepted evidence/reason and optional product path declarations. Product IDs, kinds,
interfaces and variants cannot change. `ReplayInvocation.prepare_command(index)` is zero-based
and runs before **each** captured command, delegating to the same Make/CMake source/driver guard
as production. Source-subdirectory cwd needs accepted descriptor evidence; build cwd must stay
inside the declared build directory. Configure-created symlink or wrong-source operands fail
before the next launch, and arbitrary target names are not rebased.
Changed cwd is supported for recognized native Make/CMake commands and direct
Clang/GCC commands with accepted translation-unit bytes. Direct compiler arguments are not
silently rebased: the accepted source hash, in-unit output and actual cwd/symlink containment
are rechecked before each launch. Other drivers cannot opt into that transformation.

Replay uses owned `workspace/build-replays/` target/install trees with the same logical mounts,
not a compiler view restricted to descriptors. Durable contexts/candidates/intents/trials,
captures and promotions stay under `artifacts/build/recipe-replay/`, outside disposable state.
Normalized no-ops/duplicates stop without a new container. A winning trial requires exact
argv/cwd/image, successful complete captures/streams, expected outputs, new/changed retained
product bytes, verified interfaces/variants and explicit cleanup. Exit zero alone is insufficient.

Promotion (`appsec-review/build-recipe-promotion/1`) selects recipe/products/image-profile
evidence, not trial output bytes. `selection.json` references immutable selections; consumption
revalidates source/node/graph/configuration, releases, toolchain, upstreams and generation custody.
Consuming an already selected revision permits compatible production progress, including successful
production of the repaired node; it still verifies the immutable trial and exact current prerequisite
products. Starting a new trial or promotion continues to require the original failure generation.
Frozen run configuration is not edited. B must execute again in a new production invocation;
verified A remains reusable, and no opaque replay mutation is transplanted.
Promotion alone does not advance production; the next explicitly authorized controller entry
consumes the selection. These command examples are not authorization to resume a stopped review.

Unchanged-image replay uses the failed dispatch's exact profile. Image changes need bounded
operator-approved preparation evidence with full `BuildProfile`
(`name`, `tag`, `image_id`, `user`, `derived_from_image_id`) preserved through selection/retry.
That immutable approval also references `compiler_metadata`: a hash/size/path reference to the
existing static compiler-profile document, bound to the actual `image_digest` and exact
`image_recipe_digest`. Missing, changed or mismatched compiler evidence fails before detached
workspace reconstruction or executor resolution, not merely after a command has run. The actual
image/recipe receives its own accepted immutable refinement; the original failure image's proof
is not transferable. The captured callback independently guards that refinement before
constructing its executor, and selection/promotion reverify the same metadata.
`--prepared-image <reference-json>` consumes this evidence, never builds an image; missing
approved preparation is `derived_image_preparation_unavailable`. Typed failure diagnosis and
`NOT_IMAGE_REPAIRABLE` prevent a missing project header/library from becoming a speculative apt
repair. The automatic image-repair loop runs only in `job_project_build`, before this graph; see
[`project-build.md`](project-build.md).

Detached recovery is not inherently network-disabled. Explicit replay `--offline` uses network
`none`, no image pulling/hidden preparation and refuses declared fetching. Its dependencies must
already be prepared. CLI configuration must match the frozen run. The narrow
`run job_build_iteration --run-id <id> --iteration-request <reference-json>` only consumes a
controller-claimed immutable request; it cannot start an arbitrary free-standing node.
Its target admission comes from that verified request, not the default checkout or an unrelated
`--target` argument.

Explicit native product declarations receive the same physical-role checks during commit and
retained-byte verification as automatically discovered products. Machine/class alone is insufficient:
executables cannot stand in for static archives, shared libraries or objects. Archives must contain
compatible relocatable/import members, and import libraries retain their positive member check.
ELF, PE and Mach-O roles use bounded headers. ELF `ET_DYN` admission checks the complete program
table (at most 64 entries) and referenced dynamic tables (at most 4096 tags in total), using bounded
reads at their declared file offsets rather than truncating evidence to a header prefix.
`PT_INTERP` or `DF_1_PIE` identifies an executable regardless of filename. A shared-object role
requires terminated dynamic metadata, no executable indicator and a zero entry point; missing,
truncated, over-bound or ambiguous metadata is refused. Neither a `.so` name nor a CAS object name
proves a role. The generic discovery classifier is separate from this admission check.

### Build-output dispositions

C/C++ builds leave no reliable install record, so the generic executor classifies whole build-output
trees once per unit, after the build, before it catalogues files
(`src/appsec_review/jobs/build_output_scope.py`,
`src/appsec_review/jobs/job_language_build/native_outputs.py`). The design is
[`native-build-output-discovery.md`](../architecture/native-build-output-discovery.md). The walk
covers the generic families, including the Node and PHP installer-record catalogs; the JVM and WebAssembly adapters do
not use it.

**Configured exclusions.** Every `[[build_outputs.exclusions]]` rule whose `families` include the
unit's family is applied by name. Each excluded path is recorded once under
`configured_exclusions` as `{path, name, pattern, scope: "build_outputs", files}`. This is a
declared scope decision, never a coverage gap. A directory rule wins over every root beneath it,
and file rules also apply inside classified roots.

**Native layout discovery.** For `native` units only, bounded readers read what the build already
wrote. Nothing extra is executed (no `make -pn`, no `ninja -t`). In order of authority:

1. the recipe's `build_dir`;
2. execution capture: a directory whose build-system file a fetcher (`curl`, `wget`, `tar`, `unzip`,
   `git`, `patch`, `cmake -P`/`-E tar`, `meson ... subprojects` and similar) wrote, and where most
   created files were fetcher-written, plus the ExternalProject `-build`, `-stamp` and `tmp`
   siblings beside it;
3. `CMakeCache.txt`, and the CMake file API codemodel reply. For CMake units, the job writes a
   stateless query to `<build_dir>/.cmake/api/v1/query/client-appsec-review/query.json` before
   configure and records it on the receipt as
   `prepared_inputs: [{path, sha256, purpose: "cmake-file-api-query"}]`;
4. Meson `meson-info/` introspection;
5. vcpkg `vcpkg/status` and `info/*.list` (an installer record);
6. static `build.ninja` edges, read only when there is no CMake cache and no `meson-info`;
7. MSBuild project properties and Conan generator directories;
8. the directory-name heuristic, last.

`compile_commands.json` only corroborates. MSBuild `OutDir`/`IntDir` are resolved but nothing
consumes them on the Linux lanes. Only content created during the build is reclassified;
committed vendored source stays target content.

**Dispositions.** A classified root is `supply_chain` (one root per dependency tree), `excluded`,
`evidence` (CMake FetchContent and ExternalProject bookkeeping) or `per_file`. Pruned roots are
counted with `stat` and not hashed. A `supply_chain` root keeps only its linked outputs
(executables, shared and static libraries), up to `max_kept_per_root`, as catalogue rows with
`scope_role: build_dependency` and `build_output_root`. A dependency's linked output in a mixed
directory is tagged `build_output_tag: dependency-sourced-output` instead of being rooted. When fact
sources conflict on one root, its files stay `per_file` target rows and a gap is recorded. A
heuristic root has basis `heuristic`, a `confidence` and always a `build-output-heuristic` gap: at
or above `heuristic_min_confidence` (shipped `medium`) it becomes `supply_chain`; below it, its
files stay per-file target rows. Pruning changes catalogue rows only; the workspace manifest
stays complete.

The receipt field `build_output_dispositions` (`appsec-review/build-output-dispositions/1`) has
`schema`, `policy_identity`, `layout_sources[{kind, path, sha256}]`,
`roots[{root, disposition, basis, confidence, name, reason, evidence_ref, pattern, scope,
scope_role, files, bytes, kept, examples}]`, `configured_exclusions` and `bookkeeping`. `kept` is a
list of workspace-relative paths. `excluded_bookkeeping` and the receipt schema
`language-build-receipt/1` are unchanged. The executor identity is
`appsec-review/generic-language-build-executor/5` plus the delivery-scope policy identity.

Classification gaps:

| Gap | Meaning |
| --- | --- |
| `dependency-content-summarized: ...` | one per evidence source: the dependency trees it recorded were routed to `supply_chain` review, not per-file target review |
| `build-output-heuristic: <root> ...` | a root classified by directory name, with its confidence |
| `build-output-classification-conflict: <root>` | fact sources disagreed; the files stay per-file target content |
| `build-output-kept-bound-exceeded: ...` / `build-output-root-bound-exceeded: ...` | more linked files or roots than `max_kept_per_root` / `max_layout_roots`; the rest stay counted only, or per-file |
| `cmake-file-api-reply-missing: ...` | a query was written but CMake left no reply; layout comes from the cache only |
| `build-output-layout-source-bound-exceeded`, `-unreadable`, `-malformed`, `-limit` | a layout source over `max_layout_source_bytes`, unreadable, not parseable, or beyond `max_layout_sources` |
| `build-output-ninja-edge-bound-exceeded` | `build.ninja` has more edges than `max_ninja_edges` |
| `build-output-msbuild-directory-unresolved` | an MSBuild output directory could not be resolved |
| `build-output-capture-incomplete: ...` | capture was incomplete, so capture-based classification is off; layout facts and the heuristic still apply |

`build-output-heuristic` gaps (and the catalog's `delivery_fact_unavailable` gaps) are published as
`provenance_unavailable` records; the other classification gaps are `producer_reported_gap`. None of
them changes the receipt's `build_outcome`.

`node.catalog` and `php.catalog` use the dispositions walk and their installed-package classifiers.
Verified npm/Composer trees are summarized with resolving installer evidence; unverified nested
content remains per-file rather than inheriting a trusted parent classification. Configured
`[build_outputs]` exclusions apply, and the receipts retain classified roots and counts.
See the installed-dependency sections above; these are implemented catalogs, not unused hooks.

### Immutable retry publication

Per-unit build workspaces publish into the immutable `BUILD_WORKSPACES` (`build_workspaces`,
`kind="dir"`) directory clump under
`jobs/job_language_build/<instance>/<attempt_id>/out/build_workspaces/` (promoted atomically via
`current/out/build_workspaces/` once sealed read-only under `appsec-review/immutable-directory/1`),
and generic, JVM, and WASM execution capture and specialized instrumentation are kept in the same
clump, below `build_workspaces/<lane>-<attempt-id>/` (for example its `execution-capture/` folder).
Downstream `job_sanitizer_build` consumes `BUILD_WORKSPACES` read-only and publishes its own
isolated `SANITIZER_BUILD_WORKSPACES` (`kind="dir"`) and `SANITIZER_BUILD_INDEX`
(`appsec-review/retrieval-index/2`) artifacts.

Immutable iteration documents live under `artifacts/build/iterations/`; ledger, pending/prepared
records, failures, selections, leases and recomposition pointers live under
`data/build/iterations/`. Read verified receipt/product references from `current/out/` instead of
constructing mutable paths from a latest attempt ID. Reuse verifies products and restores committed
state; it does not recreate a private per-unit source copy.

JVM still uses its specialized instrumentation trace and WebAssembly without native components
still uses plain execution. Shared `/install` and cleanup propagation do not establish standardized
syscall/envp/gitleaks capture for those adapters. Native-component WASM retains its existing
captured path.

### Workspace retention

`[build_workspaces] build_workspace_retention_runs = 3` is central operational policy, range
0-10000, with **0 disabling automatic deletion**; Boolean values are invalid. It is excluded from
semantic resolved configuration identity. On graph completion the owner is marked terminal and
swept: retain newest N terminal owners first, then retain older active/locked/held/preserved/
resumable/unfinished/tainted state or registered active replay state. Exclusions mean this is
not a hard directory/byte cap. Resume reestablishes holds and verifies/reconstructs state.

Only exact owned disposable production/replay trees are removed after durable inventory and
purged-state marking. Captures, logs, receipts, generations/CAS and artifacts survive.
`data/build/iterations/retention.json` records the report; failures are surfaced, not silently
ignored. No historical-run cleanup is authorized or proved by this policy description.

Inspect `data/logs/pipeline.jsonl` for `LANGUAGE_BUILD_STARTED`, `BUILD_COMMAND_COMPLETED`,
`BUILD_OUTPUT_CLASSIFIED`, `LANGUAGE_BUILD_COMPLETED`, and `LANGUAGE_BUILD_REUSED`. Events
intentionally contain identities, counts, dispositions, gap counts, and durations—not command text
or environment values. `BUILD_OUTPUT_CLASSIFIED` is written once per generic-executor unit that
reaches cataloguing, with `supply_chain_trees`, `excluded_trees`, `excluded_files`, `kept_rows`,
`heuristic_dispositions`, `conflicts`, `layout_sources_read`, `target_rows` (catalogue rows in the
`target` analysis lane) and `duration_ms` (classification plus the catalogue walk). The same counts
are added to `LANGUAGE_BUILD_COMPLETED`. `aggregate_run_metrics` does not sum them.

## Settings reference

`[jobs.job_language_build.settings]` is validated by `config/loader.py`; unknown keys fail
loading. Values below are the shipped `appsec-review.toml` defaults. Global capture limits live in
`[build_capture]` (see the configuration section of
[`../architecture/build-environments-and-execution-capture.md`](../architecture/build-environments-and-execution-capture.md));
`settings.build_capture` overrides a subset for this job (shipped: `event_count_limit = 2000000`,
`retain_raw_traces = true`, `raw_trace_bytes_limit = 536870912`).

| Key | Default | Meaning |
| --- | --- | --- |
| `command_timeout_seconds` | 3600 | per-command timeout; positive |
| `output_bytes` | 33554432 | in-memory stream preview only; complete files are retained |
| `compiler_artifact_collection_mode` | `required` | `required`, `auto`, or `disabled` |
| `compiler_artifact_collection_overrides` | native/go/dotnet/rust `required`, node `auto` | per-family mode for `native`, `go`, `dotnet`, `node`, `python`, `rust`, `php`, `java`, `wasm` |

Per-family tables. `diagnostic_tail_bytes` (shipped 32768) bounds retained protected diagnostic
tails in bytes for Go, Python, Rust, PHP, Node, and JVM. Complete captured stdout/stderr remain
intact and independently hash-bound; a configured tail larger than the in-memory preview is read
from the complete file without loading the whole stream. Zero disables a separate tail where
accepted by the family settings; JVM requires a positive bound. The iteration controller verifies
the full stderr identity and uses the frozen dispatch family's bound for a binary seek/read before
UTF-8 decoding (`java` selects `jvm` settings). Zero reads no diagnostic bytes; a split multibyte
character is decoded with replacement. Native, .NET, and Wasm have no family tail option and use
the documented 32768-byte default. Missing or invalid settings for a family that does have the
option do not silently select that default. The original complete stream remains in failure evidence.

| Table | Keys (shipped value) | Constraints |
| --- | --- | --- |
| `go` | `offline` (false), `package_catalog` (true), `inspect_build_id` (true) | Booleans |
| `python` | `frontend` (`pip`), `require_locked_dependencies` (false), `offline` (false), `capture_native_tools` (true) | `frontend` is `build`, `pip`, or `setuptools` |
| `dotnet` | `require_locked_restore` (false), `capture_msbuild_diagnostics` (true), `generated_sources` (true), `allow_publish`/`allow_pack`/`allow_aot` (true) | validator requires the first three as shipped |
| `rust` | `toolchain` (`stable`), optional `target`, `profile` (`dev`), `features` ([]), `locked` (false), `offline` (false), `capture_linker` (true) | names match `[A-Za-z0-9_.-]{1,64}` |
| `php` | `composer_plugins` (`disabled`), `composer_scripts` (`sandboxed`), `require_lockfile` (false) | policies are `disabled` or `sandboxed` |
| `node` | `package_managers`, `require_lockfile` (false), `network` (`allowed`), `lifecycle_scripts` (`sandboxed`), `capture_source_maps` (true) | validator accepts only the shipped values |
| `jvm` | `trace_bytes` (8388608), `provenance_count_limit` (20000), `diagnostic_tail_bytes`, `system_paths` table keyed by `java` and `android`, `tool_paths` table | limits positive; every path segment absolute; `tool_paths` names exactly `javac`, `kotlinc`, `kapt`, `ksp`, `java`, `jar`, `javadoc`, `protoc` |
| `wasm` | `producers.<name>` with `families`, `tools`, `indicators` arrays | at least one producer |

The WebAssembly adapter reuses the job-level timeout and `output_bytes`, with workspace discovery
and artifact cataloging unbounded for AAA scale.
Project-image preparations, iterative dispatches and recipes come from `job_project_build`; see
[`project-build.md`](project-build.md).

### `[build_outputs]`

A top-level table (`src/appsec_review/config/build_outputs.py`) shared by `job_project_build`,
`job_language_build` and `job_sanitizer_build`. Unknown keys fail loading, and so does a
`jobs.<id>.build_outputs` or `jobs.<id>.settings.build_outputs` table. Without the table, the
discovery defaults apply with no exclusion rules. Its canonical SHA-256 is the policy identity:
it is part of the language-build iteration/checkpoint identity, and the
sanitizer summary records it as `build_outputs_policy`.

| Key | Shipped value | Meaning |
| --- | --- | --- |
| `heuristic_min_confidence` | `medium` | `high`, `medium`, `low` or `off`; a heuristic root below it stays per-file, and `off` lets no heuristic reclassify |
| `discovery.cmake_file_api` | `true` | write the CMake file API query for native CMake units |
| `discovery.max_layout_sources` | 512 | layout files read per unit |
| `discovery.max_layout_source_bytes` | 67108864 | bytes read per layout file |
| `discovery.max_layout_roots` | 2048 | classified roots per unit |
| `discovery.max_ninja_edges` | 2000000 | `build.ninja` edges read |
| `discovery.max_kept_per_root` | 4096 | linked outputs kept per `supply_chain` root |

Every `discovery` bound is a positive integer. Each `[[build_outputs.exclusions]]` rule has a
unique `name` matching `[a-z0-9-]+`, a non-empty `reason`, at least one pattern in `patterns` with
the same semantics as `[exclusions]` (matched against the workspace-relative path), and optional
`families` (`native`, `go`, `dotnet`, `node`, `python`, `rust`, `php`, `java`, `wasm`; absent means
every family). Shipped rules:

| Name | Families | Patterns |
| --- | --- | --- |
| `cmake-fetchcontent-subbuild` | `native` | `*-subbuild/` |
| `node-bundler-cache` | `node` | `node_modules/.cache/`, `*/node_modules/.cache/`, `node_modules/.vite/`, `*/node_modules/.vite/` |

## Live acceptance

The following are historical family-fixture records, not fresh acceptance of the changed
shared-workspace iteration path. The current rework has independently tested source/unit evidence
as recorded in [topology and iterations](../architecture/build-topology-and-iterations.md);
definitions-load and controlled Docker-boundary units do not prove deployment or a live review.
Manual live validation still requires explicit user authorization.

The bounded non-Dagster Rust fixture acceptance recorded that both the ordinary and
synthetic-secret language-build runs succeed without capture gaps, and the pinned CodeQL Rust
source/no-build database executes the default `rust-security-and-quality` and independently hashed
`rust-security-extended` suites. The benign fixture produces zero normalized CodeQL observations;
that is recorded as a zero-result query execution, not a clean-security claim. Rust compiler-native
AST and IR production are not implemented. No Dagster run is claimed by this fixture gate.

Dagster run `34cd763a-8798-4dc7-a27c-34cc6006c9e5` (application run
`2026-10-09-0012`) is the accepted .NET/C# fixture run. All 284 selected orchestration steps
succeeded. The .NET language receipt is `SUCCEEDED` with `gaps=[]`, 23 process-exec events, 23
envp-bearing exec events, 184 connect events, complete compiler/build-driver provenance, two
successful gitleaks scans with zero findings, and 23 generated artifacts. Build-driver and wrapper
stdout/stderr are complete files; the 11,274,715-byte diagnostic build stdout verifies despite
exceeding the optional 8 MiB in-memory preview. CodeQL created one C# database and completed both
the pinned default and `security-extended` profiles with zero gaps and one normalized observation
from each. The strict hash-resolving report is
`deploy/dagster/verification/dotnet-capture-live-acceptance.json`. The application-wide completion
status remains `COMPLETED_WITH_GAPS` because unrelated generic evidence/artifact capabilities name
their normal scope gaps; the required project-build, language-build, and CodeQL jobs are
`SUCCEEDED` and the .NET/CodeQL acceptance paths have no gaps.

Dagster run `d51d396c-4f0f-4386-a503-859b399f1449` (application run
`2026-10-08-0081`) completed all 248 orchestration steps successfully against
`targets/appsec-multi-vuln`. The accepted language-build handoff was
`COMPLETED_WITH_GAPS`: one native unit and seven direct-Java units succeeded, with 19 native and 15
JVM artifacts and protected command/stream evidence. Nine .NET units were explicitly `BLOCKED`
because no validated inference recipe was accepted. Go, Node, Python, PHP, Rust, and WebAssembly had
no accepted recipe on this target and were reported as not selected, not as clean builds. The
composed `build` retrieval manifest retained the pre-existing catalog shard and the new
`language-build` shard; a pinned MCP query resolved the JVM class artifacts by hash without exposing
protected argv or stream bytes. The hash-bearing record is
`deploy/dagster/verification/wave1-live-acceptance.json`.

Historical verification records apply only to the revisions and graph shapes they identify. A
canceled, partial, historical, or standalone WASM run is not acceptance for the integrated graph.


## Tuning and whole-job recovery: `job_build_iteration`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

No independent mutable job setting: the immutable transaction request defines its inputs and authority. It executes the parent language-build transaction with that parent?s admitted command/evidence settings.

† The [executing job/parser](../../src/appsec_review/jobs/job_build_iteration/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Build-workspace transaction admission and immutable prior products remain enforced; new whole-job language attempts rerun selected nodes rather than recycling their old receipts. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.execute.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.execute.tasks.node.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.


## Tuning and whole-job recovery: `job_language_build`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.command_timeout_seconds` | `3600` | execution | positive integer; exact parser/cross-field bounds† |
| `settings.go.diagnostic_tail_bytes` | `32768` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.jvm.diagnostic_tail_bytes` | `32768` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.jvm.provenance_count_limit` | `20000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.jvm.trace_bytes` | `8388608` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.node.diagnostic_tail_bytes` | `32768` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.output_bytes` | `33554432` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.php.diagnostic_tail_bytes` | `32768` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.python.diagnostic_tail_bytes` | `32768` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.rust.diagnostic_tail_bytes` | `32768` | coverage | positive integer; exact parser/cross-field bounds† |

† The [executing job/parser](../../src/appsec_review/jobs/job_language_build/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Build-workspace transaction admission and immutable prior products remain enforced; new whole-job language attempts rerun selected nodes rather than recycling their old receipts. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `settings.build_capture.event_count_limit` | Capture/trace limit is part of required kernel evidence and secret-handling custody; changing it can alter protected trace completeness/retention. |
| `settings.build_capture.retain_raw_traces` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.build_capture.raw_trace_bytes_limit` | Capture/trace limit is part of required kernel evidence and secret-handling custody; changing it can alter protected trace completeness/retention. |
| `settings.go.offline` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.go.package_catalog` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.go.inspect_build_id` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.python.require_locked_dependencies` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.python.offline` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.python.capture_native_tools` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.dotnet.require_locked_restore` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.dotnet.capture_msbuild_diagnostics` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.dotnet.generated_sources` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.dotnet.allow_publish` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.dotnet.allow_pack` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.dotnet.allow_aot` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.rust.locked` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.rust.offline` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.rust.capture_linker` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.php.require_lockfile` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.node.require_lockfile` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.node.capture_source_maps` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `steps.iterations.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.iterations.tasks.dispatch.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.load.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.execute.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.acceptance.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
