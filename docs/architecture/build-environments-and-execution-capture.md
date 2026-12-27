---
title: "Build environments, execution capture, and secret scanning"
kind: "architecture"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_binary_evidence_indexing", "job_build_environment_analysis", "job_build_iteration", "job_cpp_compiled_analysis", "job_language_build", "job_post_build_security_assessment", "job_project_build"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Build environments, execution capture, and secret scanning

The separately named default-enabled
[`job_build_environment_analysis`](../operations/build-environment-analysis.md) statically reads
bounded accepted script inventory before planning; it neither prepares these images nor executes
target scripts. Its availability and redacted developer declarations are advisory. Dockerfile
strings, host/image labels and script values never establish native target enforcement. The V2
source lifecycle is authored, not a new image build, deployment or live capture result.
Detached prepared-image replay additionally requires an immutable compiler-metadata reference
whose raw bytes bind the actual image and exact candidate recipe. Its accepted refinement is
guarded before reconstruction and again before executor resolution. This consumes existing
metadata only; it is not a compiler probe, builder provisioner or CMake closure capability.

This page describes the architecture that prepares build environments, derives dependency-bearing
project images, executes accepted build commands, captures their process behavior, and scans the
resulting evidence with gitleaks. It documents the active implementation outside `old/`; it is not
guidance for review workers.

The shared-workspace/iteration changes described here are **source-integrated**. The
[topology and iteration record](build-topology-and-iterations.md) identifies the initial Windows
and canonical WSL main publication, independently tested execution commit and unresolved evidence.
Source integration does not establish image deployment, fresh compiler execution or live review
acceptance.

## Scope and current integration

There are three distinct image and execution layers. They have different authorities and must not
be treated as one container lifecycle:

1. The catalog-driven container packager builds shared base and tool images, including the narrow
   `tool-gitleaks` scanner.
2. `ProjectImageResolver` may derive a project-specific dependency image from a configured
   language-family build image and one validated build recipe.
3. `BuildContainerExecutor` starts a fresh build container for each accepted command and, when
   `execute_captured` is used, surrounds that command with process capture and a post-command
   gitleaks scan.

For an admitted standalone `Release|x64` Visual C++ project, the
[Windows executor](../plans/windows-msvc-build.md) uses a separate Windows daemon and pinned
MSVC toolchain. The MSBuild binary log is protected build evidence, not Linux `strace` or
complete coverage of subprocesses. A second Windows path runs a build script that the operator
names, and captures a CodeQL database from the same build. Both are described in
[Windows build scripts and container hosts](#windows-build-scripts-and-container-hosts). No Windows
host process executes target source.

Independent Linux native units now execute once in `job_project_build`, using the existing captured
native adapter. Their accepted receipts bind the binary artifacts, workspace, compiler database
and capture; `job_language_build` consumes them without rebuilding. Product-connected native
units keep the shared-workspace iteration owner, as do the other non-Unity adapters. Standardized
captured execution is an
acceptance requirement for every command of the native C/C++, Rust/Cargo, Go, .NET SDK, Python, PHP and Node adapters in
`job_language_build` (`_CAPTURED_FAMILIES` in `job_language_build/job.py`), and for the
WebAssembly lane when a unit has `native_components`. The JVM adapter (Java, Kotlin, Android)
still uses its own instrumentation trace, and a WebAssembly unit without native components uses the
plain executor; both now receive shared target/install paths and cleanup propagation, but
neither must be described as producing the standardized syscall/envp/secret-scan record until
explicitly migrated and tested. Unity retains its existing single engine execution.

**What proves the native target:** capture, not the recipe. A recipe's static proof is only a
dispatch annotation. After execution, the pinned image's measured compiler profiles (including
resolved invocation paths) are matched to kernel-observed executables and every observed target
switch; compiled translation units and the derived axes are retained in one
`native-target-enforcement/2` record with `proof_kind: captured_invocation`. Exactly one compatible
axis set is `proven`; unknown compilers, mixed or forbidden targets and empty captures publish
unit-scoped `producer-gap/1` records (`provenance_unavailable` for `unknown_compiler_in_capture`,
`capture_empty` and `mixed_targets_in_capture`, which say what the capture could not establish;
`producer_reported_gap` for `cross_target_not_permitted`, which says the build's target is not
allowed). Dynamic commands, compiler-resolution overrides, missing or
invalid recipes, unknown operations and network-required native recipes still refuse before
execution; native execution is network-disabled. CMake's retained `compile_commands.json` is
declaration evidence until matched to captured compiler invocations; downstream native catalogs
use that correlated database. Delivery classification remains separately named coverage for the
language/artifact catalog, not target proof. Fresh `/3` project and `/2` language handoffs replace
the old shapes; old runs are not migrated or resumed. The stepwise check for the scoped case-094
input requires a produced executable, exactly one proven captured record and a nonempty,
capture-backed compile database before acceptance.
The C++ and CodeQL consumers retain these build-unit gaps. Unproven native outputs remain
diagnostic `rejected_artifacts`, never accepted compiler products; the existing native-byte
machine/class and archive-member checks still apply. The flip changes the receipt's
`terminal_status` to `COMPLETED_WITH_GAPS`, not its `build_outcome`, which stays `built` because
the build completed and only its provenance is incomplete
(`src/appsec_review/jobs/build_outcome.py`; see the
[language-build operations](../operations/language-build.md)). Build artifact indexing retains partial
receipts' gaps; `job_binary_evidence_indexing` instead indexes
intake-frozen decompilation publications before project build and does not consume build receipts.

The current capture backend is in-container
`ptrace` through `strace`. Configuration reserves `ebpf` as a future backend, but the executor
rejects it because a safe, build-cgroup-scoped implementation has not been completed.

```text
catalog + locked assets                 accepted target catalog + build recipe
          |                                             |
          v                                             v
shared base/tool image build              resolve configured family image by SHA-256
operator re-pins and signs                and verify its signature envelope
          |                                             |
          |                                  derive/cache project dependency image
          |                                  (pinned base verified before derive or reuse)
          |                                             |
          +-----------------------+---------------------+
                                  |
                                  v
                     fresh non-root build container
                     network: none for native; bridge for other production families
                     root filesystem: read-only
                                  |
                     build-driver.sh under strace
                     PATH tool wrappers + exact streams
                                  |
                                  v
                    temporary raw capture corpus
                                  |
                                  v
                 isolated tool-gitleaks container
                 image ID pin and signature verified
                 network: none; report redaction: 100%
                                  |
                     +------------+-------------+
                     |                          |
                 sanitize retained data     normalize findings
                     |                          |
                     +------------+-------------+
                                  v
                  hash-verified run-owned execution record
```

## Building shared container images

`containers/catalog.toml` is the packaging inventory. Enabled entries declare their build context,
Dockerfile, versioned tag, dependencies, and—where applicable—an asset lock and tool manifest.
`containers/build.py` validates catalog topology before mutation. For enabled images it rejects
moving `latest` bases, remote curl-to-shell patterns, missing final `USER 10001`, incomplete base
provenance, and incomplete asset metadata.

External assets are fetched over HTTPS before the Docker build. Their declared byte count and
SHA-256 must match `assets.lock.json`; the Docker build then runs with `--network=none` and
`--pull=false`. This separation keeps network retrieval out of Dockerfile execution. Build order is
derived from declared image dependencies, and each run writes logs plus an
`appsec-review/container-build-summary/2` record under `runs/container-builds/<run-id>/`.

Startup, functional, and security acceptance use `containers/runtime-policy.toml`: non-root
the application/Dagster process uid and gid, read-only root filesystem, all capabilities dropped,
`no-new-privileges`, bounded
CPU, memory, PIDs, time and output, a read-only target, one writable scratch mount, and no network
for static tool execution. `containers/tools/gitleaks/tool.toml` applies this policy to gitleaks and
fixes its executable and version.

The language-family images referenced by `jobs.job_project_build.settings.profiles` are a separate
current-state concern. Each profile declares a local tag, immutable image ID, and numeric non-root
user. `BuildContainerExecutor.resolve` refuses to run when the local tag no longer resolves to the
configured image ID, or, when the opt-in `[signing] image_enforcement = "required"` is set, when that
ID has no signature envelope from a trusted key; it then verifies the
signature again before each build or capture run, and a derived project image is verified through
its recorded pinned base (see [`../operations/signing.md`](../operations/signing.md)). The ten
Linux build-environment entries in `containers/catalog.toml` (the shared
`buildenv-native-toolchain` plus `audit-buildenv-{cpp,go,python,php,rust-wasm,typescript,java,
android,dotnet}`) are `enabled`, `kind = "buildenv"`, and every configured profile points at one
of them (`rust` and `wasm` share `audit-buildenv-rust-wasm:local`). An eleventh enabled entry,
`audit-buildenv-msvc`, is the Windows image of the MSVC executor. Only the former
`audit-buildenv-cpp-resolute` variant stays `deferred`. The catalog builder is therefore the
producer of every family image, and the image-ID pin remains the local-image contract (pins are
host-local; see [`../../containers/buildenv/README.md`](../../containers/buildenv/README.md)).

## Deriving dependency-bearing project images

The accepted build recipe determines whether the family image can be used directly or requires a
derived project image. `ProjectImageResolver` computes the project-image identity from:

- the operational recipe, excluding explanatory text;
- the configured base image ID;
- hashes of every accepted dependency descriptor;
- platform and architecture; and
- the project Dockerfile generator identity.

Only normalized dependency files that resolve beneath the accepted target root enter the build
context. The generated Dockerfile starts from the configured family tag, temporarily becomes root
to create fixed directories and install a validated bounded apt package set, copies dependency
descriptors by hash-bound identity, then returns to the configured non-root user. Supported package
managers receive deterministic restore commands. Examples include `cargo fetch`, `go mod download`,
`dotnet restore`, script-disabled Node or Composer installs, and bounded Python requirements.

Project-image construction uses `docker buildx build --load --pull=false --network default` because
its purpose is to download declared dependencies. This is intentionally different from building
shared tool images, which is offline after locked-asset fetch. The derived image retains dependency
caches below `/opt/project-deps`; the later build container receives matching typed environment
paths. Lifecycle scripts are disabled where the package manager supports that policy.

Node workspaces (npm and Yarn `workspaces`, pnpm `pnpm-workspace.yaml`) install as one tree at the
workspace root. Discovery resolves the workspace a Node unit roots or belongs to from accepted
catalog files only, and records it in the unit's descriptor package as `workspace` (root, role,
manager, lockfile, members). Its `inventory` lists, by catalog identity, the root manifest and
lockfile and every member manifest, together with any lockfile larger than the descriptor content
bound, which is carried by identity rather than reported as a gap. Recipe normalization adds that
inventory to every root and member recipe, so the image restores the whole workspace. A workspace
without exactly one root lockfile, a declared member that is a symlink or has no accepted
manifest, or more than 48 members is an inventory gap, and build capture records it as
`INVENTORY_UNAVAILABLE`. After the restore, a workspace image creates the unit's own
`node_modules` and re-points workspace links (links from `node_modules` into the project tree) at
`/workspace`, where the build workspace holds member sources. The build links both the workspace
root's and the unit's `node_modules` to the image. Installed `node_modules` links in a target
checkout are not authority for introducing escaping image links: the complete source materializer
accepts only supported in-tree relative links and rejects escaping/broken links rather than
silently filtering trees named `node_modules`. Image views are adapter preparation, not a
source-only-copy limit. A recipe that runs its own npm
install instead writes a real `node_modules` into the workspace. The Node catalog scopes that tree
only from npm's installer record, `node_modules/.package-lock.json`, and keeps one supply-chain row
per verified package rather than one row per file (see
[installed npm dependencies](../operations/language-build.md)).

The project-image cache is keyed by the operational recipe, dependency identities and declared
releases. Before deriving or reusing a customized image, `ProjectImageResolver` applies the
configured signature policy to the pinned family base; a runtime-derived image carries that base
identity rather than its own signature. See [signing](../operations/signing.md).
Reuse checks the manifest, release declarations, retained nonsymlink Dockerfile and current image
ID, plus the preparation receipt where a bounded builder owns the image. `dockerfile_sha256`
is null: the resolver does not establish a fresh Dockerfile-content hash match. Relevant generator
changes require the declared release to change. Missing/changed image identity or invalid retained
preparation rejects reuse. Docker daemon mutation is narrowly serialized, while unrelated family
work can remain parallel.

## Executing an accepted build

`job_project_build` prepares images and publishes an immutable execution graph/dispatch.
`probe.native` executes isolated native units once through the captured language executor;
product-connected native units remain with the shared-workspace controller. Unity also executes
once. Other family probes do not compile. Language-build consumes those project-owned receipts
and invokes registered `job_build_iteration` for the remaining ready production nodes before
family publication. Each invocation has a request, attempt ID and distinct Dagster UUID.
This is one authoritative build, not two whole-graph probe/rebuild passes.

The complete target is materialized in `runs/<run-id>/workspace/build/target`, mounted at
`/workspace`; `workspace/build/install` is the run-owned mutable `/install` prefix. Compatible
nodes share these trees across disposable containers, including generated headers, libraries,
CMake/pkg-config products and committed source context. Only Git metadata is excluded by the
source materializer; required files are not dropped because a directory is named `build`, `bin`,
`obj` or `target`. Source-copy stability, relative symlink custody and disjoint original/run roots
are verified. The reviewed target itself remains untouched.

Verified producer interfaces configure include/library/tool/pkg-config/CMake search paths.
Readiness requires compatible variants and real retained products; a topological-ready Boolean
does not create those files. Shared generations/products are content-addressed outside the mutable
trees. A writer claim, pending intent and committed checkpoints support restoration after a failed
B overwrites/deletes A's bytes or prefix contents. Accepted receipts and artifact references remain
immutable while a restored shared production tree advances.

The executor uses direct validated argv without an introduced shell. `source_dir` retains accepted
source authority; optional phase `execution_cwd` is checked by the common production/replay
Make/CMake source/driver guard before every launch. Configure-created symlinks cannot redirect
the next build launch. This does not add arbitrary export/install commands.

The sandbox retains non-root identity, dropped capabilities, `no-new-privileges`, a read-only root,
PID/time/output/cancellation bounds and the selected network policy. Ordinary Docker build argv
has no fixed CPU/memory flags; the opt-in native adapter adds those flags. Runtime resource
admission is separate from per-container limits. Generic native production selects network
`none`; other production families select `bridge`. `execute`/`execute_captured` accept
the separate validated `install_dir`; mutable install bytes cannot be labeled read-only image
content. Temporary mount-permission windows close before explicit `cleanup_complete` acceptance,
without changing upstream committed modes/mtime/bytes. Exact-name run-owned leases support crash
cleanup; uncertain cleanup leaves unfinished state, not reusable success. Produced applications
and test suites are not executed.

Detached recipe replay reconstructs the committed full-context target/install generation in a
separate owned subtree at the same logical paths. Its captured callback uses this executor and
the same prelaunch guard. Trial promotion revalidates exact inputs, commands, captures, products
and cleanup, selects recipe/profile evidence, and requires fresh production execution; it never
transplants trial outputs. Explicit replay `--offline` uses network `none` and prohibits fetching,
unlike ordinary detached recovery. See [topology and iterations](build-topology-and-iterations.md).

For captured execution, the container entrypoint is the thin
`containers/build-capture/build-driver.sh`. The driver prepends generated wrappers to `PATH`, saves
the original tool path, and runs the command under `strace --seccomp-bpf -ff -y`. Capture is
process-tree-local: it observes descendants of the authorized build command rather than unrelated
host processes.

`--seccomp-bpf` makes the kernel stop the tracee only on traced syscalls instead of on every
syscall. On the benchmark below it cut capture overhead by more than half while recording identical
exec, fork and open events. `-y` makes strace print the path behind every file descriptor,
including `AT_FDCWD` (the process's current directory) and the descriptor a successful open
returns, so relative paths resolve without guessing.

The required syscall event families are:

- `clone`, `clone3`, `fork`, and `vfork` for process creation;
- `execve` and `execveat` for the kernel-resolved executable path, argv, envp, and result;
- `exit` and `exit_group` for process completion;
- `open`, `openat`, `openat2`, and `creat` for file-open evidence (`file_open`), with the
  requested path, the base directory, the resolved path of a successful open, the open flags with
  derived `access` (`read`, `write` or `read-write`) and `creates`, and the result and errno;
- `chdir` and `fchdir` for working-directory changes (`directory_change`);
- `rename`, `renameat`, and `renameat2` (`file_rename`), `link` and `linkat` (`file_link`), and
  `unlink` and `unlinkat` (`file_unlink`), so temp-then-rename outputs and deleted inputs are
  visible; and
- `connect` for mandatory egress evidence.

Docker's default seccomp profile rejects `clone3` with `ENOSYS`; glibc then falls back to `clone`.
With `--seccomp-bpf`, those rejected attempts are no longer printed. They never produced
process-fork events, and the successful `clone`/`vfork` events are unchanged.

PATH wrappers complement syscall capture for known build tools such as compilers, linkers,
archivers, package managers, build systems, and language toolchains. A wrapper resolves the real
executable from the saved path, runs it without a shell, tees complete stdout and stderr files, and writes
an `appsec-review/build-tool-call/1` record containing argv, environment, status, stream sizes,
truncation state, URIs, and hashes. Absolute-path tool execution can bypass a PATH wrapper, but it
cannot bypass process-exec observation by the syscall collector.

The build driver's own stdout and stderr are not storage-capped. The executor connects them
directly to run-owned files (`O_NOFOLLOW`) instead of pipe-buffering the complete streams in memory, and receipts
hash those complete files. Before and after each captured command, the executor strips non-regular
entries (symlinks, FIFOs, sockets and device nodes) from `capture_root`, recording
`capture entry was not a regular file and was removed: <name>` (up to 16 names plus an overflow
summary) in `parse_errors`, and refuses the capture if `events.jsonl` was replaced by a
non-regular entry. `output_bytes` bounds only the optional in-memory preview used by
parsers and event summaries; it is recorded as `preview_limit_bytes` and never truncates or replaces
the retained file. Failed-build diagnostics read a bounded tail from that complete file on demand.
Wrapper-call count remains independently capped and configurable. Every retained wrapper call keeps
complete stream files; reaching the call-count cap is a named provenance gap rather than permission
to treat unrecorded calls as absent.

Noncaptured `BuildContainerExecutor.execute` has a separate, opt-in host-only
`execution_evidence_root` for bounded stdout/stderr and outcome receipts. It must not overlap any
workspace, install or instrumentation mount, and cannot traverse symlinks. Remediation's
syntax-only comparison uses this directory outside both source copies, retains it after scratch
cleanup, and hash-binds each attempted phase's receipts. This does not change captured builds'
complete-stream policy above. Other plain-execute callers retain their existing safety-scoped
`.appsec-execution` placement unless they explicitly opt in.

Where the host writes into a folder that the container can also write to, which includes
`.appsec-execution` and every scanner and CodeQL scratch folder, it goes through
`container_runtime/output_files.py`. That replaces whatever already has an output's name and never
follows a link below the mount point. Receipt hashes describe the captured bytes.

CodeQL's query and export steps work in the folder that a scope's database step wrote to, and they
accept only what our own steps wrote there. The folder is cleared before a database is created. If
the database step then leaves anything at a name that only later steps write, the scope fails with a
gap that names it, and its query and export steps are skipped. Other leftovers are removed. A reused
database clears nothing, so an interrupted scope keeps its finished query and export results.

The captured build also says which source files a CodeQL database should hold. Missing files are a gap
on the scope, and a database without any of them fails it. See
[CodeQL analysis](../operations/codeql-analysis.md) for the rules and for what this cannot detect.

The plain executor defaults to expecting only exit `0`. Remediation alone opts into `{0, 1}`:
compiler rejection is comparison data, not a successful check or a first-error trigger.
The opt-in never admits Docker's reserved errors or signal exits, never bypasses admission,
cancellation or timeouts, and still confirms container cleanup before returning separate receipts.
It does not change `execute_captured` failure classification.

A process-exec event keeps `executable` (the path passed to the kernel, which the caller cannot
relabel the way it can `argv[0]`) and `result`. A PATH search that misses produces failed `execve`
rows; only an event with `result` zero is evidence that a tool ran.

## Post-build file evidence

Nothing is hashed during the build. After the traced command exits, the executor derives file
evidence from the normalized events (`container_runtime/capture_files.py`):

1. **Path resolution.** Each file event resolves to an absolute container path. It uses strace's
   directory annotation when present, otherwise the process's working directory reconstructed
   from fork inheritance and successful directory changes, starting from the command's working
   directory. A successful open uses the resolved path strace printed for the returned descriptor.
2. **Response files.** For every successful exec, an `@file` argument that the same process then
   opened for reading is copied into `response-files/` in the capture *before* the secret scan, so
   the scan covers its contents. Each snapshot is listed under the execution record's
   `response_files.records` with schema `appsec-review/build-response-file/1`. Workspace and
   mutable install response files have verified host mappings; install records identify their
   root. A response file outside those retained roots, removed before the
   snapshot, or over `response_file_bytes_limit` is a named coverage gap, as is reaching
   `response_file_count_limit`.
3. **File inventory** (`files.jsonl`, schema `appsec-review/build-file-inventory/1`), built *after*
   the secret scan from sanitized events, so redacted paths never enter it:
   - successful file events are deduplicated by path; failed opens (include-path probes) are
     counted and never listed;
   - workspace files are keyed by workspace-relative path, because every review builds in a new
     directory. A file the build did not write, whose size and mtime still match the pre-build
     per-command workspace snapshot provides, reuses that SHA-256. Every other workspace file is
     hashed once. `/install` is a distinct mutable root: its files are mapped beneath the owned
     install directory and hashed, never identified merely by image ID plus path;
   - files on the read-only image filesystem are identified by image ID plus path and never
     hashed. Ephemeral tmpfs paths are listed without hashes; capture-own and virtual
     (`/proc`, `/sys`, `/dev`) paths are only counted;
   - a mutable workspace/install file modified after a process read it is flagged `modified_after_read` and
     counted. Build systems routinely rewrite files they read, so this is not a coverage gap, but
     consumers must not treat its post-build hash as what was read;
   - counts, hashed bytes, and `resolve`/`hash`/`total` timings are recorded in the execution
     record's `file_inventory`, so the real cost is visible on large builds. Reaching
     `file_inventory_count_limit` is a named coverage gap.

`verify_capture_record` hash-verifies `files.jsonl` and every retained response file like any other
capture member. Changing this format bumped every family's capture identity, so earlier captures
invalidate build checkpoints instead of being reused.

The benchmark behind these choices runs the repository's own driver and wrapper inside the
executor's container flags. Medians of 3 runs:

| Workload | Plain build | PATH wrappers only | Previous capture | `--seccomp-bpf` | Current capture (`--seccomp-bpf -y`, extended syscalls) |
| --- | --- | --- | --- | --- | --- |
| Repository native fixture (CMake, 2 TUs) | 0.6 s | 2.6 s | 7.3 s | 3.3 s | 3.5 s |
| zstd 1.5.7 static library (CMake + Ninja) | 17.9 s | 26.5 s | 48.3 s | 30.8 s | 31.8 s |
| Synthetic C++ library, 300 heavy-STL TUs (CMake + Ninja), mean of 2 | 291.8 s | 300.6 s | 446.5 s | 302.4 s | 303.8 s |

The extended syscall set and `-y` annotation add about 3% over `--seccomp-bpf` alone. On the
compile-heavy synthetic workload, the previous capture cost +53%, and the current capture costs +4%
over an uncaptured build. On a real
capture of the fixture, the post-build pass resolved 6,311 opens to 553 unique paths (1,135 failed
probes dropped, 429 image files identified without hashing) and hashed 27 workspace files in 7 ms.

The Python PATH wrapper costs about 40 ms per wrapped tool call. `docs/TODO.md` tracks replacing it
with a static Go binary.

A wrapped call writes its tool-call record when it exits. When a command times out, its container
is removed by name (killing the `docker` client alone would leave it running), and calls that had
started but not finished are reported as `N tool call(s) did not finish before the command ended`,
separately from `tool call retention limit reached`, which means calls beyond
`tool_call_count_limit` were not recorded. Open- and write-heavy commands cost more under capture
than compiles do: a cold 576-package workspace `npm ci` took about 640 s. The checked-in recipe
gives a build command 7,200 s in `job_project_build` (`command_timeout_seconds`) and 3,600 s in
`job_language_build`.

`strace` closes a still-open row with ` <detached ...>` when it drops a tracee that vanished
because its thread group exited or exec'd underneath it. Multi-threaded toolchains such as Go
produce several on every build. Such a row holds what strace decoded at syscall entry, sometimes
from the stale registers of a thread that never ran, and never a result. What it establishes
depends only on the call:

- `exit`/`exit_group` never has a result and becomes a process-exit event.
- `execve`/`execveat`: a successful exec leaves the process alive as a tracee, and strace then
  reports its result. A row that never got one did not start a program. It is retained as a
  process-exec event marked `unfinished` with a failing `result`, so it can never be provenance.
- `openat`/`openat2`: a file-open event retains the requested path and no result, so the row is
  the same observation, marked `unfinished`.
- `clone`/`clone3` with `CLONE_THREAD`: the new thread, if any, joins the group being killed and
  never reaches user mode. Nothing is recorded.
- A call outside the traced set (`???`, `syscall_0x...`, or any other name) is not one of the
  required event kinds whether or not it completed. Nothing is recorded. `strace` prints the same
  undecoded row as `???() = ?` when it saw the thread exit, and it is treated the same way.
- `connect`, and `fork`, `vfork`, or a `clone` that creates a process: the connection may have been
  made and the child outlives its parent. The outcome is lost, so the row remains an
  `unparsed trace row` collector error and the capture is incomplete.

Rows that record nothing are counted in `events.thread_teardown_rows`. A row that is not exactly a
detached call is not interpreted and is likewise a collector error.

## Envp capture and configured redaction

Envp capture is typed in the global `[build_capture]` table and defaults on. `strace -v` records the
environment presented to each `execve`/`execveat`, not merely the environment with which the top
driver started. Consequently, a shell or build system that exports variables and later launches a
compiler or helper produces those variables on the later process-exec event.

Envp evidence is bounded independently by entry count and encoded bytes. Retained entries preserve
the variable name, value, and a redaction flag. `envp_redact_names` is an exact, case-sensitive list
of environment variable names. A matching value becomes `<redacted>` before it is written to
`events.jsonl` or a tool-call record. Exact-name policy avoids both accidental substring matches
and hidden policy in wrapper code. Disabling `capture_envp` omits retained envp values and tells
wrappers not to persist their environment.

Configured name redaction is the first protection layer, not a secret detector. Unknown variable
names, secrets passed in argv, and secrets printed by build tools are handled by the gitleaks pass.

## Per-command gitleaks scan

After the build command terminates, the recorder flushes normalized events and assembles a
temporary scan corpus containing:

- raw strace files, which include pre-redaction argv and envp (and, when
  `retain_raw_traces` is on, the redacted copies retained under `raw-traces/`);
- a raw top-level invocation object containing argv and supplied environment;
- normalized `events.jsonl`;
- top-level stdout and stderr; and
- retained tool-call records plus their stdout and stderr; and
- retained response-file snapshots.

The cataloged gitleaks image is resolved to an immutable local image ID, and that ID's signature is
verified, before execution. If verification fails, the scan does not run: the capture is redacted
and a named gap is recorded. It runs in
a second container with no network, a read-only input mount, a writable run-owned scratch mount,
non-root identity, read-only root, dropped capabilities, `no-new-privileges`, and catalog resource
limits. Gitleaks scans in directory mode with JSON output, exit code `1` meaning findings, and
`--redact=100`. Exit codes `0` and `1` are successful scanner dispositions.

The full gitleaks result set drives sanitization even when the configured finding-retention cap is
reached. Temporary scan-corpus staging preserves symlinks without following them, and redaction
unlinks any symlinked target before writing replacement bytes. The cap limits stored normalized findings; it never limits secret removal. A finding in a
retained process-exec event redacts that event's executable path, argv, and envp values while
preserving valid JSONL; a finding in any file event (open, rename, link, unlink, directory change)
redacts all of its path fields. A finding in a retained response file replaces its contents.
A finding in a tool-call record redacts argv and environment. A finding in a retained stream
replaces its contents and repairs the owning stream hash and retained-byte metadata. A finding in
the top invocation redacts the command argv stored in the execution record. The executor returns
the sanitized stream bytes so later project-build logs cannot reintroduce a detected secret.

If gitleaks is unavailable, times out, exits with any code other than `0` or `1`, writes no report,
returns an invalid report, or otherwise fails, the path fails closed: all retained executable
paths, argv, envp, file-open paths, tool environments, captured streams, and retained raw traces
are conservatively redacted, the raw corpus is removed, and the execution record contains an
explicit coverage gap.
A report written by a scanner that then failed is not used.
Scanner failure writes an empty normalized findings artifact only alongside the explicit failure
gap; it is never treated as a successful zero-findings result or clean coverage. After either a
successful or failed scan, the original raw strace files and the temporary corpus are deleted.
With `build_capture.retain_raw_traces = true` (the shipped value) a redacted copy of each
per-process trace is first retained under `raw-traces/` by `container_runtime/raw_traces.py`,
bounded by `raw_trace_bytes_limit`, hashed, recorded in `record.json` (`raw_traces`), verified by
`verify_capture_record`, and subject to the same gitleaks disposition as other retained files; see
"Raw strace retention" in [`../operations/language-build.md`](../operations/language-build.md).
Raw traces are debug material, never evidence.

## Run-owned records and validation

Each captured command owns a directory similar to:

```text
execution-capture/command-001/
  record.json
  events.jsonl
  stdout
  stderr
  tool-calls/
    00000001-cmake/
      record.json
      stdout
      stderr
  raw-traces/            # only with retain_raw_traces = true; redacted, bounded trace.<pid> copies
    trace.21
  secret-scan/
    execution.json
    gitleaks.json
    findings.json
    stdout
    stderr
```

`record.json` uses `appsec-review/build-execution-record/1`. It binds run, job, attempt, build-unit,
and family scope; collector and image identity; resolved limits; command outcome; syscall-event
counts and hash; top streams; tool-call record hashes; gitleaks execution and finding hashes; and a
coverage disposition. Syscall rows use `appsec-review/build-syscall-event/2`. Normalized secret
findings use `appsec-review/build-capture-secret-findings/1`, and the scanner receipt uses
`appsec-review/build-capture-secret-scan-execution/1`.

Acceptance uses one shared verifier, `verify_capture_record`, for both jobs. The caller states the
run, job, attempt, build unit, and family it executed; the verifier resolves every URI below the run
root and verifies its SHA-256. It also validates scope identity, record and syscall-event schemas,
retained event and tool-call counts, nested tool stream identities, secret-finding count
consistency, and scanner stream/report identities. Escaped paths, symlinks, changed hashes, invalid
schemas, a foreign scope, or inconsistent coverage are framework-integrity failures. Event,
tool-call, or finding caps and collector/scanner failures are named coverage gaps. A gitleaks
finding is evidence to retain and route; by itself it is not a capture-coverage gap.

## Conditional build-capture control model

Build execution capture, compiler-artifact collection, and CodeQL execution are separate controls.
They belong in typed central configuration and the resolved immutable run configuration; prompts,
target guidance, inferred recipes, and worker output cannot select or widen them. The agreed logical
values are:

| Control | Logical values | Required semantics |
| --- | --- | --- |
| Build execution capture | `required`, `auto`, `disabled` | `required` must capture an applicable material build or name an explicit coverage gap. `auto` runs only when a bounded deterministic classifier finds a material lifecycle. `disabled` is an explicit policy skip. |
| Compiler-artifact collection | `required`, `auto`, `disabled` | `required` must collect and verify the declared compiler/build artifacts or name a gap. `auto` collects only artifacts selected by the bounded descriptor policy. `disabled` records a policy skip; it does not imply that no compiler ran. |
| CodeQL execution capability | `build`, `source`, `auto`, `disabled` | `build` requires an accepted replayable build, `source` prohibits build replay, `auto` selects between those capabilities deterministically, and `disabled` records an explicit policy skip. |

`required` never degrades silently: unavailable tools, failed capture, incomplete provenance, or
missing required artifacts remain gaps and cannot support a clean-security statement. `auto` is
not model discretion; applicability is a deterministic function of accepted manifests, recipes,
toolchain facts, and descriptor policy. Package installation, package-manager lifecycle hooks,
code generation, transpilation or bundling, native-extension work, and actual compiler or linker
activity can establish a material build lifecycle. Syntax-only commands such as
`python -m py_compile`, `php -l`, and `node --check` do not establish one by themselves.

Processing controls now use one canonical disposition vocabulary: `SUCCEEDED` means applicable
processing ran and its required evidence validated; `SKIPPED_NA` means bounded accepted evidence
proved non-applicability; `SKIPPED_POLICY` means the immutable resolved configuration disabled the
feature; and `GAP` means required or applicable processing could not run or validate. Producer
execution receipts may retain narrower operational statuses such as `FAILED` or a platform
`NOT_APPLICABLE`; the attached processing decision is authoritative for applicability and
completeness. A skip is never clean-security evidence, and any `GAP` blocks a clean claim.

### Implemented decision path

Central TOML now accepts and strictly types all three control vocabularies. Build capture has a
global `required` default and bounded overrides for `job_project_build` and `job_language_build`.
Compiler-artifact collection has a `required` language-build default and fixed language-family
overrides. CodeQL has an `auto` job default and fixed per-language overrides using only `build`,
`source`, `auto`, or `disabled`. Legacy CodeQL `manual` and `none` values are accepted only at the
load boundary and normalize to `build` and `source`; resolved configuration never retains the old
vocabulary. Unknown targets, invalid case, wrong types, conflicting enablement, and malformed
tables fail loading.

The canonical resolved document and hash are retained under each run's `data/configuration/` and
are bound into handoff, job-configuration, and resume identities. The checked-in overrides retain
the verified behavior: native C/C++, Go, .NET, and Rust capture/artifact collection remain
`required` and Node is `auto` (`compiler_artifact_collection_overrides` in `appsec-review.toml`,
so syntax-only and metadata-only Node lifecycles resolve to `SKIPPED_NA`); C/C++, Go,
Java/Kotlin, and C# CodeQL remain build-replay capable; and JavaScript/TypeScript, Python, Ruby,
Rust, and Actions remain source/no-build capable.

The shared evaluator consumes the resolved policy, project/language identity, accepted descriptor
package, declared artifact types and CodeQL capabilities, and exact descriptor path/hash
identities. It records the inspected facts, selected capability, reason code, action, disposition,
and configuration SHA-256 in `appsec-review/applicability-decision/1`. Project build, language
build, and CodeQL all use that record. Applicability facts and decisions participate in
preparation/iteration, language-build, database, handoff, implementation, and resume identities.

`auto` recognizes only bounded descriptor facts: known compiled-project markers, package lifecycle
or build hooks, native-extension declarations, transpilers, bundlers, code generation, Android
Gradle configuration, and WebAssembly compiler declarations. Descriptor-package failure is
`INVENTORY_UNAVAILABLE` and therefore `GAP`; confirmed absence is the positive evidence needed for
`SKIPPED_NA`. Wrapper output, logs, inferred prose, and generated model text are never inputs.
CodeQL maps a selected `build` capability to the executor's `manual` database mode and a selected
`source` capability to `none`; `auto` and `disabled` are resolved before a scope reaches the
executor.

## `appsec-multi-vuln` project-type coverage matrix

The authoritative corpus mapping is
[`support/project-matrix.json`](https://github.com/wsollers/appsec-multi-vuln/blob/7c10536389c3cfb20a27d7a6a78943267ea43b3f/support/project-matrix.json),
documented by the [corpus guide](https://github.com/wsollers/appsec-multi-vuln/blob/7c10536389c3cfb20a27d7a6a78943267ea43b3f/README.md), at nested-repository
commit `7c10536389c3cfb20a27d7a6a78943267ea43b3f`. Every path below was resolved at that commit.
These are preserved historical corpus references, not source revalidated by this documentation
reconciliation; those target-owned files are unavailable in the isolated documentation worktree.
The capture and artifact columns are covered by the deterministic matrix contract. CodeQL entries
below retain executor/receipt names
`manual` and `none`; the central configuration names are now `build` and `source`, and
`unavailable` is the corpus capability label rather than a configured parent mode.

| Project type | Exact fixture path(s) | Build or validation command | Capture expectation | Compiler-artifact expectation | CodeQL mode / capability | Expected applicability | Specialized toolchain | Fixture role |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| C/C++ | `projects/native/case-083`; `projects/native/linux-calibration` | `cmake -S . -B build && cmake --build build`; calibration: `cmake --preset baseline && cmake --build --preset baseline` | `required` | `required`: `build/case083`; calibration executables `build/default/observer_a` and `observer_b` | `manual` / C/C++ supported | `applicable-required`; calibration is `applicable-required-calibration-only` | CMake plus C/C++ compiler and linker | vulnerability fixture; calibration fixture |
| Rust | `projects/rust/case-004` | `cargo build` | `required` | `required`: `target/debug/case-004` | Corpus: `unavailable` / `not-supported`; parent runtime: `none` source/no-build. This mismatch is a matrix-integration gap. | `applicable-required` | Rust toolchain and Cargo | vulnerability fixture |
| Go | `projects/go/case-007` | `go build ./...` | `required` | `required`: `case-007` executable | `manual` / supported | `applicable-required` | Go toolchain | vulnerability fixture |
| .NET | `projects/dotnet/case-014` | `dotnet build case-014.csproj` | `required` | `required`: `bin/Debug/net8.0/case-014.dll` | `manual` / C# supported | `applicable-required` | .NET 8 SDK | vulnerability fixture |
| JVM Java | `projects/java/case-016` | `javac src/Main.java` | `required` | `required`: `src/Main.class` | `manual` / Java-Kotlin supported | `applicable-required` | JDK with `javac` | vulnerability fixture |
| JVM Kotlin | `projects/kotlin/case-084` | `./build.sh` | `required` | `required`: `build/case-084.jar` | `manual` / Java-Kotlin supported | `applicable-required` | JDK plus `kotlinc` | vulnerability fixture |
| Plain Python | `projects/python/case-073` | `python3 -m py_compile main.py` | `disabled`; syntax-only is not a material lifecycle | `disabled`: none | `none` / Python supported without a build | `not-applicable-syntax-only` | Python 3 | syntax-only control containing source vulnerability material |
| Python native extension/build hook | `projects/python-package/case-085` | `python3 -m pip wheel . --no-deps --wheel-dir dist` | `required` | `required`: matching wheel in `dist/` containing the `case085` native module | Corpus: `manual` / supported as Python plus C/C++ analyses; parent has `none` for Python and `manual` for C/C++, but mixed-scope wiring remains to be proved. | `applicable-required-native-build` | Python, pip/build backend, C compiler, Python development headers | vulnerability fixture |
| Plain JavaScript | `projects/javascript/case-010` | `node --check index.js` | `disabled`; syntax-only is not a material lifecycle | `disabled`: none | `none` / JavaScript-TypeScript supported without a build | `not-applicable-syntax-only` | Node.js | syntax-only control containing source vulnerability material |
| TypeScript compilation | `projects/typescript/case-012` | `npm install && npm run build` | `auto` when the accepted manifest resolves the material transpile | `auto`: `dist/index.js` | `none` / JavaScript-TypeScript supported without capture replay | `applicable-auto-material-transpile` | Node.js, npm, TypeScript compiler | vulnerability fixture |
| JavaScript bundler | `projects/javascript-bundler/case-086` | `npm ci && npm run build` | `auto` when the locked bundle script is applicable | `auto`: `dist/bundle.js` | `none` / JavaScript-TypeScript supported without capture replay | `applicable-auto-material-bundle` | Node.js, npm, esbuild | vulnerability fixture |
| Node native addon | `projects/node-addon/case-087` | `npm ci && npm run build` | `required` | `required`: `build/Release/case087.node` | Corpus: `manual` / supported as JavaScript-TypeScript plus C/C++ analyses; parent mixed-scope wiring remains to be proved. | `applicable-required-native-build` | Node.js, npm, node-gyp, Python, C++ compiler | vulnerability fixture |
| Node lifecycle hook | `projects/node-lifecycle/case-088` | `npm ci && npm run build` | `auto` when the accepted package lifecycle hook is enabled by policy | `auto`: `.build/postinstall.marker` | `none` / JavaScript-TypeScript supported without capture replay | `applicable-auto-lifecycle` | Node.js and npm | vulnerability fixture with a safe lifecycle marker |
| Plain PHP | `projects/php/case-018` | `php -l index.php` | `disabled`; syntax-only is not a material lifecycle | `disabled`: none | `unavailable` / not supported | `not-applicable-syntax-only` | PHP CLI | syntax-only control containing source vulnerability material |
| Composer project/scripts | `projects/php-composer/case-089` | `composer install --no-interaction && composer run build` | `auto` when the accepted Composer script lifecycle is enabled by policy | `auto`: `.build/composer.marker` | `unavailable` / not supported | `applicable-auto-lifecycle` | PHP CLI and Composer | vulnerability fixture with a safe lifecycle marker |
| PHP native extension | `projects/php-extension/case-090` | `./build.sh` | `required` | `required`: `modules/case090.so` | `manual` C/C++ source / PHP unavailable; C source supported | `applicable-required-native-build` | PHP development headers, `phpize`, Autoconf, C compiler | vulnerability fixture |
| WebAssembly | `projects/wasm/case-091` | `./build.sh` | `required` | `required`: `build/case091.wasm` | `manual` C/C++ source / C source supported; emitted Wasm artifact is not analyzed by CodeQL | `applicable-required` | Clang with WebAssembly target support | vulnerability fixture |
| Android Hello World | `projects/android/case-092` | `gradle --no-daemon :app:assembleDebug` | `required` | `required`: valid `app/build/outputs/apk/debug/app-debug.apk`, plus bounded Android intermediates and metadata | `manual` / Java-Kotlin supported, including the pinned `security-extended` suite | `applicable-required` | pinned JDK 17, Gradle 8.9, Android command-line tools, Platform 35, Build Tools 35.0.0, and platform-tools | vulnerability fixture and live Android/CodeQL acceptance |

The pinned corpus commit validates the matrix structure and every referenced path. Its focused build
evidence covers the new CMake C, Python native-extension, WebAssembly, JavaScript bundle, Node
lifecycle, and Node native-addon fixtures. It does not claim Kotlin compilation, Android assembly,
Composer lifecycle execution, or a phpize build because those specialized toolchains were absent
on the validation host. Those absences remain named fixture-validation gaps, not evidence that the
expected applicability is wrong or that the projects are clean. Since then the real-image
acceptance tests `tests/acceptance/job_project_build/test_family_project_builds.py` (native, Go, Python, PHP
Composer and phpize, Rust, WebAssembly families), `test_jvm_dotnet_project_builds.py` (direct
`javac`, Kotlin `case-084`, Android `case-092`, .NET) and `test_node_project_builds.py` exercise
those rows through `job_project_build` and `job_language_build`; all three suites now live in
`tests/acceptance/job_project_build/` after the T-113 integration inventory. They run only where the pinned
images exist, and a pass on one host is not a Dagster acceptance. The matrix deliberately keeps
the corpus view: several rows quote the corpus's own command (`javac src/Main.java`, `./build.sh`, `npm ci && npm run
build` for `case-088`) and output path, while the pipeline derives its own deterministic recipe
(`build/classes/Main.class` plus `build/appsec-review.jar` for `case-016` and `case-084`,
`phpize`/`configure`/`make` for `case-090`, a single `clang --target=wasm32` command for
`case-091`, and `SKIPPED_NA` compiler artifacts for `case-088`). The derived recipe is what runs
and is recorded in each build receipt; the corpus command is the fixture's own contract.

Adding a language or project type does not add another syscall parser or capture loop. It
supplies a small descriptor/classifier/artifact policy, registers that descriptor with the shared
reconciler when syscall-authoritative capture is required, and adds a parameterized fixture entry
such as those above. Applicability classification, artifact expectations, and CodeQL capability
are descriptor policy; capture collection remains shared.

## Mixed C/C++ units and native components

A package whose own build tool compiles C or C++ is one build unit of that package's family, run
in one container under one execution capture. Examples:

- node-gyp from npm;
- phpize, then `configure`, then `make`;
- a setuptools extension built by `pip wheel`;
- a build script that runs `clang --target=wasm32`.

The build is never split across a language container and a native container. Routing comes only
from descriptors, build files and catalog data (`build_discovery.discover_build_units`):

- `config.m4` is a `php`/`phpize` marker.
- A bounded `build.sh` whose text targets `wasm32` (or runs `emcc`) creates a `wasm`/`clang` unit
  with the script as its marker. The catalog supplies a 64 KiB, target-confined reader.
- A C/C++ source under a `node`, `python`, `php` or `wasm` unit root becomes that unit's typed
  `native_components` (`path`, `sha256`, `size_bytes`). The nearest owning root wins. No
  direct-native unit is emitted for it.
- Rust, Go and JVM roots do not own C sources. A C tree beside them stays a direct-native unit.
- The direct-native path is unchanged for standalone C/C++ trees.
- The unit's descriptor package carries its markers, `requirements*.txt` files and the native
  component sources, so recipe inference sees the files the build uses. Its
  `command_policy.allowed_executables` lists the profile's allowlist, and phpize units add
  `./configure`.
- `job_project_build` derives a deterministic phpize recipe from `config.m4`:
  `phpize`, then `./configure --enable-<name>`, then `make -j1`, producing
  `modules/<extension>.so`.

Python, PHP and the wasm lane for units with native components run under the same execution
capture as the native family. `job_language_build/native_components.py` turns every successful,
image-owned compiler exec that names a C/C++ source into one compile-database entry. Each entry
holds the kernel-observed argv and the working directory reconstructed from the capture's
fork/chdir events. Wrapper launchers in writable roots and clang `-cc1` re-execs are excluded.

The receipt publishes:

- `native_components`;
- `native_compile_database`: path, SHA-256, entry count and family. The file is
  `data/build/<family>/units/<id>/native-compile-commands.json`.

A component source that no captured compile touched is a named gap.

`job_cpp_compiled_analysis.native_analysis_actions` selects native units and every successful
receipt whose database has entries. For a mixed unit, prepare writes that database as the
project's `compile_commands.json`. The C/C++ analyses, clang/CodeQL replay and the code graph then
consume it like a CMake database, tagged with the unit's real family and its `native_components`.

Analysis images carry no PHP or Python headers. A replay that needs those headers records the
failure as its own gap.

Documented exception, not implemented because no current fixture needs it: a C library that builds
independently with its own CMake or Makefile, and that a language package only links against, is a
separate native unit. The package declares a dependency on it and receives a hashed artifact
handoff.

Interpreted trees that no unit owns (`.py` and `.php` sources) are published as
`build_topology.source_only_scopes`. `job_project_build` records them as `SKIPPED_NA`:
`MATERIAL_BUILD_ABSENT` for build capture and `ARTIFACT_CAPABILITY_ABSENT` for compiler artifacts.
Their absence from the build lanes is therefore explicit.

The C/C++ toolchain the C/C++, Go, Python, PHP, Rust/WebAssembly and Node images compile with is
defined once in `containers/buildenv/native-toolchain/` (see its README); they build `FROM` it.
The Java, Android and .NET images start from their own digest-pinned bases and carry no C/C++
compiler (see [`../../containers/buildenv/README.md`](../../containers/buildenv/README.md)).

## Generic captured-build extension contract

The compiled-language path has one driver and one collector boundary. `job_language_build` passes each accepted argv to the shared container executor. The
executor applies the PATH wrappers, launches the arbitrary command under the syscall collector,
retains complete stdout and stderr files, normalizes exec/exit/connect/envp and configured
supplemental events, and scans retained streams, argv, and envp through gitleaks. The job verifies
that record before it interprets any language-specific tool.

`capture.py` owns the typed `CapturedBuildDescriptor` and `reconcile_captured_build` contract used
by .NET, native C/C++, and Rust (`CAPTURE_DESCRIPTORS`). Go uses the same executor, collector, and
standardized capture records but reconciles them in `go.capture_invocations` (see
[Go language-build integration](#go-language-build-integration)). Successful
process-exec is the sole authority that a tool ran. The descriptor classifies the event's
kernel-resolved `executable` path; `argv[0]` is caller-chosen and never names the tool, and an event
without a kernel path or a result is a malformed record, not an exec. A row belongs to the one
capture record whose event ordinals identify it and to the one executable those events started,
so the same argv observed under two commands, or through a proxy and the binary it starts, is
separate rows, and a wrapper record reconciles only onto an exec of its own command. A classified exec
whose argv was truncated at the capture limit is counted as `truncated_tool_exec_events` and named
as a gap instead of being hashed. An unclassified exec whose path is relative, not normalized, or
below a build-writable mount is counted as `untrusted_location_exec_events`. The generic reconciler
attaches an optional wrapper record only after matching it to that exec,
counts failed and redacted execs, redacted and unreconciled wrappers, connect and envp facts,
malformed inputs, capture loss, and row truncation, and emits the same evidence and mapping shape
for every descriptor. Build output, wrapper records, compile databases, and model text cannot create
a tool row. The language descriptor supplies only the capture/provenance identities, executable-path
and argv classifier, tool-call record selector, input/output mapping, link-kind selection, the
mandatory-tool gap text, and an optional test for which rows of the mandatory kind are the mandatory
work. The native and .NET descriptors still classify by executable name alone, so they do not yet
exclude a PATH wrapper launcher or another build-writable path; Rust and Go do. Recipe
validation, fixed command shaping, artifact classification, metadata, and analysis capabilities
remain small language-adapter functions called by the generic build job; none may reimplement
capture or reconciliation.

To add a captured language:

1. Define the fixed recipe validation/argv shaping, artifact rules, and metadata readers in one
   language module; keep inference separate from fixed capture acceptance.
2. Add one `CapturedBuildDescriptor` with a classifier and invocation row builder. Do not add a
   language reconciliation loop or a new executor/collector path.
3. Register the descriptor once in `CAPTURE_DESCRIPTORS`; use the shared driver for every build,
   catalog, and inspection command that can affect accepted evidence.
4. Add the descriptor to the parameterized reconciliation contract, then add tests only for its
   distinct recipe, classifier, artifact, metadata, and CodeQL/AST/IR behavior.
5. Prove the fixed fixture retains complete streams and standardized capture, artifact, and secret
   scan records; run the focused live container gate before changing an acceptance claim.

## Native C/C++ language-build integration

Every accepted native configure and build command runs through the standardized capture boundary.
Successful process-exec events are the sole authority for compiler, assembler, linker-driver,
linker, archiver, code-generator, post-link, and build-driver provenance. Compile databases and
CMake `link.txt` files are hostile secondary metadata: after complete validation they may resolve
inputs and outputs only for an exact argv match to a successful captured execution. They cannot
create an invocation or satisfy the mandatory compiler check.

Each native receipt publishes `appsec-review/native-capture-provenance/1` facts and hash-bound
capture identities. Capture loss, redacted execs, unmatched wrapper calls, or an unobserved compiler
make provenance incomplete and prevent checkpointing. The native fixture acceptance verifies a
compile database, objects, a static library, executable, split debug data, link map, loader facts,
Clang AST, LLVM IR, complete streams, gitleaks artifacts, envp evidence, and the absence of the
original raw traces and scan inputs (retained redacted copies under `raw-traces/` are allowed when
`retain_raw_traces` is on). AST and IR are separate analysis-stage outputs when they are not part of
the accepted language-build recipe.

## Rust language-build integration

`job_language_build` runs Cargo metadata and every accepted Cargo configure/build command through
`execute_captured` with the job's resolved `BuildCaptureConfig` and a `CaptureScope` naming the real
run, `job_language_build`, attempt, build unit, and `rust` family. An executor without captured
execution, a missing record, or a record that fails verification stops the unit as a
framework-integrity failure instead of producing a receipt. Each command is stored beside, never
inside, the build workspace:

```text
data/build/rust/units/<build-unit-id>/attempts/<attempt-id>/execution-capture/command-NNN/
```

Each Rust command receipt carries an `execution_capture` identity: the record path, hash, size, and
scope; the event-file hash and counts; collector kinds; envp enablement; tool-call counts; and the
hashes of the normalized findings, the scanner execution receipt, and the gitleaks report. The
`build` retrieval shard exposes only the record, event, and findings hashes, completeness, and
finding count.

Rust tool provenance is derived from the verified records, not from Cargo output. Its one authority
is a successful process-exec event whose kernel-resolved `executable` is an image-owned path. The
build container's root filesystem is read-only, so the only places a build can write an executable
are its mounts. An exec path that is relative, not normalized, or below `/workspace`, `/capture`,
`/tmp`, `/dev`, `/proc`, `/run`, or `/var/tmp` is target-controlled: it is counted as
`untrusted_location_exec_events` and never classified as `rustc`, a C driver, a linker, or an
archiver, whatever its name or `argv[0]` claims. That rule also excludes the PATH wrapper
launchers, so a wrapper that started is not evidence that the real tool did. A Cargo build script is
the one tool recognized below the workspace, because Cargo compiles it there: a `build-script-*`
executable counts only at a normalized `/workspace/.../build/<package>/` path, and its
`code-generator` row records that target-built code ran as a build step, nothing more. The same
name anywhere else is not classified.

PATH tool-call records are reconciled onto an invocation the collector observed in the same command
and add exit and stream identities. Each row names the one capture record and the one executable
its event ordinals resolve to, so the `rustc -vV` query Cargo issues under both the metadata and
the build command is two rows, and the rustup proxy and the toolchain compiler it starts are two
rows. A tool-call record with no
matching successful process-exec event, an exec redacted by the secret scan, and a toolchain exec
whose argv was truncated at the capture limit are each a named gap; none becomes an invocation or
satisfies a provenance check. The compiler check requires a compilation, not a compiler: only a
`rustc` row that names a crate and an output location counts, so a version or target query does
not. The former
`RUSTC_WRAPPER`, linker, and archiver shims and the `Running` line parser were removed because they
recorded nothing the syscall evidence lacks. Exact argv stays in the unit's protected compile
commands; receipts keep argv hashes, the classified tool, mapped inputs and outputs, and the
evidence identities. The job writes nothing into the Cargo `target/` tree, which the non-root
container user owns; the Rust link database is stored beside the workspace.

Lost evidence is reported rather than reconstructed. Capture gaps appear in the receipt as
`execution capture command N: ...`; an exec event redacted by the scan removes that tool's
provenance and names a gap. A complete capture is also the authority for what did not run: `rustc`
writes rlibs in-process and a library-only build never links, so the receipt records the observed
tool kinds and an absent linker driver or archiver is a fact, not a gap. Absence becomes a named gap
only when the capture lost evidence and `capture_linker` is set; an unobserved compilation is always
a gap. Every tool-provenance gap, including that one, makes `capture_provenance.complete` false.
When the scan redacts the top invocation, the protected command artifact stores the redacted
argv and environment instead of reintroducing them, and Cargo metadata that was truncated or
redacted is a gap. A unit whose capture or tool provenance is incomplete is never checkpointed; a
reused checkpoint re-verifies every retained capture against the scope and hashes its receipt
recorded and republishes the gaps that receipt named.

The bounded Rust fixture acceptance derives a dependency-bearing project image with Cargo egress,
runs metadata and build commands through the capture boundary, and verifies an executable, rlib,
rmeta, dependency metadata, ELF loader facts, Cargo packages/resolve edges, rustc, a linker driver,
and dependency build-script execution. It also proves exact-name envp redaction, gitleaks removal of
a synthetic secret, complete retained streams, cleanup of the original raw traces, and default plus
`security-extended` Rust CodeQL execution. Rust CodeQL remains source/no-build analysis layered onto
the accepted Rust image so its semantic analyzer can load Cargo metadata; it is not compiler replay.
There is no Rust compiler-native AST or IR producer in the current graph. Tree-sitter supplies a
separate concrete-syntax source view when selected, and the missing compiler AST/IR branches remain
an explicit coverage gap rather than being implied by CodeQL or the build artifact catalog.

## .NET language-build integration

The .NET adapter uses the same standardized capture boundary for every accepted `dotnet restore`,
`build`, `publish`, `pack`, or `msbuild` command. Captured .NET runs disable persistent MSBuild and
Roslyn servers plus optional CLI telemetry and workload-advertising background work so the tracer
owns the complete command process tree. Those settings affect capture lifecycle only; accepted
build argv and target code are unchanged.

Successful process-exec events are the sole authority for .NET tool provenance. The classifier
recognizes the `dotnet` host and native tools directly and identifies hosted SDK tools such as
`MSBuild.dll`, `csc.dll`, `vbc.dll`, `fsc.dll`, ILLink, Crossgen2, and NativeAOT from the argv of the
observed host execution. PATH records enrich only a matching successful exec with status and stream
hashes. A wrapper record without that exec is counted as unreconciled, names a gap, and never becomes
a tool invocation. MSBuild diagnostic text remains a protected diagnostic stream and is not parsed
or regex-matched as evidence.

Each receipt includes `appsec-review/dotnet-capture-provenance/1` facts: capture completeness,
command and exec counts, failed or redacted execs, connect and envp events, exact-name envp
redactions, tool-call reconciliation, and observed tool kinds. The compiler is mandatory: an
unobserved compiler makes provenance incomplete and prevents checkpoint publication. Capture caps,
scanner/collector failures, redacted execs, and unreconciled wrapper records have the same effect.
Assemblies, portable PDBs, generated sources, NuGet metadata/packages, dependency and runtime
configuration, native/AOT outputs, and project/package/reference topology remain hash-bound output
evidence. The .NET link database is stored beside the container-owned workspace.

## Go language-build integration

`job_language_build` runs every accepted `go` configure/build command and the bounded
`go list -deps -json` package catalog through `execute_captured` with a `CaptureScope` naming the
`go` family. Nothing in the Go adapter runs outside capture: the former uncaptured
`go tool buildid` inspection and the `go build -x` stderr parser were removed. `-x` is still added
so the retained stderr carries the toolchain trace, but that stream is diagnostic output and is
never parsed for provenance. Captures are stored beside the workspace under
`data/build/go/units/<build-unit-id>/attempts/<attempt-id>/execution-capture/command-NNN/`.

Go tool provenance has one authority: a successful process-exec event whose kernel-resolved
`executable` is an image-owned path. The build container's root filesystem is read-only, so the
only places a build can write an executable are its mounts. An exec path that is relative, not
normalized, or below `/workspace`, `/capture`, `/tmp`, `/dev`, `/proc`, `/run`, or `/var/tmp` is
target-controlled: it is counted as `untrusted_location_exec_events` and never classified,
whatever its name or `argv[0]` claims. That rule also excludes the PATH wrapper launchers, so a
wrapper that started is not evidence that the real tool did. `compile`, `asm`, `link`, `cgo`,
`pack`, and `buildid` are recognized only inside a `pkg/tool/<os>_<arch>/` toolchain directory,
`go` only as `.../bin/go`, and the C driver, assembler, linker, and archiver by name at an
image-owned path. A recipe that would substitute the toolchain or the tree it builds
(`-toolexec`, `-exec`, `-overlay`, `-C`, `-modfile`, including through `GOFLAGS`), write its output
outside the build unit, or run a subcommand other than `build`, `generate`, or
`mod download|verify|vendor` is refused before execution.

PATH tool-call records are reconciled onto an invocation the collector observed. A record with no
matching successful exec, an exec redacted by the secret scan, a redacted tool-call record, and a
toolchain exec whose argv was truncated at the capture limit are each a named gap; none becomes
an invocation. `compile` must be observed, and a cataloged executable requires an observed `link`.
Any of these gaps makes `capture_provenance.complete` false, and such a unit is never
checkpointed. The package catalog only enriches authoritative events: the directory it reports
for a package resolves the relative source arguments of that package's observed compiler event.

Build outputs are parsed as hostile input by in-repository readers that execute nothing.
`elf.loader_facts` validates the ELF header, program header table, segment bounds, and the
dynamic section, and reads each dynamic string only from inside `DT_STRTAB`/`DT_STRSZ` within the
file bytes of one loadable segment. `go.build_facts` validates the section header table and reads
the Go build ID from `.note.go.buildid`, the toolchain version, main module, dependency modules
and fixed platform settings from `.go.buildinfo` (Go 1.18+ inline layout), and the presence of
DWARF, a symbol table, and the PC-line table. `go.parse_package_catalog` accepts only a complete,
well-typed `go list` stream. A structure that is truncated, overlapping, inconsistent, or out of
range leaves the artifact `unparsed` with a named gap; nothing is published from a partial read.

Go module checksum files (`go.sum`, `go.work.sum`) are accepted build descriptors, so a recipe can
bind them as dependency inputs and the derived project image restores modules against them.

## Configuration ownership

All implemented capture configuration is typed and centralized in `appsec-review.toml`. Global
settings define the
backend, syscall/argv/envp/path/tool-call/stream/finding limits, envp enablement, and exact redaction
names. `job_project_build` and `job_language_build` may override any `[build_capture]` key in
their `settings.build_capture` table (the shipped overrides set `event_count_limit = 2000000`,
`retain_raw_traces = true` and `raw_trace_bytes_limit = 536870912`); omitted values inherit the
global configuration, and no other job may override it. The resolved immutable configuration is
copied into the run like every other job setting.
The conditional tri-state controls are typed fields of the same schema: `[build_capture] mode`
(`required`, `auto`, or `disabled`; default `required`) and the `job_language_build`
`compiler_artifact_collection_mode` setting, both validated by `config/loader.py` and frozen in the
resolved run configuration.

The separate operational `[build_workspaces] build_workspace_retention_runs` policy defaults to
3, accepts integers 0-10000 and disables automatic deletion at 0. It is excluded from semantic
resolved configuration identity, unlike capture/recipe inputs. Completion sweeping retains the
newest terminal owners and older held/active/leased/resumable/tainted state; durable evidence and
CAS products survive disposable-tree removal. Details and limits are in
[workspace retention](build-topology-and-iterations.md#implemented-tunable-workspace-retention).

Global `[build_capture]` limits (shipped value; allowed range):

| Key | Default | Range | Meaning |
| --- | --- | --- | --- |
| `event_count_limit` | 2000000 | 1-10,000,000 | retained syscall events per command |
| `argv_count_limit` | 1024 | 1-4096 | retained argv entries per exec event |
| `argument_bytes_limit` | 65536 | 1-1 MiB | retained bytes per argument |
| `envp_count_limit` | 4096 | 1-16,384 | retained envp entries per exec event |
| `envp_bytes_limit` | 524288 | 1-4 MiB | retained envp bytes per exec event |
| `path_bytes_limit` | 4096 | 1-64 KiB | retained bytes per path field |
| `tool_call_count_limit` | 200000 | 1-1,000,000 | retained PATH tool-call records per command |
| `secret_finding_count_limit` | 10000 | 1-1,000,000 | retained normalized gitleaks findings |
| `file_inventory_count_limit` | 5000000 | 1-10,000,000 | post-build file inventory rows |
| `response_file_count_limit` | 100000 | 1-1,000,000 | snapshotted response files |
| `response_file_bytes_limit` | 16777216 | 1-64 MiB | bytes per snapshotted response file |
| `retain_raw_traces` | true | Boolean | keep redacted, bounded per-process strace copies under `raw-traces/` (debug material) |
| `raw_trace_bytes_limit` | 536870912 | 1-1 GiB | retained raw-trace bytes per command; crossing it is flagged, not a gap |

The global table must name every key, so the "Default" column lists the shipped values rather
than loader defaults. `backend` is `ptrace` or `ebpf`; `envp_redact_names` holds at most 256
unique exact names. Reaching a count limit is a named coverage gap.

The main implementation surfaces are:

- `containers/build.py` and `containers/catalog.toml` — shared image packaging;
- `src/appsec_review/container_runtime/project_images.py` — dependency-image derivation and cache;
- `src/appsec_review/container_runtime/build_executor.py` — sandbox launch and gitleaks pass;
- `src/appsec_review/container_runtime/windows_msvc.py`, `windows_codeql_build.py` and
  `src/appsec_review/jobs/windows_script_build.py` — the two Windows container executors and the
  receipt of a script build;
- `src/appsec_review/container_runtime/output_files.py` — container output files written without
  following links;
- `containers/build-capture/build-driver.sh` — process-tree syscall driver;
- `containers/build-capture/tool-wrapper.py` — exact known-tool calls and streams;
- `src/appsec_review/container_runtime/build_capture.py` — normalization, execution record, and
  the shared record verifier;
- `src/appsec_review/container_runtime/raw_traces.py` and `capture_files.py` — redacted raw-trace
  retention and the post-build file inventory/response-file snapshots;
- `src/appsec_review/jobs/job_project_build/job.py` — project-build run integration;
- `src/appsec_review/jobs/build_topology.py`, `build_workspace.py`, `build_iterations.py`, and
  `job_build_iteration/job.py` — accepted ownership/product graph, shared generations, recoverable
  controller and separate registered node invocations;
- `src/appsec_review/jobs/build_recipe_commands.py` and `build_recipe_replay.py` — common
  source/driver/cwd authority and detached recipe-only promotion;
- `src/appsec_review/jobs/job_language_build/capture.py` — the typed descriptor and generic
  successful-exec reconciliation used by native, Rust, and .NET (Go reconciles in `go.py`);
- `src/appsec_review/jobs/job_language_build/job.py`, `native.py`, `go.py`, `rust.py`,
  `dotnet.py`, `python.py`, `php.py`, `node.py`, `node_installed.py`, `jvm.py`, `wasm.py`, and
  `native_components.py` — shared routing plus language-specific recipes, classification,
  artifacts, and metadata (`node_installed.py` parses and verifies npm installer records);
- `src/appsec_review/jobs/build_discovery.py` (unit routing and recipe validation),
  `src/appsec_review/jobs/job_post_build_security_assessment/hardening.py` (per-family binary
  hardening expectations), and `containers/buildenv/*` (the family images);
- `src/appsec_review/jobs/job_language_build/elf.py` and `go.py` — bounded ELF, Go build-fact, and
  package-catalog readers; and
- The generated test selections on [project build](../operations/job_project_build.md#test-selection),
  [language build](../operations/job_language_build.md#test-selection) and
  [build iteration](../operations/job_build_iteration.md#test-selection) identify their current
  unit, integration and acceptance locations. `tests/test_build_capture.py` and
  `tests/test_build_container_executor.py` cover the shared collector/executor.
  `tests/capture_fakes.py` replaces the external Docker boundary; it is not real compiler evidence.

## Windows build scripts and container hosts

Linux plans, admits, publishes and indexes every build. Two executors send work to a separate
Windows Docker daemon. Both are off in the checked-in recipe.

| Executor | Setting | What it runs |
| --- | --- | --- |
| MSVC project build | `[jobs.job_project_build.settings.windows_msvc]` | One admitted Visual C++ project (`Release`, `x64`), in `job_language_build`; `job_project_build` skips the probe |
| Build script | `windows_build_script` or `windows_build_scripts` in `[jobs.job_project_build.settings]` | A `.ps1`, `.bat` or `.cmd` script that the operator names, in `job_project_build` |

A build script belongs to one host and one target, so it normally sits in
`data/local-exclusions.toml`, not in the checked-in recipe. It has a language (`cpp` or `csharp`),
a target root, and a shell (`powershell`, `pwsh` or `cmd`). The build units below that root that
belong to the same family (`cpp` is native, `csharp` is .NET) are not built a second time: the
script is their primary build.

`container_runtime/windows_codeql_build.py` runs the script once inside the Windows CodeQL
container, with CodeQL tracing the compilers. One execution gives two results:

- a normal language-build receipt with the products from `artifact_directories`, each checked
  against the SHA-256 the container reported. `job_language_build` takes this receipt over and binds
  the products to a workspace;
- a captured CodeQL database, recorded in the receipt as `captured_codeql_database`.
  `job_codeql_analysis` reads it instead of compiling again.

For C++, the executor also reads the extractor logs of the database. Source files that the
extractor stopped reading become a gap of a build that still succeeded. The result has no Linux
`strace` record, so it is not proof of every subprocess.

Before it starts a container, the script executor checks:

- a named `docker_context` uses a local socket or pipe, SSH, or TCP with server verification and a
  CA, a client certificate and a client key (mutual TLS). A `docker_host` address without a context
  is used as given and does not get this check;
- the daemon runs Windows containers;
- the network driver is `private`, `internal` or `null`. Names of the usual connected networks, such
  as `nat`, `default` and `host`, are refused in the settings;
- the image is a Windows amd64 image, has the ID in `docker_image_id` when one is set, and passes
  the configured signature policy.

The container is removed at the end. When its removal cannot be confirmed, the run's container
capacity is quarantined. CodeQL can also analyze captured and buildless scopes in a Windows
container; see [code intelligence](code-intelligence.md). Setup of the MSVC executor is in
[Windows MSVC builds](../operations/windows-msvc-build.md).

## Acceptance sequence

The iteration rework currently has source and focused-unit evidence, not fresh live acceptance.
The historical benchmarks/fixture records elsewhere on this page do not establish the changed
shared-workspace path against a newly reviewed target. Live container/Dagster validation remains
manual and requires explicit user authorization; documentation reconciliation does not run it.

Changes advance in language order with small fixture projects. For a family, focused unit tests must
first prove configuration, parsing, caps, redaction, failure behavior, hash repair, and job
acceptance. A live container test then proves real configure/build output, observed compiler argv,
envp capture, mandatory connect instrumentation, gitleaks execution, removal of the original raw
traces (and redaction of any retained copies), and expected artifacts. A synthetic secret test proves detection and absence from retained files. Only after the
language fixtures and downstream CodeQL/AST/IR evidence checks are successful should a fresh
Dagster acceptance workflow be used as integrated evidence. Historical, interrupted, or partially
covered runs do not satisfy that gate.
