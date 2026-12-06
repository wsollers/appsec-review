---
title: "Operating the sanitizer build"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_codeql_analysis", "job_cpp_compiled_analysis", "job_language_build", "job_review_data_indexing", "job_sanitizer_build"]
last reconciled: "992489093b6a0ee78fee4fcf085b62c7c75f017d"
---
# Operating the sanitizer build

`job_sanitizer_build` rebuilds each accepted **native C/C++** build unit with AddressSanitizer and
UndefinedBehaviorSanitizer instrumentation, in its own workspace, and publishes immutable `Artifact`
outputs (`SANITIZER_BUILD_WORKSPACES`, `SANITIZER_BUILD_INDEX`, and `SANITIZER_BUILD_SUMMARY` in
`src/appsec_review/jobs/artifacts.py`) that catalogue the instrumented outputs and state, per
output, whether the instrumentation took effect. It exists because static tools do not see every
memory error: an unbounded `memcpy` into a fixed field or a 32-bit size wrap feeding `malloc` is
reported precisely only by an instrumented build that is later run on a crafted input. This job
produces that build as a pipeline artifact. It does not run it.

```text
job_language_build -> job_sanitizer_build -> job_review_data_indexing
```

It consumes the completed `job_language_build` `Artifact` outputs (`LANGUAGE_BUILD_RECEIPTS`,
`BUILD_ACTIONS`, `JVM_BUILD_ACTIONS`, and `BUILD_WORKSPACES` with `kind="dir"`). Review-data
indexing reads its `SANITIZER_BUILD_SUMMARY` and `SANITIZER_BUILD_INDEX` (`appsec-review/retrieval-index/2`)
outputs for the dataset audit and readiness projection; that is not consumption or execution of the
instrumented binaries. Existing compiled-analysis lanes still use the ordinary build.
Current scheduling and dataset declarations are on the
[canonical job page](job_sanitizer_build.md#declared-job-contract). Its internal topology is:

```text
load.accepted_native -> build.units -> acceptance.publish_handoff
```

Setting `jobs.job_sanitizer_build.settings.enabled = false` makes the job transparent: it is absent
from direct and Dagster execution plans. It is shipped enabled.

## What it builds

For every receipt of the accepted language build whose family is `native`, the job:

1. checks that the accepted build succeeded and that its `build_system` is one of the configured
   `build_systems`;
2. reads the exact configure and build commands the accepted build ran from their hash-verified
   protected argv documents (the same replay set `job_codeql_analysis` uses). A command the secret
   scan redacted, or a missing or incomplete command set, cannot be replayed and is a gap;
3. copies the accepted source and declared dependency files into a fresh attempt-local workspace,
   `jobs/job_sanitizer_build/<instance>/<attempt_id>/out/sanitizer_build_workspaces/rebuild/workspace`
   (promoted atomically to `current/out/sanitizer_build_workspaces/rebuild/workspace` on instance
   completion).
   The normal `BUILD_WORKSPACES` (`kind="dir"`) tree identified by the accepted receipt is neither
   reused nor altered; previous sanitizer attempts also retain their read-only sealed bytes. An
   existing directory in the current attempt is a gap, not permission to erase evidence or resume a
   half-built tree.
   For CMake, preparation clears `CMakeCache.txt`, `CMakeFiles/`, `.ninja_deps` and `.ninja_log`
   only inside the accepted recipe's `build_dir`, recording the removed paths in
   `reset_cache_paths`. This includes in-source builds without removing the source directory.
   Other source and dependency files remain intact, including legitimate source under a
   directory named `build`; no directory-name exclusion is applied to source copies.
   An unavailable CMake build-directory identity is a gap, never a guessed cleanup location;
4. replays the commands in the accepted build image through `BuildContainerExecutor`, the container
   policy the normal build uses (non-root, all capabilities dropped, `no-new-privileges`, read-only
   root and a PID bound). Ordinary Docker argv has no fixed CPU/memory flags; runtime resource
   admission and the opt-in native adapter's limits are separate. Sanitizer replay uses the
   executor's default `bridge` network, not the ordinary native lane's explicit `none`.
   These environment variables are added to each recorded command:

   | Variable | Value |
   | --- | --- |
   | `CFLAGS`, `CXXFLAGS`, `LDFLAGS` | `-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1`, followed by any flags the accepted recipe already set in that variable |
   | `ASAN_OPTIONS` | `detect_leaks=0` |

   CMake takes `CFLAGS`/`CXXFLAGS`/`LDFLAGS` on the first configure of a fresh build directory,
   which is why preparation resets its copied cache state without rewriting the accepted commands.
   The flags are
   `-fsanitize=<settings.sanitizers>` plus `settings.extra_flags`. `ASAN_OPTIONS` comes from
   `settings.build_environment`; it keeps LeakSanitizer, which needs `ptrace`, from failing a helper
   program the build itself runs inside the capability-dropped container;
5. catalogues the produced objects, executables and shared libraries (build-system probe programs
   such as CMake's compiler identification are counted under `excluded_bookkeeping`, not listed),
   and reads each one's ELF for the sanitizer runtime. Before cataloguing, the job replays the
   accepted language build's `build_output_dispositions` roots (all except `per_file` ones) onto
   the identical rebuild layout and applies the current `[build_outputs]` rules. Dependency trees
   are pruned entirely, including the linked outputs the language build kept, because they are not
   part of the target's instrumentation verdict. The job does not rediscover the layout.

The compiler is the one the accepted recipe resolves in its pinned image. A local tag alone does
not establish compiler version or sanitizer-runtime availability. Read the bound image/build
evidence; if the selected toolchain lacks its runtime, the failed command reports that condition
rather than silently switching compiler or skipping the rebuild.

## The no-execution invariant

`docs/operations/post-build-security-assessment.md` states that target binaries are never loaded or
executed. This job keeps that rule: it runs only the accepted recipe's build tools (CMake, make,
compilers, linkers). It never runs a produced file, not even `--version`, and runs no tests. A build
that runs its own generator during compilation does so exactly as the normal build does, inside the
same sandbox.

Instrumentation is verified by **reading** the file with the bounded, dependency-free ELF reader in
`jobs/job_language_build/elf.py`, which reads only section headers, `.dynsym`/`.dynstr`,
`.symtab`/`.strtab` and `DT_NEEDED`. An output references the AddressSanitizer runtime when its
symbol tables hold `__asan_*` names (`__asan_init`, `__asan_report_*`, `__asan_memcpy`) or it names
`libasan`/`libclang_rt.asan`; it references the UBSan runtime for `__ubsan_*` names or
`libubsan`/`libclang_rt.ubsan`. The normal build's file at the same workspace path is read the same
way as a control (`baseline`); the control can itself reference the runtime or be unavailable/
changed. Its absence is not manufactured. Missing symbol tables are `no_symbol_tables` only when
no recognized runtime library reference establishes evidence; malformed ELF is `unparsed`.

## Settings

All keys are required in `[jobs.job_sanitizer_build.settings]`; unknown keys are rejected and the
code has no fallback.

| Setting | Shipped value | Controls |
| --- | --- | --- |
| `enabled` | `true` | a disabled job is omitted from execution plans |
| `workers` | 2 | build units rebuilt concurrently (one container at a time per unit) |
| `sanitizers` | `["address", "undefined"]` | sanitizers named in `-fsanitize=`; drawn from `address`, `undefined` |
| `extra_flags` | `["-fno-omit-frame-pointer", "-g", "-O1"]` | flags after `-fsanitize=`; none may select a sanitizer |
| `required_evidence` | `["address"]` | sanitizers whose runtime every linked output must reference; a subset of `sanitizers` |
| `build_systems` | `["cmake", "autotools", "meson", "make"]` | accepted `build_system` values that are rebuilt |
| `build_environment` | `{ASAN_OPTIONS = "detect_leaks=0"}` | extra environment for every replayed command; may not set the three flag variables or secret-like names |
| `command_timeout_seconds` | 1800 | per replayed command |
| `output_bytes` | 8388608 | retained bytes of each command's stdout and stderr log; longer output is truncated and marked `truncated` (the total is recorded) |

`UBSan` is recorded per output but is not in `required_evidence`: a translation unit with nothing
for UBSan to check references no `__ubsan_*` handler, and treating that as a failed build would be a
false gap.

Native build units and cataloged outputs per unit are unbounded for AAA scale; artificial unit-count
and artifact-count truncation caps are absent from new-run configuration so
large multi-hundred-unit native repositories rebuild without artificial unit or catalog cutoffs.

## Output layout

Outputs are declared as typed Python `Artifact` descriptors on `Job.produces` in
[`src/appsec_review/jobs/artifacts.py`](../../src/appsec_review/jobs/artifacts.py), published inside
immutable attempt directories (`appsec-review/immutable-directory/1`) and promoted via `current`
beside `current/status.json` (`appsec-review/instance-status/1`) and `current/gaps.jsonl`:

| Path under `runs/<run_id>/` | `Artifact` (`name`) | Disposition |
| --- | --- | --- |
| `jobs/job_sanitizer_build/<instance>/current/out/sanitizer_build_workspaces/rebuild/workspace/` | `SANITIZER_BUILD_WORKSPACES` (`sanitizer_build_workspaces`, `kind="dir"`) | protected: the instrumented source copy and build tree, including the binaries |
| `jobs/job_sanitizer_build/<instance>/current/out/sanitizer_build_workspaces/rebuild/protected-commands/replay.json` | `SANITIZER_BUILD_WORKSPACES` (`sanitizer_build_workspaces`, `kind="dir"`) | protected: the exact argv and environment replayed |
| `jobs/job_sanitizer_build/<instance>/current/out/sanitizer_build_workspaces/rebuild/logs/NNN.stdout`, `NNN.stderr` | `SANITIZER_BUILD_WORKSPACES` (`sanitizer_build_workspaces`, `kind="dir"`) | protected: bounded command streams |
| `jobs/job_sanitizer_build/<instance>/current/out/sanitizer_build_workspaces/rebuild/workspace-manifest.json` | `SANITIZER_BUILD_WORKSPACES` (`sanitizer_build_workspaces`, `kind="dir"`) | protected: SHA-256 of every file after the build |
| `jobs/job_sanitizer_build/default/current/out/sanitizer_build_index/*.sqlite` | `SANITIZER_BUILD_INDEX` (`sanitizer_build_index`, `kind="sqlite"`) | indexed (`build` index, `appsec-review/retrieval-index/2`): sanitized build-unit and readiness entities |
| `jobs/job_sanitizer_build/default/current/out/sanitizer_build_summary/sanitizer-build-summary.json` | `SANITIZER_BUILD_SUMMARY` (`sanitizer_build_summary`, `kind="json"`) | artifact only (`appsec-review/sanitizer-build-handoff/1`): the sanitized summary |

Instrumented binaries remain inside the protected `SANITIZER_BUILD_WORKSPACES` (`kind="dir"`)
clump, never indexed text, and no existing static-analysis job reads them: the C/C++ analysis,
CodeQL and Clang jobs consume `BUILD_WORKSPACES` from the normal build.

## Reading the result

The summary schema is `appsec-review/sanitizer-build-handoff/1`. Its top level carries `counts`
(`planned_units`, `instrumented_units`, `instrumented_outputs`, `not_applicable_units`,
`gap_count`), `flags`, `build_outputs_policy` (the `[build_outputs]` policy
identity), `gaps`, and:

- `units[]`: one per planned native unit, with `terminal_status` (`SUCCEEDED`,
  `COMPLETED_WITH_GAPS` or `FAILED`), the boolean `instrumented`, the accepted `recipe_identity`,
  `image`, `network_required` as the accepted recipe recorded it, the replayed `commands` (argv
  hash, exit code, stream hashes), the `workspace` and its manifest hash, `outputs_sha256`,
  `build_output_dispositions` (the replayed roots and configured exclusions), and `gaps`;
- `units[].outputs[]`: `path` and `workspace_path`, `sha256`, `size_bytes`, `kind`
  (`executable`, `shared-library`, `object`), the boolean `instrumented`, `evidence`
  (`sanitizers.address|undefined.runtime_referenced`, up to eight symbol names, runtime libraries,
  symbol tables read) and `baseline`;
- `not_applicable_units[]`: accepted units of other families (`SKIPPED_NA`, not gaps).

Unit summaries separately record `build_completed`, `catalog_complete` and `readiness_blockers`.
These facts describe replay/catalog completeness independently of the required-evidence verdict;
the complete workspace is bound by `workspace_manifest`. Missing required runtime references do
not become a shared readiness blocker for a different sanitizer.

The summary also records the application `run_id`, `attempt_id` and `source_fingerprint`.
`job_review_data_indexing` resolves `SANITIZER_BUILD_SUMMARY` and `SANITIZER_BUILD_INDEX`
(`appsec-review/retrieval-index/2`) through `Job.consumes` (`resolve_artifact_inputs`). It projects
bounded per-unit, per-sanitizer readiness into the `inventory` shard without reading the protected
`SANITIZER_BUILD_WORKSPACES` directories. Query it with
`query_sanitizer_readiness(build_unit="<accepted unit>", sanitizer="address")`; `asan` and `ubsan`
are aliases for `address` and `undefined`. Rows retain the summary and language-build hashes,
recipe/receipt identity, output digest, counts and gaps.

Readiness `ready` means the build's runtime-reference evidence meets that sanitizer's criteria,
not that the binary ran or passed a sanitizer test. Rows explicitly say
`runtime_verification: not_performed`. The `instrumented` boolean retains the original unit
verdict against `required_evidence`; `status` and reference counts are per sanitizer, so an
optional sanitizer can remain partial even when the unit qualifies, or be ready even when a
required sanitizer fails. `unit_gaps` retains the aggregate reasons; `gaps` names this sanitizer's
readiness limitations. The aggregate verdict and its coverage gaps are never erased.
Readiness still requires a completed build replay, a complete output catalog and workspace
manifest, and known reference counts. Failed builds, unavailable manifests and
unknown evidence cannot become ready. Older summaries lacking completeness facts remain
conservatively incomplete. `partial` and `unavailable` retain their reasons; nonnative
`not_applicable` units remain visible. Unknown counts are `null`;
a catalogued empty output set or measured absence of references is `0`. Disabled or unadmitted
builds produce no per-unit rows and a named coverage gap, not a clean result. The indexing fact
bound and query pagination apply, with counted truncation.

The job status is `SUCCEEDED` only when every planned native unit is instrumented. Otherwise it is
`COMPLETED_WITH_GAPS`; with no native unit it is `NOT_APPLICABLE`. A unit is `instrumented` when it
has no gap and at least one output, and an output is `instrumented` when its runtime evidence was
read and every `required_evidence` sanitizer is referenced.

## Gaps

A gap is never a silent skip and never a clean result. The unit's `gaps` and the job's `gaps` name
the reason:

| Gap text | Meaning |
| --- | --- |
| `the accepted native build did not succeed, so there is no recipe to instrument` | the normal build failed; there is nothing to replay |
| `build system '<x>' is not enabled for sanitizer rebuilds` | the unit's build system is not in `build_systems` |
| `not replayable: ...` | the protected argv is missing, redacted or incomplete |
| `sanitizer flags cannot be injected through the environment: ...` | the recipe pins flags on its command line (`-DCMAKE_CXX_FLAGS=`, `-DCMAKE_EXE_LINKER_FLAGS=`, their equivalent split `-D CMAKE_...=` forms, `CXXFLAGS=...`, Meson `-Dc_args=`, any `-fsanitize`) or in its environment (a `-fsanitize` in `CFLAGS`/`CXXFLAGS`/`LDFLAGS`); the environment would be masked or contradicted, so nothing is built |
| `this sanitizer attempt's build-unit directory already exists; ...` | existing evidence is retained; fresh computation needs a new framework attempt |
| `the accepted build image is unavailable or changed` | the pinned build image no longer resolves to the accepted image id |
| `instrumented build command N exited C` / `timed out` | the instrumented build failed; the unit is `FAILED` and no outputs are catalogued |
| `...; the build image lacks the sanitizer runtime libclang_rt.asan-x86_64.a` | the linker could not find a sanitizer runtime in the build image |
| `<path>: no address sanitizer runtime reference ...; the build did not take the flags` | the build succeeded but an output does not reference the runtime, for example because the build system ignored the environment |
| `<path>: no symbol tables (stripped) ...` / `ELF was not parseable ...` | instrumentation could not be proven |
| `the instrumented build produced no native objects, executables or shared libraries` | nothing to catalogue |

A target changing during the build is a framework integrity failure, not a gap: the unit fails.
The job still publishes legacy reason strings, canonicalized as `producer_reported_gap` with
`retryable=False`. A nested rebuild's `FAILED` status alone does not request automatic retry of
an accepted aggregate `COMPLETED_WITH_GAPS` result; see
[resume and invalidation](job_sanitizer_build.md#resume-and-invalidation).

## Plugging in a later execution stage

Running the instrumented binaries is a separate, separately authorized stage; this job is only its
input. Such a stage declares `SANITIZER_BUILD_SUMMARY` and `SANITIZER_BUILD_WORKSPACES` in its
typed `Job.consumes` (`src/appsec_review/jobs/artifacts.py`), resolves completed `current/out/`
instances, verifies `upstream.language_build_handoff_sha256` and each output's `sha256` and
`workspace-manifest.json` against the files under
`jobs/job_sanitizer_build/<instance>/current/out/sanitizer_build_workspaces/rebuild/`, and runs
only outputs with `instrumented: true`. It must carry its own execution sandbox, input and time
bounds and crash-report handling (`ASAN_OPTIONS`, `UBSAN_OPTIONS`), and publish its own `Artifact`
outputs on `Job.produces`. The no-execution rule above applies to this job and to the existing
build and assessment jobs; it does not extend to a stage that is authorized to run code.

## Not covered by this job

- The container policy is the language build's: network follows `BuildContainerExecutor`, not the
  recipe's `network_required` flag, which the handoff only records.
- Families other than `native` (Go, Rust, Node, Python and others) are `SKIPPED_NA`; sanitizing them
  needs their own toolchain flags.
- Replay keeps the accepted image and commands but changes instrumentation/environment flags.
  Do not assume a different compiler, identical optimization or runtime equivalence; the control
  comparison here concerns sanitizer evidence.

## Verification

Offline tests (fake Docker CLI under the real `BuildContainerExecutor`):

```bash
scripts/run-tests.sh --parallel --test-workers 2 --shuffle-seed 5182 -- \
  tests/test_000_unit_environment_guard.py \
  tests/unit/job_sanitizer_build/test_contract.py \
  tests/unit/job_sanitizer_build/test_settings_and_evidence.py \
  tests/unit/job_sanitizer_build/test_handlers.py \
  tests/unit/job_sanitizer_build/test_attempt_regressions.py \
  tests/unit/job_sanitizer_build/test_readiness_publication.py \
  tests/unit/job_review_data_indexing/test_sanitizer_readiness.py
```

The publication regression in `tests/unit/job_sanitizer_build/test_readiness_publication.py`
exercises the actual handlers, canonical runner projection, admitted indexing and retrieval;
`tests/unit/job_review_data_indexing/test_sanitizer_readiness.py` checks the summary's
permission and identity boundary. Only external build execution is simulated.

The live tier skips unless Docker and `audit-buildenv-cpp:local` are present. It builds
`targets/cpp-multivuln` with and without the environment and reads both `relay` binaries:

```bash
python -m pytest --basetemp=test/tmp/<session> tests/live/test_sanitizer_live.py
```


## Tuning and whole-job recovery: `job_sanitizer_build`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.command_timeout_seconds` | `1800` | execution | positive integer; exact parser/cross-field bounds† |
| `settings.output_bytes` | `8388608` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.workers` | `2` | execution | positive integer; exact parser/cross-field bounds† |

† The [executing job/parser](../../src/appsec_review/jobs/job_sanitizer_build/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `settings.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `steps.load.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.build.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.acceptance.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
