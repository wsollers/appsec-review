---
title: "Operating proof-of-concept generation"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_final_publication_gate", "job_final_report_publication", "job_inference_security_review", "job_language_build", "job_poc_generation"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Operating proof-of-concept generation

**Delivered contract (`c44eddc1`, integrated by `dd9c9ad`):** PoC reads the shared verified
review directly, before the single final gate. New configurations enable it automatically;
old frozen settings and exact-version contracts are not rewritten. Source, compile records and
provenance are immutable attempt-owned protected developer artifacts. Separate
[per-outcome dossiers](dossier-publication.md) precede gate certification.
[Dossier data inventory](../architecture/dossier-data-inventory.md)
enumerates the actual accepted inputs and bounded retrieval; compiling either function still
does not observe its behavior.

The CLI now parses explicit gate re-admission as
`run job_final_publication_gate --run-id <id> --upstream-from-run --admit-manual-poc`.
It is restricted to that job with both preceding flags. The gate authenticates the exact accepted
PoC digest in its upstream identity; ordinary `current -> attempt_<NNNN>` discovery cannot activate a disabled
manual PoC. The historical owner `039b24e4` all-lane check uses a genuine review-emitted candidate
but offline model/compiler/renderer boundary doubles; its `compile_verified` outcome is not live
compiler or runtime reproduction. That bounded result and the real
[seeded PDF sample](dossier-publication.md#verified-seeded-sample) remain distinct in the
[acceptance ledger](../reviews/evidence-completion-documentation-inventory.md#acceptance-ledger).

`job_poc_generation` writes, for admitted judge-qualified candidates within its bounds, a **proof-of-concept unit-test
function** that a developer can add to a test target and watch in a debugger across nine supported languages (`cpp`,
`java`, `javascript`, `python`, `ruby`, `go`, `csharp`, `rust`, `php`), enriched with `compiled_functions` from
`peelf_dissection/1` when binary dissection facts exist. It validates the function and, on compiled C/C++ units,
replays object/sanitizer compilation against the project's own build by default (`settings.build.compile_check = true`;
setting `compile_check = false` disables that replay while preserving AST/policy validation).
It is the second half of the design in
[`../architecture/review-judge-and-poc.md`](../architecture/review-judge-and-poc.md) (section 5); the decisions it
took where that document left a choice open are in its section 8.

- The function has **no `main`**, takes no arguments and uses only in-memory fixtures. A second function, the
  **negative control**, makes the same call with a safe input so the difference is visible, and packaging also emits a
  portable slim reproducer record (`appsec-review/poc-slim-reproducer/1`).
- By default (`execute_in_sandbox = false`), the pipeline **never executes generated PoCs**
  (`PocExecutionBlockedByPolicyError`). It runs `static_compile_check.py` (`appsec-review/poc-compile-check/2`, including
  Python `ast` syntax parsing and 9-language prohibited-primitive checks) and, on C/C++ units, deterministic validators
  on the Clang AST. When `build.compile_check` is enabled (the shipped default), it also compiles C/C++ plain and
  sanitizer objects and checks that the symbols the object needs resolve without linking or running. Only when an
  operator explicitly sets `execute_in_sandbox = true` (`sandbox_timeout_seconds = 30` in `sandbox.py`) does an isolated
  container (`--network none`, `--cap-drop ALL`, `no-new-privileges`, read-only rootfs and `/workspace`, ASan/UBSan
  flags from `job_sanitizer_build`) record bounded trigger/control execution (`appsec-review/poc-sandbox-execution/1`).
- The job is enabled for new configurations; a frozen older configuration can still require
  explicit manual production and gate admission.

```text
job_inference_security_review -> enabled PoC / remediation / dossiers
                             -> one job_final_publication_gate -> job_final_report_publication
```

## Invoking it

`settings.enabled` decides membership in the automatic graph (Dagster `wave1_review` and the direct `start`/`resume`
graph). It is not a permission to run: a direct dispatch of this job is allowed while it is disabled, because the
operator's command is the consent (`cli.MANUAL_JOB_IDS`). Every other disabled job is still refused.

```text
appsec-review run job_poc_generation --run-id <run-id> --upstream-from-run
```

`--upstream-from-run` binds accepted upstream review/language-build identities, never a gate
dependency. The job uses, in that run:

- an accepted `job_inference_security_review` handoff, re-verified directly by
  `jobs/accepted_review.py` with review `/3`, package/ledger/chain bindings and exact candidate identity;
- a `poc_candidates` array in the review handoff (below);
- for native compile coverage, an accepted `job_language_build` handoff with a successful unit that
  compiled the sink's file, its hash-bound workspace and the pinned image on the local daemon.
  The typed contract requires that build handoff at admission. Within an admitted build,
  missing/unsupported sink-unit custody produces an accounted candidate status/gap, not execution
  or a source fallback.

For a disabled manual PoC, explicitly certify it before publishing the report:

```text
appsec-review run job_final_publication_gate --run-id <run-id> --upstream-from-run --admit-manual-poc
appsec-review run job_final_report_publication --run-id <run-id> --upstream-from-run
```

Enabled dossier/remediation producers must agree with the same accepted upstream snapshot.
Stale/mixed identities are integrity failures, not silently omitted attachments. Reporting never
discovers later PoC output; rerendering a report cannot certify it. This manual recertification
is not a gate cycle in the automatic graph and does not change the frozen configuration.

To make it part of the graph, set `jobs.job_poc_generation.settings.enabled = true` in the central configuration. The
resolved configuration of a run is frozen when the run starts, so a job enabled afterwards is run manually against the
run's frozen settings.

## Candidates

The review handoff lists `poc_candidates` (design section 4; produced by the judge work of
`job_inference_security_review`): every claim whose state is `supported` or `confirmed`, whose judge verdict is
`red_correct`, or `not_convened` when no judge was convened (also `partly` while the review's
`poc_candidates.accept_partly` is true, as shipped; a confirmed claim is also taken with `partly` or
`unresolved`), that carries a resolved `poc_basis` and
that the policy asks to document. The reader (`jobs/job_poc_generation/candidates.py`, schema
[`poc-candidate.schema.json`](../schemas/poc-generation/poc-candidate.schema.json)) is strict:

| Field | Meaning |
| --- | --- |
| `claim_id`, `package_id` | the claim and the review package it was raised on |
| `state`, `judge_verdict` | the ledger state and the de-shuffled judge verdict |
| `poc_basis` | `{sha256, brief}`: the bounded brief of review-protocol-v2 section 6.6; `sha256` is the SHA-256 of the canonical JSON of `brief`; entry and path contain resolved entity identities, not worker-local labels |
| `finding_package` | `{finding_package_id, sha256}`, which must match the review handoff's finding package of that claim |
| `evidence_refs` | the evidence the claim rests on |

A handoff without the required field is an integrity failure in the strict shared `/3` reader;
older frozen runs are not upgraded implicitly. An empty accepted array means nothing to document. A field
that does not match the documented shape, or a candidate that disagrees with the verified finding package, is an
integrity failure.

## Steps

The central configuration must define exactly this topology:

```text
load.verify_inputs -> plan.briefs -> write.poc_writer -> validate.policy -> compile.build_check -> package.files -> publish.publish_handoff
```

1. **`load.verify_inputs`** re-verifies the accepted review directly with the shared reader and reads
   `poc_candidates`. It keeps those in the [filtered issue stream](../architecture/filtered-issue-stream.md), one
   per claim. Confirmed claims are attempted first, in claim-id order, all of them with
   `max_candidates = "all"`. Beyond an integer the rest are named in the gap `candidate_bound_reached` and count as
   waiting in the summary's `work_accounting`.
2. **`plan.briefs`** decides what can be attempted and builds each brief from the finding package, the `poc_basis` with
   its entity identities resolved in the labelled package view, the declarations at the sink, the safe build facts of the
   translation unit that contains the sink and the closed limits the validators enforce. A candidate that cannot be
   attempted gets its terminal status here: a judge verdict outside `accepted_judge_verdicts` or a sink in a file that no
   accepted native build compiled is `not_applicable`; a `poc_basis` without an entry, a path or a trigger, a package
   that names no sink function, or identities that do not resolve is `insufficient_evidence`.
   Lookup continues past accepted workspaces that contain the same source but did not compile it.
   The complete canonical JSON brief (including declarations, source, gaps and its terminating newline)
   must fit `brief.max_brief_bytes`. If not everything fits, the room is filled in this order:
   - the declarations of the sink and the layouts they name;
   - the compiled facts and the Lean counterexample;
   - the places on the call path, taken from both ends of the path, so that a cut is in its middle;
   - the other prototypes, then the other layouts.

   What is left out is counted and named in the brief's `gaps` and first in the candidate's gaps. Only if not even
   one place and one declaration fit beside the rest of the brief does planning record `brief_byte_bound_exceeded` as
   `insufficient_evidence`; it then commissions no writer and publishes no brief. The writer independently rechecks
   the size before consumption.
3. **`write.poc_writer`** runs the model (below).
4. **`validate.policy`** assembles the file, runs the textual checks and then the AST validators in the build image.
5. **`compile.build_check`** runs the compile check only when configured. Otherwise validated
   source is `artifact_generated` with the explicit compile-check-disabled qualification.
6. **`package.files`** writes new attempt-owned `candidates/<claim-id>/` directories and refuses an existing candidate directory.
7. **`publish.publish_handoff`** rehashes all captured review bindings, rejects changed accepted-review pointers,
   validates and publishes `poc-generation/2` and handoff `/2`.

### The writer

The role `poc_writer` and its runtime skill `poc-writer` (`pipeline/skills/poc-writer/SKILL.md`, loadable only by this
job through `guidance.skills.load_runtime_skill`; worked examples and non-examples are in the skill) are sent with the
shared governing rules, hash-pinned under `runs/<run-id>/data/guidance/<bundle-sha256>/`. The model is granted no
tools. The transport, turn schema (`worker-turn/1`) and recording are the review cells'. Turn-1 `task_input` explicitly
discloses both `capability_limits` (`min_requests_per_turn`, `max_requests_per_turn`, `max_window_lines`,
`max_declaration_rows`, `max_declaration_name_chars`, `max_harness_bytes`) and `bounds` (`max_text_chars`,
`max_list_items`, `max_includes`, `max_functions`, `max_function_lines`, `max_file_bytes`). The application answers two
retrieval requests in process from the hash-verified accepted workspace: `read_source` (a window of at most
`bounds.max_window_lines` lines, default `240`, of a file the build compiled, under the sink's include path) and
`find_declaration` (up to `bounds.max_declaration_rows` prototype and type rows in the project's headers). A denied
request returns its code and the corrected shape and costs one query; the second identical denial ends the attempt.
Both retrieval paths read bounded bytes from manifest-listed files and verify their accepted SHA-256
before decoding text. Symlinked files or path components, missing files and changed bytes fail integrity;
they never fall back to a mutable target or another run. Headers remain limited to the selected
translation unit's include/source directories.

The answer is the compact shape of design section 5.2 or a **decline** with a status the writer may choose
(`insufficient_evidence`, `not_applicable`, `unsafe_to_attempt`). Schema errors and non-security output size/count
overflows (`prebuild_answer_errors`: `max_text_chars`, `max_list_items`, `max_includes`, `max_function_lines`,
`max_file_bytes`, `max_harness_bytes`) are repaired up to `retry.max_attempts` attempts when
`retry.retry_on_invalid_output` is enabled. Security and structural validator verdicts are never repaired: the schema
bounds names loosely so that a function named `main`, preprocessor tokens, non-ASCII bytes or disallowed AST constructs
reach `validate.policy` instead of being "fixed" by the writer. A writer that produces no usable answer leaves the
candidate `insufficient_evidence` (`writer_*` reason). Per-candidate receipts under the attempt's `write` step hold
hashes, counts and the validated answer, never prompts.

### The validators

All of them are deterministic and fail closed; any violation is `policy_denied`.

- **Textual** (`source.py`): function names are `poc_<lowercase words>`, not `main` or another entry point; sizes and
  lines per function and per file; ASCII only; **no `#` or `%:` anywhere in a function body** (includes are listed and
  generated by the application, so a comment cannot hide a directive), no `_Pragma`, no assembler keyword; each include is
  an allowed standard header or a project header that resolves on the sink translation unit's include path inside the
  accepted workspace; no more than `bounds.max_includes`.
- **AST** (`policy.py`, over the reduced clang JSON AST): exactly the two named functions are defined at file scope and
  nothing else (no `main`, no second entry point, no variable, helper, namespace or type); each is `void f()`; every node
  kind must be on a closed list (so inline assembly, a lambda, `goto`, `while`, `do`, a range-for and an exception throw
  are refused); a `for` loop must count a local integer to a literal bound within `max_loop_iterations`; a function never
  references itself or the other PoC function; every function and variable referenced must be on the closed
  `call_allowlist` (**the allowlist wins over the denylist**; a name on neither is refused as unlisted, and a name on the
  denylist is reported by its category: process, shell, network, dynamic loading, file system, environment, control), or be
  the sink or a function on the brief's call path (`project_calls`); no indirect calls; every type declared, cast or
  constructed is a builtin, a project type or on `type_allowlist` (this is what refuses `std::ifstream`); array sizes and
  `new[]` sizes are constants within `max_array_elements`; string literals carry no URL, network address, absolute or
  `..` path, or secret-looking text; both functions call the sink (matched on the qualified name from the AST, not by text
  search). Only a resolved callee of an actual free, member or operator call counts: declarations, comments, name
  strings, address/reference expressions and unevaluated operands such as `sizeof` do not satisfy the call requirement.
  The test function carries every supported numeric trigger value of the brief (`greater than 16` needs a literal or
  array size above 16 in that function); a signed literal contributes its signed value, not also its positive operand.
- Loop counts use the initial value, signed nonzero step, comparison direction and inclusive/exclusive endpoint.
  `!=` requires an exactly reachable endpoint; nested counts respect the same configured cap. Counter writes, address
  escape or reference aliasing in the body, unsupported conversions, missing loop parts and unproven overflow are
  refused. Since the reduced AST has no target integer-width metadata, the proof uses the portable minimum range of
  the declared/desugared builtin integer type, including the final step before the failed condition. Unknown types
  cannot establish a bound. This intentionally rejects some loops that a target-specific analysis could prove safe.
  Unary signs and integral conversions preserve the AST's result type: `-1u` is an unproven unsigned wrap, not
  mathematical `-1`, even when subsequently converted to `long long`. Such a value cannot establish a loop bound
  or certify a negative trigger; the operand is not substituted as evidence. Representable signed conversions
  and unsigned negation of zero remain supported without guessing a target width.
- Numeric constraints support signed decimal (including leading zeros, e.g. `08`) and explicit hexadecimal integers,
  simple comparisons and inclusive `between` ranges. Non-numeric, fractional, malformed, compound, negated or reversed
  constraints remain in the validation record's `unchecked_triggers`, rather than being partially parsed or crashing
  validation. Literal presence is not a dataflow or runtime proof that a particular argument meets the trigger.
  Integer constants are otherwise not bounded, because integer-overflow triggers need large values.

Before native AST validation, `static_compile_check.py` emits the bounded
`poc-compile-check/2` record retained as `static_check` in protected compile records. It checks
lexical structure, declared test entrypoints, target-symbol text, oracle/control patterns and
prohibited primitives; only its Python branch uses an actual language parser. Its multi-language
helper does not commission additional native build lanes. A lexical pass leaves non-Python
syntax unverified, and never establishes compilation, symbol resolution or runtime reproduction.

The native AST is the reduction of `clang -fsyntax-only -Xclang -ast-dump=json`: for a translation unit that includes
`<string>` the dump is tens of megabytes, so `ast_reduce.py` (stdlib only, copied into the scratch workspace) runs inside
the build image around the compiler and returns only the PoC file's nodes, the identity of everything they reference
(qualified name, kind, file) and the project's own declarations. `policy.check_ast` is a pure function of that document;
its tests run on documents recorded once from the local build image
(`tests/fixtures/poc_generation/record_ast.py`).
Replay retains both attached and separated macro definitions/undefinitions (`-DFEATURE=1` or
`-D FEATURE=1`, `-UOLD` or `-U OLD`); malformed or missing operands cannot silently change the parse context.

### The compile check

This offline C/C++ object and sanitizer replay is enabled by default in the shipped configuration
(`build.compile_check = true`). Setting `build.compile_check = false` still parses the generated
function with Clang in the build image and records `artifact_generated` (not compile or runtime
verification). The steps below describe `build.compile_check = true`.

`build.workspace_file_limit` bounds the number of files in the accepted workspace copy. Its size has no limit of its
own. Before a copy starts, it reserves its bytes in `runs/metadata/workspace-copies/<disk>/`; copies of all workers,
jobs and runs on the same disk count against its free space there. A copy that fits only without the copies already
under way waits until they are removed (`WORKSPACE_COPY_WAITS_FOR_DISK` once, with the byte counts). It is refused
only when it would not fit with no other copy present. The reservation is a held lock file, so a process that dies
gives its room back. The check sees the free space of the file system that holds `runs/`. A drive below it, such as
the Windows drive that stores a WSL disk image, counts only [when it is configured](#the-drive-below-a-wsl-disk).

A copy reads each accepted file once, compares its SHA-256 with the accepted manifest and writes the same bytes. The
sizes of an accepted workspace are measured once per build and job step. They only plan the copy; a file that changed
since then fails its hash. Files are copied in groups of up to 64 MiB, or the size of the largest file if that is
more, because threads that take many small files one by one block each other. How many threads copy or check
workspaces in one process follows the free processors and memory: at most half of the free processors, and always at
least one. Further copies wait in order for a free place, after they have reserved their room on the disk. There is no
setting for this.

`build.object_limit` admits one deterministic path-sorted prefix across object/static-library and
shared-library outputs, before chunking symbol-reader commands. Omitted outputs are counted explicitly.

Brief, validation (including unchecked-trigger caveats) and compile qualifications are deduplicated
into candidate coverage. For source-bearing candidates, the protected compile record retains all
qualifications and unchecked triggers; otherwise full details remain in the protected planning and
validation records. The existing ten-entry public gap bound uses an explicit additional-qualification
count when needed. Even a `compile_verified` candidate makes publication `COMPLETED_WITH_GAPS` when it has
qualifications. Compilation assurance never changes the finding state, establishes a verified
vulnerability, or implies runtime execution.

In a hash-verified scratch copy of the accepted build workspace (`steps/compile/.../scratch`,
[used again](#copies-are-used-again) by later candidates and removed at the end of the step), through the same `BuildContainerExecutor` the sanitizer job uses, with `--network none`:

1. `-fsyntax-only` with the project's own flags (the exact captured compiler argv of the sink's translation unit from the
   protected compile database, `-MD -MT -MF -o -c` and `-Werror` removed, the PoC file substituted);
2. `-c` with the project's flags plus `build.debug_flags` (`-g -O0`; the project's `-O` and `-g` are replaced);
3. `-c` again with `build.sanitizer_flags` (`-fsanitize=address,undefined -fno-omit-frame-pointer`);
4. `nm -P -u` of the plain object; `nm -P -g --defined-only` of the project's accepted objects and static libraries (and
   `-D` of its shared libraries); `nm -P -D --defined-only` of `build.runtime_libraries`. A required undefined symbol must be
   defined by the project, by a runtime library or begin with `build.runtime_symbol_prefixes` (`__asan_`, `__ubsan_`, ...).

None of these commands, nor the parse before them or the sandbox compiles, repeats an option that makes the
compiler load or run something the build supplied: plugins, configuration, specs and response files, `-mllvm`,
`-B` and `-wrapper`. `jobs/compiler_options.py` holds the list, which `job_cpp_compiled_analysis` also uses. The
compile record names each one under `dropped_compiler_options`, with macro values redacted. If a dropped option can
carry macros or include paths, the candidate also gets a gap saying that its code was checked without them.

The two objects are hashed and discarded. No derived command names a produced file, writes anything but an object file or
links; the tests assert this on every recorded argv.

#### Copies are used again

The next finding of the same accepted build gets the copy of an earlier one, so a step writes about one set of copies
per worker instead of one per finding. There are never more sets than findings at work. A copy is bound to the
accepted workspace, its manifest and file sizes, and the user of the build container.

The build container mounts the copy **writable** at `/workspace`: a compiler, or anything the build started, could
have changed any file there. A copy is therefore used again only if the finding ended normally, without a time limit
or a failed container, and all of this holds after its last container is gone:

1. Every accepted file has its accepted SHA-256. Remediation validation compares both trees in any case. PoC
   generation has no such check of its own and makes it here.
2. The files the finding changed are written again from the accepted source and read back with the accepted hash. The
   folder with the generated PoC is removed.
3. The tree is exactly the one that was made: the same names, and for each the same type, inode, link count, owner,
   mode, extended attributes, size and modification time. That covers extra files, links, empty folders and build
   output.

Otherwise the copy is deleted and `WORKSPACE_COPY_DISCARDED` names the reason. The finding keeps its result, and the
next one gets a fresh copy. Before a copy is used again, its state is compared once more, and so are inode, size,
modification and change time of every file of the accepted source. If the source changed, all of it is read and
checked again, and a changed file ends the job as before.

All copies are deleted at the end of the step, also after an error (`WORKSPACE_COPIES_REMOVED` counts the written,
reused and discarded sets). Each reservation names the folders of its copies. If a job is killed, the next step that
copies a workspace deletes the folders of holders that no longer run (`WORKSPACE_COPY_LEFTOVERS_REMOVED`). It leaves
folders alone that a living process uses, and copies made before this record existed.

#### The drive below a WSL disk

WSL keeps its Linux disk as one image file on a Windows drive. The image grows when Linux writes blocks it did not
have before, and does not shrink when files are deleted. The drive can fill up while Linux still reports free space,
and a container cannot see that: `statvfs` on its own folders describes the Linux disk. An empty folder of the drive,
mounted read-only, is enough, because Windows answers `statvfs` on such a mount with the free space of the drive
(measured with Docker in WSL 2: the same number of free bytes as Windows reports, in under 1 ms).

1. Create an empty folder on the drive and set `APPSEC_REVIEW_HOST_DISK=/mnt/d/<folder>` in `deploy/dagster/.env`.
   `lifecycle.py` then adds `compose.host-disk.yaml`, which mounts it at `/opt/appsec-host-disk`.
2. Name it in the host's [configuration overlay](inference-security-review.md#capacity-and-local-runs):

   ```toml
   [host_disk]
   folder = "/opt/appsec-host-disk"
   keep_free_mb = 20480
   ```

A new set of copies then also waits until it fits, together with the full size of every other set, into the free
space of the drive less `keep_free_mb`. Sets that are already written count too: Linux flushes written data to its
disk later, and the image grows only then, so the free space of the drive does not show whether a set is already in
it. A set that has made the image grow is therefore counted twice until it is deleted.

`keep_free_mb` thus decides how many findings run side by side. With `R` = free space of the drive − `keep_free_mb`
and `S` = size of one finding's set, `R / S` sets fit at once while the image does not grow, and `(R / S + 1) / 2` if
it grows by every set written (both rounded down). It is always at least one, and never more than the step's workers.
`R` is the value at that moment and falls with everything that makes the image grow.

This only makes findings wait: none is dropped or fails because of the drive. A finding always goes on when no other
holds copies, even if the drive then keeps less than `keep_free_mb`. A kept set is used again without waiting, unless
the finding needs sandbox copies besides it. If the folder is missing or the drive does not answer within 3 seconds,
its room is unknown, findings are copied for one at a time, and `HOST_DISK_ROOM_UNKNOWN` names the folder and the
reason. Without `[host_disk]` nothing changes.

## Statuses

| Status | Meaning |
| --- | --- |
| `compile_verified` | validators passed; the functions compile with the project's flags plain and under the sanitizers and every undefined symbol resolves |
| `compile_failed` | validators passed (or the code did not parse) but the generated code does not build, or needs a symbol nothing defines. This **does not contradict the finding** |
| `artifact_generated` | source was generated without compile verification: the compile check was explicitly disabled, the build image/accepted workspace was unavailable, or no accepted object/runtime library could be read (a named qualification/gap) |
| `policy_denied` | a deterministic validator refused it; the source is kept as data and was not compiled |
| `insufficient_evidence` | no usable `poc_basis`, no known sink function, or the writer produced no usable answer |
| `not_applicable` | the judge verdict is not configured for PoC generation, or no accepted native build compiled the sink's file (not C/C++, or a failed build) |
| `unsafe_to_attempt` | the writer declined because a safe in-memory demonstration is not possible |

## Outputs

Under the attempt's `out/poc_reproducers/` publication inside `runs/<run-id>/jobs/job_poc_generation/default/attempt_<NNNN>/` (linked via `current -> attempt_<NNNN>`, with per-step scratch and receipts under `attempt_<NNNN>/package/files/candidates/<claim-id>/`; emitted
only for a candidate with a source: `compile_verified`, `compile_failed`,
`artifact_generated`, `policy_denied`):

| File | Contents |
| --- | --- |
| `poc_<name>.cpp` (`.c` for C) | the banner, the generated includes, the test function and the negative control, stored verbatim as data |
| `compile.json` | status, the policy verdict and violations, every command (classified, never raw argv), exit codes, diagnostics, object hashes and the symbol check ([`compile-record.schema.json`](../schemas/poc-generation/compile-record.schema.json)) |
| `README.md` | what it shows, where to add it, setup, breakpoints, the expected observation, the writer's notes and limitations; model text is in code spans or fenced blocks that cannot be closed from inside |
| `provenance.json` | hashes of the poc_basis, brief, review package, source, settings, guidance bundle and writer receipt, the model, the upstream handoffs, the build unit, workspace manifest and image ([`provenance.schema.json`](../schemas/poc-generation/provenance.schema.json)) |

If the writer's test-function name fails the complete `poc_<lowercase words>` name policy, its source is stored as
`poc_refused.cpp` (`poc_refused.c` for C). The original answer/name stays in the protected records and developer
description; the source bytes and their hash are unchanged. A rejected name therefore remains a `policy_denied`
candidate, not an invalid artifact path that prevents publishing the other candidates.

The handoff (`appsec-review/poc-generation-handoff/2`, summary [`poc-generation.schema.json`](../schemas/poc-generation/poc-generation.schema.json))
lists **every** attempted candidate with its status, reason, a description of at most 300 characters, the function names,
the four file references and the brief and writer-receipt references (each with its SHA-256). Statuses other than
`compile_verified` and `not_applicable` are named gaps, so the job finishes `COMPLETED_WITH_GAPS`. Datasets declare every
file (`poc_generation_summary` artifact-only/internal; `poc_writer_cells` and `poc_reproducers`
protected/sensitive), and the input matrix names the job as the producer of `poc_generation`.
Summary, candidate and provenance `/2` records carry `execution: not_performed_by_policy`,
`runtime_verified: false`, `result_id: null`. Every accepted review candidate is either a terminal
row or an exact `omitted_claims` entry; the gate verifies that partition, status counts, basis,
finding binding, upstream review/build identity and nested receipts. Retries never replace files
bound by an earlier accepted attempt.

## Settings

`[jobs.job_poc_generation.settings]` defines exactly these keys (the central configuration documents them):

| Key | Meaning |
| --- | --- |
| `enabled` | membership in the automatic graph; `true` for new configurations |
| `workers` | validations and compile checks at the same time; the [shared dispatcher](job-tuning.md#how-many-calls-and-workers-run-at-once) decides how many writers run |
| `max_candidates` | candidates attempted per run: `"all"` or a positive integer |
| `accepted_judge_verdicts` | verdicts a candidate may carry; `["red_correct", "not_convened", "partly", "unresolved"]` |
| `models.<profile>`, `roles.poc_writer.model_profile` | provider, model, reasoning, token, query, turn and timeout limits of the writer |
| `retry` | `max_attempts` and which failures are retried |
| `bounds` | lines, bytes, includes, function count (`max_functions`), list items, text characters, string literals, loop iterations, array elements, violations, per-turn retrieval request bounds, source window lines, declaration rows/name length and harness byte budget |
| `policy` | `allowed_std_headers`, `project_header_suffixes`, `project_calls`, `call_allowlist`, `type_allowlist`, `call_denylist.<category>` |
| `build` | `compile_check` (shipped `true`), command timeout and output bytes, workspace file and byte bounds, `ast_compilers`, `debug_flags`, `sanitizer_flags`, `runtime_libraries`, `runtime_symbol_prefixes`, `object_limit`, `scratch_directory` |
| `brief` | the package view and brief byte bounds, source lines, type declarations and declaration lines |

The shipped writer profile uses the model the rest of the pipeline already depends on, so enabling the job adds no model
to the preflight. Change `models.default` (or add a profile and point `roles.poc_writer` at it) for a stronger writer.
`settings_sha256` in each provenance file covers the validator policy, the build settings and the writer profile.

## Process telemetry

`POC_GENERATION_INPUTS_VERIFIED`, `POC_WRITER_COMPLETED`, `POC_COMPILE_CHECKED`,
`WORKSPACE_COPY_WAITS_FOR_DISK` and `POC_GENERATION_PUBLISHED` record bounded candidate/omission/outcome counts, policy/build failures,
duration where emitted and nonexecution. `WORKSPACE_COPY_DISCARDED`, `WORKSPACE_COPIES_REMOVED`,
`WORKSPACE_COPY_LEFTOVERS_REMOVED` and `HOST_DISK_ROOM_UNKNOWN` describe the workspace copies. `completion.lanes.poc_generation` retains all seven
real statuses; source/functions/prompts/diagnostics do not become event payloads. Stage/retry
work is not the number of unique accepted candidates, and missing model usage is not zero.
See [metrics operations](metrics.md).

## What the job never does

- It never links, loads or runs the PoC or anything it compiled; when compile replay is enabled,
  its two object files are hashed and discarded. Generated source and protected records are retained separately.
- It never reads the target tree; the source copy is the run's accepted build workspace, re-hashed file by file.
- It never gives the build container a network (`--network none`).
- It never copies repository guidance, target guidance, development skills or continuation prompts into a prompt.
- It never repairs its way past a validator, never sets a claim state or score, and never reads `compile_failed` as
  evidence against a finding.
- It stores model output and PoC source verbatim as data only.


## Tuning and whole-job recovery: `job_poc_generation`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `[global] turn_limits.max_requests_per_turn` | `24` | coverage | 1..100; >=min_requests_per_turn |
| `[global] turn_limits.max_window_lines` | `240` | coverage | 10..2000 |
| `[global] turn_limits.min_requests_per_turn` | `1` | coverage | 1..100; <=max_requests_per_turn |
| `settings.bounds.max_array_elements` | `65536` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_declaration_name_chars` | `256` | coverage | 16..512; exact parser/cross-field bounds† |
| `settings.bounds.max_declaration_rows` | `16` | coverage | 1..2000; exact parser/cross-field bounds† |
| `settings.bounds.max_file_bytes` | `16384` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_function_lines` | `80` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_functions` | `4` | coverage | 1..16; exact parser/cross-field bounds† |
| `settings.bounds.max_harness_bytes` | `49152` | coverage | 4096..4194304; exact parser/cross-field bounds† |
| `settings.bounds.max_includes` | `12` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_list_items` | `24` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_loop_iterations` | `4096` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_requests_per_turn` | `16` | coverage | 1..100; >=min_requests_per_turn |
| `settings.bounds.max_string_literal_bytes` | `256` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_text_chars` | `4000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_violations` | `50` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_window_lines` | `240` | coverage | 10..2000; exact parser/cross-field bounds† |
| `settings.bounds.min_requests_per_turn` | `1` | coverage | 1..100; <=max_requests_per_turn |
| `settings.brief.declaration_lines` | `30` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.brief.max_brief_bytes` | `131072` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.brief.max_source_files` | `64` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.brief.view_bytes` | `49152` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.brief.view_source_lines` | `160` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.brief.view_type_declarations` | `6` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.build.command_timeout_seconds` | `"quick_tool"` (300) | execution | a [shared timeout](job-tuning.md#shared-timeouts) or a positive integer; exact parser/cross-field bounds† |
| `settings.build.object_limit` | `512` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.build.output_bytes` | `8388608` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.build.workspace_file_limit` | `20000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_candidates` | `"all"` | coverage | `"all"` or a positive integer; exact parser/cross-field bounds† |
| `settings.models.default.max_input_tokens` | `32000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.models.default.max_output_tokens` | `8000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.models.default.max_queries` | `8` | coverage | integer >=0; exact parser/cross-field bounds† |
| `settings.models.default.max_turns` | `6` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.models.default.timeout_seconds` | `"quick_model"` (900) | coverage | a [shared timeout](job-tuning.md#shared-timeouts) or a positive integer; exact parser/cross-field bounds† |
| `settings.retry.max_attempts` | `2` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.retry.retry_on_timeout` | `true` | coverage | true or false; existing retry validation |
| `settings.workers` | `10` | execution | positive integer; exact parser/cross-field bounds† |
| `settings.retry.retry_on_provider_error` | `true` | coverage | true/false; maximum attempts and deadline still apply |
| `settings.retry.retry_on_invalid_output` | `true` | coverage | true/false; maximum attempts and deadline still apply |

† The [executing job/parser](../../src/appsec_review/jobs/job_poc_generation/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `settings.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.models.default.provider` | Model/provider/reasoning or minimum thinking contract changes the reasoning method, not its execution ceiling. |
| `settings.models.default.model` | Model/provider/reasoning or minimum thinking contract changes the reasoning method, not its execution ceiling. |
| `settings.models.default.reasoning` | Model/provider/reasoning or minimum thinking contract changes the reasoning method, not its execution ceiling. |
| `settings.build.compile_check` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `steps.load.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.plan.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.write.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.validate.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.compile.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.package.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.publish.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
