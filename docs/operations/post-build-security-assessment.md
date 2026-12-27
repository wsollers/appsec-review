---
title: "Post-build security assessment"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_cpp_compiled_analysis", "job_language_build", "job_post_build_security_assessment"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Post-build security assessment

The `post_build_security_assessment` Dagster job consumes the accepted
`job_cpp_compiled_analysis` handoff and, for the binaries of every other build family, the accepted
`job_language_build` handoff (see "Binaries of every build family" below). In `wave1_review` it is
ordered after compilation and compiled analysis. Static evidence collection is a sibling branch; CodeQL and OWASP wait for the accepted
post-build handoff.

## What it retains

For every accepted native build action, the job consumes the exact protected argv set retained by
`job_language_build` in that build unit's `out/build_workspaces/<lane>-<attempt-id>/protected-commands/`. Legacy
fixtures without that receipt use a local protected fallback. These files are run-owned and
restricted to the creating account where the host supports file modes. Retrieval and telemetry receive only a
bounded redacted form. The record binds run, target snapshot, project, build root, configuration,
action and compile-unit identities, tool/image identity, working directory, sanitized environment
facts, inputs, outputs and hashes, timing/status when observable, and the producing job/task.
Producing and linked-input relationships require unique full paths resolved against the captured
working directory and accepted workspace-to-case mapping. Basenames, suffix matches and a
`link.txt` file's parent directory do not establish that relationship. Missing or ambiguous
attribution stays a gap. A rejected catalog hash is excluded from subsequent discovery too.

Per project, the job's task directories under the attempt hold `build-command-provenance.json`
(`appsec-review/build-command-provenance/1`) and `binary-inspections.json`
(`appsec-review/binary-inspection-set/1`, whose `records` are `appsec-review/binary-inspection/1`).

Do not copy protected command artifacts into tickets, logs, prompts, or MCP responses. They may
contain credentials passed by a target build. Central events intentionally contain identities and
counts only.

## Deterministic and inferential assessment

Produced ELF, PE/COFF, Mach-O, archive, object, LLVM bitcode, debug, and link-map candidates are
read as data; target binaries are never loaded or executed. Alongside the built-in header parsers,
[`peelf_dissection.py`](../../src/appsec_review/jobs/job_post_build_security_assessment/peelf_dissection.py)
invokes the pinned [`tool-exe-viewer`](../../containers/tools/exe-viewer/README.md) (`peelf_viewer`
v1.1.0) image in `--headless` mode (`--network none`, read-only `/target`) over first-party binary
outputs to harvest `--clr` (.NET ECMA-335 metadata and P/Invoke native import bindings), `--rtti`
(MSVC and Itanium C++ classes and vtables), `--trace-to` (`peelf_trace/1` shortest entry-to-sink
call chains with dominating branch guards), and `--dissect` (`peelf_dissection/1` per-function
stack frame bytes, stack canary presence, local buffer frame offsets, and CFG guard summaries,
skipping compiler/STL boilerplate). Dissected functions are indexed into `build_security` shards as
`BINARY_FUNCTION` (`asr:binary_function:<sha256>`) entities and surfaced downstream as `M*` rows in
`PackageView`, `module_binary_dissection` in Independent Review Club Turn-1 context,
`compiled_functions` in `PocBrief`, `compiled_binary_facts` in remediation planning, and automatic
`binary-evidence` skill attachment. Up to eight binaries per case are dissected, those with symbol
files beside them first, and a case stops after eight failures. Each viewer run has a 4 GiB memory
limit, set on the run itself, not in the tool catalog. When the viewer cannot process a symbol file
it is run again without it, and a symbol file over 170 MiB is not given to the viewer; a failed or
symbol-less dissection is a named gap on that binary, and binaries left undissected after the
failure limit are a named gap on the case.

The audit, sink-trace, and function passes can fail separately. A sink-trace or function pass that
runs out of memory, time, or output space, or crashes, is repeated once without the symbol file, and
the passes after it also run without it. If there is still no result, the summary is kept and its
`gaps` field, like the gap on the binary, names the pass whose results are missing. Read an empty
`functions` or `sink_traces` as a clean result only when `gaps` is absent. A pass that ends with exit
code 1, as it does when no requested symbol resolves, is a gap too but is not repeated.

The build configuration on actions, binaries, checks, and observations is the one that the accepted
build receipt records: the admitted Windows MSVC configuration, or the one that the recipe or the
Windows build-script command line states. It is `unknown` when the receipt states none, for example
when a Windows build script sets it internally, or when its commands name different ones.

A Linux native build reaches this job through the C/C++ lane with its captured compile flags. That
lane cannot replay a Windows build, so a successful Windows native build is inspected from its
produced PE files instead, without requested-versus-actual flag checks. A successful Windows build
that left no binary to inspect is a named gap.

The built-in bounded parsers extract
the facts they can prove and name gaps for facts that require unavailable pinned tooling. Rules are
selected by compiler, platform, artifact kind, configuration, and observed capability. Unknown or
irrelevant properties are respectively `UNKNOWN` or `NOT_APPLICABLE`, never `PASS`.
Supported compiler options are evaluated in order, including disabling overrides and FORTIFY
macro undefines; unexpanded response files, including linker-forwarded `-Wl,@file` and
`-Xlinker @file` operands, leave flag posture unknown and retain a provenance gap. Compiler aliases (`cc`,
`c++`, `cl`) and direct ccache/sccache/distcc wrappers retain compile checks. Requested-versus-actual
link checks use only the uniquely resolved producing linker/driver, not flags from unrelated
artifacts or compile actions. PE32 high-entropy VA is not applicable; Mach-O magic takes priority
over an `.o` suffix; incomplete ELF tables retain partial facts and explicit unknowns. If truncated
ELF headers prevent linked-image classification, PIE/RELRO/NOW remain `UNKNOWN`, not inapplicable.

Inference is disabled by default in `dev` and enabled in production profiles such as
`copilot-prod-hybrid` (`gpt-6.3-astra`). When a model client is centrally configured and injected,
`_compact_inference_request` bounds the structured normalized flags, topology, deterministic
results, and inspected/dissected facts to fit the configured input budget, while Python-local
`WireCodec` (`src/appsec_review/inference/wire_codec.py`) compacts 64-hex `build_action_id` (`A*`),
`compile_unit_id` (`CU*`), `artifact_id` (`B*`), and `sha256` (`S*`) identifiers over the wire and
reconstitutes canonical IDs before validation—recording raw versus submitted
action/artifact/check/gap counts and emitting structured compaction gaps for any omitted items
rather than failing the unit or silently dropping evidence.
Every proposed observation must cite the selected deterministic check's complete resolving evidence
set (action/compile-unit and artifact/hash aliases are resolved across single- or multi-scope
observations without crossing unrelated subjects, and payloads under budget avoid false compaction
notices).
The selected scope is retained. The validator confirms it only
when deterministic evidence is failing, refutes it when deterministic evidence passes, and leaves
unknown evidence unvalidated. Provider failures and budget overflow complete with explicit gaps.
The model must answer with an `appsec-review/build-security-inference-proposal/1` object; the
validated outcome is written to `inference-results.json` (`appsec-review/build-security-inference/1`).
The request includes the closed response schema: `schema` and `observations` are required,
unknown/error fields are rejected, and claim/check/scope/evidence types are not coerced.
Malformed top-level replies use the existing bounded retries and exhaust to a named gap, never
successful empty coverage.

Blocked upstream cases still publish hash-bound empty stage documents. A case without build
actions or binary artifacts makes no model call and records the missing-evidence reason. Actual
model requests use the registered `post_build` worker and shared bounded execution/retry transport;
see [the canonical model and acceptance boundary](job_post_build_security_assessment.md).
Its confirmation label compares a known deterministic check; it is not independent proof of
every statement in a model claim.

## Binaries of every build family

`load.accepted_cpp_build` loads two kinds of case:

- C/C++ cases from `job_cpp_compiled_analysis`. These are native units, plus mixed units
  (node-gyp, phpize, setuptools, clang `--target=wasm32`) whose own family build captured compiles
  of their `native_components`.
- Family cases (`family-<build-unit-id>`) from the accepted `job_language_build` receipts. These
  cover every other successful build that produced an ELF, PE/COFF or Mach-O file: Go and Rust
  executables, .NET native AOT output, and the binary members (`.so`, `.pyd`, `.dylib`, `.dll`,
  `.node`) of wheels.
  - Wheel members are extracted with a bounded archive reader into the task directory. They are
    inspected with the same `inspect_binary` parser, and each records its archive and member name.
  - WebAssembly modules are not ELF/PE/Mach-O and are not inspected here.
  - A missing language-build handoff is a named load gap.

Family selection reads the typed build outcome rather than requiring a clean receipt:
`built` / `COMPLETED_WITH_GAPS` products remain eligible after workspace-manifest and artifact
integrity validation. Original receipt gaps flow through load and family provenance; a case is
not relabeled clean, nor given exact command relationships. Failed/not-run and inconsistent
receipts remain excluded, and rejected artifacts never become inspection candidates. The
C/C++ catalog status checks remain catalog-readiness checks, not language-build outcome tests.

Family cases have no captured C flags. Their checks follow the typed table in
`job_post_build_security_assessment/hardening.py` (`build-security-family-expectations/1`). Each
entry is one of three values:

- `required`: the observed value decides PASS or FAIL.
- `not_offered`: the toolchain does not provide the protection by default.
- `unknown`: no documented default is known.

Both `not_offered` and `unknown` make the check `NOT_APPLICABLE` with the documented reason and
source, never a PASS and never a finding. Each such check carries an `expectation` object with the
family, the value and the source.

Summary of the table:

| Family | Required | Not offered by default |
| --- | --- | --- |
| Go (linux/amd64) | non-executable stack | PIE (needs `-buildmode=pie`), RELRO, immediate binding, CET, stack canary, FORTIFY |
| Rust (x86_64-unknown-linux-gnu) | PIE, full RELRO, immediate binding, non-executable stack | stack protector, CET, FORTIFY |
| .NET native AOT | PE `/DYNAMICBASE`, `/NXCOMPAT`, `/HIGHENTROPYVA` (PE32+ only) | `/GS`, SafeSEH (64-bit) |

For .NET native AOT, ELF defaults and Control Flow Guard are `unknown`. A family with no table
(`unknown_family` in `hardening.py`: Python, PHP, Node, Java or WebAssembly units that produced a
binary without captured compiles) makes every check `NOT_APPLICABLE` with the reason that no
documented default exists; Node, Python, PHP and WebAssembly units that did capture compile
actions are assessed flag-driven like native units (`_FLAG_DRIVEN_FAMILIES` in `assessment.py`).
`family_build_cases` admits artifacts with ELF, PE or Mach-O magic, except managed .NET
assemblies: a PE image with a CLR runtime header (data directory 14) carries IL, not native code,
so only native AOT output is judged by the .NET native AOT table (`_is_managed_pe`).

Native and mixed units keep the requested-versus-actual checks driven by their captured compile and
link flags. The pinned `nm`/`readelf` cross-check comes from the C/C++ lane's binary branch. Family
cases do not have it, so an ELF family artifact keeps the named gap that the pinned observation was
unavailable.

## Retrieval and resume

Each dynamically discovered build unit publishes an immutable `build_security` shard. Query through
`query_build_security` with one or more exact scopes: `project`, `build_root`, `build_action`,
`configuration`, `compile_unit`, `linked_artifact`, `producer`, or `shard`. The shard fingerprint
binds its command/binary closure, verified content hashes of all four stage documents, family
selection, model settings and target/upstream identities. The shard is written to the attempt's own
`out/build_security/`, so an existing shard is reused only within that attempt. A new attempt builds
its shards again. Changed model responses, deterministic results, provenance or inspection facts
produce a new shard without changing the prior one. Indexing
rejects an in-memory stage result that differs from its referenced document. Oversized binaries
remain indexable unsupported records with a byte-bound gap.

Inspect `data/logs/pipeline.jsonl` for job/step/task lifecycle events,
`BUILD_COMMAND_PROVENANCE_CAPTURED`, `BUILD_ARTIFACTS_INSPECTED`,
`BUILD_SECURITY_CHECKS_COMPLETED`, model-call spans, validation counts, shard publication,
resumption, truncation, and gaps. The file is process-safe and crash-recovers a torn final record.

## Acceptance

Unit and synthetic fixture coverage validates dynamic enumeration, redaction, formats, rules,
inference validation, index scopes, fingerprints, telemetry contracts, and DAG topology. Current
live generic-build acceptance requires the exact verification evidence named in the deployment
guide; historical fixed-case acceptance does not establish health at the current source boundary.

Exact per-command timings and linker actions remain named gaps when the build system emits only a
compile database and no link command file. Model inference was disabled in the previously recorded live run as centrally
configured; deterministic inspection and checks were exercised.


## Tuning and whole-job recovery: `job_post_build_security_assessment`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.model.max_input_tokens` | `32000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.model.max_output_tokens` | `8000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.model.retries` | `1` | coverage | integer >=0; exact parser/cross-field bounds† |
| `settings.model.timeout_seconds` | `120` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.model.enabled` | `false` | coverage | `true` or `false` |
| `settings.bounds.max_observations` | `200` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_evidence_ids` | `32` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_controls` | `32` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_summary_chars` | `16384` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_rationale_chars` | `4000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_limitation_items` | `64` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_limitation_chars` | `1024` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_prompt_actions` | `400` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_prompt_artifacts` | `400` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_prompt_checks` | `1000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_prompt_gaps` | `200` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.bounds.max_prompt_notes` | `200` | coverage | positive integer; exact parser/cross-field bounds† |

† The [executing job/parser](../../src/appsec_review/jobs/job_post_build_security_assessment/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `settings.model.provider` | Model/provider/reasoning or minimum thinking contract changes the reasoning method, not its execution ceiling. |
| `settings.model.model` | Model/provider/reasoning or minimum thinking contract changes the reasoning method, not its execution ceiling. |
| `settings.model.reasoning` | Model/provider/reasoning or minimum thinking contract changes the reasoning method, not its execution ceiling. |
| `steps.load.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.provenance.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.inspection.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.deterministic.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.inference.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.index.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.publication.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
