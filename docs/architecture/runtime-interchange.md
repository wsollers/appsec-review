---
title: "Runtime interchange"
kind: "architecture"
subsystem: "runtime interchange"
status: "current"
jobs: []
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Runtime interchange

## As built today

The immutable directory runtime (`appsec-review/immutable-directory/1`, `T-5275`) gives all 51
registered jobs first-class Python `Artifact` contracts, write-once attempt directories, bounded
`<16 KB` `status.json` summaries (`appsec-review/instance-status/1`), streaming `gaps.jsonl` logs
(`appsec-review/producer-gap/1`), and atomic `current -> attempt_<NNNN>` publication flips. Direct
`GraphRunner` and Dagster share the registry and contract-derived topology; their concurrency
differs, not the meaning of a completed `current` instance. [Jobs and runtime](jobs-and-runtime.md)
owns execution and resume mechanics. [Generated inventory](../generated/inventory.json) projects
registered jobs and `appsec-review/job-contract/2` declarations from live `Job` objects.

Run-wide state lives under `runs/<run_id>/run.json` (`appsec-review/run-metadata/1`),
`data/configuration/` (immutable resolved config snapshot), `data/guidance/<bundle-sha256>/`
(hash-pinned worker guidance bundles), and `data/logs/` (`pipeline.jsonl`,
`cyber-filter-rejections/`, telemetry). Every job instance writes inside
`runs/<run_id>/jobs/<job_id>/<instance>/attempt_<NNNN>/` (with `<instance> = "default"` for
singleton jobs and per-scope slugs for multi-project/multi-language jobs), separating internal
`<task>/<step>/` forensics from published outputs under `out/<artifact_name>/`.

Producers declare `PRODUCES: tuple[Artifact, ...]` (`Job.produces`) and consumers import those exact
[`Artifact`](../../src/appsec_review/runtime/artifacts.py) objects from
[`jobs/artifacts.py`](../../src/appsec_review/jobs/artifacts.py) into `CONSUMES: tuple[Artifact, ...]`
(`Job.consumes`). [`runtime/registry.py`](../../src/appsec_review/runtime/registry.py) validates
producer/consumer membership at import/build time, and [`orchestration/topology.py`](../../src/appsec_review/orchestration/topology.py)
derives the DAG directly from `{a.job for a in job.consumes}` plus `schedule_after`. The
[job input contracts](job-input-contracts.md) page documents [`JobContext`](../../src/appsec_review/runtime/job.py)
producer helpers (`output_dir`, `output_file`, `write_json`, `open_sqlite_output`, `record_gap`)
and consumer helpers (`inputs`, `require_inputs`, `read_json_inputs`, `read_first_json`,
`iter_jsonl_inputs`, `sqlite_inputs`, `dir_inputs`, `upstream_statuses`, `iter_upstream_gaps`),
which read exclusively through `jobs/<job_id>/*/current/out/<artifact_name>/`.

On clean completion of an instance, [`JobRunner`](../../src/appsec_review/runtime/runner.py)
flushes `gaps.jsonl`, `fsync`s files and directories, seals published files read-only (`seal_tree`:
`chmod a-w`), writes `status.json` (`appsec-review/instance-status/1`), and atomically flips
`current -> attempt_<NNNN>` (`os.symlink` + `os.replace`). Failed retries write `status.json`
(`terminal_status: "FAILED"`) in the new attempt directory, leave prior `attempt_0001` untouched,
and never corrupt `current`. There is no `handoff.json`, no `latest.json`, no `data/shared/<job_id>/`,
no `read_receipts`, no recursive SHA-256 `tree_manifest` walk, and no `MAX_MANIFEST_BYTES` /
`MAX_REFERENCES` cap (`runtime/{consume,inputs,datasets,handoff,failure_replay,checkpoints,equivalence}.py`,
`storage/admission.py`, and all 51 `job_*/datasets.py` files are deleted).

Zero-copy `kind="dir"` clumps (`CODEQL_DATABASE` with `appsec-review/codeql-database-dir/1` in
`job_codeql_analysis`, `BUILD_WORKSPACES` in `job_language_build`, `PROBE_WORKSPACES` in
`job_project_build`, `SANITIZER_BUILD_WORKSPACES` in `job_sanitizer_build`, and `CPP_CASE_MATERIAL`
in `job_cpp_compiled_analysis`) pass immutable directories directly without `shutil.copytree`,
`database_file_limit`, or `database_bytes_limit`. CodeQL mounts `CODEQL_DATABASE` read-only
(`database_source`) with container-local writable cache overlays for SARIF and graph export queries.
Corpus-dropping caps (`max_files`, `max_units`, `max_artifacts`, `artifact_count_limit`,
`max_packages`) are removed in favor of streaming cursors and `job_target_catalog` disposition
partitioning (`FIRST_PARTY`, `THIRD_PARTY`, `GENERATED`, `TEST`).

The closed control vocabulary and `appsec-review/producer-gap/1` constructor live in
[`interchange.py`](../../src/appsec_review/interchange.py). The
[shared object store](../../src/appsec_review/storage/shared.py) retains content-addressed native
outputs (`data/shared/objects/<sha256>`) and permits canonical `jobs/<job_id>/<instance>/current`
symlinks while rejecting symlink escapes elsewhere. Accepted manifests (`appsec-review/retrieval-manifest/2`)
compose read-only SQLite shards (`appsec-review/retrieval-index/2`); see
[python and retrieval](python-and-retrieval.md) and [retrieval surfaces](retrieval-surfaces.md).

[`ResumePlanner`](../../src/appsec_review/runtime/resume.py) reuses completed instances whose
`current -> attempt_<NNNN>` has reusable `status.json` (`SUCCEEDED`, `COMPLETED_WITH_GAPS`, or
`NOT_APPLICABLE`, `retry_required == False`, matching `source_fingerprint`) and `claim.json`
(`appsec-review/attempt-claim/2`: matching `job_config_sha256`, `input_identity`, and
`upstream_attempts`). [`prepare_topological_restart`](../../src/appsec_review/runtime/repair.py)
unlinks `current` symlinks across a restarted job and its downstream closure (`appsec-review/immutable-directory/1`,
`appsec-review/immutable-worker/1`) while preserving historical `attempt_*` directories. In
explicitly selected `-dev` profiles only, `development.input_overrides` snapshots override inputs
into `<attempt>/inputs/development/`, marks `status.json` `development_tainted: true`, and blocks
`job_final_publication_gate`, `job_dossier_publication`, and `job_openvex_export` until a clean
rerun clears the taint.

## Decisions

| Date | Retained record | Current consequence |
|---|---|---|
| 2026-10-28 record | [Job interchange implementation record](../reviews/job-interchange-implementation.md) | Domain payloads remain domain-owned beneath shared validated control statuses and `producer-gap/1` records. |
| 2026-11-13 | [Documentation program](../tasks/2026-11-13-docs-program-prompt.md) | Static declaration, actual instance production, consumer reads, and evidence authority are documented separately. |
| 2026-12-05 | [Job input contracts](job-input-contracts.md) and [recovery runbook](../operations/recovery-repair.md) (`T-5275`) | First-class Python `Artifact` contracts, write-once `chmod a-w` attempt sealing + atomic `current -> attempt_<NNNN>` symlinks, streaming `gaps.jsonl`, zero-copy `kind="dir"` clumps, and unbounded AAA scale replace `handoff.json`, `latest.json`, `tree_manifest`, and per-job `datasets.py` files. |

## Named gaps

- [T-147](../TODO.md) owns incomplete declaration/task/publication bindings. Typed metadata must
  describe the payload and read boundary actually implemented.
- [T-157](../TODO.md) owns missing applicability/language declarations; matrix gaps are not
  runtime absence proofs.
- [T-159](../TODO.md) owns SVF module-level partial reasons that do not reach the root canonical
  outcome projection. The module rows remain present; this is an accounting boundary gap,
  not evidence that all SVF coverage was lost.
- [T-153 and T-156](../TODO.md) retain the paired warrant-policy evaluation, semantic-resolution
  and execution-coverage boundaries beyond T-150's implemented audit and T-152's opt-in warrant
  enforcement.
- [T-164](../TODO.md) owns construction-time validation of `IndexIdentity.producer["job"]` across
  synthetic test fixtures.
- [T-5001, T-5004 and T-5015](../TODO.md) own bounding `pipeline.jsonl` with streaming reporting
  consumers and narrowing OWASP declared inputs/reads.

## Jobs and pages

| Boundary | Current home |
|---|---|
| Every producer/consumer | [Canonical job pages](../operations/README.md), [inventory](../generated/inventory.json) |
| Python `Artifact` contracts and `JobContext` helpers | [Job input contracts](job-input-contracts.md) |
| Instance status, streaming gaps, and native-result provenance | [Job interchange](job-interchange.md) |
| Immutable manifest/query boundary | [Python and retrieval](python-and-retrieval.md), [retrieval surfaces](retrieval-surfaces.md) |
| Consolidating declared review datasets | [Review data indexing](../operations/job_review_data_indexing.md) |
| Restart and repair | [Jobs and runtime](jobs-and-runtime.md), [recovery runbook](../operations/recovery-repair.md) |

## Dataflow

```mermaid
flowchart TD
  declarations["Python Artifact contracts (PRODUCES / CONSUMES)"] --> registry["Registry validation + DAG projection"]
  devoverride["development.input_overrides (-dev profiles only)"] --> dispatch["JobRunner attempt dispatch (claim.json)"]
  nondev["Base config / overlays / non-dev profiles"] -. "override table refused" .-> rejected["Failed attempt status.json (current untouched)"]
  registry --> dispatch
  dispatch --> units["Instance execution in jobs/<job_id>/<instance>/attempt_<NNNN>/"]
  units --> out["out/<artifact_name>/ + streaming gaps.jsonl"]
  out --> seal["fsync + seal_tree (chmod a-w) + <16 KB status.json"]
  seal --> flip["Atomic symlink flip: current -> attempt_<NNNN>"]
  units -. "exception / terminal failure" .-> rejected
  flip -. "-dev override or tainted upstream" .-> taint["development_tainted=true propagated in -dev"]
  taint -. "blocked at gate / dossier / OpenVEX" .-> rejected
  taint -. "override removed + clean restart" .-> flip
  flip --> consumer["Downstream JobContext helpers (jobs/<job_id>/*/current/out/)"]
  consumer --> manifest["Retrieval manifest + read-only SQLite shards / zero-copy dir clumps"]
  flip --> resume["ResumePlanner reuse or prepare_topological_restart"]
```


### Operational configuration compatibility and attempt ownership

`config/operational.py` is the single exact-path declaration/comparison mechanism.
All 65 configured jobs are accounted for in their canonical job pages.
[Job tuning](../operations/job-tuning.md) links most of them, and the
[operations index](../operations/README.md) links the others. Jobs without independent mutable job settings still
document their `Artifact` input contracts and inherited scheduling/build settings rather than
silently omitting them.

#### Compatibility categories

* **Execution**: tool/transport/admission waits, actual worker pools, resource capacity
  and diagnostic intervals. Completed prior attempts keep their original limits and gaps.
* **Coverage**: model time/retries/calls/tokens, analysis deadlines, output budgets and
  evidence batching. Neither increases nor decreases reinterpret sealed attempt outputs.
  Expanded coverage requires an explicitly requested producer restart (`prepare_topological_restart`)
  and downstream re-execution.
* **Material/authority**: model/provider/reasoning, scoring and proof semantics, sources,
  query/seed selection, rules, schemas, signing/custody, required evidence and sandbox
  grants. The job pages name specifically excluded candidates and their technical reason.
* **Provenance**: profile/overlay selection, source digest and embedded document changes
  are recorded as full layer deltas only when every changed layer leaf is an exact
  declared operational control and the full effective document remains compatible.
  Layering is not an exemption for model or release changes.

Declarations carry explicit value kinds: positive/nonnegative integers or finite
numbers, reviewed booleans, memory strings (`<positive integer>m/g`) and review retry
backoff arrays (0..16 nondecreasing integer delays of 0..3600 seconds). Job parsers
remain authoritative for tighter ranges and cross-field constraints. No suffix,
name, table, profile or arbitrary numeric-field exemption exists.

#### Immutable effective configuration

The run metadata (`run.json`, `appsec-review/run-metadata/1`) and resolved configuration snapshot
under `data/configuration/` never mutate in place. Admission writes an immutable revision with
exact deltas and original binding, and retains changed profile/overlay TOML bytes alongside their
verified hashes and embedded documents. Host bindings stay hash-pinned. A new attempt records its
effective `resolved_config_sha256` and `job_config_sha256` in `claim.json`
(`appsec-review/attempt-claim/2`). Build iteration workers reconstruct the admitted revision from
pinned layers, not live source TOML, and must reproduce the exact resolved hash.

The four `review_policy.resources` capacities are execution controls, not changes to
review authority. New attempts use the new budget; sealed claims retain the old one.
Existing active/persistent/quarantined lease compatibility checks still reject unsafe
resizing. Resource admission, memory headroom, signing and sandbox grants are unchanged.

#### Whole-instance recovery boundary

Each `(job_id, instance)` executes atomically inside a fresh
`jobs/<job_id>/<instance>/attempt_<NNNN>/` directory without salvaging partial step or cell files
from failed attempts (`runtime/checkpoints.py` and `runtime/failure_replay.py` are retired).
Completed `current -> attempt_<NNNN>` instances are reused as a whole by `ResumePlanner` when
`status.json` and `claim.json` match; otherwise a fresh `attempt_<NNNN+1>` runs while prior
attempts remain intact until `current` flips cleanly.

CodeQL `CODEQL_DATABASE` (`kind="dir"`) and query/export outputs; C++ `CPP_CASE_MATERIAL` clumps;
Clang/CPG/symbol/SVF analysis; Tree-sitter shards/CFGs; graph stages; build workspace clumps
(`PROBE_WORKSPACES`, `BUILD_WORKSPACES`, `SANITIZER_BUILD_WORKSPACES`); and index publication paths
are all attempt-owned under `attempt_<NNNN>/out/<artifact_name>/` and sealed read-only on completion.

Inference review starts each attempt with its own cell receipts, triage and memo namespace, and
model budget. Dependency scorecard caching is attempt-local. Build probes and image-repair caches
include the attempt identity. Tool installation/compilation caches and pinned feed/source inputs
are not review-result salvage.

Feed maintenance remains separate from review execution. Tuning maintenance waits does
not refresh a review's immutable feed inputs. Pre-review binary-decompilation limits
apply only to explicitly requested new publications, never reinterpret old binary
outputs. No reload, restart or live action is authorized by configuration admission.

#### Validation record

Exact fields, base defaults, parser-bound references, exceptions and downstream
impact are recorded in each canonical job page.
