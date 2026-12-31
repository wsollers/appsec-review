---
title: "Job interchange and native-result provenance"
kind: "architecture"
subsystem: "runtime interchange"
status: "current"
jobs: []
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Job interchange and native-result provenance

Runtime publication, instance status summaries, streaming gap logs, and native-result provenance
live in [`runtime/artifacts.py`](../../src/appsec_review/runtime/artifacts.py),
[`runtime/runner.py`](../../src/appsec_review/runtime/runner.py),
[`runtime/job.py`](../../src/appsec_review/runtime/job.py), and
[`interchange.py`](../../src/appsec_review/interchange.py) (`T-5275`). Under the immutable
directory protocol (`appsec-review/immutable-directory/1`), jobs publish directly into sealed
per-attempt directories and flip an atomic `current -> attempt_<NNNN>` symlink on clean completion,
replacing the retired `handoff.json` / `latest.json` / `tree_manifest` envelope stack.
Native-result selectors (`appsec-review/native-result-reference/1`) and normalized observation
metadata (`appsec-review/observation/1`) remain shared wire types for scanner provenance.

## Canonical on-disk run layout and atomic publication

Every run uses a single write-once filesystem layout:

```text
runs/<run_id>/
  run.json                          # appsec-review/run-metadata/1: target git SHA, resolved config, image digests
  data/configuration/               # Immutable resolved config snapshot for the run
  data/guidance/<bundle-sha256>/    # Hash-pinned runtime worker guidance bundles
  data/logs/                        # pipeline.jsonl, cyber-filter-rejections/, response-remediation/, telemetry
  jobs/<job_id>/<instance>/
    attempt_<NNNN>/
      <task>/<step>/                # Internal step execution scratch/logs/forensics
      out/<artifact_name>/          # Published files, shards, SQLite DBs, or directory clumps
      status.json                   # <16 KB summary (appsec-review/instance-status/1): terminal_status, timings, counts, gaps_file
      .finish-started               # Empty; present once a finish began, so a repeat can rewrite sealed leftovers
      gaps.jsonl                    # Streaming appsec-review/producer-gap/1 records (O(1) memory, unbounded count)
    current -> attempt_<NNNN>       # Atomic symlink flipped ONLY when the instance completes cleanly
```

- **Instance scoping.** Singleton jobs use `<instance> = "default"`; multi-project,
  multi-language, and multi-scope jobs publish per-scope `<instance>` directories validated by
  `sanitize_instance_slug`.
- **Write-once immutability without SHA-256 manifest theater.** Producers write outputs inside
  `attempt_<NNNN>/out/<artifact_name>/` and stream `appsec-review/producer-gap/1` records to
  `attempt_<NNNN>/gaps.jsonl` via `GapStreamWriter`. On clean completion,
  [`JobRunner`](../../src/appsec_review/runtime/runner.py) flushes `gaps.jsonl`, `fsync`s files and
  directories, seals published files read-only (`seal_tree`: `chmod a-w` on files, `0o555` on
  directories), writes `<16 KB` `status.json` (`MAX_STATUS_JSON_BYTES = 16384`), and atomically
  flips `current -> attempt_<NNNN>` (`os.symlink` + `os.replace` + `fsync_dir`).
- **Crash and retry isolation.** Failed retries write `status.json` (`terminal_status: "FAILED"`)
  inside the failed `attempt_<NNNN>` directory, leave any prior clean `attempt_0001` untouched, and
  never create or corrupt `current`. Downstream consumers read **only** through
  `jobs/<job_id>/*/current/out/<artifact_name>/`.

| `status.json` (`appsec-review/instance-status/1`) field | Meaning |
| --- | --- |
| `schema` | Always `appsec-review/instance-status/1` |
| `run_id`, `job_id`, `instance`, `attempt_id` | Exact attempt identity (`attempt_<NNNN>`) |
| `terminal_status` | Closed `interchange.ProducerStatus` value (`SUCCEEDED`, `COMPLETED_WITH_GAPS`, `NOT_APPLICABLE`, `FAILED`, etc.) |
| `started_at`, `completed_at`, `duration_ms` | Attempt wall-clock window and measured milliseconds |
| `counts` | Scalar summary counts (`dict[str, int]`), shortened only when the document would pass 16 KB |
| `published_artifacts` | Kind and item count per published `Artifact.name` under `out/<artifact_name>/` |
| `gap_count`, `retryable_gap_count`, `retry_required` | Exact counts accumulated while streaming `gaps.jsonl`; `retry_required` drives retry/resume policy |
| `gaps_file` | Always `"gaps.jsonl"` |
| `source_fingerprint` | Target source fingerprint, or `none` for a job that does not read the checkout |
| `job_config_sha256`, `resolved_config_sha256` | Hash of the job's own settings and of the whole resolved configuration |
| `error` | Present only when the attempt recorded one |

## The control layer beneath the envelope

Runtime records beneath each instance standardize execution receipts, dispatch claims, and
producer gap accounting ([`interchange.py`](../../src/appsec_review/interchange.py),
[`runtime/artifacts.py`](../../src/appsec_review/runtime/artifacts.py),
[`runtime/runner.py`](../../src/appsec_review/runtime/runner.py)):

| Record | Schema id | Where | Contract |
| --- | --- | --- | --- |
| Run metadata | `appsec-review/run-metadata/1` | `runs/<run_id>/run.json` | Target root, source fingerprint and git SHA (`null` without a commit), `resolved_config_sha256`, profile, pinned image digests |
| Attempt claim | `appsec-review/attempt-claim/2` | `attempt_<NNNN>/claim.json` | Binds `resolved_config_sha256`, `job_config_sha256`, `source_fingerprint`, `input_identity`, and `upstream_attempts` (`{job_id: {instance: attempt_<NNNN>}}`) |
| Task receipt | `appsec-review/task-receipt/1` | `attempt_<NNNN>/<task>/<step>/status.json` | Closed keys; `status` in `RUNNING`/`SUCCEEDED`/`FAILED`/`SKIPPED`; binds `result_sha256` and `duration_ms`; `degraded_after_retry_fault` is always written, so later steps read it here; when an older receipt lacks the key, they search the predecessor's result for the key's bytes and parse the result only if they occur or the result does not match `result_sha256` |
| Attempt result | `appsec-review/job-result/1` | `attempt_<NNNN>/result.json` | Aggregated unit execution receipts (`units`) and bounded control outputs; for units the job names in `internal_units`, a reference to their own `result.json` instead of the rows |
| Instance status | `appsec-review/instance-status/1` | `attempt_<NNNN>/status.json` | Hard-bounded `<16 KB` summary written and `fsync`ed before flipping `current` |
| Producer status | `interchange.ProducerStatus` | `status.json` `terminal_status` and unit control outputs | **Closed** vocabulary (`SUCCEEDED`, `COMPLETED_WITH_GAPS`, `NOT_APPLICABLE`, `SKIPPED_NA`, `SKIPPED_POLICY`, `FAILED`, `GAP`, `BLOCKED_BY_COMPILE`, `INVALID_COMPILE_DATABASE`, etc.) |
| Producer gap | `appsec-review/producer-gap/1` | `attempt_<NNNN>/gaps.jsonl` | One JSON line per gap (`GapStreamWriter`), `O(1)` memory, unbounded record count |

A job whose units exchange large rows names those units in `Job.internal_units` (today only
`job_owasp_control_assessment`). In the attempt result such a unit keeps its `terminal_status` and
top-level counts, `unit_result` (`appsec-review/unit-result-reference/1`: `path`, `sha256`,
`size_bytes` of the unit's `result.json`) and `references`, the run's files that its rows name.
[`runtime/unit_results.py`](../../src/appsec_review/runtime/unit_results.py) writes and resolves these:
a reader that needs the rows calls `unit_output`, which checks the digest and also accepts an older
attempt with the rows inline. Building the accepted handoff refuses a missing or changed unit file.
The acceptance audits check the path-and-hash references in those rows too, and report a missing or
changed unit file.

Consumers read upstream outputs exclusively through [`JobContext`](../../src/appsec_review/runtime/job.py)
helpers (`inputs`, `require_inputs`, `read_json_inputs`, `read_first_json`, `iter_jsonl_inputs`,
`sqlite_inputs`, `dir_inputs`, `upstream_statuses`, `iter_upstream_gaps`), which verify that the
queried `Artifact` is declared in `job.consumes` and resolve only completed
`jobs/<job_id>/*/current/out/<artifact_name>/` paths. Zero-copy `kind="dir"` clumps
(`CODEQL_DATABASE` with `appsec-review/codeql-database-dir/1`, `BUILD_WORKSPACES`,
`PROBE_WORKSPACES`, `SANITIZER_BUILD_WORKSPACES`, `CPP_CASE_MATERIAL`) pass sealed directories
directly without `shutil.copytree` or file/byte count ceilings.

## Validation and identity boundaries

Source locations continue to use `appsec-review/source-location/1` and `SourceLocation` in
[`retrieval/model.py`](../../src/appsec_review/retrieval/model.py). Neither schema validation nor
read-only directory sealing proves that a scanner observation is a confirmed vulnerability:
successful completion establishes clean execution and custody, while `gap_count` and `gaps.jsonl`
distinguish partial, skipped, blocked, or unavailable coverage from zero-finding clean scans.

[`ResumePlanner`](../../src/appsec_review/runtime/resume.py) reuses a completed instance only when
`current` resolves to a valid `attempt_<NNNN>` directory inside the instance root, `status.json`
decodes under `appsec-review/instance-status/1` with a reusable terminal status (`SUCCEEDED`,
`COMPLETED_WITH_GAPS`, or `NOT_APPLICABLE`), `retry_required` is `False`, `source_fingerprint`
matches, and `claim.json` (`appsec-review/attempt-claim/2`) matches the current
`job_config_sha256`, `input_identity`, and upstream `current` attempt targets.

### Evidence header, evidence body and the content identity

Earlier revisions partitioned handoff envelopes into an evidence header and hashed body via
`runtime/equivalence.py` and recursive SHA-256 `tree_manifest` walks. At AAA target scale (`T-5275`
— multi-gigabyte CodeQL databases, build workspaces, and multi-million-row shards), recursive
post-hoc SHA-256 directory manifests, `MAX_MANIFEST_BYTES`, and `MAX_REFERENCES` ceilings created
`O(N)` I/O bottlenecks and artificial corpus caps without improving local filesystem custody.

The immutable directory runtime retires `runtime/{handoff,equivalence,datasets,consume,inputs,failure_replay,checkpoints}.py`,
`storage/admission.py`, and all 51 `job_*/datasets.py` modules:

- **Attempt-level immutability** replaces whole-tree manifest hashing: `seal_tree` `fsync`s every
  published file and directory under `attempt_<NNNN>/out/` and strips write bits (`chmod a-w`)
  before `flip_current_symlink` atomically points `current -> attempt_<NNNN>`.
- **Exact upstream attempt binding** in `claim.json` (`appsec-review/attempt-claim/2`:
  `upstream_attempts`) records the exact `attempt_<NNNN>` target of every consumed producer's
  `current` symlink at dispatch. Any upstream rerun that flips `current` to `attempt_0002`
  deterministically invalidates downstream reuse without re-hashing gigabytes of directory clumps.
- **Contract serialization** (`appsec-review/job-contract/2`) is written by
  [`scripts/documentation.py`](../../scripts/documentation.py) directly from the registered `Job`
  objects and the Python `Artifact` objects in [`jobs/artifacts.py`](../../src/appsec_review/jobs/artifacts.py).
  See [job input contracts](job-input-contracts.md).

## Native result and common observation

`appsec-review/native-result-reference/1` binds a retained immutable file by path/hash/size to a
specific original result and parser identity. Its selector is `document` with null value,
`json_pointer` with an RFC 6901 pointer, `xml_ordinal` with `{element, ordinal}`, or `byte_range`
with `{start, end}`. Execution and retention receipt references are explicit references or null;
`complete` describes retained-result completeness, not total scanner coverage.

[`provenance.py`](../../src/appsec_review/provenance.py) provides `retain_native_output`,
`select_native`, `verify_native_reference`, `common_metadata`, and
`validate_observation_provenance`. Retention detaches the exact parser-input bytes into
`data/shared/objects/<sha256>` and records an immutable `shared/native-output` receipt.
Operational native verification requires that content-addressed path and a verified retention
receipt, even though a missing receipt is representable as null in the pure wire type.
`verify_native_reference(..., resolve=True)` resolves a selector; publication validates observation
selectors once against retained bytes instead of reparsing scanner reports during inference.
XML ordinals are zero-based among elements with the exact expanded XML tag. Byte ranges use
start-inclusive, end-exclusive offsets.

A retention receipt proves what the application retained, not scanner origin. Execution evidence
and scanner identity are separate. Partitioned/merged output must cite each original invocation
and original result selector, not pretend a synthesized aggregate came directly from the scanner.
Normalization coalesces identical native-reference values, but retains distinct selectors and
invocation identities supporting a collapsed observation. Deduplicating storage must not discard
those distinct provenance edges. The pure wire schema also permits repeated reference entries.
Capture or normalization bounds require explicit truncation/completeness and coverage gaps.

Bounded reports available after a failed or timed-out invocation are retained as incomplete
diagnostic evidence. A failed CodeQL action's SARIF is diagnostic-only and produces no normalized
finding observations. A no-package or `SKIPPED_NA` result retains its available native/execution
reference closure without becoming security-negative evidence. Empty scanner JSON is a parser
failure, not an empty successful result.

`appsec-review/observation/1` is common metadata attached to a domain-owned record. It contains:
`observation_class`, `record_kind`, scanner/rule identity, `reported_severity`, `evidence_refs`,
`gap_ids`, and `payload_schema`. Severity preserves normalized `value` and nonempty native value,
basis, and mapping rule. Classes distinguish SAST, secret, dependency, configuration, inventory,
binary, diagnostic, and other evidence; record kinds distinguish finding-shaped scanner output,
scan summaries, and observations. Even `record_kind = "finding"` is not adjudicated confirmation.
Empty evidence references are structurally possible; they are not proof of provenance.

Retrieval prefers validated common metadata for scanner, rule, severity, and class. Legacy
indexed observations without it receive a semantic projection with empty native references and
an explicit `provenance_unavailable` gap; malformed common metadata fails rather than falling
back. The closed common projection preserves the semantic `secret` class and safe canonical
reference/selector fields while ordinary payload redaction remains unchanged.
Bytecode-analysis findings classify as `source_sast`; inventory and scanner diagnostics remain
separate observation classes/record kinds.

The concrete provenance slice covers static evidence collection, CodeQL SARIF normalization, and
produced-artifact scanners. Producer-specific paths outside that slice remain named provenance
gaps until implemented and verified. Do not infer universal scanner coverage from the common type.

## Constructing self-consistent examples

This example constructs a `NativeResultReference` (`appsec-review/native-result-reference/1`), a
streaming `ProducerGap` (`appsec-review/producer-gap/1`), an `ObservationMetadata` envelope
(`appsec-review/observation/1`), and a `<16 KB` `status.json` payload
(`appsec-review/instance-status/1`). Real instance publication goes through `JobRunner` and
`JobContext`, which `fsync` and seal `out/` read-only before flipping `current -> attempt_0001`.

```python
import hashlib
import json

from appsec_review.interchange import (
    ArtifactReference, NativeResultReference, ObservationMetadata,
    ProducerGap, ResultSelector, gap_id,
)
from appsec_review.runtime.artifacts import (
    INSTANCE_STATUS_SCHEMA, MAX_STATUS_JSON_BYTES, Artifact,
)

artifact = Artifact(
    job="job_example_scanner",
    name="static_tool_observations",
    pattern="*.json",
    kind="json",
)
native_bytes = json.dumps(
    {"results": [{"ruleId": "example.rule", "level": "warning"}]},
    sort_keys=True, separators=(",", ":"),
).encode("utf-8")
native = NativeResultReference(
    artifact=ArtifactReference(
        "data/shared/objects/" + hashlib.sha256(native_bytes).hexdigest(),
        hashlib.sha256(native_bytes).hexdigest(),
        len(native_bytes),
    ),
    selector=ResultSelector("json_pointer", "/results/0"),
    parser_identity="example-json-parser/1",
    execution_reference=None,
    retention_receipt=None,
    complete=True,
)
gap = ProducerGap(
    gap_id=gap_id({"unit": "example-unit", "reason": "synthetic input; no execution receipt"}),
    code="provenance_unavailable",
    unit_id="example-unit",
    scope_id=None,
    reason="Synthetic input; no scanner execution receipt",
    retryable=False,
    evidence_refs=(native.artifact,),
)
observation = ObservationMetadata(
    observation_class="source_sast",
    record_kind="finding",
    scanner="example-scanner",
    rule_id="example.rule",
    reported_severity={
        "value": "medium", "native": "warning",
        "basis": "example mapping only", "rule": "example-level-map/1",
    },
    evidence_refs=(native,),
    gap_ids=(gap.gap_id,),
    payload_schema="example/scanner-record/1",
)
status = {
    "schema": INSTANCE_STATUS_SCHEMA,
    "run_id": "example-run",
    "job_id": artifact.job,
    "instance": "default",
    "attempt_id": "attempt_0001",
    "terminal_status": "COMPLETED_WITH_GAPS",
    "source_fingerprint": "example-source-fingerprint",
    "started_at": "2026-12-05T15:00:00Z",
    "completed_at": "2026-12-05T15:00:01Z",
    "duration_ms": 1000,
    "gap_count": 1,
    "retryable_gap_count": 0,
    "retry_required": False,
    "gaps_file": "gaps.jsonl",
    "published_artifacts": {artifact.name: {"kind": artifact.kind, "count": 1}},
    "counts": {"observations": 1},
}
assert len(json.dumps(status, separators=(",", ":")).encode("utf-8")) <= MAX_STATUS_JSON_BYTES
print(json.dumps({
    "instance_status": status,
    "gap_jsonl_line": gap.as_dict(),
    "native_result": native.as_dict(),
    "common_observation": observation.as_dict(),
}, indent=2))
```

## Retrieval and standards

The retrieval and storage model pairs sealed SQLite shards (`appsec-review/retrieval-index/2`),
verified manifests (`appsec-review/retrieval-manifest/2`), and bounded paginated queries opened
read-only via `JobContext.sqlite_inputs` (`?mode=ro&immutable=1`). Safe native-output metadata and
resolving references are indexed, never raw protected report bodies or secret values. Existing
catalog hashes still bind source excerpts, while `job_target_catalog` partitions target files into
`FIRST_PARTY`, `THIRD_PARTY`, `GENERATED`, and `TEST` dispositions without `max_files` truncation.
See [indexing](indexing-and-query-reuse.md), [telemetry](telemetry.md), and
[metrics operations](../operations/metrics.md).

SARIF remains native CodeQL ingestion; standards exports are derived views of certified gate
evidence rather than replacements for instance status receipts. OpenVEX product-impact statements
require explicit product/version/vulnerability identity and evidence-bound adjudication. Zero
results, disabled/failed tools, inventory, and truncation never imply `not_affected`. CycloneDX
and SPDX remain specialty SBOM formats, not universal replacements for domain payloads.
