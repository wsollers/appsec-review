---
title: "Telemetry and derived metrics"
kind: "architecture"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_inference_security_review"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Telemetry and derived metrics

`runs/<run-id>/data/logs/pipeline.jsonl` is the canonical append-only event stream. Every record uses
`appsec-review/telemetry-event/1`, a contiguous sequence, stable event identity, UTC timestamp, and
run/job/attempt/step/task correlation. Details may add Dagster run/node, producer/tool invocation,
index shard, MCP session/invocation, model invocation, or finding-package identities.

The writer is process-safe and crash-recovering; `PipelineLog.iterate()` and `PipelineLog.contains()`
stream complete sequence-valid lines rather than loading multi-gigabyte logs into memory (reporting
consumers that still call `PipelineLog.read()` and per-run log-size bounds remain
[T-5001](../TODO.md)). It bounds depth, collection size, strings, and total
record bytes. Credentials, secret-like values, prompts, responses, raw model output, source text,
and query text are redacted. Telemetry uses request, guidance, reason, evidence, and artifact hashes.
Where a job explicitly needs raw provider or tool output for diagnosis, it stores bounded bytes as a
run-owned task artifact with access inherited from the run; those bytes are never copied into this
central event stream, and credentials remain prohibited.

**Fault context.** Look up the `fault_context_id` from a failed task/job, inventory query,
model completion, or gap receipt in `FAULT_CONTEXT.details.fault_context_id` in this same
run's pipeline log. The `observed_at` and monotonic clock in the snapshot describe the
first instrumented boundary that saw **this exception chain**; the event's timestamp and
sequence describe its later publication. There is no process-global "last fault" and no
implied total order across worker processes. `observing_operation_id` is the boundary that
observed the exception, not a root-cause determination.

Each row of `operations` identifies an active application scope, not an OS descriptor:
`operation_id`, phase, native worker thread ID, start and elapsed monotonic nanoseconds,
job/attempt when known, and (where applicable) inventory request or model invocation ID.
Nested operations overlap; do not sum their durations. Locate a shard in the request's
existing manifest by `object_sha256` and/or by SHA-256 of the filesystem-encoded canonical
POSIX run-relative path (`run_relative_path_sha256`). The hash identifies the logical
destination for a temporary write; no raw path, contents, command, prompt or reply is copied.
Metadata validation can complete on a cache hit with **no** SQLite open or file-content read.
A deadline observed between checks is a deadline on the enclosing shard, not a stalled read.
`model.reserve` is application accounting/queue time; `model.dispatch` is a call into the
infer adapter, not proof the provider received it. Replay is labeled separately. Completed
calls have left this set; join existing start/end events or immutable receipts by invocation ID.

Coverage is limited to this run in this Python process: inventory and selected validation
hooks, instrumented storage/input/publication helpers, context-propagating publication
workers and the common model wrappers. Direct or foreign I/O, other processes, native code,
provider-side work and unbound threads are unknown. Up to 32 simultaneous scopes are
retained plus the observing scope if needed; `active_omitted` counts the rest. No operation
stream, filesystem scan or polling is added. An existing `RETRIEVAL_INVENTORY_SLOW` event
includes `activity_sample` for that request at the sampling instant. A sample or unmatched
start is historical, not a crash-time snapshot. SIGKILL, segfault, OOM, storage failure, a discarded
exception or a missing instrumentation boundary can leave **no** fault context.

In an exception handler, `appsec_review.fault_context.fault_context_fields(exc)` returns
`{"fault_context_id": ...}` only for a frozen observation published to the run log, otherwise
`{}`. Pass through that reference, never generate it at terminal reporting time. Diagnostics
do not authorize recovery, mark work complete, or replace accepted outputs or inference receipts.

Lifecycle families are:

- `RUN_*`, `GRAPH_*`, `JOB_*`, `STEP_*`, and `TASK_*` start and terminal events, including duration,
  reuse, disposition, and
  `COMPLETED_WITH_GAPS` where applicable.
- `TOOL_INVOCATION_STARTED/COMPLETED` for scanners and external tools, with immutable tool identity,
  retry, duration, result/gap counts, truncation, disposition, and error class.
- `MCP_TOOL_STARTED/COMPLETED` for transport calls and `RETRIEVAL_QUERY` /
  `RETRIEVAL_SUBOP_COMPLETED` for retrieval calls and child spans (recording `gap_count`,
  `gaps_sha256`, and at most five 160-character gap samples rather than unbounded gap arrays).
- `MODEL_CALL_STARTED/COMPLETED` around actual inference dispatches, including target analysis
  planning, post-build security assessment, OWASP worker/independent assessment and review cells,
  with
  provider/model/reasoning identities, guidance and request hashes, token/cache counts, duration,
  retry, status, and error class.
  Registered model settings alone do not prove a call: project-build image repair runs only after a
  failed first build of an isolated native unit. See
  [worker dispatch](worker-prompt-contracts.md#dispatch-inventory).
- `MODEL_CYBER_FILTER_REJECTED` when any model provider rejects a dispatch under cybersecurity or
  content-policy filtering (`content_filter`, `policy_blocked`, or safety `refusal`). The central
  event carries only bounded identities, status/request IDs, byte counts, hashes, and relative paths
  under `runs/<run-id>/data/logs/cyber-filter-rejections/` (`index.jsonl`, `events/<id>.json`,
  `events/<id>.prompt.txt`, and optional `events/<id>.system.txt`, which also holds a request's
  [fixed text](bounded-worker-execution.md#fixed-text-in-the-system-part-of-a-request)), where the exact wire prompt(s)
  and scrubbed upstream diagnostic metadata are retained with private run permissions for vendor
  escalation and prompt remediation.
- `LLM_RESPONSE_REMEDIATION_STARTED|SUCCEEDED|EXHAUSTED` when an invalid answer is asked for again. The reasons
  quote the answer, so the event has only their hash; the text is in the private file
  `runs/<run-id>/data/logs/response-remediation/reasons.jsonl`. See
  [response remediation](llm-response-remediation.md#telemetry-events).
- `MODEL_REFUSAL_FALLBACK`, once for each refused request that went to the
  [refusal fallback models](../operations/model-profiles.md#when-a-copilot-model-refuses). It names the
  requested model, the model that answered (`outcome` is `answered`, `invalid_answer` or `unanswered`)
  and the models that refused or failed. Each call of these models also has its own
  `MODEL_CALL_STARTED/COMPLETED` and receipt. The run metrics count, per job, the refused requests, those
  that a fallback model answered (by model) and those that no model answered.
- `DAGSTER_QUEUE_DELAY`, written by the Dagster adapter when it claims a job attempt, with the
  Dagster run id and the delay in milliseconds since that Dagster run was created.
- `PROJECT_IMAGE_BUILD_STARTED`, `PROJECT_IMAGE_BUILT|REUSED|BUILD_FAILED`, and
  `BUILD_PROBE_REUSED` record project-image and cross-run probe decisions by recipe and image
  identity. `PROJECT_IMAGE_REPAIR_ACCEPTED|FAILED|REUSED` records bounded repair disposition and
  identities without Dockerfile, package, diagnostic, or model-response text. Probe compiler/linker
  commands use the ordinary `TOOL_INVOCATION_*` lifecycle.
- `LANGUAGE_STATIC_WORKFLOW_DISPATCHED` and `LANGUAGE_BUILD_WORKFLOW_DISPATCHED` record bounded
  routing decisions. They carry identities and counts, not raw commands, source, or model content.
- `FINDING_TRANSITION` for `NONE -> CANDIDATE -> CONFIRMED|REFUTED`. It carries the immutable finding
  package, evidence identities/count, actor class, and reason/evidence hash. Scanner observations are
  evidence records; they are never counted as confirmed findings without a valid transition.
- `REVIEW_SCOPE_CATALOGED`, `LANGUAGE_BUILDS_RECORDED`, and `CODEQL_SCOPES_RECORDED` point to
  immutable, hash-verified run receipts. They make workload, build, artifact, and missing-producer
  scope available to the metrics derivation without copying mutable aggregate counters into events.

## Interchange instrumentation

`HANDOFF_ACCEPTED`, `HANDOFF_VALIDATED` and `HANDOFF_REJECTED` come from the handoff files that jobs wrote
before the [current interchange](job-interchange.md). The metrics still read them for older runs, but no job
writes them any more, so a new run has no `handoffs` counts. Each event binds `handoff_reference`
(`path`, `sha256`, `size_bytes`), `duration_ms`, `execution_status`, `admission_status`,
`coverage_disposition`, `unit_count`, `gap_count`, and `retry_required`.
A rejection may use a null handoff reference only when a safe diagnostic publication is unavailable.
Accepted events retain `handoff_path`, `handoff_sha256`, and `completion_status` for existing
consumers. The event's completion status is bounded to known runtime terminals or `UNKNOWN`;
native producer status remains in receipt accounting, not arbitrary telemetry labels.
Validation events describe publication work, not repeated validation on checkpoint reuse.

`NATIVE_OUTPUT_RETAINED.retention_receipt` and
`OBSERVATION_PROVENANCE_VALIDATED.provenance_receipt` bind immutable retention/provenance
receipts; handoff events use `handoff_reference`. They describe retained bytes and resolving
observation references, not scanner-origin attestation or vulnerability confirmation.
Events carry bounded identities, durations, counts, and hashes,
never raw reports, source, argv, secrets, or per-result message text. The fixed work-counter names
are `handoff_validations`, `native_output_references`, `native_output_bytes`,
`observation_references`, and `provenance_gaps`; paths, rule IDs, gap reasons, and arbitrary producer
status strings must not become unbounded counter labels.
Native retention/provenance events take run/job/attempt identity explicitly from the publication
owner. Native reference/byte work counters also measure verified reuse consumption; they describe
logical reference processing, not fresh scanner execution or physical retained occupancy.

The interchange upgrade introduced <!-- historical:begin -->`appsec-review/run-metrics/5`<!-- historical:end -->, adding `interchange` with schema
`appsec-review/interchange-metrics/1`. It derives publication/receipt identities and verifies the
referenced bytes and retention/provenance computation instead of trusting event-supplied counts.
Missing or tampered receipts are named integrity gaps, not zero work. Repeated publication/receipt
events deduplicate by identity, while reused evidence is not counted as fresh scanner work.
The closed groups are `handoffs`, `native_outputs`, `observations`, registered-job-only `by_job`,
and `integrity_gap_codes`. Section `accounting_complete` distinguishes measured accounting from
missing evidence; invalid/missing receipts yield null affected totals, not invented zeros. Rollups retain
coverage/execution/gap-code dimensions but never rule/path/hash/package/message labels.
Observation rollups also distinguish `provenance_complete_count` from
`provenance_incomplete_count` using receipt completeness, and `provenance_gap_count` sums common
observation `gap_ids` from the receipt computation. `interchange.duplicate_events` reports repeated
event identities without inflating the verified publication or receipt totals.
Handoff `duration_ms` has `count`, `sum`, `p50`, `p95`, and `max`, once per publication rather than
once per validated/accepted event. This is publication timing, not scanner runtime.
Interchange processing is bounded to 100,000 relevant events; exceeding it produces
`accounting_bound_exceeded` and incomplete affected accounting. The receipt is authoritative,
not the presence of a summary field. Integrated source and offline tests do not establish that a
deployed runtime has been rebuilt or accepted.

## Operation spans, progress and phases

[`observability/spans.py`](../../src/appsec_review/observability/spans.py) wraps bounded units of
job work in `operation_span`. Each span writes `OPERATION_STARTED` and `OPERATION_COMPLETED`
through the job's `EventLog`, so records land in the attempt `events.jsonl` and the write-through
`pipeline.jsonl` (synchronous fsync for error/failure/stop events; otherwise at interpreter exit).
Correlation is `span_id`, `parent_span_id`, `operation_id` (the stage) and the
inherited `unit_id`, `scope_id`, `query_profile`, `resource_lease_id` and `tool_invocation_id`.
The completion record carries `terminal_status`, `duration_ms`, `resources` and `work`.

The design aims to diagnose a slow unit from telemetry alone, without per-item events. All
per-item data is aggregated in memory on the span. Per span, new records are bounded to one start,
one completion and at most one progress record per progress interval.

### Resources

`resources` mixes two scopes; the scope is part of each value's meaning:

| Field | Source | Scope |
| --- | --- | --- |
| `cpu_user_seconds`, `cpu_system_seconds` | `os.times()` delta | process-inclusive |
| `logical_read_bytes`, `logical_write_bytes`, `physical_read_bytes`, `physical_write_bytes` | `/proc/self/io` `rchar`/`wchar`/`read_bytes`/`write_bytes` | process-inclusive |
| `read_syscalls`, `write_syscalls` | `/proc/self/io` `syscr`/`syscw` | process-inclusive |
| `thread_cpu_seconds` | `time.thread_time()` delta | the span's own thread |
| `thread_off_cpu_seconds` | `max(0, wall - thread_cpu)` (derived) | the span's own thread |
| `voluntary_context_switches`, `involuntary_context_switches` | `getrusage(RUSAGE_THREAD)` `ru_nvcsw`/`ru_nivcsw` | thread |
| `block_input_ops`, `block_output_ops` | `ru_inblock`/`ru_oublock` | thread |
| `major_page_faults` | `ru_majflt` | thread |
| `process_peak_memory_bytes` | `/proc/self/status` `VmHWM` | process, since it started |
| `process_anonymous_bytes` | `/proc/self/status` `RssAnon` | process, at the end of the span |

`measurement_scope` remains `process_inclusive_not_additive` and `measurement_source` is
`os.times/proc-self-io/getrusage-thread/thread_time`. `rusage_scope` is `"thread"`, or null with
`rusage_unavailable_reason`: `rusage_thread_unavailable` where `RUSAGE_THREAD` is unavailable (for
example off Linux), or `span_exited_on_another_thread` when the span ended on a different thread
than it started on (the thread values are then also null). I/O and
syscall values are null with `io_unavailable_reason` when `/proc/self/io` is unavailable.
`child_cpu_seconds` and `peak_rss_bytes` stay null with their existing reasons. An unavailable value
is null with a reason, never zero. Process-inclusive values include concurrent threads and must not
be added across overlapping spans. Thread-scoped values exclude work the span hands to other
threads or child processes, so they are not additive with process-inclusive values. Voluntary
context switches and thread off-CPU time are the cheap, always-on blocked-time signal.

### Memory and worker counts

`process_peak_memory_bytes` is the highest memory the step's process has held so far, not what one span
added: compare it between spans of one process. It includes files mapped into memory;
`process_anonymous_bytes` does not. A forked child can start with its parent's pages counted.

Two more records hold what is needed to size worker pools
([job tuning](../operations/job-tuning.md#pools-for-tools-sqlite-files-and-containers)):

| Event | Content |
| --- | --- |
| `MEMORY_PEAK_MEASURED` | The peaks of one tool container: `anonymous_bytes` (what the program holds), `file_cache_bytes`, both together in `memory_peak_bytes`, and `limit_bytes` and `samples`. |
| `WORKERS_CHOSEN` | A pool's worker count, the limit that decided it, the reason, and the processors and memory that were read. |

File cache is given back when memory runs short, so size a tool from `anonymous_bytes`. The container is
sampled every 0.25 to 5 seconds, so a shorter peak is missed. No `MEMORY_PEAK_MEASURED` record means "not
measured", never zero; Windows containers have none. No `WORKERS_CHOSEN` record means the pool had fewer items
than workers allowed. The pools `shard-readers`, `node-records`, `edge-records` and `edge-groups` always have
a record, and `tagging-shard-readers` has one when there are at least two shards to read: when the step does the
work in one process without asking for more, `limited_by` is `caller` and `reason` says why. The first four have
a second one when the step itself does an item that needs more memory than one process may use.
`scripts/collect-step-resources.py` puts all of this in one row per step.

### Sampling configuration

```toml
[runtime]
operation_progress_interval_seconds = 60  # OPERATION_PROGRESS cadence; 0 disables progress
operation_sample_interval_seconds = 1     # thread-state sampling cadence; 0 disables sampling
```

Values must be finite, non-negative numbers of seconds. With both at `0` no span is registered with
the sampler. The settings are part of the run's frozen configuration.

### Thread states and fsync timing

Each span records its native thread id. A single lazily started daemon process sampler reads
`/proc/self/task/<tid>/stat` (state) and `/proc/self/task/<tid>/wchan` once per sample interval
(default 1 s) for each registered active span and accumulates:

```text
thread_states = {"samples": n, "R": n, "S": n, "D": n, "other": n,
                 "top_wait_channels": [{"symbol": "jbd2_log_wait_commit", "samples": n}, ...]}
```

At most five wait channels are reported. A `wchan` symbol that does not match
`[A-Za-z0-9_.]{1,64}` is recorded under the wait-channel symbol `other`, as is any new symbol once a
span has tracked 64 distinct symbols. Estimated blocked (uninterruptible) time is
`D / samples × wall`; it is a sampled estimate, not kernel-accounted delay. Spans shorter than one
sample interval report `samples: 0`. Kernel delay accounting (`delayacct`) is deliberately not used:
it is disabled by default and does not cover journal-commit waits. Nothing here requires root.

Storage fsyncs on the hot path (`storage/atomic.py`, `storage/shared.py`,
`storage/admission.py`) go through `timed_fsync`, which counts `fsync_calls` and records phase
`storage.fsync`. The telemetry writers themselves are not instrumented. SQLite-internal fsyncs are
not counted; they appear as off-CPU time in the `index.sqlite_*` phases and as D-state samples.

### `OPERATION_PROGRESS`

Every progress interval the sampler writes `OPERATION_PROGRESS` for each
registered span open for at least one interval. It uses the span's `EventLog`, so the last record is
written through to `pipeline.jsonl` at once and survives SIGKILL of the worker as the span's last known
state. Only error, failure and stop records are fsynced as they are written; everything else is fsynced at
interpreter exit (`sync_all`), so a machine crash can lose the records since the last synced one, a
killed process cannot (T-5027). The
record carries the span correlation, `progress_sequence`, `progress_interval_ms`, `elapsed_ms`, and
cumulative `resources`, `work`, `expected`, `phases` and `thread_states`, plus the instantaneous
`thread_state_now` and `wait_channel_now`.

Progress `resources` have the same fields, but `measurement_source` is
`os.times/proc-self-io/proc-self-task`: the sampler cannot call `getrusage` for another thread, so
thread CPU, context switches and major faults come from `/proc/self/task/<tid>`, and block
input/output operations are derived from that thread's I/O bytes in 512-byte units. Where those files
are unavailable the thread values are null with `rusage_unavailable_reason:
"proc_thread_unavailable"`. Do not compare progress and completion thread values as if they used
one source.

`OPERATION_PROGRESS` deliberately uses `elapsed_ms`, not `duration_ms`, carries no
`terminal_status` or `disposition`, and nests counts under `work`. It therefore does not affect
lifecycle pairing or gaps, duration totals (`duration_ms_by_event`, `operations`),
`throughput_totals`, `dispositions`, `completed_work_count`, or the OpenVEX metrics filter. Repeated
progress records for one span are distinguished by `progress_sequence`, not deduplicated as one.

`OPERATION_COMPLETED` adds `progress_count`, `progress_write_failures`, `sampler_errors` and
`progress_unavailable_reason`. The reason is null when progress was possible, otherwise one of:

| Reason | Meaning |
| --- | --- |
| `active_span_limit` | 32 spans were already sampled; this span was not sampled. |
| `sampling_disabled` | Both intervals are `0`. |
| `progress_disabled` | Progress interval is `0`; thread-state sampling may still run. |
| `sampler_unavailable` | The sampler thread could not start. |

Sampler exceptions are swallowed and counted in `sampler_errors`, never raised into the job; the
registry is reset in forked children, and the thread exits when no span is registered.
Threads that write to the same `EventLog` or `PipelineLog` file at the same time share one append, so
sampler and job-thread records cannot interleave. One of the waiting threads writes all queued records in
one piece, under one acquisition of the central log's file lock; the others sleep until their own record is
written or has failed. A record that cannot be written fails only the thread that wrote it. The reason is
the interpreter lock: every system call gives it up, and in a process with busy threads winning it back
takes milliseconds, so one lock and several file operations per record limit the whole process.

### Phases, counters and expected totals

`operation_phase(name)` times a sub-phase and accumulates it on the innermost active span (the same
attribution rule as `count_work`; a no-op without a span):
`phases[name] = {count, wall_ms, thread_cpu_ms, off_cpu_ms}`. It reads only monotonic and
thread-CPU clocks. Phase names are a closed vocabulary (an unknown name raises `ValueError`) and a
span holds at most 32 distinct phases. Nested phases are inclusive: a phase's time includes any
phase inside it, so phase times are not additive. The initial vocabulary is:

| Phase | Where |
| --- | --- |
| `index.prepare` | `IndexBuilder.build` entity/relation deduplication |
| `index.sqlite_write` | DDL, inserts and commit |
| `index.sqlite_vacuum` | reserved; `IndexBuilder.build` runs no `VACUUM` and never records it |
| `index.digest` | shard SHA-256 |
| `index.publish` | `adopt_private_file` hard-link (or cross-filesystem copy) into the shared object store |
| `index.link` | `os.link` of the published shard |
| `index.custody_bind` | custody owner binding |
| `index.lock_wait` | artifact-indexing shard lock wait |
| `index.reuse_verify` | artifact-indexing shard reuse verification |
| `storage.fsync` | `timed_fsync` storage fsyncs |
| `storage.copy` | storage copy paths that also count `copy_bytes` |
| `build.output_classify` | language-build output classification and cataloguing in `unit.execute` |
| `graph.read_shards` | code graph publish: reading the syntax, semantic and CodeQL shards |
| `graph.synthesize` | building the Alternate CPG; contains the next five phases and the lazy parse of syntax files |
| `graph.syntax`, `graph.semantic` | adding the syntax records, and the semantic records of clangd, SVF and CodeQL |
| `graph.contradictions` | marking the call edges and call sites that a cross-check disputes |
| `graph.call_links` | linking SARIF, routes and the remaining calls, and sorting nodes and edges |
| `graph.path_search` | the precomputed inter-procedural paths |
| `graph.fingerprint` | the Alternate CPG index fingerprint |
| `graph.node_records`, `graph.edge_records`, `graph.path_records` | the published JSONL files and their index records |
| `graph.edge_groups` | the packed relation groups of the Alternate CPG shard |
| `graph.sink_facts` | writing a `sink_site` fact for each sink of the Alternate CPG that has none |
| `graph.manifest`, `graph.verify_shards`, `graph.scorecard` | the published manifest, the check of its shards, and the quality scorecard |

The closed `work` counter vocabulary adds `receipts_processed`, `artifacts_processed`,
`shards_built`, `shards_reused`, `entities_written`, `relations_written`, `invocations_scanned` and
`fsync_calls`. `expect_work(name, total)` declares an expected total for a counter on the innermost
span (`expected[name]`; a known counter and a non-negative integer; the last value wins), so progress
can show `artifacts_processed` against its expected total and a completion ratio.
Counters and phases describe instrumented boundaries only; an absent counter is not a measured zero.

All of this attaches to an active span, so replacing `operation_span` (the switch used by the
operation-telemetry overhead comparison) disables the sampler, progress records, phases and the
new counters as well. See
[performance assurance](../operations/performance-assurance.md#metrics-and-comparison).

## Existing derived views

`appsec-review metrics --run-id <id>` deterministically rebuilds and persists
`data/telemetry/summary.json` using `appsec-review/run-metrics/7`
(historical summaries use `/6` or earlier; `/6` summaries lack `triage_reduction`; `/5` summaries
also lack `operation_progress`,
`operation_hotspots` and the span `phases`/`expected`/`thread_states`/`progress_count` fields, and
their absence is not zero). It separates end-to-end wall time, per-job wall spans, summed
concurrent task time, queue delay, completed and still-running work, reuse, processed counts/bytes,
critical-path candidates, and bounded p50/p95/max rankings by stable operation identity. The JSONL
events remain authoritative; the summary is a regenerable operator view. Job publication does not
refresh it, because it re-verifies every handoff in the run; run-level drivers write it once (the
Dagster `complete` op and error-state handlers, `GraphRunner`, a standalone `launch`, and the
standalone tree-sitter graph), so a summary read mid-run can trail the event stream.
The [end-of-review telemetry report](../operations/telemetry-report.md) renders both, read-only,
into one LaTeX/PDF rollup per run.

Operation spans feed three views. `resource_spans` holds one row per `OPERATION_COMPLETED`, now
including `phases`, `expected`, `thread_states` and `progress_count`. `operation_progress` (at most
200 rows, ordered by `started_at`) lists spans with `OPERATION_STARTED` and no
`OPERATION_COMPLETED`. Each row carries the correlation (`run_id`, `job_id`, `attempt_id`,
`span_id`, `parent_span_id`, `stage`, `unit_id`, `scope_id`), `started_at`, and the last progress
snapshot (`last_progress_at`, `progress_sequence`, `elapsed_ms`, `work`, `expected`, per-counter
`completion_ratio`, `phases`, `thread_states`, `thread_state_now`, `wait_channel_now`), plus a
`state`. The state is `running`, or `lost` when a job terminal closed the attempt or the last
progress is older than three times that record's `progress_interval_ms` relative to the newest run
event. A span with no progress record has `last_progress_at: null` and can become `lost` only through
its closed attempt. `operation_hotspots` ranks the top 20 completed spans by `duration_ms`, with
`job_id`, `attempt_id`, `span_id`, `stage`, `unit_id`, `terminal_status`, `duration_ms`,
`thread_off_cpu_ratio`, `d_state_ratio`, `top_wait_channel`, `dominant_phase` and
`dominant_phase_wall_ms` (the phase with the largest `wall_ms`), and the per-item rates
`ms_per_artifact` (`duration_ms / artifacts_processed`) and `fsync_calls_per_shard`
(`fsync_calls / (shards_built + shards_reused)`). A ratio or rate is null when its inputs were not
recorded or its denominator is zero.
Operational diagnosis is described in
[metrics operations](../operations/metrics.md#diagnosing-a-slow-or-stuck-step).

The additive `project_image_builds` view reports preparation starts, fresh builds,
reuse, failures and failures by language family. Image preparation is paired by
`build_unit_id`, including `PROJECT_IMAGE_BUILT`, `PROJECT_IMAGE_REUSED` and
accepted-repair reuse as terminals; unrelated repair failures do not close that
phase. A handled `PROJECT_IMAGE_BUILD_FAILED` is a nested preparation gap, not a
failed Dagster step or `TASK_FAILED`. Concurrent starts/terminals need not be
adjacent. Ordinary split task failures separately close FAILED step/attempt state;
new-contract terminal Dagster failure recording supplies graph/run terminal events
when success-only finalizers are skipped. Historical events are not rewritten.

The additive `owasp` section resolves `OWASP_ASSESSMENT_RECORDED` to the hash-verified workbench
report. It retains each publication attempt and the latest coverage denominators without summing
the same rows across retries. A missing, changed, or invalid latest receipt is a named gap, not a
fallback to older coverage. New dispatch starts and completed calls remain separate, so an
in-flight request is not zero work or completed coverage. Input-index retrieval, batch
source/citation resolution, and model-requested expansion are separate counters; worker metrics carried into independent review
are read once from the final report, not summed again from intermediate worker events.
`OWASP_MODEL_REUSED` records verified reuse with no new dispatch, and
`OWASP_RETRIEVAL_COMPLETED` distinguishes succeeded, denied, failed and budget-skipped requests. A failed one
also records what was asked for (`requested`) and the error text (`failure`), both redacted and at most 300 characters.

The additive `review_flow` section retains control-evidence projection and package/lane publication
milestones, manifest pins, and the latest cell disposition per attempt/cell. Cell metrics distinguish
fresh work, verified reuse, and not-launched work. Historical retrieval counts on reused cells are
not fresh queries. Absent milestones mean unrecorded execution, not successful zero-work stages.
Generic task/step/operation events supply stage timing and failures across the entire graph.
`model_invocations` now retains role/persona, cell, batch/package/lane, job-attempt/task correlation,
transport status, and available served identities. Transport success does not establish valid
assessment output: the OWASP attempt/cell receipt retains that separate disposition. Provider token
usage stays nullable; invalid usage is named rather than aggregated as zero. Configured recording
replay is labelled separately and contributes neither new inference nor historical token usage
to fresh-call totals. Cell dispatch attempts remain distinct from that fresh-call count.
Neither model counts nor publication/cell success establish findings or safety, and scripted/recorded transports do not
establish live-provider efficacy. Raw prompts, responses, source, and exception text are not emitted
by the shared model-call measurement helper.

Version 7 adds the `triage_reduction` section (`appsec-review/triage-reduction-metrics/1`). It
derives from the hash-verified artifacts bound by the accepted `job_inference_security_review`
handoff rather than from events: the lane A lead package manifest, the lane A document's
`lead_accounting` and `proposals`, and the claim ledger projection. Each admitted scanner lead lands
in one disposition (`survived_confirmed`, `survived_supported`, `dismissed_by_adjudication`,
`no_claim_raised` or `unresolved`), with breakdowns by lead family and scanner and two reduction
ratios that carry their denominators. Unadmitted leads are unreviewed, not reduced; unresolved leads
never count as reduced; dismissed and no-claim leads are triage outcomes, not confirmed false
positives. Unreadable or mismatched inputs make the section `available: false` with null counts and
named `integrity_gap_codes`. See [triage reduction](../operations/metrics.md#triage-reduction).

Version 4 adds the top-level `codeql` section (`appsec-review/codeql-execution-metrics/1`). Every
CodeQL action (database, analyze, compile, export) is one row derived from its
`TOOL_INVOCATION_COMPLETED`, `CODEQL_ACTION_SKIPPED`, or `CODEQL_ACTION_FAILED` event. Each event
carries language, source languages, build mode, action, query pack, pack version, and suite; runtime
comes from the hash-verified execution receipt. Rows are aggregated by query pack, by language, by
query pack x language, and by source language, each with per-status counts and runtime
total/min/max/p50/p95. Per-query rows come from the run-owned
`appsec-review/codeql-query-metrics/1` document named by the event's `query_metrics` identity;
an absent source is a named gap, never zero. See
[CodeQL execution telemetry](../operations/codeql-analysis.md#execution-telemetry).

The `review` section uses `appsec-review/review-metrics-semantics/1`. Source classification is
`appsec-review/source-counting/1`: language is extension-based; SLOC is the number of non-empty
UTF-8 physical lines (comments included); generated paths have a `generated` or `gen` segment;
vendored paths have a `vendor`, `vendors`, or `third_party` segment; and tests have a `test`,
`tests`, `spec`, or `specs` segment or a `test_`/`spec_` filename. `dist`, `build`, and
`node_modules` trees are excluded and reported as coverage gaps rather than silently counted.
Generated, vendored, and test files remain in language totals and are also reported as explicit
subtotals. Bounded, excluded, undecodable, or missing catalog input is a source coverage gap.

The additive `tree_sitter` view (`appsec-review/tree-sitter-metrics/1`) re-verifies correlated
start, execution and validated-output receipts, including invocation/run/job/attempt identity.
It reports per-invocation outcomes/resources/files/nodes/truncation, job-attempt groups and reuse;
timing separates summed invocation work, elapsed window, covered wall time and maximum concurrency.
Missing or conflicting receipts/resources keep explicit gaps, nulls and completeness flags.
`memory_peak_bytes` is the maximum individual container peak, not concurrent aggregate memory.

Build outcomes come from accepted language-build receipts. A reused successful receipt counts as
reuse rather than fresh success; any receipt with producer gaps also increments the gap count.
Artifact reference totals count each build-unit-to-artifact edge. Content-deduplicated totals count
one SHA-256 identity globally, while per-language/build-unit/family groups retain every reference.
Conflicting sizes for one digest are an integrity gap.

CodeQL database and query time resolve to immutable execution receipts; reused checkpoints resolve
to immutable checkpoint receipts and contribute zero work. Groups retain scope, language, project
root, build unit, profile, and query-suite identity. `summed_work_ms` sums producer work, while
`wall_span_ms` is the union of event intervals and therefore does not double-count concurrent work.
The view includes p50, p95, maximum, fresh/reused counts, and language/project/profile rollups.
Missing receipts, failed producers, and planned scopes without timing remain explicit gaps.

Raw SARIF/tool observations are not finding counts. `finding_states` counts emitted
`FINDING_TRANSITION` events; it is not the accepted inference review's final-state snapshot.
Use the implemented [finding-metrics domain](finding-metrics.md) for accepted report membership,
labelled triage effectiveness and lifecycle comparisons. Its independent labels and retained
evidence remain necessary; neither observation volume nor a model's dismissal establishes a
true/false label. T-150's protected decision audit is now implemented, but it does not turn
lifecycle events into truth labels or complete every lead-stage adapter. T-077 retains that
remaining attribution scope in the [single TODO registry](../TODO.md).

For fleet/control-plane state, `python deploy/dagster/bin/run_report.py` reports the live Dagster
run list alongside bounded slow-operation rankings collected from available summaries. It separates
completed, queued, genuinely running, stale, and orphaned Dagster records. `--stale-seconds`
controls classification; the command is read-only.

## Evidence-completion tracking (commissioned)

The user requires telemetry and metrics from the first implementation of the
[completion lanes](evidence-completion-and-remediation.md#11-parallel-implementation-decisions),
not instrumentation added after rollout. Integration `b702eb7` adds completion aggregates and
remediation/dossier events to the existing system. Checkpoint `18eae9f` adds aggregate parity for
real PoC/native statuses, capability maps, flags and nonadditive limits. Remediation follow-up
`e769645f` preserves unknown token dimensions/null versus genuine measured zero and emits unavailable
metadata. Final `dd9c9ad` adds actual chain composition/challenge/publication, PoC outcome,
gate capability/admission and report assembly events. The table below records the complete tracking
requirement, not a claim that every producer emits every dimension or provider usage measurement.

Reuse [`EventLog.write`](../../src/appsec_review/observability/events.py) through `context.events`
and [`aggregate_run_metrics`](../../src/appsec_review/observability/telemetry.py), retaining the
canonical pipeline stream and regenerable `data/telemetry/summary.json`. No separate telemetry
backend or Azure service is requested.

[`observability/completion.py::completion_metrics`](../../src/appsec_review/observability/completion.py)
first added `completion` to <!-- historical:begin -->`appsec-review/run-metrics/3`<!-- historical:end -->; combined source `6975aef2` retains
the same `completion-process-metrics/1` semantics in <!-- historical:begin -->`run-metrics/4`<!-- historical:end -->, alongside the existing
review and new CodeQL/OWASP/review-flow/Tree-sitter views.
Its `semantics` is `appsec-review/completion-process-metrics/1`, with
`authority: observational_process_metrics_not_security_evidence`. Fixed lanes are
`attack_chains`, `poc_generation`, `remediation_planning`, `remediation_validation`, `dossiers`,
`publication_gate`, `report_publication`. Chains are selected by inference `step_id=attack_chains`
or the `INFERENCE_REVIEW_ATTACK_CHAIN` event prefix; other lanes map fixed job ids.

Each lane contains `observed` and `events`. Each event has the following closed aggregate shape:

| Field | Meaning and bounded dimensions |
| --- | --- |
| `count`, `counters`, `outcomes` | Event count, allowlisted attempted-work sums and closed statuses; outcome maps retain their `outcomes`, `outcome_counts`, `by_kind` or `by_status` prefix. All seven actual PoC statuses are accepted: `compile_verified`, `compile_failed`, `artifact_generated`, `policy_denied`, `insufficient_evidence`, `not_applicable`, `unsafe_to_attempt`. Native adapter outcomes include `passed`, `baseline_failed`, `patched_failed`, `unsafe`. |
| Capability maps | `attachment_counts`, `gap_counts`, `omitted_counts`, `certified_outcome_counts` become prefixed counters; `dispositions` become prefixed outcomes and Boolean `enabled` values become flags. Only `poc_generation`, `attack_chains`, `remediation_planning`, `remediation_validation`, `dossiers` are valid capabilities. These are event observations, not a replacement for frozen configuration or accepted manifests. |
| `flags` | Counts by Boolean value for `explicit_poc_admission`, `frontier_truncated`, `pdf_requested`, `render_failed`, `baseline_attempted`, `patched_attempted`, `usage_unavailable`, and the fixed capability `enabled` map. |
| `dimensions` | `kind`: `confirmed_finding`, `poc`, `refuter`, `weakest_link_verifier`; `adapter`: `native_syntax`; `role`: `remediation_writer`, `remediation_reviewer`. No arbitrary identity becomes a label. |
| `limits` | Per-event observed `{min,max}` ranges for `max_dossiers`, `max_source_excerpts`, `max_evidence_rows`. Configured limits are **never summed** across retries or counted as work. |
| `unavailable_token_measurements` | Number of explicit-null `input_tokens`, `output_tokens`, `cache_tokens` measurements, not missing turns. Separately, `counters.usage_unavailable_count`, when emitted by a producer, counts turns with unavailable usage. Omitted fields are not invented as zero or counted as explicit nulls. |
| `duration_ms` | `count`, `p50`, `p95`, `max`, `summed_work`; summaries are null when no duration was emitted. |

Capability `enabled`/`dispositions` maps are admitted only for
`FINAL_PUBLICATION_GATE_CAPABILITIES_VERIFIED` in the publication-gate lane (`b9e69d17`).
Generic step lifecycle disposition lists are not capability maps or measurement failures.
The [historical owner all-lane result](../reviews/evidence-completion-documentation-inventory.md#acceptance-ledger)
at `039b24e4` observes all seven lanes with zero measurement gaps while preserving legitimate
review/source/redaction gaps. It uses offline model/compiler/renderer boundary doubles, not live
runtime reproduction. Zero telemetry gaps does not establish complete evidence or current-main
acceptance.

Invalid/nonfinite/negative/oversized measurements and invalid capability/outcome mappings increment
`measurement_gap_count`; at most 200 named `measurement_gaps` are retained.
`COUNTERS`, `OUTCOMES`, `OUTCOME_FIELDS`, `LIMITS`, `CAPABILITIES`, `CAPABILITY_COUNTERS`, `FLAGS`
and `DIMENSIONS` are closed in the source module. Aggregator support for a field does not prove a
producer emitted it; synthetic metrics fixtures do not substitute for actual process observations.
Checkpoint `0ece65d3` adds the real chain challenge map's `not_launched` status to the aggregate
allowlist, with a full `CellStatus`-shaped regression. Its presence still does not establish
accepted challenge coverage. Aggregate counters
exclude arbitrary text, candidate ids, paths, provider prose and raw payloads.

These are event-scoped **attempted work**: retries count; neither stage totals nor overlapping
durations may be summed as unique candidates or end-to-end wall time. `observed=false` is not a
measured zero or a complete missing-producer audit. Producer manifests, frozen config and
integrity/coverage accounting remain necessary.

| Surface | Required process observations |
| --- | --- |
| Stages and attempts | Start/terminal correlation, duration, attempt/reuse and stage progress, enabled/disabled or empty-scope disposition, caps, gaps and failures; unmatched/conflicting lifecycle records remain explicit. |
| PoC candidates | Eligible and terminal candidate counts; policy refusal, unsupported/unavailable, compile outcome, cap/timeout and producer failure. Compilation remains distinct from runtime execution. |
| Chains | Seed/composition/challenge counts, terminal continuity decisions, bounds and missing-edge/verification gaps before ledger sealing. Metrics cannot replace the accepted chain manifest. |
| Remediation | Findings taken from the [filtered issue stream](filtered-issue-stream.md), proposal outcomes and byte-edit applicability; adapter selections, static/build/manual outcomes, rejections and adapter failures. No `fixed` or runtime-success counter follows from a static/build check. |
| Dossiers | Eligible confirmed-finding/PoC counts, source retention, per-item render status, PDF success/failure/timeout, output counts, duration, caps and cleanup gaps. A retained LaTeX source is not a successful PDF. |
| Gate and report | Accepted input/capability accounting, certified attachment counts, integrity failures and missing-producer/coverage gaps, without inventing target evidence from throughput. |
| Model work | Correlated model/retry/duration and provider usage where emitted. Unknown token/cache/cost data remains unknown, not an instrumented zero or an inferred bill. |

Use low-cardinality stage/lane/status/adapter/error-class aggregates. Exact run/attempt/candidate
and artifact hashes are diagnostic correlation fields, not unbounded metric-label dimensions.
Do not double-count per-item outcomes again as stage summaries or add overlapping inclusive
durations as wall time. Failed, skipped, capped and disabled work must remain distinguishable.

Producer fields must be allowlisted before `context.events.write`: its attempt log receives fields
before the central writer bounds/redacts them. Never emit source, patch or PoC payloads, raw prompts,
credentials or arbitrary model/compiler diagnostics into either stream. Use counts, closed statuses,
bounded error classes and resolving hashes instead; existing key-based redaction is not permission
to log arbitrary content under a different key. Metrics are operational accounting, not admissible
security evidence or a public dossier payload. See [metrics operations](../operations/metrics.md)
and the [dossier input inventory](dossier-data-inventory.md).

### Lookup records from worker processes

[Lookup worker processes](retrieval-surfaces.md#lookup-worker-processes) write their own
`RETRIEVAL_QUERY` and `RETRIEVAL_SUBOP_COMPLETED` records, in the name of the calling job. A worker
holds these two kinds and appends them together, under one acquisition of the log's file lock: once
the oldest is a second old and the worker is between lookups, before any other record it writes, and
when it exits. Every other record, and every record of an ordinary process, is written at once: the thread
that writes it returns when it is in the file.

- `sequence` and `event_id` are given when the record is written. `timestamp` is when the lookup
  ended, so it can be earlier than that of the record before it, by about a second plus the length of the
  worker's next lookup. Order records by `sequence`; take the lowest and highest `timestamp` for a span
  of time.
- `worker_wait_ms` is how long the lookup waited for a worker. `duration_ms` does not include it.
- `RETRIEVAL_WORKER_LOST` (level `ERROR`) reports a worker that ended or was ended during a lookup:
  `worker_pid`, `worker_exit_status`, `outcome`, `attempt` and `lookup_records_possibly_missing`, the number of
  records it still held (`-1` when unknown).

### Measuring retrieval and model overhead

For lookups, use `RETRIEVAL_QUERY` for counts and inclusive `duration_ms`.
`RETRIEVAL_SUBOP_COMPLETED` explains where that time went. `shards_candidate` describes
the size of each queried index set (inclusive across nested lookups); `shards_opened`
counts SQLite opens, including custody checks, not distinct shards.
`route_cache_hit` is null for a scan, not a miss. `snapshot_cache_hits` and
`snapshot_cache_misses` count shard snapshot decisions. The aggregate `retrieval_queries`
includes a measured-query denominator for each shard subtotal: historical logs without
the field are not zeroes. Use the caller's `job_id` and `caller_kind` to separate
admission, evidence fulfillment, identity resolution, OWASP, and cell queries.

The aggregate `retrieval_failures` counts lookups that gave no answer, per tool:
`<tool>:timeout` for an exceeded deadline, `<tool>:unanswered` when no worker process answered it and
`<tool>:graph_lookup_unavailable` for a missing or different graph or CFG lookup index. An empty
result of such a lookup is a coverage gap. A lookup that lost two worker processes
(`lookup_unanswered: lost` in its record) has no result: it is raised as a fault of the machine.

Read prompt size from the turn receipt or model invocation, not both. `catalog_deduped`
means the rendered prompt actually used typed signatures in place of repeated full schemas.
`prompt_bytes` counts the UTF-8 user message and any separate system guidance, excluding
transport framing. `guidance_bytes`, `capability_card_bytes`, `transcript_bytes`,
`tool_catalog_bytes`, and `task_input_bytes` measure rendered values; task input excludes
the catalog value. Other envelope fields and JSON delimiters mean the sections need not
sum to the total. These are byte counts, not provider tokens. `cache_tokens` measures provider-reported
cache reads; `cache_write_tokens` measures writes. Neither reduces `input_tokens`. Only
new model completions contribute to the token subtotal, not OWASP attempt copies or replay.
`client_reused` describes the SDK connection, not reuse of a model response; cold-start
latency is measured for a new client and is zero on reuse. Missing measurements remain unknown.
