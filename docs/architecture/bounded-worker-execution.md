---
title: "Shared bounded model execution"
kind: "architecture"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_inference_security_review"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Shared bounded model execution

`src/appsec_review/inference/execution.py` supplies **mechanics, not an agent framework**.
Each job still constructs its own request, authorizes its own retrieval, validates its own final
answer, and decides whether that answer is a finding, abstention, unresolved obligation or gap.
The engine does not grant tools, load guidance, choose personas, run commands, or change a
claim's state. Scoring and the attack-chain continuity-policy helpers remain deterministic;
the separate chain composition/refutation/verifier workers are model-backed callers of the
bounded cell machinery, not additional authority supplied by this engine.

## Stable interfaces

`Infer(request, *, timeout_seconds) -> ModelResult`, `ModelRequest`, and `ReviewModelRequest`
remain the transport interfaces. Provider authentication, SDK setup, tool denial and process
cleanup stay inside provider modules. Test doubles replace this boundary, not the shared loop.

An `Execution` bounds one sequential conversation:

```python
execution = Execution(
    timeout_seconds=profile.timeout_seconds,
    max_calls=call_limit,
    context=CallContext(run_root, run_id, job_id, attempt_id, step_id, task_id),
)
result = execution.call(infer, request, timeout_seconds=profile.timeout_seconds)
```

The optional context defaults to the current immutable job publication scope. Explicit contexts
also support bounded `package_id`, `lane`, `batch_id`, `build_unit_id` and `case_id` correlations.
Before each request the engine applies the shared refusal rule: a request that a Copilot model
refuses goes unchanged to the next model of `[inference].refusal_fallback_models`, and the receipt
records which model answered ([rules](../operations/model-profiles.md#when-a-copilot-model-refuses)).
A finished call also counts as progress for the stall clock of its stage
([`stall.py`](../../src/appsec_review/stall.py)). That clock ends a stage only when nothing in it
has finished for the configured time ([shared time limits](../operations/job-tuning.md#shared-timeouts));
it stands still while the provider itself refuses calls.

A legacy `ModelRequest` adapter can pass its exact bundle pin as `guidance_sha256`; otherwise the
summary's valid `guidance_bundle_sha256`, or a digest of the exact guidance content, identifies
the guidance. No free-form correlation dictionary reaches general telemetry.

The engine shares a monotonic deadline across turns and retry waits. It checks cancellation
before admission and after the transport returns, limits physical calls, bounds serialized input
(including transcript) and output, optionally bounds cumulative output bytes, normalizes usage,
and retains an immutable `CallReceipt`. Optional `CallAccounting.reserve/settle` hooks admit
before the start event and settle in `finally`, including cancellation and rejected output.
Admission refusal is not reported as a physical provider call.

`RetryPolicy` holds finite attempts, the timeout/provider/schema switches and the configured
backoff schedule. `Execution.retry` checks the category, waits in cancellation-aware slices no
longer than 100 ms, and cannot extend the conversation deadline. Once the schedule is exhausted,
its final delay is reused; an empty schedule means no delay. First-error mode permits one attempt.
Adapters may retain a stricter repair policy; remediation's invalid final remains terminal.

Cancellation is cooperative. A synchronous arbitrary Python callback cannot safely be preempted
by abandoning a thread. The `Infer` contract requires a transport to honor the supplied timeout,
finish or positively diagnose cleanup, and never return a success while cleanup is unconfirmed.
Provider implementations, rather than an extra runtime supervisor, own process/SDK cancellation.

## Fixed text in the system part of a request

Copilot caches the system text across sessions, but never the start of a message. A worker that sends the
same long text with every question should therefore use `FixedTextRequest` (`inference/request.py`) in place
of `ModelRequest`. It takes one more value, the name of a listed text:

```python
FixedTextRequest(role="lean_proof_writer", fixed_text_name="lean-proof-writer", ...)
```

The list is `pipeline/guidance/fixed-texts.json`: for each name, the only role that may use it and its files
in order. `guidance/fixed_text.py` reads them whole when the request is built. A request can't supply text
of its own, so target code, claims and model answers have no way in. Only files under
`pipeline/prompt-fragments`, `pipeline/skills` and `src/appsec_review` are accepted, without links or `..`, and
a runtime skill only if it is registered for the job of that role's worker.

| Provider | Where the text goes |
|---|---|
| `copilot-sdk` | `system_message` in `append` mode |
| `anthropic-api` | start of `system`, before persona and role (the adapter sets no cache markers) |
| `claude-cli` | start of the message, because the CLI gets only a message |

The text and the path and SHA-256 of every file are part of the request. Its digest, recording, replay and
byte limit include them, saved wire prompts contain the text, and a copy made with `replace()`, such as a
request to a fallback model, loads the same text again. Requests of the other two classes don't change.

Measured with `claude-opus-5.6` and the 140,913 characters of `lean-proof-writer`, in two separate processes
one after the other: the first call wrote 68,011 of its 69,371 input tokens to the cache, the second read
68,416 and wrote 951. Calls that start at the same time weren't measured. Each may write the text itself, so
let one call finish before starting several in parallel.

A `ModelAgent` (`lean/asking.py`) with a `fixed_text_name` sends such requests. It leaves out of the message each
section of its guidance bundle that the fixed text has word for word, but never the task. The bundle in the run still
pins all of them. Leaving out other parts of the question that the fixed text has, and asking the first one alone, is
up to the job. The [proof writer](../operations/job_lean_determination.md#model-usage) does both.

## Failure and usage contracts

`inference.errors` defines the closed categories `timeout`, `cancelled`, `provider`, `schema`,
`budget`, and `contract`. `ProviderError` explicitly says whether a failure is transient.
`ModelOutputError` is a schema/decoding failure, `ModelTimeout` is a real `TimeoutError`, and
`ModelCancelled` preserves cancellation control flow. A programming exception is not inferred to
be a provider outage. Neither is a model process on this machine that was killed or died: that is `worker_died`,
which gets two more tries and then faults the step. Unexpected application/integrity errors retain evidence and propagate.

`inference.usage.Usage` keeps input, output and cache reports independently. Missing, negative,
boolean and noninteger token values become **unknown (`None`)**, not zero. A known partial sum
must not be presented as a complete actual total. Token-derived byte estimates are bounds on
serialized material, not measured tokenizer usage.

`ModelResult.usage_source` is `provider` or `replay`. Replay preserves historical reported values
with their provenance but adds no new billable tokens. Cache tokens are separate reports, not
silently subtracted from input tokens. Unknown-usage reasons include `provider_usage_missing`,
`invalid_provider_usage`, `no_provider_response`, and `recorded_replay`.

Budget snapshot `input_tokens`/`output_tokens`/`cache_tokens` retain backward-compatible **known
subtotals**; use `actual_input_tokens`/`actual_output_tokens`/`actual_cache_tokens` for complete
actual totals, which are null while reports or live reservations leave them unknown. Native SBOM
integer publication counters likewise remain known subtotals; its `usage_totals` and
`known_usage_subtotals` qualify the complete versus partial figures explicitly. Reused cell
receipt counts describe the historical receipt, not a new dispatch; `reused`/`reuse_source`,
the run budget and physical model-call events distinguish that reuse from new spend.

When a parsed reply exceeds its output-token cap, `Execution` raises `ModelTokenCapExceeded`
with the parsed result while preserving failed-call accounting. The review-cell adapter may keep
an otherwise valid **final** answer, with a `model_token_cap` budget gap and all ordinary
expansion/citation checks. An over-cap retrieval turn cannot continue. This exception does not
erase the overrun, increase a budget or turn every failed execution into a usable result.

## Run budget admission and settlement

The inference-review job opens a `JobBudget` in its own attempt directory (`budget/budget.json`), so a
new attempt of the job starts with a new ledger. `JobBudget.for_run`, which keeps one ledger for the
whole run and imports those of earlier attempts, exists but no job calls it now. As shipped the
job has no total time limit (`timeout_seconds = 0`), only the stall limit `stage_stall_seconds`.

```python
reservation = budget.reserve_call(
    owner_id=owner_id,
    input_tokens=request.max_input_tokens,
    output_tokens=request.max_output_tokens,
    replay=False,
)
# None means do not launch.
budget.settle_call(reservation, usage=usage, dispatched=True)
```

Under the existing kernel lock, admission includes known spend, conservative unknown-spend
liabilities, and all in-flight reservations. It reserves one turn and the requested input/output
maxima before dispatch. A response settles actual reported usage even when the provider exceeds
those maxima. Unused reservations are released. A failed/cancelled dispatched call has unknown
possible spend: it releases its live reservation but retains a conservative admission liability.
An undispatched call is settled with `usage=None, dispatched=False`.

Settlement identities are immutable and idempotent; conflicting repeated settlement is an
integrity error. Replay is accounted separately. These are **launch limits, not hard billed-cost
guarantees**: a provider may overrun, or fail without reporting its spend. Exhausted work keeps
named budget gaps rather than looking clean.

An exhausted budget does not forbid revalidating an existing immutable receipt. Already-selected
team work can reconstruct prior claims in a no-new-calls context; it cannot use that path to
bypass fresh team or call admission.

`reconcile_owner(owner_id, cessation_evidence=..., dispatched=True)` handles positively stopped
abandoned ownership. Age alone never reclaims it. The evidence string must identify immutable
run-owned evidence proving cessation; the budget validates the bounded string, and the lifecycle
caller is responsible for verifying the evidence. `dispatched=False` requires proof that *every*
remaining reservation for that owner was never dispatched.

## Active timing and compatibility

New review-job budgets select `active_v2`; the default for other callers is `wall_clock_v1`. Existing or imported wall-clock budgets never silently
switch semantics.

`resume_execution(owner_id)` opens an active owner; `pause_execution(owner_id,
cessation_evidence=...)` closes only that owner and requires it to have no live reservations.
Overlapping owners contribute the union of their active intervals, not the sum. Reusing an
already-closed owner is invalid: a new immutable invocation needs a new identity.

The review adapter uses an attempt/cell/invocation owner around bounded cell execution, including
retrieval and backoff. Normal completion/reuse closes that interval against the verified terminal
cell receipt. Time between such intervals, including a repair pause, is excluded. An interrupted
or integrity-failed invocation remains conservatively open until its lifecycle owner establishes
cessation and reconciles it. This is budget accounting, not a replacement runtime state machine.
Spend and all earlier receipts of one ledger remain cumulative through pause/resume.

Budget v1 imports (through `for_run`) retain their original counters and wall-clock origin. Previous attempt-local
ledgers are imported once with pinned identities; ambiguous or changed historical inputs fail
explicitly. Historical usage quality is `legacy_unverified`, since old zero-filled counters
cannot prove complete billed usage. The snapshot exposes selected elapsed time, cumulative
active time, active owners, live reservations and reserved amounts separately.

Review-cell executor `/4` fingerprints the changed mechanics, so older semantic behavior is not
silently reused. Old cell receipt bytes are never rewritten. The blue-only memo remains a
revalidated pointer to immutable same-run results; verifiers and judges do not share that memo.
Garnet outages remain optional-cache misses with visible diagnostics.

## Recording, replay and telemetry

Recording v3 stores closed, bounded error envelopes instead of recreating arbitrary exception
classes. It preserves timeout/cancellation/provider/schema/contract semantics and safe bounded
diagnostics. No replay path imports an exception class named by a recording or executes a
recorded command. Legacy v1 successful responses remain readable; legacy v1 errors are explicitly
rejected because their lost semantics cannot be recovered safely.

A `schema` envelope keeps what a successful result keeps: the reply text (`raw_response`, bounded
by the request's typed output budget at eight bytes a token and capped at 2 MiB, with
`raw_response_truncated` recording a clip), the extracted `rejected_output`, the provider's
`stop_reason` and `usage`, and a closed `failure_class` (`empty_reply`, `no_json_object`,
`schema_mismatch`, `several_objects`, `truncated_output`, `refusal`). Envelopes written before
these fields existed stay readable with the diagnostics unknown. The Claude CLI parser accepts,
besides a schema-bearing object, the exact complete field set of a native dependency resolution
proposal without its `schema` field; the request fixes the schema and the job's validators still
authorize every value (T-5022).

When a Copilot reply reaches the output limit, the runtime asks the model to continue, up to twice, and
reports only the last reply as an assistant message. The adapter takes the earlier text from the raw
events and joins the parts only between JSON tokens, where nothing can be lost or repeated unnoticed. In
every other case, including a part without a raw event and a last reply that was cut off too, the call
ends as `truncated_output` ("answer cut off"), even if the last part alone would parse. Token counts
always cover all parts.

The Copilot adapter sends `max_input_tokens` and `max_output_tokens`, each lowered to what the model
allows. The runtime refuses a prompt over the input limit before sending it: the call ends as
`model_token_cap` with the prompt size, without a reply and without provider cost. If the runtime sends a
shortened prompt instead, the reply is dropped and the call ends the same way, with the tokens it used. Not every output limit
can be applied: the runtime fixes it for Opus models and sends none for GPT and Gemini models. The call
receipt and `MODEL_CALL_COMPLETED` therefore record, in `model_limits`, the configured value of each limit,
the value the runtime reported and a status: `applied`, `capped` (the runtime used less than configured),
`not_applied` (it used more, or no limit) or `unknown` (it reported nothing).

Next to it, `model_answer` records how the answer came about: `finish_reason` of the last reply,
`reasoning_tokens` of all replies together, `parts` (how many replies make up the answer; 2 or more means that
the model was asked to continue at the output limit) and `calls` with the finish reason, output tokens and
reasoning tokens of each reply in order. Reasoning tokens are included in the output tokens, not added to them.
A value the provider doesn't report is `null`, never an estimate: `reasoning_tokens` for the whole call is `null`
as soon as one reply lacks it, and `parts` is `null` if the call failed before its last reply. The direct
Anthropic and Claude CLI adapters don't fill `model_answer`.

`transport` records how the Copilot adapter delivered the request: `sent` (`whole`, or `continued` in the session of
the turn before), `runtime_tokens` (the size of the session by the runtime's own count), `messages_removed` and
`compaction` (whether the runtime shortened or summarised the history) and `discarded_answers`. It is not part of
the request hash and `null` for other adapters, replayed answers and older receipts. See
[Conversations and the prompt cache](../operations/model-profiles.md#conversations-and-the-prompt-cache).

`APPSEC_REVIEW_MODEL_RECORDING` selects the mode. Without a value nothing is recorded or reused.

| Mode | What it does |
| --- | --- |
| `reuse` | Records each answer with the hash of its request. A restarted attempt of the same run, job and unit gets a recorded answer when the request is exactly the same, without a provider call. |
| `renew` | Records too, but uses no answer of an earlier attempt, now or later. |
| `record` | Like `reuse`, and also keeps the full request for a replay elsewhere. |
| `replay` | Never calls a provider; reads `APPSEC_REVIEW_MODEL_REPLAY_DIR` and fails on a mismatch. |

Refusals, timeouts, provider failures, answers over a limit and answers changed by secret redaction are
never reused. An invalid answer is reused only as a step of its conversation: the job validates and
rejects it again. A recording fault never fails a model call. See
[reusing paid answers](../operations/recovery-repair.md#reusing-paid-answers-after-a-restart).

Under `data/inference-recordings/`, `record` files are `<job>/<request-key>.<sequence>.json`; `reuse` and
`renew` files are one folder deeper, under the first two hex digits of the key. Repeated identical calls
reserve their ordinal at admission, not completion. Request canonicalization accepts integer values in `-(2**63) <= n < 2**64` so
unsigned 64-bit debug-symbol addresses serialize cleanly. Copy `recording-root.json` **with** the
job directories when replaying elsewhere. Malformed envelopes, mismatched roots/requests and replay
misses are explicit integrity failures, never an invitation to call a live provider.

Shared hash-only execution receipts live under
`data/inference-executions/<job-attempt-digest>/<execution-id>/<sequence>.json`.
Existing specialized receipts retain the semantic result, retrieval provenance and final
validation decisions. General `MODEL_CALL_STARTED`/`MODEL_CALL_COMPLETED` events use the existing
`PipelineLog`/`emit_model_event` contract with request/guidance/attempt identities, retry number
and closed reason, requested and reported provider/model, usage availability, and failure
category/code. Terminal statuses include `SUCCEEDED`, `FAILED`, `TIMED_OUT`, and `CANCELLED`.
Prompts, model answers, source text, exception messages and secrets do not enter these events.

## Verification boundaries

The package's deterministic unit coverage and exact commands/results are recorded in
[`../tasks/2026-11-06-bounded-worker-execution.md`](../tasks/2026-11-06-bounded-worker-execution.md).
The new suites under `tests/integration` and `tests/acceptance` are explicit manual checks,
excluded from implicit unit collection. They were **written, not run** for this package.
No passing unit result establishes live provider cancellation, a live review, deployment,
integration or acceptance success.
