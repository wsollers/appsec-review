---
title: "Dossier publication operations"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_dossier_publication"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Dossier publication operations

Status: producer delivered in `065f736c`, centrally wired in `b702eb7`, assurance compatibility
fixed in `7641fa5` (2026-10-28). The semantic job, protected loader, renderer, typed settings and
receipts are implemented. Checkpoint `18eae9f` aligns shared review `/3` acceptance and nested
bindings. Final `dd9c9ad` delivers PoC/gate/report `/2` and exact dossier membership/file/receipt
certification. The owner verified the [seeded PDF sample](#verified-seeded-sample), accepted
review `/3` to dossier path and repeat rendering. Historical native all-lane source `039b24e4`
also passed with offline model/compiler/renderer boundary doubles; see the
[bounded acceptance ledger](../reviews/evidence-completion-documentation-inventory.md#acceptance-ledger).
Neither result is live reproduction, current-main authorization or a full-repository clean result.
The [source-verified data inventory](../architecture/dossier-data-inventory.md) lists actual
producer/index/query/provenance surfaces and unavailable capabilities.

## Membership and placement

The [approved completion contract](../architecture/evidence-completion-and-remediation.md#11-parallel-implementation-decisions)
requires one protected developer dossier for **each confirmed finding**, irrespective of whether
its investigation originated in a document or source code, and a separate dossier for **each
accepted PoC candidate outcome**. Failed, declined, unavailable and unsupported PoC outcomes
still need an accounted dossier with their limitations. Supported claims are not promoted to
confirmed findings by PoC generation or dossier rendering.

The registered graph is review (including chain ledger/manifest before sealing), decoupled parallel
compile-only PoC (`job_poc_generation`) and `4x` parallel planning/validation
(`job_remediation_planning` -> `job_remediation_validation`), then `4x` parallel dossier PDF
publication (`job_dossier_publication`, embedding deterministic source/binary `FlowDiagram`
code-flow visuals across Markdown, HTML and TikZ/PDF), **one final gate**,
and the parallel terminal leaves (`4x` parallel `job_final_report_publication` PDFs, `1x` single-load
`job_openvex_export`, and [`job_detailed_finding_report`](job_detailed_finding_report.md)). Dossiers never consume the final gate: that would create a cycle.
The gate certifies their manifest, and the report exposes only certified references and statuses.
The [PoC](poc-generation.md) and [report](final-report.md) pages describe exact `/2` certification;
an ordered graph alone does not make incompatible old accepted handoffs usable.

The implemented units in
[`job_dossier_publication/job.py`](../../src/appsec_review/jobs/job_dossier_publication/job.py) are:

```text
load.verify_inputs -> dossiers.create -> acceptance.publish_handoff
```

`load_inputs` uses the shared accepted-review verifier, exact claim/package/hash binding and source
manifest. It verifies optional producer summary/item/gap accounting, that remediation only concerns
confirmed and supported findings in the [filtered issue stream](../architecture/filtered-issue-stream.md),
planning-to-validation identity, all nested artifact references and the chain manifest.
At combined source `6975aef2`, review `/3` requires and verifies both separate hunt and lead
package-manifest content hashes. Additional accepted binary/syntax/system-acquisition surfaces
are cataloged in the inventory, not automatically copied wholesale into a dossier: source
projection still reads only cited direct/analyst-assessed identities through bounded,
hash-verified `read_excerpt`. Missing source, trimming and redaction remain explicit dossier
limitations even when telemetry measurement gaps are zero.
`verify_snapshot` rehashes inputs and rejects accepted pointers that changed during publication.
The final publication checks that rendered plus omitted rows exactly partition confirmed findings
and accepted PoC outcomes. Source and producer integrity failures are not ordinary render gaps.

## Central settings

These are current defaults in [`appsec-review.toml`](../../appsec-review.toml), under
`jobs.job_dossier_publication.settings`; the closed parser is
[`DossierPublicationSettings`](../../src/appsec_review/jobs/job_dossier_publication/settings.py).
Settings and renderer/image identities are recorded in artifacts; the frozen run, not the current
checkout, determines an older run's configuration.

| Setting | Default / meaning |
| --- | --- |
| `enabled`, `render_pdf` | Both `true` for new configurations. Disabling PDF retains JSON/Markdown/HTML/LaTeX with `latex_only` and a policy gap. |
| `max_packages`, `max_dossiers` | 100000 verified packages / 200000 dossier candidates. Overflow remains in `omitted` with exact finding binding and `max_dossiers` reason. |
| `max_artifact_bytes` | 134217728 bytes (128 MiB) per bounded input or rendered artifact. |
| `max_source_excerpts`, `max_evidence_rows` | 4 excerpts / 24 citation rows. Cited accepted identities only; source retrieval uses two context lines. |
| `max_text_chars`, `max_code_lines`, `max_code_chars` | 1800 text characters / 40 lines and 4000 characters per code block; truncation records preserve omitted counts/hashes. |
| `image_tag` | `appsec-review/tool-report-latex:1.0.0` (`image_id` resolved from host-local `deploy/dagster/host-pins.toml`) |
| `render_timeout_seconds` | `"long_tool"`, a [shared timeout](job-tuning.md#shared-timeouts) (1800 seconds). A configured pin mismatch is an integrity failure, not successful degraded rendering. |

## Required retained evidence

The T-150 decision audit is an explicit protected input, verified with its original source
permissions and exact accepted pins. Dossiers can include its bounded decision basis and
verification limits, with opposing, qualifying and noncounted citations kept distinct from
support. Historical absence remains explicit; unbound or malformed present audit data fails.
The [canonical job page](job_dossier_publication.md) describes verification and excerpt ordering;
the [audit contract](../architecture/triage-verifier-enhancement.md#product-routes) owns its
protected route. No raw conversation or new worker/MCP grant is added.

### Evidence-grounded presentation

For T-5272's ordered-path slice the inference chain stage verifies only an existing finding's
cited `dataflow_path` in its pinned graph shard or stored `analysis/alternate-cpg` path.
Alternate paths retain ledger attribution as noncounted context, including exact node spans,
ordered incoming edges, resolution tiers and branch conditions. A missing or inexact endpoint
never licenses path enumeration. It does not search for paths between claims.
The optional `finding_paths` field in the accepted chain manifest carries separate static paths,
ledger relation and retrieval pins, mapped symbols/spans, controls and limitations. Dossiers
join by claim, adjudication, finding citation and accepted source manifest. The executive and
dossier renderers use the same protected path rows. Neither claims runtime reachability. No
current graph field attests that a call is inconsequential: no supported call is elided. Missing
or ambiguous links are marked `[unverified link]` (rendered in executive Markdown/HTML/PDF cards as `"reported domain transition (not a source-resolved boundary)"`); historical chain membership, legacy timelines,
source excerpts and unordered citations never establish a transition. The verifier headline copies only an explicit accepted finding
independence result (`independence_passed` / `independence_failed`); absence is `not_recorded`.
Recorded protected verification checks keep their original values and absence reasons.

Markdown, HTML and LaTeX use the same bounded document sections: decision basis, counterevidence,
qualifications, separate risk dimensions, remediation checks, omissions and resolving provenance.
Markdown escapes prose and fences inert code; it does not omit audit context for a shorter format.

Remediation reads the actual hash-bound `patch` reference from the accepted plan/validation
artifact (`remediation-exact-patch/1`). It displays bounded, redacted old/new text with original
byte offsets, baseline hashes, new-file absence proofs and the original patch artifact identity.
This is **not an applicable unified diff**; display normalization/redaction does not change the
referenced bytes. File/edit/text caps have explicit truncation records.

The headline follows the accepted **overall validation status**, not the strongest individual
check: rejected, inconclusive and manual-validation outcomes stay so even when applicability,
static or build checks passed. Without validation, `proposal_generated` is `proposal_only`;
manual design, insufficient evidence and capped planning retain their dispositions. No attachment
means `not_available`, not an invented fix or design requirement. Every check remains separate;
neither an applicable patch nor a build check proves a fix or runtime regression.

| Record | Operational meaning |
| --- | --- |
| Accepted input references | Review/job/ledger/manifest and exact claim/finding package/hash bindings; accepted optional producer handoffs, frozen settings and tool/guidance identities. No later `latest.json` discovery after certification. |
| Dossier JSON | Deterministic bounded developer projection, preserving evidence/adjudication/score/independence/shipment provenance, applicable attachments, coverage and unavailable dimensions. |
| LaTeX source | Deterministic escaped rendering input; retain it even when rendering cannot complete. |
| Markdown and HTML | Protected, deterministic views of the same bounded dossier document. Their exact hashes are certified in the private rendering receipt, not added to the public file map. |
| PDF | Publish only real rendered bytes with a hash-bound success receipt. Missing image, timeout, failure or cap is a named render gap, never a placeholder called a PDF. |
| Rendering receipt | New `appsec-review/dossier-rendering-receipt/2`: the existing dossier/run/status/visibility, file/tool/template/policy identities and gaps, plus required `additional_formats.markdown` and `.html` references. The new [closed private schema](../schemas/dossier/dossier-rendering-receipt-v2.schema.json) leaves the legacy `/1` read path unchanged. |
| Producer manifest/handoff | Exact accounting of eligible dossiers and every terminal rendering outcome, immutable attempt-owned paths/hashes, and explicit gaps. |

Outputs are new immutable directories under the attempt's
`steps/dossiers/tasks/create/items/<kind-and-finding-hash>/`: `dossier.json`, `dossier.tex`,
`dossier.md`, `dossier.html`, `dossier.pdf` only when rendered, and `receipt.json`. Available container execution/stream and
`report.log`, `report.pdfinfo.txt`, `report.txt` diagnostics are retained as protected artifacts.
The renderer removes its newly created `input` and `scratch` staging directories in `finally`;
the rendering receipt is not a fabricated separate successful-cleanup assertion.

[`reporting/dossier_render.py`](../../src/appsec_review/reporting/dossier_render.py) reuses the
existing catalog/runtime executor and template/palette, not a second container runner.
The hardened image uses no network, read-only inputs/template, no shell escape and
`SOURCE_DATE_EPOCH=0`. JSON, Markdown, HTML and LaTeX are written before the render attempt. `rendered` requires
successful bounded execution and retained PDF bytes; ordinary failure gives `render_failed` with
no PDF ref, while policy-disabled rendering gives `latex_only`. Both keep the four text formats and receipt.
Integrity failures stop publication. The image pin is source-verified here; the owner smoked that
image and retained the real seeded sample below. Template fix `e9a8333a` checksum-checks `.toc`
changes so LaTeX reruns even when `LastPage` is unchanged; it does not change the image pin.

How many PDFs are rendered at once follows the host's memory and processors, like other tool containers.

A dossier of a finding that [`job_lean_finding_verification`](job_lean_finding_verification.md) checked
also has a "Lean 4 Formal Verification" section. It checks the modelled property only; it isn't a runtime
test and changes no state. [Risk exceptions](risk-exceptions.md) don't remove a finding's dossier, only its
place in the reports.

### Private format custody

The public dossier map stays exactly `json`, `latex`, `pdf`, `receipt`. The `/2` receipt keeps
its original three-entry `files` map and carries the additional two references privately.
The writer pins their bytes before any external renderer boundary and checks the same pins
before sealing the receipt. Publication and the final gate verify the references and exact
Markdown/HTML renderings; changed bytes are not rehashed into a new success.
The gate's existing recursive binding list includes both format references. The final report
reads only its certified receipt, checks every format reference against that list, and exposes
paths/hashes in its listings—not raw protected contents.

Legacy `/1` receipts remain readable and certify **no Markdown/HTML references**. Report
listings explicitly say these formats were not certified, even if similarly named files happen
to exist. An unloaded receipt has unknown format certification. Unknown versions, incomplete
or additional `/2` format keys, or `/1` receipts claiming the new field are rejected.
No existing schema file or public gate/report schema ID changed, and historical receipt bytes
are never rewritten to acquire newer coverage.

## Verified seeded sample

The owner retained `runs/dossier-navigation-final`; paths below are relative to that run root.
These ignored run artifacts are not committed documentation fixtures or assumed to exist in
every checkout.

| Dossier | PDF path | PDF bytes | PDF SHA-256 |
| --- | --- | --- | --- |
| Confirmed finding | `data/sample/confirmed_finding/dossier.pdf` | 44436 | `aa5e39f288bbddcd338e30206727fae73cb562331a37c145ce1346cc6e79d230` |
| PoC outcome | `data/sample/poc/dossier.pdf` | 44461 | `b6549728745b9c2986fc2948c97e4cab367d500569c535f16e362aa72b54f3e6` |

| Dossier | Receipt path | Receipt SHA-256 |
| --- | --- | --- |
| Confirmed finding | `data/sample/confirmed_finding/receipt.json` | `17f0d7a6c289b2fee5f60d16ee86630d665431dd69f9bd393e80aaf8f5c671d7` |
| PoC outcome | `data/sample/poc/receipt.json` | `2e2871ede35949526f7976f03214a3eb7aab876d1147f26d545f3950a90e1028` |

The parent verified eight manifest hashes plus the execution/template/document receipt identities
against integrated source, and inspected page 1 and 2 previews. The owner checked all seven TOC
entries against actual pages, including "Finding brief" on page 2, and preserved
`application_risk_matrix/3`. Its final reported result is 387 passed / 14 skipped, including
accepted review `/3` to dossier and two live repeat-render tests. This documentation session did
not regenerate or visually inspect these PDFs; these are attributed owner/parent checks.
The seeded presentation/nonexecution example establishes neither a real-target vulnerability,
target PoC compilation nor full native cross-lane acceptance.

### Sample page previews

These committed images are documentation snapshots of the **synthetic seeded sample**, not real
target review evidence. The original PDFs, LaTeX, JSON and rendering receipts remain run-owned
artifacts under `runs/dossier-navigation-final`; the paths and hashes above identify their source.

| Confirmed-finding dossier: cover and contents | PoC dossier: cover and contents |
| --- | --- |
| ![Synthetic confirmed-finding dossier cover with contents, status and nonexecution notice](../assets/dossier-samples/confirmed-finding-cover.png) | ![Synthetic proof-of-concept dossier cover with contents and explicit runtime-proof-not-run status](../assets/dossier-samples/poc-cover.png) |

<details>
<summary>Finding brief, separate risk dimensions and resolving evidence (page 2)</summary>

![Synthetic finding brief, independent risk dimensions and source-evidence bindings](../assets/dossier-samples/confirmed-finding-evidence.png)

</details>

<details>
<summary>Assurance limitations and artifact provenance (page 4)</summary>

![Synthetic dossier showing unverified remediation, missing chain context, coverage gaps and hash-bound provenance](../assets/dossier-samples/confirmed-finding-provenance.png)

</details>

Refresh these snapshots from the corresponding `preview.png`, `evidence-preview.png` and
`provenance-preview.png` after regenerating the PDFs with the
[seed fixture](../../tests/dossier_fixture.py) and
[live rendering tests](../../tests/integration/test_dossier_live.py). Copy the generated images unchanged;
do not hand-edit them or substitute protected real-review material.

## Process telemetry

Use existing correlated `context.events` and
[run metrics](metrics.md#completion-rollout-tracking), not a new backend.
Required observations include stage/candidate progress, eligible/terminal dossier counts,
source-retention and PDF-render outcomes, duration, caps, timeout/render/adapter failures and
coverage/integrity/cleanup gaps. Correlate by run/attempt and safe artifact identity, with
low-cardinality lane/stage/status/error-class rollups; model usage is reported only where emitted.
The producer emits `DOSSIER_INPUTS_VERIFIED`, `DOSSIER_BATCH_PLANNED`,
`DOSSIER_RENDER_STARTED`, `DOSSIER_RENDER_FAILED`, `DOSSIER_RENDER_COMPLETED`,
`DOSSIER_PUBLICATION_ASSEMBLED` and `DOSSIER_PUBLICATION_PUBLISHED`.
The fixed `completion.lanes.dossiers` metrics bucket is grouped by event; batch and item totals
must not be added as unique dossiers.

Telemetry must distinguish retained JSON/LaTeX from an actually rendered PDF and must not
convert a disabled/missing lane into a measured zero. Emit allowlisted counts, statuses and hashes
only, never raw source, patches, PoC text, prompts or credentials into either attempt or central
logs. Accepted manifests, not process counters, govern dossier membership and gate certification.
See the [completion telemetry contract](../architecture/telemetry.md#evidence-completion-tracking-commissioned).

## Visibility and assurance

Dossier JSON, source excerpts, inert PoC source, Markdown, HTML, LaTeX and PDF are **protected developer material**,
not public report content. Resolve only bounded accepted source/artifacts; preserve file/shard/
manifest hashes and omission counts. Exclude credentials, literal secret matches, raw prompts and
arbitrary model transcripts even from developer dossiers. Existing broad diagnostic report
rendering is not permission to copy its entire interchange into a dossier.

Public JSON/Markdown/HTML/PDF may carry sanitized descriptions, finding identity, status, assurance
and artifact references, not source or payload text. A protected reference does not make its bytes
public. Every format must preserve:

- PoC `compile_verified` means syntax/object/sanitizer-object and symbol checks, **never execution**.
  Test and negative control remain unexecuted.
- Remediation proposals are not applied to the user target; validation operates only within its
  approved scratch/static/build boundary.
- `execution = "not_performed_by_policy"`, `runtime_verified = false`, `result_id = null`.
  `build_checked` / `static_checked` does not mean `fixed`, `resolved` or runtime regression verified.
- Original finding state, score dimensions and shipment decision remain unchanged.

## Recovery and acceptance boundaries

The [rollout decision](../architecture/evidence-completion-and-remediation.md#11-parallel-implementation-decisions)
is wired as automatic planning, bounded validation, compile-only PoC and dossier defaults for new
configurations. The historical owner all-lane pass with controlled boundary doubles is separate
from the real seeded sample and from current-main/manual operational acceptance. Existing runs retain their
frozen settings: new checkout defaults must not silently enable a previously disabled producer
when resuming or publishing an old run. Automatic processing does not authorize runtime execution
or imply reproduction or a fixed finding.

Ordinary per-item failures must be terminal accounted outcomes so a dossier can state what was
not produced. A missing expected capability or incomplete/capped scope is a named gap.
Disabled-by-policy, empty eligible scope and integrity failure are distinct.
Tampered bytes, inconsistent bindings, cross-review attachments or malformed accepted manifests
must fail integrity validation, not become success-shaped empty sections.

Retries must write a new immutable attempt and leave earlier accepted artifact bytes intact.
Resume invalidates dependent consumers on changed accepted inputs/configuration/schema and
implementation/validation/tool identities. Runtime provenance now combines the measured mounted
source release with any configured invalidation labels; labels cannot replace measured provenance
(`runtime/release.py::identities_from_release`). Rendering receipts also retain template hashes
and reject a template changed during rendering. Respect the active-run source freeze and use
[source reload](image-pin-verification.md#deploying-changed-application-code) for changed supplied
code; never rewrite an old run's frozen release/configuration or accepted artifacts.
Final gate `/2` verifies referenced bytes, exact
membership/cap partitions and optional upstream identities, then certifies one snapshot; report
`/2` reads only its sanitized status/ref projection and rehashes that binding set.

The historical `039b24e4` check validates genuine review-emitted candidate flow, exact gap inheritance
and deterministic report retry through all seven lanes, with doubled compiler/model/renderer
boundaries. It reports three rendered dossier outcomes and four inherited/source gaps; those
rendered outcomes are not live PDFs. The real sample above independently exercises rendering.
Neither establishes live compiler/runtime reproduction, production model efficacy or a clean
repository. Track focused consumer compatibility and remaining user-owned current-main/manual validation
in the [acceptance ledger](../reviews/evidence-completion-documentation-inventory.md#acceptance-ledger).


## Tuning and whole-job recovery: `job_dossier_publication`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.max_artifact_bytes` | `134217728` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_code_chars` | `4000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_code_lines` | `40` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_dossiers` | `200000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_evidence_rows` | `24` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_packages` | `100000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_source_excerpts` | `4` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_text_chars` | `1800` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.render_timeout_seconds` | `"long_tool"` (1800) | execution | a [shared timeout](job-tuning.md#shared-timeouts) or 1..28800 seconds |

† The [executing job/parser](../../src/appsec_review/jobs/job_dossier_publication/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `settings.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.render_pdf` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `steps.load.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.dossiers.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.acceptance.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
