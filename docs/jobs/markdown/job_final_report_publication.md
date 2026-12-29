---
title: "job_final_report_publication — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_final_report_publication"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_final_report_publication — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 6 — Validate & Report | **Dispatch:** `review_graph` | **Target Access:** `accepted_evidence` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_final_report_publication.md`](../../operations/job_final_report_publication.md) | **PDF Edition:** [`job_final_report_publication.pdf`](../pdf/job_final_report_publication.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_final_report_publication` (`final_report_publication`) |
| **Stage / Subsystem** | Stage 6 (Validate & Report) / `reporting and metrics` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 3 steps / 5 tasks (max workers: `1`) |
| **Accepted Inputs** | 1 artifacts (1 required, 0 optional) from 1 upstream producer(s) |
| **Published Datasets** | 3 datasets (0 indexed, 3 artifact-only) |
| **Downstream Consumers** | 1 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_final_publication_gate` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Publish deterministic JSON, Markdown, HTML, primary executive PDF, and compact visual
`Candidate A`, `Candidate B`, and `Candidate C` executive report projections of the accepted final gate. The report
separates publishable confirmed findings, verification backlog, withheld packages, coverage and
completion limitations. It does not reassess vulnerabilities, upgrade assurance, resolve findings
from build checks or turn a publication status into permission to ship.

Markdown, HTML and PDF also show the certified
[`review_scope`](../../architecture/filtered-issue-stream.md#what-the-reports-show): totals and excerpts of the
issues that weren't examined further, and how many OWASP controls have a result. If no control was assessed, they
say so. `final-report.json` and `findings.sarif` don't contain this.

---

## 1. Macro Architecture & Trust Boundaries

```mermaid
flowchart LR
  classDef up fill:#F1F5F9,stroke:#334155,stroke-width:1.5px,color:#0F172A
  classDef core fill:#0F172A,stroke:#0F766E,stroke-width:2px,color:#FFFFFF
  classDef iface fill:#F0FDFA,stroke:#0F766E,stroke-width:1.5px,color:#0F172A
  classDef llm fill:#F5F3FF,stroke:#6D28D9,stroke-width:1.5px,color:#0F172A
  classDef down fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef seal fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  subgraph UP["Upstream Producers (sealed current/out/)"]
    UP0["job_final_publication_gate<br/>1 artifacts (1 req / 0 opt)<br/>publication_gate_decisions"]:::up
  end

  subgraph JOB["job_final_report_publication (3 steps · 5 tasks)"]
    ENGINE["job_final_report_publication<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>3 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_results_repository_push<br/>3 artifact(s)"]:::down
  end
  UP0 --> ENGINE
  SEAL --> DN0
```

---

## 2. Intra-Job Execution & Parallelism DAG

Ordered topologically from declared `task.dependencies` (Kahn wave sort). Tasks within the same wave execute concurrently up to configured pool/worker limits.

```mermaid
flowchart LR
  classDef DET fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef CONTAINER fill:#F0FDFA,stroke:#0F766E,stroke-width:1.5px,color:#0F172A
  classDef LLM fill:#F5F3FF,stroke:#6D28D9,stroke-width:1.5px,color:#0F172A
  classDef FEED fill:#F0F9FF,stroke:#0369A1,stroke-width:1.5px,color:#0F172A
  classDef INDEX fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef SEAL fill:#F0FDF4,stroke:#15803D,stroke-width:1.6px,color:#0F172A

  subgraph S_load["Step: load"]
    T0["accepted_gate<br/>[SEAL] W0 · 1w · application"]:::SEAL
  end
  subgraph S_report["Step: report"]
    T1["assemble<br/>[DET] W1 · 1w · application"]:::DET
    T2["render<br/>[DET] W2 · 1w · application"]:::DET
    T3["render_pdf<br/>[DET] W2 · 1w · application"]:::DET
  end
  subgraph S_acceptance["Step: acceptance"]
    T4["publish_handoff<br/>[SEAL] W3 · 1w · application"]:::SEAL
  end
  T0 --> T4
  T1 --> T4
  T2 --> T4
  T3 --> T4
  T0 --> T1
  T0 --> T2
  T1 --> T2
  T0 --> T3
  T1 --> T3
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: acceptance"]:::step
  PS1["Step: report"]:::step
  DS0["final_report_publications<br/>appsec-review/final-report/4<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["final_report_sarif<br/>application/sarif+json;version=2.1.0<br/>(protected)"]:::art
  PS1 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["final_report_sarif_accounting<br/>appsec-review/sarif-export-result/1<br/>(artifact_only)"]:::art
  PS1 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. In `load.accepted_gate`, resolve `publication_gate_decisions` (`job_final_publication_gate`)
   via `Job.consumes` (`ctx.inputs(...)` / `ctx.read_json_inputs(...)`) from
   `jobs/job_final_publication_gate/*/current/out/` and require the bound gate document.
2. Verify its document and all certified bindings against the gate/review schemas. Retain gate
   artifact/document references, review status, package counts and binding count.
3. Fail on missing or changed accepted material; do not discover substitute attachments.
4. Estimate the cost of the model calls logged so far, once, so that every later unit shows the same
   figures. This is the only report content the gate doesn't bind.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_gate` | **SEAL** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L749`](../../../src/appsec_review/jobs/job_final_report_publication/job.py#L749) |

### Step 2: `report` (3 tasks)

1. In `report.assemble`, read the bound gate and verified configuration-profile identity.
   Build report sections from certified gate data without changing package state, scoring,
   independence, shipment or nonexecution assurance.
2. Validate the report schema and write `final-report.json` under `out/final_report_publications/`.
   Keep publishable findings, verification backlog and withheld records in separate sections. The
   same task writes `findings.sarif` and `sarif-export-result.json`, retaining export omissions and
   the gate's scoped gap records.
3. In `report.render`, render Markdown from that JSON and the gate-certified private format
   references using configured evidence/gap display bounds. Load only the gate-certified dossier
   JSON for executive HTML's bounded narratives, using the same projection as executive LaTeX.
   Add the issue lists and the OWASP statement from the certified `review_scope`.
   Require repeat rendering to produce identical text.
4. In `report.render_pdf`, render the executive LaTeX source with gate-bound dossiers and, when
   configured, invoke the pinned PDF tool. Unknown metrics remain N/A in the source; the receipt
   distinguishes rendered, disabled and failed outcomes. How many PDFs are rendered at once follows the
   host's memory and processors.

When the host's exclusions file has [risk exceptions](../../operations/risk-exceptions.md), the findings they name are left
out of every format, SARIF and the issue trackers, and the counts are those of what is left. The job then
also writes `risk-exceptions.json` and `risk-exceptions.md`, which list what was left out and why. The gate
document itself stays complete.

When the gate bound them, the reports show the [Lean results](../../operations/job_lean_finding_verification.md) and the
[judgment from the source code alone](../../operations/final-report.md#judgment-from-the-source-code-alone). Neither
changes a state, score or bucket.

Executive HTML/PDF use the [technical report presentation](../../operations/final-report.md#the-executive-pdf):
compact summary, technical finding narratives, per-finding attack-path evidence/unknowns, separate
backlog/withheld packages, and coverage/provenance. The PDF's executive-only mounted skeleton uses
pageable prose/tables rather than the shared diagnostic renderer's cover and radar. Missing
source-resolved ordered calls, verified advisory linkage, CVSS vectors and date-pinned FIRST EPSS
are explicit unavailable states, never inferred from labels or filled with mockup data.
The separate telemetry report, scoring/adjudication policy, model settings and producer contracts
are unchanged. The three actual executive template files are hash-bound in its PDF receipt.

Optional SARIF enrichment is reported separately from completion gaps. The existing SARIF
properties bag holds `optional_capability_limitations`: at most one `codeFlows` and one `fixes`
limitation per supplied finding, each with `finding_id`, `capability` and a bounded reason
(300 characters maximum). The list is deterministic and covered by the SARIF hash and
publication's byte-for-byte reassembly. Removing its metadata fails publication verification.
The export-result schema and telemetry counters are unchanged: measured emitted-codeflow/fix
counts remain zero when none were exported, not counts of review failures.

Absent ordered traces, unavailable or unqualified fixes, absent exact patches and intentionally
redacted/truncated patch projections are optional limitations. Missing required validation/patch
bindings, ambiguous validation records, unsupported required patch formats, omitted whole finding records and real gate gaps
remain completion gaps; changed or incoherent bound material remains an integrity failure.
This is an explicit classification at the adapter, not a filter suppressing every omission-like
gap name. Qualified exact fixes still export with their original assurance.

The current report is `final-report/4` with `security-radar-tracker/2` (T-5088, T-5139, T-5140). Unknown
exposure/inspection/corroboration and undefined derived metrics are `null` with named reasons, displayed
as **N/A** across formats and omitted from chart geometry. Measured zero remains numeric.
Advisory reachability likewise remains unavailable without a gate-certified measurement; neither
finding confirmation nor imported packages is substituted for that missing input.
The gate supplies no per-domain exposure/inspection telemetry; package density and lane-B
coverage-cell counts cannot substitute for it, and report assembly gains no new upstream read.
Accepted package counts likewise cannot establish scanner-lead corroboration. Missing corroboration
is a metric-local `corroborated_leads_unknown` reason, not a change to independently measured
coverage or an inferred zero. The known package bucket counts remain separate.
Unconfirmed backlog and withheld packages remain gaps even when an explicit population is
fully inspected. Active chains use certified `component_claim_ids` and count each publishable
member once without changing standalone severity. See
[domain coverage and legacy reads](../../operations/final-report.md#domain-coverage-and-unknown-measurements-t-5088).

All formats retain the report's certified `attack_chain_cards`, including composed severity and
gap counts. They never substitute member severity. Historical absence of cards uses an unrated
fallback; an explicit empty card list stays empty. HTML and PDF-source rendering fail on
changed, missing, malformed or identity-mismatched claimed dossiers. A pure render without loaded
dossiers retains the certified reference count and names the not-loaded narrative gap.
This does not expose protected source excerpts, patch text or generated payloads.

Executive verification wording follows the recorded `independence.independent` flag, separately
from the unchanged accepted finding state. An explicit false flag never becomes “yes” merely
because state is `confirmed`; absent independence is unknown. Same-provider/model verification
can still be independent under R6. Model distinctness remains a separate ship-block condition.
The contradictory confirmed/false fixture is supported by the finding/gate schemas and serializers;
ordinary R5 adjudication requires independence to confirm and otherwise retains supported evidence
in the backlog. This renderer qualification does not establish a reachable contradictory accepted
ledger, change that policy or introduce another verifier (FR-U01 / T-5238).

The [shared executive document](../../../src/appsec_review/reporting/executive_report.py) separates
claim outcomes from publication counts. In the backlog, compare `missing_predicates` with the
review link and independence flag. Only a null link and explicit false flag together say no
independent decision was recorded. The renderer never guesses why a review is missing or uses
unresolved predicates as reasons for withholding. Stages not run are marked **not assessed**,
separate from explicit negative claim decisions. See [how to read these limits](../../operations/final-report.md#the-executive-pdf).
These labels add no inputs or tunables; Markdown display limits and PDF byte limits are unchanged.
The operator's [paired decision comparison](../../operations/smoke-scorecard.md#paired-decision-comparison)
runs **after** publication. Neither independent labels nor first-break judgments are accepted
gate inputs. They never alter a package bucket or appear in the customer report.

Private rendering receipt `/2` adds exact Markdown/HTML references without expanding the public
four-key dossier map. Both the receipt and every additional reference must belong to the
accepted gate binding set. Legacy `/1` is read without certifying absent formats or guessing
sidecar paths. JSON keeps the receipt link; Markdown/HTML/LaTeX list only verified references.
See [private format custody](../../operations/dossier-publication.md#private-format-custody).

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `report.assemble` | **DET** | `1` / `application` | `load.accepted_gate` | In-process / undeclared (`T-147`) · [`job.py#L764`](../../../src/appsec_review/jobs/job_final_report_publication/job.py#L764) |
| W2 | `report.render` | **DET** | `1` / `application` | `load.accepted_gate`, `report.assemble` | In-process / undeclared (`T-147`) · [`job.py#L827`](../../../src/appsec_review/jobs/job_final_report_publication/job.py#L827) |
| W2 | `report.render_pdf` | **DET** | `1` / `application` | `load.accepted_gate`, `report.assemble` | In-process / undeclared (`T-147`) · [`job.py#L946`](../../../src/appsec_review/jobs/job_final_report_publication/job.py#L946) |

### Step 3: `acceptance` (1 task)

1. In `acceptance.publish_handoff`, reverify the gate snapshot and report schema.
2. Re-render Markdown from JSON plus its certified format references and HTML/LaTeX from JSON plus
   the same bound dossier projection; require byte equality and require report provenance to name
   the loaded gate artifact.
3. Write hash-bound references under `out/final_report_publications/` with unchanged statuses,
   counts and limitations, stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`,
   write `<16 KB` `status.json` (`appsec-review/instance-status/1`) whose item count is publishable
   plus backlog (excluding withheld), seal `jobs/job_final_report_publication/default/attempt_<NNNN>/`
   read-only (`chmod a-w`), and atomically flip `current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `load.accepted_gate`, `report.assemble`, `report.render`, `report.render_pdf` | In-process / undeclared (`T-147`) · [`job.py#L1066`](../../../src/appsec_review/jobs/job_final_report_publication/job.py#L1066) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_final_publication_gate` | `publication_gate_decisions` | `appsec-review/final-publication-gate/2` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `final_report_publications` | `acceptance` | `appsec-review/final-report/4` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `final_report_sarif` | `report` | `application/sarif+json;version=2.1.0` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `final_report_sarif_accounting` | `report` | `appsec-review/sarif-export-result/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `enabled` | `true` |
| `image_tag` | `appsec-review/tool-report-latex:1.0.0` |
| `markdown_evidence_ids` | `8` |
| `markdown_gap_ids` | `16` |
| `max_pdf_bytes` | `67108864` |
| `render_pdf` | `true` |
| `render_timeout_seconds` | `long_tool` |

### Epistemic Gaps & Fail Gates

The projection retains the gate's limitation IDs and statements unchanged in report JSON.
SARIF accounting carries each `gap` limitation as a `producer-gap/1` record, scoped by that
limitation ID; it supplies no new retryability classification. Publication streams those records to
`gaps.jsonl` rather than emitting an additional string copy of each gate limitation. PDF-unit gaps
likewise retain their canonical records when forwarded to publication, so runtime outcome
aggregation counts each once. The [gate gap table](../../operations/job_final_publication_gate.md#gaps) names those
causes. `not_run` and `notice` remain separate report limitations. In particular,
`compile_only_nonexecution` is not a claim that runtime checks passed.

Ledger `gap_ids`, gate limitation counts, capability counts, radar-domain gaps and named gap rows
describe different populations and are not additive. For example, `review_degraded` and
`gaps_recorded` may both describe the same ledger population without duplicating ledger identities.
Repeated records for one ledger gap already collapse in the ledger; different subject scopes
remain different gaps, even with identical reason text. The T-5227 repair removes a proved
publication/forwarding duplication, not those distinct scope summaries or CodeQL seed counters.

Radar gap reasons describe unavailable domain measurements separately from the gate's
canonical producer limitations. `surface_exposure_unknown`, `inspected_units_unknown`,
`no_domain_coverage_bound`, `uninspected_exposed_units`, `verification_backlog_unconfirmed`
and `withheld_packages` prevent unavailable or unresolved scope from becoming verified-no-findings.
An aggregate confidence value without all domain percentages is N/A with
`domain_coverage_unknown`. Historical report `/2` and radar `/1` remain readable under their
original schemas and are labelled legacy estimates; no accepted artifact is rewritten.

Gate/reference corruption, schema mismatch and Markdown unequal to a fresh rendering raise
integrity errors and prevent publication. Use streamed `gaps.jsonl` (`appsec-review/producer-gap/1`)
outcomes ([job interchange](../../architecture/job-interchange.md)) for walk counts, not repeated
Markdown gap labels. The published summary's `pdf` field carries the renderer receipt's actual
outcome, not the pre-render declaration in `final-report.json`.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare consumed `job_final_publication_gate` `current` attempt bindings and
   document hash with report provenance. Verify the bound configuration profile and every certified
   attachment reference.
2. **B. Independent comparison:** Independently count gate bucket memberships and compare with
   report findings, backlog and withheld IDs. Compare state, score, ship-block and limitation
   fields with the gate. Re-render Markdown with the frozen settings and compare exact bytes;
   verify item count excludes withheld.
3. **C. Gaps:** Reconcile streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes with the
   gate's gap limitations and ledger/coverage counts. Record presentation truncation and
   `not_run`/notice limitations separately. Publication with limitations is not a clean review.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace, with
   gate, JSON and Markdown hashes, bucket counts and display settings. Distinguish presentation
   changes from accepted-evidence changes on the next comparison.

### Resume & Invalidation

The job has no model, independent result cache, or sub-job unit salvage. `ResumePlanner` reuses
`jobs/job_final_report_publication/default/current` when its `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256` (up to
compatible `[operational.*]` tuning), `input_identity`, and upstream `current` attempt bindings
match ([jobs and runtime](../../architecture/jobs-and-runtime.md)). Topological `--restart-from-job`
unlinks `current` on `job_final_report_publication` while keeping valid upstream `*/current`
symlinks and historical `attempt_<NNNN>` directories intact; any rerun executes as a whole inside a
fresh `jobs/job_final_report_publication/default/attempt_<NNNN>/` directory, revalidating bindings,
rerendering Markdown/HTML/PDF, sealing `out/` read-only (`chmod a-w`), and atomically flipping
`current -> attempt_<NNNN>`. See [job-local operational tuning](../../operations/job-tuning.md) and
[final-report](../../operations/final-report.md#tuning-and-whole-job-recovery-job_final_report_publication).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | `tests/test_final_report.py::test_report_json_is_schema_valid_and_contains_the_required_sections` |
| `integration` | _None declared_ |
| `live` | _None declared_ |
| `unit` | `tests/unit/reporting/test_sarif_projection.py`<br>`tests/unit/reporting/test_sarif_export.py`<br>`tests/unit/job_final_report_publication/test_report_outcomes.py`<br>`tests/test_final_report.py::test_schemas_are_valid_draft_2020_12_with_the_final_report_id`<br>`tests/unit/job_final_report_publication/test_contract_and_settings.py`<br>`tests/unit/job_final_report_publication/test_job_units.py`<br>`tests/unit/job_final_report_publication/test_report_and_render.py`<br>`tests/unit/job_final_report_publication/test_report_custody.py` |
