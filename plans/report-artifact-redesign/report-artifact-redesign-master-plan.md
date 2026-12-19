# Report & Artifact Redesign Master Plan (Job-Card Aesthetic Suite)

> Extracted design system specification, monitor tracker alignment, real multi-run schema catalog, and 6-artifact interactive design progression from session `913e1464-61e0-444a-a5de-b0d826256b47`.

---

## Section 1

# Design System Specification

**Scope note:** The supplied reference location contains the five Markdown and five PDF samples under `docs/samples/job-documentation/markdown/` and `pdf/`. The directory also includes `README.md` and `TEMPLATE.md`. No files were modified.

## 1. Palette and semantic roles

The guides use a shared generated palette at `containers/report/latex/template/appsec-palette.tex`; the dossier generator adds specific HTML/SVG colors.

| Color | Role |
|---|---|
| `#0F172A` | Brand / primary ink; hero and strong structural elements |
| `#111827` | Main body ink in the guide palette |
| `#1E293B` | Deep slate; headers, banners, hero gradient |
| `#334155` | Request/accent slate; labels, borders, badge background |
| `#475569` | Secondary slate; supporting text, arrows, muted badge edge |
| `#4B5563` | Muted body text |
| `#64748B` | Faint labels, footers, diagram details |
| `#9CA3AF` | Faint guide text |
| `#E5E7EB` | Guide rule/border |
| `#E2E8F0` | Dossier rules and light borders |
| `#CBD5E1` | Card/table borders |
| `#F9FAFB` | Guide panel |
| `#F8FAFC` | Dossier canvas, zebra rows, neutral card |
| `#F1F5F9` | Request fill, step banners, upstream nodes |
| `#0F766E` | Evidence/teal accent; stage badge, section rail, core flow |
| `#115E59` | Hero gradient endpoint |
| `#5EEAD4` | Hero eyebrow highlight |
| `#F0FDFA` | Evidence fill / teal interface nodes |
| `#0369A1` | Result accent; blue card and result status |
| `#F0F9FF` | Result fill |
| `#1D4ED8` | Counter accent; blue downstream/index nodes |
| `#EFF6FF` | Counter fill |
| `#1E3A8A` | Dark blue diagram label |
| `#15803D` | Verification accent / success and enabled status |
| `#F0FDF4` | Verification fill |
| `#14532D` | Dark green diagram element |
| `#B45309` | Feedback/amber accent; disabled status |
| `#FFFBEB` | Feedback fill |
| `#B91C1C` | Claim/red accent; contradicted verdict |
| `#FEF2F2` | Claim fill |
| `#6D28D9` | Response/purple accent; bounded-model node |
| `#F5F3FF` | Response fill |
| `#4C1D95` | Dark purple model diagram element |
| `#BE185D` | Gap/magenta accent |
| `#FDF2F8` | Gap fill |
| `#FFF1F2` | Dossier gap card tint |
| `#FAF5FF` | Dossier test card tint |
| `#52525B` | Provenance accent |
| `#F4F4F5` | Provenance fill |
| `#4D7C0F` | Supported verdict |
| `#475569` | Not-reachable verdict |
| `#6B7280` | Unresolved, duplicate, out-of-scope, unknown verdicts |
| `#FFFFFF` | Card surfaces, text on dark headers |

The hero KPI cells use translucent white (`rgba(255,255,255,0.09)` fill; `rgba(255,255,255,0.16)` border). Other diagram-only colors include `#1E293B`, `#134E4A`, `#14532D`, `#1E3A8A`, and `#99F6E4`.

## 2. Typography

- **Primary and sans-serif:** Inter. Guides use Regular, SemiBold for bold, and Italic variants; guide prose is clean, sans-serif, and compact.
- **Monospace:** JetBrains Mono in TeX (scaled to `0.83` in the user guide and `0.84` in the developer guide); dossier HTML falls back through Cascadia Code, JetBrains Mono, Consolas, monospace.
- **Dossier card scale:** body `8.3pt`, title `16.5pt` monospace bold, KPI values `10.5pt`, section headers `10pt`, step title `8.6pt`, body/table text around `7.4–8.1pt`, labels/badges around `6.4–7.2pt`.
- **Guide hierarchy:** section headings `13.5pt`; subsections roughly `10.6–10.8pt`; inline code roughly `7.7–8.1pt`; code panels roughly `7.2–7.4pt`.
- **Metric/code treatment:** job identifiers and KPI figures are prominent, often monospace and bold. Code disables ligatures; table/KV fields use monospace for scanability. The sources establish bold weights but do not specify tabular-numeral features.

## 3. Layout and card anatomy

**Generated dossier (Style 03):** Letter landscape PDF with `0.34–0.36in` margins, white page, and compact `8.3pt` body. A dark slate-to-teal gradient hero anchors each card: eyebrow, large monospace job ID, purpose line, and right-aligned pills for stage/status/attributes. Six equal KPI cells sit directly beneath it, showing steps/tasks, upstream inputs, published datasets, consumers, execution mode, and gap policy.

Content is arranged for fast scanning: a macro flow/architecture view, task and step execution diagrams, then step banners and full-width swimlane tables. Step banners use a pale slate surface and dark left rule; tables use dark headers, uppercase column labels, light separators, and alternating pale rows. Two-column cards cover gaps, acceptance, configuration, and tests. Accent bars and tinted backgrounds distinguish card categories. Diagrams use restrained rounded nodes, thin borders, directional arrows, and repeated semantic colors. A compact footer closes the page.

**Guides (TeX):** A4 pages with approximately 18–20mm side margins, 21mm top margin, 4.2pt paragraph spacing, and 1.18 table line stretch. Section headings are brand-colored and ruled; subsection headings use the request accent. Pills, breakable note/code boxes, and stat cards use fine borders, small corner radii, and selective accent rules rather than heavy fills.

## 4. Five-sample selection methodology

All five samples use the same source-verified job contract; they vary the presentation and reader journey rather than the underlying facts. This is a useful pattern for producing multiple report artifacts from one canonical data model.

1. **Technical Reference Specification** — Formal, numbered clauses and uniform task-contract tables. Dense, cross-reference-friendly, and suited to engineers, PR review, and automated documentation. Reader journey: contract and placement → ordered steps/tasks → cross-cutting contracts → operations.
2. **Operational Runbook & Triage Playbook** — Checklist-first with mode badges, per-task Verify/Degrades guidance, and symptom-to-gap-to-action matrix. Action-oriented and high-contrast for on-call use. Reader journey: health and preflight → execution checks → diagnosis → recovery.
3. **Visual Architecture & Dataflow Dossier** — Diagram-led, with macro context, task DAG, artifact lineage, and swimlanes. Strong visual orientation and cross-job relationships for architects and onboarding. Reader journey: system context → internal flow → produced artifacts → retrieval/test details.
4. **Compact Engineering Cheat Sheet** — One-line summary, ASCII DAG, master task grid, collapsible deep dives, and quick-reference configuration/commands. Deliberately high-density and low-prose for daily lookup. Reader journey: topology and task matrix first, then optional details and commands.
5. **Narrative Walkthrough & Audit Evidence Guide** — Prose-led lifecycle explanation, with per-task “Contract & Epistemic” boxes and evidence-custody ledger. Publication-like treatment intended for AppSec auditors, leadership, and deep-dive onboarding. Reader journey: executive overview → phased lifecycle narrative → task-level evidence/claims → final custody and verification summary.

**Practical selection principle:** define audience and primary use first, then choose the dominant reading mode—reference, action, visual, lookup, or narrative. Preserve the same verified contract across variants, while changing density, hierarchy, diagrams, and navigation to fit the reader.

**Sources:** `F:\XBOX-Repositories\appsec-review\containers\report\latex\template\appsec-palette.tex`; `F:\XBOX-Repositories\appsec-review\scripts\generate-job-dossiers.py`; `F:\XBOX-Repositories\appsec-review\docs\user-guide.tex`; `F:\XBOX-Repositories\appsec-review\docs\developer-guide.tex`; `F:\XBOX-Repositories\appsec-review\docs\generated\developer-guide-jobs.tex`; and `F:\XBOX-Repositories\appsec-review\docs\samples\job-documentation\README.md` plus `markdown/01–05-*.md` / `pdf/01–05-*.pdf`.

---

## Section 2

## High-signal monitor trackers

The tracker set is built as read-only HTML/JSON from sealed job outputs and optionally in-flight attempts; it is separate from the publication jobs. The sample run summary reports 68 critical SAST findings, 203 hunt/blind items, and 99 verifier leads, with per-status and lane metrics. [live_issue_trackers.py](C:/Users/william.sollers/.copilot/repos/copilot-worktrees/appsec-review/william-sollers-xbox-fuzzy-disco/src/appsec_review/reporting/live_issue_trackers.py); [tracker-summary.json](C:/Users/william.sollers/.copilot/session-state/a0cfd60c-aeab-444a-a9f5-0715f657d70a/files/trackers-2026-12-18-0001/tracker-summary.json)

Their signal comes from focused, triage-oriented views: explicit real/not-issue/unclear counts; issue-level evidence and provenance; lane distinctions and cross-corroboration; and reported precision, review coverage, and calls-per-real-issue metrics. The renderer emits paired JSON and HTML for each tracker plus a digest/size-indexed summary. The HTML files are large, self-contained tracker artifacts, rather than a shared application shell. I could not confirm the requested details of drawers, ROI strips, or the precise filter/search and chip interactions from the available file reads, so I would not claim those specifics.

## Reporting jobs and current gaps

- **Dossier publication** produces a dossier summary (`dossiers.json`) and handoff, with per-dossier materials; it consumes accepted review and remediation/POC/validation inputs and assembles evidence for publication. Its output is structured and evidence-backed, but not the live, interactive triage experience.
- **Detailed finding report** consumes dossier and publication-gate evidence and produces schema-validated JSON, Markdown, self-contained HTML, PDF/LaTeX, and diagram assets, plus handoff/receipts. Its narrative/report format is less suited to rapid filtering and comparative triage.
- **Final report publication** consumes gate-bound artifacts and dossier summaries; produces `final-report.json`, Markdown, HTML, PDF/LaTeX, SARIF exports, receipts, and handoff. It is an executive/publication deliverable, not an operational issue tracker.
- **Threat model report** consumes threat-model inputs and produces schema-validated JSON, Markdown, self-contained HTML, PDF/LaTeX, and handoff. It communicates model-level findings, not detailed tracker-style disposition.
- **OpenVEX export** consumes verified publication gate, dependency and reachability evidence; produces `openvex.json`, manifest, result/metrics and verified-inputs artifacts. It is an interchange/compliance export, not a human triage UI.

The tracker pages’ strength is compact, continuously refreshed triage with direct evidence, filtering and lane/ROI context. Publication outputs emphasize signed-off narratives, schemas, and export formats; they do not provide the same operational at-a-glance interaction or cohesive Job Card-style presentation.

## Artifact paths and schemas

- Live tracker output default: `<run>/data/telemetry/trackers/`. Filenames: `critical-sast-tracker.{html,json}`, `hunt-and-blind-vulns-tracker.{html,json}`, `verifier-leads-tracker.{html,json}`, `tracker-summary.json`. Summary schema: `appsec-review/live-issue-trackers-summary/1`; individual tracker schema constants are defined in the corresponding `_critical_sast_tracker.py`, `_hunt_blind_tracker.py`, and `_verifier_leads_tracker.py`.
- Dossier: `jobs/job_dossier_publication/current/out/dossiers/dossiers.json`; summary schema `DOSSIER_PUBLICATION_SCHEMA`, handoff `DOSSIER_PUBLICATION_HANDOFF_SCHEMA`.
- Detailed report: `jobs/job_detailed_finding_report/current/out/`; schema `DETAILED_FINDING_REPORT_SCHEMA`, handoff `DETAILED_FINDING_REPORT_HANDOFF_SCHEMA`.
- Final report: `jobs/job_final_report_publication/current/out/`; schema `FINAL_REPORT_SCHEMA`, handoff `FINAL_REPORT_HANDOFF_SCHEMA`.
- Threat-model report: `jobs/job_threat_model_report/current/out/`; schema `THREAT_MODEL_REPORT_SCHEMA`, handoff `THREAT_MODEL_REPORT_HANDOFF_SCHEMA`.
- OpenVEX: `jobs/job_openvex_export/current/out/`; `openvex.json` follows OpenVEX 0.2.0; export schemas include `appsec-review/openvex-export-result/1`, `appsec-review/openvex-export-manifest/1`, and `appsec-review/openvex-metrics/1`.

Sources: the five job implementations under `src/appsec_review/jobs/job_{dossier_publication,detailed_finding_report,final_report_publication,threat_model_report,openvex_export}/job.py`; report generators under `src/appsec_review/reporting/`. `reporting/final_report.py` is not present (final report rendering is in `executive_report.py` / the final-publication job).

---

## Section 3

Saved strictly read-only multi-run extraction (806,031 bytes) to:
`C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\extracted-run-data.json`

### Discovered Schemas & Sources
- `run.json`: target root/SHA, profile, `created_at`
- `data/telemetry/summary.json` (`appsec-review/run-metrics/7`): `wall_time_ms`, `summed_concurrent_task_ms`, `model_invocations[]` (including `client_reused`, `client_cold_start_ms`, `call_latency_ms`, `queue_delay_ms`, `retry_count`/`retry_reason`, `error_class`/`failure_code`), `resource_spans[]`, `resource_admissions[]`, `tree_sitter`, `retrieval_queries`, `work_counters`, `tool_calls`, `triage_reduction`, `review_flow`, `completion.lanes`
- `data/telemetry/monitor/snapshot.json` (`appsec-review/run-monitor/1`): authoritative run/job counts, `models.totals` (`concurrent_dispatch_wall_ms`, `invalid_output_calls`), `effectiveness_funnel` (incl. `critical_path_jobs`)
- `data/telemetry/trackers/*` & `/home/wsollers/appsec-review-audits/<run-id>/trackers/*`: 3-artifact trackers (`tracker-summary.json`, `critical-sast-tracker.json`, `hunt-and-blind-vulns-tracker.json`, `verifier-leads-tracker.json`)
- `jobs/<job_id>/<instance>/{current|attempt_NNNN}/{status.json,gaps.jsonl,out/...}`: `scores_and_findings`, `independent_club_verification`, `poc_generation_summary`, `remediation_planning_summary`, `remediation_validation_summary`, `club_accounting_and_metrics`
- `data/configuration/resolved.json`, `data/logs/cyber-filter-rejections/index.jsonl`, `data/logs/pipeline.jsonl`, `data/telemetry/tree-sitter/*/execution.json` (`appsec-review/container-resource-snapshot/1`), and `/home/wsollers/appsec-review-audits/model-rotation-ledger.json`

---

### 1. Run-over-Run Summary (All 6 Runs — target: `appsec-review-smoke-cpp @ 316c4c7c5f45`)
| Run ID | Profile / Models | Status | Wall (s) | Jobs (snap) | LLM Calls (OK/TO/Fail, Retries) | Input / Output / Cache Tokens (Hit % of In) | Gaps | Findings / PoCs / Rem / Val |
|---|---|---|---:|---|---|---|---:|---|
| `2026-12-08-0002` | `copilot-dev-astra-6.2` (`gpt-6.2-astra`) | `COMPLETED_WITH_GAPS` | 44,765.0 | 47/47 (9 OK, 38 gaps) | 4,084 (3,990/0/94, r=120, cf=94) | 198.60M / 2.48M / 0 (0.00%, 94 miss) | 14,901 | 161 (38 conf, 123 supp); 4 PoCs (1 gen); 30/38 rem; 30 build-checked |
| `2026-12-13-0001` | `copilot-prod-opus-5.5` (`claude-opus-5.5`) | `ACTIVE_UNCONFIRMED` (stopped) | 15,971.1 | 34/47 + 1 running, 12 rem | 140 (140/0/0, r=20) | 17.47M / 0.90M / 0.42M (2.39%) | 13,408 | Stopped before ISR |
| `2026-12-16-0002` | `copilot-prod-neon-hydrogen` (`neon`+`hydrogen`) | `FAILED` | 28,151.0 | 15/28 + 13 rem (35 fs dirs) | 468 (464/0/4, r=0) | 14.25M / 3.41M / 1.27M (8.93%) | 13,318 | Stopped before ISR (73,556 raw SAST obs) |
| `2026-12-17-0002` | `copilot-prod-neon-hydrogen` | `FAILED` | 45,022.0 | 40/46 (8 OK, 29 gaps, 1 N/A, 2 fail, 6 rem) | 2,143 (2,080/1/62, r=76, cf=3) | 138.66M / 14.39M / 5.94M (4.29%, 56 miss) | 9,988 | 1,826 raw SAST → 325 admitted; 73 blind-only real in audit trackers |
| **`2026-12-18-0001`** | `copilot-prod-neon-hydrogen` | `FAILED` (`job_dossier_publication`) | **42,714.9** | **41 non-failed + 1 failed / 46** (8 OK, 32 gaps, 1 N/A, 1 fail, 4 rem) | **5,775** (5,540/203/32, r=706, inv=13, cf=7) | **438.86M / 32.69M / 14.52M** (3.31%, 209 miss — lower bound) | **3,022** | **214** (113 ISR conf + 23 supp + 78 promoted club; 177 conf); **64** PoCs (18 compile-verified, 19 gen); **171**/177 rem; **124** val (110 build + 14 static) |
| `2026-12-18-0002` | `copilot-prod-neon-hydrogen` | `ACTIVE_UNCONFIRMED` (**live Wave-3**) | 1,891.2 (so far) | 15/46 + 6 running, 25 rem (22 fs dirs) | 1 (1/0/0) | 30.3K / 6.1K / 0 (0.00%) | 828 | Live snapshot at `17:47Z` (677 raw SAST obs so far) |

---

### 2. Job Timeline & Parallelization Highlights
- **`2026-12-18-0001`** (47 instances across 42 job dirs): job parallelism factor **1.299x** (max 8 concurrent instances, avg 1.30), **effective LLM concurrency = 19.00x** (692,681s summed LLM latency across 36,451s dispatch wall; vs **5.24x** in `12-17-0002` and **2.39x** in `12-08-0002`). Top durations: `job_inference_security_review` (20,236s, 4,352 calls, 454 gaps), `job_owasp_control_assessment` (9,203s, 792 calls, 87 gaps), `job_remediation_validation` (3,325s, 150 calls), `job_poc_generation` (2,590s, 148 calls), `job_remediation_planning` (2,510s, 209 calls), `job_codeql_analysis` (3 units × 2,056s). Failed job: `job_dossier_publication` (`attempt_0001`, unsealed): `IntegrityError: dossier finding cites relations absent from the accepted projection`.

---

### 3. Model & Lane Effectiveness (`2026-12-18-0001`)
- **`gemini-4-neon`**: 5,157 calls (4,938 OK, 193 timed out, 26 failed, 582 retries), 378.67M in / 29.86M out / 13.04M cache (3.44%), latency p50 **102.2s** / p95 **327.8s** / max 360.9s, warm client reuse **80.40%**.
- **`gemini-4-hydrogen`**: 618 calls (10.7% share; 615 in ISR, 3 in PoC; 494 first-attempt + 124 failover retries [92 timeout, 32 provider]), 602 OK / 10 TO / 6 fail, 60.19M in / 2.83M out / 1.48M cache (2.46%), latency p50 **34.1s** / p95 **170.0s** / max 360.1s, warm client reuse **85.11%**.
- **Per-Lane Tracker Yield**:
  - **Independent Hunt Club**: 99 total → **79 real**, 4 not-an-issue, 16 undetermined (**95.2% precision**, 604 calls [103 club + 501 verifier], **7.65 calls/real**, **62 blind-only**, 17 SAST-corroborated).
  - **ISR Blind Hunt**: 104 total → **85 real**, 4 not-an-issue, 15 undetermined (**95.5% precision**, 1,966 calls, **23.13 calls/real**, **38 blind-only**, 47 SAST-corroborated).
  - **Combined Hunt & Blind**: 203 total → **164 real** (**100 blind-only**, 64 SAST-corroborated, 44 discovered by both club & hunt).
  - **Critical/High SAST (`lead_review`)**: 68 total (17 crit, 51 high) → **37 real**, 28 not-an-issue, 3 undetermined (**56.9% precision**, 1,877 calls, **50.73 calls/real**).

---

### 4. System / Resource Telemetry & Gaps (`12-18-0001` & Live `12-18-0002`)
- **Config (`resolved.json`)**: Dagster `multiprocess`, `max_concurrent: 8`, 10 named pools.
- **`2026-12-18-0001`**: 520 resource admissions, 474 resource spans (thread CPU/off-CPU, logical/physical IO, syscalls, context switches, page faults, fsync, lock_wait), 14 tree-sitter cgroup runs (`max_concurrency: 3`, individual container `memory_peak_bytes: 128,163,840`, `cpu_usage_usec: 9,135,441`, **0 OOMs**), 121,156 retrieval queries (11.54M snapshot cache hits vs 102 misses), `work_counters` (15,488 fsyncs, 54.04 GB hashed). Top gap jobs: `job_inference_security_review` (454), `job_dependency_intelligence` (410), `job_review_data_indexing` (282), `job_artifact_security_analysis` (250).
- **`2026-12-18-0002` (live)**: 14 tree-sitter cgroup runs (`max_individual_memory_peak_bytes: 128,278,528`, `sum_cpu_usage_usec: 8,523,928`, 0 OOMs), 828 gaps so far (`job_artifact_security_analysis`: 250, `job_tree_sitter_ast`: 202, `job_debug_symbol_indexing`: 154).

---

### 5. Sample Rich Findings (`2026-12-18-0001`) & Honest Gaps
- Extracted **15 representative real issues** + full population summary across 181 deduplicated tracker real issues (100 blind-only, 81 SAST-corroborated/lead; top CWEs: `CWE-787` [26], `CWE-22` [12], `CWE-862` [11], `CWE-416` [11]; top ASVS 5.0.0: `V1.4` [43], `V17.3` [34], `V13.2` [20]), spanning Critical/High SAST leads, Medium scored blind finding (`CWE-79`), and Blind-Only Club + ISR findings with `compile_verified`/`artifact_generated` PoCs and `build_checked`/`static_checked` remediations.
- **Honest Data Gaps Preserved**:
  1. `technical_severity` in `application_risk_matrix/3` was withheld (`unrated`) on 135/136 ISR scores in `2026-12-18-0001` due to `mitre_feed_unavailable: no verified current snapshot` (1 rated `medium`); SAST-linked findings still carry `lead_severities`.
  2. Token counts are explicit lower bounds whenever `missing_usage_calls > 0` (209 calls in `12-18-0001` with `no_provider_response`). Reasoning tokens are not reported by `copilot-sdk`; `cache_write_tokens` = 0.
  3. Host daemon RSS, open FD counts, and concurrent aggregate container peak memory are not recorded in run telemetry (`peak_rss_bytes` is `null` with `process_high_water_mark_not_attributable_to_span`).
  4. `2026-12-18-0002` has no `summary.json` yet (live snapshot only); runs prior to `2026-12-17-0002` predate the 3-artifact tracker schema.

---

## Section 4

Created and rendered the unified **Pick & Polish Composite Candidate** for Artifact #1 using 100% live data from `telemetry_data.load_telemetry_bundle()`.

### Output Files
- **Builder script**: `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-01-metrics-telemetry\build_06_composite.py` (`167,466` bytes)
- **Rendered HTML**: `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-01-metrics-telemetry\06-pick-and-polish-composite.html` (`282,914` bytes)

### Verification Summary
- **HTML balance**: `0` unclosed tags, `0` mismatched tag errors (`HTMLParser` stack check across all 7 sections `#sec-hero` through `#sec-deepdive` + sticky left outline rail).
- **Escaping**: `0` raw `&amp;amp;` sequences and `0` double-escaped entities in decoded text nodes or attributes.
- **External dependencies**: `0` `http://` or `https://` URLs; fully self-contained and print-ready (`@media print`).
- **SI byte consistency**: Uniform base-10 SI (`128.16 MB` ×6, `54.04 GB` ×2, `128.28 MB` ×1; `0` mixed binary `122.23 MB` / `50.33 GB` labels).
- **UI/Data checks**: Full non-truncated `cyber_filter (content_filter)`, responsive HTML/CSS Model Comparison cards (no clipped SVG), exact facet counts (`ALL 47`, `FAILED 1`, `WITH GAPS 32`, `SUCCEEDED 13`, `LLM 9`, `CRIT PATH 28`, `TIMEOUTS 4`), and all 4 collapsible reference drawers.
- **Inline `<script>` syntax**: Passed `node` `vm.Script` validation (`JS_SYNTAX_OK`, `89,880` chars, exit code `0`).

---

## Section 5

Built **Artifact #2, Sample 04: High-Density Run-Diff Engineering Sheet & Heatmap Matrix** using 100% real data from `ror_data.load_ror_bundle()`.

### Files Written
- **Builder:** `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-02-run-over-run\build_04_compact_diff_matrix.py`
- **Output HTML:** `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-02-run-over-run\04-compact-diff-engineering-matrix.html` (**323,512 bytes**)

### Included Components
- **215px Sticky Outline Rail:** Active section tracking (`00`–`04`), Quick Delta Facts, `Print / Export PDF`, `Export CSV`, `Export JSON`, and `Copy MD`.
- **§00 Slate-to-Teal Hero + Verdict Strip + 6 KPI Strip:** Dual inline deltas (`W1 12-17` and `12-08`) on all 6 KPI cells.
- **§01 4-Column Micro-Delta Ribbon:** Speed & Reach, Gap Collapse, Security Yield Lift, and Regression & Live W3 Watch.
- **§02 6-Run Sparkline Scorecard:** All 6 runs (`12-08` through live `12-18-02`) with inline proportional micro-bars.
- **§03 6 Clickable Stage Cards + 47-Job 3-Run Heatmap Diff Matrix:** 15 sortable columns, `17→18` / `08→18` heatmap shading toggle, 8 live facet pills (`ALL [47]`, `BLOCKED [1]`, `TIMEOUT_REGR [2]`, `GAP_COLLAPSE [3]`, `UNLOCKED [3]`, `FASTER [1]`, `UNRUN [5]`, `LLM [9]`), `/` search, Expand/Collapse, CSV/JSON/MD export, and 3-run inline drilldown rows.
- **§04 Epistemic Custody Callouts + 4 Reference Drawers:** `12-17→12-18` and `12-08→12-18` gap reason diffs, Security Yield / 3-Tracker / Smoke Benchmark ledger, and all 9 verified provenance caveats.

### Verification Results
- `python build_04_compact_diff_matrix.py`: **exit 0** (`323,512 bytes`)
- `HTMLParser` balanced tag check: **0 errors**
- `&amp;amp;` occurrences: **0**
- External URLs (`http://`/`https://`): **0**
- Node `new vm.Script(...)` on inline `<script>` (via `wsl-ubuntu`): **PASS** (`159,174` chars)

---

## Section 6

Built and verified the unified **Pick & Polish Composite Candidate** for **Artifact #2: Run-over-Run Trajectory & Regression Diff**.

### Deliverables
- **Builder:** `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-02-run-over-run\build_06_composite.py` (`153,325` bytes)
- **Output:** `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-02-run-over-run\06-pick-and-polish-composite.html` (`261,762` bytes)

### Architecture & Micro-Polish Summary
- **Sticky Left Outline Rail (`225px`, hidden on print):** `IntersectionObserver` `#0F766E` active bar across `#sec-hero` through `#sec-custody`, Quick-Facts block, `Print / Export PDF`, and `CSV` / `JSON` export triggers.
- **§00–§08 Unified Sections:** Slate-to-Teal Hero + Verdict Bar + 6 KPIs + clickable 6-Run Epoch Ribbon (`§00`), 2×2 inline SVG charts (`§01`), live-toggleable 8 Regression Gates (`W2 vs W1 12-17` ↔ `W2 vs Full 12-08`, click-to-filter matrix) + Horizontal 6-Run Milestone Timeline (`§02`), Confirmed Release Wins vs Blocking Regressions (`§03`), Chronological 6-Run Wave Changelog (`§04`), 4-band Quantified Ledger (`§05`), 2×2 Security Yield & Deliverable Verification Delta (`§06`), 6 Stage Filter Cards + 47-Job Sortable/Filterable Diff Matrix with inline 3-run drilldowns and CSV/JSON/MD exports (`§07`), and Epistemic Custody + 4 `<details>` drawers (`§08`).
- **3 Micro-Polish Fixes Verified:**
  1. Hero 4-pill metadata row left-aligned (`justify-content: flex-start`) directly beneath subtitle.
  2. Chart 01 `9,988` label positioned clear of both callout badges (`0` text/rect overlaps across all 4 SVGs, including Chart 04 live-run labels).
  3. Horizontal 6-Run Milestone Timeline rendered in responsive 6-column HTML/CSS Grid (`grid-template-columns: repeat(6, minmax(0, 1fr))`) with zero edge clipping.

### Verification Results
| Check | Result |
|---|---|
| `python build_06_composite.py` | **PASS** (clean exit `0`, `261,762` bytes) |
| HTML balanced tags (`HTMLParser`) | **PASS** (`0` balance errors) |
| Double-escaped `&amp;amp;` | **PASS** (`0` occurrences) |
| External URLs (`http://` / `https://`) | **PASS** (`0` occurrences) |
| Programmatic SVG text/callout bounding-box overlaps | **PASS** (`0` overlaps across all `4` SVGs) |
| Inline `<script>` syntax (`node` `new vm.Script(...)`) | **PASS** (`1` script block, `111,080` bytes, `OK`) |
| Section IDs, drawers, gates & matrix data | **PASS** (`9` section IDs + `6` epoch anchors, `4` `<details>`, `16` gate cards, `6` stage cards, `47` aligned jobs) |

---

## Section 7

Built Artifact #4 Sample 01 (`01-critical-path-waterfall-dossier.html`) via `build_01_waterfall_dossier.py`.

### Output Files
- Builder: `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-04-perf-waterfall\build_01_waterfall_dossier.py`
- HTML Dossier: `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-04-perf-waterfall\01-critical-path-waterfall-dossier.html` (**262,654 bytes**)

### Included Sections & Features
- **Shell DNA**: Sticky `225px` Document Outline rail (`IntersectionObserver` `#0F766E` active bar, Quick-Facts card, Print/PDF, CSV/JSON shortcuts), slate-to-teal Hero (`1.30×` DAG vs `19.0×` LLM verdict bar, `-38m 27s` vs Wave-1 despite `2.7×` LLM calls), and 6-KPI strip.
- **§01 Interactive 6-Stage Gantt Waterfall**: `1120×1288` SVG (`0h–12h` grid), 42 executed families + 4 hatched halted Stage-6 jobs at the `job_dossier_publication` failure line, 24 CP halos & toggleable handoff connectors, interactive filters (`All Jobs (42)`, `Critical Path Only (24)`, `Multi-Instance Fanout (3)`, `LLM Jobs (9)`, stage dropdown), hover tooltip, and click-to-inspect **Job Waterfall Drawer** with hydrated LLM p50/p95/warm/cache/models and clickable upstream DAG deps.
- **§02 Synchronized Concurrency Curve**: `1120×274` 160-bin area + peak-step SVG aligned 1:1 to the Gantt X-axis (`x=232..1084`), interactive crosshair scrub, 5-bucket histogram (`84.8%` serial), Two-Tier Parallelism reconciliation (`1.299×` DAG vs `19.0×` LLM), and 6-stage parallelism table.
- **§03–§06**: 24-job Critical Path Ledger (`11h 43m 07s` / `98.8%` wall, `7m 54s` handoff gaps), Top-5 Bottleneck Cards (`BN-01..BN-05`) + CodeQL/Retrieval micro-diagnostics, searchable/sortable 47-job 3-run Delta Matrix with expandable drawers & CSV/JSON export, and Provenance & Epistemic Custody footer.

### Verification Results
- **HTML validity (`HTMLParser`)**: Passed (`1,568` start tags).
- **Hygiene**: `0` `&amp;amp;`, `0` external `http://`/`https://` URLs (excluding SVG `xmlns`).
- **SVG text overlap & bounds**: `ganttSvg` (`113` `<text>` nodes) — **0 overlaps, 0 OOB**; `concSvg` (`41` `<text>` nodes) — **0 overlaps, 0 OOB**.
- **Scripts**: JSON payload valid (`47` aligned jobs, `160` bins); JS (`28,097` chars) passed `node` `new vm.Script(...)` (`rc=0`).

---

## Section 8

Built Artifact #4 Sample 02 (**Two-Tier Parallelization & Slot Utilization Arena**).

### Files Created
- Builder: `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-04-perf-waterfall\build_02_parallelization_arena.py`
- Output HTML: `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-04-perf-waterfall\02-parallelization-slot-arena.html` (**209,801 bytes / 204.9 KB**)

### Highlights
- **Live Segmented Run Switcher**: Switches KPIs, Two-Tier Arena cards, Concurrency Ribbon, Histogram SVG, 160-bin Spark-Area SVG, Bucket Drilldown, and 6-Stage Scorecard instantaneously across `Wave-2 (2026-12-18-0001)`, `Wave-1 (2026-12-17-0002)`, and `Baseline (2026-12-08-0002)`.
- **§01 Two-Tier Arena + Trajectory SVG**: Contrasts Tier-1 DAG parallelism (`1.30×`, `84.8%` serial wall) against Tier-2 in-job async LLM concurrency (`19.0×`, `3.6×` vs W1 / `7.9×` vs 12-08) with per-job concurrency leaders.
- **§02 Slot Utilization Arena**: Interactive concurrency ribbon, clickable histogram + 160-bin curve, and sweep-line job-driver drilldown per slot tier.
- **§03–§05**: Click-to-filter 6-stage `2×3` scorecard, Wave-2 Stage-6 `100%` overlap (`-41m 50s`), CodeQL `30m 00.7s` export straggler, and peak 8-slot burst cards, plus sortable 47-job ledger with inline `BN-01..BN-05` drawer and CSV/JSON/PDF exports.

### Verification Results
- `HTMLParser` strict tag validation: **0 errors**
- `&amp;amp;` count: **0**
- External URLs (excluding `xmlns`): **0**
- SVG text bounding-box overlap & bounds check (12 SVGs: 6 DOM + all 3 runs' histogram & curve SVGs): **0 overlaps / 0 OOB**
- Embedded JSON & Node `new vm.Script(...)` check: **PASS** (`3` runs, `47` aligned jobs, `5` bottlenecks)

---

## Section 9

Built Artifact #5 Sample 04 (`04-monitor-triage-verification-matrix.html`) and its builder (`build_04_monitor_matrix.py`) under `artifact-05-dev-workbench\`.

### Delivered
- **Builder**: `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-05-dev-workbench\build_04_monitor_matrix.py`
- **Output HTML**: `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-05-dev-workbench\04-monitor-triage-verification-matrix.html` (**1,896,784 bytes**)
- **Sections**: Job-Card Shell DNA (`225px` sticky left outline rail w/ `IntersectionObserver`, Quick Facts, PDF/CSV/JSON/Markdown exports, slate-to-teal hero, verdict alert bar, 6-KPI strip); **01** 3-Lane × Triage & Readiness Scorecard + horizontal SVG; **02** Full-width 10-column sortable Triage & Fix Matrix (triage/origin/readiness pills, Component/CWE/ASVS/Language dropdowns, `/` search, `30/60/All` pagination, 2-column Inline Developer Drawer w/ real unified diffs, invariants, adversarial proof, PoC reproducer, and copy buttons); **03** Click-to-filter Top-15 CWE × Validation Cross-Tab; **04** OWASP ASVS 5.0.0 Control Coverage Strip + SVG + provenance footer.

### Verification Results
- `HTMLParser` tag balance: **PASS** (`0` errors)
- `&amp;amp;` count: **0**
- External URLs (ignoring `xmlns` and literal finding text inside JSON): **0** (`0` shell/CSS/JS/SVG URLs, `0` external `href`/`src`/`url()`)
- SVG text bounding-box overlaps: **0** across 2 SVGs (`31` + `23` text nodes)
- Embedded JSON (`#findings-json`): **PASS** (`297` records, `1,778,641` bytes)
- Node `new vm.Script(...)`: **PASS** (`1` JS block, `33,426` chars)
- Epistemic labels (`Unrated (Blind)`, `not_performed_by_policy`): **PASS**

---

## Section 10

Built Artifact #5 Sample 01 (**Job-Card Developer Remediation Dossier**).

### Files Written
- Builder: `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-05-dev-workbench\build_01_dev_dossier.py`
- Output HTML: `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-05-dev-workbench\01-developer-remediation-dossier.html` (**2,788,888 bytes / 2,723.5 KB**)

### Highlights Implemented
- **Approved Shell DNA**: Canonical Job-Card palette, sticky `225px` left Document Outline rail with `IntersectionObserver`, Quick-Facts card, `Print / Export PDF`, `Export CSV`, and `Export JSON` actions, slate-to-teal hero, verdict alert bar, and 6-KPI strip.
- **Section 1**: 2 interactive inline SVGs — Patch Validation & PoC Readiness stacked horizontal bars (`227` actionable, `64` PoC candidates) and Affected Components (`8` components colored by Validated vs Unvalidated) with clickable language chips.
- **Section 2 & 3**: Multi-facet triage/readiness filter bar, instant search, sort (`Priority / Readiness`, `Gold (Patch + PoC First)`, `File:Line`, `Diff Churn`, `Severity`), pagination (`20`/`50`/`All`), top-2 pre-expanded cards, and 4 interactive tabs per card (**Patch & Diff** with Copy Unified Patch, **Proof & FP Guard** with Blue/Verifier/Judge ledger, **PoC Reproducer** with Copy PoC Source & `not_performed_by_policy` notice, and **CWE, ASVS 5.0.0 & Verification**). Preserves honest `Unrated (Blind)` severity labeling.
- **Section 4 & 5**: Click-to-filter Top-15 CWE & OWASP ASVS 5.0.0 crosswalk and Provenance/Epistemic Custody footer.

### Verification Results
- `HTMLParser` strict tag balance: **0 errors**
- `&amp;amp;` occurrences: **0**
- External URLs (ignoring SVG `xmlns`): **0**
- SVG text bounding-box overlaps / viewBox clips: **0** (`SVG#1`: 22 text nodes, `SVG#2`: 20 text nodes)
- Embedded JSON (`#findings-data`): **valid, 297 unified records** (`DEV-001`..`DEV-297`)
- Node `new vm.Script(...)` on executable `<script>` block: **PASS (`vm.Script OK`)**

---

## Section 11

Built Artifact #5 Sample 03 (`03-file-hotspot-pr-bundler.html`) via `build_03_pr_bundler.py`.

### Output Files
- Builder: `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-05-dev-workbench\build_03_pr_bundler.py`
- HTML: `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-05-dev-workbench\03-file-hotspot-pr-bundler.html` (**1,274,501 bytes**)

### Key Implemented Features
- **Approved Shell DNA**: Canonical Job-Card palette, sticky `225px` left Document Outline rail with `IntersectionObserver` `#0F766E` active bar, Quick-Facts card, `Print / Export PDF`, `Export CSV`, `Export JSON`, slate-to-teal Hero, left-aligned pills, required Verdict Alert Bar, and 6-KPI strip.
- **Section 1 — Top-12 File-Hotspot Concentration SVG**: Ranked horizontal stacked bars (`Validated Patch` teal `#0F766E`, `Manual Validation / Rework` amber `#B45309`, `Unpatched` slate `#94A3B8`) with `PoC ✓` badges and click-to-jump navigation to Section 3 file bundles.
- **Section 2 — Component Ownership Cards (2×4 Grid)**: All 8 components with finding/file counts, validated-patch progress bars, compile-verified PoC & Blind-Only counts, story points, and click-to-filter toggling.
- **Section 3 — Interactive PR Patch Composer & Sticky Bottom Tray**: Filters (`Component`, `Language`, `Only Validated Patches`, `Only Files with PoCs`, `Only ±10L Overlaps`, search), 34 file bundles + 1 Unresolved-Location group (top 2 pre-expanded), strict line-number sorting, automatic `±10L` hunk/line-overlap warnings across 19 files (119 findings), `Select All Validated in File`, expandable drawers (syntax-colored unified diffs, violated→corrected invariants, PoC source snippets, Blue-Team/Verifier/Judge proof), plus sticky PR Composer tray (`Download Combined .patch`, `Copy PR Description (Markdown)` with preview fallback, `Clear Selection`).
- **Section 4 & 5 — Dismissed (`36`) & Unclear (`34`) Audit Drawer + Provenance Footer**: Searchable collapsible audit tables and honest epistemic labels (`Unrated (Blind)`, `not_performed_by_policy`).

### Verification Results
- **HTMLParser validity**: `0` errors
- **`&amp;amp;` occurrences**: `0`
- **External URLs** (ignoring `xmlns`): `0`
- **Programmatic SVG text bounding-box overlaps**: `0` across all `60` `<text>` elements (`1` SVG)
- **Embedded JSON (`#prBundlerData`)**: Valid (`227` actionable, `36` dismissed, `34` unclear, `34` file hotspots, `8` components)
- **Node `new vm.Script(...)`** (via WSL `/usr/bin/node`): PASS (`2` scripts checked: `1` JSON, `1` executable JS)

---

## Section 12

Built **Artifact #6 Sample 02** (`02-component-ownership-capacity-arena.html`, **471.6 KB**) via `build_02_component_arena.py` inside `files\artifact-06-scrum-board\` using read-only `load_dev_findings_bundle()`.

### Implemented Sections
- **Shell DNA**: Canonical Job-Card palette, sticky `225px` outline rail (`IntersectionObserver`, Quick Facts, PDF/CSV/JSON exports, hidden on `@media print`), slate-to-teal hero, Verdict Alert Bar (`src/` 89.7% vs `deploy`/`unassigned` 0%), and 6-KPI Strip.
- **§01 Cross-Squad Workload vs. Patch-Readiness SVG**: Stacked horizontal effort-tier bar chart for all 8 components sorted by story points (`src 185` → `root 8`) with `40 pt` sprint gridlines and click-to-switch squad rows.
- **§02 Interactive 8-Squad Standup Arena**: 8 clickable Squad Cards switching the active workspace (default `src/`), 7 mini KPIs, deterministic Recommended Sprint Plan, clickable File-Hotspot PR Bundling chips, Top CWE/ASVS strip, and sortable/filterable expandable ticket matrix (invariants, receipts, PoC policy, `+N/-M` churn, single-ticket & squad standup Markdown copy, squad CSV export).
- **§03 Full 8-Squad Capacity Matrix**: Sortable dark-header table with live squad-velocity sprint estimator (`@ 40 pts` default).
- **§04 Triage Hygiene & Choke Points**: Tabbed audit for `❓ 34 Unclear` (by squad), `❌ 36 Dismissed` (noise blocked), and `⛓ 8 Static Attack Chains` (`status: insufficient_evidence`).

### Verification Gates (6/6 Passed)
1. **External URLs**: `0` (`https?://` matches = 0)
2. **Double-escaped HTML entities**: `0`
3. **Valid HTML (`html.parser`)**: `0` errors
4. **SVG text overlaps**: `0` overlaps across `52` `<text>` nodes (`1` SVG)
5. **JS & JSON**: `new vm.Script(...)` via Node passed (`1` JS script) + embedded JSON (`370.1 KB`) parsed cleanly
6. **Reconciled counts**: `20/20` assertions passed (`297` unified = `227` actionable + `36` dismissed + `34` unclear; `790` pts; `124` validated = `169` pts; all 8 components, `9C/46H/1M/171U`, `135/91/1` ship-block, `8` `insufficient_evidence` chains)

---

## Section 13

Built **Artifact #6 Sample 03** inside `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-06-scrum-board\`:
- **Builder:** `build_03_release_burndown.py` (reads read-only `load_dev_findings_bundle()`)
- **Output:** `03-release-readiness-risk-burndown.html` — **537,314 bytes (524.7 KB)**

### Sections Implemented
- **§00 Hero, Verdict Bar & 6-KPI Strip** + **Sticky `225px` Document Outline Rail** (`IntersectionObserver`, Quick-Facts, Print/PDF, Release Gate CSV & JSON exports, clean `@media print`).
- **§01 Release-Gate Readiness Scorecard & 4-Tier Proof Stratification:** 4-pillar checklist grid (`135 decision_pending`, `91` unscored blind, `15` T1 Gold + `3` extra compile-verified PoCs `DEV-146`/`DEV-147`/`DEV-148`, `124/227 = 54.6%` drop-in patches, `not_performed_by_policy` caveats) + clickable 2-band SVG (`T1–T4` paired with `ship_block_status`).
- **§02 Interactive "What-If" Risk & Effort Burn-Down Simulator:** 6 clickable waves (W1+W2 pre-checked; exact set-union deduplication, quick presets, sprint velocity slider), live Simulated Release Posture Banner, and dual-curve inline SVG (`0→790 pts`, `227→0` open findings, `0→100%` cleared, Quick-Win Cliff `0→169 pts`, dynamic active-scenario marker).
- **§03 Blast-Radius & Attack-Chain Choke-Point Audit (`8` Chains):** All 8 real static hypotheses (`insufficient_evidence`, `composed_severity: None`, `weakest_link_verifier:not_launched`), raw `remediation_choke_points: []`, plus derived overlapping choke-point highlights (`DEV-185` across 3 chains; `gameserver/src/udp_server.cpp` & `src/request.cpp` across 3 chains each).
- **§04 Interactive Ship-Gate Triage & Sign-Off Ledger (`297` Records):** Bucket tabs, search/component/tier/severity/gate filters, sortable columns, inline expandable rows (invariants, receipt, PoC, `+N/-M` diff summary, `ship_block_reasons`), CSV/JSON export.

### Verification Gates (All 6 Passed)
1. **External URLs:** `0` (excluding W3C SVG `xmlns`).
2. **Double-escaped entities:** `0`.
3. **HTML validity (`html.parser`):** `0` errors, `0` unclosed tags.
4. **SVG text overlaps (strict `0.65` monospace width):** `0` across both SVGs (`27` + `38` text nodes).
5. **Scripts:** Embedded JSON (`424,148` bytes) parsed cleanly; JS passed Node `new vm.Script(...)` (`VM_SCRIPT_OK`).
6. **Reconciled counts:** `297` total = `227` actionable (`790` pts) + `36` dismissed + `34` unclear; Knee `124` (`169` pts); `135` `decision_pending` + `91` unscored + `1` `not_ship_blocking`; `8` chains; `W1–W6` union = `227`/`790` pts; `W1–W3` clears `55/55` rated Critical/High.

---

## Section 14

Built **Artifact #6 · Sample 04** in `C:\Users\william.sollers\.copilot\session-state\913e1464-61e0-444a-a5de-b0d826256b47\files\artifact-06-scrum-board\`:

- **Builder**: `build_04_ticket_matrix.py` (reads `load_dev_findings_bundle()` from `artifact-05-dev-workbench\dev_findings_data.py`)
- **Output**: `04-backlog-ticket-export-matrix.html` — **`542.5 KB`** (`555,510` bytes)
- **Sections**: Canonical `225px` sticky Document Outline rail + Slate-to-Teal Hero (`§00`), 5-axis Epic Rollup Switcher with inline SVG Top-10 chart & interactive Epic Cards (`§01`), multi-facet sortable Ticket Selection Matrix with sticky Bulk Export Toolbar for RFC-4180 Jira/ADO CSV, GitHub Issues JSON & Sprint Markdown Checklist (`§02`), Live Ticket Preview Inspector defaulting to `DEV-057` with 1-click Markdown & `gh issue create` copy (`§03`), and Sizing Rubric & Provenance (`§04`).

### Verification Gates (All 6 Passed)
1. **External URLs**: `0` found — **PASS**
2. **Double-escaped HTML entities**: `0` found — **PASS**
3. **HTML Validity (`html.parser`)**: `0` errors — **PASS**
4. **SVG Text Overlaps (programmatic bbox check across static SVG + all 5 axes)**: `0` overlaps — **PASS**
5. **Node `new vm.Script(...)` & Embedded JSON Parse**: `js_scripts=1`, `vm_ok=True`, `json_ok=True` — **PASS**
6. **Reconciled Wave-2 Counts**: `29/29` passed (`297` total = `227` actionable + `36` dismissed + `34` unclear; `790` pts [`XS=79, S=45, M=31, L=16, XL=56`]; `124` validated [`110` build + `14` static = `169` pts]; `15` T1 Gold / `18` PoC CV; `8` components, `34` files, `52` CWEs, `49` ASVS 5.0.0; `9` critical, `46` high, `1` medium, `171` `Unrated (Blind)`; ship-block `135` pending / `91` blank / `1` non-blocking) — **PASS**

---

## Section 15

Implemented `src\appsec_review\reporting\suite\developer_workbench.py` exporting `render_developer_workbench_html(findings_bundle: Mapping[str, Any]) -> str`.

### Summary of Implementation
- Imports shared tokens/helpers from `._common` (`PALETTE`, `esc`, `esc_json_script`, `fmt_int`) and constants from `._run_extractor` (`SEV_RANK`, `SEV_COLORS`, `VAL_LABELS`, `VAL_COLORS`, `POC_LABELS`, `POC_COLORS`).
- Preserves full Sample 06 visual and interactive parity: sticky `225px` outline rail (`@media print` hidden), Slate-to-Teal hero, Verdict Alert Bar, 6-KPI Strip, §01 4-Tier Proof Strength Stratification SVG + 4 clickable tier cards, §02 IDE Split-Pane Workbench (`j`/`k` navigation, search, multi-filters, `Proof vs Patch Split` default tab with 3-column FP-Guard trail + `.poc-code code`/`.diff-code code` transparent fix, `Side-by-Side Diff`, `Full Evidence & Context`), file/component overview, dismissed/unclear audit, and 1-click Copy/Export controls.
- 100% dynamic with zero hardcoded sample strings/IDs, `Unrated (Blind)` epistemic preservation, graceful empty-state rendering, and defense-in-depth XSS/script-breakout/URL-scheme escaping (`esc`, `esc_json_script` + `\u003c`/`\u003e`/`\u0026`, JS `escHtml`).

### Verification Results (`PYTHONPATH=src` + Node v12.22.9 via WSL)
- **Pure LF**: `b"\r\n" not in path.read_bytes()` → `True` (`166,628` bytes).
- **Empty & bare `{}` bundles**: Valid HTML (`0` tag errors), `0` external URLs, `0` `&amp;amp;`, `0` SVG overlaps, clean empty-state copy, `new vm.Script` + DOM smoke run `VM_RUN_OK`.
- **XSS synthetic bundle** (`</script><img src=x onerror=alert(1)>` in title, file path, PoC, patch diff, metadata): `0` external URLs, `0` `&amp;amp;`, `0` raw `</script><img` or `<img onerror>` in static HTML or JS-rendered DOM (`5,187` bytes), lossless JSON round-trip, `Unrated (Blind)` preserved, `VM_RUN_OK`.
- **Real `load_dev_findings_bundle()`**: `297` findings (`T1=15, T2=109, T3=78, T4=25`), `2,830,719` bytes, `0` external URLs, `0` `&amp;amp;`, `0` SVG text overlaps, `0` HTML errors, `VM_RUN_OK` (`176,001` DOM bytes rendered).

---

## Section 16

Implemented `src\appsec_review\reporting\suite\run_over_run.py` exposing `render_run_over_run_html(bundle: Mapping[str, Any]) -> str`.

### Highlights
- **Full visual & interactive parity**: Job-Card shell, sticky `225px` Document Outline rail (`IntersectionObserver`, Quick-Facts, Print/PDF, CSV/JSON export, hidden on `@media print`), Slate-to-Teal hero (`AppSec Review · Run-over-Run Trajectory & Regression Diff`), Verdict Alert Bar, 6-KPI Strip, 4 zero-dependency inline SVGs (`viewBox="0 0 640 316"` with bounding-box collision avoidance), interactive Run A vs Run B comparator/diff, job-level duration/status/gap regression table, Gap Churn drawer (`Fixed`, `Reduced`, `New`, `Increased`, `Persisting`), and release changelog ledger.
- **100% dynamic & graceful single-run baseline**: Derives cohort order, primary/previous/anchor runs, short labels, model badges, gates, and deltas dynamically from `bundle` (`extract_multi_run_bundle(...)` or flat run maps). Handles `len(run_order) == 1` with the explicit single-run baseline callout and guards all `None` durations, empty jobs/gaps, and zero denominators.
- **Security & hygiene**: All dynamic HTML uses `esc(...)` and embedded JSON uses `esc_json_script(...)` (plus `<`/`>` Unicode escaping); `0` external URLs; pure LF (`\n`) line endings (`CRLF=False`).

### Verification Results (`PYTHONPATH=src` + Node `new vm.Script(...)`)
1. **Single-run minimal bundle** (`1` run, `0` jobs, `0` gaps): **PASS** — `78,481` chars, single-run callout present, `0` external URLs, `0` `&amp;amp;`, valid HTML, `NODE_VM_OK:2`, `4` SVGs / `0` text overlaps.
2. **Multi-run synthetic XSS bundle** (`</script><img src=x onerror=alert(1)>` across run IDs, target, profile, jobs, gaps, models, notes): **PASS** — `88,587` chars, `0` external URLs, `0` `&amp;amp;`, `0` unescaped XSS/script breakouts, valid HTML, `NODE_VM_OK:2`, `4` SVGs / `0` text overlaps.
3. **Real 6-run dataset** (`extracted-run-data.json` + `multi_run_gap_diff.json`): **PASS** — `206,575` chars, `0` external URLs, `0` `&amp;amp;`, valid HTML, `NODE_VM_OK:2`, `4` SVGs / `0` text overlaps, verified all 6 runs' models (`GPT-6.2-astra`, `C-opus-5.5`, `G4-hydrogen / G4-neon`), durations, gaps (`14,901 → 999`), LLM calls (`4,084` / `5,775`), and confirmed findings (`38 → 177`).

---

## Section 17

Implemented `src\appsec_review\reporting\suite\performance_waterfall.py` exposing `render_performance_waterfall_html(bundle: Mapping[str, Any]) -> str` with full visual/interactive parity to `build_01_waterfall_dossier.py` and zero hardcoded run IDs, paths, or sample wording.

### Key Implementation Highlights
- **Dynamic Extraction & Live Topology**: Loads live DAG edges via `appsec_review.orchestration.topology.wave1_dependencies` (with safe fallback) and dynamically computes Gantt coordinates, critical-path handoff gaps (`_compute_critical_path`), 180-bin sweep-line concurrency series, 5-bucket time-at-concurrency histogram, per-stage overlap ratios, Top-5 straggler/failure bottleneck cards, CodeQL/Retrieval/Tool/Resource micro-diagnostics, and N-run trajectory/matrix columns from `extract_multi_run_bundle(...)` (`section_1_run_over_run_summary`, `section_2_detailed_job_timelines`, `section_4_system_resource_telemetry_and_gaps`).
- **Strict Safety & Line Endings**: Escapes all dynamic strings with `esc(...)`, embeds client data via `esc_json_script(...)` plus `\u003c`/`\u003e`/`\u0026` hardening, uses zero external URLs, and has pure LF (`\n`) endings (`184,424` bytes, `4,250` lines, `crlf=False`).

### Verification Results (`PYTHONPATH=src`, Python + WSL Node `new vm.Script` / `JSON.parse`)
- **0-job single-run bundle**: Pass (`86,314` chars, `2` SVGs, `0` text overlaps, `0` external URLs, `0` `&amp;amp;`, valid HTML + Node `vm.Script`).
- **1-job single-run bundle (missing timestamps, `0.0s` duration)**: Pass (`94,945` chars, `2` SVGs, `0` text overlaps, valid HTML + Node `vm.Script`).
- **Synthetic XSS bundle (`</script><img src=x onerror=alert(1)>`)**: Pass (`126,754` chars, `0` unescaped XSS payloads anywhere in HTML, `0` external URLs, `0` `&amp;amp;`, `0` SVG text overlaps, valid HTML + Node `vm.Script`).
- **Real `files\extracted-run-data.json` bundle (`2026-12-18-0001` + peers `2026-12-17-0002`, `2026-12-08-0002`)**: Pass (`268,214` chars, `47` aligned jobs, profile + CodeQL/Retrieval/Resource telemetry verified, `2` SVGs, **`0` SVG text overlaps**, valid HTML + Node `vm.Script`).

---

## Section 18

All 5 locked Job-Card HTML report artifacts are implemented, verified end-to-end against real Wave-2 data (`2026-12-18-0001`), and committed cleanly in both worktrees (Artifact #6 Scrum Master Board remains deferred per your direction).

### Ready Commits (Not Merged to `main` / Not Pushed)
- **Windows worktree** (`william-sollers-xbox-report-artifact-redesign-master`): `949624d60a24db6d3f1c38efada002273ffa4ce5`
- **WSL worktree** (`/home/wsollers/projects/appsec-review-report-redesign`, `feat/report-artifact-redesign`): `4c1bb611b405783be73255776e95d9ce6ed9bc9a`

### Touched Files (11 files, all pure LF, `git diff --check` clean)
- `src/appsec_review/reporting/suite/__init__.py` — `render_report_suite`, `write_report_suite`, `finalize_report_suite`, `suite-summary.json` (`appsec-review/report-suite-summary/1`)
- `src/appsec_review/reporting/suite/_common.py` — Job-Card palette, 6-stage taxonomy, XSS/script-breakout escaping (`esc`, `esc_json_script`), read-only helpers
- `src/appsec_review/reporting/suite/_run_extractor.py` — 100% read-only multi-run/findings/tracker/diff extractor
- `src/appsec_review/reporting/suite/metrics_telemetry.py` → `metrics-telemetry-report.html`
- `src/appsec_review/reporting/suite/run_over_run.py` → `run-over-run-report.html`
- `src/appsec_review/reporting/suite/model_lane.py` → `model-lane-effectiveness-report.html`
- `src/appsec_review/reporting/suite/performance_waterfall.py` → `performance-waterfall-report.html`
- `src/appsec_review/reporting/suite/developer_workbench.py` → `developer-remediation-workbench.html`
- `src/appsec_review/reporting/__main__.py` — adds `python -m appsec_review.reporting suite [--run --runs-dir --compare-run --out --only --include-inflight]`
- `src/appsec_review/reporting/telemetry_finalize.py` — best-effort `finalize_report_suite` alongside `finalize_telemetry_report`
- `tests/test_reporting_suite.py` — focused isolated unit tests (**`NOT RUN`** per `AGENTS.md`; run on request)

### Verification Performed (Read-Only WSL End-to-End)
- Ran `PYTHONPATH="$PWD/src" /home/wsollers/projects/appsec-review/.venv/bin/python -m appsec_review.reporting suite --run 2026-12-18-0001 --runs-dir /home/wsollers/projects/appsec-review/runs --out /tmp/suite-e2e-verify` (`42s`, discovered 7 peer runs, `/home/wsollers/projects/appsec-review/runs` untouched).
- All 5 HTML files (`226 KB–2.63 MB`) + `suite-summary.json` passed: SHA-256 parity, `0` external URLs, `0` `&amp;amp;`, `0` SVG text overlaps, Node `new vm.Script(...)` syntax checks clean, and Wave-2 data integrity verified (`5,775` calls, `gemini-4-neon`/`gemini-4-hydrogen`, `Unrated (Blind)` preserved). `/tmp/suite-e2e-verify` cleaned up.

Let me know if you want to run `tests/test_reporting_suite.py`, generate live outputs for another run, or hold until the next `main` boundary to merge and `lifecycle.py reload`.

