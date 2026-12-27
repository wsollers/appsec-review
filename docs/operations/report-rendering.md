---
title: "Report rendering (PDF and single-page HTML)"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_final_report_publication", "job_inference_security_review"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Report rendering (PDF and single-page HTML)

`python -m appsec_review.reporting` turns a finished review run into a readable report: a LaTeX
document compiled to PDF by the `tool-report-latex` image, or one self-contained HTML file. It is a
standalone diagnostic tool; `job_final_report_publication` does not call that full-run loader. That
job's own `report.render_pdf` unit renders the executive `final-report.pdf` from `final-report.json` and
the gate-bound dossier JSON with the same template and image (see [`final-report.md`](final-report.md));
`final-report.json` itself is assembled first and keeps `renderers.pdf.state = "not_rendered"`, the
publish handoff's `pdf` field carrying the outcome. The image is still an enabled `manual = true` catalog
entry, pinned by the enabled-by-default dossier job and the report job. Its executor verifies
that immutable configured image identity when rendering; a catalog flag is not permission to
silently use another image. Build/smoke ownership remains with the image-producing session.

**Dossier boundary (implemented producer):** [dossier publication](dossier-publication.md) is a semantic job
commissioned by the [completion design](../architecture/evidence-completion-and-remediation.md#11-parallel-implementation-decisions),
not this standalone diagnostic renderer. It retains protected per-confirmed-finding and
per-PoC-outcome JSON/LaTeX/PDF/receipts before the final gate, reuses the hardened image/template,
and reports failed PDF rendering as a gap while keeping source artifacts. Its closed loader does
not copy this tool's arbitrary review interchange into developer dossiers or public output.
Only sanitized summaries/statuses and artifact references belong in public projections.
`reporting/dossier_render.py` reuses the commissioned executor/template, retains
private `dossier-rendering-receipt/2`, and removes only its run-owned input/scratch staging.
Its additional Markdown/HTML references are hash-bound and gate-certified without changing
the public four-file map; legacy receipt `/1` remains readable without certifying those formats.
Integration
`dd9c9ad` introduced gate/report `/2` certification; current gate `/2` and report `/4` preserve
that boundary. Dossier Markdown, HTML and LaTeX now share one bounded document, including accepted
counterevidence and exact-edit patch displays, without inventing paths or validation outcomes.
Report radar `/2` keeps unknown measurements as `null` with reasons (**N/A** in renderings);
measured zero remains numeric and unknown chart vertices are omitted. See
[report metric semantics](final-report.md#domain-coverage-and-unknown-measurements-t-5088).
The owner-verified
[seeded dossier sample](dossier-publication.md#verified-seeded-sample) is retained. The historical
native all-lane check at `039b24e4` uses a renderer double and is not another live PDF result;
see the [acceptance ledger](../reviews/evidence-completion-documentation-inventory.md#acceptance-ledger).
The older sample below is not acceptance of that new path.
[Dossier data inventory](../architecture/dossier-data-inventory.md) records inputs and visibility.

The end-of-review **telemetry** rollup (runtimes, usage and data quality, one PDF per run) and
**efficacy** rollup (`python -m appsec_review.reporting efficacy --run <run-id> --config appsec-review.toml`,
producing target-grouped `run-over-run-report.{json,md,tex,pdf}`,
[`model-comparison-report.{json,md,tex,pdf}`](model-comparison-report.md), and known-smoke
`smoke-effectiveness.{json,md,tex,pdf}`) and standalone `python -m appsec_review.reporting model-comparison`
reuse this image and template; `python -m appsec_review.reporting render`
also accepts `--candidate {none,a,b,c,all}` to render compact **Candidate A**, **Candidate B**,
and **Candidate C** executive formats. See [telemetry report](telemetry-report.md),
[model comparison report](model-comparison-report.md), and [finding metrics](finding-metrics.md).

On an exact known smoke repository and revision, the host efficacy finalizer also builds the
[operator benchmark](smoke-scorecard.md#end-of-run-benchmark-plates). Its four generated PNG plates
are staged alongside `report.tex` as bounded, hash-receipted inputs to the same offline renderer;
neither the answer key nor the run history is mounted in that renderer. In a blind Compose deployment
the final Python job obtains the aggregates from a one-shot isolated scorer, not from a review worker.
`python -m appsec_review.reporting benchmark --run EXACT_APP_ID` retries just this report.

## What it renders

The loader (`src/appsec_review/reporting/loader.py`) reads a run directory read-only and builds one
renderer-neutral document. Missing or unreadable artifacts become **named gaps** in the report
("Artifacts this report could not read"), never a failure and never a clean verdict.

- **Cover and summary**: run, review and publication status, counts (claims, packages, cells, model
  calls, tokens), ledger head hash, limitations, accounting, findings, provenance.
- **Per reviewed package**: the *evidence passed in* (lead, location, source excerpt when the
  package carries one, scope and proof obligations, neighbourhood facts, build context, tags,
  coverage gaps, provenance); the *protocol interchange* of each review cell as a timeline of turns
  (task and tools, the model's retrieve requests, the application's result rows, denials and tool
  errors returned as feedback, the final answer, tokens and model per turn); the *outcome* (claims
  with relations and state transitions, cell outcomes, ledger gaps).
- Sources: `final-report.json`, the assembled and review packages, the `inference_recordings` and
  `inference_executions` files of the review job's attempts (old runs: `data/inference-recordings`;
  only files that hold the request are used), the
  review ledger shards and the cell receipts of `job_inference_security_review`.

The diagnostic reader can select matching files across attempts; it is not the final gate's
accepted-snapshot verifier. Full interchanges are available only when bounded model recordings
were commissioned and retained. Ordinary cell receipts contain hashes and structured outcomes,
not every prompt, retrieved body or internal model reasoning. Treat diagnostic output containing
recordings as private, not as the sanitized public final report.

Everything shown is bounded. A cut field says `n more <unit>, sha256 <64 hex>` (the hash is of the
whole). Defaults live in `Limits` (`tokens.py`). Model output, target content and tool output are
data: every string is cleaned (control, format and private-use characters removed), bounded and
escaped for exactly one output language; tests prove hostile text (`\input`, `\write18`,
`</script>`, bidi controls, NULs, 300-character identifiers) is inert in both formats.

## Box legend

One kind of content, one colour, one chip. The colours are defined once in
`src/appsec_review/reporting/tokens.py`; the HTML stylesheet and
`containers/report/latex/template/appsec-palette.tex` are generated from them (a test fails if the
committed palette drifts: `python -m appsec_review.reporting palette --write`).

| Box | Chip | Accent | Tint | Meaning |
| --- | --- | --- | --- | --- |
| evidence | EVIDENCE | teal `#0F766E` | `#F0FDFA` | what we pass in: lead, source, neighbourhood, build, tags |
| request | REQUEST | slate `#334155` | `#F1F5F9` | application to model: task and tools |
| response | MODEL | violet `#6D28D9` | `#F5F3FF` | model to application: retrieve action, final answer |
| result | RESULT | sky `#0369A1` | `#F0F9FF` | retrieval result rows |
| feedback | FEEDBACK | amber `#B45309` | `#FFFBEB` | denials and tool errors returned to the model |
| claim | CLAIM / PROPOSAL | red `#B91C1C` | `#FEF2F2` | red affirmation |
| counter | COUNTER | blue `#1D4ED8` | `#EFF6FF` | blue counter-claim |
| verification | VERIFIER | green `#15803D` | `#F0FDF4` | blind verifier |
| gap | GAP (dashed border) | pink `#BE185D` | `#FDF2F8` | gap or limitation |
| provenance | PROVENANCE | grey `#52525B` | `#F4F4F5` | hashes, receipts |

Verdict badges (white text on a solid colour): confirmed `#15803D`, supported `#4D7C0F`,
contradicted `#B91C1C`, not reachable `#475569`, insufficient evidence `#B45309`, unresolved
`#6B7280`; also proposed `#6D28D9`, not exploitable `#0369A1`, duplicate and out of scope `#6B7280`,
coverage gap `#BE185D`. Neutral base: ink `#111827`, muted `#4B5563`, rule `#E5E7EB`. Every accent
has at least 4.5:1 contrast against white (tested), and the chip text and the dashed gap border keep
the meaning in greyscale. Both formats include a "Reading guide" with this legend.

## Running it

```text
scripts/render-report.sh --run <run-id|run-dir> [--format pdf|html] [--runs-dir DIR]
    [--output-dir DIR] [--limit N] [--package ID]... [--max-cells N] [--image TAG] [--keep-work]
scripts\render-report.ps1 -Run <run-id|run-dir> [-Format pdf|html] [-RunsDir DIR]
    [-OutputDir DIR] [-Limit N] [-Package ID,...] [-MaxCells N] [-Image TAG] [-KeepWork] [-Help]
```

Both print the output path. The default output directory is `<repo>/runs/reports` (`runs/` is git
ignored); the file is `<run-id>.pdf` or `<run-id>.html`. `--runs-dir` defaults to `<repo>/runs`.
They work from any directory and with paths containing spaces. The scripts only read the run.
`APPSEC_PYTHON` selects the interpreter (default `.venv`, then `python3`/`python`/`py -3`);
`APPSEC_DOCKER_BIN` the Docker client. Exit status: 0 success, 1 render failure, 2 usage error or
missing prerequisite (Python, Docker, or the image, with the build command in the message).

```text
scripts/render-report.sh --run 2026-10-21-0007 --format html
scripts/render-report.sh --run 2026-10-21-0007 --format pdf --limit 3
scripts\render-report.ps1 -Run 2026-10-21-0007 -Format pdf -OutputDir "C:\Reports with spaces"
python -m appsec_review.reporting render --run <id> --runs-dir runs --format html --out DIR
python -m appsec_review.reporting suite --run <id> --runs-dir runs --out DIR [--only metrics,ror,model,perf,dev,lean]
```

The `suite` subcommand (`src/appsec_review/reporting/suite/`) renders the 6-artifact self-contained
interactive HTML report suite plus `suite-summary.json` strictly read-only when `--out` is supplied:
`metrics` (`metrics-telemetry-report.html`), `ror` (`run-over-run-report.html`), `model`
(`model-lane-effectiveness-report.html`), `perf` (`performance-waterfall-report.html`), `dev`
(`developer-remediation-workbench.html`), and `lean` (`lean-verification-report.html`, see
[Lean formalization verification operations](lean-formalization-verification.md)), all validated by
`python -m appsec_review.reporting.suite.truth_audit`. Without `--out` the files go to the run's
`data/telemetry/reports/`. The suite names the reviewed source as what it is: a Git commit, a
Perforce changelist or, when neither is known, a fingerprint of the target's files
(`reporting/revision_display.py`).

`--limit` and `--package` bound the render (a whole run has hundreds of packages); the report says
how many it shows. The `html` format needs only Python. The `pdf` format writes `report.tex` and runs the image
with `--network none --read-only --cap-drop ALL --security-opt no-new-privileges --user 10001:10001`,
the policy memory/CPU/PID limits and a `/tmp` tmpfs. The template (`/template`) and the input
(`/input`) are read-only mounts; `/scratch` is the one writable mount, a throw-away host directory
(like the builder's own scratch mounts) from which the PDF is copied out and which is then removed.

To make a finished run's reports again without some rules or findings, see
[risk exceptions](risk-exceptions.md#make-a-finished-runs-reports-again).

## Determinism

The same run gives byte-identical `.html` and `report.tex`: no clock, locale, network or randomness;
ordering is by id. The one date used (`SOURCE_DATE_EPOCH`) comes from the run (the publication
handoff's `completed_at`, else the date in the run id, else 0). The image sets `FORCE_SOURCE_DATE=1`
so the PDF creation date and document id are fixed; a test renders twice and compares the PDFs.

## Image and template

`tool-report-latex:1.0.0` (catalog entry `tool-report-latex`; the deferred `audit-report` entry is
now `replaced` by it). XeTeX from TeX Live 2023 (Ubuntu 24.04 packages), fonts Inter and JetBrains
Mono (SIL OFL, Ubuntu packages) loaded by path, poppler-utils for `pdfinfo`, `pdftotext`,
`pdftoppm`. The closure is 111 exact-version `.deb` files recorded in
`containers/report/latex/packages.manifest` and locked by size and SHA-256 in `assets.lock.json`;
image size about 1.0 GB. The template (`containers/report/latex/template/`:
`appsec-report.cls`, `report-skeleton.tex`, generated `appsec-palette.tex`) is not part of the
image. Rebuild:

```text
containers/report/latex/acquire_assets.sh          # only to refresh the locked package closure
containers/build-all.sh build tool-report-latex     # or containers\build-all.ps1
containers/build-all.sh smoke --functional tool-report-latex
```

## Developer Guide and per-job Style 03 dossiers

In addition to run reports, the same offline `tool-report-latex:1.0.0` image compiles the
repository's **Developer Guide** (`docs/developer-guide.pdf`) and collects all per-job **Style 03
(Visual Architecture & Dataflow Dossier)** PDFs into Section 10. See
[Reporting and metrics](../architecture/reporting-and-metrics.md#developer-guide-and-per-job-style-03-architecture-dossiers)
for the architecture boundary.

### Layout

| Path | Role | Format / Orientation |
| --- | --- | --- |
| `docs/jobs/README.md` | Master clickable index grouped by Stages 1–6 + Maintenance | Markdown |
| `docs/jobs/markdown/<job_id>.md` | Individual Style 03 dossier (frontmatter, contract tables, 3 Mermaid diagrams, topological swimlanes, bounds, gaps, acceptance A–D, resume, tests) | Markdown |
| `docs/jobs/pdf/<job_id>.pdf` | Individual Style 03 vector-SVG dossier rendered via headless Edge | Letter Landscape (`792×612 pt`) PDF |
| `docs/generated/developer-guide-jobs.tex` | Generated Section 10 master `longtable` + `pdfpages` embeds | LaTeX fragment |
| `docs/developer-guide.tex` | Core Developer Guide source (Sections 1–9 + `\input{developer-guide-jobs.tex}`) | XeLaTeX source |
| `docs/developer-guide.pdf` | Collected guide: portrait A4 core + Section 10 index + full-bleed landscape job dossiers | Mixed-orientation PDF |

**LaTeX embedding invariants:** `docs/generated/developer-guide-jobs.tex` switches to
`\pagestyle{empty}` after the Section 10 index and invokes
`\includepdf[pages=-, fitpaper=true, pagecommand={\thispagestyle{empty}}, addtotoc={1,subsection,2,{\code{...}},job:<job_id>}]{/dossiers/<job_id>.pdf}`.
`fitpaper=true` preserves the exact `792×612 pt` landscape media box per job page,
`pagecommand={\thispagestyle{empty}}` prevents portrait `fancyhdr` rules/footers from overlapping
embedded landscape pages, and keeping `addtotoc` titles to plain `\code{...}` avoids `pdfpages`
leaking raw LaTeX spacing commands (`\hspace`, `\texorpdfstring`) into PDF outline bookmarks.

### Regenerating

Run the three steps in order whenever registered jobs, steps/tasks, schemas, or authored
`docs/operations/job_*.md` contracts change:

```text
# 1. Refresh source-derived inventory and generated indexes (WSL / Linux)
scripts/generate-docs.sh

# 2. Regenerate all Style 03 Markdown dossiers, landscape PDF dossiers,
#    docs/jobs/README.md, and docs/generated/developer-guide-jobs.tex
python scripts/generate-job-dossiers.py
# Useful flags:
#   --skip-pdf                 refresh Markdown, index, and LaTeX fragment only (<1 s)
#   --only job_a job_b         regenerate selected jobs only
#   --workers 6                parallel headless-Edge PDF workers (default: 4)
#   --edge <path>              explicit Edge/Chromium executable override

# 3. Compile docs/developer-guide.pdf inside tool-report-latex:1.0.0 (WSL / Linux)
scripts/build-developer-guide.sh [--keep-artifacts DIR]
```

`scripts/build-developer-guide.sh` bind-mounts `docs/developer-guide.tex`,
`docs/generated/developer-guide-jobs.tex`, `docs/jobs/pdf/` (as `/dossiers`), and
`containers/report/latex/template/appsec-palette.tex` read-only into
`appsec-review/tool-report-latex:1.0.0` with `--network none --read-only --cap-drop ALL
--security-opt no-new-privileges`, runs up to three `xelatex -no-shell-escape` passes until
references settle, and prints `pdfinfo` metadata and the `Overfull` box count. When adding new
jobs under `docs/jobs/`, register the new files in `docs/docs-ledger.json` (sorted by path).

## Limits and what is not done

- Only `job_inference_security_review` recordings are drawn; a recording's longest call chain is the
  interchange, other chains are counted. Blue and verifier answers use the generic renderer digest;
  their actual response contracts are closed and validated, not unspecified fields.
- Glyphs the bundled fonts lack (for example CJK) appear as `<U+XXXX>` in the PDF; HTML shows them.
- No PDF accessibility tagging; links and bookmarks are internal only.
- A full run (hundreds of packages) is hundreds of pages; use `--limit`/`--package`.

A rendered sample of the synthetic test fixture (not a real run) is committed for design review: [PDF](../samples/report-synthetic-fixture.pdf), [HTML](../samples/report-synthetic-fixture.html).
