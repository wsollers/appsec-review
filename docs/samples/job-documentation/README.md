---
title: "Job Documentation Samples"
kind: "operations"
subsystem: "overview"
status: "current"
jobs: []
last reconciled: "6ac17153496cd9541e10b40804bc2f3f25a17d62"
---
# Job Documentation Template & Presentation Samples (`job_dependency_intelligence`)

This folder contains the proposed **Standard Per-Job / Per-Step / Per-Task Documentation Template** and **5 distinct presentation samples**, each rendered in **both Markdown and PDF**, using `job_dependency_intelligence` (6 steps, 11 tasks, 28 declared inputs, 14 published datasets) as the pilot job.

- **Canonical Template Definition**: [`TEMPLATE.md`](TEMPLATE.md)

## Comparison of the 5 Presentation Samples

All 5 samples present the **exact same source-verified contract** (all 6 steps, all 11 tasks in topological execution order, exact handlers, tool/feed/LLM guidance bindings, TOML bounds, gap codes, and test selectors), formatted for different primary audiences and reading workflows:

| # | Format | Primary Audience | Markdown Signature | PDF Signature | Files |
| --- | --- | --- | --- | --- | --- |
| **01** | **Technical Reference Specification** | Engineers, PR reviewers, automated doc generation | Formal numbered spec (`1.0`–`4.3`), uniform 8-row task contract tables, exact cross-references | Clean engineering spec book with navy rules, numbered clauses, inline SVG task DAG, running headers/footers | [MD](markdown/01-reference-spec.md) · [PDF](pdf/01-reference-spec.pdf) |
| **02** | **Operational Runbook & Triage Playbook** | Operators, on-call triage, live walk sessions | Pre-flight checklists, `[MODE]` badges, per-task Verify/Degrades checklists, Symptom → Gap → Action matrix | High-contrast ops playbook using `tokens.py` status chips, visual step-progress bar, fail-closed warning boxes | [MD](markdown/02-operator-runbook.md) · [PDF](pdf/02-operator-runbook.pdf) |
| **03** | **Visual Architecture & Dataflow Dossier** | Architects, cross-job contract reviewers, onboarding | 3 rich Mermaid diagrams (macro context, intra-job parallel DAG, SBOM/advisory lineage) + `IN → ENGINE → OUT` strips | Editorial architectural blueprint with 3 bespoke vector SVG diagrams and horizontal visual task flow cards | [MD](markdown/03-visual-architecture.md) · [PDF](pdf/03-visual-architecture.pdf) |
| **04** | **Compact Engineering Cheat Sheet** | Daily developers needing instant zero-fluff lookup | 1-line TL;DR, ASCII DAG, single-glance 11-task master grid, GitHub `<details>` collapsible step specs | Ultra-dense 2-column semiconductor-style technical datasheet with compact micro-cards and monospace grids | [MD](markdown/04-compact-cheatsheet.md) · [PDF](pdf/04-compact-cheatsheet.pdf) |
| **05** | **Narrative Walkthrough & Audit Guide** | AppSec auditors, leadership, deep-dive onboarding | End-to-end lifecycle prose with embedded per-task "Contract & Epistemic Boxes" and custody ledger | Publication-grade audit monograph (serif headings, sans prose, tinted epistemic sidebars, custody chain diagram) | [MD](markdown/05-narrative-audit-guide.md) · [PDF](pdf/05-narrative-audit-guide.pdf) |
