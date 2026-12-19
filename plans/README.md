# Engineering Plans, Architecture Specifications, Playbooks & Wave Audits

Central repository archive of the design plans, LLM structured-response & remediation specifications, Master Control orchestration playbooks, multi-wave root-cause audits, report-redesign plans, and inference benchmark logs generated during iterative hardening of `appsec-review`.

---

## Directory Index

### 1. [`llm-response-remediation/`](llm-response-remediation/) ? Global Structured-Response Contracts, Input Verification & 3-Retry Remediation (`c29f7621f`)
- [`llm-response-remediation.md`](llm-response-remediation/llm-response-remediation.md) ? Architecture specification covering up-front response contracts (`appsec-review/llm-response-contract/1`), 100% enum value semantic definitions (`516` schema enums / `2,816` tokens), pre-dispatch & pre-publication input verification/remediation, and tunable `[turn_limits].response_remediation_attempts = 3` across all 11 model-calling jobs.
- [`llm-response-remediation-flow.svg`](llm-response-remediation/llm-response-remediation-flow.svg) ? Compound Sugiyama (`layout_dfd`) state-transition diagram for structured request dispatch, input verification, validation, and 3-attempt response remediation.
- [`llm-response-remediation-global-plan-and-inventory.md`](llm-response-remediation/llm-response-remediation-global-plan-and-inventory.md) ? Full 51-job call-site audit matrix, parallel implementation chunk plan, and archived-run replay verification (`2026-12-18-0002` & `2026-12-18-0001`).

### 2. [`master-control-and-monitors/`](master-control-and-monitors/) ? Master Control & 4-Monitor Closed-Loop Orchestration Playbooks
- [`README.md`](master-control-and-monitors/README.md) ? Overview of the autonomous closed-loop review, monitoring, worktree repair, and dual-remote integration cycle.
- [`master-control-playbook.md`](master-control-and-monitors/master-control-playbook.md) ? Master Control coordinator prompt & workflow.
- [`clean-resign-and-rerun-launcher.md`](master-control-and-monitors/clean-resign-and-rerun-launcher.md) ? Detached sibling clean re-sign (`lifecycle.py reload`) and fresh rerun launcher procedure.
- [`perf-and-parallelism-monitor.md`](master-control-and-monitors/perf-and-parallelism-monitor.md) ? Monitor 1: 46-job wall-clock, model latency/reuse, and parallelization bottleneck monitor.
- [`job-quality-and-data-usage-auditor.md`](master-control-and-monitors/job-quality-and-data-usage-auditor.md) ? Monitor 2: 62-item TP/FP ground-truth autopsy & Mandate-2 "Stranded Gold" data-usage auditor.
- [`fault-and-crash-monitor.md`](master-control-and-monitors/fault-and-crash-monitor.md) ? Monitor 3: Cgroup slice memory, OOM-guard, daemon/FD leak, and fault/retry resilience monitor.
- [`live-issue-and-sast-tracker.md`](master-control-and-monitors/live-issue-and-sast-tracker.md) ? Monitor 4: Progressive 3-artifact HTML issue & efficiency tracker (`critical-sast-tracker.html`, `hunt-and-blind-vulns-tracker.html`, `verifier-leads-tracker.html`).
- [`job-quality-and-root-cause-auditor.md`](master-control-and-monitors/job-quality-and-root-cause-auditor.md), [`job-roi-and-value-auditor.md`](master-control-and-monitors/job-roi-and-value-auditor.md), [`dual-run-monitor-prompts.md`](master-control-and-monitors/dual-run-monitor-prompts.md) ? Earlier single-mandate monitor specifications.

### 3. [`waves-and-audits/`](waves-and-audits/) ? Multi-Wave Root-Cause Audits, Lessons Learned & Fix Plans
- [`wave3-and-wave4-master-plan-and-terminal-audits.md`](waves-and-audits/wave3-and-wave4-master-plan-and-terminal-audits.md) ? Consolidated Wave-3 (`2026-12-18-0002`) 4-monitor terminal scorecards, 6-stream Wave-4 (`17c3f375e`) implementation plan, Wave-4 (`2026-12-19-0002`) verified live speedups (`3.00x` CodeQL, `1.78x` OWASP, `1.77x` Club, `6/6` global feeds pinned), and Wave-5 optimization backlog.
- [`wave1-to-wave3-lessons-learned-and-fixes-report.md`](waves-and-audits/wave1-to-wave3-lessons-learned-and-fixes-report.md) ? Deep engineering post-mortem tracing lessons learned across Wave-1 (`2026-12-17-0002`), Wave-2 (`2026-12-18-0001`), and Wave-3 (`2026-12-18-0002`).
- [`wave2-2026-12-18-0001-final-performance-report.md`](waves-and-audits/wave2-2026-12-18-0001-final-performance-report.md) ? Wave-2 (`9b3a6213`) 41/46 performance report.
- [`wave1-2026-12-17-0002-final-46-job-performance-presentation.md`](waves-and-audits/wave1-2026-12-17-0002-final-46-job-performance-presentation.md) & [`wave1-2026-12-17-0002-final-job-quality-and-data-usage-audit.md`](waves-and-audits/wave1-2026-12-17-0002-final-job-quality-and-data-usage-audit.md) ? Wave-1 (`141111f8`) baseline performance & data-usage audits.
- [`neon-hydrogen-remediation-plan.md`](waves-and-audits/neon-hydrogen-remediation-plan.md), [`post-neon-change-plan.md`](waves-and-audits/post-neon-change-plan.md), [`source-read-repair-plan.md`](waves-and-audits/source-read-repair-plan.md), [`planted-item-gap-diagnosis.md`](waves-and-audits/planted-item-gap-diagnosis.md) ? Targeted remediation & recall/precision plans.
- [`job-roi-value-audit-2026-12-16-0002.md`](waves-and-audits/job-roi-value-audit-2026-12-16-0002.md), [`coordinator-report-2026-12-16-0002.md`](waves-and-audits/coordinator-report-2026-12-16-0002.md), [`final-audit-report-2026-12-16-0002.md`](waves-and-audits/final-audit-report-2026-12-16-0002.md), [`terminal-audit-443d9c8d.md`](waves-and-audits/terminal-audit-443d9c8d.md) ? Earlier full-run audits.

### 4. [`report-artifact-redesign/`](report-artifact-redesign/) ? Job-Card Aesthetic Report & Artifact Suite Plan
- [`report-artifact-redesign-master-plan.md`](report-artifact-redesign/report-artifact-redesign-master-plan.md) ? Design system specification, monitor-tracker aesthetic alignment, and 6-artifact interactive HTML report suite plan (Metrics & Telemetry, Run-over-Run, Model & Lane Effectiveness, Performance Waterfall, Developer Workbench, Scrum Planning Board).

### 5. [`experiments-and-benchmarks/`](experiments-and-benchmarks/) ? Inference, Hunt Club & Tool-Fluency Benchmarks
- [`experiment-log.md`](experiments-and-benchmarks/experiment-log.md) ? Independent Hunt Club & Carbon/Neon/Astra E1?E7 hypothesis & benchmark log.
- [`benchmark-iteration-log.md`](experiments-and-benchmarks/benchmark-iteration-log.md) & [`inference-investigation-log.md`](experiments-and-benchmarks/inference-investigation-log.md) ? Longitudinal model/prompt benchmark logs.
- [`evidence-gateway-architecture.md`](experiments-and-benchmarks/evidence-gateway-architecture.md) & [`reviewer-tool-fluency-benchmark.md`](experiments-and-benchmarks/reviewer-tool-fluency-benchmark.md) ? Retrieval gateway & specialist tool-fluency benchmarks.
- [`hybrid-llm-perf-audit.md`](experiments-and-benchmarks/hybrid-llm-perf-audit.md) & [`exe-viewer-audit.md`](experiments-and-benchmarks/exe-viewer-audit.md) ? Hybrid routing & binary viewer audits.
