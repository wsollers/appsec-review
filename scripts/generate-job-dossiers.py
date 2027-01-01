#!/usr/bin/env python3
"""Generate Style 03 (Visual Architecture & Dataflow Dossier) Markdown and PDF dossiers
for all registered jobs, plus the LaTeX collection fragment for docs/developer-guide.tex.

Data sources:
- docs/generated/inventory.json (live registry/config/contract projection)
- docs/docs-sync.json (reconciled commit watermark)
- docs/operations/job_*.md (authored Purpose, Process, Model usage, Gaps, Acceptance, Resume)

Outputs:
- docs/jobs/README.md
- docs/jobs/markdown/<job_id>.md  (one per registered job)
- docs/jobs/pdf/<job_id>.pdf      (one per registered job, Letter Landscape via headless Edge/Chromium;
  not written with --skip-pdf, and a job without a PDF is then listed without a PDF link)
- docs/generated/developer-guide-jobs.tex (Section 10 index + pdfpages embeds)
"""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
import html
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
INVENTORY_PATH = ROOT / "docs" / "generated" / "inventory.json"
DOCS_SYNC_PATH = ROOT / "docs" / "docs-sync.json"

OUT_ROOT = ROOT / "docs" / "jobs"
OUT_MD_DIR = OUT_ROOT / "markdown"
OUT_PDF_DIR = OUT_ROOT / "pdf"
OUT_TEX_FRAGMENT = ROOT / "docs" / "generated" / "developer-guide-jobs.tex"

# Canonical pipeline stage order matching docs/developer-guide.tex Table 1.
PIPELINE_STAGES: list[tuple[str, str, list[str]]] = [
    (
        "Stage 1",
        "Acquire",
        [
            "job_model_connectivity",
            "job_image_pin_verification",
            "job_target_acquisition",
            "job_review_intake",
            "job_target_catalog",
            "job_source_history_analysis",
            "job_change_context_analysis",
        ],
    ),
    (
        "Stage 2",
        "Understand & Build",
        [
            "job_build_environment_analysis",
            "job_target_analysis_plan",
            "job_tree_sitter_ast",
            "job_project_build",
            "job_build_iteration",
            "job_language_build",
            "job_artifact_indexing",
            "job_debug_symbol_indexing",
            "job_test_coverage",
            "job_profile_data",
            "job_post_build_security_assessment",
        ],
    ),
    (
        "Stage 3",
        "Analyze",
        [
            "job_evidence_collection",
            "job_dependency_intelligence",
            "job_ci_configuration_analysis",
            "job_artifact_security_analysis",
            "job_cpp_compiled_analysis",
            "job_clang_static_analysis",
            "job_cbmc_analysis",
            "job_esbmc_analysis",
            "job_lean_formalization",
            "job_lean_history",
            "job_lean_model_generation",
            "job_lean_correspondence",
            "job_lean_coverage_indexing",
            "job_sanitizer_build",
            "job_cpp_symbol_index",
            "job_binary_evidence_indexing",
            "job_codeql_analysis",
            "job_code_graph_index",
            "job_cpg_analysis",
            "job_memory_introspection",
            "job_svf_alias_analysis",
        ],
    ),
    (
        "Stage 4",
        "Index & Posture",
        [
            "job_owasp_control_assessment",
            "job_security_tagging",
            "job_review_prioritization",
            "job_threat_model_generation",
            "job_threat_model_report",
            "job_linked_binary_index",
            "job_program_reachability",
            "job_input_route_index",
            "job_library_reachability",
            "job_review_data_indexing",
            "job_review_package_assembly",
            "job_document_issue_analysis",
        ],
    ),
    (
        "Stage 5",
        "AI Review",
        [
            "job_independent_review_club",
            "job_inference_security_review",
        ],
    ),
    (
        "Stage 6",
        "Validate & Report",
        [
            "job_source_only_judgment",
            "job_lean_finding_verification",
            "job_lean_claim_intake",
            "job_lean_proposition_freeze",
            "job_lean_statement_check",
            "job_lean_fact_proof",
            "job_lean_determination",
            "job_lean_round_record",
            "job_poc_generation",
            "job_remediation_planning",
            "job_remediation_validation",
            "job_dossier_publication",
            "job_final_publication_gate",
            "job_final_report_publication",
            "job_detailed_finding_report",
            "job_openvex_export",
            "job_results_repository_push",
        ],
    ),
    (
        "Maintenance",
        "Offline Feed Sync",
        [
            "job_third_party_data_sync",
        ],
    ),
]

# Execution mode visual palette (aligned with src/appsec_review/threat_model/tokens.py)
MODE_STYLES: dict[str, dict[str, str]] = {
    "DET": {
        "fill": "#F1F5F9",
        "stroke": "#334155",
        "badge_bg": "#334155",
        "badge_fg": "#FFFFFF",
        "label": "DET",
    },
    "CONTAINER": {
        "fill": "#F0FDFA",
        "stroke": "#0F766E",
        "badge_bg": "#0F766E",
        "badge_fg": "#FFFFFF",
        "label": "CONTAINER",
    },
    "LLM": {
        "fill": "#F5F3FF",
        "stroke": "#6D28D9",
        "badge_bg": "#6D28D9",
        "badge_fg": "#FFFFFF",
        "label": "LLM",
    },
    "FEED": {
        "fill": "#F0F9FF",
        "stroke": "#0369A1",
        "badge_bg": "#0369A1",
        "badge_fg": "#FFFFFF",
        "label": "FEED/NET",
    },
    "INDEX": {
        "fill": "#EFF6FF",
        "stroke": "#1D4ED8",
        "badge_bg": "#1D4ED8",
        "badge_fg": "#FFFFFF",
        "label": "INDEX",
    },
    "SEAL": {
        "fill": "#F0FDF4",
        "stroke": "#15803D",
        "badge_bg": "#15803D",
        "badge_fg": "#FFFFFF",
        "label": "SEAL",
    },
}


def esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def trunc(text: str, limit: int) -> str:
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 1)].rstrip() + "…"


def md_escape(text: str) -> str:
    return " ".join(text.split()).replace("|", "\\|")


def tex_escape(text: str) -> str:
    replacements = {
        "\\": r"\textbackslash{}",
        "&": r"\&",
        "%": r"\%",
        "$": r"\$",
        "#": r"\#",
        "_": r"\_",
        "{": r"\{",
        "}": r"\}",
        "~": r"\textasciitilde{}",
        "^": r"\textasciicircum{}",
    }
    return "".join(replacements.get(ch, ch) for ch in text)


def find_browser() -> str:
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        shutil.which("msedge") or "",
        shutil.which("chromium") or "",
        shutil.which("google-chrome") or "",
    ]
    for path in candidates:
        if path and Path(path).is_file():
            return path
    raise RuntimeError("No headless Edge/Chromium binary found for PDF rendering.")


def stage_lookup() -> dict[str, tuple[int, str, str]]:
    mapping: dict[str, tuple[int, str, str]] = {}
    idx = 0
    for s_code, s_name, job_ids in PIPELINE_STAGES:
        for jid in job_ids:
            idx += 1
            mapping[jid] = (idx, s_code, s_name)
    return mapping


# Jobs whose PDF this run writes, so pages may link to it before it exists.
PDFS_TO_RENDER: set[str] = set()


def pdf_link(job_id: str, label: str, directory: str) -> str:
    if job_id not in PDFS_TO_RENDER and not (OUT_PDF_DIR / f"{job_id}.pdf").is_file():
        return "not built yet"
    return f"[{label}]({directory}/{job_id}.pdf)"


def ordered_job_ids(inventory: dict[str, Any]) -> list[str]:
    lookup = stage_lookup()
    all_jobs = list(inventory["job_order"])
    known = [jid for _, _, ids in PIPELINE_STAGES for jid in ids if jid in inventory["jobs"]]
    extras = sorted(jid for jid in all_jobs if jid not in lookup)
    return known + extras


def parse_authored_page(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    # Extract frontmatter subsystem
    subsystem = "runtime interchange"
    fm_match = re.match(r"^---\n(.*?)\n---\n", raw, flags=re.S)
    if fm_match:
        sub_m = re.search(r'^subsystem:\s*"?([^"\n]+)"?', fm_match.group(1), re.M)
        if sub_m:
            subsystem = sub_m.group(1).strip()

    cleaned = re.sub(r"<!-- generated:begin.*?<!-- generated:end -->", "", raw, flags=re.S)
    dst_dir = (path.parents[1] / "jobs" / "markdown").resolve()
    src_dir = path.parent.resolve()

    def _rebase_link(m: re.Match[str]) -> str:
        label, target = m.group(1), m.group(2).strip()
        if not target or target.startswith(("http://", "https://", "mailto:", "app://")):
            return m.group(0)
        rel_part, sep, frag = target.partition("#")
        import os as _os
        # A dossier carries only some sections, so a same-page anchor points back to the authored page.
        resolved = (src_dir / (rel_part or path.name)).resolve()
        rebased = Path(_os.path.relpath(resolved, dst_dir)).as_posix()
        return f"[{label}]({rebased}{sep}{frag})"

    cleaned = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", _rebase_link, cleaned)

    def get_section(heading: str) -> str:
        m = re.search(rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)", cleaned, flags=re.S | re.M)
        return m.group(1).strip() if m else ""

    process_raw = get_section("Process")
    step_prose: dict[str, str] = {}
    step_matches = list(re.finditer(r"^### `([^`]+)`\n(.*?)(?=^### |\Z)", process_raw, flags=re.S | re.M))
    for m in step_matches:
        step_prose[m.group(1).strip()] = m.group(2).strip()

    return {
        "subsystem": subsystem,
        "purpose": get_section("Purpose"),
        "process_raw": process_raw,
        "step_prose": step_prose,
        "model_usage": get_section("Model usage"),
        "gaps": get_section("Gaps"),
        "acceptance": get_section("Acceptance"),
        "resume": get_section("Resume and invalidation"),
    }


def strip_md_links(text: str) -> str:
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"`([^`]+)`", r"\1", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"\1", text)
    return " ".join(text.split())


def first_sentences(text: str, max_chars: int = 240) -> str:
    clean = strip_md_links(text)
    if len(clean) <= max_chars:
        return clean
    cut = clean[:max_chars]
    last_period = cut.rfind(". ")
    if last_period > max_chars // 2:
        return cut[: last_period + 1]
    return cut.rsplit(" ", 1)[0].rstrip(",;:") + "…"


def classify_task_mode(
    job_id: str,
    step_id: str,
    task_name: str,
    task: dict[str, Any],
    has_model: bool,
) -> str:
    pool = (task.get("pool") or "").lower()
    tools = task.get("tools") or []
    internal_tools = task.get("internal_tools") or []
    low = f"{step_id}.{task_name}".lower()

    if step_id == "acceptance" or "publish_handoff" in task_name or "gate" in low:
        return "SEAL"
    if tools or pool == "container":
        return "CONTAINER"
    if job_id in {"job_third_party_data_sync", "job_model_connectivity"} or "scorecard" in low or "fetch" in task_name:
        return "FEED"
    if pool == "model" or (
        has_model
        and any(
            kw in low
            for kw in (
                "model",
                "infer",
                "curate",
                "investigate",
                "review",
                "club",
                "hunt",
                "lane",
                "falsif",
                "verif",
                "triage",
                "threat",
                "poc",
                "remediat",
                "narrat",
                "assess",
                "analyz",
                "synthes",
                "draft",
                "author",
                "rank",
                "priorit",
                "tag",
                "issue",
            )
        )
        and not any(kw in task_name.lower() for kw in ("load", "index", "publish", "adjudicat", "dedup", "merge", "collect", "plan_inputs"))
    ):
        return "LLM"
    if pool == "index" or "index" in task_name.lower() or step_id in {"index", "indexing", "sqlite"}:
        return "INDEX"
    if internal_tools:
        return "CONTAINER"
    if any(
        kw in low
        for kw in (
            "codeql",
            "semgrep",
            "clang",
            "cbmc",
            "esbmc",
            "svf",
            "joern",
            "cpg",
            "syft",
            "trivy",
            "osv",
            "blint",
            "gitleaks",
            "lizard",
            "cppcheck",
            "flawfinder",
            "bandit",
            "ruff",
            "gosec",
            "clippy",
            "cargo_audit",
            "eslint",
            "spotbugs",
            "pmd",
            "checkov",
            "hadolint",
            "actionlint",
            "zizmor",
            "peelf",
            "latex",
            "texlive",
            "docker",
            "sanitizer",
            "compile",
            "build_run",
        )
    ):
        return "CONTAINER"
    return "DET"


def compute_topology(job: dict[str, Any]) -> dict[str, Any]:
    """Compute true topological wave ordering for tasks and steps via Kahn's algorithm."""
    tasks: dict[str, dict[str, Any]] = {}
    task_step: dict[str, str] = {}
    for step_id, step_data in job["steps"].items():
        for task_name, task_data in step_data["tasks"].items():
            uid = task_data["id"]
            tasks[uid] = {**task_data, "step_id": step_id, "task_name": task_name}
            task_step[uid] = step_id

    indeg: dict[str, int] = {uid: 0 for uid in tasks}
    adj: dict[str, list[str]] = defaultdict(list)
    for uid, t in tasks.items():
        for dep in t.get("dependencies", []):
            if dep in tasks:
                adj[dep].append(uid)
                indeg[uid] += 1

    wave: dict[str, int] = {}
    queue = deque(sorted(uid for uid, d in indeg.items() if d == 0))
    for uid in queue:
        wave[uid] = 0

    order: list[str] = []
    while queue:
        cur = queue.popleft()
        order.append(cur)
        for nxt in sorted(adj[cur]):
            wave[nxt] = max(wave.get(nxt, 0), wave[cur] + 1)
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                queue.append(nxt)

    # Safety fallback if any cycle/orphan exists
    for uid in sorted(tasks):
        if uid not in wave:
            wave[uid] = (max(wave.values()) + 1) if wave else 0
            order.append(uid)

    # Order steps by (min wave, acceptance last, step_id)
    step_waves: dict[str, int] = {}
    for step_id, step_data in job["steps"].items():
        uids = [td["id"] for td in step_data["tasks"].values()]
        step_waves[step_id] = min((wave[u] for u in uids), default=0)

    ordered_steps = sorted(
        job["steps"].keys(),
        key=lambda s: (1 if s == "acceptance" else 0, step_waves[s], s),
    )

    # Order tasks within each step by (wave, uid)
    step_tasks: dict[str, list[dict[str, Any]]] = {}
    for step_id in ordered_steps:
        uids = [td["id"] for td in job["steps"][step_id]["tasks"].values()]
        uids.sort(key=lambda u: (wave[u], u))
        step_tasks[step_id] = [tasks[u] for u in uids]

    # Step-level DAG edges
    step_edges: set[tuple[str, str]] = set()
    for uid, t in tasks.items():
        dst_step = task_step[uid]
        for dep in t.get("dependencies", []):
            if dep in task_step and task_step[dep] != dst_step:
                step_edges.add((task_step[dep], dst_step))

    return {
        "tasks": tasks,
        "wave": wave,
        "order": order,
        "ordered_steps": ordered_steps,
        "step_tasks": step_tasks,
        "step_waves": step_waves,
        "step_edges": sorted(step_edges),
    }


def build_consumer_graph(inventory: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Invert contract.inputs to map each producer job -> list of downstream consumers."""
    consumers: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for consumer_id, job in inventory["jobs"].items():
        for inp in job["contract"]["inputs"]:
            consumers[inp["producer"]][consumer_id].append(inp["output_kind"])

    result: dict[str, list[dict[str, Any]]] = {}
    for prod_id in inventory["jobs"]:
        rows = []
        for cons_id, kinds in sorted(consumers.get(prod_id, {}).items()):
            rows.append({"consumer": cons_id, "datasets": sorted(set(kinds))})
        result[prod_id] = rows
    return result


def summarize_settings(settings: dict[str, Any], limit: int = 12) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []

    def flatten(prefix: str, obj: Any) -> None:
        if isinstance(obj, dict):
            for k in sorted(obj):
                v = obj[k]
                key = f"{prefix}.{k}" if prefix else k
                if isinstance(v, dict) and len(v) <= 4 and all(not isinstance(x, dict) for x in v.values()):
                    for sk in sorted(v):
                        items.append((f"{key}.{sk}", format_val(v[sk])))
                elif isinstance(v, dict):
                    items.append((key, f"{{{len(v)} keys}}"))
                else:
                    items.append((key, format_val(v)))
        else:
            items.append((prefix, format_val(obj)))

    def format_val(v: Any) -> str:
        if isinstance(v, list):
            if len(v) <= 3:
                return ", ".join(str(x) for x in v)
            return f"[{len(v)} items]"
        if isinstance(v, bool):
            return str(v).lower()
        return str(v)

    flatten("", settings)
    return items[:limit]


def summarize_model_info(job: dict[str, Any]) -> dict[str, Any]:
    mc = job.get("model_configuration") or {}
    sw = job.get("specialized_workers") or []
    models: list[str] = []
    providers: list[str] = []

    def scan(obj: Any) -> None:
        if isinstance(obj, dict):
            if "model" in obj and isinstance(obj["model"], str):
                models.append(obj["model"])
            if "provider" in obj and isinstance(obj["provider"], str):
                providers.append(obj["provider"])
            for v in obj.values():
                scan(v)
        elif isinstance(obj, list):
            for v in obj:
                scan(v)

    scan(mc)
    roles = sorted({w.get("role", "") for w in sw if isinstance(w, dict) and w.get("role")})
    personas = sorted({w.get("persona", "") for w in sw if isinstance(w, dict) and w.get("persona")})
    skills = sorted({w.get("runtime_skill", "") for w in sw if isinstance(w, dict) and w.get("runtime_skill")})
    return {
        "has_model": bool(mc or sw),
        "providers": sorted(set(providers)),
        "models": sorted(set(models)),
        "roles": roles,
        "personas": personas,
        "skills": skills,
        "worker_count": len(sw),
    }


def extract_primary_mode(job_id: str, job: dict[str, Any], topo: dict[str, Any], model_info: dict[str, Any]) -> str:
    modes: set[str] = set()
    for t in topo["tasks"].values():
        m = classify_task_mode(job_id, t["step_id"], t["task_name"], t, model_info["has_model"])
        if m != "SEAL":
            modes.add(m)
    parts = []
    if "CONTAINER" in modes:
        parts.append("Container")
    if "LLM" in modes or model_info["has_model"]:
        parts.append("LLM")
    if "FEED" in modes:
        parts.append("Feed/Net")
    if "INDEX" in modes:
        parts.append("Index")
    if "DET" in modes or not parts:
        parts.append("Deterministic")
    return " + ".join(parts[:3])


def group_inputs_by_producer(inputs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for inp in inputs:
        p = inp["producer"]
        if p not in grouped:
            grouped[p] = {"producer": p, "required": 0, "optional": 0, "datasets": []}
        if inp.get("availability") == "required":
            grouped[p]["required"] += 1
        else:
            grouped[p]["optional"] += 1
        grouped[p]["datasets"].append(inp["output_kind"])
    return sorted(grouped.values(), key=lambda r: (-r["required"], -len(r["datasets"]), r["producer"]))


def collect_job_tools(job: dict[str, Any]) -> tuple[list[str], list[str]]:
    ext_tools: set[str] = set()
    int_tools: set[str] = set()
    for step_data in job["steps"].values():
        for task_data in step_data["tasks"].values():
            ext_tools.update(task_data.get("tools") or [])
            int_tools.update(task_data.get("internal_tools") or [])
    return sorted(ext_tools), sorted(int_tools)


# ============================================================================
# MARKDOWN GENERATION (STYLE 03: VISUAL ARCHITECTURE & DATAFLOW DOSSIER)
# ============================================================================


def render_markdown_dossier(
    job_id: str,
    stage_code: str,
    stage_name: str,
    job: dict[str, Any],
    authored: dict[str, Any],
    topo: dict[str, Any],
    consumers: list[dict[str, Any]],
    commit: str,
) -> str:
    inputs = job["contract"]["inputs"]
    grouped_in = group_inputs_by_producer(inputs)
    datasets = job["datasets"]
    indexed_ds = [d for d in datasets if d.get("disposition") == "indexed"]
    model_info = summarize_model_info(job)
    ext_tools, int_tools = collect_job_tools(job)
    exec_mode = extract_primary_mode(job_id, job, topo, model_info)

    n_steps = len(job["steps"])
    n_tasks = len(topo["tasks"])
    n_req = sum(1 for i in inputs if i.get("availability") == "required")
    n_opt = len(inputs) - n_req
    all_indexes = sorted({idx for d in datasets for idx in (d.get("indexes") or [])})
    all_mcp = sorted({m for d in datasets for m in (d.get("mcp_tools") or [])})

    if model_info["has_model"]:
        prov_str = ", ".join(f"`{p}`" for p in model_info["providers"]) or "profile"
        mod_str = ", ".join(f"`{m}`" for m in model_info["models"]) or "profile"
        model_summary = f"Providers: {prov_str} · Models: {mod_str} · Specialized workers: {model_info['worker_count']}"
    else:
        model_summary = "None (deterministic / non-LLM)"

    lines: list[str] = [
        "---",
        f'title: "{job_id} — Visual Architecture & Dataflow Dossier"',
        'kind: "operations"',
        f'subsystem: "{authored["subsystem"]}"',
        'status: "current"',
        f'jobs: ["{job_id}"]',
        f'last reconciled: "{commit}"',
        "---",
        "",
        f"# {job_id} — Visual Architecture & Dataflow Dossier",
        "",
        f"> **Pipeline Stage:** {stage_code} — {stage_name} | **Dispatch:** `{job['contract']['dispatch']}` | "
        f"**Target Access:** `{job['contract']['target_access']}` | **Enabled (dev):** `{str(job['enabled']).lower()}` | "
        f"**Canonical Contract:** [`docs/operations/{job_id}.md`](../../operations/{job_id}.md) | "
        f"**PDF Edition:** {pdf_link(job_id, f'`{job_id}.pdf`', '../pdf')}",
        "",
        "## Job Contract & Epistemic Boundary",
        "",
        "| Dimension | Value |",
        "| --- | --- |",
        f"| **Job ID** | `{job_id}` (`{job['name']}`) |",
        f"| **Stage / Subsystem** | {stage_code} ({stage_name}) / `{authored['subsystem']}` |",
        f"| **Execution Mode** | {exec_mode} |",
        f"| **Steps / Tasks** | {n_steps} steps / {n_tasks} tasks (max workers: `{job.get('workers', 1)}`) |",
        f"| **Accepted Inputs** | {len(inputs)} artifacts ({n_req} required, {n_opt} optional) from {len(grouped_in)} upstream producer(s) |",
        f"| **Published Datasets** | {len(datasets)} datasets ({len(indexed_ds)} indexed, {len(datasets) - len(indexed_ds)} artifact-only) |",
        f"| **Downstream Consumers** | {len(consumers)} job(s) consume sealed `current/out/` artifacts |",
        f"| **Retrieval Indexes / MCP** | {', '.join(f'`{i}`' for i in all_indexes) or 'None'} / {', '.join(f'`{m}`' for m in all_mcp) or 'None'} |",
        f"| **Bound Tools** | Container: {', '.join(f'`{t}`' for t in ext_tools) or 'None'} · Internal: {', '.join(f'`{t}`' for t in int_tools) or 'None'} |",
        f"| **Model / Guidance** | {model_summary} |",
        f"| **Dagster Predecessors** | {', '.join(f'`{p}`' for p in job['dagster'].get('declared_after', [])) or 'Root (none)'} |",
        f"| **Strict Gaps** | `{str(job.get('strict_gaps', False)).lower()}` |",
        "",
        "### Purpose & Epistemic Boundary",
        "",
        authored["purpose"] or job.get("description", ""),
        "",
        "---",
        "",
        "## 1. Macro Architecture & Trust Boundaries",
        "",
        "```mermaid",
        "flowchart LR",
        "  classDef up fill:#F1F5F9,stroke:#334155,stroke-width:1.5px,color:#0F172A",
        "  classDef core fill:#0F172A,stroke:#0F766E,stroke-width:2px,color:#FFFFFF",
        "  classDef iface fill:#F0FDFA,stroke:#0F766E,stroke-width:1.5px,color:#0F172A",
        "  classDef llm fill:#F5F3FF,stroke:#6D28D9,stroke-width:1.5px,color:#0F172A",
        "  classDef down fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A",
        "  classDef seal fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A",
        "",
    ]

    if grouped_in:
        lines.append('  subgraph UP["Upstream Producers (sealed current/out/)"]')
        shown_up = grouped_in[:12]
        for i, row in enumerate(shown_up):
            ds_preview = ", ".join(row["datasets"][:2]) + (f" +{len(row['datasets']) - 2}" if len(row["datasets"]) > 2 else "")
            lines.append(
                f'    UP{i}["{row["producer"]}<br/>{len(row["datasets"])} artifacts ({row["required"]} req / {row["optional"]} opt)<br/>{ds_preview}"]:::up'
            )
        if len(grouped_in) > 12:
            rem = grouped_in[12:]
            rem_arts = sum(len(r["datasets"]) for r in rem)
            lines.append(f'    UP_MORE["+{len(rem)} more upstream jobs<br/>({rem_arts} additional artifacts)"]:::up')
        lines.append("  end")
    else:
        lines.append('  subgraph UP["Entry Boundary"]')
        lines.append(f'    UP0["Entry Trigger<br/>target_access={job["contract"]["target_access"]}<br/>dispatch={job["contract"]["dispatch"]}"]:::up')
        lines.append("  end")

    lines += [
        "",
        f'  subgraph JOB["{job_id} ({n_steps} steps · {n_tasks} tasks)"]',
        f'    ENGINE["{job_id}<br/>Mode: {exec_mode}<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core',
    ]
    if ext_tools or int_tools:
        tool_list = ", ".join((ext_tools + int_tools)[:6]) + (f" +{len(ext_tools) + len(int_tools) - 6}" if len(ext_tools) + len(int_tools) > 6 else "")
        lines.append(f'    TOOLS["Bound Tooling<br/>{tool_list}"]:::iface')
        lines.append("    ENGINE <--> TOOLS")
    if model_info["has_model"]:
        m_lbl = ", ".join(model_info["models"][:3]) or "configured model"
        lines.append(f'    LLM_BOX["Bounded Model / Guidance<br/>{m_lbl}<br/>{model_info["worker_count"]} specialized worker(s)"]:::llm')
        lines.append("    ENGINE <--> LLM_BOX")
    lines.append(f'    SEAL["Atomic Seal<br/>{len(datasets)} dataset(s) · gaps.jsonl · status.json"]:::seal')
    lines.append("    ENGINE --> SEAL")
    lines.append("  end")
    lines.append("")

    if consumers:
        lines.append('  subgraph DOWN["Downstream Consumers"]')
        shown_down = consumers[:12]
        for i, row in enumerate(shown_down):
            lines.append(f'    DN{i}["{row["consumer"]}<br/>{len(row["datasets"])} artifact(s)"]:::down')
        if len(consumers) > 12:
            lines.append(f'    DN_MORE["+{len(consumers) - 12} more downstream jobs"]:::down')
        lines.append("  end")
    else:
        lines.append('  subgraph DOWN["Terminal Output Surface"]')
        lines.append('    DN0["Run Store / Operator Deliverables<br/>(no downstream DAG consumer)"]:::seal')
        lines.append("  end")

    # Connect edges
    if grouped_in:
        for i in range(min(len(grouped_in), 12)):
            lines.append(f"  UP{i} --> ENGINE")
        if len(grouped_in) > 12:
            lines.append("  UP_MORE --> ENGINE")
    else:
        lines.append("  UP0 --> ENGINE")

    if consumers:
        for i in range(min(len(consumers), 12)):
            lines.append(f"  SEAL --> DN{i}")
        if len(consumers) > 12:
            lines.append("  SEAL --> DN_MORE")
    else:
        lines.append("  SEAL --> DN0")

    lines += [
        "```",
        "",
        "---",
        "",
        "## 2. Intra-Job Execution & Parallelism DAG",
        "",
        "Ordered topologically from declared `task.dependencies` (Kahn wave sort). Tasks within the same wave execute concurrently up to configured pool/worker limits.",
        "",
        "```mermaid",
        "flowchart LR",
        "  classDef DET fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A",
        "  classDef CONTAINER fill:#F0FDFA,stroke:#0F766E,stroke-width:1.5px,color:#0F172A",
        "  classDef LLM fill:#F5F3FF,stroke:#6D28D9,stroke-width:1.5px,color:#0F172A",
        "  classDef FEED fill:#F0F9FF,stroke:#0369A1,stroke-width:1.5px,color:#0F172A",
        "  classDef INDEX fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A",
        "  classDef SEAL fill:#F0FDF4,stroke:#15803D,stroke-width:1.6px,color:#0F172A",
        "",
    ]

    if n_tasks <= 24:
        node_ids: dict[str, str] = {}
        idx = 0
        for step_id in topo["ordered_steps"]:
            lines.append(f'  subgraph S_{re.sub(r"[^A-Za-z0-9_]", "_", step_id)}["Step: {step_id}"]')
            for t in topo["step_tasks"][step_id]:
                uid = t["id"]
                nid = f"T{idx}"
                node_ids[uid] = nid
                idx += 1
                mode = classify_task_mode(job_id, step_id, t["task_name"], t, model_info["has_model"])
                w = topo["wave"][uid]
                lines.append(
                    f'    {nid}["{t["task_name"]}<br/>[{mode}] W{w} · {t["workers"]}w · {t["pool"]}"]:::{mode}'
                )
            lines.append("  end")
        for uid, t in topo["tasks"].items():
            for dep in t.get("dependencies", []):
                if dep in node_ids and uid in node_ids:
                    lines.append(f"  {node_ids[dep]} --> {node_ids[uid]}")
    else:
        # Mega-fanout jobs: render step-level DAG with task-count summaries for crisp Mermaid rendering
        step_nids: dict[str, str] = {}
        for i, step_id in enumerate(topo["ordered_steps"]):
            nid = f"STEP{i}"
            step_nids[step_id] = nid
            stasks = topo["step_tasks"][step_id]
            modes = sorted({classify_task_mode(job_id, step_id, t["task_name"], t, model_info["has_model"]) for t in stasks})
            primary = modes[0] if modes else "DET"
            preview = ", ".join(t["task_name"] for t in stasks[:4])
            if len(stasks) > 4:
                preview += f", +{len(stasks) - 4} more"
            lines.append(
                f'  {nid}["Step: {step_id}<br/>{len(stasks)} tasks · {", ".join(modes)}<br/>{preview}"]:::{primary}'
            )
        for src_s, dst_s in topo["step_edges"]:
            lines.append(f"  {step_nids[src_s]} --> {step_nids[dst_s]}")

    lines += [
        "```",
        "",
        "---",
        "",
        "## 3. Artifact, Index & Retrieval Lineage",
        "",
        "```mermaid",
        "flowchart LR",
        "  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A",
        "  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A",
        "  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A",
        "  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A",
        "",
    ]

    prod_steps = sorted({d["step"] for d in datasets})
    step_map = {s: f"PS{i}" for i, s in enumerate(prod_steps)}
    for s, sid in step_map.items():
        lines.append(f'  {sid}["Step: {s}"]:::step')

    mcp_nodes: dict[str, str] = {}
    for i, d in enumerate(datasets):
        did = f"DS{i}"
        cls = "idx" if d.get("disposition") == "indexed" else "art"
        lines.append(f'  {did}["{d["output_kind"]}<br/>{d["schema"]}<br/>({d["disposition"]})"]:::{cls}')
        lines.append(f'  {step_map[d["step"]]} --> {did}')
        for m in d.get("mcp_tools") or []:
            if m not in mcp_nodes:
                mid = f"MCP{len(mcp_nodes)}"
                mcp_nodes[m] = mid
                lines.append(f'  {mid}["MCP: {m}"]:::mcp')
            lines.append(f"  {did} --> {mcp_nodes[m]}")

    lines += [
        "```",
        "",
        "---",
        "",
        "## 4. Step-by-Step Visual Swimlanes (Topological Order)",
        "",
    ]

    for step_idx, step_id in enumerate(topo["ordered_steps"], 1):
        stasks = topo["step_tasks"][step_id]
        step_text = authored["step_prose"].get(step_id, "")
        lines.append(f"### Step {step_idx}: `{step_id}` ({len(stasks)} task{'s' if len(stasks) != 1 else ''})")
        lines.append("")
        if step_text:
            lines.append(step_text)
            lines.append("")
        lines += [
            "| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for t in stasks:
            uid = t["id"]
            mode = classify_task_mode(job_id, step_id, t["task_name"], t, model_info["has_model"])
            deps = ", ".join(f"`{d}`" for d in t.get("dependencies", [])) or "_none (entry)_"
            tool_bits = [f"`{x}`" for x in (t.get("tools") or [])] + [f"`{x}` (internal)" for x in (t.get("internal_tools") or [])]
            tool_str = ", ".join(tool_bits) if tool_bits else "In-process / undeclared (`T-147`)"
            src_link = f"[`{Path(t['source']).name}#L{t['line']}`](../../../{t['source']}#L{t['line']})"
            lines.append(
                f"| W{topo['wave'][uid]} | `{uid}` | **{mode}** | `{t['workers']}` / `{t['pool']}` | {deps} | {tool_str} · {src_link} |"
            )
        lines.append("")

    lines += [
        "---",
        "",
        "## 5. Accepted Input Contract & Published Datasets",
        "",
        "### Accepted Inputs",
        "",
    ]
    if inputs:
        lines += [
            "| Producer | Dataset | Schema | Availability | Missing Policy |",
            "| --- | --- | --- | --- | --- |",
        ]
        for inp in inputs:
            lines.append(
                f"| `{inp['producer']}` | `{inp['output_kind']}` | `{inp['schema']}` | `{inp['availability']}` | `{inp['missing']}` |"
            )
    else:
        lines.append("_No upstream job artifact inputs declared (root / boundary entry job)._")

    lines += [
        "",
        "### Published Datasets & Retrieval Routes",
        "",
        "| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for d in datasets:
        idxs = ", ".join(f"`{x}`" for x in (d.get("indexes") or [])) or "—"
        mcps = ", ".join(f"`{x}`" for x in (d.get("mcp_tools") or [])) or "—"
        lines.append(
            f"| `{d['output_kind']}` | `{d['step']}` | `{d['schema']}` | `{d['disposition']}` | {idxs} | {mcps} |"
        )

    lines += [
        "",
        "---",
        "",
        "## 6. Configuration Bounds, Model Guidance & Verification",
        "",
        "### Central TOML Settings (`appsec-review.toml`)",
        "",
    ]
    kv_settings = summarize_settings(job.get("settings") or {}, limit=24)
    if kv_settings:
        lines += ["| Key | Default Value |", "| --- | --- |"]
        for k, v in kv_settings:
            lines.append(f"| `{k}` | `{md_escape(v)}` |")
    else:
        lines.append("_No job-specific `[jobs.<id>.settings]` keys declared beyond global defaults._")

    if authored["model_usage"]:
        lines += ["", "### Model Usage & Guidance", "", authored["model_usage"]]

    lines += [
        "",
        "### Epistemic Gaps & Fail Gates",
        "",
        authored["gaps"] or "Missing or failed inputs are recorded as canonical `appsec-review/producer-gap/1` records in `gaps.jsonl`.",
        "",
        "### Acceptance Checks (Charter A–D)",
        "",
        authored["acceptance"] or "Follow `docs/processes/walk-charter.md` checks A–D.",
        "",
        "### Resume & Invalidation",
        "",
        authored["resume"] or "Any changed upstream input identity or configuration fingerprint invalidates reuse of this job and its downstream dependents.",
        "",
        "### Verification Test Selectors",
        "",
        "| Tier | Selectors |",
        "| --- | --- |",
    ]
    for tier, sels in sorted((job.get("tests") or {}).items()):
        sel_text = "<br>".join(f"`{s}`" for s in sels) if sels else "_None declared_"
        lines.append(f"| `{tier}` | {sel_text} |")

    lines.append("")
    return "\n".join(lines)


# ============================================================================
# DYNAMIC VECTOR SVG DIAGRAMS (STYLE 03 LANDSCAPE BLUEPRINT)
# ============================================================================


def build_svg_macro(
    job_id: str,
    stage_code: str,
    stage_name: str,
    job: dict[str, Any],
    topo: dict[str, Any],
    consumers: list[dict[str, Any]],
    model_info: dict[str, Any],
    ext_tools: list[str],
    int_tools: list[str],
    exec_mode: str,
) -> str:
    W = 980
    grouped_in = group_inputs_by_producer(job["contract"]["inputs"])
    datasets = job["datasets"]
    indexed_cnt = sum(1 for d in datasets if d.get("disposition") == "indexed")

    # Left column layout (Upstream Producers)
    left_cards: list[tuple[str, str, str]] = []
    if not grouped_in:
        left_cards.append(
            (
                "Entry Boundary",
                f"target_access={job['contract']['target_access']}",
                f"dispatch={job['contract']['dispatch']}",
            )
        )
    else:
        for row in grouped_in[:10]:
            preview = ", ".join(row["datasets"][:2])
            if len(row["datasets"]) > 2:
                preview += f" +{len(row['datasets']) - 2}"
            left_cards.append(
                (
                    row["producer"],
                    f"{len(row['datasets'])} artifacts ({row['required']} req / {row['optional']} opt)",
                    preview,
                )
            )
        if len(grouped_in) > 10:
            rem = grouped_in[10:]
            rem_arts = sum(len(r["datasets"]) for r in rem)
            left_cards.append(
                (
                    f"+{len(rem)} additional upstream jobs",
                    f"{rem_arts} additional artifacts",
                    ", ".join(r["producer"].removeprefix("job_") for r in rem[:3]) + "…",
                )
            )

    # Right column layout (Downstream Consumers)
    right_cards: list[tuple[str, str, str]] = []
    if not consumers:
        right_cards.append(
            (
                "Terminal Run Deliverables",
                f"{len(datasets)} published dataset(s)",
                "No downstream DAG consumer",
            )
        )
    else:
        for row in consumers[:10]:
            preview = ", ".join(row["datasets"][:2])
            if len(row["datasets"]) > 2:
                preview += f" +{len(row['datasets']) - 2}"
            right_cards.append(
                (
                    row["consumer"],
                    f"{len(row['datasets'])} consumed artifact(s)",
                    preview,
                )
            )
        if len(consumers) > 10:
            rem = consumers[10:]
            right_cards.append(
                (
                    f"+{len(rem)} more downstream jobs",
                    "Consumer graph continues",
                    ", ".join(r["consumer"].removeprefix("job_") for r in rem[:3]) + "…",
                )
            )

    use_two_col_left = len(left_cards) > 6
    use_two_col_right = len(right_cards) > 6
    left_rows = (len(left_cards) + 1) // 2 if use_two_col_left else len(left_cards)
    right_rows = (len(right_cards) + 1) // 2 if use_two_col_right else len(right_cards)

    card_h = 34 if (use_two_col_left or use_two_col_right or max(left_rows, right_rows) >= 5) else 44
    gap_y = 6
    max_rows = max(left_rows, right_rows, 4)
    H = max(210, 48 + max_rows * (card_h + gap_y) + 18)

    parts: list[str] = [
        f'<svg viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg" class="svg-diagram">',
        "<defs>",
        '  <marker id="arr-slate" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">',
        '    <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569"/>',
        "  </marker>",
        '  <marker id="arr-teal" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">',
        '    <path d="M 0 1 L 10 5 L 0 9 z" fill="#0F766E"/>',
        "  </marker>",
        '  <linearGradient id="coreGrad" x1="0" y1="0" x2="1" y2="1">',
        '    <stop offset="0%" stop-color="#0F172A"/>',
        '    <stop offset="100%" stop-color="#115E59"/>',
        "  </linearGradient>",
        "</defs>",
        f'<rect x="0" y="0" width="{W}" height="{H}" rx="8" fill="#F8FAFC" stroke="#E2E8F0" stroke-width="1"/>',
        # Column titles
        '<text x="16" y="22" font-size="9.5" font-weight="700" fill="#334155" letter-spacing="0.6">UPSTREAM PRODUCERS (SEALED CURRENT/OUT)</text>',
        '<text x="348" y="22" font-size="9.5" font-weight="700" fill="#0F766E" letter-spacing="0.6">JOB ENGINE &amp; TRUST BOUNDARY</text>',
        '<text x="678" y="22" font-size="9.5" font-weight="700" fill="#1D4ED8" letter-spacing="0.6">DOWNSTREAM CONSUMERS</text>',
    ]

    # Center box coordinates
    cx, cw = 342, 304
    cy, ch = 34, H - 48
    parts.append(f'<rect x="{cx}" y="{cy}" width="{cw}" height="{ch}" rx="8" fill="url(#coreGrad)" stroke="#0F766E" stroke-width="1.6"/>')
    parts.append(f'<text x="{cx + 14}" y="{cy + 22}" font-size="11.5" font-weight="700" fill="#FFFFFF">{esc(trunc(job_id, 34))}</text>')
    parts.append(f'<text x="{cx + 14}" y="{cy + 36}" font-size="8.2" fill="#99F6E4">{esc(stage_code)} · {esc(stage_name)} · {esc(exec_mode)}</text>')

    # Inner boundary pills inside center box
    inner_y = cy + 48
    inner_boxes: list[tuple[str, str, str]] = [
        (
            "EXECUTION TOPOLOGY",
            f"{len(job['steps'])} steps · {len(topo['tasks'])} tasks · dispatch={job['contract']['dispatch']}",
            "#1E293B",
        ),
        (
            "TARGET ACCESS & ISOLATION",
            f"target_access={job['contract']['target_access']} · RO checkout · chmod a-w seal",
            "#134E4A",
        ),
    ]
    if ext_tools or int_tools:
        tlist = ", ".join((ext_tools + int_tools)[:4])
        if len(ext_tools) + len(int_tools) > 4:
            tlist += f" +{len(ext_tools) + len(int_tools) - 4}"
        inner_boxes.append(("BOUND TOOLING", tlist, "#0F766E"))
    if model_info["has_model"]:
        mlist = ", ".join(model_info["models"][:2]) or "profile-configured"
        inner_boxes.append(
            ("BOUNDED MODEL / GUIDANCE", f"{mlist} · {model_info['worker_count']} specialized worker(s)", "#4C1D95")
        )
    inner_boxes.append(
        (
            "IMMUTABLE PUBLICATION",
            f"{len(datasets)} dataset(s) ({indexed_cnt} indexed) · gaps.jsonl · status.json",
            "#14532D",
        )
    )

    avail_h = ch - 58
    box_h = min(34, max(24, (avail_h - (len(inner_boxes) - 1) * 5) // len(inner_boxes)))
    for title, body, bg in inner_boxes:
        parts.append(f'<rect x="{cx + 12}" y="{inner_y}" width="{cw - 24}" height="{box_h}" rx="5" fill="{bg}" stroke="#FFFFFF" stroke-opacity="0.18"/>')
        parts.append(f'<text x="{cx + 20}" y="{inner_y + 11}" font-size="7.2" font-weight="700" fill="#CBD5E1" letter-spacing="0.4">{esc(title)}</text>')
        parts.append(f'<text x="{cx + 20}" y="{inner_y + box_h - 6}" font-size="8.0" fill="#F8FAFC">{esc(trunc(body, 45))}</text>')
        inner_y += box_h + 5

    # Draw left cards + arrows into center
    left_area_h = left_rows * card_h + max(0, left_rows - 1) * gap_y
    left_y0 = 34 + max(0, (ch - left_area_h) // 2)
    if use_two_col_left:
        lw = 148
        for i, (t1, t2, t3) in enumerate(left_cards):
            col = i % 2
            row = i // 2
            x = 14 + col * (lw + 6)
            y = left_y0 + row * (card_h + gap_y)
            parts.append(f'<rect x="{x}" y="{y}" width="{lw}" height="{card_h}" rx="5" fill="#FFFFFF" stroke="#64748B" stroke-width="1"/>')
            parts.append(f'<rect x="{x}" y="{y}" width="4" height="{card_h}" rx="2" fill="#334155"/>')
            parts.append(f'<text x="{x + 9}" y="{y + 13}" font-size="7.8" font-weight="700" fill="#0F172A">{esc(trunc(t1.removeprefix("job_"), 22))}</text>')
            parts.append(f'<text x="{x + 9}" y="{y + 25}" font-size="6.8" fill="#475569">{esc(trunc(t2, 26))}</text>')
        # Single clean bus arrow from left block to center
        mid_y = cy + ch // 2
        parts.append(f'<line x1="316" y1="{mid_y}" x2="{cx - 4}" y2="{mid_y}" stroke="#475569" stroke-width="1.8" marker-end="url(#arr-slate)"/>')
    else:
        lw = 294
        for i, (t1, t2, t3) in enumerate(left_cards):
            x = 14
            y = left_y0 + i * (card_h + gap_y)
            parts.append(f'<rect x="{x}" y="{y}" width="{lw}" height="{card_h}" rx="5" fill="#FFFFFF" stroke="#64748B" stroke-width="1"/>')
            parts.append(f'<rect x="{x}" y="{y}" width="4" height="{card_h}" rx="2" fill="#334155"/>')
            parts.append(f'<text x="{x + 10}" y="{y + 13}" font-size="8.4" font-weight="700" fill="#0F172A">{esc(trunc(t1, 36))}</text>')
            parts.append(f'<text x="{x + 10}" y="{y + 24}" font-size="7.3" fill="#334155">{esc(trunc(t2, 42))}</text>')
            if card_h >= 40:
                parts.append(f'<text x="{x + 10}" y="{y + 35}" font-size="6.9" fill="#64748B">{esc(trunc(t3, 44))}</text>')
            ay = y + card_h // 2
            parts.append(
                f'<path d="M {x + lw} {ay} C {x + lw + 18} {ay}, {cx - 18} {ay}, {cx - 4} {ay}" fill="none" stroke="#475569" stroke-width="1.2" marker-end="url(#arr-slate)"/>'
            )

    # Draw right cards + arrows from center
    right_area_h = right_rows * card_h + max(0, right_rows - 1) * gap_y
    right_y0 = 34 + max(0, (ch - right_area_h) // 2)
    rx0 = cx + cw + 30
    if use_two_col_right:
        rw = 145
        for i, (t1, t2, t3) in enumerate(right_cards):
            col = i % 2
            row = i // 2
            x = rx0 + col * (rw + 6)
            y = right_y0 + row * (card_h + gap_y)
            parts.append(f'<rect x="{x}" y="{y}" width="{rw}" height="{card_h}" rx="5" fill="#EFF6FF" stroke="#1D4ED8" stroke-width="1"/>')
            parts.append(f'<text x="{x + 7}" y="{y + 13}" font-size="7.6" font-weight="700" fill="#1E3A8A">{esc(trunc(t1.removeprefix("job_"), 22))}</text>')
            parts.append(f'<text x="{x + 7}" y="{y + 25}" font-size="6.8" fill="#1D4ED8">{esc(trunc(t2, 24))}</text>')
        mid_y = cy + ch // 2
        parts.append(f'<line x1="{cx + cw}" y1="{mid_y}" x2="{rx0 - 4}" y2="{mid_y}" stroke="#0F766E" stroke-width="1.8" marker-end="url(#arr-teal)"/>')
    else:
        rw = W - rx0 - 14
        for i, (t1, t2, t3) in enumerate(right_cards):
            x = rx0
            y = right_y0 + i * (card_h + gap_y)
            parts.append(f'<rect x="{x}" y="{y}" width="{rw}" height="{card_h}" rx="5" fill="#EFF6FF" stroke="#1D4ED8" stroke-width="1"/>')
            parts.append(f'<rect x="{x}" y="{y}" width="4" height="{card_h}" rx="2" fill="#1D4ED8"/>')
            parts.append(f'<text x="{x + 10}" y="{y + 13}" font-size="8.4" font-weight="700" fill="#1E3A8A">{esc(trunc(t1, 34))}</text>')
            parts.append(f'<text x="{x + 10}" y="{y + 24}" font-size="7.3" fill="#1D4ED8">{esc(trunc(t2, 40))}</text>')
            if card_h >= 40:
                parts.append(f'<text x="{x + 10}" y="{y + 35}" font-size="6.9" fill="#475569">{esc(trunc(t3, 42))}</text>')
            ay = y + card_h // 2
            parts.append(
                f'<path d="M {cx + cw} {ay} C {cx + cw + 14} {ay}, {x - 14} {ay}, {x - 4} {ay}" fill="none" stroke="#0F766E" stroke-width="1.2" marker-end="url(#arr-teal)"/>'
            )

    parts.append("</svg>")
    return "\n".join(parts)


def build_svg_dag(job_id: str, job: dict[str, Any], topo: dict[str, Any], model_info: dict[str, Any]) -> str:
    W = 980
    tasks = topo["tasks"]
    n_tasks = len(tasks)

    # Legend bar at top
    legend_items = ["DET", "CONTAINER", "LLM", "FEED", "INDEX", "SEAL"]

    if n_tasks <= 18:
        # Individual task DAG arranged by topological wave columns
        waves_map: dict[int, list[dict[str, Any]]] = defaultdict(list)
        for uid in topo["order"]:
            waves_map[topo["wave"][uid]].append(tasks[uid])
        wave_nums = sorted(waves_map.keys())
        n_waves = max(1, len(wave_nums))

        pad_x = 18
        col_gap = 22 if n_waves <= 6 else 14
        node_w = min(195, max(108, (W - 2 * pad_x - (n_waves - 1) * col_gap) // n_waves))
        total_w = n_waves * node_w + (n_waves - 1) * col_gap
        start_x = (W - total_w) // 2

        max_in_wave = max(len(v) for v in waves_map.values())
        node_h = 46 if max_in_wave <= 5 else 36
        row_gap = 10 if max_in_wave <= 5 else 6
        H = max(170, 56 + max_in_wave * node_h + max(0, max_in_wave - 1) * row_gap + 18)

        parts = [
            f'<svg viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg" class="svg-diagram">',
            "<defs>",
            '  <marker id="arr-dag" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto-start-reverse">',
            '    <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569"/>',
            "  </marker>",
            "</defs>",
            f'<rect x="0" y="0" width="{W}" height="{H}" rx="8" fill="#F8FAFC" stroke="#E2E8F0" stroke-width="1"/>',
            '<text x="16" y="21" font-size="9.5" font-weight="700" fill="#0F172A" letter-spacing="0.5">TOPOLOGICAL EXECUTION WAVES (DERIVED FROM TASK.DEPENDENCIES)</text>',
        ]

        # Legend pills top-right
        lx = W - 365
        for key in legend_items:
            st = MODE_STYLES[key]
            parts.append(f'<rect x="{lx}" y="9" width="54" height="15" rx="3" fill="{st["badge_bg"]}"/>')
            parts.append(f'<text x="{lx + 27}" y="19.5" text-anchor="middle" font-size="6.8" font-weight="700" fill="{st["badge_fg"]}">{st["label"]}</text>')
            lx += 58

        # Place nodes and draw wave headers
        pos: dict[str, tuple[int, int, int, int]] = {}
        for ci, wnum in enumerate(wave_nums):
            x = start_x + ci * (node_w + col_gap)
            wtasks = waves_map[wnum]
            parts.append(f'<rect x="{x}" y="31" width="{node_w}" height="16" rx="3" fill="#E2E8F0"/>')
            parts.append(
                f'<text x="{x + node_w // 2}" y="42" text-anchor="middle" font-size="7.5" font-weight="700" fill="#334155">WAVE {wnum} ({len(wtasks)})</text>'
            )
            col_h = len(wtasks) * node_h + max(0, len(wtasks) - 1) * row_gap
            y0 = 54 + max(0, (H - 68 - col_h) // 2)
            for ri, t in enumerate(wtasks):
                y = y0 + ri * (node_h + row_gap)
                pos[t["id"]] = (x, y, node_w, node_h)

        # Draw edges behind nodes
        for uid, t in tasks.items():
            if uid not in pos:
                continue
            dx, dy, dw, dh = pos[uid]
            for dep in t.get("dependencies", []):
                if dep not in pos:
                    continue
                sx, sy, sw, sh = pos[dep]
                x1, y1 = sx + sw, sy + sh // 2
                x2, y2 = dx - 2, dy + dh // 2
                mx = (x1 + x2) // 2
                parts.append(
                    f'<path d="M {x1} {y1} C {mx} {y1}, {mx} {y2}, {x2} {y2}" fill="none" stroke="#64748B" stroke-width="1.2" marker-end="url(#arr-dag)"/>'
                )

        # Draw nodes
        for uid, (x, y, nw, nh) in pos.items():
            t = tasks[uid]
            mode = classify_task_mode(job_id, t["step_id"], t["task_name"], t, model_info["has_model"])
            st = MODE_STYLES[mode]
            parts.append(f'<rect x="{x}" y="{y}" width="{nw}" height="{nh}" rx="5" fill="{st["fill"]}" stroke="{st["stroke"]}" stroke-width="1.3"/>')
            parts.append(f'<rect x="{x}" y="{y}" width="{nw}" height="14" rx="4" fill="{st["badge_bg"]}"/>')
            parts.append(f'<text x="{x + 6}" y="{y + 10}" font-size="6.8" font-weight="700" fill="#FFFFFF">{esc(trunc(t["step_id"], max(10, nw // 7)))}</text>')
            parts.append(f'<text x="{x + nw - 5}" y="{y + 10}" text-anchor="end" font-size="6.4" font-weight="700" fill="#E2E8F0">{st["label"]}</text>')
            parts.append(
                f'<text x="{x + 6}" y="{y + 26}" font-size="7.8" font-weight="700" fill="#0F172A">{esc(trunc(t["task_name"], max(12, nw // 6)))}</text>'
            )
            sub = f"{t['workers']}w · {t['pool']}"
            if t.get("tools"):
                sub += f" · {t['tools'][0]}"
            parts.append(f'<text x="{x + 6}" y="{y + nh - 5}" font-size="6.6" fill="#475569">{esc(trunc(sub, max(14, nw // 5)))}</text>')

        parts.append("</svg>")
        return "\n".join(parts)

    # Large fan-out job (>18 tasks): Step-band grid layout preserving every task chip!
    steps = topo["ordered_steps"]
    band_gap = 8
    cur_y = 38
    band_rects: list[tuple[str, int, int, list[dict[str, Any]]]] = []
    chip_cols = 5 if n_tasks >= 35 else 4
    chip_h = 20
    chip_gap_y = 4

    for step_id in steps:
        stasks = topo["step_tasks"][step_id]
        rows = (len(stasks) + chip_cols - 1) // chip_cols
        bh = 24 + rows * chip_h + max(0, rows - 1) * chip_gap_y + 8
        band_rects.append((step_id, cur_y, bh, stasks))
        cur_y += bh + band_gap

    H = cur_y + 10
    parts = [
        f'<svg viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg" class="svg-diagram">',
        f'<rect x="0" y="0" width="{W}" height="{H}" rx="8" fill="#F8FAFC" stroke="#E2E8F0" stroke-width="1"/>',
        f'<text x="16" y="21" font-size="9.5" font-weight="700" fill="#0F172A" letter-spacing="0.5">HIGH-FANOUT TOPOLOGICAL STEP BANDS ({len(steps)} STEPS · {n_tasks} TASKS)</text>',
    ]
    lx = W - 365
    for key in legend_items:
        st = MODE_STYLES[key]
        parts.append(f'<rect x="{lx}" y="9" width="54" height="15" rx="3" fill="{st["badge_bg"]}"/>')
        parts.append(f'<text x="{lx + 27}" y="19.5" text-anchor="middle" font-size="6.8" font-weight="700" fill="{st["badge_fg"]}">{st["label"]}</text>')
        lx += 58

    chip_w = (W - 44 - (chip_cols - 1) * 6) // chip_cols
    for s_idx, (step_id, y, bh, stasks) in enumerate(band_rects, 1):
        parts.append(f'<rect x="14" y="{y}" width="{W - 28}" height="{bh}" rx="6" fill="#FFFFFF" stroke="#CBD5E1" stroke-width="1.1"/>')
        parts.append(f'<rect x="14" y="{y}" width="{W - 28}" height="20" rx="5" fill="#1E293B"/>')
        parts.append(
            f'<text x="22" y="{y + 13}" font-size="8.2" font-weight="700" fill="#FFFFFF">STEP {s_idx}: {esc(step_id)} ({len(stasks)} tasks · base wave W{topo["step_waves"][step_id]})</text>'
        )
        for ti, t in enumerate(stasks):
            col = ti % chip_cols
            row = ti // chip_cols
            cx = 22 + col * (chip_w + 6)
            cy = y + 25 + row * (chip_h + chip_gap_y)
            mode = classify_task_mode(job_id, step_id, t["task_name"], t, model_info["has_model"])
            st = MODE_STYLES[mode]
            parts.append(f'<rect x="{cx}" y="{cy}" width="{chip_w}" height="{chip_h}" rx="3.5" fill="{st["fill"]}" stroke="{st["stroke"]}" stroke-width="1"/>')
            parts.append(f'<rect x="{cx}" y="{cy}" width="4" height="{chip_h}" rx="2" fill="{st["badge_bg"]}"/>')
            parts.append(
                f'<text x="{cx + 8}" y="{cy + 13}" font-size="7.1" font-weight="600" fill="#0F172A">{esc(trunc(t["task_name"], max(16, chip_w // 6)))}</text>'
            )
            parts.append(
                f'<text x="{cx + chip_w - 5}" y="{cy + 13}" text-anchor="end" font-size="6.3" font-weight="700" fill="{st["stroke"]}">W{topo["wave"][t["id"]]}</text>'
            )

    parts.append("</svg>")
    return "\n".join(parts)


def build_svg_lineage(job: dict[str, Any]) -> str:
    W = 980
    datasets = job["datasets"]
    prod_steps = sorted({d["step"] for d in datasets})
    all_mcp = sorted({m for d in datasets for m in (d.get("mcp_tools") or [])})
    all_indexes = sorted({ix for d in datasets for ix in (d.get("indexes") or [])})

    # Compact vertical scale if many datasets
    ds_h = 22 if len(datasets) > 8 else 30
    ds_gap = 4 if len(datasets) > 8 else 6
    ds_total_h = len(datasets) * ds_h + max(0, len(datasets) - 1) * ds_gap

    right_items: list[tuple[str, str, str]] = []
    for ix in all_indexes:
        right_items.append((f"SQLite Index: {ix}", "Read-only indexed shard", "#1D4ED8"))
    for m in all_mcp:
        right_items.append((f"MCP Route: {m}", "Bounded retrieval surface", "#15803D"))
    right_items.append(("gaps.jsonl + status.json", "Canonical producer-gap/1 & status/1", "#BE185D"))

    r_h = 26 if len(right_items) > 6 else 32
    r_gap = 5
    r_total_h = len(right_items) * r_h + max(0, len(right_items) - 1) * r_gap

    s_h = 34
    s_gap = 8
    s_total_h = len(prod_steps) * s_h + max(0, len(prod_steps) - 1) * s_gap

    body_h = max(ds_total_h, r_total_h, s_total_h, 110)
    H = body_h + 52

    parts = [
        f'<svg viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg" class="svg-diagram">',
        "<defs>",
        '  <marker id="arr-lin" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto-start-reverse">',
        '    <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748B"/>',
        "  </marker>",
        "</defs>",
        f'<rect x="0" y="0" width="{W}" height="{H}" rx="8" fill="#F8FAFC" stroke="#E2E8F0" stroke-width="1"/>',
        '<text x="16" y="21" font-size="9.5" font-weight="700" fill="#334155" letter-spacing="0.5">PRODUCER STEPS</text>',
        '<text x="260" y="21" font-size="9.5" font-weight="700" fill="#0F172A" letter-spacing="0.5">PUBLISHED DATASETS &amp; SCHEMAS (OUT/&lt;ARTIFACT&gt;/)</text>',
        '<text x="708" y="21" font-size="9.5" font-weight="700" fill="#15803D" letter-spacing="0.5">INDEXES, MCP &amp; SEAL</text>',
    ]

    # Column 1: Producer steps
    sx, sw = 16, 200
    sy0 = 34 + (body_h - s_total_h) // 2
    step_y: dict[str, int] = {}
    for i, s in enumerate(prod_steps):
        y = sy0 + i * (s_h + s_gap)
        step_y[s] = y + s_h // 2
        parts.append(f'<rect x="{sx}" y="{y}" width="{sw}" height="{s_h}" rx="5" fill="#FFFFFF" stroke="#334155" stroke-width="1.2"/>')
        parts.append(f'<text x="{sx + 10}" y="{y + 14}" font-size="8.2" font-weight="700" fill="#0F172A">{esc(trunc(s, 26))}</text>')
        cnt = sum(1 for d in datasets if d["step"] == s)
        parts.append(f'<text x="{sx + 10}" y="{y + 26}" font-size="7.1" fill="#475569">emits {cnt} artifact(s)</text>')

    # Column 2: Datasets
    dx, dw = 258, 408
    dy0 = 34 + (body_h - ds_total_h) // 2
    ds_y: list[int] = []
    for i, d in enumerate(datasets):
        y = dy0 + i * (ds_h + ds_gap)
        cy = y + ds_h // 2
        ds_y.append(cy)
        is_idx = d.get("disposition") == "indexed"
        fill = "#EFF6FF" if is_idx else "#FFFFFF"
        stroke = "#1D4ED8" if is_idx else "#94A3B8"
        pill_bg = "#1D4ED8" if is_idx else "#475569"
        pill_txt = "INDEXED" if is_idx else "ARTIFACT"
        parts.append(f'<rect x="{dx}" y="{y}" width="{dw}" height="{ds_h}" rx="4.5" fill="{fill}" stroke="{stroke}" stroke-width="1.1"/>')
        if ds_h >= 28:
            parts.append(f'<text x="{dx + 9}" y="{y + 12}" font-size="8.1" font-weight="700" fill="#0F172A">{esc(trunc(d["output_kind"], 36))}</text>')
            parts.append(f'<text x="{dx + 9}" y="{y + 23}" font-size="7.0" fill="#475569">{esc(trunc(d["schema"], 48))}</text>')
        else:
            parts.append(
                f'<text x="{dx + 8}" y="{y + 14}" font-size="7.6" font-weight="700" fill="#0F172A">{esc(trunc(d["output_kind"], 26))}'
                f'<tspan font-weight="400" fill="#475569">  ·  {esc(trunc(d["schema"], 32))}</tspan></text>'
            )
        parts.append(f'<rect x="{dx + dw - 58}" y="{y + (ds_h - 14) // 2}" width="52" height="14" rx="3" fill="{pill_bg}"/>')
        parts.append(f'<text x="{dx + dw - 32}" y="{y + (ds_h - 14) // 2 + 10}" text-anchor="middle" font-size="6.4" font-weight="700" fill="#FFFFFF">{pill_txt}</text>')

        # Arrow step -> dataset
        py = step_y[d["step"]]
        parts.append(
            f'<path d="M {sx + sw} {py} C {sx + sw + 18} {py}, {dx - 18} {cy}, {dx - 3} {cy}" fill="none" stroke="#94A3B8" stroke-width="1" marker-end="url(#arr-lin)"/>'
        )

    # Column 3: Retrieval & Seal
    rx, rw = 706, W - 722
    ry0 = 34 + (body_h - r_total_h) // 2
    right_y: dict[str, int] = {}
    for i, (title, sub, accent) in enumerate(right_items):
        y = ry0 + i * (r_h + r_gap)
        right_y[title] = y + r_h // 2
        parts.append(f'<rect x="{rx}" y="{y}" width="{rw}" height="{r_h}" rx="4.5" fill="#FFFFFF" stroke="{accent}" stroke-width="1.2"/>')
        parts.append(f'<rect x="{rx}" y="{y}" width="4" height="{r_h}" rx="2" fill="{accent}"/>')
        parts.append(f'<text x="{rx + 10}" y="{y + 12}" font-size="7.9" font-weight="700" fill="#0F172A">{esc(trunc(title, 34))}</text>')
        parts.append(f'<text x="{rx + 10}" y="{y + r_h - 5}" font-size="6.8" fill="#475569">{esc(trunc(sub, 38))}</text>')

    # Arrows dataset -> index/MCP (keep clean by drawing key edges)
    for i, d in enumerate(datasets):
        cy = ds_y[i]
        targets = [f"SQLite Index: {ix}" for ix in (d.get("indexes") or [])]
        if not targets:
            mcps = d.get("mcp_tools") or []
            if mcps:
                targets = [f"MCP Route: {mcps[0]}"]
        for tkey in targets[:2]:
            if tkey in right_y:
                ty = right_y[tkey]
                parts.append(
                    f'<path d="M {dx + dw} {cy} C {dx + dw + 16} {cy}, {rx - 16} {ty}, {rx - 3} {ty}" fill="none" stroke="#94A3B8" stroke-width="0.95" marker-end="url(#arr-lin)"/>'
                )

    parts.append("</svg>")
    return "\n".join(parts)


# ============================================================================
# HTML (STYLE 03 LANDSCAPE BLUEPRINT FOR HEADLESS EDGE PDF)
# ============================================================================

STYLE03_CSS = """
@page {
  size: letter landscape;
  margin: 0.34in 0.36in 0.36in 0.36in;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 0;
  font-family: "Segoe UI", "Inter", -apple-system, BlinkMacSystemFont, sans-serif;
  color: #0F172A;
  font-size: 8.3pt;
  line-height: 1.36;
  background: #FFFFFF;
}
.hero {
  background: linear-gradient(115deg, #0F172A 0%, #1E293B 55%, #115E59 100%);
  color: #FFFFFF;
  border-radius: 8px;
  padding: 13px 16px 12px 16px;
  margin-bottom: 10px;
}
.hero-top {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
}
.hero-eyebrow {
  font-size: 7.2pt;
  font-weight: 700;
  letter-spacing: 0.9px;
  text-transform: uppercase;
  color: #5EEAD4;
  margin-bottom: 3px;
}
.hero-title {
  font-family: "Cascadia Code", "JetBrains Mono", Consolas, monospace;
  font-size: 16.5pt;
  font-weight: 700;
  margin: 0 0 4px 0;
  letter-spacing: -0.3px;
}
.hero-purpose {
  font-size: 8.1pt;
  color: #E2E8F0;
  margin: 0;
  max-width: 7.6in;
  line-height: 1.35;
}
.hero-pills {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 4px;
  flex-shrink: 0;
}
.pill {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 4px;
  font-size: 7pt;
  font-weight: 700;
  letter-spacing: 0.3px;
}
.pill-stage { background: #0F766E; color: #FFFFFF; }
.pill-on { background: #15803D; color: #FFFFFF; }
.pill-off { background: #B45309; color: #FFFFFF; }
.pill-acc { background: #334155; color: #E2E8F0; border: 1px solid #475569; }
.kpi-strip {
  display: grid;
  grid-template-columns: repeat(6, 1fr);
  gap: 7px;
  margin-top: 9px;
}
.kpi {
  background: rgba(255,255,255,0.09);
  border: 1px solid rgba(255,255,255,0.16);
  border-radius: 5px;
  padding: 5px 8px;
}
.kpi-val {
  font-size: 10.5pt;
  font-weight: 700;
  color: #FFFFFF;
  line-height: 1.15;
}
.kpi-lbl {
  font-size: 6.6pt;
  text-transform: uppercase;
  letter-spacing: 0.4px;
  color: #CBD5E1;
  margin-top: 2px;
}
h2.sec-hdr {
  font-size: 10pt;
  font-weight: 700;
  color: #0F172A;
  margin: 10px 0 5px 0;
  padding: 3px 0 3px 8px;
  border-left: 3.5px solid #0F766E;
  border-bottom: 1px solid #E2E8F0;
  page-break-after: avoid;
  break-after: avoid;
}
.diagram-card {
  margin-bottom: 8px;
  break-inside: avoid;
  page-break-inside: avoid;
}
.svg-diagram {
  width: 100%;
  height: auto;
  display: block;
}
.page-break {
  page-break-before: always;
  break-before: page;
}
.step-block {
  margin-bottom: 7px;
}
.step-banner {
  background: #F1F5F9;
  border: 1px solid #CBD5E1;
  border-left: 4px solid #1E293B;
  border-radius: 4px;
  padding: 4px 8px;
  margin-bottom: 4px;
  page-break-after: avoid;
  break-after: avoid;
}
.step-banner-title {
  font-family: "Cascadia Code", "JetBrains Mono", Consolas, monospace;
  font-size: 8.6pt;
  font-weight: 700;
  color: #0F172A;
}
.step-banner-desc {
  font-size: 7.5pt;
  color: #334155;
  margin-top: 2px;
}
table.swim {
  width: 100%;
  border-collapse: collapse;
  font-size: 7.4pt;
  margin-bottom: 6px;
}
table.swim thead { display: table-header-group; }
table.swim tr { break-inside: avoid; page-break-inside: avoid; }
table.swim th {
  background: #1E293B;
  color: #FFFFFF;
  text-align: left;
  padding: 3.5px 6px;
  font-size: 7pt;
  font-weight: 700;
  letter-spacing: 0.3px;
  text-transform: uppercase;
}
table.swim td {
  padding: 3.5px 6px;
  border-bottom: 1px solid #E2E8F0;
  vertical-align: top;
}
table.swim tbody tr:nth-child(even) { background: #F8FAFC; }
.mono {
  font-family: "Cascadia Code", "JetBrains Mono", Consolas, monospace;
  font-size: 7.1pt;
}
.badge {
  display: inline-block;
  padding: 1px 5px;
  border-radius: 3px;
  font-size: 6.4pt;
  font-weight: 700;
  color: #FFFFFF;
  letter-spacing: 0.3px;
}
.grid-2 {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
  margin-top: 6px;
}
.card {
  border: 1px solid #CBD5E1;
  border-radius: 6px;
  padding: 7px 9px;
  background: #FFFFFF;
  break-inside: avoid;
  page-break-inside: avoid;
}
.card-title {
  font-size: 8.1pt;
  font-weight: 700;
  color: #0F172A;
  border-bottom: 1px solid #E2E8F0;
  padding-bottom: 3px;
  margin: 0 0 5px 0;
  text-transform: uppercase;
  letter-spacing: 0.35px;
}
.card-gap { border-left: 3.5px solid #BE185D; background: #FFF1F2; }
.card-acc { border-left: 3.5px solid #15803D; background: #F0FDF4; }
.card-cfg { border-left: 3.5px solid #0369A1; background: #F8FAFC; }
.card-tst { border-left: 3.5px solid #6D28D9; background: #FAF5FF; }
.kv-list {
  display: grid;
  grid-template-columns: auto 1fr;
  gap: 2px 8px;
  font-size: 7.3pt;
}
.kv-k {
  font-family: "Cascadia Code", "JetBrains Mono", Consolas, monospace;
  color: #334155;
  font-weight: 600;
}
.kv-v { color: #0F172A; word-break: break-word; }
.small-note { font-size: 7.3pt; color: #334155; margin: 0; line-height: 1.35; }
.footer-bar {
  margin-top: 8px;
  padding-top: 4px;
  border-top: 1px solid #CBD5E1;
  display: flex;
  justify-content: space-between;
  font-size: 6.8pt;
  color: #64748B;
}
"""


def render_html_dossier(
    job_id: str,
    stage_code: str,
    stage_name: str,
    job: dict[str, Any],
    authored: dict[str, Any],
    topo: dict[str, Any],
    consumers: list[dict[str, Any]],
    commit: str,
) -> str:
    inputs = job["contract"]["inputs"]
    grouped_in = group_inputs_by_producer(inputs)
    datasets = job["datasets"]
    indexed_ds = [d for d in datasets if d.get("disposition") == "indexed"]
    model_info = summarize_model_info(job)
    ext_tools, int_tools = collect_job_tools(job)
    exec_mode = extract_primary_mode(job_id, job, topo, model_info)

    svg_macro = build_svg_macro(
        job_id, stage_code, stage_name, job, topo, consumers, model_info, ext_tools, int_tools, exec_mode
    )
    svg_dag = build_svg_dag(job_id, job, topo, model_info)
    svg_lineage = build_svg_lineage(job)

    purpose_short = first_sentences(authored["purpose"] or job.get("description", ""), 310)
    enabled_pill = (
        '<span class="pill pill-on">ENABLED (DEV)</span>'
        if job["enabled"]
        else '<span class="pill pill-off">OPT-IN / DISABLED</span>'
    )

    # Step swimlanes HTML
    swim_blocks: list[str] = []
    for s_idx, step_id in enumerate(topo["ordered_steps"], 1):
        stasks = topo["step_tasks"][step_id]
        step_desc = first_sentences(authored["step_prose"].get(step_id, ""), 280)
        rows_html: list[str] = []
        for t in stasks:
            uid = t["id"]
            mode = classify_task_mode(job_id, step_id, t["task_name"], t, model_info["has_model"])
            st = MODE_STYLES[mode]
            deps = ", ".join(d.split(".", 1)[-1] for d in t.get("dependencies", [])) or "entry"
            tool_bits = list(t.get("tools") or []) + [f"{x} (int)" for x in (t.get("internal_tools") or [])]
            tool_str = ", ".join(tool_bits) if tool_bits else "in-process / T-147"
            src = f"{Path(t['source']).name}:L{t['line']}"
            rows_html.append(
                "<tr>"
                f'<td><span class="mono"><strong>{esc(t["task_name"])}</strong></span><br/>'
                f'<span class="badge" style="background:{st["badge_bg"]}">{st["label"]}</span> '
                f'<span style="color:#64748B;font-size:6.8pt">W{topo["wave"][uid]}</span></td>'
                f'<td class="mono">{esc(deps)}</td>'
                f'<td class="mono">{t["workers"]}w · {esc(t["pool"])}</td>'
                f'<td class="mono">{esc(tool_str)}</td>'
                f'<td class="mono">{esc(src)}</td>'
                "</tr>"
            )
        swim_blocks.append(
            '<div class="step-block">'
            '<div class="step-banner">'
            f'<div class="step-banner-title">Step {s_idx}: {esc(step_id)} ({len(stasks)} task{"s" if len(stasks) != 1 else ""})</div>'
            + (f'<div class="step-banner-desc">{esc(step_desc)}</div>' if step_desc else "")
            + "</div>"
            '<table class="swim"><thead><tr>'
            '<th style="width:24%">Task &amp; Mode</th>'
            '<th style="width:22%">Dependencies</th>'
            '<th style="width:14%">Workers / Pool</th>'
            '<th style="width:22%">Bound Tools</th>'
            '<th style="width:18%">Handler Source</th>'
            "</tr></thead><tbody>"
            + "".join(rows_html)
            + "</tbody></table></div>"
        )

    # Datasets table HTML
    ds_rows = "".join(
        "<tr>"
        f'<td class="mono"><strong>{esc(d["output_kind"])}</strong></td>'
        f'<td class="mono">{esc(d["step"])}</td>'
        f'<td class="mono">{esc(d["schema"])}</td>'
        f'<td><span class="badge" style="background:{"#1D4ED8" if d.get("disposition") == "indexed" else "#475569"}">{esc(d["disposition"].upper())}</span></td>'
        f'<td class="mono">{esc(", ".join(d.get("indexes") or []) or "—")}</td>'
        f'<td class="mono">{esc(", ".join(d.get("mcp_tools") or []) or "—")}</td>'
        "</tr>"
        for d in datasets
    )

    # Settings & model card
    kv_settings = summarize_settings(job.get("settings") or {}, limit=10)
    cfg_rows = "".join(
        f'<div class="kv-k">{esc(k)}</div><div class="kv-v mono">{esc(trunc(v, 46))}</div>'
        for k, v in kv_settings
    )
    if not cfg_rows:
        cfg_rows = '<div class="kv-k">settings</div><div class="kv-v">Global defaults only</div>'
    if model_info["has_model"]:
        cfg_rows += (
            f'<div class="kv-k">model.providers</div><div class="kv-v mono">{esc(", ".join(model_info["providers"]) or "profile")}</div>'
            f'<div class="kv-k">model.ids</div><div class="kv-v mono">{esc(", ".join(model_info["models"][:3]) or "profile")}</div>'
            f'<div class="kv-k">specialized_workers</div><div class="kv-v mono">{model_info["worker_count"]} ({esc(", ".join(model_info["roles"][:3]) or "declared")})</div>'
        )

    # Tests card
    test_rows = []
    for tier, sels in sorted((job.get("tests") or {}).items()):
        if sels:
            shown = ", ".join(Path(s).name for s in sels[:4])
            if len(sels) > 4:
                shown += f" (+{len(sels) - 4} more)"
            test_rows.append(f'<div class="kv-k">{esc(tier)} ({len(sels)})</div><div class="kv-v mono">{esc(shown)}</div>')
        else:
            test_rows.append(f'<div class="kv-k">{esc(tier)}</div><div class="kv-v" style="color:#64748B">None declared</div>')

    # Inputs summary card (compact table for all upstream producers)
    in_summary = ""
    if grouped_in:
        in_rows = "".join(
            "<tr>"
            f'<td class="mono"><strong>{esc(r["producer"])}</strong></td>'
            f'<td class="mono">{r["required"]} req / {r["optional"]} opt</td>'
            f'<td class="mono">{esc(trunc(", ".join(r["datasets"]), 80))}</td>'
            "</tr>"
            for r in grouped_in
        )
        in_summary = (
            '<h2 class="sec-hdr">Accepted Input Contract (Grouped by Upstream Producer)</h2>'
            '<table class="swim"><thead><tr>'
            '<th style="width:28%">Upstream Producer</th>'
            '<th style="width:16%">Availability</th>'
            '<th style="width:56%">Consumed Datasets</th>'
            f"</tr></thead><tbody>{in_rows}</tbody></table>"
        )

    gaps_short = first_sentences(authored["gaps"], 320)
    acc_short = first_sentences(authored["acceptance"], 320)
    resume_short = first_sentences(authored["resume"], 260)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>{esc(job_id)} — Visual Architecture &amp; Dataflow Dossier</title>
<style>{STYLE03_CSS}</style>
</head>
<body>

<div class="hero">
  <div class="hero-top">
    <div>
      <div class="hero-eyebrow">Visual Architecture &amp; Dataflow Dossier · Style 03 · {esc(authored["subsystem"])}</div>
      <div class="hero-title">{esc(job_id)}</div>
      <p class="hero-purpose">{esc(purpose_short)}</p>
    </div>
    <div class="hero-pills">
      <span class="pill pill-stage">{esc(stage_code.upper())} · {esc(stage_name.upper())}</span>
      {enabled_pill}
      <span class="pill pill-acc">{esc(job["contract"]["dispatch"])} · {esc(job["contract"]["target_access"])}</span>
    </div>
  </div>
  <div class="kpi-strip">
    <div class="kpi"><div class="kpi-val">{len(job["steps"])} / {len(topo["tasks"])}</div><div class="kpi-lbl">Steps / Tasks</div></div>
    <div class="kpi"><div class="kpi-val">{len(inputs)} ({len(grouped_in)} jobs)</div><div class="kpi-lbl">Upstream Inputs</div></div>
    <div class="kpi"><div class="kpi-val">{len(datasets)} ({len(indexed_ds)} idx)</div><div class="kpi-lbl">Published Datasets</div></div>
    <div class="kpi"><div class="kpi-val">{len(consumers)}</div><div class="kpi-lbl">Downstream Consumers</div></div>
    <div class="kpi"><div class="kpi-val">{esc(trunc(exec_mode, 18))}</div><div class="kpi-lbl">Execution Mode</div></div>
    <div class="kpi"><div class="kpi-val">{"strict" if job.get("strict_gaps") else "standard"}</div><div class="kpi-lbl">Gap Policy</div></div>
  </div>
</div>

<h2 class="sec-hdr">1. Macro Architecture &amp; Trust Boundaries</h2>
<div class="diagram-card">{svg_macro}</div>

<h2 class="sec-hdr">2. Intra-Job Execution &amp; Parallelism DAG</h2>
<div class="diagram-card">{svg_dag}</div>

<div class="page-break"></div>

<h2 class="sec-hdr">3. Artifact, Index &amp; Retrieval Lineage</h2>
<div class="diagram-card">{svg_lineage}</div>

<h2 class="sec-hdr">4. Published Datasets &amp; Retrieval Routes</h2>
<table class="swim">
  <thead><tr>
    <th style="width:22%">Dataset</th>
    <th style="width:13%">Step</th>
    <th style="width:26%">Schema</th>
    <th style="width:10%">Stage</th>
    <th style="width:12%">Indexes</th>
    <th style="width:17%">MCP Routes</th>
  </tr></thead>
  <tbody>{ds_rows}</tbody>
</table>

{in_summary}

<div class="page-break"></div>

<h2 class="sec-hdr">5. Step-by-Step Visual Swimlanes (Topological Order)</h2>
{"".join(swim_blocks)}

<h2 class="sec-hdr">6. Configuration Bounds, Epistemic Gaps, Acceptance &amp; Verification</h2>
<div class="grid-2">
  <div class="card card-cfg">
    <div class="card-title">Central TOML Bounds &amp; Model Guidance</div>
    <div class="kv-list">{cfg_rows}</div>
  </div>
  <div class="card card-tst">
    <div class="card-title">Verification Test Selectors &amp; Dagster Placement</div>
    <div class="kv-list">
      <div class="kv-k">dagster.after</div>
      <div class="kv-v mono">{esc(", ".join(job["dagster"].get("declared_after", [])) or "root (none)")}</div>
      {"".join(test_rows)}
    </div>
  </div>
  <div class="card card-gap">
    <div class="card-title">Epistemic Gaps &amp; Fail Gates</div>
    <p class="small-note">{esc(gaps_short)}</p>
  </div>
  <div class="card card-acc">
    <div class="card-title">Charter Acceptance (A–D) &amp; Resume Invalidation</div>
    <p class="small-note"><strong>Acceptance:</strong> {esc(acc_short)}</p>
    <p class="small-note" style="margin-top:4px"><strong>Resume:</strong> {esc(resume_short)}</p>
  </div>
</div>

<div class="footer-bar">
  <span>appsec-review · Visual Architecture &amp; Dataflow Dossier (Style 03) · {esc(job_id)}</span>
  <span>Projected from docs/generated/inventory.json &amp; docs/operations/{esc(job_id)}.md · Reconciled {esc(commit[:12])}</span>
</div>

</body>
</html>
"""


def render_pdf_edge(browser: str, html_path: Path, pdf_path: Path, profile_dir: Path) -> None:
    pdf_path.parent.mkdir(parents=True, exist_ok=True)
    file_url = html_path.resolve().as_uri()
    cmd = [
        browser,
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--disable-extensions",
        "--no-pdf-header-footer",
        f"--user-data-dir={profile_dir}",
        f"--print-to-pdf={pdf_path}",
        file_url,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if res.returncode != 0 or not pdf_path.is_file() or pdf_path.stat().st_size < 1000:
        raise RuntimeError(
            f"Edge PDF render failed for {pdf_path.name} (rc={res.returncode}): {res.stderr.strip()[:400]}"
        )


# ============================================================================
# INDEX MARKDOWN & LATEX DEVELOPER GUIDE FRAGMENT
# ============================================================================


def render_jobs_readme(
    ordered_ids: list[str],
    inventory: dict[str, Any],
    consumers_map: dict[str, list[dict[str, Any]]],
    commit: str,
) -> str:
    lookup = stage_lookup()
    lines = [
        "---",
        'title: "Job Architecture & Dataflow Dossiers"',
        'kind: "operations"',
        'subsystem: "runtime interchange"',
        'status: "current"',
        "jobs: []",
        f'last reconciled: "{commit}"',
        "---",
        "",
        "# Job Visual Architecture & Dataflow Dossiers (Style 03)",
        "",
        "Generated per-job **Style 03 (Visual Architecture & Dataflow Dossier)** documentation for all "
        f"**{len(ordered_ids)} registered semantic jobs**, projected from "
        "[`docs/generated/inventory.json`](../generated/inventory.json) and the authored operational contracts "
        "under [`docs/operations/`](../operations/README.md). Every job PDF is also collected into Section 10 "
        "of [`docs/developer-guide.pdf`](../developer-guide.pdf).",
        "",
        "Regenerate all Markdown dossiers, PDF dossiers, and the Developer Guide collection fragment with:",
        "",
        "```bash",
        "python scripts/generate-job-dossiers.py",
        "scripts/build-developer-guide.sh",
        "```",
        "",
    ]

    for s_code, s_name, stage_ids in PIPELINE_STAGES:
        present = [jid for jid in stage_ids if jid in inventory["jobs"]]
        if not present:
            continue
        lines += [
            f"## {s_code} — {s_name} ({len(present)} jobs)",
            "",
            "| Job ID | Steps / Tasks | Inputs / Outputs | Consumers | Mode | Enabled | Markdown | PDF | Canonical Contract |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for jid in present:
            job = inventory["jobs"][jid]
            topo = compute_topology(job)
            minfo = summarize_model_info(job)
            mode = extract_primary_mode(jid, job, topo, minfo)
            lines.append(
                f"| `{jid}` | {len(job['steps'])} / {len(topo['tasks'])} | "
                f"{len(job['contract']['inputs'])} / {len(job['datasets'])} | "
                f"{len(consumers_map.get(jid, []))} | {mode} | `{str(job['enabled']).lower()}` | "
                f"[MD](markdown/{jid}.md) | {pdf_link(jid, 'PDF', 'pdf')} | "
                f"[Contract](../operations/{jid}.md) |"
            )
        lines.append("")

    extras = [jid for jid in ordered_ids if jid not in lookup]
    if extras:
        lines += ["## Additional Registered Jobs", ""]
        for jid in extras:
            lines.append(f"- `{jid}` — [MD](markdown/{jid}.md) · {pdf_link(jid, 'PDF', 'pdf')}")
        lines.append("")

    return "\n".join(lines)


def render_developer_guide_tex_fragment(
    ordered_ids: list[str],
    inventory: dict[str, Any],
    consumers_map: dict[str, list[dict[str, Any]]],
) -> str:
    lookup = stage_lookup()
    lines = [
        "% Auto-generated by scripts/generate-job-dossiers.py — do not hand-edit.",
        r"\newpage",
        r"\section{Per-Job Visual Architecture and Dataflow Dossiers}",
        r"\label{sec:job-dossiers}",
        "",
        r"This section collects the complete \textbf{Style 03 (Visual Architecture \& Dataflow Dossier)} "
        r"for every registered semantic job in \code{appsec-review} ("
        + str(len(ordered_ids))
        + r" jobs total), ordered by pipeline stage. Each dossier is projected directly from "
        r"\code{docs/generated/inventory.json} and its authored contract under \code{docs/operations/job\_*.md}, "
        r"and is also available individually as Markdown (\code{docs/jobs/markdown/<job\_id>.md}) and "
        r"Letter Landscape PDF (\code{docs/jobs/pdf/<job\_id>.pdf}).",
        "",
        r"{\fontsize{7.4}{9.3}\selectfont",
        r"\setlength{\tabcolsep}{3.5pt}",
        r"\renewcommand{\arraystretch}{1.14}",
        r"\begin{longtable}{@{}L{17mm}L{54mm}L{15mm}L{13mm}L{39mm}L{11mm}>{\raggedleft\arraybackslash}p{9mm}@{}}",
        r"  \toprule",
        r"  \rowcolor{panel} \textbf{\color{brand}Stage} & \textbf{\color{brand}Job ID} & "
        r"\textbf{\color{brand}Steps/Tasks} & \textbf{\color{brand}In/Out} & "
        r"\textbf{\color{brand}Mode} & \textbf{\color{brand}Enabled} & \textbf{\color{brand}Page} \\",
        r"  \midrule",
        r"  \endfirsthead",
        r"  \toprule",
        r"  \rowcolor{panel} \textbf{\color{brand}Stage} & \textbf{\color{brand}Job ID} & "
        r"\textbf{\color{brand}Steps/Tasks} & \textbf{\color{brand}In/Out} & "
        r"\textbf{\color{brand}Mode} & \textbf{\color{brand}Enabled} & \textbf{\color{brand}Page} \\",
        r"  \midrule",
        r"  \endhead",
        r"  \midrule",
        r"  \multicolumn{7}{r}{\emph{\color{muted}Continued on next page}} \\",
        r"  \endfoot",
        r"  \bottomrule",
        r"  \endlastfoot",
    ]

    for jid in ordered_ids:
        job = inventory["jobs"][jid]
        topo = compute_topology(job)
        minfo = summarize_model_info(job)
        mode = extract_primary_mode(jid, job, topo, minfo)
        _, s_code, _ = lookup.get(jid, (999, "Other", "Other"))
        en_str = "yes" if job["enabled"] else "opt-in"
        lines.append(
            f"  {tex_escape(s_code)} & "
            f"\\hyperref[job:{jid}]{{\\code{{{tex_escape(jid)}}}}} & "
            f"{len(job['steps'])}/{len(topo['tasks'])} & "
            f"{len(job['contract']['inputs'])}/{len(job['datasets'])} & "
            f"{tex_escape(mode)} & {en_str} & \\pageref{{job:{jid}}} \\\\"
        )

    lines += [
        r"\end{longtable}",
        r"}",
        "",
        "% Embedded full-bleed Letter Landscape Style 03 dossiers (fitpaper=true preserves native vector geometry)",
        r"\clearpage",
        r"\pagestyle{empty}",
    ]

    for jid in ordered_ids:
        _, s_code, s_name = lookup.get(jid, (999, "Other", "Other"))
        toc_title = f"\\code{{{tex_escape(jid)}}}"
        lines.append(
            f"\\includepdf[pages=-, fitpaper=true, pagecommand={{\\thispagestyle{{empty}}}}, "
            f"addtotoc={{1,subsection,2,{{{toc_title}}},job:{jid}}}]{{/dossiers/{jid}.pdf}}"
        )

    lines.append("")
    return "\n".join(lines)


# ============================================================================
# CLI ENTRY POINT
# ============================================================================


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=6, help="Parallel headless browser workers for PDF generation")
    parser.add_argument("--skip-pdf", action="store_true", help="Generate Markdown and LaTeX fragment only")
    parser.add_argument("--only", nargs="*", help="Optional subset of job_ids to regenerate")
    args = parser.parse_args(argv)

    inventory = json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))
    commit = json.loads(DOCS_SYNC_PATH.read_text(encoding="utf-8"))["synced_commit"]
    consumers_map = build_consumer_graph(inventory)
    all_ids = ordered_job_ids(inventory)
    lookup = stage_lookup()

    target_ids = args.only if args.only else all_ids
    unknown = [j for j in target_ids if j not in inventory["jobs"]]
    if unknown:
        print(f"error: unknown job id(s): {unknown}", file=sys.stderr)
        return 2

    OUT_MD_DIR.mkdir(parents=True, exist_ok=True)
    OUT_PDF_DIR.mkdir(parents=True, exist_ok=True)

    if not args.skip_pdf:
        PDFS_TO_RENDER.update(target_ids)

    html_jobs: list[tuple[str, str]] = []
    for jid in target_ids:
        job = inventory["jobs"][jid]
        authored = parse_authored_page(ROOT / job["page"])
        topo = compute_topology(job)
        _, s_code, s_name = lookup.get(jid, (999, "Stage", "Registered Job"))
        consumers = consumers_map.get(jid, [])

        md_text = render_markdown_dossier(jid, s_code, s_name, job, authored, topo, consumers, commit)
        (OUT_MD_DIR / f"{jid}.md").write_bytes(md_text.encode("utf-8"))

        if not args.skip_pdf:
            html_text = render_html_dossier(jid, s_code, s_name, job, authored, topo, consumers, commit)
            html_jobs.append((jid, html_text))

    # Write master Markdown index & LaTeX fragment covering all jobs
    (OUT_ROOT / "README.md").write_bytes(
        render_jobs_readme(all_ids, inventory, consumers_map, commit).encode("utf-8")
    )
    OUT_TEX_FRAGMENT.write_bytes(
        render_developer_guide_tex_fragment(all_ids, inventory, consumers_map).encode("utf-8")
    )

    print(f"Generated {len(target_ids)} Markdown dossiers in {OUT_MD_DIR}")
    print(f"Generated index {OUT_ROOT / 'README.md'} and LaTeX fragment {OUT_TEX_FRAGMENT}")

    if not args.skip_pdf:
        browser = find_browser()
        print(f"Rendering {len(html_jobs)} Landscape PDF dossiers with {browser} ({args.workers} workers)...")
        with tempfile.TemporaryDirectory(prefix="appsec-job-dossiers-") as tmp_root:
            tmp_dir = Path(tmp_root)
            tasks_to_run: list[tuple[str, Path, Path, Path]] = []
            for jid, html_text in html_jobs:
                hpath = tmp_dir / f"{jid}.html"
                hpath.write_bytes(html_text.encode("utf-8"))
                pdir = tmp_dir / f"profile-{jid}"
                pdir.mkdir(parents=True, exist_ok=True)
                tasks_to_run.append((jid, hpath, OUT_PDF_DIR / f"{jid}.pdf", pdir))

            done = 0
            errors: list[str] = []
            with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
                futs = {
                    pool.submit(render_pdf_edge, browser, hpath, pdf_path, pdir): jid
                    for jid, hpath, pdf_path, pdir in tasks_to_run
                }
                for fut in as_completed(futs):
                    jid = futs[fut]
                    try:
                        fut.result()
                        done += 1
                        if done % 10 == 0 or done == len(tasks_to_run):
                            print(f"  rendered {done}/{len(tasks_to_run)} PDFs...")
                    except Exception as exc:
                        errors.append(f"{jid}: {exc}")

            if errors:
                for err in errors:
                    print(f"ERROR: {err}", file=sys.stderr)
                return 1

    print("Done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
