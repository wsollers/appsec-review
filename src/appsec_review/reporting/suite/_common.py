"""Shared design tokens, stage taxonomy, escaping, formatters, and read-only I/O for the HTML Report Suite."""
from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from datetime import datetime
import html
import json
from pathlib import Path
import re
import sqlite3
from typing import Any
from urllib.parse import quote

from appsec_review.storage.whole_file import read_file_text

# Canonical Job Card / User & Developer Guide Palette (from appsec-palette.tex & generate-job-dossiers.py)
PALETTE: dict[str, str] = {
    "ink": "#0F172A",
    "ink_body": "#111827",
    "slate_deep": "#1E293B",
    "slate_mid": "#334155",
    "slate_sec": "#475569",
    "slate_muted": "#64748B",
    "border": "#CBD5E1",
    "rule": "#E2E8F0",
    "canvas": "#F8FAFC",
    "surface_alt": "#F1F5F9",
    "white": "#FFFFFF",
    "teal": "#0F766E",
    "teal_dark": "#115E59",
    "teal_eyebrow": "#5EEAD4",
    "teal_tint": "#F0FDFA",
    "blue": "#0369A1",
    "blue_tint": "#F0F9FF",
    "cobalt": "#1D4ED8",
    "cobalt_tint": "#EFF6FF",
    "green": "#15803D",
    "green_tint": "#F0FDF4",
    "amber": "#B45309",
    "amber_tint": "#FFFBEB",
    "red": "#B91C1C",
    "red_tint": "#FEF2F2",
    "purple": "#6D28D9",
    "purple_tint": "#F5F3FF",
    "magenta": "#BE185D",
    "magenta_tint": "#FDF2F8",
    "gap_tint": "#FFF1F2",
    "zinc": "#52525B",
    "zinc_tint": "#F4F4F5",
}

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
            "job_sanitizer_build",
            "job_cpp_symbol_index",
            "job_binary_evidence_indexing",
            "job_codeql_analysis",
            "job_code_graph_index",
            "job_cpg_analysis",
            "job_svf_alias_analysis",
            "job_lean_formalization",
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
            "job_linked_binary_index",
            "job_program_reachability",
            "job_input_route_index",
            "job_library_reachability",
            "job_threat_model_report",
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
            "job_poc_generation",
            "job_remediation_planning",
            "job_remediation_validation",
            "job_dossier_publication",
            "job_final_publication_gate",
            "job_final_report_publication",
            "job_detailed_finding_report",
            "job_openvex_export",
        ],
    ),
]

STAGE_COLORS: dict[int, str] = {
    1: "#0369A1",
    2: "#1D4ED8",
    3: "#6D28D9",
    4: "#0F766E",
    5: "#B45309",
    6: "#BE185D",
}

STAGE_NAMES: dict[int, str] = {
    idx: f"{code} · {name}"
    for idx, (code, name, _jobs) in enumerate(PIPELINE_STAGES, start=1)
}

STAGE_BY_JOB: dict[str, tuple[int, str, str]] = {}
JOB_TO_STAGE: dict[str, tuple[str, str]] = {}
for _stage_idx, (_stage_code, _stage_name, _stage_jobs) in enumerate(PIPELINE_STAGES, start=1):
    _stage_color = STAGE_COLORS[_stage_idx]
    _stage_label = STAGE_NAMES[_stage_idx]
    for _job_id in _stage_jobs:
        STAGE_BY_JOB[_job_id] = (_stage_idx, _stage_label, _stage_color)
        JOB_TO_STAGE[_job_id] = (_stage_code, _stage_name)

_DEFAULT_STAGE: tuple[int, str, str] = (3, "Stage 3 · Analyze", "#6D28D9")

# Strip C0 control characters (preserving \n and \t), DEL (\x7f), and Unicode bidi overrides.
_UNSAFE_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u202a-\u202e\u2066-\u2069]")


def stage_for_job(job_id: str) -> tuple[int, str, str]:
    """Return ``(stage_num, stage_label, stage_color)`` with a safe fallback for future jobs."""
    return STAGE_BY_JOB.get(job_id, _DEFAULT_STAGE)


def esc(val: Any) -> str:
    """Strictly HTML-escape untrusted values after stripping control and bidi override characters."""
    if val is None:
        return ""
    cleaned = _UNSAFE_CONTROL_RE.sub("", str(val))
    return html.escape(cleaned, quote=True)


def esc_json_script(obj: Any) -> str:
    """Serialize JSON safely for embedding inside ``<script>`` tags without script-breakout risk."""
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("&", r"\u0026")
        .replace("<", r"\u003c")
        .replace(">", r"\u003e")
        .replace("\u2028", r"\u2028")
        .replace("\u2029", r"\u2029")
    )


def fmt_dur(seconds: float | int | None) -> str:
    """Format a duration in seconds into a compact human-readable string."""
    if seconds is None:
        return "—"
    s = float(seconds)
    if s < 0:
        return f"-{fmt_dur(-s)}"
    if s < 60:
        return f"{s:.1f}s"
    if s < 3600:
        m = int(s // 60)
        rem = s - m * 60
        return f"{m}m {rem:04.1f}s"
    h = int(s // 3600)
    m = int((s % 3600) // 60)
    rem = int(s % 60)
    return f"{h}h {m:02d}m {rem:02d}s"


def fmt_int(n: int | float | None) -> str:
    """Format an integer (or numeric value rounded to int) with thousands separators."""
    if n is None:
        return "—"
    return f"{int(round(float(n))):,}"


def fmt_tokens(n: int | float | None, lower_bound: bool = False) -> str:
    """Format a token count in K/M/B notation with optional lower-bound prefix."""
    if n is None:
        return "—"
    prefix = "≥" if lower_bound else ""
    v = float(n)
    if abs(v) >= 1_000_000_000:
        return f"{prefix}{v / 1e9:.2f}B"
    if abs(v) >= 1_000_000:
        return f"{prefix}{v / 1e6:.2f}M"
    if abs(v) >= 1_000:
        return f"{prefix}{v / 1e3:.1f}K"
    return f"{prefix}{int(round(v))}"


def fmt_ms(ms: int | float | None) -> str:
    """Format a millisecond duration as ms or seconds."""
    if ms is None:
        return "—"
    v = float(ms)
    if abs(v) >= 1000:
        return f"{v / 1000:.1f}s"
    return f"{v:.0f}ms"


def fmt_bytes(b: int | float | None, *, si: bool = False) -> str:
    """Format a byte size in base-1024 (default) or SI base-1000 units."""
    if b is None:
        return "—"
    v = float(b)
    base = 1000.0 if si else 1024.0
    units = ("B", "KB", "MB", "GB", "TB", "PB")
    for unit in units[:-1]:
        if abs(v) < base:
            return f"{v:.2f} {unit}" if unit != "B" else f"{int(round(v))} B"
        v /= base
    return f"{v:.2f} {units[-1]}"


def fmt_pct(val: float | int | None, digits: int = 1) -> str:
    """Format a percentage value (already scaled to 0-100) with fixed decimals."""
    if val is None:
        return "—"
    return f"{float(val):.{digits}f}%"


def short_job_name(job_id: str) -> str:
    """Strip the canonical ``job_`` prefix for compact table/chart labels."""
    return str(job_id or "").removeprefix("job_")


def read_json_ro(path: Path) -> Any | None:
    """Read a JSON file strictly read-only, tolerating missing files, UTF-8 BOM, and corruption."""
    try:
        if not path.is_file():
            return None
        text = read_file_text(path, "utf-8-sig")
        if not text.strip():
            return None
        return json.loads(text)
    except (OSError, UnicodeDecodeError, ValueError):
        return None


def iter_jsonl_ro(path: Path) -> Iterator[dict[str, Any]]:
    """Stream JSON-object lines strictly read-only, ignoring blank or torn trailing lines."""
    try:
        if not path.is_file():
            return
        with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    yield rec
    except OSError:
        return


def connect_sqlite_ro(path: Path) -> sqlite3.Connection:
    """Open a SQLite database strictly in read-only URI mode."""
    resolved = path.resolve()
    posix_path = resolved.as_posix()
    encoded = quote(posix_path, safe="/:")
    uri = f"file:{encoded}?mode=ro"
    return sqlite3.connect(uri, uri=True)


def _extract_run_target_key(run_dir: Path) -> tuple[str | None, str]:
    """Return ``(target_identity_key, created_at_or_dir_name)`` for peer-run discovery."""
    resolved_cfg = read_json_ro(run_dir / "data" / "configuration" / "resolved.json")
    run_doc = read_json_ro(run_dir / "run.json")

    created_at = ""
    if isinstance(run_doc, Mapping) and isinstance(run_doc.get("created_at"), str):
        created_at = run_doc["created_at"].strip()
    if not created_at and isinstance(resolved_cfg, Mapping):
        for key in ("created_at", "started_at", "timestamp"):
            val = resolved_cfg.get(key)
            if isinstance(val, str) and val.strip():
                created_at = val.strip()
                break

    # Extract target repository / root / name if determinable.
    target_key: str | None = None
    candidates: list[str] = []
    if isinstance(resolved_cfg, Mapping):
        tgt = resolved_cfg.get("target")
        if isinstance(tgt, Mapping):
            for k in ("repository", "repo", "url", "name", "root", "path", "target_root"):
                v = tgt.get(k)
                if isinstance(v, str) and v.strip():
                    candidates.append(v.strip())
        for k in ("target_repository", "target_repo", "target_name", "target_root"):
            v = resolved_cfg.get(k)
            if isinstance(v, str) and v.strip():
                candidates.append(v.strip())
        rp = resolved_cfg.get("review_policy")
        if isinstance(rp, Mapping):
            for k in ("project_id", "target_root"):
                v = rp.get(k)
                if isinstance(v, str) and v.strip():
                    candidates.append(v.strip())
    if isinstance(run_doc, Mapping):
        for k in ("target_repository", "target_repo", "target_name", "target_root", "target"):
            v = run_doc.get(k)
            if isinstance(v, str) and v.strip():
                candidates.append(v.strip())
            elif isinstance(v, Mapping):
                for sk in ("repository", "repo", "name", "root", "path"):
                    sv = v.get(sk)
                    if isinstance(sv, str) and sv.strip():
                        candidates.append(sv.strip())

    for raw in candidates:
        norm = raw.replace("\\", "/").rstrip("/")
        if norm.endswith(".git"):
            norm = norm[:-4]
        # Prefer repo slug (owner/repo) or leaf directory name so paths across hosts match cleanly.
        parts = [p for p in norm.split("/") if p]
        if len(parts) >= 2 and ("github.com" in norm or ":" in parts[0] or norm.count("/") == 1):
            target_key = f"{parts[-2]}/{parts[-1]}".lower()
            break
        if parts:
            target_key = parts[-1].lower()
            break

    sort_key = created_at or run_dir.name
    # Normalize ISO timestamps so mixed timezone offsets sort chronologically when possible.
    if created_at:
        try:
            dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
            sort_key = dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        except ValueError:
            pass
    return target_key, sort_key


def _is_valid_run_dir(path: Path) -> bool:
    try:
        return path.is_dir() and (path / "data").is_dir()
    except OSError:
        return False


def _run_executed_jobs(run_dir: Path) -> set[str]:
    """Return observed job directory names under ``<run_dir>/jobs`` (empty if absent)."""
    jobs_dir = run_dir / "jobs"
    try:
        if not jobs_dir.is_dir():
            return set()
        return {p.name for p in jobs_dir.iterdir() if p.is_dir()}
    except OSError:
        return set()


def discover_peer_runs(
    run_root: Path,
    *,
    runs_dir: Path | None = None,
    compare_runs: Sequence[Path] = (),
    max_peers: int = 8,
) -> list[Path]:
    """Discover peer runs for run-over-run comparison, always preserving ``run_root``.

    - When ``compare_runs`` is supplied, validates each candidate has a ``data/`` directory
      and combines them with ``run_root``.
    - Otherwise scans ``runs_dir`` (default ``run_root.parent``) for sibling runs sharing the
      exact target identity when ``primary_target`` is known (skipping preflight/targetless runs),
      or non-preflight runs when ``primary_target`` is absent while ``run_root`` has ``>1`` jobs.
    - Orders chronologically by ``(created_at_or_dir_name, run_id)`` and keeps up to
      ``max_peers`` entries ending at ``run_root`` (always preserving ``run_root``).
    """
    primary = Path(run_root).resolve()
    cap = max(1, int(max_peers))

    seen: dict[Path, tuple[str | None, str, str]] = {}
    primary_target, primary_sort = _extract_run_target_key(primary)
    seen[primary] = (primary_target, primary_sort, primary.name)

    if compare_runs:
        for cand in compare_runs:
            resolved = Path(cand).resolve()
            if resolved in seen:
                continue
            if _is_valid_run_dir(resolved):
                t_key, s_key = _extract_run_target_key(resolved)
                seen[resolved] = (t_key, s_key, resolved.name)
    else:
        primary_jobs = _run_executed_jobs(primary)
        scan_root = Path(runs_dir).resolve() if runs_dir is not None else primary.parent
        if scan_root.is_dir():
            try:
                children = sorted(scan_root.iterdir(), key=lambda p: p.name)
            except OSError:
                children = []
            for child in children:
                resolved = child.resolve()
                if resolved in seen or not _is_valid_run_dir(resolved):
                    continue
                t_key, s_key = _extract_run_target_key(resolved)
                if primary_target is not None:
                    if t_key != primary_target:
                        continue
                elif len(primary_jobs) > 1:
                    cand_jobs = _run_executed_jobs(resolved)
                    if not (cand_jobs - {"job_model_connectivity"}):
                        continue
                seen[resolved] = (t_key, s_key, resolved.name)

    ordered = sorted(seen.keys(), key=lambda p: (seen[p][1], seen[p][2]))
    if len(ordered) <= cap:
        return ordered

    # Keep up to ``cap`` runs ending at ``primary`` (if primary is near the end, slide window;
    # if newer runs exist after primary, prioritize runs up through primary first, then fill).
    primary_idx = ordered.index(primary)
    start = max(0, primary_idx - cap + 1)
    window = ordered[start : primary_idx + 1]
    if len(window) < cap:
        remaining = cap - len(window)
        window.extend(ordered[primary_idx + 1 : primary_idx + 1 + remaining])
    return window


__all__ = [
    "JOB_TO_STAGE",
    "PALETTE",
    "PIPELINE_STAGES",
    "STAGE_BY_JOB",
    "STAGE_COLORS",
    "STAGE_NAMES",
    "connect_sqlite_ro",
    "discover_peer_runs",
    "esc",
    "esc_json_script",
    "fmt_bytes",
    "fmt_dur",
    "fmt_int",
    "fmt_ms",
    "fmt_pct",
    "fmt_tokens",
    "iter_jsonl_ro",
    "read_json_ro",
    "short_job_name",
    "stage_for_job",
]
