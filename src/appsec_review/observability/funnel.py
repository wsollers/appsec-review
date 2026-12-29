"""Read-only, deterministic pipeline effectiveness funnel, cost estimates, and critical-path metrics.

Never mutates run state, never invokes external processes or clocks, and never fabricates zero
counts for stages whose producer artifacts are absent or unrun.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation
import json
import math
import os
from pathlib import Path
import re
from types import MappingProxyType
from typing import Any

from appsec_review.observability.model_metrics import label
from appsec_review.reporting.telemetry.inputs import JOB_TERMINALS, RUN_TERMINALS, STATUS_ALIASES, event_timestamp

SCHEMA = "appsec-review/effectiveness-funnel/1"
COST_BASIS = "rate_card_estimate_not_billing"
RATE_CARD_VERSION = "appsec-review-rate-card/2026-12-27"

INFERENCE_REVIEW_JOB = "job_inference_security_review"
INFERENCE_LANES: tuple[str, ...] = (
    "first_check", "lead_review", "hunt_review", "attack_chains", "club_verification", "other",
)

FUNNEL_STAGE_ORDER: tuple[str, ...] = (
    "raw_sast_observations",
    "in_scope_leads",
    "triaged_admitted",
    "review_packages",
    "analyzed_claims",
    "verified_claims",
    "confirmed_findings",
    "poc_compiled",
    "remediation_generated",
    "remediation_validated",
)

STAGE_LABELS: Mapping[str, str] = MappingProxyType({
    "raw_sast_observations": "Raw SAST / scanner observations",
    "in_scope_leads": "In-scope eligible leads",
    "triaged_admitted": "Triaged & admitted leads",
    "review_packages": "Assembled review packages",
    "analyzed_claims": "Analyzed canonical claims",
    "verified_claims": "Verified claims (confirmed + supported)",
    "confirmed_findings": "Confirmed publishable findings",
    "poc_compiled": "PoC harnesses compile-verified",
    "remediation_generated": "Remediation proposals generated",
    "remediation_validated": "Remediation patches validated",
})

SCANNER_JOBS: tuple[str, ...] = (
    "job_evidence_collection",
    "job_ci_configuration_analysis",
    "job_codeql_analysis",
    "job_artifact_security_analysis",
    "job_dependency_intelligence",
    "job_library_reachability",
)

# How the accounting (reason) and the package manifest (residual coverage) name a lead that the severity
# policy or the first check left out.
_FIRST_CHECK_OUTCOMES = ("first_check_true_but_harmless", "first_check_does_not_look_real", "first_check_undecided",
                         "first_check_rated_below_vetting", "first_check_not_scored", "first_check_not_reachable",
                         "first_check_no_input_path", "first_check_no_route_found", "first_check_missing_fact",
                         "first_check_file_not_built", "first_check_file_not_parsed")
SEVERITY_POLICY_REASONS = ("severity_policy", "exploration_cutoff", *_FIRST_CHECK_OUTCOMES)
SEVERITY_POLICY_RESIDUALS = ("outside_admission_policy", "exploration_reserve_cutoff", "exploration_cutoff",
                             *_FIRST_CHECK_OUTCOMES)

_NON_SUBSET_TRANSITIONS: frozenset[tuple[str, str]] = frozenset({
    ("review_packages", "analyzed_claims"),
    ("poc_compiled", "remediation_generated"),
})


def is_non_scanner_tool_id(tool_name: str) -> bool:
    low = tool_name.strip().lower()
    return low.startswith("codeql-graph-export") or low.startswith("codeql_graph_export")


def scanner_owner_job(scanner_name: str) -> str:
    low = scanner_name.strip().lower()
    if "codeql" in low:
        return "job_codeql_analysis"
    if low in {"infer", "tool-infer"}:
        return "job_cpp_compiled_analysis"
    if low in {"tool-clang-static-analysis", "clang-static-analysis", "clang-static-analyzer", "clangsa"}:
        return "job_clang_static_analysis"
    if low in {"tool-blint", "blint", "tool-cve-bin-tool", "cve-bin-tool", "cve_bin_tool"}:
        return "job_artifact_security_analysis"
    if low == "owasp-workbench":
        return "job_owasp_control_assessment"
    if low == "threat-model-stride":
        return "job_threat_model_generation"
    if low == "native-advisory-lookup":
        return "job_dependency_intelligence"
    if low == "library-reachability":
        return "job_library_reachability"
    if low == "deterministic-build-security-rules":
        return "job_post_build_security_assessment"
    return "job_evidence_collection"

# USD per million tokens as GitHub publishes them for Copilot, read on 2026-12-27:
# https://docs.github.com/en/copilot/reference/copilot-billing/models-and-pricing
# A model that is not on that page is left out: it then shows as having no price.
# Order: input, cached input, cache write (None: writes have no price of their own), output.
_PUBLISHED_RATES: dict[str, tuple[float, float, float | None, float]] = {
    "claude-haiku-5.5": (0.10, 0.01, 0.125, 0.50),
    "claude-haiku-4.5": (1.00, 0.10, 1.25, 5.00),
    "claude-sonnet-5.6": (2.00, 0.10, 2.50, 10.00),
    "claude-sonnet-5.5": (2.00, 0.10, 2.50, 10.00),
    "claude-sonnet-5": (2.00, 0.20, 2.50, 10.00),
    "claude-sonnet-4.6": (3.00, 0.30, 3.75, 15.00),
    "claude-sonnet-4": (3.00, 0.30, 3.75, 15.00),
    "claude-opus-5.6": (4.00, 0.20, 5.00, 20.00),
    "claude-opus-5.5": (4.00, 0.20, 5.00, 20.00),
    "claude-opus-4.8": (5.00, 0.50, 6.25, 25.00),
    "claude-fable-5.2": (8.00, 0.20, 10.00, 40.00),
    "claude-fable-5.1": (10.00, 0.25, 12.50, 50.00),
    "gemini-4-hydrogen": (1.50, 0.075, None, 7.50),
    "gemini-helium": (1.50, 0.075, None, 7.50),
    "gemini-4-neon": (3.00, 0.15, None, 15.00),
    "gemini-4-carbon": (4.00, 0.20, None, 20.00),
    "gpt-6.3-astra": (8.00, 0.40, 10.00, 40.00),
    "gpt-6.2-astra": (8.00, 0.40, 10.00, 40.00),
    "gpt-6.2-sol": (2.00, 0.10, 2.50, 10.00),
    "gpt-6.1-sol": (2.00, 0.10, 2.50, 10.00),
    "gpt-6.1-terra": (1.00, 0.05, 1.25, 5.00),
    "gpt-6-astra": (10.00, 1.00, 12.50, 50.00),
    "gpt-6-sol": (2.00, 0.20, 2.50, 10.00),
    "gpt-6-luna": (0.10, 0.01, 0.125, 0.50),
    "gpt-5.6-sol": (4.00, 0.40, 5.00, 20.00),
    "gpt-5.6-luna": (0.20, 0.02, 0.25, 1.20),
    "gpt-5.4-nano": (0.20, 0.02, None, 1.25),
    "gpt-5.3-codex": (1.75, 0.175, None, 14.00),
    "grok-4.7": (2.00, 0.50, None, 6.00),
    "grok-4.5": (2.00, 0.50, None, 6.00),
    "mai-code-2": (0.50, 0.025, None, 2.50),
    "mai-code-2-flash": (0.05, 0.005, None, 0.25),
    "kimi-k3.1-pro": (2.00, 0.20, None, 10.00),
}
# The dearer prices of a request with more input tokens than the first number; then in the order above.
_LONG_CONTEXT_RATES: dict[str, tuple[int, float, float, float | None, float]] = {
    "claude-haiku-5.5": (100_000, 0.50, 0.05, 0.625, 2.50),
    "gpt-6.3-astra": (272_000, 16.00, 0.80, 20.00, 60.00),
    "gpt-6.2-astra": (272_000, 16.00, 0.80, 20.00, 60.00),
    "gpt-6.2-sol": (272_000, 4.00, 0.20, 5.00, 15.00),
    "gpt-6.1-sol": (272_000, 4.00, 0.20, 5.00, 15.00),
    "gpt-6.1-terra": (272_000, 2.00, 0.10, 2.50, 7.50),
    "gpt-6-astra": (272_000, 20.00, 2.00, 25.00, 75.00),
    "gpt-6-sol": (272_000, 4.00, 0.40, 5.00, 15.00),
    "gpt-6-luna": (272_000, 0.20, 0.02, 0.25, 0.75),
    "gpt-5.6-sol": (272_000, 8.00, 0.80, 10.00, 30.00),
    "gpt-5.6-luna": (200_000, 0.40, 0.04, 0.50, 1.80),
    "grok-4.7": (200_000, 4.00, 1.00, None, 12.00),
    "grok-4.5": (200_000, 4.00, 1.00, None, 12.00),
}


def _published_rates() -> dict[str, Mapping[str, Any]]:
    def prices(row: tuple[float, float, float | None, float]) -> dict[str, Any]:
        price, cache, cache_write, output = row
        rates = {"input": price, "output": output, "cache": cache}
        return rates if cache_write is None else {**rates, "cache_write": cache_write}

    table: dict[str, Mapping[str, Any]] = {}
    for name, row in _PUBLISHED_RATES.items():
        rates = prices(row)
        if long_context := _LONG_CONTEXT_RATES.get(name):
            above, *dearer = long_context
            rates["long_context"] = MappingProxyType({"above_input_tokens": above, **prices(tuple(dearer))})
        table[name] = MappingProxyType(rates)
        if name.startswith("claude-"):
            table[name.replace(".", "-")] = table[name]
    return table


DEFAULT_MODEL_RATES_USD_PER_MILLION: Mapping[str, Mapping[str, Any]] = MappingProxyType(_published_rates())

_MAX_JSON_READ_BYTES = 32 * 1024 * 1024
_MAX_LOG_LINES = 200_000
_ATTEMPT_RE = re.compile(r"^attempt_[0-9]{4,}$")
_VALIDATED_REMEDIATION_STATUSES = frozenset({
    "build_checked",
    "static_checked",
    "validated_compile_only",
    "in_memory_patch_and_syntax_verified",
})
_SKIPPED_STATUSES = frozenset({
    "NOT_APPLICABLE",
    "SKIPPED",
    "SKIPPED_NA",
    "SKIPPED_POLICY",
})
_GAPPED_STATUSES = frozenset({
    "COMPLETED_WITH_GAPS",
    "FAILED",
    "TIMED_OUT",
    "BLOCKED",
    "PARTIAL",
    "CANCELLED",
})


def _as_map(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _nonneg_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return int(value)


def _nonneg_float(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    val = float(value)
    return val if math.isfinite(val) and val >= 0.0 else None


def _decimal_rate(value: Any) -> Decimal | None:
    if isinstance(value, bool) or not isinstance(value, (int, float, str, Decimal)):
        return None
    try:
        dec = Decimal(str(value))
    except InvalidOperation:
        return None
    return dec if dec.is_finite() and dec >= 0 else None


def _clean_detail(value: Any, *, max_chars: int = 200) -> str | None:
    if not isinstance(value, str):
        return None
    collapsed = " ".join(value.split())
    if not collapsed:
        return None
    return collapsed[:max_chars]


def _safe_resolve_under(run_root: Path, candidate: Path) -> Path | None:
    try:
        root_real = run_root.resolve()
        # Reject symlinks anywhere along the relative segments EXCEPT `current` symlink which points inside instance_dir.
        resolved = candidate.resolve()
    except OSError:
        return None
    if resolved == root_real or root_real not in resolved.parents:
        return None
    return resolved


def _read_json_safe(run_root: Path, path: Path, *, limit: int = _MAX_JSON_READ_BYTES) -> dict[str, Any] | None:
    resolved = _safe_resolve_under(run_root, path)
    if resolved is None or not resolved.is_file():
        return None
    try:
        size = resolved.stat().st_size
        if size > limit:
            return None
        data = json.loads(resolved.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _iter_jsonl_safe(run_root: Path, path: Path, *, max_lines: int = _MAX_LOG_LINES) -> Iterable[dict[str, Any]]:
    resolved = _safe_resolve_under(run_root, path)
    if resolved is None or not resolved.is_file():
        return ()

    def _gen() -> Iterable[dict[str, Any]]:
        try:
            with resolved.open("r", encoding="utf-8", errors="replace") as handle:
                for idx, raw_line in enumerate(handle):
                    if idx >= max_lines:
                        break
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    try:
                        obj = json.loads(stripped)
                    except ValueError:
                        continue
                    if isinstance(obj, dict):
                        yield obj
        except OSError:
            return

    return _gen()


_MODEL_CALL = "MODEL_CALL_COMPLETED"
_PACKAGE_SETTLED = "INFERENCE_REVIEW_PACKAGE_SETTLED"
_CHAINS_COMPOSED = "INFERENCE_REVIEW_ATTACK_CHAIN_COMPOSITION_COMPLETED"


def _event_log_candidates(run_root: Path) -> tuple[Path, ...]:
    return (
        run_root / "data" / "logs" / "pipeline.jsonl",
        run_root / "data" / "logs" / "pipeline.log",
        run_root / "data" / "telemetry" / "pipeline.log",
        run_root / "data" / "telemetry" / "events.jsonl",
        run_root / "events.jsonl",
    )


def _collect_events(run_root: Path, *names: str) -> dict[str, list[dict[str, Any]]] | None:
    """Every event of the run with one of these names, or ``None`` if no event log is readable.

    ``_MAX_LOG_LINES`` does not apply here: a large review logs more lines than that, and a cut-off
    log would understate the cost without saying so. Only lines with one of the names are parsed.
    """
    readable = False
    events: dict[str, list[dict[str, Any]]] = {name: [] for name in names}
    for log_path in _event_log_candidates(run_root):
        resolved = _safe_resolve_under(run_root, log_path)
        if resolved is None or not resolved.is_file():
            continue
        try:
            with resolved.open("r", encoding="utf-8", errors="replace") as handle:
                for raw_line in handle:
                    if not any(name in raw_line for name in names):
                        continue
                    try:
                        record = json.loads(raw_line)
                    except ValueError:
                        continue
                    if isinstance(record, dict) and record.get("event_type") in events:
                        events[record["event_type"]].append(record)
        except OSError:
            return None
        readable = True
    return events if readable else None


def run_model_costs(run_root: Path) -> dict[str, Any] | None:
    """Rate-card cost of every model call the run has logged so far; ``None`` if no log is readable."""
    events = _collect_events(Path(os.path.abspath(run_root)), _MODEL_CALL)
    return None if events is None else estimate_model_costs(events[_MODEL_CALL])


def _collect_run_events(run_root: Path) -> list[dict[str, Any]]:
    seen_keys: set[tuple[Any, ...]] = set()
    events: list[dict[str, Any]] = []
    for log_path in _event_log_candidates(run_root):
        for record in _iter_jsonl_safe(run_root, log_path):
            etype = record.get("event_type")
            if not isinstance(etype, str) or not etype:
                continue
            dedup_key = (
                record.get("event_id") or "",
                record.get("sequence"),
                etype,
                record.get("job_id"),
                record.get("attempt_id"),
                record.get("timestamp"),
            )
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            events.append(record)
    events.sort(key=lambda r: _nonneg_int(r.get("sequence")) or 0)
    return events


def _instance_attempt_dirs(run_root: Path, job_id: str) -> list[tuple[str, Path, dict[str, Any] | None]]:
    """Return ``(instance_name, resolved_attempt_dir, status_doc)`` for each instance under ``jobs/<job_id>/``."""
    jobs_dir = run_root / "jobs" / job_id
    if not jobs_dir.is_dir() or jobs_dir.is_symlink():
        return []
    out: list[tuple[str, Path, dict[str, Any] | None]] = []
    try:
        children = sorted(jobs_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return []
    for inst_dir in children[:64]:
        if not inst_dir.is_dir() or inst_dir.is_symlink() or inst_dir.name.startswith("."):
            continue
        attempt_dir: Path | None = None
        current_link = inst_dir / "current"
        if current_link.is_symlink():
            try:
                target_name = os.readlink(current_link)
            except OSError:
                target_name = ""
            if _ATTEMPT_RE.fullmatch(target_name):
                attempt_dir = _safe_resolve_under(run_root, inst_dir / target_name)
        elif current_link.is_dir():
            attempt_dir = _safe_resolve_under(run_root, current_link)
        if attempt_dir is None:
            try:
                attempts = sorted(
                    (
                        c for c in inst_dir.iterdir()
                        if c.is_dir() and not c.is_symlink() and _ATTEMPT_RE.fullmatch(c.name)
                    ),
                    key=lambda p: p.name,
                )
            except OSError:
                attempts = []
            if attempts:
                attempt_dir = _safe_resolve_under(run_root, attempts[-1])
        if attempt_dir is None or not attempt_dir.is_dir():
            continue
        status_doc = _read_json_safe(run_root, attempt_dir / "status.json", limit=65536)
        out.append((inst_dir.name, attempt_dir, status_doc))
    return out


def _find_job_json_files(run_root: Path, job_id: str, filename: str) -> list[dict[str, Any]]:
    """Locate ``filename`` inside completed/latest attempt ``out/`` trees or legacy ``data/jobs/`` trees."""
    docs: list[dict[str, Any]] = []
    seen_paths: set[Path] = set()
    for _inst, attempt_dir, _status in _instance_attempt_dirs(run_root, job_id):
        out_root = attempt_dir / "out"
        if out_root.is_dir() and not out_root.is_symlink():
            try:
                matches = sorted(out_root.rglob(filename))
            except OSError:
                matches = []
            for m in matches[:16]:
                resolved = _safe_resolve_under(run_root, m)
                if resolved is not None and resolved not in seen_paths:
                    seen_paths.add(resolved)
                    doc = _read_json_safe(run_root, resolved)
                    if doc is not None:
                        docs.append(doc)
    legacy_job_dir = run_root / "data" / "jobs" / job_id / "attempts"
    if not docs and legacy_job_dir.is_dir() and not legacy_job_dir.is_symlink():
        try:
            legacy_attempts = sorted(
                (c for c in legacy_job_dir.iterdir() if c.is_dir() and not c.is_symlink()),
                key=lambda p: p.name,
            )
        except OSError:
            legacy_attempts = []
        if legacy_attempts:
            latest_legacy = legacy_attempts[-1]
            try:
                matches = sorted(latest_legacy.rglob(filename))
            except OSError:
                matches = []
            for m in matches[:16]:
                resolved = _safe_resolve_under(run_root, m)
                if resolved is not None and resolved not in seen_paths:
                    seen_paths.add(resolved)
                    doc = _read_json_safe(run_root, resolved)
                    if doc is not None:
                        docs.append(doc)
    return docs


def _load_accepted_producer_artifact(run_root: Path, job_id: str) -> dict[str, Any] | None:
    """Try reading a producer summary via ``accepted_handoff`` if present."""
    try:
        from appsec_review.indexing.store import accepted_handoff
        acc = accepted_handoff(run_root, job_id)
    except Exception:
        acc = None
    if acc is None or not isinstance(getattr(acc, "handoff", None), Mapping):
        return None
    outputs = acc.handoff.get("outputs")
    if not isinstance(outputs, Mapping):
        return None
    for unit_out in outputs.values():
        if not isinstance(unit_out, Mapping):
            continue
        art = unit_out.get("artifact")
        if isinstance(art, Mapping) and isinstance(art.get("path"), str):
            doc = _read_json_safe(run_root, run_root / art["path"])
            if doc is not None:
                return doc
    return None


def _resolve_dependencies(
    run_root: Path,
    events: Sequence[Mapping[str, Any]],
    observed_jobs: set[str],
    explicit_deps: Mapping[str, Sequence[str]] | None,
) -> dict[str, tuple[str, ...]]:
    if explicit_deps is not None:
        all_nodes = set(observed_jobs) | set(explicit_deps.keys())
        for parents in explicit_deps.values():
            all_nodes.update(str(p) for p in parents if isinstance(p, str))
        return {
            node: tuple(sorted({str(p) for p in explicit_deps.get(node, ()) if isinstance(p, str) and p != node and p in all_nodes}))
            for node in sorted(all_nodes)
        }

    # Try frozen graph from events or data/configuration/graphs/*.json
    for record in reversed(events):
        details = record.get("details")
        if not isinstance(details, Mapping):
            continue
        ref = details.get("graph_reference")
        if isinstance(ref, Mapping) and isinstance(ref.get("path"), str):
            gdoc = _read_json_safe(run_root, run_root / ref["path"])
            if gdoc is not None and isinstance(gdoc.get("jobs"), Mapping):
                raw_jobs = gdoc["jobs"]
                nodes = set(observed_jobs) | {str(k) for k in raw_jobs}
                return {
                    node: tuple(sorted({str(p) for p in (raw_jobs.get(node) or ()) if isinstance(p, str) and p != node and p in nodes}))
                    for node in sorted(nodes)
                }

    graphs_dir = run_root / "data" / "configuration" / "graphs"
    if graphs_dir.is_dir() and not graphs_dir.is_symlink():
        try:
            graph_files = sorted(graphs_dir.glob("*.json"))
        except OSError:
            graph_files = []
        for gfile in reversed(graph_files):
            gdoc = _read_json_safe(run_root, gfile)
            if gdoc is not None and isinstance(gdoc.get("jobs"), Mapping):
                raw_jobs = gdoc["jobs"]
                nodes = set(observed_jobs) | {str(k) for k in raw_jobs}
                return {
                    node: tuple(sorted({str(p) for p in (raw_jobs.get(node) or ()) if isinstance(p, str) and p != node and p in nodes}))
                    for node in sorted(nodes)
                }

    if not observed_jobs:
        return {}

    # Fallback: project registered review-graph dependencies onto observed jobs
    try:
        from appsec_review.runtime.registry import builtin_jobs
        reg = builtin_jobs()
        if observed_jobs <= set(reg):
            direct: dict[str, set[str]] = {
                jid: set(reg[jid].schedule_after) | set(reg[jid].consumed_jobs)
                for jid in reg
            }
            memo_anc: dict[str, set[str]] = {}

            def _ancestors(jid: str, stack: set[str]) -> set[str]:
                if jid in memo_anc:
                    return memo_anc[jid]
                if jid in stack:
                    return set()
                anc: set[str] = set()
                next_stack = stack | {jid}
                for par in direct.get(jid, ()):
                    if par in reg:
                        anc.add(par)
                        anc.update(_ancestors(par, next_stack))
                memo_anc[jid] = anc
                return anc

            return {
                jid: tuple(sorted(_ancestors(jid, set()) & observed_jobs - {jid}))
                for jid in sorted(observed_jobs)
            }
    except Exception:
        pass

    return {jid: () for jid in sorted(observed_jobs)}


def compute_critical_path(
    job_durations: Mapping[str, float | None],
    dependencies: Mapping[str, Sequence[str]],
) -> tuple[list[str], float | None]:
    """Compute the longest weighted DAG critical path ``(critical_path_jobs, critical_path_seconds)``."""
    nodes = sorted(set(job_durations.keys()) | set(dependencies.keys()))
    if not nodes or all(job_durations.get(n) is None for n in nodes):
        return [], None

    node_set = set(nodes)
    parents: dict[str, list[str]] = {
        n: sorted({str(p) for p in dependencies.get(n, ()) if str(p) in node_set and str(p) != n})
        for n in nodes
    }
    children: dict[str, list[str]] = {n: [] for n in nodes}
    in_degree: dict[str, int] = {n: len(parents[n]) for n in nodes}
    for n, pars in parents.items():
        for p in pars:
            children[p].append(n)

    # Deterministic Kahn topological sort with cycle fallback
    topo: list[str] = []
    ready = sorted(n for n, deg in in_degree.items() if deg == 0)
    visited: set[str] = set()
    while len(topo) < len(nodes):
        if not ready:
            # Break unexpected cycle deterministically
            remaining = [n for n in nodes if n not in visited]
            pick = remaining[0]
        else:
            pick = ready.pop(0)
        if pick in visited:
            continue
        visited.add(pick)
        topo.append(pick)
        for ch in sorted(children[pick]):
            if ch in visited:
                continue
            in_degree[ch] -= 1
            if in_degree[ch] <= 0 and ch not in ready:
                ready.append(ch)
                ready.sort()

    best_cost: dict[str, float] = {}
    best_path: dict[str, tuple[str, ...]] = {}
    for node in topo:
        weight = max(0.0, float(job_durations.get(node) or 0.0))
        valid_parents = [p for p in parents[node] if p in best_cost]
        if not valid_parents:
            best_cost[node] = weight
            best_path[node] = (node,)
        else:
            # Maximize parent cost; tie-break deterministically by lexical path tuple
            chosen_p = min(
                valid_parents,
                key=lambda p: (-round(best_cost[p], 9), best_path[p]),
            )
            best_cost[node] = best_cost[chosen_p] + weight
            best_path[node] = (*best_path[chosen_p], node)

    measured_nodes = [n for n in topo if job_durations.get(n) is not None]
    candidates = measured_nodes if measured_nodes else topo
    sink = min(
        candidates,
        key=lambda n: (-round(best_cost[n], 9), best_path[n]),
    )
    return list(best_path[sink]), round(best_cost[sink], 3)


def _compute_timing_section(
    run_root: Path,
    events: Sequence[Mapping[str, Any]],
    explicit_deps: Mapping[str, Sequence[str]] | None,
) -> dict[str, Any]:
    job_info: dict[str, dict[str, Any]] = {}
    all_starts: list[datetime] = []
    all_ends: list[datetime] = []

    # 1. Inspect jobs/<job_id>/<instance>/ status.json
    jobs_root = run_root / "jobs"
    if jobs_root.is_dir() and not jobs_root.is_symlink():
        try:
            job_dirs = sorted(jobs_root.iterdir(), key=lambda p: p.name)
        except OSError:
            job_dirs = []
        for jdir in job_dirs[:200]:
            if not jdir.is_dir() or jdir.is_symlink() or jdir.name.startswith("."):
                continue
            jid = jdir.name
            instances = _instance_attempt_dirs(run_root, jid)
            if not instances:
                continue
            inst_starts: list[datetime] = []
            inst_ends: list[datetime] = []
            inst_durs_sec: list[float] = []
            inst_statuses: list[str] = []
            start_strs: list[str] = []
            end_strs: list[str] = []
            for _iname, _adir, sdoc in instances:
                if not isinstance(sdoc, Mapping):
                    inst_statuses.append("RUNNING")
                    continue
                term = str(sdoc.get("terminal_status") or "UNKNOWN")
                inst_statuses.append(STATUS_ALIASES.get(term, term))
                s_raw = sdoc.get("started_at") if isinstance(sdoc.get("started_at"), str) else None
                e_raw = sdoc.get("completed_at") if isinstance(sdoc.get("completed_at"), str) else None
                s_dt = event_timestamp(s_raw)
                e_dt = event_timestamp(e_raw)
                if s_dt is not None and s_raw is not None:
                    inst_starts.append(s_dt)
                    all_starts.append(s_dt)
                    start_strs.append(s_raw)
                if e_dt is not None and e_raw is not None:
                    inst_ends.append(e_dt)
                    all_ends.append(e_dt)
                    end_strs.append(e_raw)
                dms = _nonneg_int(sdoc.get("duration_ms"))
                if dms is not None:
                    dur_s = dms / 1000.0
                    if s_dt is not None and e_dt is not None and e_dt >= s_dt:
                        dur_s = max(dur_s, (e_dt - s_dt).total_seconds())
                    inst_durs_sec.append(dur_s)
                elif s_dt is not None and e_dt is not None and e_dt >= s_dt:
                    inst_durs_sec.append((e_dt - s_dt).total_seconds())

            dur_sec: float | None = None
            if inst_starts and inst_ends and max(inst_ends) >= min(inst_starts):
                span_sec = (max(inst_ends) - min(inst_starts)).total_seconds()
                dur_sec = round(max(span_sec, max(inst_durs_sec, default=0.0)), 3)
            elif inst_durs_sec:
                dur_sec = round(max(inst_durs_sec), 3)

            if any(st == "FAILED" for st in inst_statuses):
                agg_status = "FAILED"
            elif any(st == "RUNNING" for st in inst_statuses):
                agg_status = "RUNNING"
            elif any(st in _GAPPED_STATUSES for st in inst_statuses):
                agg_status = "COMPLETED_WITH_GAPS"
            elif inst_statuses and all(st in _SKIPPED_STATUSES for st in inst_statuses):
                agg_status = "NOT_APPLICABLE"
            elif inst_statuses:
                agg_status = inst_statuses[-1]
            else:
                agg_status = "UNKNOWN"

            job_info[jid] = {
                "job_id": label(jid),
                "status": agg_status,
                "started_at": min(start_strs) if start_strs else None,
                "completed_at": max(end_strs) if end_strs else None,
                "duration_seconds": dur_sec,
            }

    # 2. Supplement from pipeline events (JOB_STARTED / JOB_TERMINALS / RUN_STARTED / RUN_TERMINALS)
    event_attempts: dict[tuple[str, str], dict[str, Any]] = {}
    for ev in events:
        kind = str(ev.get("event_type") or "")
        stamp_str = ev.get("timestamp") if isinstance(ev.get("timestamp"), str) else None
        stamp_dt = event_timestamp(stamp_str)
        if stamp_dt is not None:
            if kind in {"RUN_STARTED", "GRAPH_STARTED"}:
                all_starts.append(stamp_dt)
            elif kind in RUN_TERMINALS or kind.startswith(("JOB_", "TASK_", "MODEL_CALL_", "TOOL_INVOCATION_")):
                all_ends.append(stamp_dt)
                all_starts.append(stamp_dt)
        ev_jid = ev.get("job_id")
        att = ev.get("attempt_id")
        if not isinstance(ev_jid, str) or not ev_jid or ev_jid == "-":
            continue
        att_key = str(att or "-")
        rec = event_attempts.setdefault(
            (ev_jid, att_key),
            {
                "job_id": ev_jid,
                "seq": ev.get("sequence") or 0,
                "started_at": None,
                "started_dt": None,
                "completed_at": None,
                "completed_dt": None,
                "duration_ms": None,
                "status": "UNKNOWN",
            },
        )
        rec["seq"] = max(int(rec["seq"]), int(ev.get("sequence") or 0))
        details = _as_map(ev.get("details"))
        if kind == "JOB_STARTED":
            if rec["started_at"] is None and stamp_str is not None:
                rec["started_at"] = stamp_str
                rec["started_dt"] = stamp_dt
            if rec["status"] == "UNKNOWN":
                rec["status"] = "RUNNING"
        elif kind in JOB_TERMINALS or kind in {"JOB_COMPLETED", "JOB_NOT_APPLICABLE", "JOB_BLOCKED", "JOB_PARTIAL"}:
            raw_term = str(details.get("completion_status") or JOB_TERMINALS.get(kind) or kind.removeprefix("JOB_"))
            rec["status"] = STATUS_ALIASES.get(raw_term, raw_term)
            if stamp_str is not None:
                rec["completed_at"] = stamp_str
                rec["completed_dt"] = stamp_dt
            dms = _nonneg_int(details.get("duration_ms"))
            if dms is not None:
                rec["duration_ms"] = dms
        elif kind == "JOB_REUSED":
            rec["status"] = str(details.get("completion_status") or "REUSED")
            if rec["duration_ms"] is None:
                rec["duration_ms"] = 0

    latest_ev_by_job: dict[str, dict[str, Any]] = {}
    for (jid, _att), rec in event_attempts.items():
        if jid not in latest_ev_by_job or rec["seq"] >= latest_ev_by_job[jid]["seq"]:
            latest_ev_by_job[jid] = rec

    for jid, rec in latest_ev_by_job.items():
        ev_dur: float | None = None
        if rec["duration_ms"] is not None:
            ev_dur = round(rec["duration_ms"] / 1000.0, 3)
        if rec["started_dt"] is not None and rec["completed_dt"] is not None and rec["completed_dt"] >= rec["started_dt"]:
            span_s = round((rec["completed_dt"] - rec["started_dt"]).total_seconds(), 3)
            ev_dur = max(ev_dur, span_s) if ev_dur is not None else span_s
        existing = job_info.get(jid)
        if existing is None:
            job_info[jid] = {
                "job_id": label(jid),
                "status": rec["status"],
                "started_at": rec["started_at"],
                "completed_at": rec["completed_at"],
                "duration_seconds": ev_dur,
            }
        else:
            if existing["duration_seconds"] is None and ev_dur is not None:
                existing["duration_seconds"] = ev_dur
            if existing["started_at"] is None and rec["started_at"] is not None:
                existing["started_at"] = rec["started_at"]
            if existing["completed_at"] is None and rec["completed_at"] is not None:
                existing["completed_at"] = rec["completed_at"]
            if existing["status"] == "UNKNOWN" and rec["status"] != "UNKNOWN":
                existing["status"] = rec["status"]

    # 3. Fallback: data/telemetry/metrics.json if present
    metrics_doc = _read_json_safe(run_root, run_root / "data" / "telemetry" / "metrics.json")
    if isinstance(metrics_doc, Mapping):
        jobs_metrics = metrics_doc.get("jobs")
        if isinstance(jobs_metrics, Mapping):
            for jid, bucket in jobs_metrics.items():
                if not isinstance(jid, str) or not isinstance(bucket, Mapping):
                    continue
                wall_ms = _nonneg_int(bucket.get("wall_span_ms")) or _nonneg_int(bucket.get("summed_work_ms"))
                if wall_ms is None:
                    continue
                dur_s = round(wall_ms / 1000.0, 3)
                if jid not in job_info:
                    job_info[jid] = {
                        "job_id": label(jid),
                        "status": "COMPLETED",
                        "started_at": None,
                        "completed_at": None,
                        "duration_seconds": dur_s,
                    }
                elif job_info[jid]["duration_seconds"] is None:
                    job_info[jid]["duration_seconds"] = dur_s

    deps = _resolve_dependencies(run_root, events, set(job_info.keys()), explicit_deps)
    for jid in deps:
        job_info.setdefault(
            jid,
            {
                "job_id": label(jid),
                "status": "NOT_RUN",
                "started_at": None,
                "completed_at": None,
                "duration_seconds": None,
            },
        )

    durations_map = {jid: info["duration_seconds"] for jid, info in job_info.items()}
    crit_jobs, crit_seconds = compute_critical_path(durations_map, deps)
    crit_set = set(crit_jobs)

    measured_durs = [d for d in durations_map.values() if d is not None]
    total_wall: float | None = None
    if all_starts and all_ends and max(all_ends) >= min(all_starts):
        total_wall = round((max(all_ends) - min(all_starts)).total_seconds(), 3)
    if measured_durs:
        floor_wall = max(max(measured_durs), crit_seconds or 0.0)
        total_wall = round(max(total_wall or 0.0, floor_wall), 3)

    rows_out: list[dict[str, Any]] = []
    for jid in sorted(job_info):
        info = job_info[jid]
        dur = info["duration_seconds"]
        on_crit = jid in crit_set
        if on_crit and dur is not None and crit_seconds is not None and crit_seconds > 0.0:
            c_share = min(1.0, max(0.0, round(dur / crit_seconds, 4)))
        else:
            c_share = 0.0
        if dur is not None and total_wall is not None and total_wall > 0.0:
            w_share = min(1.0, max(0.0, round(dur / total_wall, 4)))
        else:
            w_share = 0.0
        rows_out.append({
            "job_id": info["job_id"],
            "status": info["status"],
            "started_at": info["started_at"],
            "completed_at": info["completed_at"],
            "duration_seconds": dur,
            "on_critical_path": on_crit,
            "critical_path_share": c_share,
            "wall_clock_share": w_share,
        })

    return {
        "total_wall_clock_seconds": total_wall,
        "critical_path_seconds": crit_seconds,
        "critical_path_jobs": [label(j) for j in crit_jobs],
        "jobs": rows_out,
    }


@dataclass(frozen=True, slots=True)
class _Rates:
    input: Decimal
    output: Decimal
    cache: Decimal
    cache_write: Decimal
    long_context: tuple[Decimal, _Rates] | None = None

    @classmethod
    def parse(cls, entry: Any) -> _Rates | None:
        if not isinstance(entry, Mapping):
            return None
        price = _decimal_rate(entry.get("input", entry.get("input_per_million")))
        output = _decimal_rate(entry.get("output", entry.get("output_per_million")))
        cache = _decimal_rate(entry.get("cache", entry.get("cache_per_million", 0.0)))
        if price is None or output is None or cache is None:
            return None
        write = entry.get("cache_write", entry.get("cache_write_per_million"))
        cache_write = price if write is None else _decimal_rate(write)
        if cache_write is None:
            return None
        long_context = None
        if (dearer := entry.get("long_context")) is not None:
            rates = cls.parse(dearer)
            above = _decimal_rate(dearer.get("above_input_tokens")) if rates is not None else None
            if rates is None or above is None:
                return None
            long_context = above, rates
        return cls(price, output, cache, cache_write, long_context)


def _lookup_model_rate(provider: str, model: str, overrides: Mapping[str, Any] | None) -> _Rates | None:
    alt_hyphen = model.replace(".", "-")
    alt_dot = re.sub(r"-(\d+)-(\d+)$", r"-\1.\2", model)
    keys = (
        f"{provider}/{model}",
        model,
        f"{provider}/{alt_hyphen}",
        alt_hyphen,
        f"{provider}/{alt_dot}",
        alt_dot,
    )
    for table in (overrides or {}, DEFAULT_MODEL_RATES_USD_PER_MILLION):
        for key in keys:
            if key in table and (rates := _Rates.parse(table[key])) is not None:
                return rates
    return None


def model_call_usd(
    provider: str,
    model: str,
    *,
    input_tokens: int,
    output_tokens: int,
    cache_tokens: int = 0,
    cache_write_tokens: int = 0,
    peak_input_tokens: int | None = None,
    price_overrides: Mapping[str, Any] | None = None,
) -> Decimal | None:
    """Rate-card price of one model call in USD, or ``None`` if the model has no known price.

    ``input_tokens`` includes the tokens read from and written to the cache, as providers report it. A call may
    consist of several requests: ``peak_input_tokens`` is then the largest one, which decides whether the
    long-context prices apply. Without it the sum decides, so the estimate can only be too high.
    """
    rates = _lookup_model_rate(provider, model, price_overrides)
    if rates is None:
        return None
    if rates.long_context is not None:
        above, dearer = rates.long_context
        if (input_tokens if peak_input_tokens is None else peak_input_tokens) > above:
            rates = dearer
    cached = cache_tokens + cache_write_tokens
    plain = input_tokens - cached if cached <= input_tokens else input_tokens
    return (plain * rates.input + cache_tokens * rates.cache + cache_write_tokens * rates.cache_write
            + output_tokens * rates.output) / Decimal(1_000_000)


def _cost_so_far(usd: Decimal, priced_calls: int, unpriced: Collection[str]) -> float | None:
    """The sum of the calls with a known price; ``None``, not zero, if there are only calls without one."""
    return None if unpriced and not priced_calls else round(float(usd), 6)


def estimate_model_costs(
    events: Sequence[Mapping[str, Any]],
    *,
    confirmed_findings: int | None = None,
    price_overrides: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Aggregate dispatched model token usage and rate-card USD estimates per model and per job."""
    seen_calls: set[str] = set()
    dispatched_calls = 0
    reused_calls = 0
    missing_usage_calls = 0
    total_in = 0
    total_out = 0
    total_cache = 0
    total_cache_write = 0
    total_usd = Decimal(0)
    priced_calls = 0
    unpriced_models: set[str] = set()

    by_model_acc: dict[tuple[str, str], dict[str, Any]] = {}
    by_job_acc: dict[str, dict[str, Any]] = {}

    for ev in events:
        if ev.get("event_type") != "MODEL_CALL_COMPLETED":
            continue
        details = ev.get("details")
        if not isinstance(details, Mapping):
            continue
        invocation = details.get("model_invocation_id") or details.get("invocation_id")
        call_key = "/".join(str(ev.get(f) or "-") for f in ("run_id", "job_id", "attempt_id"))
        call_key += "/" + str(invocation or f"seq-{ev.get('sequence')}")
        if call_key in seen_calls:
            continue
        seen_calls.add(call_key)

        is_reused = (
            details.get("execution_mode") in {"replay", "cache", "cached", "reused"}
            or details.get("terminal_status") in {"REUSED", "REPLAYED", "CACHED"}
            or details.get("usage_unavailable_reason") == "recorded_replay"
        )
        if is_reused:
            reused_calls += 1
            continue

        dispatched_calls += 1
        raw_prov = details.get("served_provider") or details.get("provider")
        raw_mod = details.get("served_model") or details.get("model")
        prov = label(raw_prov) if raw_prov is not None else "unknown"
        mod = label(raw_mod) if raw_mod is not None else "unknown"
        job_id = label(ev.get("job_id") if ev.get("job_id") not in (None, "-") else "unknown")

        in_tok = _nonneg_int(details.get("input_tokens"))
        out_tok = _nonneg_int(details.get("output_tokens"))
        cache_tok = _nonneg_int(details.get("cache_tokens"))
        cache_write_tok = _nonneg_int(details.get("cache_write_tokens"))
        if in_tok is None or out_tok is None:
            missing_usage_calls += 1

        eff_in = in_tok or 0
        eff_out = out_tok or 0
        eff_cache = cache_tok or 0
        eff_cache_write = cache_write_tok or 0
        total_in += eff_in
        total_out += eff_out
        total_cache += eff_cache
        total_cache_write += eff_cache_write

        call_usd = model_call_usd(
            prov, mod, input_tokens=eff_in, output_tokens=eff_out, cache_tokens=eff_cache,
            cache_write_tokens=eff_cache_write, peak_input_tokens=_nonneg_int(details.get("peak_input_tokens")),
            price_overrides=price_overrides,
        )
        if call_usd is None:
            unpriced_models.add(mod)
        else:
            priced_calls += 1
            total_usd += call_usd

        m_bucket = by_model_acc.setdefault(
            (prov, mod),
            {
                "provider": prov,
                "model": mod,
                "dispatched_calls": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "cache_tokens": 0,
                "cache_write_tokens": 0,
                "usd": Decimal(0),
                "priced": call_usd is not None,
            },
        )
        m_bucket["dispatched_calls"] += 1
        m_bucket["input_tokens"] += eff_in
        m_bucket["output_tokens"] += eff_out
        m_bucket["cache_tokens"] += eff_cache
        m_bucket["cache_write_tokens"] += eff_cache_write
        if call_usd is not None:
            m_bucket["usd"] += call_usd
        else:
            m_bucket["priced"] = False

        j_bucket = by_job_acc.setdefault(
            job_id,
            {
                "job_id": job_id,
                "dispatched_calls": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "cache_tokens": 0,
                "cache_write_tokens": 0,
                "usd": Decimal(0),
                "priced_calls": 0,
                "unpriced": set(),
            },
        )
        j_bucket["dispatched_calls"] += 1
        j_bucket["input_tokens"] += eff_in
        j_bucket["output_tokens"] += eff_out
        j_bucket["cache_tokens"] += eff_cache
        j_bucket["cache_write_tokens"] += eff_cache_write
        if call_usd is not None:
            j_bucket["priced_calls"] += 1
            j_bucket["usd"] += call_usd
        else:
            j_bucket["unpriced"].add(mod)

    total_usd_float = _cost_so_far(total_usd, priced_calls, unpriced_models)
    cost_per_confirmed = (
        round(total_usd_float / confirmed_findings, 4)
        if total_usd_float is not None and confirmed_findings is not None and confirmed_findings > 0
        else None
    )

    by_model_rows = [
        {
            "provider": item["provider"],
            "model": item["model"],
            "dispatched_calls": item["dispatched_calls"],
            "input_tokens": item["input_tokens"],
            "output_tokens": item["output_tokens"],
            "cache_tokens": item["cache_tokens"],
            "cache_write_tokens": item["cache_write_tokens"],
            "estimated_usd_cost": round(float(item["usd"]), 6) if item["priced"] else None,
            "priced": item["priced"],
        }
        for _key, item in sorted(by_model_acc.items())
    ]
    by_job_rows = [
        {
            "job_id": item["job_id"],
            "dispatched_calls": item["dispatched_calls"],
            "input_tokens": item["input_tokens"],
            "output_tokens": item["output_tokens"],
            "cache_tokens": item["cache_tokens"],
            "cache_write_tokens": item["cache_write_tokens"],
            "estimated_usd_cost": _cost_so_far(item["usd"], item["priced_calls"], item["unpriced"]),
            "unpriced_models": sorted(item["unpriced"]),
        }
        for _key, item in sorted(by_job_acc.items())
    ]

    return {
        "cost_basis": COST_BASIS,
        "rate_card_version": RATE_CARD_VERSION,
        "dispatched_calls": dispatched_calls,
        "reused_calls": reused_calls,
        "input_tokens": total_in,
        "output_tokens": total_out,
        "cache_tokens": total_cache,
        "cache_write_tokens": total_cache_write,
        "estimated_usd_cost": total_usd_float,
        "confirmed_findings": confirmed_findings,
        "cost_per_confirmed_finding": cost_per_confirmed,
        "unpriced_models": sorted(unpriced_models),
        "pricing_complete": len(unpriced_models) == 0 and missing_usage_calls == 0,
        "missing_usage_calls": missing_usage_calls,
        "by_model": by_model_rows,
        "by_job": by_job_rows,
    }


def _inference_lane(event: Mapping[str, Any]) -> str:
    # Calls of the first check carry no step id, only their role.
    if event["details"].get("role") == "lead_triager":
        return "first_check"
    step = event.get("step_id")
    return step if step in INFERENCE_LANES else "other"


def inference_lane_costs(
    events: Sequence[Mapping[str, Any]],
    *,
    price_overrides: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Rate-card cost so far of each lane of the inference review, over all its attempts in the run.

    The lanes add up to the job's cost; ``other`` holds the calls of no named lane, such as the
    hunt planner. Empty if the job has finished no call yet.
    """
    lanes: dict[str, list[Mapping[str, Any]]] = {lane: [] for lane in INFERENCE_LANES}
    for event in events:
        if event.get("job_id") == INFERENCE_REVIEW_JOB and isinstance(event.get("details"), Mapping):
            lanes[_inference_lane(event)].append(event)
    if not any(lanes.values()):
        return []
    fields = ("estimated_usd_cost", "dispatched_calls", "reused_calls", "missing_usage_calls",
              "unpriced_models")
    rows = []
    for lane, lane_events in lanes.items():
        costs = estimate_model_costs(lane_events, price_overrides=price_overrides)
        rows.append({"lane": lane, **{name: costs[name] for name in fields}})
    return rows


def inference_findings_so_far(events: Sequence[Mapping[str, Any]],
                              composed: Sequence[Mapping[str, Any]] = ()) -> dict[str, Any] | None:
    """The supported and confirmed findings so far, and what the attack chain stage made of them.

    ``events`` are the run's ``INFERENCE_REVIEW_PACKAGE_SETTLED`` events, one per review package that has ended;
    of each lane only its latest attempt counts. A finding that several packages report counts once. ``None``
    before the first package has ended. The findings alone don't tell which of them make a pair: that needs the final
    severity and the links that the chain stage looks up. So ``attack_chains`` is ``None`` until ``composed`` has the
    event of the latest attempt.
    """
    by_lane: dict[str, list[Mapping[str, Any]]] = {}
    for event in events:
        if event.get("job_id") == INFERENCE_REVIEW_JOB and isinstance(event.get("details"), Mapping):
            by_lane.setdefault(str(event["details"].get("lane")), []).append(event)
    lanes, findings = [], {}
    for lane, lane_events in sorted(by_lane.items(), reverse=True):
        attempt = max(str(event.get("attempt_id")) for event in lane_events)
        details = [event["details"] for event in lane_events if str(event.get("attempt_id")) == attempt]
        found = {row["claim_id"]: row["state"] for item in details for row in item["new_findings"]}
        findings.update({claim: "confirmed" if "confirmed" in (state, findings.get(claim)) else state
                         for claim, state in found.items()})
        lanes.append({"lane": f"{lane}_review", "attempt_id": attempt,
                      "packages_done": max(item["packages_done"] for item in details),
                      "packages_total": max(item["packages_total"] for item in details), "findings": len(found)})
    if not lanes:
        return None
    latest = max(row["attempt_id"] for row in lanes)
    chains = next(({key: details[key] for key in ("findings", "pairs")} for event in reversed(composed)
                   if event.get("job_id") == INFERENCE_REVIEW_JOB and str(event.get("attempt_id")) >= latest
                   and "pairs" in (details := event.get("details") or {})), None)
    return {"lanes": lanes, "findings": len(findings),
            "confirmed": sum(state == "confirmed" for state in findings.values()), "attack_chains": chains}


def _count_instance_gaps(run_root: Path, attempt_dir: Path, status_doc: Mapping[str, Any] | None) -> tuple[int, str | None]:
    gaps_path = attempt_dir / "gaps.jsonl"
    reasons: list[str] = []
    line_count = 0
    for rec in _iter_jsonl_safe(run_root, gaps_path, max_lines=5000):
        line_count += 1
        if len(reasons) < 2:
            r = _clean_detail(rec.get("reason"))
            if r:
                reasons.append(r)
    stat_gaps = _nonneg_int((status_doc or {}).get("gap_count")) or 0
    total = max(line_count, stat_gaps)
    detail = "; ".join(reasons) if reasons else None
    return total, detail


def _count_observations_in_attempt(run_root: Path, attempt_dir: Path, status_doc: Mapping[str, Any] | None) -> int:
    counts = (status_doc or {}).get("counts")
    if isinstance(counts, Mapping):
        for key in ("observations", "raw_findings", "findings", "result_count", "results", "advisory_observations", "items"):
            val = _nonneg_int(counts.get(key))
            if val is not None:
                return val
    out_dir = attempt_dir / "out"
    if not out_dir.is_dir() or out_dir.is_symlink():
        return 0
    # Check JSONL observation shards if present
    obs_total = 0
    matched_jsonl = False
    try:
        jsonl_files = sorted(out_dir.rglob("*.jsonl"))
    except OSError:
        jsonl_files = []
    for jf in jsonl_files[:32]:
        name_low = jf.name.lower()
        if "observation" in name_low or "finding" in name_low or "result" in name_low or "evidence" in str(jf.parent).lower():
            matched_jsonl = True
            for rec in _iter_jsonl_safe(run_root, jf, max_lines=100_000):
                #Retrieval index shards wrap entities with kind == tool_observation; raw observation jsonl has scanner/rule_id
                ekind = rec.get("kind") or rec.get("entity_kind")
                if ekind is not None and ekind not in {"tool_observation", "finding", "observation", "advisory"}:
                    continue
                obs_total += 1
    if matched_jsonl:
        return obs_total
    return 0


def _build_scanner_matrix(
    run_root: Path,
    events: Sequence[Mapping[str, Any]],
    resolved_config: Mapping[str, Any] | None,
    sast_accounting: Mapping[str, Any] | None,
) -> list[dict[str, Any]]:
    rows_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    jobs_with_tool_rows: set[str] = set()

    # 1. Per-tool invocations from events
    tool_invocations: dict[tuple[str, str], dict[str, Any]] = {}
    for ev in events:
        if ev.get("event_type") != "TOOL_INVOCATION_COMPLETED":
            continue
        jid = str(ev.get("job_id") or "")
        if jid not in SCANNER_JOBS:
            continue
        details = ev.get("details")
        if not isinstance(details, Mapping):
            continue
        raw_tool = details.get("tool_id") or details.get("scanner")
        if not isinstance(raw_tool, str) or not raw_tool:
            continue
        tool_name = label(raw_tool)
        if is_non_scanner_tool_id(tool_name):
            continue
        disp = str(details.get("disposition") or details.get("status") or "SUCCEEDED").upper()
        res_cnt = _nonneg_int(details.get("result_count")) or 0
        gap_cnt = _nonneg_int(details.get("gap_count")) or 0
        gap_list = details.get("gaps")
        first_gap = None
        if isinstance(gap_list, Sequence) and not isinstance(gap_list, (str, bytes)) and gap_list:
            first_gap = _clean_detail(gap_list[0])
        reason_txt = _clean_detail(details.get("reason")) or first_gap

        bucket = tool_invocations.setdefault(
            (jid, tool_name),
            {"dispositions": set(), "raw_findings": 0, "gap_count": 0, "detail": None},
        )
        bucket["dispositions"].add(disp)
        bucket["raw_findings"] += res_cnt
        bucket["gap_count"] += gap_cnt
        if bucket["detail"] is None and reason_txt:
            bucket["detail"] = reason_txt

    for (jid, tool_name), bkt in sorted(tool_invocations.items()):
        jobs_with_tool_rows.add(jid)
        disps = bkt["dispositions"]
        if bkt["gap_count"] > 0 or (disps & {"FAILED", "TIMED_OUT", "GAPPED", "PARTIAL", "COMPLETED_WITH_GAPS"}):
            st = "gapped"
        elif disps <= _SKIPPED_STATUSES:
            st = "skipped"
        else:
            st = "ran"
        rows_by_key[(jid, tool_name)] = {
            "scanner": tool_name,
            "job_id": jid,
            "status": st,
            "raw_findings": bkt["raw_findings"],
            "gap_count": bkt["gap_count"],
            "detail": bkt["detail"],
        }

    # 2. SAST alert accounting per-scanner counts (supplements raw_findings if scanner job had no per-tool events)
    sast_by_scanner: Mapping[str, Any] = {}
    if isinstance(sast_accounting, Mapping) and isinstance(sast_accounting.get("by_scanner"), Mapping):
        sast_by_scanner = sast_accounting["by_scanner"]

    # 3. Inspect each canonical scanner job in jobs/<job_id>/, events, and configuration
    cfg_jobs = (resolved_config or {}).get("jobs") if isinstance(resolved_config, Mapping) else None
    ev_job_status: dict[str, str] = {}
    for ev in events:
        jid = str(ev.get("job_id") or "")
        kind = str(ev.get("event_type") or "")
        if jid in SCANNER_JOBS and (kind in JOB_TERMINALS or kind in {"JOB_NOT_APPLICABLE", "JOB_SKIPPED"}):
            details = _as_map(ev.get("details"))
            raw_st = str(details.get("completion_status") or JOB_TERMINALS.get(kind) or kind.removeprefix("JOB_"))
            ev_job_status[jid] = STATUS_ALIASES.get(raw_st, raw_st)

    for jid in SCANNER_JOBS:
        if jid in jobs_with_tool_rows:
            continue
        instances = _instance_attempt_dirs(run_root, jid)
        if instances:
            total_raw = 0
            total_gaps = 0
            statuses: list[str] = []
            details_seen: list[str] = []
            for _iname, adir, sdoc in instances:
                term = str((sdoc or {}).get("terminal_status") or "UNKNOWN").upper()
                statuses.append(STATUS_ALIASES.get(term, term))
                g_cnt, g_det = _count_instance_gaps(run_root, adir, sdoc)
                total_gaps += g_cnt
                if g_det and len(details_seen) < 2:
                    details_seen.append(g_det)
                total_raw += _count_observations_in_attempt(run_root, adir, sdoc)
            if total_gaps > 0 or any(s in _GAPPED_STATUSES for s in statuses):
                st = "gapped"
            elif statuses and all(s in _SKIPPED_STATUSES for s in statuses):
                st = "skipped"
                if not details_seen:
                    details_seen.append("not_applicable")
            else:
                st = "ran"
            scanner_slug = jid.removeprefix("job_")
            rows_by_key[(jid, scanner_slug)] = {
                "scanner": scanner_slug,
                "job_id": jid,
                "status": st,
                "raw_findings": total_raw,
                "gap_count": total_gaps,
                "detail": "; ".join(details_seen) if details_seen else None,
            }
            continue

        if jid in ev_job_status:
            term = ev_job_status[jid]
            scanner_slug = jid.removeprefix("job_")
            if term in _SKIPPED_STATUSES:
                st, gap_c, det = "skipped", 0, "skipped_or_not_applicable"
            elif term in _GAPPED_STATUSES:
                st, gap_c, det = "gapped", 1, f"terminal_status={term}"
            else:
                st, gap_c, det = "ran", 0, None
            rows_by_key[(jid, scanner_slug)] = {
                "scanner": scanner_slug,
                "job_id": jid,
                "status": st,
                "raw_findings": 0,
                "gap_count": gap_c,
                "detail": det,
            }
            continue

        if isinstance(cfg_jobs, Mapping) and isinstance(cfg_jobs.get(jid), Mapping):
            j_settings = cfg_jobs[jid].get("settings")
            if isinstance(j_settings, Mapping) and j_settings.get("enabled") is False:
                scanner_slug = jid.removeprefix("job_")
                rows_by_key[(jid, scanner_slug)] = {
                    "scanner": scanner_slug,
                    "job_id": jid,
                    "status": "skipped",
                    "raw_findings": 0,
                    "gap_count": 0,
                    "detail": "disabled_in_configuration",
                }

    # If SAST accounting recorded scanners not yet in rows_by_key, surface them under job_evidence_collection
    known_scanner_names = {sc for (_j, sc) in rows_by_key}
    for sc_name, sc_entry in sorted(sast_by_scanner.items()):
        if not isinstance(sc_name, str) or sc_name in {"(unlinked)", "(unknown)"} or not isinstance(sc_entry, Mapping):
            continue
        clean_sc = label(sc_name)
        if is_non_scanner_tool_id(clean_sc):
            continue
        if clean_sc in known_scanner_names or f"tool-{clean_sc}" in known_scanner_names:
            continue
        elig = _nonneg_int(sc_entry.get("eligible")) or 0
        owner_job = scanner_owner_job(clean_sc)
        rows_by_key[(owner_job, clean_sc)] = {
            "scanner": clean_sc,
            "job_id": owner_job,
            "status": "ran",
            "raw_findings": elig,
            "gap_count": 0,
            "detail": "derived_from_sast_accounting",
        }

    return [rows_by_key[k] for k in sorted(rows_by_key)]


def _load_resolved_config_and_profile(run_root: Path) -> tuple[dict[str, Any] | None, str | None]:
    profile: str | None = None
    run_meta = _read_json_safe(run_root, run_root / "run.json", limit=65536)
    if isinstance(run_meta, Mapping) and isinstance(run_meta.get("profile"), str):
        profile = label(run_meta["profile"])

    manifest = _read_json_safe(run_root, run_root / "data" / "configuration" / "manifest.json", limit=262144)
    if profile is None and isinstance(manifest, Mapping):
        sel = manifest.get("selection")
        if isinstance(sel, Mapping) and isinstance(sel.get("profile"), str):
            profile = label(sel["profile"])

    resolved = _read_json_safe(run_root, run_root / "data" / "configuration" / "resolved.json")
    return resolved, profile


def _extract_build_mode_and_condition(
    resolved_config: Mapping[str, Any] | None,
    *,
    profile: str | None = None,
    manifest: Mapping[str, Any] | None = None,
) -> tuple[str, str]:
    disabled = False
    if isinstance(resolved_config, Mapping):
        if resolved_config.get("no_build") is True:
            disabled = True
        bc = resolved_config.get("build_capture")
        if isinstance(bc, Mapping) and str(bc.get("mode") or "").lower() == "disabled":
            disabled = True
    if not disabled and isinstance(manifest, Mapping):
        sel = manifest.get("selection")
        if isinstance(sel, Mapping) and sel.get("no_build") is True:
            disabled = True
    if not disabled and isinstance(profile, str) and profile.endswith("-no-build"):
        disabled = True
    if disabled:
        return "disabled", "source_only"
    return "enabled", "build_context"


def _extract_config_triage_flags(
    resolved_config: Mapping[str, Any] | None,
) -> tuple[bool | None, str | None]:
    if not isinstance(resolved_config, Mapping):
        return None, None
    jobs_cfg = resolved_config.get("jobs")
    if not isinstance(jobs_cfg, Mapping):
        return None, None

    club_enabled: bool | None = None
    irc_cfg = jobs_cfg.get("job_independent_review_club")
    if isinstance(irc_cfg, Mapping) and isinstance(irc_cfg.get("settings"), Mapping):
        raw_en = irc_cfg["settings"].get("enabled")
        if isinstance(raw_en, bool):
            club_enabled = raw_en

    judge_mode: str | None = None
    isr_cfg = jobs_cfg.get("job_inference_security_review")
    if isinstance(isr_cfg, Mapping) and isinstance(isr_cfg.get("settings"), Mapping):
        isr_settings = isr_cfg["settings"]
        roles_cfg = isr_settings.get("roles")
        if isinstance(roles_cfg, Mapping) and isinstance(roles_cfg.get("adjudication_judge"), Mapping):
            when_val = roles_cfg["adjudication_judge"].get("when")
            if isinstance(when_val, str) and when_val:
                judge_mode = label(when_val)
        if judge_mode is None and isinstance(isr_settings.get("adjudication"), Mapping):
            jm_val = isr_settings["adjudication"].get("judge_mode")
            if isinstance(jm_val, str) and jm_val:
                judge_mode = label(jm_val)

    return club_enabled, judge_mode


def _build_conversions_and_rows(
    stages: Mapping[str, int | None],
    sub_metrics: Mapping[str, int | None],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    conversions: list[dict[str, Any]] = []
    for idx in range(len(FUNNEL_STAGE_ORDER) - 1):
        src_stage = FUNNEL_STAGE_ORDER[idx]
        dst_stage = FUNNEL_STAGE_ORDER[idx + 1]
        den = stages.get(src_stage)
        num = stages.get(dst_stage)
        ratio: float | None = None
        reason: str | None = None
        if (src_stage, dst_stage) in _NON_SUBSET_TRANSITIONS:
            reason = "non_subset_stage_transition"
        elif den is None:
            reason = "upstream_unknown"
        elif num is None:
            reason = "downstream_unknown"
        elif den == 0:
            reason = "zero_denominator"
        elif num > den:
            reason = "non_subset_stage_transition"
        else:
            ratio = round(num / den, 4)
        conversions.append({
            "from_stage": src_stage,
            "to_stage": dst_stage,
            "numerator": num,
            "denominator": den,
            "ratio": ratio,
            "reason": reason,
        })

    raw_base = stages.get("raw_sast_observations")
    stage_rows: list[dict[str, Any]] = []
    for idx, st_key in enumerate(FUNNEL_STAGE_ORDER):
        cnt = stages.get(st_key)
        prev_ratio = conversions[idx - 1]["ratio"] if idx > 0 else None
        raw_conv = (
            round(cnt / raw_base, 4)
            if idx > 0 and cnt is not None and raw_base is not None and raw_base > 0
            else (1.0 if idx == 0 and cnt is not None and cnt > 0 else None)
        )
        sub_entry: dict[str, Any] | None = None
        if st_key == "poc_compiled":
            sub_entry = {"name": "poc_sandbox_reproduced", "count": sub_metrics.get("poc_sandbox_reproduced")}
        elif st_key == "remediation_validated":
            sub_entry = {
                "name": "remediation_patch_stops_repro",
                "count": sub_metrics.get("remediation_patch_stops_repro"),
            }
        stage_rows.append({
            "index": idx + 1,
            "stage": st_key,
            "label": STAGE_LABELS[st_key],
            "count": cnt,
            "retention_from_previous": prev_ratio,
            "conversion_from_raw": raw_conv,
            "sub_metric": sub_entry,
        })
    return stage_rows, conversions


def severity_policy_skips(by_disposition: Mapping[str, Any]) -> int:
    """Eligible alerts that their severity or the first check left without a full review."""
    skipped = ("set_aside:below_severity", *(f"incomplete:{reason}" for reason in SEVERITY_POLICY_REASONS))
    return sum(_nonneg_int(by_disposition.get(name)) or 0 for name in skipped)


def _compute_has_truncations_or_skips(summary: Mapping[str, Any]) -> bool:
    for int_field in (
        "skipped_medium_leads",
        "skipped_low_leads",
        "skipped_severity_policy_total",
        "excluded_observations_total",
        "truncated_packages_count",
        "capped_remediation_candidates",
    ):
        val = summary.get(int_field)
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            return True
    if summary.get("club_enabled") is False:
        return True
    jm = summary.get("judge_mode")
    if isinstance(jm, str) and jm not in {"always", "all"}:
        return True
    return False


def compute_run_funnel(
    run_root: Path,
    *,
    price_overrides: Mapping[str, Any] | None = None,
    dependencies: Mapping[str, Sequence[str]] | None = None,
) -> dict[str, Any]:
    """Compute the deterministic effectiveness funnel from an application run directory."""
    run_root = Path(os.path.abspath(run_root))
    events = _collect_run_events(run_root) if run_root.is_dir() else []
    resolved_config, profile = _load_resolved_config_and_profile(run_root) if run_root.is_dir() else (None, None)
    club_enabled, judge_mode = _extract_config_triage_flags(resolved_config)

    # Locate inference security review artifacts
    sast_docs = _find_job_json_files(run_root, "job_inference_security_review", "sast-alert-accounting.json")
    if not sast_docs:
        sast_docs = _find_job_json_files(run_root, "job_inference_security_review", "sast-alert-accounting-initial.json")
    sast_doc = sast_docs[-1] if sast_docs else None

    excluded_docs = _find_job_json_files(run_root, "job_inference_security_review", "excluded-leads.json")
    excluded_doc = excluded_docs[-1] if excluded_docs else None

    pkg_manifests = _find_job_json_files(run_root, "job_inference_security_review", "package-manifest.json")
    if not pkg_manifests:
        pkg_manifests = _find_job_json_files(run_root, "job_review_package_assembly", "manifest.json")
    pkg_manifest = pkg_manifests[-1] if pkg_manifests else None

    review_handoffs = _find_job_json_files(run_root, "job_inference_security_review", "inference-review-handoff.json")
    review_handoff = (
        review_handoffs[-1]
        if review_handoffs
        else _load_accepted_producer_artifact(run_root, "job_inference_security_review")
    )
    if review_handoff is not None and review_handoff.get("schema") != "appsec-review/inference-review-handoff/3":
        if "accounting" not in review_handoff and "partition" not in review_handoff:
            review_handoff = None

    projections = _find_job_json_files(run_root, "job_inference_security_review", "projection.json")
    projection_doc = projections[-1] if projections else None

    final_reports = _find_job_json_files(run_root, "job_final_report_publication", "final-report.json")
    final_report = final_reports[-1] if final_reports else None
    if profile is None and isinstance(final_report, Mapping):
        cfg_prof = (final_report.get("provenance") or {}).get("configuration_profile")
        if isinstance(cfg_prof, Mapping) and isinstance(cfg_prof.get("name"), str):
            profile = label(cfg_prof["name"])

    manifest_doc = (
        _read_json_safe(run_root, run_root / "data" / "configuration" / "manifest.json", limit=262144)
        if run_root.is_dir()
        else None
    )
    build_mode, context_condition = _extract_build_mode_and_condition(
        resolved_config,
        profile=profile,
        manifest=manifest_doc,
    )

    scanner_matrix = _build_scanner_matrix(run_root, events, resolved_config, sast_doc)

    stages: dict[str, int | None] = dict.fromkeys(FUNNEL_STAGE_ORDER, None)
    sub_metrics: dict[str, int | None] = {
        "poc_sandbox_reproduced": None,
        "remediation_patch_stops_repro": None,
    }

    skipped_medium: int | None = None
    skipped_low: int | None = None
    skipped_sev_policy: int | None = None
    excluded_obs_total: int | None = None
    truncated_pkgs: int | None = None
    capped_remediation: int | None = None

    non_lead_obs = 0
    if isinstance(pkg_manifest, Mapping) and isinstance(pkg_manifest.get("counts"), Mapping):
        nl = pkg_manifest["counts"].get("non_lead_observations")
        if isinstance(nl, Mapping):
            non_lead_obs = sum(_nonneg_int(v) or 0 for v in nl.values())
        elif _nonneg_int(nl) is not None:
            non_lead_obs = int(nl)

    # Stages 1..3 + SAST exclusions/skips
    if isinstance(sast_doc, Mapping):
        elig = _nonneg_int(sast_doc.get("eligible_total"))
        excl = _nonneg_int(sast_doc.get("excluded_out_of_scope_total"))
        if elig is not None:
            stages["in_scope_leads"] = elig
        if excl is not None:
            excluded_obs_total = excl
        if elig is not None and excl is not None:
            stages["raw_sast_observations"] = elig + excl + non_lead_obs

        by_sc = sast_doc.get("by_scanner")
        if isinstance(by_sc, Mapping):
            stages["triaged_admitted"] = sum(
                _nonneg_int(entry.get("admitted")) or 0
                for entry in by_sc.values()
                if isinstance(entry, Mapping)
            )
        elif isinstance(sast_doc.get("alerts"), Sequence):
            stages["triaged_admitted"] = sum(
                1 for a in sast_doc["alerts"] if isinstance(a, Mapping) and bool(a.get("admitted"))
            )

        by_sev = sast_doc.get("by_severity")
        if isinstance(by_sev, Mapping):
            med_entry = _as_map(by_sev.get("medium"))
            low_entry = _as_map(by_sev.get("low"))
            skipped_medium = max(
                0,
                (_nonneg_int(med_entry.get("eligible")) or 0) - (_nonneg_int(med_entry.get("admitted")) or 0),
            )
            skipped_low = max(
                0,
                (_nonneg_int(low_entry.get("eligible")) or 0) - (_nonneg_int(low_entry.get("admitted")) or 0),
            )
        by_disp = sast_doc.get("by_disposition")
        if isinstance(by_disp, Mapping):
            skipped_sev_policy = severity_policy_skips(by_disp)
            budget_def = _nonneg_int(by_disp.get("incomplete:budget_deferred"))
            if budget_def is not None:
                truncated_pkgs = budget_def

    if isinstance(pkg_manifest, Mapping):
        admission = pkg_manifest.get("admission")
        if isinstance(admission, Sequence) and not isinstance(admission, (str, bytes)):
            adm_rows = [r for r in admission if isinstance(r, Mapping)]
            excl_count = sum(
                1
                for r in adm_rows
                if r.get("residual_coverage") == "outside_review_scope" or bool(r.get("exclusion"))
            )
            in_scope_count = len(adm_rows) - excl_count
            admitted_count = sum(1 for r in adm_rows if r.get("status") == "admitted")
            if stages["raw_sast_observations"] is None:
                stages["raw_sast_observations"] = len(adm_rows) + non_lead_obs
            if stages["in_scope_leads"] is None:
                stages["in_scope_leads"] = in_scope_count
            if stages["triaged_admitted"] is None:
                stages["triaged_admitted"] = admitted_count
            if excluded_obs_total is None:
                excluded_obs_total = excl_count
            if skipped_medium is None:
                skipped_medium = sum(
                    1
                    for r in adm_rows
                    if r.get("status") != "admitted"
                    and r.get("residual_coverage") != "outside_review_scope"
                    and not r.get("exclusion")
                    and str(r.get("effective_severity") or "") == "medium"
                )
            if skipped_low is None:
                skipped_low = sum(
                    1
                    for r in adm_rows
                    if r.get("status") != "admitted"
                    and r.get("residual_coverage") != "outside_review_scope"
                    and not r.get("exclusion")
                    and str(r.get("effective_severity") or "") == "low"
                )
            if skipped_sev_policy is None:
                skipped_sev_policy = sum(
                    1
                    for r in adm_rows
                    if r.get("status") != "admitted"
                    and str(r.get("residual_coverage") or "")
                    in SEVERITY_POLICY_RESIDUALS
                )

        pkgs = pkg_manifest.get("packages")
        if isinstance(pkgs, Sequence) and not isinstance(pkgs, (str, bytes)):
            stages["review_packages"] = len(pkgs)
        elif isinstance(pkg_manifest.get("counts"), Mapping) and isinstance(
            pkg_manifest["counts"].get("packages"), Mapping
        ):
            stages["review_packages"] = sum(
                _nonneg_int(v) or 0 for v in pkg_manifest["counts"]["packages"].values()
            )
        if isinstance(pkg_manifest.get("counts"), Mapping) and isinstance(
            pkg_manifest["counts"].get("units"), Mapping
        ):
            below_cut = _nonneg_int(pkg_manifest["counts"]["units"].get("below_cutoff"))
            if below_cut is not None:
                truncated_pkgs = (truncated_pkgs or 0) + below_cut

    if isinstance(excluded_doc, Mapping) and isinstance(excluded_doc.get("counts"), Mapping):
        ec = excluded_doc["counts"]
        obs_c = _nonneg_int(ec.get("observations"))
        adm_c = _nonneg_int(ec.get("admitted"))
        by_excl = _as_map(ec.get("by_exclusion"))
        excl_sum = sum(_nonneg_int(v) or 0 for v in by_excl.values())
        if stages["raw_sast_observations"] is None and obs_c is not None:
            stages["raw_sast_observations"] = obs_c + non_lead_obs
        if stages["in_scope_leads"] is None and obs_c is not None:
            stages["in_scope_leads"] = max(0, obs_c - excl_sum)
        if stages["triaged_admitted"] is None and adm_c is not None:
            stages["triaged_admitted"] = adm_c
        if excluded_obs_total is None:
            excluded_obs_total = excl_sum
        by_rc = ec.get("by_residual_coverage")
        if skipped_sev_policy is None and isinstance(by_rc, Mapping):
            skipped_sev_policy = sum(_nonneg_int(by_rc.get(name)) or 0 for name in SEVERITY_POLICY_RESIDUALS)
        if (skipped_medium is None or skipped_low is None) and isinstance(excluded_doc.get("leads"), Sequence):
            in_scope_unadmitted = [
                r
                for r in excluded_doc["leads"]
                if isinstance(r, Mapping)
                and r.get("residual_coverage") != "outside_review_scope"
                and not r.get("exclusion")
            ]
            if skipped_medium is None:
                skipped_medium = sum(1 for r in in_scope_unadmitted if r.get("effective_severity") == "medium")
            if skipped_low is None:
                skipped_low = sum(1 for r in in_scope_unadmitted if r.get("effective_severity") == "low")

    # Fallback Stage 1 from completed scanner runs when review has not started yet
    if stages["raw_sast_observations"] is None and any(
        r["status"] in {"ran", "gapped"} for r in scanner_matrix
    ):
        stages["raw_sast_observations"] = sum(
            r["raw_findings"] for r in scanner_matrix if r["status"] in {"ran", "gapped"}
        )

    # Stages 4..7 from review handoff, projection, and final report
    if isinstance(review_handoff, Mapping):
        acc = _as_map(review_handoff.get("accounting"))
        raw_lanes = acc.get("lanes")
        lanes: Sequence[Any] = raw_lanes if isinstance(raw_lanes, Sequence) else ()
        if stages["review_packages"] is None and lanes:
            stages["review_packages"] = sum(
                _nonneg_int(ln.get("packages_expected")) or 0
                for ln in lanes
                if isinstance(ln, Mapping)
            )
        if lanes:
            gapped_pkgs = sum(
                _nonneg_int(ln.get("gapped_packages")) or 0
                for ln in lanes
                if isinstance(ln, Mapping)
            )
            if truncated_pkgs is None:
                truncated_pkgs = gapped_pkgs
        cbs = _as_map(acc.get("claims_by_state"))
        c_tot = _nonneg_int(acc.get("claims_total"))
        if c_tot is not None:
            dup_c = _nonneg_int(cbs.get("duplicate")) or 0
            stages["analyzed_claims"] = max(0, c_tot - dup_c)
        partition = review_handoff.get("partition")
        if isinstance(partition, Mapping):
            conf_list = partition.get("confirmed")
            supp_list = partition.get("supported")
            if isinstance(conf_list, Sequence) and isinstance(supp_list, Sequence):
                stages["verified_claims"] = len(conf_list) + len(supp_list)
                stages["confirmed_findings"] = len(conf_list)
        elif cbs:
            conf_c = _nonneg_int(cbs.get("confirmed")) or 0
            supp_c = _nonneg_int(cbs.get("supported")) or 0
            stages["verified_claims"] = conf_c + supp_c
            stages["confirmed_findings"] = conf_c

    if isinstance(projection_doc, Mapping) and isinstance(projection_doc.get("claims"), Sequence):
        claims_seq = [c for c in projection_doc["claims"] if isinstance(c, Mapping)]
        if stages["analyzed_claims"] is None:
            stages["analyzed_claims"] = sum(1 for c in claims_seq if c.get("state") != "duplicate")
        if stages["verified_claims"] is None:
            stages["verified_claims"] = sum(
                1 for c in claims_seq if c.get("state") in {"confirmed", "supported"}
            )
        if stages["confirmed_findings"] is None:
            stages["confirmed_findings"] = sum(1 for c in claims_seq if c.get("state") == "confirmed")

    if isinstance(final_report, Mapping):
        if isinstance(final_report.get("findings"), Sequence):
            stages["confirmed_findings"] = len(final_report["findings"])
        pkg_counts = ((final_report.get("summary") or {}).get("package_counts") or {})
        if isinstance(pkg_counts, Mapping) and _nonneg_int(pkg_counts.get("total")) is not None:
            stages["verified_claims"] = int(pkg_counts["total"])

    # Stage 8: PoC generation (`job_poc_generation`)
    poc_doc = _load_accepted_producer_artifact(run_root, "job_poc_generation")
    if poc_doc is None:
        for cand_name in ("poc-generation.json", "summary.json", "job_poc_generation.json"):
            found = _find_job_json_files(run_root, "job_poc_generation", cand_name)
            if found:
                poc_doc = found[-1]
                break
        if poc_doc is None:
            # Scan any json with schema appsec-review/poc-generation/1
            for _inst, adir, _sdoc in _instance_attempt_dirs(run_root, "job_poc_generation"):
                out_d = adir / "out"
                if out_d.is_dir():
                    for jf in sorted(out_d.rglob("*.json"))[:24]:
                        loaded = _read_json_safe(run_root, jf)
                        if loaded and (
                            str(loaded.get("schema") or "").startswith("appsec-review/poc-generation")
                            or "candidates" in loaded
                        ):
                            poc_doc = loaded
                            break

    if isinstance(poc_doc, Mapping):
        counts_map = _as_map(poc_doc.get("counts"))
        by_st = _as_map(counts_map.get("by_status"))
        raw_cands = poc_doc.get("candidates")
        cands: Sequence[Any] | None = raw_cands if isinstance(raw_cands, Sequence) else None
        compile_verified_cnt = _nonneg_int(by_st.get("compile_verified"))
        if compile_verified_cnt is not None:
            stages["poc_compiled"] = compile_verified_cnt
        elif cands is not None:
            stages["poc_compiled"] = sum(
                1 for c in cands if isinstance(c, Mapping) and c.get("status") == "compile_verified"
            )
        if cands is not None:
            sbx_executed = 0
            sbx_repro = 0
            for c in cands:
                if not isinstance(c, Mapping):
                    continue
                sbx = c.get("sandbox_execution")
                if isinstance(sbx, Mapping) and sbx.get("status") not in {
                    None,
                    "not_executed",
                    "disabled",
                    "policy_denied",
                }:
                    sbx_executed += 1
                    if sbx.get("crash_reproduced") is True:
                        sbx_repro += 1
                elif isinstance(c.get("crash_reproduced"), bool) and c.get("sandbox_status") not in {None, "disabled"}:
                    sbx_executed += 1
                    if c.get("crash_reproduced") is True:
                        sbx_repro += 1
            if sbx_executed > 0:
                sub_metrics["poc_sandbox_reproduced"] = sbx_repro

    #Also inspect standalone sandbox receipts under job_poc_generation if sub-metric still None
    if sub_metrics["poc_sandbox_reproduced"] is None:
        sbx_docs = _find_job_json_files(run_root, "job_poc_generation", "sandbox-execution.json")
        executed_sbx = [
            d for d in sbx_docs
            if d.get("status") not in {None, "not_executed", "disabled", "policy_denied"}
        ]
        if executed_sbx:
            sub_metrics["poc_sandbox_reproduced"] = sum(
                1 for d in executed_sbx if d.get("crash_reproduced") is True
            )

    # Stage 9: Remediation planning (`job_remediation_planning`)
    rem_plan_doc = _load_accepted_producer_artifact(run_root, "job_remediation_planning")
    if rem_plan_doc is None:
        for cand_name in ("remediation-planning.json", "summary.json", "job_remediation_planning.json"):
            found = _find_job_json_files(run_root, "job_remediation_planning", cand_name)
            if found:
                rem_plan_doc = found[-1]
                break
        if rem_plan_doc is None:
            for _inst, adir, _sdoc in _instance_attempt_dirs(run_root, "job_remediation_planning"):
                out_d = adir / "out"
                if out_d.is_dir():
                    for jf in sorted(out_d.rglob("*.json"))[:24]:
                        loaded = _read_json_safe(run_root, jf)
                        if loaded and str(loaded.get("schema") or "").startswith("appsec-review/remediation-planning"):
                            rem_plan_doc = loaded
                            break

    if isinstance(rem_plan_doc, Mapping):
        raw_plan_items = rem_plan_doc.get("items")
        items: Sequence[Any] | None = raw_plan_items if isinstance(raw_plan_items, Sequence) else None
        counts_map = _as_map(rem_plan_doc.get("counts"))
        by_st = _as_map(counts_map.get("by_status"))
        prop_cnt = _nonneg_int(by_st.get("proposal_generated"))
        if prop_cnt is not None:
            stages["remediation_generated"] = prop_cnt
        elif items is not None:
            stages["remediation_generated"] = sum(
                1 for it in items if isinstance(it, Mapping) and it.get("status") == "proposal_generated"
            )
        capped_cnt = _nonneg_int(by_st.get("capped"))
        if capped_cnt is not None:
            capped_remediation = capped_cnt
        elif items is not None:
            capped_remediation = sum(
                1 for it in items if isinstance(it, Mapping) and it.get("status") == "capped"
            )
        ranking = rem_plan_doc.get("priority_ranking")
        if capped_remediation is None and isinstance(ranking, Mapping):
            capped_remediation = _nonneg_int(ranking.get("capped_count"))

    # Stage 10: Remediation validation (`job_remediation_validation`)
    rem_val_doc = _load_accepted_producer_artifact(run_root, "job_remediation_validation")
    if rem_val_doc is None:
        for cand_name in (
            "remediation-validation-summary.json",
            "remediation-validation.json",
            "summary.json",
            "job_remediation_validation.json",
        ):
            found = _find_job_json_files(run_root, "job_remediation_validation", cand_name)
            if found:
                rem_val_doc = found[-1]
                break
        if rem_val_doc is None:
            for _inst, adir, _sdoc in _instance_attempt_dirs(run_root, "job_remediation_validation"):
                out_d = adir / "out"
                if out_d.is_dir():
                    for jf in sorted(out_d.rglob("*.json"))[:24]:
                        loaded = _read_json_safe(run_root, jf)
                        if loaded and str(loaded.get("schema") or "").startswith("appsec-review/remediation-validation"):
                            if "items" in loaded:
                                rem_val_doc = loaded
                                break

    if isinstance(rem_val_doc, Mapping):
        raw_val_items = rem_val_doc.get("items")
        val_items: Sequence[Any] | None = raw_val_items if isinstance(raw_val_items, Sequence) else None
        counts_map = _as_map(rem_val_doc.get("counts"))
        by_st = _as_map(counts_map.get("by_status"))
        if by_st:
            stages["remediation_validated"] = sum(
                _nonneg_int(by_st.get(st)) or 0 for st in _VALIDATED_REMEDIATION_STATUSES
            )
        elif val_items is not None:
            stages["remediation_validated"] = sum(
                1
                for it in val_items
                if isinstance(it, Mapping) and str(it.get("status") or "") in _VALIDATED_REMEDIATION_STATUSES
            )
        if val_items is not None:
            repro_checked = 0
            repro_stopped = 0
            for it in val_items:
                if not isinstance(it, Mapping):
                    continue
                if isinstance(it.get("patch_stops_repro"), bool) and it.get("sandbox_repro_status") not in {
                    None,
                    "unavailable",
                    "not_executed",
                }:
                    repro_checked += 1
                    if it["patch_stops_repro"] is True:
                        repro_stopped += 1
            if repro_checked > 0:
                sub_metrics["remediation_patch_stops_repro"] = repro_stopped

    if sub_metrics["remediation_patch_stops_repro"] is None:
        repro_docs = _find_job_json_files(
            run_root, "job_remediation_validation", "sandbox-repro-validation.json"
        )
        executed_repros = [
            d for d in repro_docs
            if d.get("status") not in {None, "unavailable", "not_executed", "disabled"}
        ]
        if executed_repros:
            sub_metrics["remediation_patch_stops_repro"] = sum(
                1 for d in executed_repros if d.get("patch_stops_repro") is True
            )

    # Supplement downstream stages from final_report if producer artifacts were not directly present
    if isinstance(final_report, Mapping):
        report_only = compute_report_funnel(final_report)
        for st_key in ("poc_compiled", "remediation_generated", "remediation_validated"):
            if stages[st_key] is None and report_only["stages"].get(st_key) is not None:
                stages[st_key] = report_only["stages"][st_key]
        if capped_remediation is None:
            capped_remediation = report_only["truncation_and_exclusions"].get("capped_remediation_candidates")

    timing = _compute_timing_section(run_root, events, dependencies)
    review_events = _collect_events(run_root, _MODEL_CALL, _PACKAGE_SETTLED, _CHAINS_COMPOSED) or {}
    model_calls = review_events.get(_MODEL_CALL, [])
    costs = estimate_model_costs(
        model_calls,
        confirmed_findings=stages["confirmed_findings"],
        price_overrides=price_overrides,
    )
    costs["inference_lanes"] = inference_lane_costs(model_calls, price_overrides=price_overrides)
    costs["inference_findings"] = inference_findings_so_far(
        review_events.get(_PACKAGE_SETTLED, []), review_events.get(_CHAINS_COMPOSED, []))
    stage_rows, conversions = _build_conversions_and_rows(stages, sub_metrics)

    truncation_and_exclusions: dict[str, Any] = {
        "profile": profile,
        "club_enabled": club_enabled,
        "judge_mode": judge_mode,
        "skipped_medium_leads": skipped_medium,
        "skipped_low_leads": skipped_low,
        "skipped_severity_policy_total": skipped_sev_policy,
        "excluded_observations_total": excluded_obs_total,
        "truncated_packages_count": truncated_pkgs,
        "capped_remediation_candidates": capped_remediation,
        "has_truncations_or_skips": False,
    }
    truncation_and_exclusions["has_truncations_or_skips"] = _compute_has_truncations_or_skips(
        truncation_and_exclusions
    )

    return {
        "schema": SCHEMA,
        "run_id": label(run_root.name) if run_root.name else None,
        "build_mode": build_mode,
        "context_condition": context_condition,
        "timing": timing,
        "costs": costs,
        "scanner_matrix": scanner_matrix,
        "stages": stages,
        "stage_rows": stage_rows,
        "sub_metrics": sub_metrics,
        "conversions": conversions,
        "truncation_and_exclusions": truncation_and_exclusions,
    }


def compute_report_funnel(
    report: Mapping[str, Any],
    *,
    run_funnel: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Pure, deterministic funnel projection over ``final-report.json`` and optional ``run_funnel``.

    Performs zero clock or filesystem reads so report Markdown and HTML remain byte-identical.
    """
    base_stages: dict[str, int | None] = dict.fromkeys(FUNNEL_STAGE_ORDER, None)
    base_sub: dict[str, int | None] = {
        "poc_sandbox_reproduced": None,
        "remediation_patch_stops_repro": None,
    }
    if isinstance(run_funnel, Mapping):
        rf_stages = run_funnel.get("stages")
        if isinstance(rf_stages, Mapping):
            for k in FUNNEL_STAGE_ORDER:
                val = _nonneg_int(rf_stages.get(k))
                if val is not None:
                    base_stages[k] = val
        rf_sub = run_funnel.get("sub_metrics")
        if isinstance(rf_sub, Mapping):
            for k in base_sub:
                val = _nonneg_int(rf_sub.get(k))
                if val is not None:
                    base_sub[k] = val

    summary = _as_map(report.get("summary"))
    accounting = _as_map(summary.get("accounting"))
    raw_report_lanes = accounting.get("lanes")
    lanes: Sequence[Any] = raw_report_lanes if isinstance(raw_report_lanes, Sequence) else ()

    if base_stages["review_packages"] is None and lanes:
        base_stages["review_packages"] = sum(
            _nonneg_int(ln.get("packages_expected")) or 0
            for ln in lanes
            if isinstance(ln, Mapping)
        )

    cbs = _as_map(accounting.get("claims_by_state"))
    c_tot = _nonneg_int(accounting.get("claims_total"))
    if c_tot is not None:
        dup_c = _nonneg_int(cbs.get("duplicate")) or 0
        base_stages["analyzed_claims"] = max(0, c_tot - dup_c)

    pkg_counts = _as_map(summary.get("package_counts"))
    pkg_total = _nonneg_int(pkg_counts.get("total"))
    if pkg_total is not None:
        base_stages["verified_claims"] = pkg_total
    elif any(k in report for k in ("findings", "verification_backlog", "withheld")):
        base_stages["verified_claims"] = (
            len(report.get("findings") or ())
            + len(report.get("verification_backlog") or ())
            + len(report.get("withheld") or ())
        )
    elif cbs:
        base_stages["verified_claims"] = (
            (_nonneg_int(cbs.get("confirmed")) or 0) + (_nonneg_int(cbs.get("supported")) or 0)
        )

    raw_findings = report.get("findings")
    pkg_pub = _nonneg_int(pkg_counts.get("publishable"))
    if isinstance(raw_findings, Sequence) and not isinstance(raw_findings, (str, bytes)):
        base_stages["confirmed_findings"] = len(raw_findings)
    elif pkg_pub is not None:
        base_stages["confirmed_findings"] = pkg_pub

    capabilities = _as_map(report.get("capabilities"))

    def _cap_ran(cap_name: str, section_obj: Mapping[str, Any]) -> bool:
        cap = capabilities.get(cap_name)
        if isinstance(cap, Mapping):
            if cap.get("available") is True or cap.get("handoff") is not None:
                return True
            if str(cap.get("disposition") or "") in {"available", "ran", "succeeded", "completed_with_gaps"}:
                return True
        if section_obj.get("poc_handoff") is not None:
            return True
        if section_obj.get("status") == "available":
            return True
        sec_items = section_obj.get("items")
        return isinstance(sec_items, Sequence) and not isinstance(sec_items, (str, bytes)) and len(sec_items) > 0

    poc_sec = _as_map(report.get("poc_outcomes"))
    poc_sec_items = poc_sec.get("items")
    if _cap_ran("poc_generation", poc_sec) and isinstance(poc_sec_items, Sequence):
        base_stages["poc_compiled"] = sum(
            1 for it in poc_sec_items if isinstance(it, Mapping) and it.get("status") == "compile_verified"
        )

    rem_plan_sec = _as_map(report.get("remediation_planning"))
    capped_rem_from_report: int | None = None
    rem_plan_items = rem_plan_sec.get("items")
    if _cap_ran("remediation_planning", rem_plan_sec) and isinstance(rem_plan_items, Sequence):
        plan_items = [it for it in rem_plan_items if isinstance(it, Mapping)]
        base_stages["remediation_generated"] = sum(
            1 for it in plan_items if it.get("status") == "proposal_generated"
        )
        capped_rem_from_report = sum(1 for it in plan_items if it.get("status") == "capped")
    cap_rp = capabilities.get("remediation_planning")
    if isinstance(cap_rp, Mapping) and _nonneg_int(cap_rp.get("omitted_count")) is not None:
        omitted_rp = int(cap_rp["omitted_count"])
        if capped_rem_from_report is None or omitted_rp > capped_rem_from_report:
            capped_rem_from_report = omitted_rp

    rem_val_sec = _as_map(report.get("remediation_validation"))
    rem_val_items = rem_val_sec.get("items")
    if _cap_ran("remediation_validation", rem_val_sec) and isinstance(rem_val_items, Sequence):
        base_stages["remediation_validated"] = sum(
            1
            for it in rem_val_items
            if isinstance(it, Mapping) and str(it.get("status") or "") in _VALIDATED_REMEDIATION_STATUSES
        )

    # Timing & Costs from run_funnel when supplied, else deterministic empty/unknown skeleton
    rf_timing = (run_funnel or {}).get("timing") if isinstance(run_funnel, Mapping) else None
    if isinstance(rf_timing, Mapping):
        timing = {
            "total_wall_clock_seconds": _nonneg_float(rf_timing.get("total_wall_clock_seconds")),
            "critical_path_seconds": _nonneg_float(rf_timing.get("critical_path_seconds")),
            "critical_path_jobs": [str(j) for j in (rf_timing.get("critical_path_jobs") or ())],
            "jobs": [dict(row) for row in (rf_timing.get("jobs") or ()) if isinstance(row, Mapping)],
        }
    else:
        timing = {
            "total_wall_clock_seconds": None,
            "critical_path_seconds": None,
            "critical_path_jobs": [],
            "jobs": [],
        }

    rf_costs = (run_funnel or {}).get("costs") if isinstance(run_funnel, Mapping) else None
    confirmed_cnt = base_stages["confirmed_findings"]
    if isinstance(rf_costs, Mapping):
        est_usd = _nonneg_float(rf_costs.get("estimated_usd_cost"))
        if est_usd is None and not rf_costs.get("unpriced_models"):
            est_usd = 0.0
        costs = {
            "cost_basis": COST_BASIS,
            "rate_card_version": str(rf_costs.get("rate_card_version") or RATE_CARD_VERSION),
            "dispatched_calls": _nonneg_int(rf_costs.get("dispatched_calls")) or 0,
            "reused_calls": _nonneg_int(rf_costs.get("reused_calls")) or 0,
            "input_tokens": _nonneg_int(rf_costs.get("input_tokens")) or 0,
            "output_tokens": _nonneg_int(rf_costs.get("output_tokens")) or 0,
            "cache_tokens": _nonneg_int(rf_costs.get("cache_tokens")) or 0,
            "cache_write_tokens": _nonneg_int(rf_costs.get("cache_write_tokens")) or 0,
            "estimated_usd_cost": None if est_usd is None else round(est_usd, 6),
            "confirmed_findings": confirmed_cnt,
            "cost_per_confirmed_finding": (
                round(est_usd / confirmed_cnt, 4)
                if est_usd is not None and confirmed_cnt is not None and confirmed_cnt > 0
                else None
            ),
            "unpriced_models": sorted(str(m) for m in (rf_costs.get("unpriced_models") or ())),
            "pricing_complete": bool(rf_costs.get("pricing_complete", True)),
            "missing_usage_calls": _nonneg_int(rf_costs.get("missing_usage_calls")) or 0,
            "by_model": [dict(r) for r in (rf_costs.get("by_model") or ()) if isinstance(r, Mapping)],
            "by_job": [dict(r) for r in (rf_costs.get("by_job") or ()) if isinstance(r, Mapping)],
        }
    else:
        costs = {
            "cost_basis": COST_BASIS,
            "rate_card_version": RATE_CARD_VERSION,
            "dispatched_calls": 0,
            "reused_calls": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "cache_tokens": 0,
            "cache_write_tokens": 0,
            "estimated_usd_cost": 0.0,
            "confirmed_findings": confirmed_cnt,
            "cost_per_confirmed_finding": None,
            "unpriced_models": [],
            # No call log was supplied, so nothing is known about the cost: zero here is not a measurement.
            "pricing_complete": False,
            "missing_usage_calls": 0,
            "by_model": [],
            "by_job": [],
        }

    rf_scanners = (run_funnel or {}).get("scanner_matrix") if isinstance(run_funnel, Mapping) else None
    if isinstance(rf_scanners, Sequence) and not isinstance(rf_scanners, (str, bytes)):
        scanner_matrix = [dict(r) for r in rf_scanners if isinstance(r, Mapping)]
    else:
        scanner_matrix = []

    rf_trunc = (
        (run_funnel or {}).get("truncation_and_exclusions")
        if isinstance(run_funnel, Mapping)
        else None
    )
    rf_trunc_map = rf_trunc if isinstance(rf_trunc, Mapping) else {}
    prov_prof = ((report.get("provenance") or {}).get("configuration_profile") or {})
    prof_name = (
        label(prov_prof["name"])
        if isinstance(prov_prof, Mapping) and isinstance(prov_prof.get("name"), str)
        else rf_trunc_map.get("profile")
    )
    gapped_lane_pkgs = (
        sum(_nonneg_int(ln.get("gapped_packages")) or 0 for ln in lanes if isinstance(ln, Mapping))
        if lanes
        else None
    )
    trunc_pkgs = (
        _nonneg_int(rf_trunc_map.get("truncated_packages_count"))
        if rf_trunc_map.get("truncated_packages_count") is not None
        else gapped_lane_pkgs
    )
    capped_rem = (
        capped_rem_from_report
        if capped_rem_from_report is not None
        else _nonneg_int(rf_trunc_map.get("capped_remediation_candidates"))
    )

    truncation_and_exclusions: dict[str, Any] = {
        "profile": prof_name if isinstance(prof_name, str) else None,
        "club_enabled": rf_trunc_map.get("club_enabled") if isinstance(rf_trunc_map.get("club_enabled"), bool) else None,
        "judge_mode": rf_trunc_map.get("judge_mode") if isinstance(rf_trunc_map.get("judge_mode"), str) else None,
        "skipped_medium_leads": _nonneg_int(rf_trunc_map.get("skipped_medium_leads")),
        "skipped_low_leads": _nonneg_int(rf_trunc_map.get("skipped_low_leads")),
        "skipped_severity_policy_total": _nonneg_int(rf_trunc_map.get("skipped_severity_policy_total")),
        "excluded_observations_total": _nonneg_int(rf_trunc_map.get("excluded_observations_total")),
        "truncated_packages_count": trunc_pkgs,
        "capped_remediation_candidates": capped_rem,
        "has_truncations_or_skips": False,
    }
    truncation_and_exclusions["has_truncations_or_skips"] = _compute_has_truncations_or_skips(
        truncation_and_exclusions
    )

    stage_rows, conversions = _build_conversions_and_rows(base_stages, base_sub)
    run_id_val = report.get("run_id") or ((run_funnel or {}).get("run_id") if isinstance(run_funnel, Mapping) else None)
    rf_bmode = (run_funnel or {}).get("build_mode") if isinstance(run_funnel, Mapping) else None
    if rf_bmode in {"enabled", "disabled"}:
        rep_build_mode = str(rf_bmode)
    elif isinstance(prof_name, str) and prof_name.endswith("-no-build"):
        rep_build_mode = "disabled"
    else:
        rep_build_mode = "enabled"
    rep_context_condition = "source_only" if rep_build_mode == "disabled" else "build_context"

    return {
        "schema": SCHEMA,
        "run_id": label(run_id_val) if isinstance(run_id_val, str) and run_id_val else None,
        "build_mode": rep_build_mode,
        "context_condition": rep_context_condition,
        "timing": timing,
        "costs": costs,
        "scanner_matrix": scanner_matrix,
        "stages": base_stages,
        "stage_rows": stage_rows,
        "sub_metrics": base_sub,
        "conversions": conversions,
        "truncation_and_exclusions": truncation_and_exclusions,
    }


def render_funnel_markdown_section(funnel: Mapping[str, Any]) -> list[str]:
    """Render a deterministic Markdown section for the 10-stage funnel, truncations, costs, and critical path."""
    def _fmt_int(val: Any) -> str:
        return "N/A" if val is None or isinstance(val, bool) else str(int(val))

    def _fmt_pct(ratio: Any) -> str:
        if ratio is None or isinstance(ratio, bool) or not isinstance(ratio, (int, float)):
            return "N/A"
        return f"{ratio * 100.0:.1f}%"

    lines: list[str] = ["## Pipeline Effectiveness Funnel", ""]

    bmode = str(funnel.get("build_mode") or "enabled")
    ccond = str(funnel.get("context_condition") or ("source_only" if bmode == "disabled" else "build_context"))
    trunc = funnel.get("truncation_and_exclusions")
    if isinstance(trunc, Mapping):
        prof = trunc.get("profile") or "N/A"
        club = "enabled" if trunc.get("club_enabled") is True else (
            "disabled" if trunc.get("club_enabled") is False else "N/A"
        )
        jmode = trunc.get("judge_mode") or "N/A"
        if trunc.get("has_truncations_or_skips"):
            parts = [
                f"profile `{prof}`",
                f"build mode `{bmode}` (`{ccond}`)",
                f"Independent Review Club `{club}`",
                f"judge mode `{jmode}`",
                f"skipped medium leads `{_fmt_int(trunc.get('skipped_medium_leads'))}`",
                f"skipped low leads `{_fmt_int(trunc.get('skipped_low_leads'))}`",
                f"left out by severity policy or first check `{_fmt_int(trunc.get('skipped_severity_policy_total'))}`",
                f"out-of-scope exclusions `{_fmt_int(trunc.get('excluded_observations_total'))}`",
                f"truncated packages `{_fmt_int(trunc.get('truncated_packages_count'))}`",
                f"capped remediation candidates `{_fmt_int(trunc.get('capped_remediation_candidates'))}`",
            ]
            lines.append("> **Truncation / Triage Scope Notice**: " + "; ".join(parts) + ".")
            lines.append("")
        else:
            lines.append(
                f"Scope configuration: profile `{prof}`, build mode `{bmode}` (`{ccond}`), "
                f"Independent Review Club `{club}`, judge mode `{jmode}`; no truncations or policy skips recorded."
            )
            lines.append("")

    # 10-stage table
    lines.extend([
        "| # | Stage | Count | Step Retention | Sub-Metrics / Notes |",
        "| --- | --- | --- | --- | --- |",
    ])
    stage_rows = funnel.get("stage_rows")
    stages_map = _as_map(funnel.get("stages"))
    sub_map = _as_map(funnel.get("sub_metrics"))
    if not isinstance(stage_rows, Sequence) or isinstance(stage_rows, (str, bytes)) or not stage_rows:
        stage_rows, _ = _build_conversions_and_rows(stages_map, sub_map)

    for row in stage_rows:
        if not isinstance(row, Mapping):
            continue
        idx = row.get("index", "")
        st_key = str(row.get("stage") or "")
        cnt = row.get("count")
        ret = "-" if idx == 1 else _fmt_pct(row.get("retention_from_previous"))
        note = "-"
        sub = row.get("sub_metric")
        if isinstance(sub, Mapping) and sub.get("name"):
            sub_cnt = sub.get("count")
            note = f"`{sub['name']}`: {_fmt_int(sub_cnt)}"
        elif cnt is None:
            note = "stage not run or artifact unavailable"
        lines.append(f"| {idx} | `{st_key}` | {_fmt_int(cnt)} | {ret} | {note} |")
    lines.append("")

    # Scanner execution matrix summary
    scanners = funnel.get("scanner_matrix")
    if isinstance(scanners, Sequence) and not isinstance(scanners, (str, bytes)) and scanners:
        status_counts = Counter(
            str(s.get("status") or "unknown") for s in scanners if isinstance(s, Mapping)
        )
        lines.append(
            "Scanner matrix: "
            + ", ".join(f"`{k}`={v}" for k, v in sorted(status_counts.items()))
            + "."
        )
        lines.extend([
            "",
            "| Scanner | Job | Status | Raw Findings | Gaps | Detail |",
            "| --- | --- | --- | --- | --- | --- |",
        ])
        for sc in scanners:
            if not isinstance(sc, Mapping):
                continue
            det = str(sc.get("detail") or "-").replace("|", "\\|")
            lines.append(
                f"| `{sc.get('scanner', '')}` | `{sc.get('job_id', '')}` | `{sc.get('status', '')}` "
                f"| {_fmt_int(sc.get('raw_findings'))} | {_fmt_int(sc.get('gap_count'))} | {det} |"
            )
        lines.append("")

    # Cost summary
    costs = funnel.get("costs")
    if isinstance(costs, Mapping):
        usd = costs.get("estimated_usd_cost")
        unpriced = costs.get("unpriced_models") or ()
        usd_str = (f"${float(usd):.4f}" if isinstance(usd, (int, float)) and not isinstance(usd, bool)
                   else "no price" if unpriced else "N/A")
        cpf = costs.get("cost_per_confirmed_finding")
        cpf_str = f"${float(cpf):.4f}" if isinstance(cpf, (int, float)) and not isinstance(cpf, bool) else "N/A"
        unpriced_note = f"; unpriced models: `{', '.join(str(m) for m in unpriced)}`" if unpriced else ""
        lines.append(
            f"Estimated model cost (`{costs.get('cost_basis', COST_BASIS)}`): "
            f"{usd_str} across {_fmt_int(costs.get('dispatched_calls'))} dispatched calls "
            f"({_fmt_int(costs.get('input_tokens'))} in / {_fmt_int(costs.get('output_tokens'))} out / "
            f"{_fmt_int(costs.get('cache_tokens'))} cache / "
            f"{_fmt_int(costs.get('cache_write_tokens'))} cache write tokens); "
            f"cost per confirmed finding: {cpf_str}{unpriced_note}."
        )
        lines.append("")

    # Critical-path & wall-clock summary
    timing = funnel.get("timing")
    if isinstance(timing, Mapping):
        wall_s = timing.get("total_wall_clock_seconds")
        crit_s = timing.get("critical_path_seconds")
        crit_jobs = timing.get("critical_path_jobs") or ()
        wall_str = f"{float(wall_s):.1f}s" if isinstance(wall_s, (int, float)) and not isinstance(wall_s, bool) else "N/A"
        crit_str = f"{float(crit_s):.1f}s" if isinstance(crit_s, (int, float)) and not isinstance(crit_s, bool) else "N/A"
        path_chain = " -> ".join(f"`{j}`" for j in crit_jobs) if crit_jobs else "N/A"
        lines.append(
            f"Execution timing: total wall-clock {wall_str}; critical path {crit_str} ({path_chain})."
        )
        lines.append("")

    return lines


__all__ = [
    "COST_BASIS",
    "DEFAULT_MODEL_RATES_USD_PER_MILLION",
    "FUNNEL_STAGE_ORDER",
    "INFERENCE_LANES",
    "RATE_CARD_VERSION",
    "SCANNER_JOBS",
    "SCHEMA",
    "STAGE_LABELS",
    "compute_critical_path",
    "compute_report_funnel",
    "compute_run_funnel",
    "estimate_model_costs",
    "inference_findings_so_far",
    "inference_lane_costs",
    "is_non_scanner_tool_id",
    "render_funnel_markdown_section",
    "run_model_costs",
    "scanner_owner_job",
]
