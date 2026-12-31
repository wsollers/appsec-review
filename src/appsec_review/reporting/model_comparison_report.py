"""Target-grouped Model-vs-Model telemetry, call-speed, concurrency, and efficacy comparison report."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from datetime import datetime
import hashlib
import json
import math
from pathlib import Path
import re
import shutil
from typing import Any

from appsec_review.container_runtime.executor import ContainerExecutor
from appsec_review.jobs.verifier_results_view import (
    UNCHECKED_LIST,
    UNCHECKED_NOTE,
    UNCHECKED_TITLE,
    published,
    unchecked_rows,
)
from appsec_review.observability.findings import contracts, history, stability
from appsec_review.observability.findings.contracts import is_published
from appsec_review.observability.findings.target_identity import (
    ResolvedTargetIdentity,
    normalize_target_id,
)
from appsec_review.reporting.digest import field, table
from appsec_review.reporting.model import (
    Bar,
    BarChart,
    Box,
    Document,
    Field,
    Fields,
    Heading,
    Note,
    Para,
    Stat,
    Stats,
)
from appsec_review.reporting.smoke_effectiveness import (
    ExecutorFactory,
    render_latex_pdf_with_receipt,
)
from appsec_review.reporting.text import clean
from appsec_review.reporting.tokens import BoxKind, Limits
from appsec_review.reporting.unchecked_claims import claim_facts
from appsec_review.review.independent_club import (
    COHORT_ACCOUNTING_SCHEMA as INDEPENDENT_CLUB_ACCOUNTING_SCHEMA,
    HANDOFF_SCHEMA as INDEPENDENT_CLUB_HANDOFF_SCHEMA,
    JOB_ID as INDEPENDENT_CLUB_JOB,
)
from appsec_review.review.risk_exceptions import TrackerExceptions
from appsec_review.review.verifier_models import UNCHECKED
from appsec_review.storage import atomic_bytes, canonical_json

LIMITS = Limits(text_chars=1200, value_chars=220, rows=128, ids=32)

SCHEMA = "appsec-review/model-comparison-report/1"
RECEIPT_SCHEMA = "appsec-review/model-comparison-receipt/1"
TELEMETRY_RECORD_SCHEMA = "appsec-review/run-model-telemetry/1"
RENDERER = "appsec_review.reporting.model_comparison_report/1"
OUTPUT_DIRECTORY = Path("data") / "efficacy"

JSON_NAME = "model-comparison-report.json"
MD_NAME = "model-comparison-report.md"
TEX_NAME = "model-comparison-report.tex"
PDF_NAME = "model-comparison-report.pdf"
LOG_NAME = "model-comparison-report.latex.log"
PDFINFO_NAME = "model-comparison-report.pdfinfo.txt"
RECEIPT_NAME = "model-comparison-report.receipt.json"

LATEST_JSON_NAME = "latest-model-comparison.json"
LATEST_MD_NAME = "latest-model-comparison.md"
TELEMETRY_SUBDIR = "model-telemetry"

_MAX_JSON_BYTES = 67_108_864
_MAX_LOG_BYTES = 268_435_456

CORE_INFERENCE_ROLES: tuple[str, ...] = (
    "hypothesis_hunter",
    "red_team_analyst",
    "blue_team_refuter",
    "independent_verifier",
    "adjudication_judge",
    "hunt_planner",
    "lead_triager",
    "club_team_lead",
    "club_outside_in_reviewer",
    "club_inside_out_reviewer",
    "club_blue_challenger",
)

DISPLAY_ROLE_ORDER: tuple[tuple[str, str], ...] = (
    ("job_inference_security_review", "lead_triager"),
    ("job_inference_security_review", "hunt_planner"),
    ("job_inference_security_review", "hypothesis_hunter"),
    ("job_inference_security_review", "red_team_analyst"),
    ("job_inference_security_review", "blue_team_refuter"),
    ("job_inference_security_review", "independent_verifier"),
    ("job_inference_security_review", "adjudication_judge"),
    ("job_independent_review_club", "club_team_lead"),
    ("job_independent_review_club", "club_outside_in_reviewer"),
    ("job_independent_review_club", "club_inside_out_reviewer"),
    ("job_independent_review_club", "club_blue_challenger"),
    ("job_owasp_control_assessment", "control_assessor"),
    ("job_owasp_control_assessment", "independent_reviewer"),
    ("job_poc_generation", "poc_writer"),
    ("job_remediation_planning", "remediation_writer"),
    ("job_remediation_validation", "remediation_reviewer"),
    ("job_dependency_intelligence", "native_sbom_investigator"),
    ("job_dependency_intelligence", "native_dependency_resolver"),
)

_CORE_INFERENCE_JOBS = frozenset({"job_inference_security_review", INDEPENDENT_CLUB_JOB})


def _read_bounded_json(path: Path) -> Any | None:
    try:
        if not path.is_file() or path.is_symlink() or path.stat().st_size > _MAX_JSON_BYTES:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _read_verified_json(run_root: Path, rel_path: Any, expected_sha256: Any) -> Mapping[str, Any] | None:
    if not isinstance(rel_path, str) or not rel_path or not isinstance(expected_sha256, str) or not expected_sha256:
        return None
    root = run_root.resolve()
    candidate = root / rel_path
    try:
        if candidate.is_symlink():
            return None
        resolved = candidate.resolve()
        if root not in resolved.parents or not resolved.is_file() or resolved.stat().st_size > _MAX_JSON_BYTES:
            return None
        raw = resolved.read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected_sha256:
            return None
        doc = json.loads(raw.decode("utf-8"))
        return doc if isinstance(doc, Mapping) else None
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def _independent_verifiers(run_root: Path, configured: Sequence[str]) -> dict[str, Any] | None:
    """The configured verifiers and how often they agreed; ``None`` for a run with one verifier."""
    if len(configured) < 2:
        return None
    document = published(run_root)
    if document is None:
        return {"models": list(configured), "decisions": None}
    decisions: Counter[str] = Counter()
    for part in document["counts"].values():
        decisions.update(part)
    unchecked: dict[str, Any] = {}
    if UNCHECKED_LIST in document:
        exceptions = TrackerExceptions.for_run(run_root)
        if exceptions is None or exceptions.findings_decided:
            hidden = frozenset() if exceptions is None else exceptions.hidden
            rows = unchecked_rows(document, left_out=hidden)
            unchecked = {UNCHECKED_LIST: rows}
            decisions[UNCHECKED] -= len(document[UNCHECKED_LIST]) - len(rows)
        else:
            unchecked = {UNCHECKED_LIST: None}      # the final report has not yet decided which findings are accepted risks
    return {"models": list(configured), "decisions": dict(sorted((+decisions).items())), **unchecked}


def _extract_independent_club_accounting(run_root: Path) -> dict[str, Any] | None:
    """Hash-verified deployment-profile metadata from ``job_independent_review_club`` accounting when published."""
    from appsec_review.runtime.artifacts import completed_instances

    acct: Mapping[str, Any] | None = None
    for _, attempt_dir, _ in reversed(completed_instances(run_root, INDEPENDENT_CLUB_JOB)):
        candidates: list[Path] = []
        acct_dir = attempt_dir / "out" / "club_accounting_and_metrics"
        if acct_dir.is_dir():
            candidates.extend(sorted(p for p in acct_dir.glob("*.json") if p.is_file()))
        out_dir = attempt_dir / "out"
        if out_dir.is_dir():
            candidates.extend(sorted(p for p in out_dir.rglob("*.json") if p.is_file() and p not in candidates))
        for candidate in candidates:
            doc = _read_bounded_json(candidate)
            if (
                isinstance(doc, Mapping)
                and doc.get("schema") == INDEPENDENT_CLUB_ACCOUNTING_SCHEMA
                and doc.get("run_id", run_root.name) == run_root.name
            ):
                acct = doc
                break
        if acct is not None:
            break

    if acct is None:
        latest = _read_bounded_json(run_root / "data" / "jobs" / INDEPENDENT_CLUB_JOB / "latest.json")
        if not isinstance(latest, Mapping):
            return None
        handoff = _read_verified_json(run_root, latest.get("handoff_path"), latest.get("handoff_sha256"))
        if (
            handoff is None
            or handoff.get("job_id") != INDEPENDENT_CLUB_JOB
            or handoff.get("status") != "ACCEPTED"
            or handoff.get("attempt_id") != latest.get("attempt_id")
            or handoff.get("run_id", run_root.name) != run_root.name
        ):
            return None
        artifacts = handoff.get("artifacts")
        pinned = (
            {
                str(entry["path"]): str(entry["sha256"])
                for entry in artifacts
                if isinstance(entry, Mapping) and isinstance(entry.get("path"), str) and isinstance(entry.get("sha256"), str)
            }
            if isinstance(artifacts, list)
            else None
        )
        outputs = handoff.get("outputs") if isinstance(handoff.get("outputs"), Mapping) else {}
        pub_unit = outputs.get("publication.publish_handoff") if isinstance(outputs, Mapping) else None
        pub_ref = pub_unit.get("artifact") if isinstance(pub_unit, Mapping) else None
        if not isinstance(pub_ref, Mapping):
            return None
        if pinned is not None and pinned.get(str(pub_ref.get("path"))) != pub_ref.get("sha256"):
            return None
        published = _read_verified_json(run_root, pub_ref.get("path"), pub_ref.get("sha256"))
        if (
            published is None
            or published.get("schema") != INDEPENDENT_CLUB_HANDOFF_SCHEMA
            or published.get("run_id") != run_root.name
        ):
            return None
        acct_ref = published.get("accounting")
        if not isinstance(acct_ref, Mapping):
            return None
        if pinned is not None and pinned.get(str(acct_ref.get("path"))) != acct_ref.get("sha256"):
            return None
        acct = _read_verified_json(run_root, acct_ref.get("path"), acct_ref.get("sha256"))
        if (
            acct is None
            or acct.get("schema") != INDEPENDENT_CLUB_ACCOUNTING_SCHEMA
            or acct.get("run_id") != run_root.name
        ):
            return None

    def _int_opt(val: Any) -> int | None:
        return int(val) if isinstance(val, int) and not isinstance(val, bool) and val >= 0 else None

    teams = _int_opt(acct.get("teams_configured"))
    participants = _int_opt(acct.get("logical_participants_total"))
    deadline_s = _int_opt(acct.get("club_deadline_seconds"))
    inflight = _int_opt(acct.get("max_concurrent_inflight_observed"))
    elapsed_ms = _int_opt(acct.get("club_elapsed_ms"))
    expired = acct.get("deadline_expired") if isinstance(acct.get("deadline_expired"), bool) else None
    sast_blind = acct.get("sast_blind") if isinstance(acct.get("sast_blind"), bool) else None
    props = _int_opt(acct.get("propositions_emitted"))
    vh = _int_opt(acct.get("verifier_handoffs_emitted"))
    label = _club_deployment_tag(teams, participants, deadline_s)

    return {
        "available": True,
        "cohort": str(acct.get("cohort") or "independent_review_club"),
        "teams_configured": teams,
        "logical_participants_total": participants,
        "club_deadline_seconds": deadline_s,
        "max_concurrent_inflight_observed": inflight,
        "club_elapsed_ms": elapsed_ms,
        "deadline_expired": expired,
        "sast_blind": sast_blind,
        "propositions_emitted": props,
        "verifier_handoffs_emitted": vh,
        "deployment_profile_label": label,
    }


def _club_deployment_tuple(
    club_meta: Mapping[str, Any] | None,
) -> tuple[int | None, int | None, int | None] | None:
    if not isinstance(club_meta, Mapping) or club_meta.get("available") is False:
        return None
    teams = club_meta.get("teams_configured")
    parts = club_meta.get("logical_participants_total")
    deadline = club_meta.get("club_deadline_seconds")
    t_val = int(teams) if isinstance(teams, int) and not isinstance(teams, bool) else None
    p_val = int(parts) if isinstance(parts, int) and not isinstance(parts, bool) else None
    d_val = int(deadline) if isinstance(deadline, int) and not isinstance(deadline, bool) else None
    if t_val is None and p_val is None and d_val is None:
        return None
    return (t_val, p_val, d_val)


def _club_limit_text(deadline_seconds: object) -> str:
    return "no total limit" if deadline_seconds == 0 else f"{deadline_seconds}s deadline"


def _club_deployment_tag(
    teams: int | None,
    participants: int | None,
    deadline_seconds: int | None,
) -> str:
    t_txt = f"{teams}t" if teams is not None else "?t"
    p_txt = f"{participants}p" if participants is not None else "?p"
    d_txt = "?s" if deadline_seconds is None else f"{deadline_seconds}s" if deadline_seconds else "nolimit"
    return f"{t_txt}/{p_txt}/{d_txt}"


def _percentile(sorted_vals: Sequence[int], pct: float) -> int | None:
    if not sorted_vals:
        return None
    idx = max(0, min(len(sorted_vals) - 1, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return int(sorted_vals[idx])


def _latency_stats(values_ms: Sequence[int]) -> dict[str, Any]:
    vals = sorted(int(v) for v in values_ms if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0)
    if not vals:
        return {
            "sample_count": 0,
            "p50_ms": None,
            "p95_ms": None,
            "mean_ms": None,
            "min_ms": None,
            "max_ms": None,
            "sum_ms": 0,
        }
    total = sum(vals)
    return {
        "sample_count": len(vals),
        "p50_ms": _percentile(vals, 50.0),
        "p95_ms": _percentile(vals, 95.0),
        "mean_ms": round(total / len(vals), 1),
        "min_ms": vals[0],
        "max_ms": vals[-1],
        "sum_ms": total,
    }


def _normalize_role(role: Any, task_id: Any) -> str:
    raw_role = str(role or "").strip()
    if raw_role and not raw_role.startswith("sha256:"):
        return raw_role
    raw_task = str(task_id or "").strip()
    if raw_task:
        return raw_task
    return raw_role or "unspecified"


def _normalize_status(raw: Any) -> str:
    val = str(raw or "").strip().upper()
    if val in ("SUCCEEDED", "SUCCESS", "OK"):
        return "SUCCEEDED"
    if val in ("TIMED_OUT", "TIMEOUT"):
        return "TIMED_OUT"
    if val in ("FAILED", "FAILURE", "ERROR", "CANCELLED", "CANCELED"):
        return "FAILED"
    if val in ("RUNNING", "STARTED", "IN_PROGRESS"):
        return "RUNNING"
    return val or "UNKNOWN"


def _extract_config_metadata(resolved_cfg: Mapping[str, Any] | None) -> dict[str, Any]:
    cfg = resolved_cfg if isinstance(resolved_cfg, Mapping) else {}
    raw_prof = cfg.get("configuration_profile") if isinstance(cfg.get("configuration_profile"), Mapping) else cfg.get("profile")
    prof = raw_prof if isinstance(raw_prof, Mapping) else {}
    profile_name = str(prof.get("name")).strip() if isinstance(prof.get("name"), str) and prof.get("name") else None
    profile_sha256 = (
        str(prof.get("sha256")).strip() if isinstance(prof.get("sha256"), str) and prof.get("sha256") else None
    )

    jobs_cfg = cfg.get("jobs") if isinstance(cfg.get("jobs"), Mapping) else {}
    slot_tuples: set[tuple[str, str, str | None]] = set()
    for job_doc in jobs_cfg.values():
        if not isinstance(job_doc, Mapping):
            continue
        settings = job_doc.get("settings")
        if not isinstance(settings, Mapping):
            continue
        single_model = settings.get("model")
        if isinstance(single_model, Mapping) and single_model.get("model"):
            slot_tuples.add(
                (
                    str(single_model.get("provider") or "unknown"),
                    str(single_model.get("model")),
                    str(single_model.get("reasoning")) if single_model.get("reasoning") is not None else None,
                )
            )
        models_map = settings.get("models")
        if isinstance(models_map, Mapping):
            for mdoc in models_map.values():
                if isinstance(mdoc, Mapping) and mdoc.get("model"):
                    slot_tuples.add(
                        (
                            str(mdoc.get("provider") or "unknown"),
                            str(mdoc.get("model")),
                            str(mdoc.get("reasoning")) if mdoc.get("reasoning") is not None else None,
                        )
                    )

    isr_settings = (
        jobs_cfg.get("job_inference_security_review", {}).get("settings", {})
        if isinstance(jobs_cfg.get("job_inference_security_review"), Mapping)
        else {}
    )
    if not isinstance(isr_settings, Mapping):
        isr_settings = {}
    isr_models = isr_settings.get("models") if isinstance(isr_settings.get("models"), Mapping) else {}
    isr_default = isr_models.get("default") if isinstance(isr_models.get("default"), Mapping) else {}

    owasp_settings = (
        jobs_cfg.get("job_owasp_control_assessment", {}).get("settings", {})
        if isinstance(jobs_cfg.get("job_owasp_control_assessment"), Mapping)
        else {}
    )
    if not isinstance(owasp_settings, Mapping):
        owasp_settings = {}
    owasp_model = owasp_settings.get("model") if isinstance(owasp_settings.get("model"), Mapping) else {}

    primary_provider = str(isr_default.get("provider")) if isr_default.get("provider") else None
    primary_model = str(isr_default.get("model")) if isr_default.get("model") else None
    primary_reasoning = str(isr_default.get("reasoning")) if isr_default.get("reasoning") is not None else None
    if primary_model is None and slot_tuples:
        first_slot = sorted(slot_tuples, key=lambda item: (item[0], item[1], item[2] or ""))[0]
        primary_provider, primary_model, primary_reasoning = first_slot

    teams = isr_settings.get("teams") if isinstance(isr_settings.get("teams"), Mapping) else {}
    hunting = isr_settings.get("hunting") if isinstance(isr_settings.get("hunting"), Mapping) else {}
    exploration = isr_settings.get("exploration") if isinstance(isr_settings.get("exploration"), Mapping) else {}
    orch = cfg.get("orchestration") if isinstance(cfg.get("orchestration"), Mapping) else {}
    dagster_cfg = orch.get("dagster") if isinstance(orch.get("dagster"), Mapping) else {}
    pools = dagster_cfg.get("pools") if isinstance(dagster_cfg.get("pools"), Mapping) else {}

    sorted_slots = [
        {"provider": p, "model": m, "reasoning": r}
        for p, m, r in sorted(slot_tuples, key=lambda item: (item[0], item[1], item[2] or ""))
    ]

    def _cap_dict(mdoc: Mapping[str, Any]) -> dict[str, int | None]:
        return {
            "max_input_tokens": mdoc.get("max_input_tokens") if isinstance(mdoc.get("max_input_tokens"), int) else None,
            "max_output_tokens": (
                mdoc.get("max_output_tokens") if isinstance(mdoc.get("max_output_tokens"), int) else None
            ),
            "max_turns": mdoc.get("max_turns") if isinstance(mdoc.get("max_turns"), int) else None,
            "timeout_seconds": mdoc.get("timeout_seconds") if isinstance(mdoc.get("timeout_seconds"), int) else None,
        }

    verification = isr_settings.get("verification") if isinstance(isr_settings.get("verification"), Mapping) else {}
    verifiers = [str((isr_models.get(name) or {}).get("model") or name)
                 for name in verification.get("independent_verifiers") or ()]

    return {
        "independent_verifiers": verifiers,
        "profile_name": profile_name,
        "profile_sha256": profile_sha256,
        "primary_provider": primary_provider,
        "primary_model": primary_model,
        "primary_reasoning": primary_reasoning,
        "configured_model_slots": sorted_slots,
        "uniform_model_profile": len(sorted_slots) == 1 if sorted_slots else None,
        "concurrency": {
            "review_teams": teams.get("review_teams") if isinstance(teams.get("review_teams"), int) else None,
            "red_per_team": teams.get("red_per_team") if isinstance(teams.get("red_per_team"), int) else None,
            "blue_per_team": teams.get("blue_per_team") if isinstance(teams.get("blue_per_team"), int) else None,
            "verifier_per_team": (
                teams.get("verifier_per_team") if isinstance(teams.get("verifier_per_team"), int) else None
            ),
            "hunting_agents": hunting.get("agents") if isinstance(hunting.get("agents"), int) else None,
            "exploration_enabled": (
                exploration.get("enabled") if isinstance(exploration.get("enabled"), bool) else None
            ),
            "dagster_max_concurrent": (
                dagster_cfg.get("max_concurrent") if isinstance(dagster_cfg.get("max_concurrent"), int) else None
            ),
            "dagster_pools": {
                k: int(pools[k])
                for k in ("inference_teams", "inference_score", "owasp_validator", "owasp_verification")
                if isinstance(pools.get(k), int)
            },
        },
        "configured_caps": {
            "inference_default": _cap_dict(isr_default),
            "owasp_worker": _cap_dict(owasp_model),
        },
    }


def _scan_pipeline_log_fallback(run_root: Path) -> dict[str, Any] | None:
    """Lightweight single-pass fallback over ``data/logs/pipeline.jsonl`` when ``summary.json`` is absent."""
    log_path = run_root / "data" / "logs" / "pipeline.jsonl"
    try:
        if not log_path.is_file() or log_path.is_symlink() or log_path.stat().st_size > _MAX_LOG_BYTES:
            return None
    except OSError:
        return None

    started_by_inv: dict[str, dict[str, Any]] = {}
    invocations: list[dict[str, Any]] = []
    cyber_rejections = 0
    input_tokens_total = 0
    output_tokens_total = 0
    reasoning_tokens_total = 0
    cache_tokens_total = 0
    cache_write_tokens_total = 0
    job_min_ts: dict[str, int] = {}
    job_max_ts: dict[str, int] = {}
    global_min_ts: int | None = None
    global_max_ts: int | None = None

    def _ts_ms(raw: Any) -> int | None:
        if not isinstance(raw, str) or not raw:
            return None
        try:
            return int(datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp() * 1000)
        except ValueError:
            return None

    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(rec, Mapping):
                    continue
                ts = _ts_ms(rec.get("timestamp"))
                if ts is not None:
                    global_min_ts = ts if global_min_ts is None else min(global_min_ts, ts)
                    global_max_ts = ts if global_max_ts is None else max(global_max_ts, ts)
                job_id = rec.get("job_id")
                if isinstance(job_id, str) and job_id and job_id != "-" and ts is not None:
                    job_min_ts[job_id] = ts if job_id not in job_min_ts else min(job_min_ts[job_id], ts)
                    job_max_ts[job_id] = ts if job_id not in job_max_ts else max(job_max_ts[job_id], ts)

                ev = rec.get("event_type") or rec.get("event")
                details = rec.get("details") if isinstance(rec.get("details"), Mapping) else {}
                if ev == "MODEL_CYBER_FILTER_REJECTED":
                    cyber_rejections += 1
                elif ev == "MODEL_CALL_STARTED":
                    inv_id = details.get("model_invocation_id") or details.get("invocation_id")
                    if isinstance(inv_id, str) and inv_id:
                        started_by_inv[inv_id] = {
                            "job_id": str(rec.get("job_id") or details.get("job_id") or ""),
                            "task_id": rec.get("task_id") or details.get("task_id"),
                            "provider": details.get("provider"),
                            "model": details.get("model"),
                            "role": details.get("role"),
                            "retry_count": details.get("retry_count", 0),
                        }
                elif ev == "MODEL_CALL_COMPLETED":
                    if details.get("reused") is True:
                        continue
                    inv_id = details.get("model_invocation_id") or details.get("invocation_id")
                    start_meta = started_by_inv.pop(inv_id, {}) if isinstance(inv_id, str) else {}
                    usage = details.get("usage") if isinstance(details.get("usage"), Mapping) else {}

                    def _tok(key: str) -> int | None:
                        val = details.get(key)
                        if isinstance(val, int) and not isinstance(val, bool):
                            return val
                        uval = usage.get(key)
                        if isinstance(uval, int) and not isinstance(uval, bool):
                            return uval
                        return None

                    in_t = _tok("input_tokens")
                    out_t = _tok("output_tokens")
                    reas_t = _tok("reasoning_tokens")
                    cache_t = _tok("cache_tokens")
                    cwrite_t = _tok("cache_write_tokens")
                    if in_t is not None:
                        input_tokens_total += in_t
                    if out_t is not None:
                        output_tokens_total += out_t
                    if reas_t is not None:
                        reasoning_tokens_total += reas_t
                    if cache_t is not None:
                        cache_tokens_total += cache_t
                    if cwrite_t is not None:
                        cache_write_tokens_total += cwrite_t

                    dur = details.get("call_latency_ms")
                    if not isinstance(dur, int) or isinstance(dur, bool):
                        d_ms = details.get("duration_ms")
                        if isinstance(d_ms, int) and not isinstance(d_ms, bool):
                            dur = d_ms
                        elif isinstance(rec.get("duration_ms"), int) and not isinstance(rec.get("duration_ms"), bool):
                            dur = rec.get("duration_ms")
                        else:
                            dur = None
                    invocations.append(
                        {
                            "invocation_id": inv_id,
                            "job_id": str(rec.get("job_id") or start_meta.get("job_id") or ""),
                            "task_id": rec.get("task_id") or start_meta.get("task_id"),
                            "provider": details.get("provider") or start_meta.get("provider"),
                            "model": details.get("model") or start_meta.get("model"),
                            "served_provider": details.get("served_provider"), "served_model": details.get("served_model"),
                            "role": details.get("role") or start_meta.get("role"),
                            "terminal_status": details.get("terminal_status") or details.get("status"),
                            "call_latency_ms": dur,
                            "duration_ms": rec.get("duration_ms") if isinstance(rec.get("duration_ms"), int) else dur,
                            "retry_count": (
                                details.get("retry_count")
                                if isinstance(details.get("retry_count"), int)
                                else (
                                    start_meta.get("retry_count")
                                    if isinstance(start_meta.get("retry_count"), int)
                                    else 0
                                )
                            ),
                            "input_tokens": in_t,
                            "output_tokens": out_t,
                            "reasoning_tokens": reas_t,
                            "cache_tokens": cache_t,
                            "cache_write_tokens": cwrite_t,
                        }
                    )
    except OSError:
        return None

    for inv_id, start_meta in started_by_inv.items():
        invocations.append(
            {
                "invocation_id": inv_id,
                "job_id": start_meta.get("job_id") or "",
                "task_id": start_meta.get("task_id"),
                "provider": start_meta.get("provider"),
                "model": start_meta.get("model"),
                "role": start_meta.get("role"),
                "terminal_status": "RUNNING",
                "call_latency_ms": None,
                "duration_ms": None,
                "retry_count": start_meta.get("retry_count") if isinstance(start_meta.get("retry_count"), int) else 0,
                "input_tokens": None,
                "output_tokens": None,
            }
        )

    job_spans = {
        jid: max(0, job_max_ts[jid] - start_ts) for jid, start_ts in job_min_ts.items() if jid in job_max_ts
    }
    wall_ms = (
        max(0, global_max_ts - global_min_ts)
        if global_min_ts is not None and global_max_ts is not None
        else None
    )
    return {
        "source": "pipeline_log_fallback",
        "model_invocations": invocations,
        "event_counts": {"MODEL_CYBER_FILTER_REJECTED": cyber_rejections},
        "model_tokens": {
            "input_tokens": input_tokens_total,
            "output_tokens": output_tokens_total,
            "reasoning_tokens": reasoning_tokens_total,
            "cache_tokens": cache_tokens_total,
            "cache_write_tokens": cache_write_tokens_total,
        },
        "job_family_wall_span_ms": job_spans,
        "wall_time_ms": wall_ms,
        "known_cost_usd": None,
    }


def extract_run_model_telemetry(run_root: Path) -> dict[str, Any]:
    """Extract deterministic model configuration, concurrency, call speed, and reliability telemetry for one run."""
    run = Path(run_root).resolve()
    resolved_cfg = _read_bounded_json(run / "data" / "configuration" / "resolved.json")
    cfg_meta = _extract_config_metadata(resolved_cfg if isinstance(resolved_cfg, Mapping) else None)

    summary_doc = _read_bounded_json(run / "data" / "telemetry" / "summary.json")
    telemetry_source = "none"
    invocations: list[Mapping[str, Any]] = []
    event_counts: Mapping[str, Any] = {}
    model_tokens: Mapping[str, Any] = {}
    job_spans: Mapping[str, Any] = {}
    wall_time_ms: int | None = None
    known_cost_usd: float | None = None

    if isinstance(summary_doc, Mapping) and isinstance(summary_doc.get("model_invocations"), list):
        telemetry_source = "telemetry_summary"
        invocations = [row for row in summary_doc["model_invocations"] if isinstance(row, Mapping)]
        event_counts = summary_doc.get("event_counts") if isinstance(summary_doc.get("event_counts"), Mapping) else {}
        model_tokens = summary_doc.get("model_tokens") if isinstance(summary_doc.get("model_tokens"), Mapping) else {}
        job_spans = (
            summary_doc.get("job_family_wall_span_ms")
            if isinstance(summary_doc.get("job_family_wall_span_ms"), Mapping)
            else {}
        )
        if isinstance(summary_doc.get("wall_time_ms"), int):
            wall_time_ms = summary_doc["wall_time_ms"]
        cp = summary_doc.get("cost_provenance")
        if isinstance(cp, Mapping) and isinstance(cp.get("run"), Mapping):
            ka = cp["run"].get("known_amounts")
            if isinstance(ka, Mapping) and isinstance(ka.get("USD"), (int, float)):
                known_cost_usd = round(float(ka["USD"]), 6)
    else:
        fallback = _scan_pipeline_log_fallback(run)
        if fallback is not None:
            telemetry_source = str(fallback["source"])
            invocations = [row for row in fallback["model_invocations"] if isinstance(row, Mapping)]
            event_counts = fallback["event_counts"]
            model_tokens = fallback["model_tokens"]
            job_spans = fallback["job_family_wall_span_ms"]
            wall_time_ms = fallback["wall_time_ms"]
            known_cost_usd = fallback["known_cost_usd"]

    cyber_dir = run / "data" / "logs" / "cyber-filter-rejections"
    cyber_files = 0
    if cyber_dir.is_dir() and not cyber_dir.is_symlink():
        try:
            cyber_files = sum(1 for p in cyber_dir.iterdir() if p.is_file() and p.suffix == ".json")
        except OSError:
            cyber_files = 0
    cyber_events = event_counts.get("MODEL_CYBER_FILTER_REJECTED")
    cyber_rejections = max(cyber_events if isinstance(cyber_events, int) else 0, cyber_files)

    all_latencies: list[int] = []
    succeeded_latencies: list[int] = []
    inf_all_latencies: list[int] = []
    inf_succeeded_latencies: list[int] = []

    role_buckets: dict[tuple[str, str], dict[str, Any]] = defaultdict(
        lambda: {
            "total_calls": 0,
            "succeeded_calls": 0,
            "timed_out_calls": 0,
            "failed_calls": 0,
            "running_calls": 0,
            "retry_calls": 0,
            "all_latencies": [],
            "succeeded_latencies": [],
            "input_tokens": 0,
            "output_tokens": 0,
        }
    )
    model_buckets: dict[tuple[str, str, str, str], dict[str, Any]] = defaultdict(
        lambda: {
            "total_calls": 0,
            "succeeded_calls": 0,
            "timed_out_calls": 0,
            "failed_calls": 0,
            "running_calls": 0,
            "retry_calls": 0,
            "all_latencies": [],
            "succeeded_latencies": [],
            "input_tokens": 0,
            "output_tokens": 0,
        }
    )

    total_calls = 0
    succeeded_calls = 0
    timed_out_calls = 0
    failed_calls = 0
    running_calls = 0
    retry_calls = 0

    for inv in invocations:
        status = _normalize_status(inv.get("terminal_status") or inv.get("status"))
        job_id = str(inv.get("job_id") or "unspecified")
        role_label = _normalize_role(inv.get("role"), inv.get("task_id"))
        requested = (str(inv.get("provider") or "unknown"), str(inv.get("model") or "unknown"))
        served = (str(inv.get("served_provider") or "unknown"), str(inv.get("served_model") or "unknown"))
        lat = inv.get("call_latency_ms")
        if not isinstance(lat, int):
            lat = inv.get("duration_ms") if isinstance(inv.get("duration_ms"), int) else None
        retries = inv.get("retry_count") if isinstance(inv.get("retry_count"), int) else 0
        in_tok = inv.get("input_tokens") if isinstance(inv.get("input_tokens"), int) else 0
        out_tok = inv.get("output_tokens") if isinstance(inv.get("output_tokens"), int) else 0

        total_calls += 1
        if retries > 0:
            retry_calls += 1
        if status == "SUCCEEDED":
            succeeded_calls += 1
        elif status == "TIMED_OUT":
            timed_out_calls += 1
        elif status == "RUNNING":
            running_calls += 1
        else:
            failed_calls += 1

        if isinstance(lat, int) and lat >= 0 and status != "RUNNING":
            all_latencies.append(lat)
            if status == "SUCCEEDED":
                succeeded_latencies.append(lat)
            if job_id in _CORE_INFERENCE_JOBS:
                inf_all_latencies.append(lat)
                if status == "SUCCEEDED":
                    inf_succeeded_latencies.append(lat)

        for bucket in (role_buckets[(job_id, role_label)], model_buckets[(*requested, *served)]):
            bucket["total_calls"] += 1
            if retries > 0:
                bucket["retry_calls"] += 1
            bucket["input_tokens"] += in_tok
            bucket["output_tokens"] += out_tok
            if status == "SUCCEEDED":
                bucket["succeeded_calls"] += 1
            elif status == "TIMED_OUT":
                bucket["timed_out_calls"] += 1
            elif status == "RUNNING":
                bucket["running_calls"] += 1
            else:
                bucket["failed_calls"] += 1
            if isinstance(lat, int) and lat >= 0 and status != "RUNNING":
                bucket["all_latencies"].append(lat)
                if status == "SUCCEEDED":
                    bucket["succeeded_latencies"].append(lat)

    primary_provider = cfg_meta["primary_provider"]
    primary_model = cfg_meta["primary_model"]
    if primary_model is None and model_buckets:
        requested_counts: dict[tuple[str, str], int] = defaultdict(int)
        for (provider, model, _, _), bucket in model_buckets.items():
            requested_counts[(provider, model)] += bucket["total_calls"]
        primary_provider, primary_model = max(sorted(requested_counts), key=requested_counts.__getitem__)

    order_index = {pair: idx for idx, pair in enumerate(DISPLAY_ROLE_ORDER)}
    by_role_rows: list[dict[str, Any]] = []
    for (job_id, role_label), bucket in sorted(
        role_buckets.items(),
        key=lambda kv: (order_index.get(kv[0], 999), kv[0][0], kv[0][1]),
    ):
        by_role_rows.append(
            {
                "job_id": job_id,
                "role": role_label,
                "total_calls": bucket["total_calls"],
                "succeeded_calls": bucket["succeeded_calls"],
                "timed_out_calls": bucket["timed_out_calls"],
                "failed_calls": bucket["failed_calls"],
                "running_calls": bucket["running_calls"],
                "retry_calls": bucket["retry_calls"],
                "all_latency": _latency_stats(bucket["all_latencies"]),
                "succeeded_latency": _latency_stats(bucket["succeeded_latencies"]),
                "input_tokens": bucket["input_tokens"],
                "output_tokens": bucket["output_tokens"],
            }
        )

    by_model_rows: list[dict[str, Any]] = []
    for (prov, mod, served_provider, served_model), bucket in sorted(model_buckets.items()):
        by_model_rows.append(
            {
                "provider": prov,
                "model": mod,
                "served_provider": served_provider,
                "served_model": served_model,
                "total_calls": bucket["total_calls"],
                "succeeded_calls": bucket["succeeded_calls"],
                "timed_out_calls": bucket["timed_out_calls"],
                "failed_calls": bucket["failed_calls"],
                "running_calls": bucket["running_calls"],
                "retry_calls": bucket["retry_calls"],
                "all_latency": _latency_stats(bucket["all_latencies"]),
                "succeeded_latency": _latency_stats(bucket["succeeded_latencies"]),
                "input_tokens": bucket["input_tokens"],
                "output_tokens": bucket["output_tokens"],
            }
        )

    core_succ_p50s = [
        (row["role"], int(row["succeeded_latency"]["p50_ms"]))
        for row in by_role_rows
        if row["job_id"] in _CORE_INFERENCE_JOBS
        and row["role"] in CORE_INFERENCE_ROLES
        and isinstance(row["succeeded_latency"]["p50_ms"], int)
    ]
    core_role_p50s: list[tuple[str, int]] = core_succ_p50s or [
        (row["role"], int(row["all_latency"]["p50_ms"]))
        for row in by_role_rows
        if row["job_id"] in _CORE_INFERENCE_JOBS
        and row["role"] in CORE_INFERENCE_ROLES
        and isinstance(row["all_latency"]["p50_ms"], int)
    ]

    if core_role_p50s:
        min_role, min_p50 = min(core_role_p50s, key=lambda item: (item[1], item[0]))
        max_role, max_p50 = max(core_role_p50s, key=lambda item: (item[1], item[0]))
        role_p50_range = {
            "min_ms": min_p50,
            "max_ms": max_p50,
            "min_role": min_role,
            "max_role": max_role,
            "roles_sampled": len(core_role_p50s),
        }
    else:
        role_p50_range = {
            "min_ms": None,
            "max_ms": None,
            "min_role": None,
            "max_role": None,
            "roles_sampled": 0,
        }

    completed_denom = succeeded_calls + timed_out_calls + failed_calls
    in_tok_sum = model_tokens.get("input_tokens") if isinstance(model_tokens.get("input_tokens"), int) else None
    out_tok_sum = model_tokens.get("output_tokens") if isinstance(model_tokens.get("output_tokens"), int) else None
    reas_tok_sum = (
        model_tokens.get("reasoning_tokens") if isinstance(model_tokens.get("reasoning_tokens"), int) else None
    )
    cache_tok_sum = model_tokens.get("cache_tokens") if isinstance(model_tokens.get("cache_tokens"), int) else None
    cwrite_tok_sum = (
        model_tokens.get("cache_write_tokens") if isinstance(model_tokens.get("cache_write_tokens"), int) else None
    )
    total_tok_sum = (in_tok_sum + out_tok_sum) if (in_tok_sum is not None and out_tok_sum is not None) else None

    def _accepted_or_span_job_wall_ms(job_id: str) -> int | None:
        from appsec_review.runtime.artifacts import completed_instances

        completed = completed_instances(run, job_id)
        if completed:
            starts: list[datetime] = []
            ends: list[datetime] = []
            durations: list[int] = []
            for _, _, st in completed:
                st_raw = st.get("started_at")
                ed_raw = st.get("completed_at")
                if isinstance(st_raw, str) and st_raw:
                    try:
                        starts.append(datetime.fromisoformat(st_raw.replace("Z", "+00:00")))
                    except ValueError:
                        pass
                if isinstance(ed_raw, str) and ed_raw:
                    try:
                        ends.append(datetime.fromisoformat(ed_raw.replace("Z", "+00:00")))
                    except ValueError:
                        pass
                if isinstance(st.get("duration_ms"), int):
                    durations.append(int(st["duration_ms"]))
            if starts and ends and max(ends) >= min(starts):
                return max(0, int((max(ends) - min(starts)).total_seconds() * 1000))
            if durations:
                return max(0, max(durations))
        lat = _read_bounded_json(run / "data" / "jobs" / job_id / "latest.json")
        if isinstance(lat, Mapping) and isinstance(lat.get("handoff_path"), str):
            handoff = _read_bounded_json(run / lat["handoff_path"])
            if isinstance(handoff, Mapping):
                st_raw = handoff.get("started_at")
                ed_raw = handoff.get("completed_at")
                if isinstance(st_raw, str) and isinstance(ed_raw, str) and st_raw and ed_raw:
                    try:
                        st_dt = datetime.fromisoformat(st_raw.replace("Z", "+00:00"))
                        ed_dt = datetime.fromisoformat(ed_raw.replace("Z", "+00:00"))
                        return max(0, int((ed_dt - st_dt).total_seconds() * 1000))
                    except ValueError:
                        pass
        span = job_spans.get(job_id)
        return int(span) if isinstance(span, int) and not isinstance(span, bool) else None

    inf_wall = _accepted_or_span_job_wall_ms("job_inference_security_review")
    club_wall = _accepted_or_span_job_wall_ms(INDEPENDENT_CLUB_JOB)
    owasp_wall = _accepted_or_span_job_wall_ms("job_owasp_control_assessment")
    qual_wall_parts = [
        w
        for k in ("job_poc_generation", "job_remediation_planning", "job_remediation_validation")
        if (w := _accepted_or_span_job_wall_ms(k)) is not None
    ]
    qual_wall = sum(qual_wall_parts) if qual_wall_parts else None
    club_acct = _extract_independent_club_accounting(run)
    verifiers = _independent_verifiers(run, cfg_meta["independent_verifiers"])
    concurrency_meta = dict(cfg_meta["concurrency"])
    if club_acct is not None:
        concurrency_meta["club_teams_configured"] = club_acct["teams_configured"]
        concurrency_meta["club_logical_participants_total"] = club_acct["logical_participants_total"]
        concurrency_meta["club_deadline_seconds"] = club_acct["club_deadline_seconds"]

    return {
        "schema": TELEMETRY_RECORD_SCHEMA,
        "run_id": run.name,
        "telemetry_source": telemetry_source,
        "profile_name": cfg_meta["profile_name"],
        "profile_sha256": cfg_meta["profile_sha256"],
        "primary_provider": primary_provider,
        "primary_model": primary_model,
        "primary_reasoning": cfg_meta["primary_reasoning"],
        "configured_model_slots": cfg_meta["configured_model_slots"],
        "uniform_model_profile": cfg_meta["uniform_model_profile"],
        "concurrency": concurrency_meta,
        "independent_review_club": club_acct,
        **({"independent_verifiers": verifiers} if verifiers else {}),
        "configured_caps": cfg_meta["configured_caps"],
        "call_outcomes": {
            "total_calls": total_calls,
            "completed_calls": completed_denom,
            "succeeded_calls": succeeded_calls,
            "timed_out_calls": timed_out_calls,
            "failed_calls": failed_calls,
            "running_calls": running_calls,
            "retry_calls": retry_calls,
            "timeout_rate": round(timed_out_calls / completed_denom, 4) if completed_denom > 0 else None,
            "failure_rate": (
                round((timed_out_calls + failed_calls) / completed_denom, 4) if completed_denom > 0 else None
            ),
            "cyber_filter_rejections": cyber_rejections,
        },
        "call_speed": {
            "all_calls": _latency_stats(all_latencies),
            "succeeded_calls": _latency_stats(succeeded_latencies),
            "inference_all_calls": _latency_stats(inf_all_latencies),
            "inference_succeeded_calls": _latency_stats(inf_succeeded_latencies),
            "inference_role_p50_range_ms": role_p50_range,
            "by_role": by_role_rows,
            "by_model": by_model_rows,
        },
        "tokens": {
            "input_tokens": in_tok_sum,
            "output_tokens": out_tok_sum,
            "reasoning_tokens": reas_tok_sum,
            "cache_tokens": cache_tok_sum,
            "cache_write_tokens": cwrite_tok_sum,
            "total_tokens": total_tok_sum,
            "known_cost_usd": known_cost_usd,
        },
        "wall_time": {
            "run_wall_time_ms": wall_time_ms,
            "inference_security_review_wall_ms": inf_wall,
            "independent_review_club_wall_ms": club_wall,
            "owasp_control_assessment_wall_ms": owasp_wall,
            "remediation_and_poc_wall_ms": qual_wall,
        },
    }


def archive_run_model_telemetry(
    run_root: Path,
    *,
    history_root: Path,
    target_id: str,
) -> dict[str, Any]:
    """Persist ``model-telemetry/<run_id>.json`` under the target's finding-history directory."""
    record = extract_run_model_telemetry(run_root)
    norm_tid = normalize_target_id(target_id)
    tel_dir = Path(history_root).resolve() / norm_tid / TELEMETRY_SUBDIR
    tel_dir.mkdir(parents=True, exist_ok=True)
    atomic_bytes(tel_dir / f"{Path(run_root).name}.json", canonical_json(record))
    return record


def load_or_extract_run_model_telemetry(
    run_id: str,
    *,
    runs_dir: Path | None,
    history_root: Path,
    target_id: str,
    persist_cache: bool = False,
) -> dict[str, Any]:
    """Load per-run model telemetry from live ``runs_dir/<run_id>`` when present, else cached ``finding-history``."""
    norm_tid = normalize_target_id(target_id)
    cache_path = Path(history_root).resolve() / norm_tid / TELEMETRY_SUBDIR / f"{run_id}.json"
    if runs_dir is not None:
        candidate_dir = Path(runs_dir) / run_id
        if (candidate_dir / "data").is_dir():
            record = extract_run_model_telemetry(candidate_dir)
            if persist_cache:
                cache_path.parent.mkdir(parents=True, exist_ok=True)
                atomic_bytes(cache_path, canonical_json(record))
            return record
    cached = _read_bounded_json(cache_path)
    if isinstance(cached, Mapping) and cached.get("schema") == TELEMETRY_RECORD_SCHEMA:
        return dict(cached)
    return {
        "schema": TELEMETRY_RECORD_SCHEMA,
        "run_id": run_id,
        "telemetry_source": "unavailable",
        "profile_name": None,
        "profile_sha256": None,
        "primary_provider": None,
        "primary_model": None,
        "primary_reasoning": None,
        "configured_model_slots": [],
        "uniform_model_profile": None,
        "concurrency": {
            "review_teams": None,
            "red_per_team": None,
            "blue_per_team": None,
            "verifier_per_team": None,
            "hunting_agents": None,
            "exploration_enabled": None,
            "dagster_max_concurrent": None,
            "dagster_pools": {},
        },
        "independent_review_club": None,
        "configured_caps": {
            "inference_default": {
                "max_input_tokens": None,
                "max_output_tokens": None,
                "max_turns": None,
                "timeout_seconds": None,
            },
            "owasp_worker": {
                "max_input_tokens": None,
                "max_output_tokens": None,
                "max_turns": None,
                "timeout_seconds": None,
            },
        },
        "call_outcomes": {
            "total_calls": 0,
            "completed_calls": 0,
            "succeeded_calls": 0,
            "timed_out_calls": 0,
            "failed_calls": 0,
            "running_calls": 0,
            "retry_calls": 0,
            "timeout_rate": None,
            "failure_rate": None,
            "cyber_filter_rejections": 0,
        },
        "call_speed": {
            "all_calls": _latency_stats(()),
            "succeeded_calls": _latency_stats(()),
            "inference_all_calls": _latency_stats(()),
            "inference_succeeded_calls": _latency_stats(()),
            "inference_role_p50_range_ms": {
                "min_ms": None,
                "max_ms": None,
                "min_role": None,
                "max_role": None,
                "roles_sampled": 0,
            },
            "by_role": [],
            "by_model": [],
        },
        "tokens": {
            "input_tokens": None,
            "output_tokens": None,
            "reasoning_tokens": None,
            "cache_tokens": None,
            "cache_write_tokens": None,
            "total_tokens": None,
            "known_cost_usd": None,
        },
        "wall_time": {
            "run_wall_time_ms": None,
            "inference_security_review_wall_ms": None,
            "independent_review_club_wall_ms": None,
            "owasp_control_assessment_wall_ms": None,
            "remediation_and_poc_wall_ms": None,
        },
    }


def summarize_run_model_telemetry(record: Mapping[str, Any]) -> dict[str, Any]:
    """Compact summary attached to each row of ``run-over-run-report.json``."""
    conc = record.get("concurrency") if isinstance(record.get("concurrency"), Mapping) else {}
    outc = record.get("call_outcomes") if isinstance(record.get("call_outcomes"), Mapping) else {}
    spd = record.get("call_speed") if isinstance(record.get("call_speed"), Mapping) else {}
    wt = record.get("wall_time") if isinstance(record.get("wall_time"), Mapping) else {}
    inf_succ = spd.get("inference_succeeded_calls") if isinstance(spd.get("inference_succeeded_calls"), Mapping) else {}
    succ = spd.get("succeeded_calls") if isinstance(spd.get("succeeded_calls"), Mapping) else {}
    turn_p50_ms = inf_succ.get("p50_ms") if inf_succ.get("p50_ms") is not None else succ.get("p50_ms")
    return {
        "profile_name": record.get("profile_name"),
        "primary_provider": record.get("primary_provider"),
        "primary_model": record.get("primary_model"),
        "primary_reasoning": record.get("primary_reasoning"),
        "review_teams": conc.get("review_teams"),
        "total_calls": outc.get("total_calls", 0),
        "succeeded_calls": outc.get("succeeded_calls", 0),
        "timed_out_calls": outc.get("timed_out_calls", 0),
        "failed_calls": outc.get("failed_calls", 0),
        "cyber_filter_rejections": outc.get("cyber_filter_rejections", 0),
        "inference_turn_p50_ms": turn_p50_ms,
        "inference_role_p50_range_ms": spd.get("inference_role_p50_range_ms"),
        "inference_wall_ms": wt.get("inference_security_review_wall_ms"),
        "owasp_wall_ms": wt.get("owasp_control_assessment_wall_ms"),
        **(
            {
                "independent_review_club": {
                    "teams_configured": record["independent_review_club"].get("teams_configured"),
                    "logical_participants_total": record["independent_review_club"].get("logical_participants_total"),
                    "club_deadline_seconds": record["independent_review_club"].get("club_deadline_seconds"),
                    "deployment_profile_label": record["independent_review_club"].get("deployment_profile_label"),
                }
            }
            if isinstance(record.get("independent_review_club"), Mapping)
            else {}
        ),
    }


def _mean_float(vals: Sequence[int | float | None], digits: int = 2) -> float | None:
    clean_vals = [float(v) for v in vals if isinstance(v, (int, float)) and not isinstance(v, bool)]
    if not clean_vals:
        return None
    return round(sum(clean_vals) / len(clean_vals), digits)


def _group_label(
    provider: str | None,
    model: str | None,
    reasoning: str | None,
    club_deployment: tuple[int | None, int | None, int | None] | None = None,
) -> tuple[str, str]:
    prov = provider or "unknown"
    mod = model or "unknown"
    reas = reasoning or "default"
    group_id = f"{prov}/{mod}@{reas}"
    display = f"{mod} ({reas})" if reasoning else mod
    if club_deployment is not None:
        tag = _club_deployment_tag(*club_deployment)
        slug = tag.replace("/", "-")
        group_id = f"{group_id}[club:{slug}]"
        display = f"{display} [club {tag}]"
    return group_id, display


def _pool_latencies_from_runs(
    run_roots_by_id: Mapping[str, Path],
    telemetry_by_id: Mapping[str, Mapping[str, Any]],
    run_ids: Sequence[str],
) -> dict[str, Any]:
    """Pool exact per-invocation latencies across runs when available, falling back to cached run medians."""
    all_lats: list[int] = []
    succ_lats: list[int] = []
    inf_all_lats: list[int] = []
    inf_succ_lats: list[int] = []
    role_succ_lats: dict[tuple[str, str], list[int]] = defaultdict(list)
    role_all_lats: dict[tuple[str, str], list[int]] = defaultdict(list)
    role_counts: dict[tuple[str, str], dict[str, int]] = defaultdict(
        lambda: {"total_calls": 0, "succeeded_calls": 0, "timed_out_calls": 0, "failed_calls": 0, "retry_calls": 0}
    )

    for rid in run_ids:
        trec = telemetry_by_id[rid]
        by_role = (trec.get("call_speed") or {}).get("by_role") or ()
        for rrow in by_role:
            if not isinstance(rrow, Mapping):
                continue
            key = (str(rrow.get("job_id") or ""), str(rrow.get("role") or ""))
            rc = role_counts[key]
            rc["total_calls"] += int(rrow.get("total_calls") or 0)
            rc["succeeded_calls"] += int(rrow.get("succeeded_calls") or 0)
            rc["timed_out_calls"] += int(rrow.get("timed_out_calls") or 0)
            rc["failed_calls"] += int(rrow.get("failed_calls") or 0)
            rc["retry_calls"] += int(rrow.get("retry_calls") or 0)

        rroot = run_roots_by_id.get(rid)
        raw_invs: list[Mapping[str, Any]] | None = None
        if rroot is not None and (rroot / "data").is_dir():
            sdoc = _read_bounded_json(rroot / "data" / "telemetry" / "summary.json")
            if isinstance(sdoc, Mapping) and isinstance(sdoc.get("model_invocations"), list):
                raw_invs = [x for x in sdoc["model_invocations"] if isinstance(x, Mapping)]
            else:
                fb = _scan_pipeline_log_fallback(rroot)
                if fb is not None:
                    raw_invs = [x for x in fb["model_invocations"] if isinstance(x, Mapping)]

        if raw_invs is not None:
            for inv in raw_invs:
                st = _normalize_status(inv.get("terminal_status") or inv.get("status"))
                if st == "RUNNING":
                    continue
                lat = inv.get("call_latency_ms")
                if not isinstance(lat, int):
                    lat = inv.get("duration_ms") if isinstance(inv.get("duration_ms"), int) else None
                if not isinstance(lat, int) or lat < 0:
                    continue
                jid = str(inv.get("job_id") or "unspecified")
                rl = _normalize_role(inv.get("role"), inv.get("task_id"))
                all_lats.append(lat)
                role_all_lats[(jid, rl)].append(lat)
                if st == "SUCCEEDED":
                    succ_lats.append(lat)
                    role_succ_lats[(jid, rl)].append(lat)
                if jid in _CORE_INFERENCE_JOBS:
                    inf_all_lats.append(lat)
                    if st == "SUCCEEDED":
                        inf_succ_lats.append(lat)
        else:
            spd = trec.get("call_speed") if isinstance(trec.get("call_speed"), Mapping) else {}
            for src_key, dst in (
                ("all_calls", all_lats),
                ("succeeded_calls", succ_lats),
                ("inference_all_calls", inf_all_lats),
                ("inference_succeeded_calls", inf_succ_lats),
            ):
                b = spd.get(src_key)
                if isinstance(b, Mapping) and isinstance(b.get("p50_ms"), int):
                    dst.append(int(b["p50_ms"]))
            for rrow in by_role:
                if not isinstance(rrow, Mapping):
                    continue
                key = (str(rrow.get("job_id") or ""), str(rrow.get("role") or ""))
                al = rrow.get("all_latency") if isinstance(rrow.get("all_latency"), Mapping) else {}
                sl = rrow.get("succeeded_latency") if isinstance(rrow.get("succeeded_latency"), Mapping) else {}
                if isinstance(al.get("p50_ms"), int):
                    role_all_lats[key].append(int(al["p50_ms"]))
                if isinstance(sl.get("p50_ms"), int):
                    role_succ_lats[key].append(int(sl["p50_ms"]))

    order_index = {pair: idx for idx, pair in enumerate(DISPLAY_ROLE_ORDER)}
    pooled_roles: list[dict[str, Any]] = []
    for key in sorted(role_counts.keys(), key=lambda k: (order_index.get(k, 999), k[0], k[1])):
        rc = role_counts[key]
        pooled_roles.append(
            {
                "job_id": key[0],
                "role": key[1],
                **rc,
                "all_latency": _latency_stats(role_all_lats[key]),
                "succeeded_latency": _latency_stats(role_succ_lats[key]),
            }
        )

    pooled_succ_p50s = [
        (row["role"], int(row["succeeded_latency"]["p50_ms"]))
        for row in pooled_roles
        if row["job_id"] in _CORE_INFERENCE_JOBS
        and row["role"] in CORE_INFERENCE_ROLES
        and isinstance(row["succeeded_latency"]["p50_ms"], int)
    ]
    core_p50s: list[tuple[str, int]] = pooled_succ_p50s or [
        (row["role"], int(row["all_latency"]["p50_ms"]))
        for row in pooled_roles
        if row["job_id"] in _CORE_INFERENCE_JOBS
        and row["role"] in CORE_INFERENCE_ROLES
        and isinstance(row["all_latency"]["p50_ms"], int)
    ]

    if core_p50s:
        min_role, min_ms = min(core_p50s, key=lambda item: (item[1], item[0]))
        max_role, max_ms = max(core_p50s, key=lambda item: (item[1], item[0]))
        role_range = {
            "min_ms": min_ms,
            "max_ms": max_ms,
            "min_role": min_role,
            "max_role": max_role,
            "roles_sampled": len(core_p50s),
        }
    else:
        role_range = {
            "min_ms": None,
            "max_ms": None,
            "min_role": None,
            "max_role": None,
            "roles_sampled": 0,
        }

    return {
        "pooled_all_calls": _latency_stats(all_lats),
        "pooled_succeeded_calls": _latency_stats(succ_lats),
        "pooled_inference_all_calls": _latency_stats(inf_all_lats),
        "pooled_inference_succeeded_calls": _latency_stats(inf_succ_lats),
        "inference_role_p50_range_ms": role_range,
        "by_role": pooled_roles,
    }


def build_model_comparison_report(
    *,
    target_id: str,
    history_root: Path,
    runs_dir: Path | None = None,
    ror_payload: Mapping[str, Any] | None = None,
    current_run_id: str | None = None,
    current_identity: ResolvedTargetIdentity | None = None,
    live_run_roots: Sequence[Path] = (),
    persist_telemetry_cache: bool = False,
) -> dict[str, Any]:
    """Build a side-by-side Model-vs-Model telemetry, speed, concurrency, and efficacy comparison report."""
    norm_tid = normalize_target_id(target_id)
    hist_root = Path(history_root).resolve()

    if ror_payload is None:
        from appsec_review.reporting.run_over_run_report import build_run_over_run_report

        ror_doc: Mapping[str, Any] = build_run_over_run_report(
            target_id=norm_tid,
            history_root=hist_root,
            runs_dir=runs_dir,
            current_run_id=current_run_id,
            current_identity=current_identity,
        )
    else:
        ror_doc = ror_payload

    loaded = history.load_history(hist_root, norm_tid)
    pub_rows = [row for row in loaded["snapshots"] if row["stage"] == "published"]
    pub_rows.sort(key=lambda r: (r["run_id"], r["sha256"]))
    snapshots_by_run = {
        row["run_id"]: history.read_snapshot(hist_root, norm_tid, row["sha256"]) for row in pub_rows
    }

    series_rows = [dict(r) for r in ror_doc.get("per_run_series", ()) if isinstance(r, Mapping)]
    archived_ids = {str(r["run_id"]) for r in series_rows}

    run_roots_by_id: dict[str, Path] = {}
    if runs_dir is not None:
        for r in series_rows:
            rid = str(r["run_id"])
            cand = Path(runs_dir) / rid
            if (cand / "data").is_dir():
                run_roots_by_id[rid] = cand.resolve()

    telemetry_by_id: dict[str, dict[str, Any]] = {}
    per_run_records: list[dict[str, Any]] = []

    for r in series_rows:
        rid = str(r["run_id"])
        trec = load_or_extract_run_model_telemetry(
            rid,
            runs_dir=runs_dir,
            history_root=hist_root,
            target_id=norm_tid,
            persist_cache=persist_telemetry_cache,
        )
        telemetry_by_id[rid] = trec
        per_run_records.append(
            {
                "run_id": rid,
                "stage": "published",
                "source_revision": r.get("source_revision"),
                "confirmed_total": r.get("confirmed_total"),
                "critical": r.get("critical"),
                "high": r.get("high"),
                "medium": r.get("medium"),
                "low": r.get("low"),
                "unrated": (
                    r["unrated"]
                    if isinstance(r.get("unrated"), int)
                    else (
                        max(
                            0,
                            int(r["confirmed_total"])
                            - sum(int(r.get(k) or 0) for k in ("critical", "high", "medium", "low")),
                        )
                        if isinstance(r.get("confirmed_total"), int)
                        else None
                    )
                ),
                "ship_blockers": r.get("ship_blockers"),
                "backlog_supported": r.get("backlog_supported"),
                "funnel": r.get("funnel"),
                "lane_attribution": r.get("lane_attribution"),
                "qualification": r.get("qualification"),
                "efficiency": r.get("efficiency"),
                "smoke_ground_truth": r.get("smoke_ground_truth"),
                "telemetry": trec,
            }
        )

    for live_path in live_run_roots:
        lroot = Path(live_path).resolve()
        if lroot.name in archived_ids or not (lroot / "data").is_dir():
            continue
        run_roots_by_id[lroot.name] = lroot
        trec = extract_run_model_telemetry(lroot)
        telemetry_by_id[lroot.name] = trec
        per_run_records.append(
            {
                "run_id": lroot.name,
                "stage": "in_progress_preview",
                "source_revision": (current_identity.source_revision if current_identity else "in_progress"),
                "confirmed_total": None,
                "critical": None,
                "high": None,
                "medium": None,
                "low": None,
                "unrated": None,
                "ship_blockers": None,
                "backlog_supported": None,
                "funnel": None,
                "lane_attribution": None,
                "qualification": None,
                "efficiency": {
                    "total_tokens": (trec.get("tokens") or {}).get("total_tokens"),
                    "input_tokens": (trec.get("tokens") or {}).get("input_tokens"),
                    "output_tokens": (trec.get("tokens") or {}).get("output_tokens"),
                    "known_cost_usd": (trec.get("tokens") or {}).get("known_cost_usd"),
                    "tokens_per_confirmed_finding": None,
                    "cost_per_confirmed_finding": None,
                    "wall_time_ms": (trec.get("wall_time") or {}).get("run_wall_time_ms"),
                },
                "smoke_ground_truth": None,
                "telemetry": trec,
            }
        )

    GroupKey = tuple[
        str | None,
        str | None,
        str | None,
        tuple[int | None, int | None, int | None] | None,
    ]
    grouped_runs: dict[GroupKey, list[dict[str, Any]]] = defaultdict(list)
    for row in per_run_records:
        trec = row["telemetry"]
        key: GroupKey = (
            trec.get("primary_provider"),
            trec.get("primary_model"),
            trec.get("primary_reasoning"),
            _club_deployment_tuple(trec.get("independent_review_club")),
        )
        grouped_runs[key].append(row)

    has_named_model = any(k[1] is not None for k in grouped_runs)
    ordered_keys = sorted(
        (k for k in grouped_runs if (k[1] is not None or not has_named_model)),
        key=lambda k: (
            str(k[0] or "zzz"),
            str(k[1] or "zzz"),
            str(k[2] or ""),
            "" if k[3] is None else _club_deployment_tag(*k[3]),
        ),
    )

    latest_revision: str | None = None
    if per_run_records:
        for row in reversed(per_run_records):
            if row["stage"] == "published" and row.get("source_revision"):
                latest_revision = str(row["source_revision"])
                break

    model_groups: list[dict[str, Any]] = []
    for key in ordered_keys:
        prov, mod, reas, club_deploy = key
        group_id, display_label = _group_label(prov, mod, reas, club_deploy)
        g_rows = grouped_runs[key]
        pub_g_rows = [r for r in g_rows if r["stage"] == "published"]
        g_run_ids = [str(r["run_id"]) for r in g_rows]
        pooled = _pool_latencies_from_runs(run_roots_by_id, telemetry_by_id, g_run_ids)

        profiles_obs = sorted(
            {
                str(r["telemetry"]["profile_name"])
                for r in g_rows
                if r["telemetry"].get("profile_name")
            }
        )
        revisions_obs = sorted(
            {
                str(r["source_revision"])
                for r in pub_g_rows
                if r.get("source_revision")
            }
        )
        teams_obs = sorted(
            {
                int(r["telemetry"]["concurrency"]["review_teams"])
                for r in g_rows
                if isinstance((r["telemetry"].get("concurrency") or {}).get("review_teams"), int)
            }
        )
        hunt_agents_obs = sorted(
            {
                int(r["telemetry"]["concurrency"]["hunting_agents"])
                for r in g_rows
                if isinstance((r["telemetry"].get("concurrency") or {}).get("hunting_agents"), int)
            }
        )
        max_in_obs = sorted(
            {
                int(r["telemetry"]["configured_caps"]["inference_default"]["max_input_tokens"])
                for r in g_rows
                if isinstance(
                    ((r["telemetry"].get("configured_caps") or {}).get("inference_default") or {}).get(
                        "max_input_tokens"
                    ),
                    int,
                )
            }
        )
        timeout_obs = sorted(
            {
                int(r["telemetry"]["configured_caps"]["inference_default"]["timeout_seconds"])
                for r in g_rows
                if isinstance(
                    ((r["telemetry"].get("configured_caps") or {}).get("inference_default") or {}).get(
                        "timeout_seconds"
                    ),
                    int,
                )
            }
        )

        tot_calls = sum(int(r["telemetry"]["call_outcomes"]["total_calls"]) for r in g_rows)
        comp_calls = sum(int(r["telemetry"]["call_outcomes"]["completed_calls"]) for r in g_rows)
        succ_calls = sum(int(r["telemetry"]["call_outcomes"]["succeeded_calls"]) for r in g_rows)
        to_calls = sum(int(r["telemetry"]["call_outcomes"]["timed_out_calls"]) for r in g_rows)
        fail_calls = sum(int(r["telemetry"]["call_outcomes"]["failed_calls"]) for r in g_rows)
        run_calls = sum(int(r["telemetry"]["call_outcomes"]["running_calls"]) for r in g_rows)
        ret_calls = sum(int(r["telemetry"]["call_outcomes"]["retry_calls"]) for r in g_rows)
        cyber_cnt = sum(int(r["telemetry"]["call_outcomes"]["cyber_filter_rejections"]) for r in g_rows)

        g_snaps = [snapshots_by_run[r["run_id"]] for r in pub_g_rows if r["run_id"] in snapshots_by_run]
        if len(g_snaps) >= 2:
            within_stab = stability.series(g_snaps, subset="published")
            within_jaccard = within_stab.get("mean_pairwise")
        else:
            within_jaccard = {"value": None, "valid_count": 0, "total_count": 0}

        confirmed_vals = [
            int(r["confirmed_total"]) for r in pub_g_rows if isinstance(r.get("confirmed_total"), int)
        ]
        gt_rows = [
            r["smoke_ground_truth"]
            for r in pub_g_rows
            if isinstance(r.get("smoke_ground_truth"), Mapping)
        ]
        gt_means: dict[str, float | None] | None = None
        if gt_rows:
            gt_means = {
                metric: _mean_float([g.get(metric) for g in gt_rows], digits=4)
                for metric in (
                    "code_tp_recall",
                    "sast_only_code_recall",
                    "hunter_only_code_recall",
                    "combined_sast_hunter_recall",
                    "vendored_cve_recall",
                    "planted_fp_trap_rejection_rate",
                    "precision",
                )
            }

        rep_turn_p50_ms = pooled["pooled_inference_succeeded_calls"]["p50_ms"]
        if rep_turn_p50_ms is None:
            rep_turn_p50_ms = pooled["pooled_succeeded_calls"]["p50_ms"]
        if rep_turn_p50_ms is None:
            rep_turn_p50_ms = pooled["pooled_all_calls"]["p50_ms"]

        model_groups.append(
            {
                "group_id": group_id,
                "display_label": display_label,
                "provider": prov,
                "model": mod,
                "reasoning": reas,
                "profiles_observed": profiles_obs,
                "run_count": len(g_rows),
                "published_run_count": len(pub_g_rows),
                "in_progress_run_count": len(g_rows) - len(pub_g_rows),
                "run_ids": g_run_ids,
                "source_revisions": revisions_obs,
                "concurrency": {
                    "review_teams_observed": teams_obs,
                    "latest_review_teams": (
                        g_rows[-1]["telemetry"]["concurrency"].get("review_teams") if g_rows else None
                    ),
                    "hunting_agents_observed": hunt_agents_obs,
                    "inference_max_input_tokens_observed": max_in_obs,
                    "inference_timeout_seconds_observed": timeout_obs,
                    **(
                        {
                            "club_teams_configured": club_deploy[0],
                            "club_logical_participants_total": club_deploy[1],
                            "club_deadline_seconds": club_deploy[2],
                        }
                        if club_deploy is not None
                        else {}
                    ),
                },
                "independent_review_club": (
                    {
                        "available": True,
                        "teams_configured": club_deploy[0],
                        "logical_participants_total": club_deploy[1],
                        "club_deadline_seconds": club_deploy[2],
                        "deployment_profile_label": _club_deployment_tag(*club_deploy),
                        "mean_club_elapsed_ms": _mean_float(
                            [
                                (r["telemetry"].get("independent_review_club") or {}).get("club_elapsed_ms")
                                for r in g_rows
                            ],
                            digits=1,
                        ),
                        "mean_propositions_emitted": _mean_float(
                            [
                                (r["telemetry"].get("independent_review_club") or {}).get("propositions_emitted")
                                for r in g_rows
                            ],
                            digits=2,
                        ),
                        "mean_verifier_handoffs_emitted": _mean_float(
                            [
                                (r["telemetry"].get("independent_review_club") or {}).get("verifier_handoffs_emitted")
                                for r in g_rows
                            ],
                            digits=2,
                        ),
                    }
                    if club_deploy is not None
                    else None
                ),
                "call_outcomes": {
                    "total_calls": tot_calls,
                    "completed_calls": comp_calls,
                    "succeeded_calls": succ_calls,
                    "timed_out_calls": to_calls,
                    "failed_calls": fail_calls,
                    "running_calls": run_calls,
                    "retry_calls": ret_calls,
                    "timeout_rate": round(to_calls / comp_calls, 4) if comp_calls > 0 else None,
                    "failure_rate": round((to_calls + fail_calls) / comp_calls, 4) if comp_calls > 0 else None,
                    "cyber_filter_rejections": cyber_cnt,
                },
                "call_speed": {
                    "representative_turn_p50_ms": rep_turn_p50_ms,
                    "relative_turn_speed_vs_fastest": None,
                    **pooled,
                },
                "wall_time": {
                    "mean_run_wall_ms": _mean_float(
                        [(r["telemetry"].get("wall_time") or {}).get("run_wall_time_ms") for r in pub_g_rows], digits=1
                    ),
                    "mean_inference_wall_ms": _mean_float(
                        [
                            (r["telemetry"].get("wall_time") or {}).get("inference_security_review_wall_ms")
                            for r in g_rows
                        ],
                        digits=1,
                    ),
                    "mean_owasp_wall_ms": _mean_float(
                        [
                            (r["telemetry"].get("wall_time") or {}).get("owasp_control_assessment_wall_ms")
                            for r in g_rows
                        ],
                        digits=1,
                    ),
                },
                "tokens": {
                    "mean_total_tokens": _mean_float(
                        [(r["telemetry"].get("tokens") or {}).get("total_tokens") for r in pub_g_rows], digits=1
                    ),
                    "mean_input_tokens": _mean_float(
                        [(r["telemetry"].get("tokens") or {}).get("input_tokens") for r in pub_g_rows], digits=1
                    ),
                    "mean_output_tokens": _mean_float(
                        [(r["telemetry"].get("tokens") or {}).get("output_tokens") for r in pub_g_rows], digits=1
                    ),
                    "mean_tokens_per_confirmed_finding": _mean_float(
                        [(r.get("efficiency") or {}).get("tokens_per_confirmed_finding") for r in pub_g_rows],
                        digits=1,
                    ),
                    "mean_known_cost_usd": _mean_float(
                        [(r["telemetry"].get("tokens") or {}).get("known_cost_usd") for r in pub_g_rows], digits=6
                    ),
                },
                "efficacy": {
                    "confirmed_mean": _mean_float(confirmed_vals, digits=2),
                    "confirmed_min": min(confirmed_vals) if confirmed_vals else None,
                    "confirmed_max": max(confirmed_vals) if confirmed_vals else None,
                    "confirmed_latest": confirmed_vals[-1] if confirmed_vals else None,
                    "critical_mean": _mean_float([r.get("critical") for r in pub_g_rows], digits=2),
                    "high_mean": _mean_float([r.get("high") for r in pub_g_rows], digits=2),
                    "medium_mean": _mean_float([r.get("medium") for r in pub_g_rows], digits=2),
                    "low_mean": _mean_float([r.get("low") for r in pub_g_rows], digits=2),
                    "unrated_mean": _mean_float([r.get("unrated") for r in pub_g_rows], digits=2),
                    "ship_blockers_mean": _mean_float([r.get("ship_blockers") for r in pub_g_rows], digits=2),
                    "sast_only_mean": _mean_float(
                        [(r.get("lane_attribution") or {}).get("sast_only") for r in pub_g_rows], digits=2
                    ),
                    "hunter_only_mean": _mean_float(
                        [(r.get("lane_attribution") or {}).get("hunter_only") for r in pub_g_rows], digits=2
                    ),
                    "poc_generated_mean": _mean_float(
                        [(r.get("qualification") or {}).get("poc_generated") for r in pub_g_rows], digits=2
                    ),
                    "remediation_build_checked_mean": _mean_float(
                        [(r.get("qualification") or {}).get("remediation_build_checked") for r in pub_g_rows],
                        digits=2,
                    ),
                    "within_model_controlled_jaccard": within_jaccard,
                    "smoke_ground_truth_means": gt_means,
                },
            }
        )

    valid_p50s = [
        int(g["call_speed"]["representative_turn_p50_ms"])
        for g in model_groups
        if isinstance(g["call_speed"].get("representative_turn_p50_ms"), int)
        and g["call_speed"]["representative_turn_p50_ms"] > 0
    ]
    fastest_p50_ms = min(valid_p50s) if valid_p50s else None
    fastest_group_label: str | None = None
    if fastest_p50_ms is not None:
        for g in model_groups:
            p50 = g["call_speed"].get("representative_turn_p50_ms")
            if isinstance(p50, int) and p50 > 0:
                g["call_speed"]["relative_turn_speed_vs_fastest"] = round(p50 / fastest_p50_ms, 2)
                if p50 == fastest_p50_ms and fastest_group_label is None:
                    fastest_group_label = g["display_label"]

    model_groups.sort(
        key=lambda g: (
            g["call_speed"]["representative_turn_p50_ms"]
            if isinstance(g["call_speed"]["representative_turn_p50_ms"], int)
            else 10**12,
            g["group_id"],
        )
    )

    cross_model_matrix: dict[str, Any] = {
        "source_revision": latest_revision,
        "available": False,
        "reason": "fewer_than_two_published_models_on_latest_revision",
        "union_confirmed_fingerprints": 0,
        "confirmed_by_all_models": 0,
        "exclusive_by_model": {},
        "pairwise_relocated_jaccard": [],
    }
    if latest_revision is not None:
        fps_by_group: dict[str, set[str]] = {}
        for g in model_groups:
            g_fps: set[str] = set()
            for rid in g["run_ids"]:
                snap = snapshots_by_run.get(rid)
                if snap is None or snap.get("source_revision") != latest_revision:
                    continue
                for f in snap.get("findings", ()):
                    if isinstance(f, Mapping) and is_published(f) and f.get("state") == "confirmed":
                        fp = (f.get("fingerprint") or {}).get("relocated")
                        if isinstance(fp, str) and fp:
                            g_fps.add(fp)
            if g_fps:
                fps_by_group[g["display_label"]] = g_fps

        if len(fps_by_group) >= 2:
            labels = sorted(fps_by_group.keys())
            union_fps = set().union(*fps_by_group.values())
            inter_fps = set(union_fps)
            for s in fps_by_group.values():
                inter_fps &= s
            exclusive = {
                lbl: len(fps_by_group[lbl] - set().union(*(fps_by_group[o] for o in labels if o != lbl)))
                for lbl in labels
            }
            pairwise: list[dict[str, Any]] = []
            for idx_a, lbl_a in enumerate(labels):
                for lbl_b in labels[idx_a + 1 :]:
                    sa, sb = fps_by_group[lbl_a], fps_by_group[lbl_b]
                    pairwise.append(
                        {
                            "model_a": lbl_a,
                            "model_b": lbl_b,
                            "shared": len(sa & sb),
                            "union": len(sa | sb),
                            "jaccard": contracts.ratio(len(sa & sb), len(sa | sb)),
                        }
                    )
            cross_model_matrix = {
                "source_revision": latest_revision,
                "available": True,
                "reason": None,
                "models_compared": labels,
                "union_confirmed_fingerprints": len(union_fps),
                "confirmed_by_all_models": len(inter_fps),
                "exclusive_by_model": exclusive,
                "pairwise_relocated_jaccard": pairwise,
            }

    ident_dict = (
        current_identity.to_dict()
        if current_identity is not None
        else (
            dict(ror_doc["target_identity"])
            if isinstance(ror_doc.get("target_identity"), Mapping)
            else {
                "target_id": norm_tid,
                "source_revision": latest_revision or "unknown-revision",
                "repository": None,
                "snapshot_commit": None,
                "source_fingerprint": None,
                "resolution_source": "history_store",
            }
        )
    )

    return {
        "schema": SCHEMA,
        "target_id": norm_tid,
        "target_identity": ident_dict,
        "current_run_id": (
            current_run_id
            or ror_doc.get("current_run_id")
            or (per_run_records[-1]["run_id"] if per_run_records else None)
        ),
        "cohort_size": len(per_run_records),
        "published_cohort_size": len(series_rows),
        "distinct_model_count": sum(1 for g in model_groups if g.get("model") is not None),
        "fastest_model_group": fastest_group_label,
        "fastest_turn_p50_ms": fastest_p50_ms,
        "model_groups": model_groups,
        "cross_model_finding_matrix": cross_model_matrix,
        "per_run_telemetry": per_run_records,
    }


def _fmt_s(ms: int | float | None) -> str:
    if ms is None:
        return "n/a"
    return f"{float(ms) / 1000.0:.1f}s"


def _fmt_m(ms: int | float | None) -> str:
    if ms is None:
        return "n/a"
    return f"{float(ms) / 60_000.0:.1f}m"


def _fmt_pct(val: float | None) -> str:
    return "n/a" if val is None else f"{val * 100.0:.1f}%"


def _fmt_num(val: int | float | None) -> str:
    if val is None:
        return "n/a"
    if isinstance(val, float):
        return f"{val:,.1f}"
    return f"{val:,}"


def _fmt_role_range(rng: Mapping[str, Any] | None) -> str:
    if not isinstance(rng, Mapping) or rng.get("min_ms") is None or rng.get("max_ms") is None:
        return "n/a"
    lo, hi = int(rng["min_ms"]), int(rng["max_ms"])
    if lo == hi:
        return _fmt_s(lo)
    return f"{_fmt_s(lo)}-{_fmt_s(hi)}"


def _fmt_int_list(vals: Sequence[Any]) -> str:
    if not vals:
        return "n/a"
    return ", ".join(str(v) for v in vals)


_VERIFIER_HEADINGS = ("Run ID", "Verifiers", "All confirmed", "All confirmed, machine check missing",
                      "All rejected", "Disagree", "Undecided or no answer")


def _verifier_rows(runs: Sequence[Mapping[str, Any]]) -> list[tuple[str, ...]]:
    """One row for each run whose claims several independent verifiers checked."""
    rows = []
    for run in runs:
        verifiers = (run.get("telemetry") or {}).get("independent_verifiers")
        if not isinstance(verifiers, Mapping):
            continue
        counts = verifiers.get("decisions")
        groups = (("confirmed",), (UNCHECKED,), ("refuted", "confirmed_then_ruled_out"), ("verifiers_disagree", "verifiers_confirm_different_faults"),
                  ("verifiers_undecided", "verifier_missing", "no_verifier_answered", "verifiers_are_finders",
                   "confirmed_with_a_check_elsewhere_unread"))
        rows.append((str(run["run_id"]), ", ".join(verifiers["models"]),
                     *("n/a" if counts is None else str(sum(counts.get(name, 0) for name in names)) for names in groups)))
    return rows


def _unchecked_claims(runs: Sequence[Mapping[str, Any]]) -> list[tuple[str, list[dict[str, Any]] | str]]:
    """For each run with such claims, the claims that every verifier confirmed and no machine check could judge, or why
    they cannot be listed."""
    found: list[tuple[str, list[dict[str, Any]] | str]] = []
    for run in runs:
        verifiers = (run.get("telemetry") or {}).get("independent_verifiers") or {}
        count = (verifiers.get("decisions") or {}).get(UNCHECKED, 0)
        if verifiers.get(UNCHECKED_LIST):
            found.append((str(run["run_id"]), verifiers[UNCHECKED_LIST]))
        elif count and UNCHECKED_LIST not in verifiers:
            found.append((str(run["run_id"]), f"{count} claim(s); this run did not record the list. See the verification "
                                              "backlog in its final report."))
        elif count and verifiers[UNCHECKED_LIST] is None:
            found.append((str(run["run_id"]), f"{count} claim(s); not listed, because the final report has not yet decided "
                                              "which findings are accepted risks."))
    return found


def _markdown_text(value: Any) -> str:
    return re.sub(r"([\\`*{}\[\]<>#|~])", r"\\\1", clean(value))


def render_model_comparison_markdown(payload: Mapping[str, Any]) -> str:
    """Render an executive & operator Markdown Model-vs-Model Comparison Report."""
    if payload.get("schema") != SCHEMA:
        raise ValueError(f"expected {SCHEMA}")

    tid = str(payload.get("target_id") or "unknown-target")
    ident = payload.get("target_identity") if isinstance(payload.get("target_identity"), Mapping) else {}
    curr_run = str(payload.get("current_run_id") or "n/a")
    cohort = int(payload.get("cohort_size") or 0)
    pub_cohort = int(payload.get("published_cohort_size") or 0)
    distinct_models = int(payload.get("distinct_model_count") or 0)
    groups = [g for g in payload.get("model_groups", ()) if isinstance(g, Mapping)]
    runs = [r for r in payload.get("per_run_telemetry", ()) if isinstance(r, Mapping)]
    fastest_lbl = payload.get("fastest_model_group")

    lines = [
        f"# Model-vs-Model Comparison Report — `{tid}`",
        "",
        "## 1. Telemetry and Latency Summary",
        "",
        f"- **Target ID:** `{tid}` (`{ident.get('repository') or 'n/a'}`)",
        f"- **Latest Run ID:** `{curr_run}`",
        f"- **Runs Analyzed:** `{cohort}` (`{pub_cohort}` published archived, `{cohort - pub_cohort}` in-progress preview)",
        f"- **Distinct Model Configurations Observed:** `{distinct_models}`",
    ]
    if fastest_lbl:
        lines.append(
            f"- **Fastest Turn-Latency Baseline:** `{fastest_lbl}` "
            f"(inference succeeded turn `p50` `{_fmt_s(payload.get('fastest_turn_p50_ms'))}`)"
        )

    for g in groups:
        spd = g.get("call_speed") if isinstance(g.get("call_speed"), Mapping) else {}
        conc = g.get("concurrency") if isinstance(g.get("concurrency"), Mapping) else {}
        outc = g.get("call_outcomes") if isinstance(g.get("call_outcomes"), Mapping) else {}
        rng = spd.get("inference_role_p50_range_ms")
        mult = spd.get("relative_turn_speed_vs_fastest")
        mult_txt = (
            "fastest baseline (`1.00x`)"
            if mult == 1.0
            else (f"`{mult:.1f}x` slower per turn vs `{fastest_lbl}`" if isinstance(mult, (int, float)) else "n/a")
        )
        irc_meta = g.get("independent_review_club") if isinstance(g.get("independent_review_club"), Mapping) else None
        irc_clause = (
            f"club deployment `teams_configured={irc_meta.get('teams_configured')}, "
            f"logical_participants_total={irc_meta.get('logical_participants_total')}, "
            f"club_deadline_seconds={irc_meta.get('club_deadline_seconds')}`, "
            if irc_meta is not None
            else ""
        )
        lines.append(
            f"- **`{g['display_label']}` (`{_fmt_int_list(g.get('profiles_observed', ()))}`):** "
            f"core inference role `p50` **`{_fmt_role_range(rng)}`/turn** "
            f"(pooled inference succeeded `p50` `{_fmt_s(spd.get('representative_turn_p50_ms'))}`, {mult_txt}), "
            f"`review_teams=[{_fmt_int_list(conc.get('review_teams_observed', ()))}]`, "
            f"{irc_clause}"
            f"`{outc.get('succeeded_calls', 0)}/{outc.get('completed_calls', 0)}` succeeded calls "
            f"(timeout rate `{_fmt_pct(outc.get('timeout_rate'))}`, cyber-filter rejections `{outc.get('cyber_filter_rejections', 0)}`)."
        )

    lines.extend(
        [
            "",
            "## 2. Side-by-Side Model Speed, Throttling & Reliability Summary",
            "",
            "| Model (Reasoning) | Runs | `review_teams` | Inf Turn `p50` | Inf Turn `p95` | Role `p50` Range / Turn | Speed vs Fastest | Timeout Rate | Cyber Filter | Mean Inf Wall | Mean Run Wall | Mean Tokens |",
            "| --- | ---: | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for g in groups:
        spd = g.get("call_speed") or {}
        inf_succ = spd.get("pooled_inference_succeeded_calls") or {}
        conc = g.get("concurrency") or {}
        outc = g.get("call_outcomes") or {}
        wt = g.get("wall_time") or {}
        tok = g.get("tokens") or {}
        mult = spd.get("relative_turn_speed_vs_fastest")
        mult_str = f"{mult:.2f}x" if isinstance(mult, (int, float)) else "n/a"
        run_cnt_str = (
            f"{g['published_run_count']}+{g['in_progress_run_count']}*"
            if g.get("in_progress_run_count")
            else str(g.get("run_count", 0))
        )
        lines.append(
            f"| `{g['display_label']}` | {run_cnt_str} | `{_fmt_int_list(conc.get('review_teams_observed', ()))}` | "
            f"{_fmt_s(spd.get('representative_turn_p50_ms'))} | {_fmt_s(inf_succ.get('p95_ms'))} | "
            f"{_fmt_role_range(spd.get('inference_role_p50_range_ms'))} | {mult_str} | "
            f"{_fmt_pct(outc.get('timeout_rate'))} | {outc.get('cyber_filter_rejections', 0)} | "
            f"{_fmt_m(wt.get('mean_inference_wall_ms'))} | {_fmt_m(wt.get('mean_run_wall_ms'))} | "
            f"{_fmt_num(tok.get('mean_total_tokens'))} |"
        )

    lines.extend(
        [
            "",
            "## 3. Per-Role Call Latency Breakdown by Model",
            "",
            "| Model (Reasoning) | Job | Role | Calls | Succeeded | Timed Out | Failed | Succeeded `p50` | Succeeded `p95` | All-Calls `p50` | Max Latency |",
            "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for g in groups:
        for rrow in (g.get("call_speed") or {}).get("by_role", ()):
            sl = rrow.get("succeeded_latency") or {}
            al = rrow.get("all_latency") or {}
            lines.append(
                f"| `{g['display_label']}` | `{rrow['job_id']}` | `{rrow['role']}` | "
                f"{rrow.get('total_calls', 0)} | {rrow.get('succeeded_calls', 0)} | "
                f"{rrow.get('timed_out_calls', 0)} | {rrow.get('failed_calls', 0)} | "
                f"{_fmt_s(sl.get('p50_ms'))} | {_fmt_s(sl.get('p95_ms'))} | "
                f"{_fmt_s(al.get('p50_ms'))} | {_fmt_s(al.get('max_ms'))} |"
            )

    lines.extend(
        [
            "",
            "## 4. Per-Run Concurrency, Budgets & Wall-Time Decomposition",
            "",
            "| Run ID | Stage | Profile | Model (Reasoning) | `review_teams` | Inf Max In / Timeout | Calls (OK / TO / Fail) | Cyber Filter | Inf Turn `p50` | Role `p50` Range | Inf Wall | OWASP Wall | Run Wall |",
            "| --- | --- | --- | --- | ---: | --- | --- | ---: | ---: | --- | ---: | ---: | ---: |",
        ]
    )
    for r in runs:
        t = r.get("telemetry") or {}
        conc = t.get("concurrency") or {}
        caps = (t.get("configured_caps") or {}).get("inference_default") or {}
        outc = t.get("call_outcomes") or {}
        spd = t.get("call_speed") or {}
        wt = t.get("wall_time") or {}
        inf_succ = spd.get("inference_succeeded_calls") or {}
        succ = spd.get("succeeded_calls") or {}
        turn_p50 = inf_succ.get("p50_ms") if inf_succ.get("p50_ms") is not None else succ.get("p50_ms")
        _, mod_disp = _group_label(
            t.get("primary_provider"),
            t.get("primary_model"),
            t.get("primary_reasoning"),
            _club_deployment_tuple(t.get("independent_review_club")),
        )
        cap_to_ms = int(caps["timeout_seconds"]) * 1000 if isinstance(caps.get("timeout_seconds"), int) else None
        cap_txt = f"{_fmt_num(caps.get('max_input_tokens'))} / {_fmt_s(cap_to_ms)}"
        calls_txt = f"{outc.get('succeeded_calls', 0)} / {outc.get('timed_out_calls', 0)} / {outc.get('failed_calls', 0)}"
        lines.append(
            f"| `{r['run_id']}` | `{r['stage']}` | `{t.get('profile_name') or 'n/a'}` | `{mod_disp}` | "
            f"{_fmt_num(conc.get('review_teams'))} | {cap_txt} | {calls_txt} | "
            f"{outc.get('cyber_filter_rejections', 0)} | {_fmt_s(turn_p50)} | "
            f"{_fmt_role_range(spd.get('inference_role_p50_range_ms'))} | "
            f"{_fmt_m(wt.get('inference_security_review_wall_ms'))} | "
            f"{_fmt_m(wt.get('owasp_control_assessment_wall_ms'))} | {_fmt_m(wt.get('run_wall_time_ms'))} |"
        )

    if rows := _verifier_rows(runs):
        lines += ["", "**Independent verifiers.** Every claim is checked by all of them, and only a claim all of them "
                      "confirmed is an issue. Runs not listed had one verifier.", "",
                  f"| {' | '.join(_VERIFIER_HEADINGS)} |", "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
                  *(f"| {' | '.join(row)} |" for row in rows)]
    if unchecked := _unchecked_claims(runs):
        lines += ["", f"### {UNCHECKED_TITLE}", "", UNCHECKED_NOTE, ""]
        for run_id, claims in unchecked:
            if isinstance(claims, str):
                lines.append(f"- `{run_id}`: {claims}")
                continue
            lines.append(f"- `{run_id}`: {len(claims)} claim(s)")
            for index, claim in enumerate(claims, 1):
                lines.append(f"  {index}. {_markdown_text(claim['title'] or claim['claim_id'])}")
                lines += [f"     - {label}: {_markdown_text(text)}" for label, text in claim_facts(claim)]

    lines.extend(
        [
            "",
            "## 5. Model-vs-Model Security Efficacy & Ground-Truth Recall",
            "",
            "| Model (Reasoning) | Pub Runs | Mean Confirmed (Min-Max) | Mean Crit / High / Med / Low / Unrated | Mean SAST-Only | Mean Hunter-Only | Mean PoC | Mean Fixes | Within-Model Jaccard | Mean Code Recall | Mean Precision | Tokens / Confirmed |",
            "| --- | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for g in groups:
        eff = g.get("efficacy") or {}
        tok = g.get("tokens") or {}
        wj = eff.get("within_model_controlled_jaccard") or {}
        gt = eff.get("smoke_ground_truth_means") or {}
        c_mean = eff.get("confirmed_mean")
        c_txt = (
            f"{c_mean:.1f} ({eff.get('confirmed_min')}-{eff.get('confirmed_max')})"
            if isinstance(c_mean, (int, float))
            else "n/a"
        )
        sev_txt = (
            f"{_fmt_num(eff.get('critical_mean'))} / {_fmt_num(eff.get('high_mean'))} / "
            f"{_fmt_num(eff.get('medium_mean'))} / {_fmt_num(eff.get('low_mean'))} / "
            f"{_fmt_num(eff.get('unrated_mean'))}"
        )
        lines.append(
            f"| `{g['display_label']}` | {g.get('published_run_count', 0)} | {c_txt} | {sev_txt} | "
            f"{_fmt_num(eff.get('sast_only_mean'))} | {_fmt_num(eff.get('hunter_only_mean'))} | "
            f"{_fmt_num(eff.get('poc_generated_mean'))} | {_fmt_num(eff.get('remediation_build_checked_mean'))} | "
            f"{_fmt_pct(wj.get('value'))} | {_fmt_pct(gt.get('code_tp_recall'))} | "
            f"{_fmt_pct(gt.get('precision'))} | {_fmt_num(tok.get('mean_tokens_per_confirmed_finding'))} |"
        )

    cm = payload.get("cross_model_finding_matrix") if isinstance(payload.get("cross_model_finding_matrix"), Mapping) else {}
    if cm.get("available"):
        lines.extend(
            [
                "",
                f"## 6. Cross-Model Finding Agreement on `{str(cm.get('source_revision') or '')[:16]}`",
                "",
                f"- **Union of Confirmed Root-Cause Fingerprints:** `{cm.get('union_confirmed_fingerprints', 0)}`",
                f"- **Confirmed by Every Observed Model:** `{cm.get('confirmed_by_all_models', 0)}`",
            ]
        )
        excl = cm.get("exclusive_by_model") if isinstance(cm.get("exclusive_by_model"), Mapping) else {}
        for lbl, cnt in sorted(excl.items()):
            lines.append(f"- **Exclusive to `{lbl}`:** `{cnt}`")
        pairs = cm.get("pairwise_relocated_jaccard") or ()
        if pairs:
            lines.extend(
                [
                    "",
                    "| Model A | Model B | Shared Confirmed | Union Confirmed | Relocated Jaccard |",
                    "| --- | --- | ---: | ---: | ---: |",
                ]
            )
            for p in pairs:
                jval = (p.get("jaccard") or {}).get("value")
                lines.append(
                    f"| `{p['model_a']}` | `{p['model_b']}` | {p['shared']} | {p['union']} | {_fmt_pct(jval)} |"
                )

    lines.append("")
    return "\n".join(lines)


def build_model_comparison_document(
    payload: Mapping[str, Any],
    *,
    source_date_epoch: int = 0,
) -> Document:
    """Build a ``reporting.model.Document`` for ``model-comparison-report.tex`` / ``.pdf``."""
    if payload.get("schema") != SCHEMA:
        raise ValueError(f"expected {SCHEMA}")

    tid = clean(str(payload.get("target_id") or "unknown-target"))
    curr_run = clean(str(payload.get("current_run_id") or "latest"))
    cohort = int(payload.get("cohort_size") or 0)
    distinct_models = int(payload.get("distinct_model_count") or 0)
    groups = [g for g in payload.get("model_groups", ()) if isinstance(g, Mapping)]
    runs = [r for r in payload.get("per_run_telemetry", ()) if isinstance(r, Mapping)]

    fastest_lbl = clean(str(payload.get("fastest_model_group") or "n/a"))
    fastest_s = _fmt_s(payload.get("fastest_turn_p50_ms"))
    slowest_mult = max(
        (
            float((g.get("call_speed") or {}).get("relative_turn_speed_vs_fastest"))
            for g in groups
            if isinstance((g.get("call_speed") or {}).get("relative_turn_speed_vs_fastest"), (int, float))
        ),
        default=1.0,
    )

    stats_block = Stats(
        (
            Stat("Models Compared", str(distinct_models), "supported"),
            Stat("Runs Analyzed", str(cohort), "supported"),
            Stat("Fastest Model", fastest_lbl, "confirmed" if payload.get("fastest_model_group") else "neutral"),
            Stat("Fastest Turn p50", fastest_s, "confirmed" if payload.get("fastest_turn_p50_ms") else "neutral"),
            Stat("Max Speed Spread", f"{slowest_mult:.1f}x" if distinct_models >= 2 else "1.0x", "neutral"),
        )
    )

    note_parts = [
        f"Target {tid} across {cohort} run(s) and {distinct_models} model configuration(s)."
    ]
    for g in groups:
        spd = g.get("call_speed") or {}
        conc = g.get("concurrency") or {}
        mult = spd.get("relative_turn_speed_vs_fastest")
        mult_txt = f"{mult:.1f}x vs fastest" if isinstance(mult, (int, float)) else "n/a"
        irc_g = g.get("independent_review_club") if isinstance(g.get("independent_review_club"), Mapping) else None
        irc_note = (
            f", club_profile=({irc_g.get('teams_configured')} teams, "
            f"{irc_g.get('logical_participants_total')} participants, "
            f"{_club_limit_text(irc_g.get('club_deadline_seconds'))})"
            if irc_g is not None
            else ""
        )
        note_parts.append(
            f"{clean(str(g['display_label']))}: role p50 {_fmt_role_range(spd.get('inference_role_p50_range_ms'))}/turn "
            f"(p50 {_fmt_s(spd.get('representative_turn_p50_ms'))}, {mult_txt}), "
            f"review_teams=[{_fmt_int_list(conc.get('review_teams_observed', ()))}]{irc_note}."
        )

    blocks: list[Any] = [
        stats_block,
        Note(" ".join(note_parts)),
    ]

    if groups:
        speed_bars = tuple(
            Bar(
                clean(str(g["display_label"])[:28]),
                round(float((g.get("call_speed") or {}).get("representative_turn_p50_ms") or 0) / 1000.0, 2),
                _fmt_s((g.get("call_speed") or {}).get("representative_turn_p50_ms")),
                "supported",
            )
            for g in groups
        )
        blocks.extend(
            [
                Heading(1, "Model-vs-model call speed, concurrency and reliability", "speed-summary"),
                BarChart(
                    title="Inference succeeded per-turn p50 latency by model (lower is faster)",
                    unit="seconds",
                    bars=speed_bars,
                    caption="Pooled succeeded per-turn latency in job_inference_security_review.",
                ),
                Box(
                    BoxKind.RESULT,
                    "Side-by-side model speed, throttling and timeout summary",
                    items=(
                        table(
                            (
                                "Model",
                                "Runs",
                                "Teams",
                                "Turn p50",
                                "Role p50 Range",
                                "Rel Speed",
                                "Timeout",
                                "Cyber",
                                "Inf Wall",
                            ),
                            [
                                (
                                    str(g["display_label"]),
                                    str(g.get("run_count", 0)),
                                    _fmt_int_list((g.get("concurrency") or {}).get("review_teams_observed", ())),
                                    _fmt_s((g.get("call_speed") or {}).get("representative_turn_p50_ms")),
                                    _fmt_role_range((g.get("call_speed") or {}).get("inference_role_p50_range_ms")),
                                    (
                                        f"{(g.get('call_speed') or {}).get('relative_turn_speed_vs_fastest'):.1f}x"
                                        if isinstance(
                                            (g.get("call_speed") or {}).get("relative_turn_speed_vs_fastest"),
                                            (int, float),
                                        )
                                        else "n/a"
                                    ),
                                    _fmt_pct((g.get("call_outcomes") or {}).get("timeout_rate")),
                                    str((g.get("call_outcomes") or {}).get("cyber_filter_rejections", 0)),
                                    _fmt_m((g.get("wall_time") or {}).get("mean_inference_wall_ms")),
                                )
                                for g in groups
                            ],
                            LIMITS,
                            widths=(0.21, 0.06, 0.08, 0.10, 0.16, 0.09, 0.10, 0.08, 0.12),
                        ),
                    ),
                ),
                Heading(1, "Per-role call latency breakdown", "role-speed"),
                Box(
                    BoxKind.EVIDENCE,
                    "Per-role succeeded and overall call latencies across runs",
                    items=(
                        table(
                            ("Model", "Role", "Calls", "OK", "TO", "Succ p50", "Succ p95", "Max"),
                            [
                                (
                                    str(g["display_label"]),
                                    str(rrow["role"]),
                                    str(rrow.get("total_calls", 0)),
                                    str(rrow.get("succeeded_calls", 0)),
                                    str(rrow.get("timed_out_calls", 0)),
                                    _fmt_s((rrow.get("succeeded_latency") or {}).get("p50_ms")),
                                    _fmt_s((rrow.get("succeeded_latency") or {}).get("p95_ms")),
                                    _fmt_s((rrow.get("all_latency") or {}).get("max_ms")),
                                )
                                for g in groups
                                for rrow in (g.get("call_speed") or {}).get("by_role", ())
                            ],
                            LIMITS,
                            widths=(0.22, 0.24, 0.08, 0.08, 0.08, 0.10, 0.10, 0.10),
                        ),
                    ),
                ),
                Heading(1, "Security efficacy and recall by model", "efficacy"),
                Box(
                    BoxKind.VERIFICATION,
                    "Confirmed findings, lane attribution, qualification and ground-truth recall",
                    items=(
                        table(
                            (
                                "Model",
                                "Pub",
                                "Mean Conf",
                                "C/H/M/L/U",
                                "SAST",
                                "Hunter",
                                "Fixes",
                                "Jaccard",
                                "Recall",
                                "Precision",
                            ),
                            [
                                (
                                    str(g["display_label"]),
                                    str(g.get("published_run_count", 0)),
                                    _fmt_num((g.get("efficacy") or {}).get("confirmed_mean")),
                                    (
                                        f"{_fmt_num((g.get('efficacy') or {}).get('critical_mean'))}/"
                                        f"{_fmt_num((g.get('efficacy') or {}).get('high_mean'))}/"
                                        f"{_fmt_num((g.get('efficacy') or {}).get('medium_mean'))}/"
                                        f"{_fmt_num((g.get('efficacy') or {}).get('low_mean'))}/"
                                        f"{_fmt_num((g.get('efficacy') or {}).get('unrated_mean'))}"
                                    ),
                                    _fmt_num((g.get("efficacy") or {}).get("sast_only_mean")),
                                    _fmt_num((g.get("efficacy") or {}).get("hunter_only_mean")),
                                    _fmt_num((g.get("efficacy") or {}).get("remediation_build_checked_mean")),
                                    _fmt_pct(
                                        ((g.get("efficacy") or {}).get("within_model_controlled_jaccard") or {}).get(
                                            "value"
                                        )
                                    ),
                                    _fmt_pct(
                                        ((g.get("efficacy") or {}).get("smoke_ground_truth_means") or {}).get(
                                            "code_tp_recall"
                                        )
                                    ),
                                    _fmt_pct(
                                        ((g.get("efficacy") or {}).get("smoke_ground_truth_means") or {}).get(
                                            "precision"
                                        )
                                    ),
                                )
                                for g in groups
                            ],
                            LIMITS,
                            widths=(0.18, 0.05, 0.09, 0.16, 0.08, 0.08, 0.07, 0.10, 0.09, 0.10),
                        ),
                    ),
                ),
            ]
        )

    if runs:
        blocks.extend(
            [
                Heading(1, "Per-run concurrency and wall-time decomposition", "per-run"),
                Box(
                    BoxKind.RESULT,
                    "Run-by-run profile, review_teams, call outcomes and wall-time split",
                    items=(
                        table(
                            ("Run ID", "Model", "Teams", "OK/TO/Fail", "Turn p50", "Inf Wall", "OWASP", "Run Wall"),
                            [
                                (
                                    str(r["run_id"]),
                                    _group_label(
                                        (r.get("telemetry") or {}).get("primary_provider"),
                                        (r.get("telemetry") or {}).get("primary_model"),
                                        (r.get("telemetry") or {}).get("primary_reasoning"),
                                        _club_deployment_tuple(
                                            (r.get("telemetry") or {}).get("independent_review_club")
                                        ),
                                    )[1],
                                    _fmt_num(((r.get("telemetry") or {}).get("concurrency") or {}).get("review_teams")),
                                    (
                                        f"{((r.get('telemetry') or {}).get('call_outcomes') or {}).get('succeeded_calls', 0)}/"
                                        f"{((r.get('telemetry') or {}).get('call_outcomes') or {}).get('timed_out_calls', 0)}/"
                                        f"{((r.get('telemetry') or {}).get('call_outcomes') or {}).get('failed_calls', 0)}"
                                    ),
                                    _fmt_s(
                                        (
                                            ((r.get("telemetry") or {}).get("call_speed") or {}).get(
                                                "inference_succeeded_calls"
                                            )
                                            or {}
                                        ).get("p50_ms")
                                    ),
                                    _fmt_m(
                                        ((r.get("telemetry") or {}).get("wall_time") or {}).get(
                                            "inference_security_review_wall_ms"
                                        )
                                    ),
                                    _fmt_m(
                                        ((r.get("telemetry") or {}).get("wall_time") or {}).get(
                                            "owasp_control_assessment_wall_ms"
                                        )
                                    ),
                                    _fmt_m(((r.get("telemetry") or {}).get("wall_time") or {}).get("run_wall_time_ms")),
                                )
                                for r in runs
                            ],
                            LIMITS,
                            widths=(0.16, 0.21, 0.07, 0.14, 0.10, 0.11, 0.10, 0.11),
                        ),
                    ),
                ),
            ]
        )

    if rows := _verifier_rows(runs):
        blocks.append(Box(BoxKind.VERIFICATION, "Independent verifiers per run", items=(
            table(_VERIFIER_HEADINGS, rows, LIMITS, widths=(0.20, 0.25, 0.11, 0.13, 0.09, 0.09, 0.13)),)))
    if unchecked := _unchecked_claims(runs):
        blocks += [Heading(2, UNCHECKED_TITLE, "confirmed-unchecked"), Box(BoxKind.RESULT, "Claims to look at first", items=(
            Para(UNCHECKED_NOTE),
            *(Para(f"{run_id}: {claims if isinstance(claims, str) else f'{len(claims)} claim(s)'}")
              for run_id, claims in unchecked)))]
        for run_id, claims in unchecked:
            blocks += [Box(BoxKind.CLAIM, clean(claim["title"] or claim["claim_id"]), items=(
                Fields(tuple(Field(label, clean(text)) for label, text in (("Run", run_id), *claim_facts(claim)))),))
                for claim in (() if isinstance(claims, str) else claims)]

    blocks.extend(
        [
            Heading(1, "Provenance", "provenance"),
            Box(
                BoxKind.PROVENANCE,
                "Model-vs-model comparison provenance",
                items=(
                    Fields(
                        (
                            field("Schema", SCHEMA, LIMITS, mono=True),
                            field("Target ID", tid, LIMITS, mono=True),
                            field("Cohort size", str(cohort), LIMITS, mono=True),
                            field("Distinct models", str(distinct_models), LIMITS, mono=True),
                            field("Renderer", RENDERER, LIMITS, mono=True),
                        )
                    ),
                ),
            ),
        ]
    )

    head_sha = hashlib.sha256(canonical_json(payload)).hexdigest()
    return Document(
        title="Model-vs-Model Comparison",
        run_id=curr_run,
        subtitle=f"Target {tid} ({distinct_models} model(s), {cohort} run(s))",
        status_badge="COMPARED" if distinct_models >= 2 else "BASELINE",
        status_tone="confirmed" if distinct_models >= 2 else "supported",
        source_date_epoch=source_date_epoch,
        ledger_head=head_sha,
        blocks=tuple(blocks),
        renderer=RENDERER,
        head_label="comparison sha256",
    )


def write_model_comparison_outputs(
    run_root: Path,
    *,
    history_root: Path,
    comparison_payload: Mapping[str, Any],
    render_pdf: bool = True,
    timeout_seconds: int = 600,
    max_tex_bytes: int = 8_388_608,
    max_pdf_bytes: int = 16_777_216,
    repository_root: Path | None = None,
    executor_factory: ExecutorFactory = ContainerExecutor,
    out_dir: Path | None = None,
    write_run_artifacts: bool = True,
    update_history_latest: bool = True,
    source_date_epoch: int = 0,
) -> dict[str, Any]:
    """Write ``model-comparison-report.{json,md,tex,pdf}`` and target ``latest-model-comparison.{json,md}``."""
    run = Path(run_root).resolve()
    target_out = (
        (run / OUTPUT_DIRECTORY) if write_run_artifacts else Path(out_dir or (run / OUTPUT_DIRECTORY)).resolve()
    )
    target_out.mkdir(parents=True, exist_ok=True)

    json_bytes = canonical_json(comparison_payload)
    md_bytes = render_model_comparison_markdown(comparison_payload).encode("utf-8")

    atomic_bytes(target_out / JSON_NAME, json_bytes)
    atomic_bytes(target_out / MD_NAME, md_bytes)

    if update_history_latest:
        tid = normalize_target_id(str(comparison_payload.get("target_id") or "unknown-target"))
        target_hist_dir = Path(history_root).resolve() / tid
        target_hist_dir.mkdir(parents=True, exist_ok=True)
        atomic_bytes(target_hist_dir / LATEST_JSON_NAME, json_bytes)
        atomic_bytes(target_hist_dir / LATEST_MD_NAME, md_bytes)

    doc = build_model_comparison_document(comparison_payload, source_date_epoch=source_date_epoch)
    receipt = render_latex_pdf_with_receipt(
        run_root=run,
        out_dir=target_out,
        document=doc,
        tex_name=TEX_NAME,
        pdf_name=PDF_NAME,
        log_name=LOG_NAME,
        pdfinfo_name=PDFINFO_NAME,
        receipt_name=RECEIPT_NAME,
        receipt_schema=RECEIPT_SCHEMA,
        renderer_id=RENDERER,
        render_pdf=render_pdf,
        timeout_seconds=timeout_seconds,
        max_tex_bytes=max_tex_bytes,
        max_pdf_bytes=max_pdf_bytes,
        repository_root=repository_root,
        executor_factory=executor_factory,
        source_date_epoch=source_date_epoch,
    )

    if out_dir is not None and write_run_artifacts:
        mirror = Path(out_dir).resolve()
        if mirror != target_out.resolve():
            mirror.mkdir(parents=True, exist_ok=True)
            for fname in (JSON_NAME, MD_NAME, TEX_NAME, PDF_NAME, RECEIPT_NAME):
                src_file = target_out / fname
                if src_file.is_file():
                    shutil.copyfile(src_file, mirror / fname)
    return receipt


__all__ = [
    "CORE_INFERENCE_ROLES",
    "DISPLAY_ROLE_ORDER",
    "JSON_NAME",
    "LATEST_JSON_NAME",
    "LATEST_MD_NAME",
    "MD_NAME",
    "OUTPUT_DIRECTORY",
    "PDF_NAME",
    "RECEIPT_NAME",
    "RECEIPT_SCHEMA",
    "RENDERER",
    "SCHEMA",
    "TELEMETRY_RECORD_SCHEMA",
    "TELEMETRY_SUBDIR",
    "TEX_NAME",
    "archive_run_model_telemetry",
    "build_model_comparison_document",
    "build_model_comparison_report",
    "extract_run_model_telemetry",
    "load_or_extract_run_model_telemetry",
    "render_model_comparison_markdown",
    "summarize_run_model_telemetry",
    "write_model_comparison_outputs",
]

