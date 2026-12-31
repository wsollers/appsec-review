#!/usr/bin/env python3
"""Idempotently package a completed review run into a self-contained comparison archive.

Layout under ``<dest-root>/<run-id>-<profile-slug>/``:
  - ``reports/executive/`` (``final-report.{pdf,html,md,json}``, ``findings.sarif``, ``final-publication-gate.json``)
  - ``reports/detailed-findings/`` (``detailed-finding-report.{pdf,html,json}``)
  - ``reports/openvex/`` (``openvex*.json``)
  - ``reports/suite/`` (all 6 HTML suite reports + ``suite-summary.json``)
  - ``reports/telemetry/`` (``telemetry-report.pdf``, ``monitor-snapshot.json``)
  - ``dossiers/`` (``pdf/*.pdf`` and ``items/*`` from ``job_dossier_publication``)
  - ``findings/FINDINGS-SUMMARY.md`` (markdown summary table of packages/states/CWEs)
  - ``metrics/`` (``smoke-score.txt`` when ``--smoke-guide`` is given or already present, ``effectiveness-funnel.json``)
  - ``README.md`` (run/profile/model/jobs/findings/dossiers/PoCs/Lean verdicts/HTML suite links)

Also idempotently inserts or updates the ``<run-id>-<profile-slug>`` row in ``<dest-root>/INDEX.md``.
Never mutates ``<runs-root>/<run-id>``.
"""
from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Mapping, Sequence
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from appsec_review.observability.funnel import compute_run_funnel  # noqa: E402
from appsec_review.reporting.suite import (  # noqa: E402
    SUITE_ARTIFACTS,
    SUITE_SUMMARY_FILENAME,
    write_report_suite,
)
from appsec_review.storage import atomic_bytes, atomic_json, refuse_archived  # noqa: E402

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9._-]+")
_ATTEMPT_RE = re.compile(r"^attempt_\d{4,}$")

_PROFILE_SLUGS: Mapping[str, str] = {
    "copilot-prod-opus-5.6": "opus-5.6",
    "copilot-prod-opus-5.5": "opus-5.5",
    "copilot-dev-opus-5.5": "dev-opus-5.5",
    "copilot-prod-neon-hydrogen": "neon-hydrogen",
    "copilot-prod-neon": "neon",
    "copilot-prod-neon-no-build": "neon-no-build",
    "copilot-prod-astra-6.2": "astra-6.2",
    "copilot-dev-astra-6.2": "dev-astra-6.2",
    "copilot-carbon-prod": "gemini-4-carbon",
    "copilot-dev-gemini": "dev-gemini-4-carbon",
    "copilot-prod-hybrid": "hybrid",
    "copilot-prod": "copilot-prod",
    "copilot-dev": "copilot-dev",
    "copilot-fast-triage": "copilot-fast-triage",
    "fast-triage": "fast-triage",
    "prod": "prod",
    "dev": "dev",
    "wsollers1-dev": "wsollers1-dev",
}

_ACCEPTED_JOB_STATUSES = frozenset({"SUCCEEDED", "COMPLETED_WITH_GAPS", "NOT_APPLICABLE"})


def _read_json_safe(path: Path) -> Mapping[str, Any] | None:
    if not path.is_file():
        return None
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return loaded if isinstance(loaded, Mapping) else None


def _write_file(dest: Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        try:
            os.chmod(dest, 0o644)
        except OSError:
            pass
    atomic_bytes(dest, data)
    try:
        os.chmod(dest, 0o644)
    except OSError:
        pass


def _copy_if_present(src: Path, dest: Path) -> bool:
    if not src.is_file():
        return False
    _write_file(dest, src.read_bytes())
    return True


def _copy_tree_files(src_dir: Path, dest_dir: Path) -> int:
    if not src_dir.is_dir():
        return 0
    copied = 0
    for item in sorted(src_dir.rglob("*")):
        if not item.is_file():
            continue
        rel = item.relative_to(src_dir)
        _write_file(dest_dir / rel, item.read_bytes())
        copied += 1
    return copied


def _resolve_attempt_dir(run_root: Path, job_id: str, instance: str = "default") -> Path | None:
    inst_dir = run_root / "jobs" / job_id / instance
    if not inst_dir.is_dir():
        return None
    current = inst_dir / "current"
    if current.is_dir():
        return current
    attempts = sorted(
        p for p in inst_dir.iterdir() if p.is_dir() and _ATTEMPT_RE.fullmatch(p.name)
    )
    return attempts[-1] if attempts else None


def _find_first_file(root: Path | None, names: Sequence[str]) -> Path | None:
    if root is None or not root.is_dir():
        return None
    wanted = set(names)
    for candidate in sorted(root.rglob("*")):
        if candidate.is_file() and candidate.name in wanted:
            return candidate
    return None


def derive_profile_slug(
    profile: str | None,
    primary_model: str | None = None,
    explicit_slug: str | None = None,
) -> str:
    if explicit_slug and explicit_slug.strip():
        cleaned_exp = _SLUG_CLEAN_RE.sub("-", explicit_slug.strip().lower()).strip("-")
        if cleaned_exp:
            return cleaned_exp
    if profile:
        prof = profile.strip()
        if prof in _PROFILE_SLUGS:
            return _PROFILE_SLUGS[prof]
        for prefix in ("copilot-prod-", "copilot-"):
            if prof.startswith(prefix) and len(prof) > len(prefix):
                prof = prof[len(prefix):]
                break
        cleaned = _SLUG_CLEAN_RE.sub("-", prof.lower()).strip("-")
        if cleaned:
            return cleaned
    if primary_model:
        cleaned_mod = _SLUG_CLEAN_RE.sub("-", primary_model.strip().lower()).strip("-")
        if cleaned_mod:
            return cleaned_mod
    return "unknown"


def _extract_run_identity(run_root: Path) -> tuple[str | None, str | None, str | None, str | None]:
    """Return ``(profile, provider, primary_model, primary_reasoning)``."""
    profile: str | None = None
    run_doc = _read_json_safe(run_root / "run.json")
    if run_doc and isinstance(run_doc.get("profile"), str) and run_doc["profile"].strip():
        profile = run_doc["profile"].strip()

    manifest = _read_json_safe(run_root / "data" / "configuration" / "manifest.json")
    if profile is None and manifest:
        sel = manifest.get("selection")
        if isinstance(sel, Mapping) and isinstance(sel.get("profile"), str) and sel["profile"].strip():
            profile = sel["profile"].strip()

    resolved = _read_json_safe(run_root / "data" / "configuration" / "resolved.json")
    provider: str | None = None
    model: str | None = None
    reasoning: str | None = None
    if resolved:
        if profile is None:
            cp = resolved.get("configuration_profile")
            if isinstance(cp, Mapping) and isinstance(cp.get("name"), str) and cp["name"].strip():
                profile = cp["name"].strip()
        jobs_cfg = resolved.get("jobs")
        if isinstance(jobs_cfg, Mapping):
            isr_models = (
                ((jobs_cfg.get("job_inference_security_review") or {}).get("settings") or {}).get("models")
                if isinstance(jobs_cfg.get("job_inference_security_review"), Mapping)
                else None
            )
            if isinstance(isr_models, Mapping) and isinstance(isr_models.get("default"), Mapping):
                def_m = isr_models["default"]
                provider = str(def_m.get("provider") or "").strip() or None
                model = str(def_m.get("model") or "").strip() or None
                reasoning = str(def_m.get("reasoning") or "").strip() or None
    return profile, provider, model, reasoning


def _count_accepted_jobs(run_root: Path) -> tuple[int, int]:
    jobs_dir = run_root / "jobs"
    if not jobs_dir.is_dir():
        return 0, 0
    total = 0
    accepted = 0
    for job_dir in sorted(jobs_dir.iterdir()):
        if not job_dir.is_dir():
            continue
        attempt = _resolve_attempt_dir(run_root, job_dir.name)
        if attempt is None:
            continue
        total += 1
        status_doc = _read_json_safe(attempt / "status.json")
        term = str((status_doc or {}).get("terminal_status") or "").upper()
        if term in _ACCEPTED_JOB_STATUSES:
            accepted += 1
    return accepted, total


def _collect_findings_rows(run_root: Path) -> tuple[list[dict[str, Any]], Counter[str]]:
    isr_attempt = _resolve_attempt_dir(run_root, "job_inference_security_review")
    rows: list[dict[str, Any]] = []
    by_state: Counter[str] = Counter()
    if isr_attempt is None:
        return rows, by_state

    out_dir = isr_attempt / "out"
    claims_by_id: dict[str, Mapping[str, Any]] = {}
    relations_by_claim: dict[str, Sequence[Any]] = {}
    proj_path = _find_first_file(out_dir, ("projection.json",))
    proj_doc = _read_json_safe(proj_path) if proj_path is not None else None
    if proj_doc:
        for raw_c in proj_doc.get("claims") or ():
            if isinstance(raw_c, Mapping) and isinstance(raw_c.get("claim_id"), str):
                claims_by_id[raw_c["claim_id"]] = raw_c
        if isinstance(proj_doc.get("relations"), Mapping):
            relations_by_claim = {
                str(k): v for k, v in proj_doc["relations"].items() if isinstance(v, list)
            }

    finding_files: list[Path] = []
    sf_dir = out_dir / "scores_and_findings" / "findings"
    if sf_dir.is_dir():
        finding_files.extend(sorted(sf_dir.glob("*.json")))
    club_f_dir = out_dir / "independent_club_verification" / "promoted" / "findings"
    if club_f_dir.is_dir():
        finding_files.extend(sorted(club_f_dir.glob("*.json")))

    seen_ids: set[str] = set()
    for fp_path in finding_files:
        doc = _read_json_safe(fp_path)
        if not doc:
            continue
        fp_id = str(doc.get("finding_package_id") or fp_path.stem)
        if fp_id in seen_ids:
            continue
        seen_ids.add(fp_id)
        cid = str(doc.get("claim_id") or "")
        c_doc = claims_by_id.get(cid, {})
        state = str(doc.get("state") or c_doc.get("state") or "unknown")
        by_state[state] += 1
        sb = doc.get("ship_block") if isinstance(doc.get("ship_block"), Mapping) else {}
        sb_in = sb.get("inputs") if isinstance(sb.get("inputs"), Mapping) else {}
        sb_ts = sb_in.get("technical_severity") if isinstance(sb_in.get("technical_severity"), Mapping) else {}
        sev_raw = (
            sb.get("technical_severity")
            or sb_ts.get("rating")
            or doc.get("technical_severity")
            or ((doc.get("severity") or {}).get("technical_severity") if isinstance(doc.get("severity"), Mapping) else None)
            or doc.get("severity")
            or sb.get("technical_severity_floor")
            or sb_ts.get("severity_floor")
        )
        severity = str(sev_raw) if isinstance(sev_raw, str) and sev_raw.strip() else "unrated"
        cwe = str(doc.get("weakness_cwe") or doc.get("cwe") or c_doc.get("weakness_cwe") or "").strip()
        loc = ""
        for rel in relations_by_claim.get(cid, ()):
            if isinstance(rel, Mapping) and isinstance(rel.get("locator"), str) and rel["locator"].strip():
                loc = rel["locator"].split("#", 1)[0]
                break
        if not loc:
            try:
                loc = fp_path.relative_to(run_root).as_posix()
            except ValueError:
                loc = fp_path.name
        title = str(doc.get("title") or c_doc.get("statement") or cid or fp_id).replace("\n", " ").strip()[:160]
        rows.append({
            "package_id": fp_id,
            "claim_id": cid,
            "state": state,
            "severity": severity,
            "cwe": cwe,
            "location": loc,
            "title": title,
        })

    rows.sort(
        key=lambda r: (
            0 if r["state"] == "confirmed" else (1 if r["state"] == "supported" else 2),
            r["package_id"],
        )
    )
    return rows, by_state


def _render_findings_summary_md(
    run_id: str,
    pkg_name: str,
    rows: Sequence[Mapping[str, Any]],
    by_state: Counter[str],
    gate_doc: Mapping[str, Any] | None,
) -> str:
    confirmed = by_state.get("confirmed", 0)
    total = len(rows)
    backlog = max(0, total - confirmed)
    gate_status = (
        gate_doc.get("status")
        if isinstance(gate_doc, Mapping) and gate_doc.get("status") is not None
        else "unavailable"
    )
    lines = [
        f"# Findings Summary - `{run_id}` (`{pkg_name}`)",
        "",
        f"- **Report / Gate status**: `{gate_status}`",
        f"- **Finding packages**: `{total}` (`{confirmed}` publishable confirmed, `{backlog}` verification backlog)",
        "",
        "| # | Package / Claim ID | State | Severity | CWE | Primary Location | Title / Summary |",
        "|---:|---|---|---|---|---|---|",
    ]
    if not rows:
        lines.append("| - | *(none)* | `none` | `n/a` | `` | `-` | No finding packages published |")
    else:
        for idx, row in enumerate(rows, start=1):
            short_id = str(row["package_id"])[:22]
            cwe_str = str(row["cwe"]).replace("|", "/")
            loc_str = str(row["location"]).replace("|", "/")
            title_str = str(row["title"]).replace("|", "/")
            lines.append(
                f"| {idx} | `{short_id}` | `{row['state']}` | `{row['severity']}` | `{cwe_str}` | `{loc_str}` | {title_str} |"
            )
    return "\n".join(lines) + "\n"


def _resolve_answer_key_path(smoke_guide: Path) -> Path:
    resolved = Path(smoke_guide).resolve()
    if resolved.is_file():
        return resolved
    for rel in (Path("cpp") / "answer-key.json", Path("answer-key.json")):
        candidate = resolved / rel
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"no answer-key.json found under {resolved}")


def _update_index_md(
    index_path: Path,
    *,
    pkg_name: str,
    model_cell: str,
    jobs_cell: str,
    findings_cell: str,
    dossiers_cell: str,
    has_exec_pdf: bool,
    has_detailed_pdf: bool,
    has_smoke_score: bool,
) -> None:
    exec_cell = f"[PDF]({pkg_name}/reports/executive/final-report.pdf)" if has_exec_pdf else "n/a"
    det_cell = (
        f"[PDF]({pkg_name}/reports/detailed-findings/detailed-finding-report.pdf)"
        if has_detailed_pdf
        else "n/a"
    )
    tail_cell = (
        f"[Suite]({pkg_name}/reports/suite/metrics-telemetry-report.html)"
        + (f" / [Score]({pkg_name}/metrics/smoke-score.txt)" if has_smoke_score else "")
    )
    new_row = (
        f"| [`{pkg_name}`]({pkg_name}/README.md) | {model_cell} | `{jobs_cell}` | "
        f"`{findings_cell}` | `{dossiers_cell}` | {exec_cell} | {det_cell} | {tail_cell} |"
    )
    row_marker = f"[`{pkg_name}`]("

    if not index_path.is_file():
        content = "\n".join([
            "# AppSec Review Post-Run Comparison Archives",
            "",
            "## Run Directories",
            "",
            "| Run Directory | Model | Jobs | Findings (Pub/Total) | Dossiers | Executive PDF | Detailed PDF | Suite & Metrics |",
            "|---|---|---:|---:|---:|---|---|---|",
            new_row,
            "",
        ])
        _write_file(index_path, content.encode("utf-8"))
        return

    existing_lines = index_path.read_text(encoding="utf-8").splitlines()
    replaced = False
    out_lines: list[str] = []
    last_table_idx = -1
    in_run_table = False

    for idx, line in enumerate(existing_lines):
        stripped = line.strip()
        if stripped.startswith("| Run Directory |"):
            in_run_table = True
        elif in_run_table and not stripped.startswith("|"):
            in_run_table = False

        if row_marker in line and stripped.startswith("|"):
            if not replaced:
                out_lines.append(new_row)
                replaced = True
            continue

        out_lines.append(line)
        if in_run_table and stripped.startswith("|"):
            last_table_idx = len(out_lines) - 1

    if not replaced:
        if last_table_idx >= 0:
            out_lines.insert(last_table_idx + 1, new_row)
        else:
            if out_lines and out_lines[-1].strip():
                out_lines.append("")
            out_lines.extend([
                "## Run Directories",
                "",
                "| Run Directory | Model | Jobs | Findings (Pub/Total) | Dossiers | Executive PDF | Detailed PDF | Suite & Metrics |",
                "|---|---|---:|---:|---:|---|---|---|",
                new_row,
            ])

    _write_file(index_path, ("\n".join(out_lines).rstrip("\n") + "\n").encode("utf-8"))


def archive_run_comparison(
    runs_root: Path,
    run_id: str,
    dest_root: Path,
    *,
    smoke_guide: Path | None = None,
    profile_slug: str | None = None,
    repository_root: Path | None = None,
) -> dict[str, Any]:
    """Package ``<runs_root>/<run_id>`` into ``<dest_root>/<run_id>-<profile_slug>/`` idempotently."""
    clean_run_id = str(run_id).strip()
    if not _SAFE_SEGMENT_RE.fullmatch(clean_run_id):
        raise ValueError(f"invalid run_id {run_id!r}")

    resolved_runs_root = Path(runs_root).resolve()
    run_root = (resolved_runs_root / clean_run_id).resolve()
    if not run_root.is_dir():
        raise FileNotFoundError(f"run directory does not exist: {run_root}")
    refuse_archived(run_root)

    repo_root = Path(repository_root).resolve() if repository_root is not None else ROOT
    profile, provider, primary_model, primary_reasoning = _extract_run_identity(run_root)
    slug = derive_profile_slug(profile, primary_model, explicit_slug=profile_slug)
    pkg_name = f"{clean_run_id}-{slug}"

    resolved_dest_root = Path(dest_root).resolve()
    pkg_dir = resolved_dest_root / pkg_name

    # Ensure standard directory skeleton exists
    for rel_sub in (
        "reports/executive",
        "reports/detailed-findings",
        "reports/openvex",
        "reports/suite",
        "reports/telemetry",
        "dossiers",
        "findings",
        "metrics",
    ):
        (pkg_dir / rel_sub).mkdir(parents=True, exist_ok=True)

    # 1. Executive reports + SARIF + gate
    exec_dest = pkg_dir / "reports" / "executive"
    final_rep_attempt = _resolve_attempt_dir(run_root, "job_final_report_publication")
    final_rep_out = (final_rep_attempt / "out") if final_rep_attempt is not None else None
    for fname in (
        "final-report.pdf",
        "final-report.html",
        "final-report.md",
        "final-report.json",
        "findings.sarif",
    ):
        found = _find_first_file(final_rep_out, (fname,))
        if found is not None:
            _copy_if_present(found, exec_dest / fname)

    gate_attempt = _resolve_attempt_dir(run_root, "job_final_publication_gate")
    gate_file = _find_first_file(
        (gate_attempt / "out") if gate_attempt is not None else None,
        ("final-publication-gate.json",),
    )
    gate_doc: Mapping[str, Any] | None = None
    if gate_file is not None:
        _copy_if_present(gate_file, exec_dest / "final-publication-gate.json")
        gate_doc = _read_json_safe(gate_file)

    # 2. Detailed findings reports
    det_dest = pkg_dir / "reports" / "detailed-findings"
    det_attempt = _resolve_attempt_dir(run_root, "job_detailed_finding_report")
    det_out = (det_attempt / "out") if det_attempt is not None else None
    for fname in (
        "detailed-finding-report.pdf",
        "detailed-finding-report.html",
        "detailed-finding-report.json",
    ):
        found = _find_first_file(det_out, (fname,))
        if found is not None:
            _copy_if_present(found, det_dest / fname)

    # 3. OpenVEX documents
    vex_dest = pkg_dir / "reports" / "openvex"
    vex_attempt = _resolve_attempt_dir(run_root, "job_openvex_export")
    if vex_attempt is not None and (vex_attempt / "out").is_dir():
        for candidate in sorted((vex_attempt / "out").rglob("*.json")):
            if candidate.name.startswith("openvex") or "openvex" in candidate.name:
                _copy_if_present(candidate, vex_dest / candidate.name)

    # 4. 6-artifact HTML suite + suite-summary.json
    suite_dest = pkg_dir / "reports" / "suite"
    expected_suite_files = [*(item[1] for item in SUITE_ARTIFACTS), SUITE_SUMMARY_FILENAME]
    src_suite_dir = run_root / "data" / "telemetry" / "reports"
    if src_suite_dir.is_dir() and all((src_suite_dir / f).is_file() for f in expected_suite_files):
        for fname in expected_suite_files:
            _copy_if_present(src_suite_dir / fname, suite_dest / fname)
    elif (run_root / "data").is_dir():
        write_report_suite(
            run_root,
            out_dir=suite_dest,
            runs_dir=resolved_runs_root,
            include_inflight=False,
            repository_root=repo_root,
        )
        for fname in expected_suite_files:
            f_path = suite_dest / fname
            if f_path.is_file():
                try:
                    os.chmod(f_path, 0o644)
                except OSError:
                    pass

    # 5. Telemetry PDF + monitor snapshot
    tel_dest = pkg_dir / "reports" / "telemetry"
    _copy_if_present(
        run_root / "data" / "telemetry" / "report" / "telemetry-report.pdf",
        tel_dest / "telemetry-report.pdf",
    )
    for snap_name in ("monitor-snapshot.json", "snapshot.json"):
        if _copy_if_present(
            run_root / "data" / "telemetry" / "monitor" / snap_name,
            tel_dest / "monitor-snapshot.json",
        ):
            break

    # 6. Dossiers (`pdf/*.pdf`, `items/*`, `dossiers.json`)
    dossiers_dest = pkg_dir / "dossiers"
    dossier_count = 0
    dos_attempt = _resolve_attempt_dir(run_root, "job_dossier_publication")
    if dos_attempt is not None and (dos_attempt / "out").is_dir():
        dos_pub = dos_attempt / "out" / "dossier_publications"
        dos_base = dos_pub if dos_pub.is_dir() else (dos_attempt / "out")
        dos_json_path = dos_base / "dossiers.json"
        dos_doc = _read_json_safe(dos_json_path)
        if dos_json_path.is_file():
            _copy_if_present(dos_json_path, dossiers_dest / "dossiers.json")
        if (dos_base / "pdf").is_dir():
            _copy_tree_files(dos_base / "pdf", dossiers_dest / "pdf")
        if (dos_base / "items").is_dir():
            _copy_tree_files(dos_base / "items", dossiers_dest / "items")
            for sub in sorted((dos_base / "items").iterdir()):
                if sub.is_dir():
                    dossier_count += 1
                    for pdf_file in sorted(sub.glob("*.pdf")):
                        dest_pdf = dossiers_dest / "pdf" / f"{sub.name}.pdf"
                        if not dest_pdf.exists():
                            _copy_if_present(pdf_file, dest_pdf)
        if dossier_count == 0 and isinstance(dos_doc, Mapping):
            raw_items = dos_doc.get("items")
            if isinstance(raw_items, list):
                dossier_count = len(raw_items)
        if dossier_count == 0 and (dossiers_dest / "pdf").is_dir():
            dossier_count = len(list((dossiers_dest / "pdf").glob("*.pdf")))

    # 7. Findings summary markdown
    finding_rows, findings_by_state = _collect_findings_rows(run_root)
    findings_md = _render_findings_summary_md(
        clean_run_id,
        pkg_name,
        finding_rows,
        findings_by_state,
        gate_doc,
    )
    _write_file(pkg_dir / "findings" / "FINDINGS-SUMMARY.md", findings_md.encode("utf-8"))

    # 8. Metrics (`effectiveness-funnel.json` + optional `smoke-score.txt`)
    metrics_dest = pkg_dir / "metrics"
    funnel_doc = compute_run_funnel(run_root)
    funnel_path = metrics_dest / "effectiveness-funnel.json"
    if funnel_path.exists():
        try:
            os.chmod(funnel_path, 0o644)
        except OSError:
            pass
    atomic_json(funnel_path, funnel_doc)
    try:
        os.chmod(funnel_path, 0o644)
    except OSError:
        pass

    has_smoke_score = False
    if smoke_guide is not None:
        from appsec_review.reporting.smoke_score import (
            independent_club_summary_for_run,
            load_answer_key,
            render_summary,
            score_run,
        )

        key_file = _resolve_answer_key_path(smoke_guide)
        answer_key = load_answer_key(key_file)
        score_doc = score_run(run_root, answer_key, key_path=key_file)
        club_sum = independent_club_summary_for_run(run_root, score=score_doc)
        score_txt = render_summary(score_doc, independent_club=club_sum)
        _write_file(metrics_dest / "smoke-score.txt", score_txt.encode("utf-8"))
        _write_file(
            metrics_dest / "smoke-score.json",
            (json.dumps(score_doc, sort_keys=True, indent=1, ensure_ascii=False) + "\n").encode("utf-8"),
        )
        has_smoke_score = True
    else:
        ver_dir = run_root / "data" / "verification"
        if _copy_if_present(ver_dir / "smoke-score.txt", metrics_dest / "smoke-score.txt"):
            has_smoke_score = True
        _copy_if_present(ver_dir / "smoke-score.json", metrics_dest / "smoke-score.json")
        _copy_if_present(ver_dir / "smoke-scorecard.pdf", metrics_dest / "smoke-scorecard.pdf")

    # 9. PoC & Lean summaries for README
    poc_compiled = 0
    poc_total = 0
    poc_attempt = _resolve_attempt_dir(run_root, "job_poc_generation")
    poc_file = _find_first_file(
        (poc_attempt / "out") if poc_attempt is not None else None,
        ("poc-generation.json",),
    )
    poc_doc = _read_json_safe(poc_file) if poc_file is not None else None
    if poc_doc:
        p_counts = poc_doc.get("counts") if isinstance(poc_doc.get("counts"), Mapping) else {}
        poc_compiled = int(p_counts.get("compile_verified") or 0)
        poc_total = int(p_counts.get("admitted") or p_counts.get("candidates") or len(poc_doc.get("items") or ()))

    lean_attempt = _resolve_attempt_dir(run_root, "job_lean_finding_verification")
    lean_file = _find_first_file(
        (lean_attempt / "out") if lean_attempt is not None else None,
        ("lean-finding-verification-summary.json", "summary.json"),
    )
    lean_doc = _read_json_safe(lean_file) if lean_file is not None else None
    lean_counts = (
        dict(lean_doc["counts"])
        if isinstance(lean_doc, Mapping) and isinstance(lean_doc.get("counts"), Mapping)
        else {}
    )

    accepted_jobs, total_jobs = _count_accepted_jobs(run_root)
    confirmed_count = findings_by_state.get("confirmed", 0)
    total_findings = len(finding_rows)

    model_desc = (
        f"{provider or 'unknown'} / {primary_model or 'unknown'}"
        + (f" (reasoning `{primary_reasoning}`)" if primary_reasoning else "")
    )
    index_model_cell = (
        f"`{primary_model}` (`{primary_reasoning}`)"
        if primary_model and primary_reasoning
        else (f"`{primary_model}`" if primary_model else f"`{profile or 'unknown'}`")
    )

    lean_line = (
        f"`{lean_counts.get('modeled_candidates', 0)}` modeled / `{lean_counts.get('total_candidates', 0)}` total "
        f"(corroborated `{lean_counts.get('corroborated_count', 0)}`, "
        f"refuted `{lean_counts.get('refuted_source_proven_count', 0)}`, "
        f"model-proven `{lean_counts.get('model_proven_assumed_count', 0)}`, "
        f"unmodeled `{lean_counts.get('unmodeled_count', 0)}`, "
        f"inconclusive `{lean_counts.get('inconclusive_count', 0)}`)"
        if lean_counts
        else "`not published`"
    )

    readme_lines = [
        f"# Run Package: `{pkg_name}`",
        "",
        f"- **Run ID**: `{clean_run_id}`",
        f"- **Profile**: `{profile or 'unknown'}`",
        f"- **Primary Model**: `{provider or 'unknown'} / {primary_model or 'unknown'}`"
        + (f" (reasoning `{primary_reasoning}`)" if primary_reasoning else ""),
        f"- **Accepted Jobs**: `{accepted_jobs} / {total_jobs}`",
        f"- **Findings**: `{total_findings}` packages (`{confirmed_count}` confirmed, `{max(0, total_findings - confirmed_count)}` other)",
        f"- **Dossiers Published**: `{dossier_count}` (`dossiers/pdf/` and `dossiers/items/`)",
        f"- **PoC Reproducers**: `{poc_compiled}` compile-verified / `{poc_total}` candidates",
        f"- **Lean 4 Verification**: {lean_line}",
        "",
        "## Primary Reports & Metrics",
        "",
        "- [Executive Security Report (PDF)](reports/executive/final-report.pdf)",
        "- [Executive Security Report (HTML)](reports/executive/final-report.html)",
        "- [Executive Security Report (Markdown)](reports/executive/final-report.md)",
        "- [Executive Security Report (JSON)](reports/executive/final-report.json)",
        "- [SARIF Export](reports/executive/findings.sarif)",
        "- [Final Publication Gate (JSON)](reports/executive/final-publication-gate.json)",
        "- [Detailed Finding Report (PDF)](reports/detailed-findings/detailed-finding-report.pdf)",
        "- [Detailed Finding Report (HTML)](reports/detailed-findings/detailed-finding-report.html)",
        "- [Detailed Finding Report (JSON)](reports/detailed-findings/detailed-finding-report.json)",
        "- [Telemetry Report (PDF)](reports/telemetry/telemetry-report.pdf)",
        "- [Live Monitor Snapshot (JSON)](reports/telemetry/monitor-snapshot.json)",
        "- [Findings Summary Table (Markdown)](findings/FINDINGS-SUMMARY.md)",
        "- [Effectiveness Funnel & Cost Estimate (JSON)](metrics/effectiveness-funnel.json)",
    ]
    if has_smoke_score:
        readme_lines.append("- [Smoke Answer-Key Score (TXT)](metrics/smoke-score.txt)")
    readme_lines.extend([
        "",
        "## Interactive HTML Report Suite (`reports/suite/`)",
        "",
    ])
    for _key, filename, title in SUITE_ARTIFACTS:
        readme_lines.append(f"- [{title} (`{filename}`)](reports/suite/{filename})")
    readme_lines.append(f"- [Suite Summary Manifest (`{SUITE_SUMMARY_FILENAME}`)](reports/suite/{SUITE_SUMMARY_FILENAME})")
    readme_lines.append("")

    _write_file(pkg_dir / "README.md", "\n".join(readme_lines).encode("utf-8"))

    # 10. Idempotent INDEX.md update
    _update_index_md(
        resolved_dest_root / "INDEX.md",
        pkg_name=pkg_name,
        model_cell=index_model_cell,
        jobs_cell=f"{accepted_jobs}/{total_jobs}",
        findings_cell=f"{confirmed_count}/{total_findings}",
        dossiers_cell=str(dossier_count),
        has_exec_pdf=(exec_dest / "final-report.pdf").is_file(),
        has_detailed_pdf=(det_dest / "detailed-finding-report.pdf").is_file(),
        has_smoke_score=has_smoke_score,
    )

    return {
        "run_id": clean_run_id,
        "profile": profile,
        "profile_slug": slug,
        "package_name": pkg_name,
        "package_dir": str(pkg_dir),
        "index_path": str(resolved_dest_root / "INDEX.md"),
        "accepted_jobs": accepted_jobs,
        "total_jobs": total_jobs,
        "confirmed_findings": confirmed_count,
        "total_findings": total_findings,
        "dossiers": dossier_count,
        "model_summary": model_desc,
        "smoke_scored": has_smoke_score,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="archive-run-comparison",
        description="Idempotently package a completed review run into <dest-root>/<run-id>-<profile-slug>/.",
    )
    parser.add_argument(
        "--runs-root",
        type=Path,
        default=ROOT / "runs",
        help="Runs root directory containing <run-id> (default: <repo>/runs).",
    )
    parser.add_argument(
        "--run-id",
        required=True,
        help="Exact application run ID (e.g. 2026-12-21-0003).",
    )
    parser.add_argument(
        "--dest-root",
        type=Path,
        required=True,
        help="Destination archive root (e.g. /home/wsollers/appsec-review-backups or /mnt/f/dossiers).",
    )
    parser.add_argument(
        "--smoke-guide",
        type=Path,
        default=None,
        help="Optional smoke answer-key JSON or guide directory (e.g. /home/wsollers/projects/appsec-review-smoke-guide).",
    )
    parser.add_argument(
        "--profile-slug",
        default=None,
        help="Optional override for <profile-slug> in <run-id>-<profile-slug>.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress JSON summary stdout.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = archive_run_comparison(
            args.runs_root,
            args.run_id,
            args.dest_root,
            smoke_guide=args.smoke_guide,
            profile_slug=args.profile_slug,
        )
    except (FileNotFoundError, OSError, ValueError) as exc:
        print(f"archive-run-comparison: {exc}", file=sys.stderr)
        return 2
    if not args.quiet:
        print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
