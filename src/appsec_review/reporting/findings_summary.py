"""Deterministic, secret-redacted Findings Summary Markdown builder.

Resolves real technical severity, CWE identifiers, and target source ``file:line`` locations
from accepted ``final-report.json``, ``final-publication-gate.json``, bound dossiers,
``detailed-finding-report.json``, and claim-ledger projections — never mistaking run-internal
``jobs/.../finding-*.json`` artifact paths for target source locations.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path, PurePosixPath
import json
import re
from typing import Any, Mapping, Sequence

from appsec_review.review.secret_redaction import redact_code_secrets, redact_prose_secrets

SUMMARY_FILENAME = "FINDINGS-SUMMARY.md"

_CWE_RE = re.compile(r"\bCWE-0*(\d+)\b", re.IGNORECASE)
_LOCATOR_RE = re.compile(r"^(?P<path>[^:#@\s]+):(?P<start>\d+)(?:-(?P<end>\d+))?(?:[#@].*)?$")
_ENTITY_LOCATOR_RE = re.compile(r"^(?:(?P<prefix>[^:\s]+):)?asr:(?P<kind>[a-z0-9_]+):[0-9a-f]{16,64}$", re.IGNORECASE)
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:/<>-]+$")
_REDACTED_MARKER_RE = re.compile(r"<redacted:\d+\s*chars>", re.IGNORECASE)
_RUN_INTERNAL_PREFIXES = ("jobs/", "data/", "runs/", "metadata/", "out/")

_SEVERITY_ORDER: Mapping[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "informational": 4,
    "unrated": 5,
}


def _clean_cell(value: Any, *, code: bool = False, identity: bool = False, max_len: int = 180) -> str:
    if value is None:
        return ""
    raw = str(value).replace("\x00", " ").strip()
    if not raw:
        return ""
    if not (identity and _SAFE_TOKEN_RE.fullmatch(raw)):
        if code:
            raw = redact_code_secrets(raw)
        raw = redact_prose_secrets(raw)
    raw = _REDACTED_MARKER_RE.sub("[REDACTED]", raw)
    raw = " ".join(raw.replace("\r", " ").replace("\n", " ").split())
    if len(raw) > max_len:
        raw = raw[: max(1, max_len - 3)].rstrip() + "..."
    return raw.replace("|", "\\|")


def _short_pkg_id(value: Any) -> str:
    text = str(value or "").strip()
    if text.startswith("finding-") and len(text) > 22:
        return text[:22]
    if text.startswith("claim-") and len(text) > 20:
        return text[:20]
    return _clean_cell(text, code=True, max_len=32) or "unknown"


def _is_run_artifact_path(path_str: str) -> bool:
    norm = path_str.strip().replace("\\", "/").lstrip("./")
    if not norm:
        return True
    if norm.startswith(_RUN_INTERNAL_PREFIXES):
        return True
    if "/attempt_" in norm or "/scores_and_findings/" in norm or "/claim_ledger/" in norm:
        return True
    if norm.endswith(".json") and ("finding-" in norm or "claim-" in norm or "handoff" in norm):
        return True
    return False


def _format_loc(path: str, start_line: int | None, end_line: int | None) -> str:
    norm = PurePosixPath(path.strip().replace("\\", "/")).as_posix().lstrip("./")
    if not norm or norm in {".", "unspecified", "unlocated"} or _is_run_artifact_path(norm):
        return ""
    if isinstance(start_line, int) and start_line > 0:
        if isinstance(end_line, int) and end_line > start_line:
            return f"{norm}:{start_line}-{end_line}"
        return f"{norm}:{start_line}"
    return norm


def _parse_locator_str(locator: Any) -> str:
    if not isinstance(locator, str) or not locator.strip():
        return ""
    raw = locator.strip()
    ent_match = _ENTITY_LOCATOR_RE.match(raw)
    if ent_match:
        prefix = (ent_match.group("prefix") or "").strip().lstrip("./")
        kind = ent_match.group("kind")
        if prefix and not _is_run_artifact_path(prefix):
            return f"{prefix} ({kind})"
        return f"<{kind}>"
    if ":asr:" in raw or raw.startswith("asr:"):
        return ""
    matched = _LOCATOR_RE.match(raw)
    if matched:
        path = matched.group("path")
        start = int(matched.group("start"))
        end = int(matched.group("end")) if matched.group("end") else start
        return _format_loc(path, start, end)
    base = raw.split("#", 1)[0].split("@", 1)[0].strip()
    if _is_run_artifact_path(base):
        return ""
    return base


def _norm_cwe(value: Any) -> str:
    if isinstance(value, int) and value > 0:
        return f"CWE-{value}"
    if isinstance(value, str):
        matched = _CWE_RE.search(value)
        if matched:
            return f"CWE-{int(matched.group(1))}"
    return ""


def _norm_severity(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    low = value.strip().lower()
    if low in {"critical", "high", "medium", "low", "info", "informational"}:
        return "info" if low == "informational" else low
    if low in {"moderate"}:
        return "medium"
    return ""


def _extract_pkg_severity(
    pkg: Mapping[str, Any],
    *,
    dossier: Mapping[str, Any] | None = None,
    detailed_entry: Mapping[str, Any] | None = None,
    claim: Mapping[str, Any] | None = None,
) -> str:
    ship_block = pkg.get("ship_block") if isinstance(pkg.get("ship_block"), Mapping) else {}
    sb_inputs = ship_block.get("inputs") if isinstance(ship_block.get("inputs"), Mapping) else {}
    sb_tech = sb_inputs.get("technical_severity") if isinstance(sb_inputs.get("technical_severity"), Mapping) else {}

    candidates: list[Any] = [
        ship_block.get("technical_severity"),
        sb_tech.get("rating"),
        pkg.get("technical_severity"),
        pkg.get("severity"),
    ]
    for score in pkg.get("scores") or ():
        if isinstance(score, Mapping):
            ts = score.get("technical_severity")
            if isinstance(ts, Mapping):
                candidates.append(ts.get("rating"))
            elif isinstance(ts, str):
                candidates.append(ts)
            nat = score.get("native")
            if isinstance(nat, Mapping):
                candidates.append(nat.get("rating"))
    if isinstance(dossier, Mapping):
        d_sb = dossier.get("ship_block") if isinstance(dossier.get("ship_block"), Mapping) else {}
        d_cb = dossier.get("classification_badge") if isinstance(dossier.get("classification_badge"), Mapping) else {}
        candidates.extend([d_sb.get("technical_severity"), d_cb.get("severity")])
    if isinstance(detailed_entry, Mapping):
        candidates.append(detailed_entry.get("severity"))
    if isinstance(claim, Mapping):
        candidates.append(claim.get("severity"))

    for cand in candidates:
        sev = _norm_severity(cand)
        if sev:
            return sev
    return "unrated"


def _extract_pkg_cwe(
    pkg: Mapping[str, Any],
    *,
    dossier: Mapping[str, Any] | None = None,
    detailed_entry: Mapping[str, Any] | None = None,
    claim: Mapping[str, Any] | None = None,
) -> str:
    candidates: list[Any] = [
        pkg.get("weakness_cwe"),
        pkg.get("cwe"),
        pkg.get("cwe_id"),
    ]
    if isinstance(claim, Mapping):
        candidates.extend([claim.get("weakness_cwe"), claim.get("cwe")])
    if isinstance(dossier, Mapping):
        d_cb = dossier.get("classification_badge") if isinstance(dossier.get("classification_badge"), Mapping) else {}
        candidates.extend([dossier.get("weakness_cwe"), d_cb.get("weakness_cwe")])
    if isinstance(detailed_entry, Mapping):
        candidates.append(detailed_entry.get("cwe"))
    candidates.append(pkg.get("title"))
    if isinstance(dossier, Mapping):
        candidates.append(dossier.get("title"))

    for cand in candidates:
        cwe = _norm_cwe(cand)
        if cwe:
            return cwe
    return "n/a"


def _extract_pkg_location(
    pkg: Mapping[str, Any],
    *,
    dossier: Mapping[str, Any] | None = None,
    detailed_entry: Mapping[str, Any] | None = None,
    claim_relations: Sequence[Mapping[str, Any]] = (),
) -> str:
    if isinstance(detailed_entry, Mapping):
        ploc = detailed_entry.get("primary_location")
        if isinstance(ploc, Mapping):
            disp = str(ploc.get("display") or "").strip()
            if disp and disp not in {"unspecified", "unlocated"} and "[redacted]" not in disp.lower() and not _is_run_artifact_path(disp):
                return _clean_cell(disp, identity=True, max_len=96)
            formatted = _format_loc(
                str(ploc.get("path") or ""),
                ploc.get("start_line") if isinstance(ploc.get("start_line"), int) else None,
                ploc.get("end_line") if isinstance(ploc.get("end_line"), int) else None,
            )
            if formatted and "[redacted]" not in formatted.lower():
                return _clean_cell(formatted, identity=True, max_len=96)

    if isinstance(dossier, Mapping):
        for src in dossier.get("sources") or ():
            if isinstance(src, Mapping):
                s_path = str(src.get("path") or (src.get("location") or {}).get("path") or "")
                s_start = src.get("start_line") if isinstance(src.get("start_line"), int) else None
                s_end = src.get("end_line") if isinstance(src.get("end_line"), int) else None
                formatted = _format_loc(s_path, s_start, s_end)
                if formatted:
                    return _clean_cell(formatted, identity=True, max_len=96)
        adj = dossier.get("adjudication_summary") if isinstance(dossier.get("adjudication_summary"), Mapping) else {}
        for cite in adj.get("resolving_citations") or ():
            if isinstance(cite, Mapping):
                loc = _parse_locator_str(cite.get("locator"))
                if loc:
                    return _clean_cell(loc, identity=True, max_len=96)
        for ev in dossier.get("evidence") or ():
            if isinstance(ev, Mapping):
                loc = _parse_locator_str(ev.get("locator"))
                if loc:
                    return _clean_cell(loc, identity=True, max_len=96)

    # Prefer affected_construct / sink relations first when resolving from claim_relations.
    ordered_rels = sorted(
        claim_relations,
        key=lambda r: (
            0 if r.get("predicate") == "affected_construct" else (1 if r.get("predicate") == "source_to_sink_reachability" else 2),
            str(r.get("relation_id") or ""),
        ),
    )
    for rel in ordered_rels:
        loc = _parse_locator_str(rel.get("locator"))
        if loc:
            return _clean_cell(loc, identity=True, max_len=96)

    raw_ploc = pkg.get("primary_location")
    if isinstance(raw_ploc, Mapping):
        formatted = _format_loc(
            str(raw_ploc.get("path") or ""),
            raw_ploc.get("start_line") if isinstance(raw_ploc.get("start_line"), int) else None,
            raw_ploc.get("end_line") if isinstance(raw_ploc.get("end_line"), int) else None,
        )
        if formatted:
            return _clean_cell(formatted, identity=True, max_len=96)
    elif isinstance(raw_ploc, str) and not _is_run_artifact_path(raw_ploc):
        parsed = _parse_locator_str(raw_ploc)
        if parsed:
            return _clean_cell(parsed, identity=True, max_len=96)

    for loc_item in pkg.get("locations") or ():
        if isinstance(loc_item, Mapping):
            formatted = _format_loc(
                str(loc_item.get("path") or ""),
                loc_item.get("start_line") if isinstance(loc_item.get("start_line"), int) else None,
                loc_item.get("end_line") if isinstance(loc_item.get("end_line"), int) else None,
            )
            if formatted:
                return _clean_cell(formatted, identity=True, max_len=96)

    return "unlocated"


def _read_json_safe(path: Path) -> Any | None:
    try:
        if path.is_file() and not path.is_symlink():
            return json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None
    return None


def _latest_job_json(run_dir: Path, job_id: str, filename: str) -> Any | None:
    jobs_root = run_dir / "jobs" / job_id
    if jobs_root.is_dir():
        current_candidates = sorted(jobs_root.glob(f"*/current/out/**/{filename}"))
        for cand in reversed(current_candidates):
            doc = _read_json_safe(cand)
            if doc is not None:
                return doc
        attempt_candidates = sorted(jobs_root.glob(f"*/attempt_*/out/**/{filename}"))
        for cand in reversed(attempt_candidates):
            doc = _read_json_safe(cand)
            if doc is not None:
                return doc
    legacy_root = run_dir / "data" / "jobs" / job_id
    if legacy_root.is_dir():
        for cand in reversed(sorted(legacy_root.glob(f"**/{filename}"))):
            doc = _read_json_safe(cand)
            if doc is not None:
                return doc
    return None


def load_run_findings_context(run_dir: Path) -> dict[str, Any]:
    """Read-only loader over a run directory or exported report package directory."""
    root = Path(run_dir).resolve()
    final_report = (
        _read_json_safe(root / "final-report.json")
        or _read_json_safe(root / "reports" / "executive" / "final-report.json")
        or _latest_job_json(root, "job_final_report_publication", "final-report.json")
    )
    gate = (
        _read_json_safe(root / "final-publication-gate.json")
        or _read_json_safe(root / "reports" / "executive" / "final-publication-gate.json")
        or _latest_job_json(root, "job_final_publication_gate", "final-publication-gate.json")
    )
    detailed = (
        _read_json_safe(root / "detailed-finding-report.json")
        or _read_json_safe(root / "reports" / "detailed-findings" / "detailed-finding-report.json")
        or _latest_job_json(root, "job_detailed_finding_report", "detailed-finding-report.json")
    )
    projection = _latest_job_json(root, "job_inference_security_review", "projection.json")

    dossiers: list[Mapping[str, Any]] = []
    # 1. Exported dossiers/items/*/dossier.json
    export_items = root / "dossiers" / "items"
    if export_items.is_dir():
        for dpath in sorted(export_items.glob("*/dossier.json")):
            doc = _read_json_safe(dpath)
            if isinstance(doc, Mapping):
                dossiers.append(doc)
    # 2. Run-owned job_dossier_publication dossier.json artifacts
    if not dossiers:
        dossier_job_dir = root / "jobs" / "job_dossier_publication"
        if dossier_job_dir.is_dir():
            cur_dossiers = sorted(dossier_job_dir.glob("*/current/out/**/dossier.json"))
            if not cur_dossiers:
                cur_dossiers = sorted(dossier_job_dir.glob("*/attempt_*/out/**/dossier.json"))
            for dpath in cur_dossiers:
                doc = _read_json_safe(dpath)
                if isinstance(doc, Mapping):
                    dossiers.append(doc)

    if not isinstance(final_report, Mapping) and not isinstance(gate, Mapping):
        raise ValueError(f"no final-report.json or final-publication-gate.json found under {root}")

    return {
        "run_id": str((final_report or gate or {}).get("run_id") or root.name),
        "final_report": final_report if isinstance(final_report, Mapping) else None,
        "gate": gate if isinstance(gate, Mapping) else None,
        "detailed_report": detailed if isinstance(detailed, Mapping) else None,
        "projection": projection if isinstance(projection, Mapping) else None,
        "dossiers": dossiers,
    }


def build_findings_summary(
    *,
    run_id: str,
    final_report: Mapping[str, Any] | None = None,
    gate: Mapping[str, Any] | None = None,
    dossiers: Sequence[Mapping[str, Any]] = (),
    projection: Mapping[str, Any] | None = None,
    detailed_report: Mapping[str, Any] | None = None,
    label: str | None = None,
) -> dict[str, Any]:
    """Assemble normalized, accurately-attributed finding summary records."""
    source_doc = final_report or gate or {}
    status_raw = source_doc.get("status")
    if isinstance(status_raw, Mapping):
        review_status = str(status_raw.get("review") or status_raw.get("review_status") or "UNKNOWN")
        pub_status = str(status_raw.get("publication") or "UNKNOWN")
        review_complete = bool(status_raw.get("review_complete") is True)
    else:
        pub_status = str(status_raw or "UNKNOWN")
        review_status = str(((gate or {}).get("review") or {}).get("status") or "UNKNOWN")
        review_complete = review_status == "COMPLETE" and pub_status == "PUBLISHABLE"

    dossier_by_pkg: dict[str, Mapping[str, Any]] = {}
    dossier_by_claim: dict[str, Mapping[str, Any]] = {}
    for ddoc in dossiers:
        if not isinstance(ddoc, Mapping):
            continue
        fbind = ddoc.get("finding") if isinstance(ddoc.get("finding"), Mapping) else {}
        fpid = str(fbind.get("finding_package_id") or ddoc.get("finding_package_id") or "")
        cid = str(fbind.get("claim_id") or ddoc.get("claim_id") or "")
        # Prefer confirmed_finding dossier over poc dossier when both exist.
        if fpid and (fpid not in dossier_by_pkg or ddoc.get("kind") == "confirmed_finding"):
            dossier_by_pkg[fpid] = ddoc
        if cid and (cid not in dossier_by_claim or ddoc.get("kind") == "confirmed_finding"):
            dossier_by_claim[cid] = ddoc

    detailed_by_pkg: dict[str, Mapping[str, Any]] = {}
    detailed_by_claim: dict[str, Mapping[str, Any]] = {}
    if isinstance(detailed_report, Mapping):
        for entry in (*(detailed_report.get("defects") or ()), *(detailed_report.get("backlog_defects") or ())):
            if not isinstance(entry, Mapping):
                continue
            fpid = str(entry.get("finding_package_id") or "")
            cid = str(entry.get("finding_id") or "")
            if fpid:
                detailed_by_pkg[fpid] = entry
            if cid:
                detailed_by_claim[cid] = entry

    claims_by_id: dict[str, Mapping[str, Any]] = {}
    relations_by_claim: dict[str, list[Mapping[str, Any]]] = {}
    if isinstance(projection, Mapping):
        for cl in projection.get("claims") or ():
            if isinstance(cl, Mapping) and cl.get("claim_id"):
                claims_by_id[str(cl["claim_id"])] = cl
        raw_rels = projection.get("relations")
        if isinstance(raw_rels, Mapping):
            for cid, rlist in raw_rels.items():
                if isinstance(rlist, Sequence) and not isinstance(rlist, (str, bytes)):
                    relations_by_claim[str(cid)] = [r for r in rlist if isinstance(r, Mapping)]
        elif isinstance(raw_rels, Sequence) and not isinstance(raw_rels, (str, bytes)):
            for rel in raw_rels:
                if isinstance(rel, Mapping) and rel.get("claim_id"):
                    relations_by_claim.setdefault(str(rel["claim_id"]), []).append(rel)

    rem_by_pkg: dict[str, str] = {}
    if isinstance(final_report, Mapping):
        for r_item in ((final_report.get("remediation_roadmap") or ())):
            if isinstance(r_item, Mapping) and r_item.get("finding_package_id") and r_item.get("validation_status"):
                rem_by_pkg[str(r_item["finding_package_id"])] = str(r_item["validation_status"])
        for sec_key in ("remediation_validation", "remediation_planning"):
            sec_obj = final_report.get(sec_key)
            if isinstance(sec_obj, Mapping):
                for item in sec_obj.get("items") or ():
                    if isinstance(item, Mapping):
                        fpid = str((item.get("finding") or {}).get("finding_package_id") or item.get("finding_package_id") or "")
                        if fpid and fpid not in rem_by_pkg and item.get("status"):
                            rem_by_pkg[fpid] = str(item["status"])

    publishable_raw: list[Mapping[str, Any]] = []
    backlog_raw: list[Mapping[str, Any]] = []
    withheld_raw: list[Mapping[str, Any]] = []

    if isinstance(final_report, Mapping):
        publishable_raw = [r for r in (final_report.get("findings") or ()) if isinstance(r, Mapping)]
        backlog_raw = [r for r in (final_report.get("verification_backlog") or ()) if isinstance(r, Mapping)]
        withheld_raw = [r for r in (final_report.get("withheld") or ()) if isinstance(r, Mapping)]
    elif isinstance(gate, Mapping):
        for pkg in gate.get("packages") or ():
            if not isinstance(pkg, Mapping):
                continue
            bkt = pkg.get("bucket")
            if bkt == "publishable":
                publishable_raw.append(pkg)
            elif bkt == "verification_backlog":
                backlog_raw.append(pkg)
            elif bkt == "withheld":
                withheld_raw.append(pkg)

    def _normalize_row(pkg: Mapping[str, Any], bucket: str) -> dict[str, Any]:
        fpid = str(pkg.get("finding_package_id") or "")
        cid = str(pkg.get("claim_id") or "")
        ddoc = dossier_by_pkg.get(fpid) or dossier_by_claim.get(cid)
        det = detailed_by_pkg.get(fpid) or detailed_by_claim.get(cid)
        cl = claims_by_id.get(cid)
        crels = relations_by_claim.get(cid, ())

        severity = _extract_pkg_severity(pkg, dossier=ddoc, detailed_entry=det, claim=cl)
        cwe = _extract_pkg_cwe(pkg, dossier=ddoc, detailed_entry=det, claim=cl)
        location = _extract_pkg_location(pkg, dossier=ddoc, detailed_entry=det, claim_relations=crels)
        state = str(pkg.get("state") or (cl or {}).get("state") or ("confirmed" if bucket == "publishable" else "supported"))
        lane = str(pkg.get("lane") or (ddoc or {}).get("lane") or (cl or {}).get("lane") or "unspecified")
        sb = pkg.get("ship_block") if isinstance(pkg.get("ship_block"), Mapping) else {}
        disposition = str(sb.get("status") or "not_recorded")
        rem_status = (
            rem_by_pkg.get(fpid)
            or ((ddoc.get("remediation_guide") or {}).get("validation_tier") if isinstance(ddoc, Mapping) else None)
            or (det.get("remediation_validation_status") if isinstance(det, Mapping) else None)
            or "none"
        )
        title = _clean_cell(pkg.get("title") or (ddoc or {}).get("title") or fpid or cid, code=True, max_len=140)
        missing_preds = [str(p) for p in (pkg.get("missing_predicates") or ()) if p]
        withheld_reasons = [str(r) for r in (pkg.get("withheld_reasons") or ()) if r]
        return {
            "bucket": bucket,
            "finding_package_id": fpid,
            "short_id": _short_pkg_id(fpid or cid),
            "claim_id": cid,
            "state": state,
            "severity": severity,
            "severity_rank": _SEVERITY_ORDER.get(severity, 5),
            "cwe": cwe,
            "primary_location": location,
            "lane": lane,
            "remediation_status": str(rem_status),
            "ship_block_status": disposition,
            "missing_predicates": missing_preds,
            "withheld_reasons": withheld_reasons,
            "title": title,
        }

    def _sort_rows(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return sorted(
            items,
            key=lambda r: (
                r["severity_rank"],
                r["primary_location"] == "unlocated",
                r["primary_location"],
                r["finding_package_id"] or r["claim_id"],
            ),
        )

    confirmed_rows = _sort_rows([_normalize_row(p, "publishable") for p in publishable_raw])
    backlog_rows = _sort_rows([_normalize_row(p, "verification_backlog") for p in backlog_raw])
    withheld_rows = _sort_rows([_normalize_row(p, "withheld") for p in withheld_raw])

    sev_counts = Counter(r["severity"] for r in confirmed_rows)
    return {
        "run_id": _clean_cell(run_id, identity=True, max_len=80),
        "label": _clean_cell(label, identity=True, max_len=96) if label else None,
        "review_status": _clean_cell(review_status, identity=True, max_len=48),
        "publication_status": _clean_cell(pub_status, identity=True, max_len=48),
        "review_complete": review_complete,
        "counts": {
            "total": len(confirmed_rows) + len(backlog_rows) + len(withheld_rows),
            "publishable": len(confirmed_rows),
            "verification_backlog": len(backlog_rows),
            "withheld": len(withheld_rows),
            "confirmed_by_severity": {
                k: sev_counts.get(k, 0) for k in ("critical", "high", "medium", "low", "unrated")
            },
        },
        "confirmed": confirmed_rows,
        "verification_backlog": backlog_rows,
        "withheld": withheld_rows,
    }


def render_findings_summary_markdown(summary: Mapping[str, Any]) -> str:
    """Render ``FINDINGS-SUMMARY.md`` as a high-density technical specification table."""
    run_id = summary["run_id"]
    label_suffix = f" (`{summary['label']}`)" if summary.get("label") else ""
    counts = summary["counts"]
    sev = counts["confirmed_by_severity"]
    complete_txt = "yes" if summary["review_complete"] else "no (limitations recorded)"

    lines: list[str] = [
        f"# Findings Summary — `{run_id}`{label_suffix}",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| **Review Status** | `{summary['review_status']}` |",
        f"| **Publication Gate** | `{summary['publication_status']}` |",
        f"| **Review Complete** | `{complete_txt}` |",
        f"| **Finding Packages** | `{counts['total']}` total (`{counts['publishable']}` confirmed publishable, `{counts['verification_backlog']}` verification backlog, `{counts['withheld']}` withheld) |",
        f"| **Confirmed by Severity** | Critical `{sev['critical']}` \\| High `{sev['high']}` \\| Medium `{sev['medium']}` \\| Low `{sev['low']}` \\| Unrated `{sev['unrated']}` |",
        "",
        f"## 1. Confirmed Publishable Findings ({counts['publishable']})",
        "",
    ]

    if summary["confirmed"]:
        lines.extend([
            "| # | Package ID | Severity | CWE | Primary Location | Lane | Fix Validation | Title |",
            "| ---: | --- | --- | --- | --- | --- | --- | --- |",
        ])
        for idx, row in enumerate(summary["confirmed"], start=1):
            sev_cell = f"**{row['severity'].upper()}**" if row["severity"] in {"critical", "high"} else f"`{row['severity']}`"
            lines.append(
                f"| {idx} | `{row['short_id']}` | {sev_cell} | `{row['cwe']}` | `{row['primary_location']}` | "
                f"`{row['lane']}` | `{row['remediation_status']}` | {row['title']} |"
            )
        lines.append("")
    else:
        lines.extend(["*No confirmed publishable findings in this run. Missing or partial coverage is not a clean verdict.*", ""])

    lines.extend([
        f"## 2. Verification Backlog — Supported, Unconfirmed ({counts['verification_backlog']})",
        "",
    ])
    if summary["verification_backlog"]:
        lines.extend([
            "| # | Package ID | State | Severity | CWE | Primary Location | Lane | Remaining Predicates | Title |",
            "| ---: | --- | --- | --- | --- | --- | --- | --- | --- |",
        ])
        for idx, row in enumerate(summary["verification_backlog"], start=1):
            preds = ", ".join(row["missing_predicates"][:3]) or "distinct_verifier_pending"
            lines.append(
                f"| {idx} | `{row['short_id']}` | `{row['state']}` | `{row['severity']}` | `{row['cwe']}` | "
                f"`{row['primary_location']}` | `{row['lane']}` | `{_clean_cell(preds, code=True, max_len=64)}` | {row['title']} |"
            )
        lines.append("")
    else:
        lines.extend(["*No unconfirmed packages in the verification backlog.*", ""])

    if summary["withheld"]:
        lines.extend([
            f"## 3. Withheld Packages ({counts['withheld']})",
            "",
            "| # | Package ID | State | CWE | Primary Location | Withholding Reason | Title |",
            "| ---: | --- | --- | --- | --- | --- | --- |",
        ])
        for idx, row in enumerate(summary["withheld"], start=1):
            reasons = ", ".join(row["withheld_reasons"]) or "gate_withheld"
            lines.append(
                f"| {idx} | `{row['short_id']}` | `{row['state']}` | `{row['cwe']}` | `{row['primary_location']}` | "
                f"`{_clean_cell(reasons, code=True, max_len=64)}` | {row['title']} |"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_run_findings_summary(run_dir: Path, *, label: str | None = None) -> str:
    """Convenience read-only entry point from a run directory or exported package folder."""
    ctx = load_run_findings_context(run_dir)
    summary = build_findings_summary(
        run_id=ctx["run_id"],
        final_report=ctx["final_report"],
        gate=ctx["gate"],
        dossiers=ctx["dossiers"],
        projection=ctx["projection"],
        detailed_report=ctx["detailed_report"],
        label=label,
    )
    return render_findings_summary_markdown(summary)


__all__ = [
    "SUMMARY_FILENAME",
    "build_findings_summary",
    "load_run_findings_context",
    "render_findings_summary_markdown",
    "render_run_findings_summary",
]
