"""Shared read-only helpers, ASVS 5.0.0 crosswalk, downstream status resolution, and HTML primitives."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
import hashlib
import html
import io
import json
from pathlib import Path
import re
import sqlite3
from typing import Any

from appsec_review.review.adjudication import adjudicate
from appsec_review.review.claims import normalize_cwe
from appsec_review.review.ledger import claim_from_json, gap_from_json, relation_from_json
from appsec_review.review.models import ClaimState
from appsec_review.review.warrants import warrant_from_json

STATUS_REAL_ISSUE = "real_issue"
STATUS_NOT_AN_ISSUE = "not_an_issue"
STATUS_UNDETERMINED = "undetermined"

STATUS_ORDER: tuple[str, ...] = (
    STATUS_REAL_ISSUE,
    STATUS_NOT_AN_ISSUE,
    STATUS_UNDETERMINED,
)

STATUS_LABELS: Mapping[str, str] = {
    STATUS_REAL_ISSUE: "✅ Real issue",
    STATUS_NOT_AN_ISSUE: "❌ Not an issue",
    STATUS_UNDETERMINED: "❓ Unclear / undetermined",
}

STATUS_CSS_CLASS: Mapping[str, str] = {
    STATUS_REAL_ISSUE: "status-pill status-real",
    STATUS_NOT_AN_ISSUE: "status-pill status-no",
    STATUS_UNDETERMINED: "status-pill status-unk",
}

SEVERITY_RANK: Mapping[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "moderate": 2,
    "low": 1,
    "info": 0,
    "informational": 0,
    "unknown": -1,
}

_POSITIVE_CLAIM_STATES: frozenset[str] = frozenset({
    "confirmed",
    "supported",
    "qualified_supported",
    "publishable",
})

_NEGATIVE_CLAIM_STATES: frozenset[str] = frozenset({
    "contradicted",
    "not_reachable",
    "not_exploitable_in_observed_configuration",
    "falsified",
    "refuted",
    "rejected",
    "dismissed",
    "out_of_scope",
})

_ASVS_ID_RE = re.compile(r"^V(\d+)\.(\d+)(?:\.(\d+))?$")
_LOCATOR_PATH_LINE_RE = re.compile(r"^(?P<path>[^:#]+):(?P<start>\d+)(?:-(?P<end>\d+))?")
_MAX_JSON_BYTES = 128 * 1024 * 1024


def default_repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def safe_read_json(path: Path | None, *, max_bytes: int = _MAX_JSON_BYTES) -> Any | None:
    if path is None:
        return None
    try:
        if not path.is_file() or path.stat().st_size > max_bytes:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, TypeError):
        return None


def sha256_file_safe(path: Path | None) -> str | None:
    if path is None:
        return None
    try:
        if not path.is_file():
            return None
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            while chunk := handle.read(262_144):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def open_sqlite_readonly(path: Path) -> sqlite3.Connection:
    uri_base = f"file:{path.resolve().as_posix()}"
    try:
        return sqlite3.connect(f"{uri_base}?mode=ro", uri=True)
    except sqlite3.OperationalError:
        return sqlite3.connect(f"{uri_base}?mode=ro&immutable=1", uri=True)


def cwe_numeric_key(cwe_id: str | None) -> tuple[int, int, str]:
    norm = normalize_cwe(cwe_id or "") if cwe_id else None
    if norm is None:
        return (1, 10**9, "")
    return (0, int(norm.split("-", 1)[1]), norm)


def asvs_sort_key(identifier: str) -> tuple[int, int, int, str]:
    match = _ASVS_ID_RE.fullmatch(identifier.strip())
    if match is None:
        return (10**6, 10**6, 10**6, identifier)
    ch = int(match.group(1))
    sec = int(match.group(2))
    req = int(match.group(3)) if match.group(3) is not None else 0
    return (ch, sec, req, identifier)


def parse_locator_path_line(locator: str | None) -> tuple[str | None, int | None]:
    if not locator:
        return None, None
    head = str(locator).split("#", 1)[0].strip()
    if not head or head.startswith("binary:") or "://" in head:
        return None, None
    match = _LOCATOR_PATH_LINE_RE.match(head)
    if match is not None:
        return match.group("path"), int(match.group("start"))
    if "/" in head and ":" not in head:
        return head, None
    return None, None


@dataclass(frozen=True, slots=True)
class AsvsSectionMatch:
    section_id: str
    title: str
    requirements: tuple[str, ...]

    @property
    def label(self) -> str:
        return f"{self.section_id} {self.title}" if self.title else self.section_id


@dataclass(frozen=True, slots=True)
class AsvsCrosswalk:
    by_cwe: Mapping[str, tuple[AsvsSectionMatch, ...]]
    section_titles: Mapping[str, str]
    modes_rel_path: str
    modes_sha256: str | None

    def lookup(self, cwe_ids: str | Sequence[str] | None) -> tuple[AsvsSectionMatch, ...]:
        if cwe_ids is None:
            return ()
        raw_list = [cwe_ids] if isinstance(cwe_ids, str) else list(cwe_ids)
        reqs_by_sec: dict[str, set[str]] = defaultdict(set)
        for raw in raw_list:
            norm = normalize_cwe(str(raw)) if raw else None
            if norm and norm in self.by_cwe:
                for sec in self.by_cwe[norm]:
                    reqs_by_sec[sec.section_id].update(sec.requirements)
        if not reqs_by_sec:
            return ()
        out: list[AsvsSectionMatch] = []
        for sec_id in sorted(reqs_by_sec, key=asvs_sort_key):
            reqs = tuple(sorted(reqs_by_sec[sec_id], key=asvs_sort_key))
            out.append(AsvsSectionMatch(sec_id, self.section_titles.get(sec_id, ""), reqs))
        return tuple(out)

    def data_attr_and_html(self, cwe_ids: str | Sequence[str] | None) -> tuple[str, str]:
        raw_list = [cwe_ids] if isinstance(cwe_ids, str) else list(cwe_ids or ())
        norm_cwes = [normalize_cwe(str(c)) for c in raw_list if c]
        norm_cwes = [c for c in norm_cwes if c is not None]
        if not norm_cwes:
            return "no-cwe", '<span class="muted">No CWE assigned</span>'
        matches = self.lookup(norm_cwes)
        if not matches:
            return "no-link", '<span class="muted">No exact CWE link</span>'
        data_attr = "|".join(m.section_id for m in matches)
        first = matches[0].label
        if len(matches) > 1:
            extra = len(matches) - 1
            noun = "area" if extra == 1 else "areas"
            summary = f"{first} (+{extra} other {noun})"
        else:
            summary = first
        items_html = "".join(
            f"<li><b>{esc(m.label)}</b>: {esc(', '.join(m.requirements))}</li>"
            for m in matches
        )
        return (
            data_attr,
            f"<details><summary>{esc(summary)}</summary><ul>{items_html}</ul></details>",
        )


@lru_cache(maxsize=4)
def load_asvs_crosswalk(repository_root: Path | None = None) -> AsvsCrosswalk:
    root = (repository_root or default_repo_root()).resolve()
    modes_rel = "data/reference/owasp/crosswalk/asvs-5.0.0-r2/modes.tsv"
    catalog_rel = "data/reference/owasp/catalogs/asvs-5.0.0.json"
    modes_path = root / modes_rel
    catalog_path = root / catalog_rel

    section_titles: dict[str, str] = {}
    cat_doc = safe_read_json(catalog_path)
    if isinstance(cat_doc, Mapping):
        for rec in cat_doc.get("records") or ():
            if not isinstance(rec, Mapping):
                continue
            rid = str(rec.get("id") or "").strip()
            parts = rid.split(".")
            if len(parts) >= 2 and rid.startswith("V"):
                sec_id = f"{parts[0]}.{parts[1]}"
                title = str(rec.get("title") or "").strip()
                if title and sec_id not in section_titles:
                    section_titles[sec_id] = title

    reqs_by_cwe_sec: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    modes_sha: str | None = None
    if modes_path.is_file():
        payload = modes_path.read_bytes()
        modes_sha = hashlib.sha256(payload).hexdigest()
        reader = csv.DictReader(io.StringIO(payload.decode("utf-8")), delimiter="\t")
        for row in reader:
            cwe = normalize_cwe(str(row.get("cwe") or ""))
            if cwe is None:
                continue
            for ctrl in str(row.get("controls") or "").split():
                parts = ctrl.split(".")
                if len(parts) >= 2 and ctrl.startswith("V"):
                    sec_id = f"{parts[0]}.{parts[1]}"
                    reqs_by_cwe_sec[cwe][sec_id].add(ctrl)

    by_cwe: dict[str, tuple[AsvsSectionMatch, ...]] = {}
    for cwe, sec_map in reqs_by_cwe_sec.items():
        sections = [
            AsvsSectionMatch(
                sec_id,
                section_titles.get(sec_id, ""),
                tuple(sorted(reqs, key=asvs_sort_key)),
            )
            for sec_id, reqs in sorted(sec_map.items(), key=lambda kv: asvs_sort_key(kv[0]))
        ]
        by_cwe[cwe] = tuple(sections)

    return AsvsCrosswalk(
        by_cwe=by_cwe,
        section_titles=section_titles,
        modes_rel_path=modes_rel,
        modes_sha256=modes_sha,
    )


@lru_cache(maxsize=4)
def load_rule_cwe_map(repository_root: Path | None = None) -> Mapping[tuple[str, str], tuple[str, ...]]:
    root = (repository_root or default_repo_root()).resolve()
    doc = safe_read_json(root / "data/reference/scoring/rule-cwe.json")
    mapping: dict[tuple[str, str], tuple[str, ...]] = {}
    if isinstance(doc, Mapping) and isinstance(doc.get("producers"), Mapping):
        for prod, rules in doc["producers"].items():
            if not isinstance(rules, Mapping):
                continue
            pkey = str(prod).strip().lower().removeprefix("tool-")
            for rule_id, entry in rules.items():
                if not isinstance(entry, Mapping):
                    continue
                cwes = tuple(
                    c for raw in (entry.get("cwes") or ())
                    if (c := normalize_cwe(str(raw))) is not None
                )
                if cwes:
                    mapping[(pkey, str(rule_id).strip())] = cwes
    return mapping


@dataclass(frozen=True, slots=True)
class JobAttemptRef:
    job_id: str
    attempt_dir: Path
    out_dir: Path
    attempt_id: str
    terminal_status: str
    completed_at: str | None
    is_sealed: bool


def find_job_attempt(run_root: Path, job_id: str, *, include_inflight: bool = True) -> JobAttemptRef | None:
    job_dir = run_root / "jobs" / job_id / "default"
    if not job_dir.is_dir():
        return None
    cur_link = job_dir / "current"
    if cur_link.exists() and cur_link.is_dir():
        try:
            resolved = cur_link.resolve()
        except OSError:
            resolved = cur_link
        out_dir = resolved / "out"
        st_doc = safe_read_json(resolved / "status.json") or {}
        if out_dir.is_dir():
            return JobAttemptRef(
                job_id=job_id,
                attempt_dir=resolved,
                out_dir=out_dir,
                attempt_id=str(st_doc.get("attempt_id") or resolved.name),
                terminal_status=str(st_doc.get("terminal_status") or "SUCCEEDED"),
                completed_at=str(st_doc.get("completed_at")) if st_doc.get("completed_at") else None,
                is_sealed=True,
            )
    if not include_inflight:
        return None
    attempts = sorted(
        (p for p in job_dir.glob("attempt_*") if p.is_dir() and not p.is_symlink()),
        key=lambda p: p.name,
    )
    if not attempts:
        return None
    latest = attempts[-1]
    st_doc = safe_read_json(latest / "status.json") or {}
    return JobAttemptRef(
        job_id=job_id,
        attempt_dir=latest,
        out_dir=latest / "out",
        attempt_id=str(st_doc.get("attempt_id") or latest.name),
        terminal_status=str(st_doc.get("terminal_status") or "RUNNING"),
        completed_at=str(st_doc.get("completed_at")) if st_doc.get("completed_at") else None,
        is_sealed=False,
    )


@dataclass(frozen=True, slots=True)
class RunMetadata:
    run_id: str
    dagster_run_id: str | None
    profile: str | None
    target_sha: str | None
    created_at: str | None


def read_run_metadata(run_root: Path) -> RunMetadata:
    run_doc = safe_read_json(run_root / "run.json") or {}
    run_id = str(run_doc.get("run_id") or run_root.name)
    profile = str(run_doc["profile"]) if run_doc.get("profile") else None
    target_sha = str(run_doc["target_sha"]) if run_doc.get("target_sha") else None
    created_at = str(run_doc["created_at"]) if run_doc.get("created_at") else None

    dagster_run_id: str | None = None
    if isinstance(run_doc.get("dagster_run_id"), str) and run_doc["dagster_run_id"]:
        dagster_run_id = run_doc["dagster_run_id"]

    if dagster_run_id is None:
        mon_dir = run_root / "data" / "telemetry" / "monitor"
        if mon_dir.is_dir():
            for mf in sorted(mon_dir.glob("*.json"), reverse=True)[:4]:
                mdoc = safe_read_json(mf)
                if isinstance(mdoc, Mapping):
                    cand = mdoc.get("dagster_run_id") or (mdoc.get("dispatch") or {}).get("dagster_run_id")
                    if isinstance(cand, str) and cand and cand != "-":
                        dagster_run_id = cand
                        break

    if dagster_run_id is None:
        events_path = run_root / "data" / "logs" / "events.jsonl"
        if events_path.is_file():
            try:
                with events_path.open("rb") as handle:
                    for _ in range(32):
                        line = handle.readline(262_144)
                        if not line:
                            break
                        rec = json.loads(line.decode("utf-8"))
                        if isinstance(rec, Mapping):
                            cand = rec.get("dagster_run_id") or (rec.get("payload") or {}).get("dagster_run_id")
                            if isinstance(cand, str) and cand and cand != "-":
                                dagster_run_id = cand
                                break
            except (OSError, UnicodeDecodeError, ValueError):
                pass

    if dagster_run_id is None:
        jobs_root = run_root / "jobs"
        if jobs_root.is_dir():
            for claim_path in sorted(jobs_root.glob("*/default/attempt_*/claim.json"))[:8]:
                cdoc = safe_read_json(claim_path)
                if isinstance(cdoc, Mapping):
                    cand = cdoc.get("dagster_run_id") or (cdoc.get("dispatch") or {}).get("dagster_run_id")
                    if isinstance(cand, str) and cand and cand != "-":
                        dagster_run_id = cand
                        break

    return RunMetadata(
        run_id=run_id,
        dagster_run_id=dagster_run_id,
        profile=profile,
        target_sha=target_sha,
        created_at=created_at,
    )


@dataclass(slots=True)
class ClaimDecisionRecord:
    claim_id: str
    status: str = STATUS_UNDETERMINED
    stage: str = "pending"
    state: str | None = None
    deciding_row: str | None = None
    finding_package_id: str | None = None
    severity: str | None = None
    verifier_stance: str | None = None
    verifier_independent: bool | None = None
    blue_stance: str | None = None
    judge_verdict: str | None = None
    poc_status: str | None = None
    poc_summary: str | None = None
    rationale: str | None = None
    blue_rationale: str | None = None
    judge_rationale: str | None = None
    primary_locator: str | None = None
    gaps: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ClubPreverifiedInfo:
    proposition_id: str
    claim_id: str
    status: str
    stage: str
    adjudicated_state: str
    deciding_row: str
    verifier_disposition: str | None
    verifier_independent: bool
    verifier_cell_id: str | None
    bounces_executed: int
    rationale: str | None
    primary_locator: str | None
    gaps: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ObservationReviewStatus:
    observation_id: str
    status: str = STATUS_UNDETERMINED
    stage: str = "queued"
    package_id: str | None = None
    claim_ids: list[str] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)
    red_outcome: str | None = None
    verifier_stance: str | None = None
    blue_stance: str | None = None
    judge_verdict: str | None = None
    adjudicated_state: str | None = None
    poc_status: str | None = None
    severity: str | None = None
    rationale: str | None = None


@dataclass(slots=True)
class DownstreamDecisionSnapshot:
    stage: str
    claims: dict[str, ClaimDecisionRecord] = field(default_factory=dict)
    club_by_prop: dict[str, ClubPreverifiedInfo] = field(default_factory=dict)
    obs_status: dict[str, ObservationReviewStatus] = field(default_factory=dict)
    source_digests: dict[str, str] = field(default_factory=dict)
    isr_attempt: JobAttemptRef | None = None
    poc_attempt: JobAttemptRef | None = None
    final_attempt: JobAttemptRef | None = None


def _status_from_claim_state(state: str | None, *, bucket: str | None = None) -> str:
    st = (state or "").strip().lower()
    bk = (bucket or "").strip().lower()
    if bk == "publishable" or st in _POSITIVE_CLAIM_STATES:
        return STATUS_REAL_ISSUE
    if st in _NEGATIVE_CLAIM_STATES:
        return STATUS_NOT_AN_ISSUE
    return STATUS_UNDETERMINED


def _is_substantive_red_refutation(reason: str | None) -> bool:
    text = (reason or "").strip()
    if not text:
        return False
    low = text.lower()
    non_safety_markers = (
        "not a statement of safety",
        "not developed by",
        "routing gap:",
        "outside the ",
        "outside assigned ",
        "transcript budget",
        "could not be retrieved",
    )
    return not any(marker in low for marker in non_safety_markers)


def _extract_verifier_rationale(receipt_doc: Mapping[str, Any] | None) -> tuple[str | None, str | None]:
    if not isinstance(receipt_doc, Mapping):
        return None, None
    cr = receipt_doc.get("compact_result")
    res = receipt_doc.get("result")
    disp: str | None = None
    if isinstance(cr, Mapping) and isinstance(cr.get("disposition"), str):
        disp = cr["disposition"]
    elif isinstance(res, Mapping) and isinstance(res.get("proposed_disposition"), str):
        disp = res["proposed_disposition"]

    rationale_parts: list[str] = []
    if isinstance(res, Mapping) and isinstance(res.get("rationale"), str) and res["rationale"].strip():
        rationale_parts.append(res["rationale"].strip())
    if not rationale_parts and isinstance(cr, Mapping) and isinstance(cr.get("per_predicate"), Mapping):
        for pred, entry in cr["per_predicate"].items():
            if isinstance(entry, Mapping) and isinstance(entry.get("why"), str) and entry["why"].strip():
                stance = entry.get("stance") or ""
                rationale_parts.append(f"[{pred}: {stance}] {entry['why'].strip()}")
                if len(rationale_parts) >= 2:
                    break
    if not rationale_parts and isinstance(cr, Mapping) and isinstance(cr.get("evidence_requests"), list):
        reqs = [r for r in cr["evidence_requests"] if isinstance(r, Mapping) and r.get("question")]
        if reqs:
            rationale_parts.append(f"Open verification question: {reqs[0]['question']}")
    summary = " ".join(rationale_parts).strip() or None
    if summary and len(summary) > 460:
        summary = summary[:457].rstrip() + "..."
    return disp, summary


def _preverified_item_to_info(
    run_root: Path,
    raw_item: Mapping[str, Any],
    *,
    all_board_entities: set[str],
    warrants_enabled: bool,
    seen_claim_ids: set[str],
    stage_label: str,
) -> ClubPreverifiedInfo | None:
    try:
        prop_map = raw_item["proposition"]
        prop_id = str(prop_map["proposition_id"])
        claim = claim_from_json(raw_item["claim"])
        relations = [relation_from_json(r) for r in raw_item.get("relations", ())]
        wgap = (
            None
            if raw_item.get("verifier_worker_gap") is None
            else gap_from_json(raw_item["verifier_worker_gap"])
        )
        warrants = [
            warrant_from_json(v)
            for v in dict(raw_item.get("claim_warrants") or {}).values()
        ]
        independent = bool(raw_item.get("verifier_independent", False))
        granted = set(str(e) for e in raw_item.get("granted_entities", ()))
        adj = adjudicate(
            claim,
            relations,
            verifier_independent=independent,
            scope_entities=granted | all_board_entities,
            existing_claim_ids=seen_claim_ids,
            verifier_gap=wgap,
            round=int(raw_item.get("bounces_executed", 0)),
            warrants=warrants if warrants_enabled else None,
            warrant_policy_enabled=warrants_enabled,
        )
        seen_claim_ids.add(claim.claim_id)
    except Exception:
        return None

    receipt_ref = raw_item.get("verifier_receipt_ref")
    receipt_doc = (
        safe_read_json(run_root / str(receipt_ref["path"]))
        if isinstance(receipt_ref, Mapping) and isinstance(receipt_ref.get("path"), str)
        else None
    )
    v_disp, rationale = _extract_verifier_rationale(receipt_doc)
    v_status_raw = str(raw_item.get("verifier_status") or "succeeded")

    primary_loc: str | None = None
    for rel in raw_item.get("relations", ()):
        if isinstance(rel, Mapping) and isinstance(rel.get("locator"), str):
            p, ln = parse_locator_path_line(rel["locator"])
            if p:
                primary_loc = f"{p}:{ln}" if ln else p
                break

    gaps: list[str] = []
    for g_list_key in ("ind_gaps", "outcome_gaps", "rel_gaps"):
        for g in raw_item.get(g_list_key, ()):
            if isinstance(g, Mapping) and g.get("reason"):
                reason = str(g["reason"])
                if reason not in gaps:
                    gaps.append(reason)
    for g in adj.gaps:
        if g.reason not in gaps:
            gaps.append(g.reason)

    adj_state = adj.state.value
    v_disp_norm = (v_disp or "").strip().lower()
    if v_status_raw != "succeeded":
        tri_status = STATUS_UNDETERMINED
    elif adj.state in {
        ClaimState.CONTRADICTED,
        ClaimState.NOT_REACHABLE,
        ClaimState.NOT_EXPLOITABLE_IN_OBSERVED_CONFIGURATION,
    } or v_disp_norm in {"contradicted", "refuted", "falsified"}:
        tri_status = STATUS_NOT_AN_ISSUE
    elif v_disp_norm == "insufficient_evidence":
        tri_status = STATUS_UNDETERMINED
    elif adj.state is ClaimState.CONFIRMED:
        tri_status = STATUS_REAL_ISSUE
    elif adj.state is ClaimState.SUPPORTED and v_disp_norm in {"confirmed", "supported"}:
        tri_status = STATUS_REAL_ISSUE
    else:
        tri_status = STATUS_UNDETERMINED

    return ClubPreverifiedInfo(
        proposition_id=prop_id,
        claim_id=claim.claim_id,
        status=tri_status,
        stage=stage_label,
        adjudicated_state=adj_state,
        deciding_row=adj.deciding_row.value,
        verifier_disposition=v_disp,
        verifier_independent=independent,
        verifier_cell_id=str(raw_item.get("verifier_cell_id") or "") or None,
        bounces_executed=int(raw_item.get("bounces_executed", 0)),
        rationale=rationale,
        primary_locator=primary_loc,
        gaps=gaps,
    )


def collect_downstream_decisions(
    run_root: Path,
    *,
    include_inflight: bool = True,
    stage_hint: str | None = None,
    final_report_doc: Mapping[str, Any] | None = None,
    final_report_ref: Mapping[str, Any] | None = None,
) -> DownstreamDecisionSnapshot:
    isr_att = find_job_attempt(run_root, "job_inference_security_review", include_inflight=include_inflight)
    poc_att = find_job_attempt(run_root, "job_poc_generation", include_inflight=include_inflight)
    fin_att = find_job_attempt(run_root, "job_final_report_publication", include_inflight=include_inflight)
    club_att = find_job_attempt(run_root, "job_independent_review_club", include_inflight=include_inflight)
    prio_att = find_job_attempt(run_root, "job_review_prioritization", include_inflight=include_inflight)

    stage = stage_hint or "initialized"
    if final_report_doc is not None or (fin_att is not None and fin_att.is_sealed):
        stage = "final_report_published"
    elif poc_att is not None and poc_att.is_sealed:
        stage = "poc_generation_completed"
    elif isr_att is not None and isr_att.is_sealed:
        stage = "inference_security_review_published"
    elif isr_att is not None:
        stage = "inference_security_review_inflight"
    elif club_att is not None and club_att.is_sealed:
        stage = "independent_review_club_published"
    elif prio_att is not None and prio_att.is_sealed:
        stage = "review_prioritization_published"

    snap = DownstreamDecisionSnapshot(
        stage=stage,
        isr_attempt=isr_att,
        poc_attempt=poc_att,
        final_attempt=fin_att,
    )

    def _record_digest(path: Path | None) -> None:
        if path is not None and path.is_file():
            try:
                rel = path.resolve().relative_to(run_root.resolve()).as_posix()
            except ValueError:
                rel = path.name
            digest = sha256_file_safe(path)
            if digest:
                snap.source_digests[rel] = digest

    # 1. Pre-verified & in-flight Club verification items (ISR)
    if isr_att is not None:
        pv_path = isr_att.out_dir / "independent_club_verification" / "preverified-propositions.json"
        pv_doc = safe_read_json(pv_path)
        if isinstance(pv_doc, Mapping) and isinstance(pv_doc.get("items"), list):
            _record_digest(pv_path)
            all_board = set(str(e) for e in pv_doc.get("all_board_entities", ()))
            warrants_en = bool(pv_doc.get("warrants_enabled", False))
            seen_cids: set[str] = set()
            for raw_item in sorted(pv_doc["items"], key=lambda x: int(x.get("idx", 0))):
                if not isinstance(raw_item, Mapping):
                    continue
                info = _preverified_item_to_info(
                    run_root,
                    raw_item,
                    all_board_entities=all_board,
                    warrants_enabled=warrants_en,
                    seen_claim_ids=seen_cids,
                    stage_label="club_verification_preverified",
                )
                if info is not None:
                    snap.club_by_prop[info.proposition_id] = info
                    snap.claims[info.claim_id] = ClaimDecisionRecord(
                        claim_id=info.claim_id,
                        status=info.status,
                        stage=info.stage,
                        state=info.adjudicated_state,
                        deciding_row=info.deciding_row,
                        verifier_stance=info.verifier_disposition,
                        verifier_independent=info.verifier_independent,
                        rationale=info.rationale,
                        primary_locator=info.primary_locator,
                        gaps=list(info.gaps),
                    )
        elif include_inflight:
            settled_dir = isr_att.out_dir / "independent_club_verification" / "handoff_spool" / "settled_done"
            if settled_dir.is_dir():
                seen_cids = set()
                for sf in sorted(settled_dir.glob("*.json")):
                    sdoc = safe_read_json(sf)
                    payload = sdoc.get("payload") if isinstance(sdoc, Mapping) else None
                    if not isinstance(payload, Mapping) or "proposition" not in payload:
                        continue
                    info = _preverified_item_to_info(
                        run_root,
                        payload,
                        all_board_entities=set(),
                        warrants_enabled=False,
                        seen_claim_ids=seen_cids,
                        stage_label="club_verification_inflight",
                    )
                    if info is not None:
                        snap.club_by_prop[info.proposition_id] = info
                        snap.claims[info.claim_id] = ClaimDecisionRecord(
                            claim_id=info.claim_id,
                            status=info.status,
                            stage=info.stage,
                            state=info.adjudicated_state,
                            deciding_row=info.deciding_row,
                            verifier_stance=info.verifier_disposition,
                            verifier_independent=info.verifier_independent,
                            rationale=info.rationale,
                            primary_locator=info.primary_locator,
                            gaps=list(info.gaps),
                        )

        # 2. Sealed Club verification report (post-R5 adjudication + promotion)
        club_rep_path = isr_att.out_dir / "independent_club_verification" / "report.json"
        club_rep = safe_read_json(club_rep_path)
        if isinstance(club_rep, Mapping) and isinstance(club_rep.get("propositions"), list):
            _record_digest(club_rep_path)
            for row in club_rep["propositions"]:
                if not isinstance(row, Mapping):
                    continue
                pid = str(row.get("proposition_id") or "")
                cid = str(row.get("claim_id") or "")
                state_val = str(row.get("state") or "")
                dec_row = str(row.get("deciding_row") or "")
                f_id = str(row["promoted_finding_package_id"]) if row.get("promoted_finding_package_id") else None
                tri = _status_from_claim_state(state_val)
                prev = snap.club_by_prop.get(pid)
                rec_ref = row.get("verifier_receipt")
                rec_doc = (
                    safe_read_json(run_root / str(rec_ref["path"]))
                    if isinstance(rec_ref, Mapping) and isinstance(rec_ref.get("path"), str)
                    else None
                )
                v_disp, rationale = _extract_verifier_rationale(rec_doc)
                if rationale is None and prev is not None:
                    rationale = prev.rationale
                if v_disp is None and prev is not None:
                    v_disp = prev.verifier_disposition
                loc = prev.primary_locator if prev is not None else None
                if loc is None:
                    for rel in row.get("resolved_relations") or ():
                        if isinstance(rel, Mapping) and isinstance(rel.get("locator"), str):
                            p, ln = parse_locator_path_line(rel["locator"])
                            if p:
                                loc = f"{p}:{ln}" if ln else p
                                break
                gap_list = [
                    str(g.get("reason") if isinstance(g, Mapping) else g)
                    for g in (row.get("gaps") or ())
                    if (g.get("reason") if isinstance(g, Mapping) else g)
                ]
                snap.club_by_prop[pid] = ClubPreverifiedInfo(
                    proposition_id=pid,
                    claim_id=cid,
                    status=tri,
                    stage="isr_adjudicated",
                    adjudicated_state=state_val,
                    deciding_row=dec_row,
                    verifier_disposition=v_disp,
                    verifier_independent=bool(row.get("verifier_independent", False)),
                    verifier_cell_id=str(row.get("verifier_cell_id") or "") or None,
                    bounces_executed=prev.bounces_executed if prev is not None else 0,
                    rationale=rationale,
                    primary_locator=loc,
                    gaps=gap_list,
                )
                crec = snap.claims.setdefault(cid, ClaimDecisionRecord(claim_id=cid))
                crec.status = tri
                crec.stage = "isr_adjudicated"
                crec.state = state_val
                crec.deciding_row = dec_row
                if f_id:
                    crec.finding_package_id = f_id
                if v_disp:
                    crec.verifier_stance = v_disp
                crec.verifier_independent = bool(row.get("verifier_independent", False))
                if rationale:
                    crec.rationale = rationale
                if loc:
                    crec.primary_locator = loc
                if gap_list:
                    crec.gaps = gap_list

        # 3. ISR cells + lead_review/hunt_review spool (in-flight, unsealed, or degraded ledger)
        adj_present = (isr_att.out_dir / "review_decisions" / "adjudications.json").is_file()
        if include_inflight or not isr_att.is_sealed or not adj_present:
            _collect_inflight_isr_cells(isr_att, snap)

        # 4. ISR claim_ledger / adjudications / scores_and_findings / sast-alert-accounting.json
        adj_path = isr_att.out_dir / "review_decisions" / "adjudications.json"
        adj_doc = safe_read_json(adj_path)
        if isinstance(adj_doc, Mapping):
            _record_digest(adj_path)
            for row in adj_doc.get("adjudications") or adj_doc.get("items") or ():
                if not isinstance(row, Mapping) or not row.get("claim_id"):
                    continue
                cid = str(row["claim_id"])
                st = str(row.get("state") or "")
                crec = snap.claims.setdefault(cid, ClaimDecisionRecord(claim_id=cid))
                crec.state = st
                crec.deciding_row = str(row.get("deciding_row") or crec.deciding_row or "") or None
                crec.status = _status_from_claim_state(st)
                crec.stage = "isr_adjudicated"

        scores_path = isr_att.out_dir / "scores_and_findings" / "scores.json"
        scores_doc = safe_read_json(scores_path)
        if isinstance(scores_doc, Mapping) and isinstance(scores_doc.get("scores"), list):
            _record_digest(scores_path)
            for srow in scores_doc["scores"]:
                if isinstance(srow, Mapping) and srow.get("claim_id"):
                    cid = str(srow["claim_id"])
                    crec = snap.claims.setdefault(cid, ClaimDecisionRecord(claim_id=cid))
                    if srow.get("band"):
                        crec.severity = str(srow["band"])

        findings_dir = isr_att.out_dir / "scores_and_findings" / "findings"
        if findings_dir.is_dir():
            for ff in sorted(findings_dir.glob("*.json")):
                fdoc = safe_read_json(ff)
                if not isinstance(fdoc, Mapping) or not fdoc.get("claim_id"):
                    continue
                cid = str(fdoc["claim_id"])
                crec = snap.claims.setdefault(cid, ClaimDecisionRecord(claim_id=cid))
                if fdoc.get("finding_package_id"):
                    crec.finding_package_id = str(fdoc["finding_package_id"])
                if fdoc.get("state"):
                    crec.state = str(fdoc["state"])
                    crec.status = _status_from_claim_state(crec.state, bucket=str(fdoc.get("bucket") or ""))
                    crec.stage = "scores_and_findings"
                sb = fdoc.get("ship_block")
                if isinstance(sb, Mapping):
                    ts = sb.get("technical_severity")
                    if isinstance(ts, Mapping) and ts.get("rating"):
                        crec.severity = str(ts["rating"])
                    elif isinstance(ts, str) and ts:
                        crec.severity = ts

        for saa_rel in (
            "scores_and_findings/sast-alert-accounting.json",
            "review_packages/sast-alert-accounting.json",
        ):
            saa_final_path = isr_att.out_dir / saa_rel
            saa_final = safe_read_json(saa_final_path)
            if isinstance(saa_final, Mapping) and isinstance(saa_final.get("alerts"), list):
                _record_digest(saa_final_path)
                for a in saa_final["alerts"]:
                    if not isinstance(a, Mapping) or not a.get("observation_id"):
                        continue
                    oid = str(a["observation_id"])
                    ost = snap.obs_status.setdefault(oid, ObservationReviewStatus(observation_id=oid))
                    if a.get("package_id"):
                        ost.package_id = str(a["package_id"])
                    cids = [str(c) for c in (a.get("claim_ids") or ()) if c]
                    for cid in cids:
                        if cid not in ost.claim_ids:
                            ost.claim_ids.append(cid)
                        f_id = snap.claims.get(cid).finding_package_id if cid in snap.claims else None
                        if f_id and f_id not in ost.finding_ids:
                            ost.finding_ids.append(f_id)
                    fstates = [str(s) for s in (a.get("final_claim_states") or ()) if s]
                    disp_str = str(a.get("disposition") or "")
                    rationale_str = str(a.get("suppression_or_rationale") or "") or None
                    if any(s in _POSITIVE_CLAIM_STATES for s in fstates):
                        ost.status = STATUS_REAL_ISSUE
                        ost.stage = "isr_adjudicated"
                        ost.adjudicated_state = next(s for s in fstates if s in _POSITIVE_CLAIM_STATES)
                    elif fstates and all(s in _NEGATIVE_CLAIM_STATES for s in fstates):
                        ost.status = STATUS_NOT_AN_ISSUE
                        ost.stage = "isr_adjudicated"
                        ost.adjudicated_state = fstates[0]
                    elif disp_str.startswith("complete:") and "no_proposal" in disp_str:
                        if _is_substantive_red_refutation(rationale_str) or rationale_str in ("no_proposal", None):
                            ost.status = STATUS_NOT_AN_ISSUE
                            ost.stage = "isr_completed_no_claim"
                    if rationale_str and not ost.rationale:
                        ost.rationale = rationale_str
                break

    # 5. PoC generation enrichment
    if poc_att is not None:
        poc_path = poc_att.out_dir / "poc_generation_summary" / "poc-generation.json"
        poc_doc = safe_read_json(poc_path)
        if isinstance(poc_doc, Mapping) and isinstance(poc_doc.get("candidates"), list):
            _record_digest(poc_path)
            for cand in poc_doc["candidates"]:
                if not isinstance(cand, Mapping) or not cand.get("claim_id"):
                    continue
                cid = str(cand["claim_id"])
                p_status = str(cand.get("status") or "")
                p_desc = str(cand.get("description") or p_status)
                crec = snap.claims.setdefault(cid, ClaimDecisionRecord(claim_id=cid))
                crec.poc_status = p_status
                crec.poc_summary = p_desc
                for ost in snap.obs_status.values():
                    if cid in ost.claim_ids:
                        ost.poc_status = p_status

    # 6. Final Report publication (highest authority)
    fr_doc: Mapping[str, Any] | None = final_report_doc
    if fr_doc is not None and isinstance(final_report_ref, Mapping):
        ref_p = final_report_ref.get("path")
        ref_sha = final_report_ref.get("sha256")
        if isinstance(ref_p, str) and isinstance(ref_sha, str) and ref_p and ref_sha:
            snap.source_digests[ref_p] = ref_sha
    elif fr_doc is None and fin_att is not None:
        fr_path = fin_att.out_dir / "final_report_publications" / "final-report.json"
        loaded_fr = safe_read_json(fr_path)
        if isinstance(loaded_fr, Mapping):
            _record_digest(fr_path)
            fr_doc = loaded_fr

    if isinstance(fr_doc, Mapping):
        for bucket_key, bucket_label in (
            ("findings", "publishable"),
            ("verification_backlog", "verification_backlog"),
            ("withheld", "withheld"),
        ):
            for item in fr_doc.get(bucket_key) or ():
                if not isinstance(item, Mapping):
                    continue
                cid = str(item.get("claim_id") or "")
                fid = str(item.get("finding_package_id") or "") or None
                if not cid:
                    continue
                st = str(item.get("state") or ("confirmed" if bucket_label == "publishable" else ""))
                tri = _status_from_claim_state(st, bucket=bucket_label if bucket_label == "publishable" else None)
                crec = snap.claims.setdefault(cid, ClaimDecisionRecord(claim_id=cid))
                crec.status = tri
                crec.stage = f"final_report:{bucket_label}"
                if st:
                    crec.state = st
                if fid:
                    crec.finding_package_id = fid
                sb = item.get("ship_block")
                if isinstance(sb, Mapping):
                    ts = sb.get("technical_severity")
                    if isinstance(ts, Mapping) and ts.get("rating"):
                        crec.severity = str(ts["rating"])
                    elif isinstance(ts, str) and ts:
                        crec.severity = ts
                for pid, cinfo in list(snap.club_by_prop.items()):
                    if cinfo.claim_id == cid:
                        cinfo.status = tri
                        cinfo.stage = f"final_report:{bucket_label}"
                        if st:
                            cinfo.adjudicated_state = st
                for ost in snap.obs_status.values():
                    if cid in ost.claim_ids:
                        if tri == STATUS_REAL_ISSUE:
                            ost.status = STATUS_REAL_ISSUE
                        elif ost.status != STATUS_REAL_ISSUE and tri == STATUS_NOT_AN_ISSUE:
                            ost.status = STATUS_NOT_AN_ISSUE
                        ost.stage = f"final_report:{bucket_label}"
                        if st:
                            ost.adjudicated_state = st
                        if fid and fid not in ost.finding_ids:
                            ost.finding_ids.append(fid)

    return snap


def _collect_inflight_isr_cells(isr_att: JobAttemptRef, snap: DownstreamDecisionSnapshot) -> None:
    basis_to_pkg: dict[str, str] = {}
    for fname in ("lead-packages.json", "hunt-packages.json"):
        pdoc = safe_read_json(isr_att.out_dir / "review_packages" / fname)
        if isinstance(pdoc, Mapping):
            for pkg in pdoc.get("packages") or ():
                if isinstance(pkg, Mapping) and pkg.get("package_id"):
                    pid = str(pkg["package_id"])
                    if pkg.get("basis"):
                        basis_to_pkg[str(pkg["basis"])] = pid
                    if pkg.get("sha256"):
                        basis_to_pkg[str(pkg["sha256"])] = pid

    pkg_spool_claims: dict[str, set[str]] = defaultdict(set)
    for lane_dir_name in ("lead_review", "hunt_review"):
        teams_dir = isr_att.attempt_dir / "teams" / lane_dir_name
        if not teams_dir.is_dir():
            continue
        for spool_file in sorted(teams_dir.rglob("*.json")):
            if spool_file.name == "status.json":
                continue
            sdoc = safe_read_json(spool_file)
            pay = sdoc.get("payload") if isinstance(sdoc, Mapping) else None
            if not isinstance(pay, Mapping):
                continue
            cid = pay.get("claim_id")
            pkg_id = pay.get("package_id")
            if isinstance(cid, str) and cid and isinstance(pkg_id, str) and pkg_id:
                pkg_spool_claims[pkg_id].add(cid)

    cells_dir = isr_att.attempt_dir / "cells"
    if not cells_dir.is_dir():
        return

    verifier_by_claim: dict[str, list[tuple[str, str | None]]] = defaultdict(list)
    blue_by_claim: dict[str, list[tuple[str, str | None]]] = defaultdict(list)
    judge_by_claim: dict[str, list[tuple[str, str | None]]] = defaultdict(list)
    red_cells: list[tuple[str | None, Mapping[str, Any]]] = []

    for cf in sorted(cells_dir.glob("cell-*/attempt-*.json")):
        cdoc = safe_read_json(cf)
        if not isinstance(cdoc, Mapping) or cdoc.get("status") != "succeeded":
            continue
        res = cdoc.get("result")
        if not isinstance(res, Mapping):
            continue
        rschema = str(res.get("schema") or "")
        if rschema == "appsec-review/red-discovery-result/1":
            basis = (res.get("package") or {}).get("basis_sha256") if isinstance(res.get("package"), Mapping) else None
            pkg_id = basis_to_pkg.get(str(basis or "")) or (
                str(res["package"]) if isinstance(res.get("package"), str) else None
            )
            red_cells.append((pkg_id, res))
        elif rschema == "appsec-review/verifier-result/1" and res.get("claim_id"):
            cid = str(res["claim_id"])
            disp, rat = _extract_verifier_rationale(cdoc)
            verifier_by_claim[cid].append((str(disp or res.get("proposed_disposition") or ""), rat))
        elif rschema == "appsec-review/blue-result/1" and res.get("claim_id"):
            cid = str(res["claim_id"])
            b_disp = str(res.get("disposition") or "")
            b_rat = str(res.get("rationale") or "").strip() or None
            blue_by_claim[cid].append((b_disp, b_rat))
        elif rschema == "appsec-review/judge-result/1" and res.get("claim_id"):
            cid = str(res["claim_id"])
            j_verd = str(res.get("verdict") or "")
            j_rat = str(res.get("reason") or "").strip() or None
            judge_by_claim[cid].append((j_verd, j_rat))

    all_cell_claims = set(verifier_by_claim) | set(blue_by_claim) | set(judge_by_claim)
    for cid in sorted(all_cell_claims):
        existing = snap.claims.get(cid)
        if existing is not None and existing.stage not in ("pending", "cells_inflight"):
            continue
        v_list = verifier_by_claim.get(cid, [])
        b_list = blue_by_claim.get(cid, [])
        j_list = judge_by_claim.get(cid, [])
        v_stance = v_list[-1][0] if v_list else None
        v_rat = v_list[-1][1] if v_list else None
        b_stance = b_list[-1][0] if b_list else None
        b_rat = b_list[-1][1] if b_list else None
        j_verd = j_list[-1][0] if j_list else None
        j_rat = j_list[-1][1] if j_list else None

        v_norm = (v_stance or "").lower()
        b_norm = (b_stance or "").lower()
        j_norm = (j_verd or "").lower()

        if v_norm in {"contradicted", "refuted", "falsified"} or (
            b_norm == "contradicts" and j_norm == "blue_correct"
        ):
            c_status = STATUS_NOT_AN_ISSUE
        elif v_norm in {"confirmed", "supported"} and not (
            b_norm == "contradicts" and j_norm in {"", "blue_correct"}
        ):
            c_status = STATUS_REAL_ISSUE
        elif j_norm == "red_correct" and v_norm in {"confirmed", "supported"}:
            c_status = STATUS_REAL_ISSUE
        else:
            c_status = STATUS_UNDETERMINED

        rat = j_rat or v_rat or b_rat
        if rat and len(rat) > 420:
            rat = rat[:417].rstrip() + "..."
        b_rat_trim = (b_rat[:417].rstrip() + "...") if b_rat and len(b_rat) > 420 else b_rat
        j_rat_trim = (j_rat[:417].rstrip() + "...") if j_rat and len(j_rat) > 420 else j_rat
        snap.claims[cid] = ClaimDecisionRecord(
            claim_id=cid,
            status=c_status,
            stage="cells_inflight",
            verifier_stance=v_stance,
            blue_stance=b_stance,
            judge_verdict=j_verd,
            rationale=rat,
            blue_rationale=b_rat_trim,
            judge_rationale=j_rat_trim,
        )

    obs_entries: dict[str, list[tuple[str | None, str, str | None, list[str]]]] = defaultdict(list)
    for pkg_id, res in red_cells:
        is_lead_pkg = pkg_id is None or pkg_id.startswith("finding_lead-")
        props_by_local: dict[str, Mapping[str, Any]] = {
            str(p["local_id"]): p
            for p in (res.get("proposals") or ())
            if isinstance(p, Mapping) and p.get("local_id")
        }
        spool_cids = sorted(pkg_spool_claims.get(pkg_id or "", ()))
        for la in res.get("lead_accounting") or ():
            if not isinstance(la, Mapping) or not la.get("observation_id"):
                continue
            oid = str(la["observation_id"])
            outcome = str(la.get("outcome") or "")
            reason = str(la.get("reason") or "").strip() or None
            linked_cids: list[str] = []
            if outcome in {"proposal", "proposed"}:
                linked_cids = list(spool_cids)
                for pid_local in la.get("proposal_ids") or ():
                    prop_obj = props_by_local.get(str(pid_local))
                    if prop_obj and isinstance(prop_obj.get("claim_id"), str):
                        if prop_obj["claim_id"] not in linked_cids:
                            linked_cids.append(prop_obj["claim_id"])
                    if prop_obj and not reason and prop_obj.get("statement"):
                        reason = str(prop_obj["statement"])
            if is_lead_pkg or outcome in {"proposal", "proposed"}:
                obs_entries[oid].append((pkg_id, outcome, reason, linked_cids))

    for oid, entries in obs_entries.items():
        ost = snap.obs_status.setdefault(oid, ObservationReviewStatus(observation_id=oid))
        if ost.stage in ("isr_adjudicated", "isr_completed_no_claim") or ost.stage.startswith("final_report:"):
            continue
        outcomes = [e[1] for e in entries]
        all_cids: list[str] = []
        for pkg_id, _out, _rsn, cids in entries:
            if pkg_id and not ost.package_id:
                ost.package_id = pkg_id
            for c in cids:
                if c not in all_cids:
                    all_cids.append(c)
        ost.claim_ids = all_cids
        if any(o in {"proposal", "proposed"} for o in outcomes):
            ost.red_outcome = "proposal"
            ost.stage = "lead_review_proposed"
            c_records = [snap.claims[c] for c in all_cids if c in snap.claims]
            if any(cr.status == STATUS_REAL_ISSUE for cr in c_records):
                best = next(cr for cr in c_records if cr.status == STATUS_REAL_ISSUE)
                ost.status = STATUS_REAL_ISSUE
                ost.stage = best.stage
                ost.verifier_stance = best.verifier_stance
                ost.blue_stance = best.blue_stance
                ost.judge_verdict = best.judge_verdict
                ost.rationale = best.rationale
            elif c_records and all(cr.status == STATUS_NOT_AN_ISSUE for cr in c_records):
                best = c_records[0]
                ost.status = STATUS_NOT_AN_ISSUE
                ost.stage = best.stage
                ost.verifier_stance = best.verifier_stance
                ost.blue_stance = best.blue_stance
                ost.judge_verdict = best.judge_verdict
                ost.rationale = best.rationale
            else:
                ost.status = STATUS_UNDETERMINED
                if c_records:
                    best = c_records[0]
                    ost.verifier_stance = best.verifier_stance
                    ost.blue_stance = best.blue_stance
                    ost.judge_verdict = best.judge_verdict
                    ost.rationale = best.rationale
                if not ost.rationale:
                    ost.rationale = next((e[2] for e in entries if e[2]), None)
        elif any(o == "blocked" for o in outcomes):
            ost.red_outcome = "blocked"
            ost.status = STATUS_UNDETERMINED
            ost.stage = "lead_review_blocked"
            ost.rationale = next((e[2] for e in entries if e[1] == "blocked" and e[2]), None)
        elif outcomes and all(o in {"no_proposal", "no_claim"} for o in outcomes):
            reasons = [e[2] for e in entries if e[2]]
            if reasons and all(_is_substantive_red_refutation(r) for r in reasons):
                ost.red_outcome = "no_proposal"
                ost.status = STATUS_NOT_AN_ISSUE
                ost.stage = "lead_review_refuted"
                ost.rationale = reasons[0][:420]
            else:
                ost.red_outcome = "no_proposal_lens_skip"
                ost.status = STATUS_UNDETERMINED
                ost.stage = "lead_review_lens_unassigned"
                ost.rationale = reasons[0][:420] if reasons else None


def tracker_stylesheet() -> str:
    return "\n".join([
        ":root{color-scheme:light dark;--paper:#f6f7fa;--card:white;--ink:#172b3b;--muted:#415868;--line:#c8d4dc;--accent:#006459;--tint:#e7f5f2;"
        "--ok-bg:#e3f5ec;--ok-ink:#0b5d38;--ok-line:#8bd4b0;--no-bg:#fdebec;--no-ink:#8f1d28;--no-line:#efb1b7;"
        "--unk-bg:#fef6dd;--unk-ink:#735100;--unk-line:#ebd080;--crit-bg:#fce8e8;--crit-ink:#8c1515;--crit-line:#efb1b1;"
        "--high-bg:#fff0e1;--high-ink:#8a3b00;--high-line:#f0c49b}",
        "@media(prefers-color-scheme:dark){:root{--paper:#101a21;--card:#16252e;--ink:#e7f0f3;--muted:#b7c8cf;--line:#425762;--accent:#8be3d3;--tint:#203a39;"
        "--ok-bg:#143828;--ok-ink:#93f0c0;--ok-line:#2c6e4f;--no-bg:#3c181e;--no-ink:#ffb8c0;--no-line:#7d333f;"
        "--unk-bg:#3a2f10;--unk-ink:#ffe08a;--unk-line:#7a6220;--crit-bg:#421818;--crit-ink:#ffb4b4;--crit-line:#7e3131;"
        "--high-bg:#3e2410;--high-ink:#ffc994;--high-line:#7d4d25}}",
        "*{box-sizing:border-box}[hidden]{display:none!important}body{margin:0;background:var(--paper);color:var(--ink);font:1rem/1.48 system-ui,sans-serif}",
        "main{max-width:82rem;margin:auto;padding:2rem clamp(1rem,4vw,3.8rem)}h1,h2,h3{line-height:1.16}h1{font-size:clamp(2rem,4vw,3.2rem);margin:.5rem 0}h2{margin-top:2rem}p{max-width:86ch}",
        ".eyebrow,small,.muted{color:var(--muted)}.eyebrow{font-weight:700;letter-spacing:.07em;text-transform:uppercase;font-size:.8rem}a,summary{color:var(--accent)}",
        ".stats,.columns,.filters{display:flex;flex-wrap:wrap;gap:.8rem}.stats>div,.columns>div{background:var(--card);border:1px solid var(--line);border-radius:.5rem;padding:.85rem 1rem;flex:1 1 11rem}.stats strong{font-size:1.65rem;display:block}",
        ".stats>div.stat-real{border-left:4px solid var(--ok-line)}.stats>div.stat-no{border-left:4px solid var(--no-line)}.stats>div.stat-unk{border-left:4px solid var(--unk-line)}",
        ".note{padding:.75rem 1rem;border-left:4px solid var(--accent);background:var(--tint)}.columns>div{flex-basis:20rem}.columns h3{margin:.25rem 0 .7rem}",
        ".barrow{display:grid;grid-template-columns:minmax(0,1.8fr) minmax(2rem,1fr) 3ch;gap:.5rem;align-items:center;margin:.22rem 0}.barrow span{overflow-wrap:anywhere}.bar{height:.5rem;background:var(--accent);border-radius:1rem}",
        ".bar.bar-real{background:var(--ok-ink)}.bar.bar-no{background:var(--no-ink)}.bar.bar-unk{background:var(--unk-ink)}",
        ".status-pill,.sev-pill,.tool-chip,.lift-pill,.src-pill{display:inline-block;padding:.16rem .5rem;border-radius:999px;font-size:.8rem;font-weight:650;white-space:nowrap;border:1px solid transparent}",
        ".status-real{background:var(--ok-bg);color:var(--ok-ink);border-color:var(--ok-line)}",
        ".status-no{background:var(--no-bg);color:var(--no-ink);border-color:var(--no-line)}",
        ".status-unk{background:var(--unk-bg);color:var(--unk-ink);border-color:var(--unk-line)}",
        ".sev-critical{background:var(--crit-bg);color:var(--crit-ink);border-color:var(--crit-line)}",
        ".sev-high{background:var(--high-bg);color:var(--high-ink);border-color:var(--high-line)}",
        ".lift-blind{background:var(--ok-bg);color:var(--ok-ink);border-color:var(--accent);font-weight:700}",
        ".lift-sast{background:var(--high-bg);color:var(--high-ink);border-color:var(--high-line)}",
        ".lift-both{background:var(--tint);color:var(--accent);border-color:var(--accent)}",
        ".src-pill{background:var(--tint);color:var(--ink);border-color:var(--line);font-size:.76rem;margin-bottom:.22rem}",
        ".tool-chip{background:var(--tint);color:var(--ink);border-color:var(--line);font-weight:600;margin:.1rem .2rem .1rem 0;font-size:.76rem}",
        ".scorecard td.num,.scorecard th.num{text-align:right}.scorecard tr.lane-highlight{background:var(--tint)}",
        "label{display:grid;gap:.2rem;font-size:.88rem;font-weight:650}input,select,button{font:inherit;padding:.45rem;border:1px solid var(--line);border-radius:.35rem;color:var(--ink);background:var(--card);max-width:100%}button,summary{cursor:pointer}button{align-self:end}",
        ".scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;background:var(--card);font-size:.92rem}th,td{text-align:left;padding:.6rem;vertical-align:top;border-bottom:1px solid var(--line)}th{background:var(--tint)}.area{overflow-wrap:anywhere}.num{white-space:nowrap}code{overflow-wrap:anywhere}summary{font-size:.85rem}details>p{margin:.4rem 0}",
        "footer{border-top:1px solid var(--line);margin-top:2rem}a:focus-visible,summary:focus-visible,select:focus-visible,input:focus-visible,button:focus-visible{outline:3px solid var(--accent)}",
        "@media print{body{background:white;color:black}main{max-width:none;padding:0}.filters,#shown,nav{display:none!important}.scroll{overflow:visible}tr,.barrow{break-inside:avoid}thead{display:table-header-group}td,th{font-size:8pt}a{color:inherit}}",
    ])


def render_status_pill(status: str) -> str:
    norm = status if status in STATUS_LABELS else STATUS_UNDETERMINED
    return f'<span class="{STATUS_CSS_CLASS[norm]}">{esc(STATUS_LABELS[norm])}</span>'


def render_sev_pill(severity: str) -> str:
    norm = (severity or "high").strip().lower()
    cls = "sev-pill sev-critical" if norm == "critical" else "sev-pill sev-high"
    return f'<span class="{cls}">{esc(norm.upper())}</span>'


def render_bar_column(title: str, counts: Sequence[tuple[str, int, str | None]]) -> str:
    max_val = max((cnt for _, cnt, _ in counts), default=0)
    rows_html: list[str] = []
    for label, cnt, bar_cls in counts:
        pct = (100.0 * cnt / max_val) if max_val > 0 else 0.0
        cls = f"bar {bar_cls}" if bar_cls else "bar"
        rows_html.append(
            f'<div class="barrow"><span>{esc(label)}</span>'
            f'<i class="{esc(cls)}" aria-hidden="true" style="width:{pct:.1f}%"></i>'
            f"<b>{cnt}</b></div>"
        )
    if not rows_html:
        rows_html.append('<p class="muted">None recorded.</p>')
    return f"<div><h3>{esc(title)}</h3>\n" + "\n".join(rows_html) + "\n</div>"


def render_asvs_select_options(crosswalk: AsvsCrosswalk, present_sections: Iterable[str]) -> str:
    sec_set = {s for s in present_sections if s not in ("", "no-link", "no-cwe")}
    opts = ['<option value="">All</option>']
    for sec_id in sorted(sec_set, key=asvs_sort_key):
        title = crosswalk.section_titles.get(sec_id, "")
        label = f"{sec_id} {title}".strip()
        opts.append(f'<option value="{esc(sec_id)}">{esc(label)}</option>')
    opts.append('<option value="no-link">No exact CWE link</option>')
    opts.append('<option value="no-cwe">No CWE assigned</option>')
    return "".join(opts)
