"""Shared read-only helpers, ASVS 5.0.0 crosswalk, downstream status resolution, and HTML primitives."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import difflib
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
from appsec_review.review.secret_redaction import (
    redact_address_passwords, redact_diff_for_people, redact_source_for_people,
)
from appsec_review.review.shown_places import PlacesByClaim, shown_places_so_far
from appsec_review.review.team_contracts import SAST_SET_ASIDE_PREFIX
from appsec_review.review.verifier_facts import VerifierFacts, objection_of, objection_words, unread_of
from appsec_review.review.verifier_models import DISAGREES, UNCHECKED, UNCHECKED_WORDS, UNREAD_WORDS, VerifierSlot
from appsec_review.review.verifier_pair import JOINT_OUTCOMES, VerifierPanel, answer_from_row, standing_answers
from appsec_review.review.warrants import warrant_from_json

STATUS_REAL_ISSUE = "real_issue"
STATUS_NOT_AN_ISSUE = "not_an_issue"
STATUS_UNDETERMINED = "undetermined"
NOT_CHALLENGED = "Not challenged"       # how the challenge text of a club proposition starts that Blue has not answered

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

POC_STATUS_RANK_COMMON: Mapping[str, int] = {
    "compile_verified": 7,
    "artifact_generated": 6,
    "compile_failed": 5,
    "insufficient_evidence": 4,
    "policy_denied": 3,
    "unsafe_to_attempt": 2,
    "not_applicable": 1,
}

_ASVS_ID_RE = re.compile(r"^V(\d+)\.(\d+)(?:\.(\d+))?$")
_LOCATOR_PATH_LINE_RE = re.compile(r"^(?P<path>[^:#]+):(?P<start>\d+)(?:-(?P<end>\d+))?")
_REDACTED_MARKER_RE = re.compile(r"<redacted:\d+\s*chars?>", re.IGNORECASE)
_DIFF_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")
_MAX_JSON_BYTES = 2 * 1024 * 1024 * 1024
_MAX_POC_SOURCE_CHARS = 8000
_MAX_DIFF_CHARS = 16000
_MAX_EXCERPT_CHARS = 1600


def default_repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_redacted_text(value: str | None) -> str | None:
    if value is None:
        return None
    return _REDACTED_MARKER_RE.sub("[REDACTED]", str(value))


def clean_tracker_str(value: Any) -> str:
    if value is None:
        return ""
    return _REDACTED_MARKER_RE.sub("[REDACTED]", redact_address_passwords(str(value)))


def is_epoch_placeholder(timestamp: str | None) -> bool:
    if not timestamp:
        return True
    s = str(timestamp).strip()
    return not s or s.startswith("1970-01-01")


def esc(value: Any) -> str:
    return html.escape(clean_tracker_str(value), quote=True)


def safe_read_text_bounded(path: Path | None, *, max_chars: int = _MAX_POC_SOURCE_CHARS) -> str | None:
    """Source code of a run for a page, without literal credentials."""
    if path is None:
        return None
    try:
        if not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
            return None
        raw = path.read_text(encoding="utf-8", errors="replace")
        shown = clean_tracker_str(redact_source_for_people(raw[:max_chars]))
        return shown + "\n/* ... truncated ... */" if len(raw) > max_chars else shown
    except OSError:
        return None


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
    severity_floor: str | None = None
    verifier_stance: str | None = None
    verifier_independent: bool | None = None
    blue_stance: str | None = None
    blue_classification: str | None = None
    judge_verdict: str | None = None
    poc_status: str | None = None
    poc_summary: str | None = None
    poc_omitted_by_budget: bool = False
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
    blue_disposition: str | None = None
    blue_rationale: str | None = None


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
    club_blue_by_prop: dict[str, dict[str, Any]] = field(default_factory=dict)
    club_set_aside: dict[str, str] = field(default_factory=dict)    # the stage of a proposition that no verifier saw
    club_same_claim: dict[str, str] = field(default_factory=dict)   # the proposition that is checked in its place
    #: The claim ID that the review gave a proposition. The club's own can belong to another claim, of a review lane.
    club_claim_ids: dict[str, str] = field(default_factory=dict)
    #: The lanes' claims about the place of a proposition: rows with ``claim_id`` and ``lanes``.
    club_lane_claims: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    obs_status: dict[str, ObservationReviewStatus] = field(default_factory=dict)
    source_digests: dict[str, str] = field(default_factory=dict)
    claim_aliases: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    claim_to_findings: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    finding_to_claim: dict[str, str] = field(default_factory=dict)
    poc_omitted_claims: set[str] = field(default_factory=set)
    poc_by_claim: dict[str, dict[str, Any]] = field(default_factory=dict)
    poc_by_finding: dict[str, dict[str, Any]] = field(default_factory=dict)
    poc_execution: str = "not_performed_by_policy"
    poc_execution_policy: str | None = None
    poc_runtime_verified: bool = False
    remediation_by_claim: dict[str, dict[str, Any]] = field(default_factory=dict)
    remediation_by_finding: dict[str, dict[str, Any]] = field(default_factory=dict)
    dossier_sources_by_claim: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    dossier_sources_by_finding: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    isr_attempt: JobAttemptRef | None = None
    poc_attempt: JobAttemptRef | None = None
    final_attempt: JobAttemptRef | None = None
    risk_exceptions: Any = None      # review.risk_exceptions.TrackerExceptions, when the run has a list
    places: PlacesByClaim = field(default_factory=PlacesByClaim)   # by claim, when the gate recorded places

    def link_claims(self, cid_a: str | None, cid_b: str | None) -> None:
        if cid_a and cid_b and cid_a != cid_b:
            self.claim_aliases[cid_a].add(cid_b)
            self.claim_aliases[cid_b].add(cid_a)

    def link_claim_finding(self, cid: str | None, fid: str | None) -> None:
        if cid and fid:
            self.claim_to_findings[cid].add(fid)
            self.finding_to_claim.setdefault(fid, cid)

    def expand_claims_and_findings(
        self,
        claim_ids: Sequence[str] = (),
        finding_ids: Sequence[str] = (),
    ) -> tuple[set[str], set[str]]:
        seed_cids = [str(c) for c in claim_ids if c]
        clean_fids = {str(f) for f in finding_ids if f}
        for f in sorted(clean_fids):
            fc = self.finding_to_claim.get(f)
            if fc and fc not in seed_cids:
                seed_cids.append(fc)
        visited_cids: set[str] = set(seed_cids)
        queue = list(seed_cids)
        while queue:
            cur = queue.pop()
            for nxt in self.claim_aliases.get(cur, ()):
                if nxt not in visited_cids:
                    visited_cids.add(nxt)
                    queue.append(nxt)
        expanded_fids = set(clean_fids)
        for ec in visited_cids:
            expanded_fids.update(self.claim_to_findings.get(ec, ()))
        return visited_cids, expanded_fids

    def make_omitted_poc_detail(self) -> dict[str, Any]:
        return {
            "status": None,
            "omitted_by_budget": True,
            "execution": self.poc_execution or "not_performed_by_policy",
            "execution_policy": self.poc_execution_policy,
            "runtime_verified": False,
            "reason": "PoC generation omitted by budget cap",
            "one_line_command": None,
            "entrypoint": None,
            "control_entrypoint": None,
            "source_file": None,
            "source_code": None,
            "standalone_file": None,
            "standalone_code": None,
        }

    def resolve_poc_detail(
        self,
        *,
        claim_ids: Sequence[str] = (),
        finding_ids: Sequence[str] = (),
        fallback_status: str | None = None,
    ) -> dict[str, Any] | None:
        clean_cids = [str(c) for c in claim_ids if c]
        clean_fids = [str(f) for f in finding_ids if f]

        def _pick_best(cands: Sequence[dict[str, Any]]) -> dict[str, Any]:
            return max(
                cands,
                key=lambda d: (POC_STATUS_RANK_COMMON.get(str(d.get("status") or ""), 0), str(d.get("status") or "")),
            )

        direct_hits = [self.poc_by_claim[c] for c in clean_cids if c in self.poc_by_claim]
        if direct_hits:
            return dict(_pick_best(direct_hits))

        direct_f_hits = [self.poc_by_finding[f] for f in clean_fids if f in self.poc_by_finding]
        if direct_f_hits:
            return dict(_pick_best(direct_f_hits))

        exp_cids, exp_fids = self.expand_claims_and_findings(clean_cids, clean_fids)
        alias_hits = [self.poc_by_claim[c] for c in sorted(exp_cids) if c in self.poc_by_claim] + [
            self.poc_by_finding[f] for f in sorted(exp_fids) if f in self.poc_by_finding
        ]
        if alias_hits:
            return dict(_pick_best(alias_hits))

        if exp_cids & self.poc_omitted_claims:
            return self.make_omitted_poc_detail()

        if fallback_status:
            return {
                "status": fallback_status,
                "omitted_by_budget": False,
                "execution": self.poc_execution or "not_performed_by_policy",
                "execution_policy": self.poc_execution_policy,
                "runtime_verified": False,
                "reason": None,
                "one_line_command": None,
                "entrypoint": None,
                "control_entrypoint": None,
                "source_file": None,
                "source_code": None,
                "standalone_file": None,
                "standalone_code": None,
            }
        return None

    def resolve_remediation(
        self,
        *,
        claim_ids: Sequence[str] = (),
        finding_ids: Sequence[str] = (),
    ) -> dict[str, Any] | None:
        for c in claim_ids:
            if c and str(c) in self.remediation_by_claim:
                return dict(self.remediation_by_claim[str(c)])
        for f in finding_ids:
            if f and str(f) in self.remediation_by_finding:
                return dict(self.remediation_by_finding[str(f)])
        exp_cids, exp_fids = self.expand_claims_and_findings(claim_ids, finding_ids)
        for c in sorted(exp_cids):
            if c in self.remediation_by_claim:
                return dict(self.remediation_by_claim[c])
        for f in sorted(exp_fids):
            if f in self.remediation_by_finding:
                return dict(self.remediation_by_finding[f])
        return None

    def resolve_dossier_sources(
        self,
        *,
        claim_ids: Sequence[str] = (),
        finding_ids: Sequence[str] = (),
    ) -> list[dict[str, Any]]:
        for c in claim_ids:
            if c and str(c) in self.dossier_sources_by_claim:
                return list(self.dossier_sources_by_claim[str(c)])
        for f in finding_ids:
            if f and str(f) in self.dossier_sources_by_finding:
                return list(self.dossier_sources_by_finding[str(f)])
        exp_cids, exp_fids = self.expand_claims_and_findings(claim_ids, finding_ids)
        for c in sorted(exp_cids):
            if c in self.dossier_sources_by_claim:
                return list(self.dossier_sources_by_claim[c])
        for f in sorted(exp_fids):
            if f in self.dossier_sources_by_finding:
                return list(self.dossier_sources_by_finding[f])
        return []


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
    summary = normalize_redacted_text(" ".join(rationale_parts).strip()) or None
    if summary and len(summary) > 460:
        summary = summary[:457].rstrip() + "..."
    return disp, summary


def _extract_finding_severity(fdoc: Mapping[str, Any]) -> tuple[str | None, str | None]:
    rating: str | None = None
    floor: str | None = None
    sb = fdoc.get("ship_block")
    if isinstance(sb, Mapping):
        ts = sb.get("technical_severity")
        if isinstance(ts, Mapping):
            if isinstance(ts.get("rating"), str) and ts["rating"].strip():
                rating = ts["rating"].strip()
            if isinstance(ts.get("severity_floor"), str) and ts["severity_floor"].strip():
                floor = ts["severity_floor"].strip()
        elif isinstance(ts, str) and ts.strip():
            rating = ts.strip()
        if floor is None and isinstance(sb.get("technical_severity_floor"), str) and sb["technical_severity_floor"].strip():
            floor = sb["technical_severity_floor"].strip()
        inp = sb.get("inputs")
        if isinstance(inp, Mapping) and isinstance(inp.get("technical_severity"), Mapping):
            its = inp["technical_severity"]
            if rating is None and isinstance(its.get("rating"), str) and its["rating"].strip():
                rating = its["rating"].strip()
            if floor is None and isinstance(its.get("severity_floor"), str) and its["severity_floor"].strip():
                floor = its["severity_floor"].strip()
    if rating is None and isinstance(fdoc.get("technical_severity"), str) and fdoc["technical_severity"].strip():
        rating = fdoc["technical_severity"].strip()
    if floor is None and isinstance(fdoc.get("technical_severity_floor"), str) and fdoc["technical_severity_floor"].strip():
        floor = fdoc["technical_severity_floor"].strip()
    return rating, floor


def _normalize_judge_verdict(raw_jv: Any) -> tuple[str | None, str | None]:
    if isinstance(raw_jv, Mapping):
        verd = str(raw_jv.get("verdict") or "").strip() or None
        rat: str | None = None
        for j_entry in raw_jv.get("judges") or ():
            if isinstance(j_entry, Mapping) and isinstance(j_entry.get("reason"), str) and j_entry["reason"].strip():
                rat = normalize_redacted_text(j_entry["reason"].strip())
                if rat and len(rat) > 420:
                    rat = rat[:417].rstrip() + "..."
                break
        if rat is None and isinstance(raw_jv.get("reason"), str) and raw_jv["reason"].strip():
            rat = normalize_redacted_text(raw_jv["reason"].strip())
            if rat and len(rat) > 420:
                rat = rat[:417].rstrip() + "..."
        return verd, rat
    if isinstance(raw_jv, str) and raw_jv.strip():
        return raw_jv.strip(), None
    return None, None


_VERIFIER_COUNT_UNKNOWN = "number of required verifiers unknown: the attempt's configuration can't be verified"


def _verifiers_required(run_root: Path, attempt_dir: Path) -> int | None:
    """How many independent verifiers the shown review attempt asks for each claim; ``None`` when that is unknown.

    The attempt's claim names its configuration, also one that a restart adopted. A run without stored revisions uses
    the original one, unless the claim names another.
    """
    from appsec_review.runtime.configuration import configuration_snapshot
    from appsec_review.storage.validation import validation_scope

    configuration = run_root / "data" / "configuration"
    document: Any
    try:
        if not (configuration / "revisions").exists():
            claim = safe_read_json(attempt_dir / "claim.json")
            named = claim.get("resolved_config_sha256") if isinstance(claim, Mapping) else None
            if named and named != sha256_file_safe(configuration / "resolved.json"):
                return None
            document = safe_read_json(configuration / "resolved.json")
        else:
            claim = json.loads((attempt_dir / "claim.json").read_text(encoding="utf-8"))
            sha256 = claim["resolved_config_sha256"]
            if not isinstance(sha256, str) or not sha256:       # the lookup reads no hash as the original
                return None
            # Loading the run's whole validation snapshot for one lookup is slow; the hashes are checked without it.
            with validation_scope(run_root, use_run_snapshot=False):
                document = configuration_snapshot(run_root, sha256).document
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return None
    for key in ("jobs", "job_inference_security_review", "settings", "verification", "independent_verifiers"):
        document = document.get(key) if isinstance(document, Mapping) else None
    return max(1, len(document)) if isinstance(document, list) else 1


def _joint_stance(stances: Sequence[str | None]) -> str | None:
    """One stance when every verifier decided the same way, else what each said."""
    names = [stance or "no answer" for stance in stances]
    sides = {"confirmed" if name == "supported" else name for name in names}
    return stances[0] if len(sides) == 1 else f"verifiers: {' / '.join(names)}"


def _verifier_panel_of_item(raw_item: Mapping[str, Any]) -> VerifierPanel | None:
    """The verifiers a pre-verified proposition records; ``None`` when one verifier checked it."""
    rows = [row for row in raw_item.get("verifiers") or () if isinstance(row, Mapping)]
    answers = {answer.slot: answer for row in rows if (answer := answer_from_row(row)) is not None}
    return VerifierPanel.from_rows(
        [VerifierSlot(item.slot, str(item.provider), str(item.model)) for item in answers.values()], rows)


def _panel_words(panel: VerifierPanel, decided: Mapping[str, Any] | None) -> tuple[str | None, str | None]:
    """The joint stance and each verifier's reason; ``decided`` is what the adjudication recorded about them."""
    answers = standing_answers(panel)
    stance = _joint_stance([item.disposition for item in answers])
    outcome = str((decided or {}).get("outcome") or "")
    if outcome not in JOINT_OUTCOMES and stance in {"confirmed", "supported"}:
        stance = outcome.replace("_", " ") or None      # all confirm, but not together
    elif outcome == UNCHECKED:
        stance = UNCHECKED_WORDS
    several = {str(item["verifier"]): str(item["reason"]) for item in (decided or {}).get("verifiers", ())
               if item.get("looks") and item["reason"]}
    return stance, "; ".join(
        f"{item.model}: {item.rationale or item.reason or 'no reason given'}"
        + (f" ({several[item.slot]})" if item.slot in several else "") for item in answers) or None


def _preverified_item_to_info(
    run_root: Path,
    raw_item: Mapping[str, Any],
    *,
    all_board_entities: set[str],
    warrants_enabled: bool,
    seen_claim_ids: set[str],
    stage_label: str,
    club_blue_by_prop: Mapping[str, Mapping[str, Any]] | None = None,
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
        panel = _verifier_panel_of_item(raw_item)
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
            verifier_panel=panel,
            verifier_facts=VerifierFacts.from_rows(
                () if panel is None else panel.slots, raw_item.get("verifiers") or raw_item.get("sole_verifier_rows") or ()),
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
    v_disp, rationale = _extract_verifier_rationale(receipt_doc) if panel is None else _panel_words(
        panel, adj.verifier_panel)
    if adj.verifier_objection is not None:
        v_disp, rationale = DISAGREES, objection_words({"verifier_objection": adj.verifier_objection})
    held_back = bool(unread_of({"checks_elsewhere": adj.checks_elsewhere}))
    if held_back:
        v_disp = UNREAD_WORDS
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
                reason = clean_tracker_str(g["reason"])
                if reason and reason not in gaps:
                    gaps.append(reason)
    for g in adj.gaps:
        reason = clean_tracker_str(g.reason)
        if reason and reason not in gaps:
            gaps.append(reason)

    adj_state = adj.state.value
    v_disp_norm = (v_disp or "").strip().lower()
    if v_status_raw != "succeeded" or held_back:
        tri_status = STATUS_UNDETERMINED
    elif panel is not None:
        tri_status = _status_from_claim_state(adj_state)
    elif adj.state in {
        ClaimState.CONTRADICTED,
        ClaimState.NOT_REACHABLE,
        ClaimState.NOT_EXPLOITABLE_IN_OBSERVED_CONFIGURATION,
    }:
        tri_status = STATUS_NOT_AN_ISSUE
    elif v_disp_norm in {"insufficient_evidence", "contradicted", "refuted", "falsified"}:
        tri_status = STATUS_UNDETERMINED
    elif adj.state is ClaimState.CONFIRMED:
        tri_status = STATUS_REAL_ISSUE
    elif adj.state is ClaimState.SUPPORTED and v_disp_norm in {"confirmed", "supported"}:
        tri_status = STATUS_REAL_ISSUE
    else:
        tri_status = STATUS_UNDETERMINED

    b_info = (club_blue_by_prop or {}).get(prop_id) or {}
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
        blue_disposition=str(b_info.get("disposition") or prop_map.get("blue_disposition") or "") or None,
        blue_rationale=b_info.get("rationale"),
    )


def _split_lines_with_nl(text: str) -> list[str]:
    if not text:
        return []
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] = lines[-1] + "\n"
    return lines


def _shift_diff_hunk_lines(diff_lines: Sequence[str], start_line: int) -> list[str]:
    if start_line <= 1:
        return list(diff_lines)
    offset = start_line - 1
    out: list[str] = []
    for ln in diff_lines:
        m = _DIFF_HUNK_RE.match(ln.rstrip("\r\n"))
        if m:
            a_start = int(m.group(1)) + offset
            a_cnt = f",{m.group(2)}" if m.group(2) is not None else ""
            b_start = int(m.group(3)) + offset
            b_cnt = f",{m.group(4)}" if m.group(4) is not None else ""
            tail = m.group(5) or ""
            nl = "\n" if ln.endswith("\n") else ""
            out.append(f"@@ -{a_start}{a_cnt} +{b_start}{b_cnt} @@{tail}{nl}")
        else:
            out.append(ln)
    return out


def _build_remediation_unified_diff(
    patch_doc: Mapping[str, Any] | None,
    source_context_doc: Mapping[str, Any] | None,
) -> str | None:
    if not isinstance(patch_doc, Mapping) or not isinstance(patch_doc.get("files"), list):
        return None

    sc_by_path: dict[str, str] = {}
    fallback_line_by_path: dict[str, int] = {}
    if isinstance(source_context_doc, Mapping):
        for sf in source_context_doc.get("files") or ():
            if isinstance(sf, Mapping) and isinstance(sf.get("path"), str) and isinstance(sf.get("text"), str):
                p_raw = sf["path"]
                sc_by_path[p_raw] = sf["text"]
                p_norm = p_raw.replace("\\", "/").removeprefix("/target/source/").lstrip("./")
                sc_by_path.setdefault(p_norm, sf["text"])
        for rel in source_context_doc.get("relations") or ():
            if isinstance(rel, Mapping) and isinstance(rel.get("locator"), str):
                rp, rln = parse_locator_path_line(rel["locator"])
                if rp and isinstance(rln, int) and rln > 0:
                    rp_norm = rp.replace("\\", "/").removeprefix("/target/source/").lstrip("./")
                    if rp_norm not in fallback_line_by_path or rln < fallback_line_by_path[rp_norm]:
                        fallback_line_by_path[rp_norm] = rln

    chunks: list[str] = []
    for f_entry in patch_doc["files"]:
        if not isinstance(f_entry, Mapping):
            continue
        fpath = str(f_entry.get("path") or "source")
        fpath_norm = fpath.replace("\\", "/").removeprefix("/target/source/").lstrip("./")
        edits = [e for e in (f_entry.get("edits") or ()) if isinstance(e, Mapping)]
        if not edits:
            continue

        src_text = sc_by_path.get(fpath)
        if src_text is None:
            src_text = sc_by_path.get(fpath_norm)

        patched_text: str | None = None
        if src_text is not None:
            src_bytes = src_text.encode("utf-8")
            valid_edits: list[tuple[int, int, bytes]] = []
            byte_ok = True
            for ed in edits:
                st = ed.get("start")
                en = ed.get("end")
                old_raw = ed.get("old")
                new_s = str(ed.get("new") if ed.get("new") is not None else "")
                if (
                    not isinstance(st, int)
                    or isinstance(st, bool)
                    or not isinstance(en, int)
                    or isinstance(en, bool)
                    or st < 0
                    or en < st
                    or en > len(src_bytes)
                ):
                    byte_ok = False
                    break
                if isinstance(old_raw, str) and src_bytes[st:en] != old_raw.encode("utf-8"):
                    byte_ok = False
                    break
                valid_edits.append((st, en, new_s.encode("utf-8")))
            if byte_ok and valid_edits:
                valid_edits.sort(key=lambda item: (item[0], item[1]), reverse=True)
                prev_start = len(src_bytes)
                buf = src_bytes
                for st, en, new_b in valid_edits:
                    if en > prev_start:
                        byte_ok = False
                        break
                    buf = buf[:st] + new_b + buf[en:]
                    prev_start = st
                if byte_ok:
                    try:
                        patched_text = buf.decode("utf-8")
                    except UnicodeDecodeError:
                        patched_text = None

        if src_text is not None and patched_text is not None:
            diff_iter = list(
                difflib.unified_diff(
                    _split_lines_with_nl(src_text),
                    _split_lines_with_nl(patched_text),
                    fromfile=f"a/{fpath_norm}",
                    tofile=f"b/{fpath_norm}",
                    n=3,
                )
            )
            if diff_iter:
                chunks.append("".join(diff_iter).rstrip("\n"))
        else:
            for ed in edits:
                old_s = str(ed.get("old") if ed.get("old") is not None else "")
                new_s = str(ed.get("new") if ed.get("new") is not None else "")
                start_ln = (
                    int(ed["start_line"])
                    if isinstance(ed.get("start_line"), int) and ed["start_line"] > 0
                    else (
                        int(f_entry["start_line"])
                        if isinstance(f_entry.get("start_line"), int) and f_entry["start_line"] > 0
                        else fallback_line_by_path.get(fpath_norm, 1)
                    )
                )
                raw_diff = list(
                    difflib.unified_diff(
                        _split_lines_with_nl(old_s),
                        _split_lines_with_nl(new_s),
                        fromfile=f"a/{fpath_norm}",
                        tofile=f"b/{fpath_norm}",
                        n=3,
                    )
                )
                if raw_diff:
                    shifted = _shift_diff_hunk_lines(raw_diff, start_ln)
                    chunks.append("".join(shifted).rstrip("\n"))

    if not chunks:
        return None
    joined = "\n".join(chunks)
    shown = clean_tracker_str(redact_diff_for_people(joined[:_MAX_DIFF_CHARS].rstrip()))
    return shown + "\n# ... diff truncated ..." if len(joined) > _MAX_DIFF_CHARS else shown


def _ingest_poc_candidate_detail(
    run_root: Path,
    poc_att: JobAttemptRef,
    cand: Mapping[str, Any],
    *,
    top_execution: str,
    top_execution_policy: str | None,
    top_runtime_verified: bool,
) -> dict[str, Any]:
    cid = str(cand.get("claim_id") or "").strip()
    p_status = str(cand.get("status") or cand.get("poc_status") or "").strip()
    files_map = cand.get("files") if isinstance(cand.get("files"), Mapping) else {}

    cand_dir: Path | None = None
    if cid:
        d_nested = poc_att.out_dir / "poc_reproducers" / "candidates" / cid
        d_flat = poc_att.out_dir / "poc_reproducers" / cid
        if d_nested.is_dir():
            cand_dir = d_nested
        elif d_flat.is_dir():
            cand_dir = d_flat

    def _ref_path(key: str, fallback_name: str | None = None) -> Path | None:
        entry = files_map.get(key)
        if isinstance(entry, Mapping) and isinstance(entry.get("path"), str) and entry["path"]:
            rp = run_root / entry["path"]
            if rp.is_file():
                return rp
        if cand_dir is not None and fallback_name:
            fp = cand_dir / fallback_name
            if fp.is_file():
                return fp
        return None

    compile_doc = safe_read_json(_ref_path("compile", "compile.json"))
    if not isinstance(compile_doc, Mapping):
        compile_doc = {}
    slim_doc = safe_read_json(cand_dir / "slim_reproducer.json") if cand_dir is not None else None
    if not isinstance(slim_doc, Mapping):
        slim_doc = {}

    src_path = _ref_path("source")
    if src_path is None and cand_dir is not None:
        for fcand in sorted(cand_dir.glob("poc_*")):
            if fcand.is_file() and fcand.suffix.lower() not in {".json", ".md", ".o", ".obj", ".out", ".exe", ".bin"}:
                src_path = fcand
                break
    source_file = src_path.name if src_path is not None else None
    source_code = safe_read_text_bounded(src_path, max_chars=_MAX_POC_SOURCE_CHARS)

    standalone_path: Path | None = None
    if isinstance(slim_doc.get("source"), Mapping) and isinstance(slim_doc["source"].get("path"), str):
        sp = run_root / slim_doc["source"]["path"]
        if sp.is_file():
            standalone_path = sp
    if standalone_path is None and cand_dir is not None:
        if isinstance(slim_doc.get("file_name"), str) and slim_doc["file_name"]:
            sp2 = cand_dir / slim_doc["file_name"]
            if sp2.is_file():
                standalone_path = sp2
        if standalone_path is None:
            for fcand in sorted(cand_dir.glob("repro_standalone.*")):
                if fcand.is_file() and fcand.suffix.lower() not in {".json", ".o", ".obj", ".out", ".exe", ".bin"}:
                    standalone_path = fcand
                    break
    standalone_file = standalone_path.name if standalone_path is not None else None
    standalone_code = safe_read_text_bounded(standalone_path, max_chars=_MAX_POC_SOURCE_CHARS)

    funcs = cand.get("functions") if isinstance(cand.get("functions"), Mapping) else {}
    entrypoint = str(slim_doc.get("entrypoint") or funcs.get("test_function") or "").strip() or None
    control_entrypoint = str(slim_doc.get("control_entrypoint") or funcs.get("negative_control") or "").strip() or None
    one_line_cmd = clean_tracker_str(slim_doc.get("one_line_command")).strip() or None

    reason = normalize_redacted_text(
        str(compile_doc.get("reason") or cand.get("reason") or "").strip() or None
    )
    exec_val = str(cand.get("execution") or top_execution or "not_performed_by_policy")
    exec_pol = str(compile_doc.get("execution_policy") or top_execution_policy or "").strip() or None
    rt_ver = bool(cand.get("runtime_verified", top_runtime_verified))

    pol_block = compile_doc.get("policy") if isinstance(compile_doc.get("policy"), Mapping) else None
    sc_block = compile_doc.get("static_check") if isinstance(compile_doc.get("static_check"), Mapping) else None
    sym_block = compile_doc.get("symbol_check")

    policy_summary: dict[str, Any] | None = None
    if isinstance(pol_block, Mapping):
        viols = [
            clean_tracker_str(v.get("message") or v.get("rule") or "")
            for v in (pol_block.get("violations") or ())
            if isinstance(v, Mapping) and (v.get("message") or v.get("rule"))
        ]
        policy_summary = {
            "verdict": str(pol_block.get("verdict") or "") or None,
            "violations": viols[:4],
        }

    static_summary: dict[str, Any] | None = None
    if isinstance(sc_block, Mapping):
        static_summary = {
            "status": str(sc_block.get("status") or "") or None,
            "compiler_verified": bool(sc_block.get("compiler_verified", False)),
            "language": str(sc_block.get("language") or "") or None,
            "matched_target_symbols": [str(s) for s in (sc_block.get("matched_target_symbols") or ())[:4]],
        }

    return {
        "status": p_status or None,
        "omitted_by_budget": False,
        "execution": exec_val,
        "execution_policy": exec_pol,
        "runtime_verified": rt_ver,
        "reason": reason,
        "one_line_command": one_line_cmd,
        "entrypoint": entrypoint,
        "control_entrypoint": control_entrypoint,
        "source_file": source_file,
        "source_code": source_code,
        "standalone_file": standalone_file,
        "standalone_code": standalone_code,
        "policy": policy_summary,
        "static_check": static_summary,
        "symbol_check": sym_block if isinstance(sym_block, (Mapping, str, bool)) else None,
    }



def _collect_remediation_and_dossiers(
    run_root: Path,
    snap: DownstreamDecisionSnapshot,
    *,
    include_inflight: bool,
    record_digest,
) -> None:
    rem_plan_att = find_job_attempt(run_root, "job_remediation_planning", include_inflight=include_inflight)
    rem_val_att = find_job_attempt(run_root, "job_remediation_validation", include_inflight=include_inflight)
    dos_att = find_job_attempt(run_root, "job_dossier_publication", include_inflight=include_inflight)

    def _upsert_rem(cid: str, fid: str, payload: Mapping[str, Any]) -> None:
        base: dict[str, Any] = {}
        if cid and cid in snap.remediation_by_claim:
            base.update(snap.remediation_by_claim[cid])
        elif fid and fid in snap.remediation_by_finding:
            base.update(snap.remediation_by_finding[fid])
        for k, v in payload.items():
            if v is not None or k not in base:
                base[k] = v
        if cid and fid:
            snap.link_claim_finding(cid, fid)
        if cid:
            snap.remediation_by_claim[cid] = base
        if fid:
            snap.remediation_by_finding[fid] = base

    if rem_plan_att is not None:
        rp_path = rem_plan_att.out_dir / "remediation_planning_summary" / "remediation-planning.json"
        rp_doc = safe_read_json(rp_path)
        if isinstance(rp_doc, Mapping) and isinstance(rp_doc.get("items"), list):
            record_digest(rp_path)
            for idx, item in enumerate(rp_doc["items"]):
                if not isinstance(item, Mapping):
                    continue
                f_blk = item.get("finding") if isinstance(item.get("finding"), Mapping) else {}
                cid = str(f_blk.get("claim_id") or item.get("claim_id") or "").strip()
                fid = str(f_blk.get("finding_package_id") or item.get("finding_package_id") or "").strip()
                if not cid and not fid:
                    continue
                plan_ref = item.get("plan") if isinstance(item.get("plan"), Mapping) else {}
                plan_path = (
                    (run_root / str(plan_ref["path"]))
                    if isinstance(plan_ref.get("path"), str) and plan_ref["path"]
                    else (rem_plan_att.out_dir / "remediation_proposals" / str(idx) / "plan.json")
                )
                prop_dir = plan_path.parent
                plan_doc = safe_read_json(plan_path)
                if not isinstance(plan_doc, Mapping):
                    plan_doc = {}
                patch_ref = plan_doc.get("patch") if isinstance(plan_doc.get("patch"), Mapping) else {}
                patch_path = (
                    (run_root / str(patch_ref["path"]))
                    if isinstance(patch_ref.get("path"), str) and patch_ref["path"]
                    else (prop_dir / "patch.json")
                )
                patch_doc = safe_read_json(patch_path)
                sc_doc = safe_read_json(prop_dir / "source-context.json")
                unified_diff = _build_remediation_unified_diff(
                    patch_doc if isinstance(patch_doc, Mapping) else None,
                    sc_doc if isinstance(sc_doc, Mapping) else None,
                )
                _upsert_rem(
                    cid,
                    fid,
                    {
                        "plan_status": str(item.get("status") or plan_doc.get("status") or "").strip() or None,
                        "plan_reason": normalize_redacted_text(str(item.get("reason") or plan_doc.get("reason") or "").strip() or None),
                        "validation_status": None,
                        "validation_reason": None,
                        "violated_invariant": normalize_redacted_text(str(plan_doc.get("violated_invariant") or "").strip() or None),
                        "corrected_invariant": normalize_redacted_text(str(plan_doc.get("corrected_invariant") or "").strip() or None),
                        "unified_diff": unified_diff,
                        "build_comparison": None,
                        "static_checks": None,
                        "semantic_review": None,
                    },
                )

    if rem_val_att is not None:
        rv_path = rem_val_att.out_dir / "remediation_validation_summary" / "remediation-validations.json"
        rv_doc = safe_read_json(rv_path)
        if isinstance(rv_doc, Mapping) and isinstance(rv_doc.get("items"), list):
            record_digest(rv_path)
            for idx, item in enumerate(rv_doc["items"]):
                if not isinstance(item, Mapping):
                    continue
                f_blk = item.get("finding") if isinstance(item.get("finding"), Mapping) else {}
                cid = str(f_blk.get("claim_id") or item.get("claim_id") or "").strip()
                fid = str(f_blk.get("finding_package_id") or item.get("finding_package_id") or "").strip()
                if not cid and not fid:
                    continue
                val_ref = item.get("validation") if isinstance(item.get("validation"), Mapping) else {}
                val_path = (
                    (run_root / str(val_ref["path"]))
                    if isinstance(val_ref.get("path"), str) and val_ref["path"]
                    else (rem_val_att.out_dir / "remediation_validation_receipts" / str(idx) / "validation.json")
                )
                rec_dir = val_path.parent
                val_doc = safe_read_json(val_path)
                if not isinstance(val_doc, Mapping):
                    val_doc = {}
                checks = val_doc.get("checks") if isinstance(val_doc.get("checks"), Mapping) else {}
                bc_doc = safe_read_json(rec_dir / "build-comparison.json")
                sc_doc = safe_read_json(rec_dir / "static-checks.json")
                sr_doc = safe_read_json(rec_dir / "semantic-review.json")

                bc_chk = checks.get("build") if isinstance(checks.get("build"), Mapping) else {}
                build_summary = None
                if isinstance(bc_doc, Mapping) or bc_chk:
                    bcd = bc_doc if isinstance(bc_doc, Mapping) else {}
                    build_summary = {
                        "status": str(bcd.get("status") or bc_chk.get("status") or "") or None,
                        "reason": normalize_redacted_text(str(bcd.get("reason") or bc_chk.get("reason") or "").strip() or None),
                    }

                sc_chk = checks.get("static_checks") if isinstance(checks.get("static_checks"), Mapping) else {}
                static_summary = None
                if isinstance(sc_doc, Mapping) or sc_chk:
                    scd = sc_doc if isinstance(sc_doc, Mapping) else {}
                    spv = scd.get("static_patch_validation") if isinstance(scd.get("static_patch_validation"), Mapping) else {}
                    static_summary = {
                        "status": str(scd.get("patched") or sc_chk.get("status") or "") or None,
                        "reason": normalize_redacted_text(str(sc_chk.get("reason") or "").strip() or None),
                        "guard_pattern_detected": spv.get("guard_pattern_detected"),
                        "function_names_preserved": spv.get("function_names_preserved"),
                        "lexical_checks_passed": spv.get("lexical_checks_passed"),
                    }

                sr_chk = checks.get("semantic_review") if isinstance(checks.get("semantic_review"), Mapping) else {}
                semantic_summary = None
                if isinstance(sr_doc, Mapping) or sr_chk:
                    srd = sr_doc if isinstance(sr_doc, Mapping) else {}
                    ass = srd.get("assessment") if isinstance(srd.get("assessment"), Mapping) else {}
                    sem_rsn = normalize_redacted_text(str(ass.get("reason") or sr_chk.get("reason") or "").strip() or None)
                    if sem_rsn and len(sem_rsn) > 460:
                        sem_rsn = sem_rsn[:457].rstrip() + "..."
                    semantic_summary = {
                        "status": str(sr_chk.get("status") or "") or None,
                        "decision": str(ass.get("decision") or sr_chk.get("status") or "") or None,
                        "reason": sem_rsn,
                    }

                _upsert_rem(
                    cid,
                    fid,
                    {
                        "validation_status": str(item.get("status") or val_doc.get("status") or "").strip() or None,
                        "validation_reason": normalize_redacted_text(str(item.get("reason") or val_doc.get("reason") or "").strip() or None),
                        "build_comparison": build_summary,
                        "static_checks": static_summary,
                        "semantic_review": semantic_summary,
                    },
                )

    if dos_att is not None:
        dos_path = dos_att.out_dir / "dossier_publications" / "dossiers.json"
        dos_doc = safe_read_json(dos_path)
        if isinstance(dos_doc, Mapping) and isinstance(dos_doc.get("items"), list):
            record_digest(dos_path)
            sorted_dos = sorted(
                (it for it in dos_doc["items"] if isinstance(it, Mapping)),
                key=lambda it: 0 if it.get("kind") == "confirmed_finding" else 1,
            )
            for item in sorted_dos:
                f_blk = item.get("finding") if isinstance(item.get("finding"), Mapping) else {}
                cid = str(f_blk.get("claim_id") or "").strip()
                fid = str(f_blk.get("finding_package_id") or "").strip()
                if (not cid and not fid) or (cid and cid in snap.dossier_sources_by_claim):
                    continue
                files_blk = item.get("files") if isinstance(item.get("files"), Mapping) else {}
                j_ref = files_blk.get("json") if isinstance(files_blk.get("json"), Mapping) else {}
                if not isinstance(j_ref.get("path"), str) or not j_ref["path"]:
                    continue
                ddoc = safe_read_json(run_root / j_ref["path"])
                if not isinstance(ddoc, Mapping) or not isinstance(ddoc.get("sources"), list):
                    continue
                excerpts: list[dict[str, Any]] = []
                for src in ddoc["sources"][:4]:
                    if not isinstance(src, Mapping):
                        continue
                    exc_txt = clean_tracker_str(src.get("excerpt") or "").rstrip()
                    if not exc_txt:
                        continue
                    if len(exc_txt) > _MAX_EXCERPT_CHARS:
                        exc_txt = exc_txt[:_MAX_EXCERPT_CHARS].rstrip() + "\n/* ... truncated ... */"
                    p_str = clean_tracker_str(src.get("path") or "").replace("\\", "/").removeprefix("/target/source/").lstrip("./")
                    excerpts.append({
                        "path": p_str or None,
                        "start_line": int(src["start_line"]) if isinstance(src.get("start_line"), int) else None,
                        "end_line": int(src["end_line"]) if isinstance(src.get("end_line"), int) else None,
                        "excerpt": exc_txt,
                    })
                if excerpts:
                    if cid and fid:
                        snap.link_claim_finding(cid, fid)
                    if cid:
                        snap.dossier_sources_by_claim[cid] = excerpts
                    if fid and fid not in snap.dossier_sources_by_finding:
                        snap.dossier_sources_by_finding[fid] = excerpts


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
    held_back: set[str] = set()         # claims that stay unconfirmed because of code that was not read

    def _status_of(cid: str, state: str | None, *, bucket: str | None = None) -> str:
        return STATUS_UNDETERMINED if cid in held_back else _status_from_claim_state(state, bucket=bucket)

    def _record_digest(path: Path | None) -> None:
        if path is not None and path.is_file():
            try:
                rel = path.resolve().relative_to(run_root.resolve()).as_posix()
            except ValueError:
                rel = path.name
            digest = sha256_file_safe(path)
            if digest:
                snap.source_digests[rel] = digest

    # 0. Embedded Club Blue challenges (scope_critique & alternative_explanation)
    if club_att is not None:
        bc_path = club_att.out_dir / "embedded_blue_challenges" / "blue-challenges.json"
        bc_doc = safe_read_json(bc_path)
        if isinstance(bc_doc, Mapping) and isinstance(bc_doc.get("challenges"), list):
            _record_digest(bc_path)
            for ch in bc_doc["challenges"]:
                if not isinstance(ch, Mapping) or not ch.get("proposition_id"):
                    continue
                pid_b = str(ch["proposition_id"])
                sc_crit = normalize_redacted_text(str(ch.get("scope_critique") or "").strip()) or None
                alt_exp = normalize_redacted_text(str(ch.get("alternative_explanation") or "").strip()) or None
                parts_b: list[str] = []
                if sc_crit:
                    parts_b.append(sc_crit)
                if alt_exp and alt_exp != sc_crit:
                    parts_b.append(f"Alternative explanation: {alt_exp}")
                rat_b = " ".join(parts_b).strip() or None
                if rat_b and len(rat_b) > 520:
                    rat_b = rat_b[:517].rstrip() + "..."
                snap.club_blue_by_prop[pid_b] = {
                    "disposition": str(ch.get("disposition") or "").strip() or None,
                    "scope_critique": sc_crit,
                    "alternative_explanation": alt_exp,
                    "rationale": rat_b,
                }

    if isr_att is None and club_att is not None:    # the club has its own gate, and starts first
        snap.places = shown_places_so_far([club_att.attempt_dir], None)

    # 1. Pre-verified & in-flight Club verification items (ISR)
    if isr_att is not None:
        pv_path = isr_att.out_dir / "independent_club_verification" / "preverified-propositions.json"
        pv_doc = safe_read_json(pv_path)
        if isinstance(pv_doc, Mapping) and isinstance(pv_doc.get("items"), list):
            _record_digest(pv_path)
            all_board = set(str(e) for e in pv_doc.get("all_board_entities", ()))
            warrants_en = bool(pv_doc.get("warrants_enabled", False))
            snap.club_set_aside = {
                str(row["proposition_id"]): f"{SAST_SET_ASIDE_PREFIX}{row['outcome']}" for row in pv_doc.get("set_aside") or ()}
            snap.club_same_claim = {str(row["proposition_id"]): str(row["represented_by"])
                                    for row in pv_doc.get("set_aside") or () if row.get("represented_by")}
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
                    club_blue_by_prop=snap.club_blue_by_prop,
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
                        blue_stance=info.blue_disposition,
                        blue_rationale=info.blue_rationale,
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
                        club_blue_by_prop=snap.club_blue_by_prop,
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
                            blue_stance=info.blue_disposition,
                            blue_rationale=info.blue_rationale,
                            rationale=info.rationale,
                            primary_locator=info.primary_locator,
                            gaps=list(info.gaps),
                        )

        # 2. Sealed Club verification report (post-R5 adjudication + promotion)
        club_rep_path = isr_att.out_dir / "independent_club_verification" / "report.json"
        club_rep = safe_read_json(club_rep_path)
        if isinstance(club_rep, Mapping) and isinstance(club_rep.get("propositions"), list):
            _record_digest(club_rep_path)
            given = [row for row in (*club_rep["propositions"], *(club_rep.get("not_vetted") or ())) if isinstance(row, Mapping)]
            snap.club_claim_ids = {str(row["proposition_id"]): str(row["claim_id"])
                                   for row in given if row.get("proposition_id") and row.get("claim_id")}
            snap.club_lane_claims = {str(row["proposition_id"]): list(row["same_place_lane_claims"])
                                     for row in given if row.get("same_place_lane_claims")}
            # The report can give a statement another claim ID, because its first one belongs to a claim of a review lane.
            for row in club_rep["propositions"]:
                before = snap.club_by_prop.get(str(row.get("proposition_id") or "")) if isinstance(row, Mapping) else None
                if before is not None and before.claim_id != row.get("claim_id"):
                    snap.claims.pop(before.claim_id, None)
            for row in club_rep["propositions"]:
                if not isinstance(row, Mapping):
                    continue
                pid = str(row.get("proposition_id") or "")
                cid = str(row.get("claim_id") or "")
                state_val = str(row.get("state") or "")
                dec_row = str(row.get("deciding_row") or "")
                f_id = str(row["promoted_finding_package_id"]) if row.get("promoted_finding_package_id") else None
                if cid and f_id:
                    snap.link_claim_finding(cid, f_id)
                if unread_of(row):
                    held_back.add(cid)
                tri = _status_of(cid, state_val)
                prev = snap.club_by_prop.get(pid)
                rec_ref = row.get("verifier_receipt")
                rec_doc = (
                    safe_read_json(run_root / str(rec_ref["path"]))
                    if isinstance(rec_ref, Mapping) and isinstance(rec_ref.get("path"), str)
                    else None
                )
                panel = _verifier_panel_of_item(row)
                v_disp, rationale = _extract_verifier_rationale(rec_doc) if panel is None else _panel_words(
                    panel, row.get("verifier_panel"))
                if objection_of(row) is not None:
                    v_disp, rationale = DISAGREES, objection_words(row)
                elif cid in held_back:
                    v_disp = UNREAD_WORDS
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
                    clean_tracker_str(g.get("reason") if isinstance(g, Mapping) else g)
                    for g in (row.get("gaps") or ())
                    if (g.get("reason") if isinstance(g, Mapping) else g)
                ]
                b_info = snap.club_blue_by_prop.get(pid) or {}
                b_disp = str(row.get("blue_disposition") or b_info.get("disposition") or (prev.blue_disposition if prev else "") or "") or None
                b_rat = b_info.get("rationale") or (prev.blue_rationale if prev else None)
                bounces = (
                    int(row["bounces_executed"])
                    if row.get("bounces_executed") is not None
                    else (prev.bounces_executed if prev is not None else 0)
                )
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
                    bounces_executed=bounces,
                    rationale=rationale,
                    primary_locator=loc,
                    gaps=gap_list,
                    blue_disposition=b_disp,
                    blue_rationale=b_rat,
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
                if b_disp and not crec.blue_stance:
                    crec.blue_stance = b_disp
                if b_rat and not crec.blue_rationale:
                    crec.blue_rationale = b_rat
                if rationale:
                    crec.rationale = rationale
                if loc:
                    crec.primary_locator = loc
                if gap_list:
                    crec.gaps = gap_list

        # 3. ISR cells + lead_review/hunt_review spool (sealed OR in-flight)
        adj_present = (isr_att.out_dir / "review_decisions" / "adjudications.json").is_file()
        if isr_att.is_sealed or include_inflight or not adj_present:
            _collect_inflight_isr_cells(run_root, isr_att, snap)

        # 4. ISR claim_ledger aliases / adjudications / blue-adjudication-summary / findings / sast-alert-accounting
        proj_doc = safe_read_json(isr_att.out_dir / "claim_ledger" / "projection.json")
        snap.places = shown_places_so_far(
            [att.attempt_dir for att in (isr_att, club_att) if att is not None], proj_doc)
        if isinstance(proj_doc, Mapping):
            raw_p_claims = proj_doc.get("claims")
            p_iter = raw_p_claims.values() if isinstance(raw_p_claims, Mapping) else (raw_p_claims or ())
            for crow in p_iter:
                if not isinstance(crow, Mapping) or not crow.get("claim_id"):
                    continue
                cid_p = str(crow["claim_id"])
                for dk in ("duplicate_of", "canonical_claim_id"):
                    if isinstance(crow.get(dk), str) and crow[dk]:
                        snap.link_claims(cid_p, str(crow[dk]))
                for lk in ("source_claim_ids", "merged_claim_ids"):
                    for sc in crow.get(lk) or ():
                        if sc:
                            snap.link_claims(cid_p, str(sc))
        for m_rel in ("claim_ledger/merge.json", "claim_ledger/merged_claims.json"):
            m_doc = safe_read_json(isr_att.out_dir / m_rel)
            if not isinstance(m_doc, Mapping):
                continue
            for list_key in ("claims", "merged_claims", "items"):
                raw_mc = m_doc.get(list_key)
                if isinstance(raw_mc, list):
                    for mc in raw_mc:
                        if isinstance(mc, Mapping) and mc.get("claim_id"):
                            mc_id = str(mc["claim_id"])
                            for lk in ("source_claim_ids", "merged_claim_ids", "raw_claim_ids"):
                                for sc in mc.get(lk) or ():
                                    if sc:
                                        snap.link_claims(mc_id, str(sc))
                            if isinstance(mc.get("duplicate_of"), str) and mc["duplicate_of"]:
                                snap.link_claims(mc_id, str(mc["duplicate_of"]))
                elif isinstance(raw_mc, Mapping):
                    for mc_id, mc_val in raw_mc.items():
                        if isinstance(mc_val, Mapping):
                            for lk in ("source_claim_ids", "merged_claim_ids", "raw_claim_ids"):
                                for sc in mc_val.get(lk) or ():
                                    if sc:
                                        snap.link_claims(str(mc_id), str(sc))
                        elif isinstance(mc_val, list):
                            for sc in mc_val:
                                if isinstance(sc, str) and sc:
                                    snap.link_claims(str(mc_id), sc)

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
                if unread_of(row):
                    held_back.add(cid)
                crec.status = _status_of(cid, st)
                crec.stage = "isr_adjudicated"
                if objection_of(row) is not None:
                    crec.verifier_stance, crec.rationale = DISAGREES, objection_words(row)
                elif cid in held_back:
                    crec.verifier_stance = UNREAD_WORDS

        bas_path = isr_att.out_dir / "review_decisions" / "blue-adjudication-summary.json"
        bas_doc = safe_read_json(bas_path)
        if isinstance(bas_doc, Mapping) and isinstance(bas_doc.get("claims"), list):
            _record_digest(bas_path)
            for brow in bas_doc["claims"]:
                if not isinstance(brow, Mapping) or not brow.get("claim_id"):
                    continue
                cid = str(brow["claim_id"])
                cls_str = str(brow.get("classification") or "").strip() or None
                crec = snap.claims.setdefault(cid, ClaimDecisionRecord(claim_id=cid))
                crec.blue_classification = cls_str
                if not crec.blue_stance and cls_str:
                    if cls_str == "decisive_refutation" or brow.get("decisive_refutation"):
                        crec.blue_stance = "contradicts"
                    elif cls_str == "overridden_challenge" or brow.get("direct_challenge"):
                        crec.blue_stance = "challenged_overridden"
                    elif cls_str == "retained_unchallenged":
                        crec.blue_stance = "retained_unchallenged"
                    elif cls_str == "not_referred":
                        crec.blue_stance = "not_referred"
                    elif cls_str == "dismissed_non_blue":
                        crec.blue_stance = "dismissed_non_blue"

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

        for findings_dir in (
            isr_att.out_dir / "scores_and_findings" / "findings",
            isr_att.out_dir / "independent_club_verification" / "promoted" / "findings",
        ):
            if not findings_dir.is_dir():
                continue
            for ff in sorted(findings_dir.glob("*.json")):
                fdoc = safe_read_json(ff)
                if not isinstance(fdoc, Mapping) or not fdoc.get("claim_id"):
                    continue
                cid = str(fdoc["claim_id"])
                crec = snap.claims.setdefault(cid, ClaimDecisionRecord(claim_id=cid))
                if fdoc.get("finding_package_id"):
                    fid_s = str(fdoc["finding_package_id"])
                    crec.finding_package_id = fid_s
                    snap.link_claim_finding(cid, fid_s)
                for lk in ("source_claim_ids", "merged_claim_ids", "raw_claim_ids"):
                    for sc in fdoc.get(lk) or ():
                        if sc:
                            snap.link_claims(cid, str(sc))
                            if crec.finding_package_id:
                                snap.link_claim_finding(str(sc), crec.finding_package_id)
                if fdoc.get("state"):
                    crec.state = str(fdoc["state"])
                    crec.status = _status_of(cid, crec.state, bucket=str(fdoc.get("bucket") or ""))
                    crec.stage = "scores_and_findings"
                ind_blk = fdoc.get("independence")
                if isinstance(ind_blk, Mapping) and "independent" in ind_blk and crec.verifier_independent is None:
                    crec.verifier_independent = bool(ind_blk["independent"])
                jv_norm, jv_rat = _normalize_judge_verdict(fdoc.get("judge_verdict"))
                if jv_norm:
                    crec.judge_verdict = jv_norm
                if jv_rat and not crec.judge_rationale:
                    crec.judge_rationale = jv_rat
                rating, floor = _extract_finding_severity(fdoc)
                if floor:
                    crec.severity_floor = floor
                if rating:
                    crec.severity = rating
                elif floor and not crec.severity:
                    crec.severity = f"{floor} (floor)"

        for saa_rel in (
            "scores_and_findings/sast-alert-accounting.json",
            "review_packages/sast-alert-accounting.json",
        ):
            saa_final_path = isr_att.out_dir / saa_rel
            saa_final = safe_read_json(saa_final_path)
            if isinstance(saa_final, Mapping) and isinstance(saa_final.get("alerts"), list):
                _record_digest(saa_final_path)
                alerts_list = [a for a in saa_final["alerts"] if isinstance(a, Mapping) and a.get("observation_id")]
                is_final_saa = saa_rel.startswith("scores_and_findings/")
                for a in alerts_list:
                    oid = str(a["observation_id"])
                    ost = snap.obs_status.setdefault(oid, ObservationReviewStatus(observation_id=oid))
                    if a.get("package_id"):
                        ost.package_id = str(a["package_id"])
                    cids = [str(c) for c in (a.get("claim_ids") or ()) if c]
                    if is_final_saa or cids:
                        ost.claim_ids = list(dict.fromkeys(cids))
                        ost.finding_ids = list(
                            dict.fromkeys(
                                snap.claims[cid].finding_package_id
                                for cid in ost.claim_ids
                                if cid in snap.claims and snap.claims[cid].finding_package_id
                            )
                        )
                    c_recs = [snap.claims[c] for c in ost.claim_ids if c in snap.claims]
                    if c_recs:
                        best_c = next((cr for cr in c_recs if cr.status == STATUS_REAL_ISSUE), c_recs[0])
                        ost.verifier_stance = best_c.verifier_stance or ost.verifier_stance
                        ost.blue_stance = best_c.blue_stance or ost.blue_stance
                        ost.judge_verdict = best_c.judge_verdict or ost.judge_verdict
                        ost.rationale = best_c.rationale or ost.rationale
                    elif is_final_saa:
                        ost.verifier_stance = None
                        ost.blue_stance = None
                        ost.judge_verdict = None

                    fstates = [str(s) for s in (a.get("final_claim_states") or ()) if s]
                    disp_str = str(a.get("disposition") or "")
                    rationale_str = normalize_redacted_text(str(a.get("suppression_or_rationale") or "") or None)
                    cell_kept_undetermined = ost.stage in {
                        "lead_review_lens_unassigned",
                        "lead_review_blocked",
                    }
                    if any(s in _POSITIVE_CLAIM_STATES for s in fstates):
                        ost.status = STATUS_REAL_ISSUE if any(
                            cr.status == STATUS_REAL_ISSUE for cr in c_recs) or held_back.isdisjoint(
                            ost.claim_ids) else STATUS_UNDETERMINED
                        ost.stage = "isr_adjudicated"
                        ost.adjudicated_state = next(s for s in fstates if s in _POSITIVE_CLAIM_STATES)
                    elif fstates and all(s in _NEGATIVE_CLAIM_STATES for s in fstates):
                        ost.status = STATUS_NOT_AN_ISSUE
                        ost.stage = "isr_adjudicated"
                        ost.adjudicated_state = fstates[0]
                    elif fstates:
                        ost.status = STATUS_UNDETERMINED
                        ost.stage = "isr_adjudicated"
                        ost.adjudicated_state = fstates[0]
                    elif disp_str.startswith("complete:") and "no_proposal" in disp_str:
                        if not cell_kept_undetermined and (
                            _is_substantive_red_refutation(rationale_str) or rationale_str in ("no_proposal", None)
                        ):
                            ost.status = STATUS_NOT_AN_ISSUE
                            if ost.stage != "lead_review_refuted":
                                ost.stage = "isr_completed_no_claim"
                    elif disp_str == "reviewed_no_claim":
                        if not cell_kept_undetermined and (
                            _is_substantive_red_refutation(rationale_str)
                            or rationale_str in ("reviewed_by_red_cells_no_claim", "no_proposal", None)
                        ):
                            ost.status = STATUS_NOT_AN_ISSUE
                            if ost.stage != "lead_review_refuted":
                                ost.stage = "isr_completed_no_claim"
                    elif disp_str.startswith(SAST_SET_ASIDE_PREFIX):
                        ost.status = STATUS_UNDETERMINED
                        ost.stage = disp_str
                    elif disp_str.startswith("incomplete:") and is_final_saa:
                        ost.status = STATUS_UNDETERMINED
                        if not cell_kept_undetermined:
                            ost.stage = disp_str
                    if rationale_str and not ost.rationale:
                        ost.rationale = rationale_str

                for a in alerts_list:
                    if str(a.get("disposition") or "") != "linked_duplicate":
                        continue
                    oid = str(a["observation_id"])
                    fstates_dup = [str(s) for s in (a.get("final_claim_states") or ()) if s]
                    if fstates_dup:
                        continue
                    ost = snap.obs_status.setdefault(oid, ObservationReviewStatus(observation_id=oid))
                    if ost.stage != "queued":
                        continue
                    canon_oid = str(a.get("canonical_observation_id") or "").strip()
                    canon_ost = snap.obs_status.get(canon_oid) if canon_oid else None
                    rationale_str = normalize_redacted_text(str(a.get("suppression_or_rationale") or "") or None)
                    if rationale_str == "clustered_with_reviewed_no_claim":
                        if canon_ost is not None and canon_ost.stage in {
                            "lead_review_lens_unassigned",
                            "lead_review_blocked",
                        }:
                            ost.status = canon_ost.status
                            ost.stage = canon_ost.stage
                            ost.red_outcome = canon_ost.red_outcome
                            ost.rationale = canon_ost.rationale or ost.rationale
                        else:
                            ost.status = STATUS_NOT_AN_ISSUE
                            ost.stage = (
                                canon_ost.stage
                                if (canon_ost is not None and canon_ost.status == STATUS_NOT_AN_ISSUE)
                                else "isr_completed_no_claim"
                            )
                            if canon_ost is not None and canon_ost.status == STATUS_NOT_AN_ISSUE and canon_ost.rationale:
                                ost.rationale = canon_ost.rationale
                            elif not ost.rationale:
                                ost.rationale = rationale_str
                    elif canon_ost is not None and canon_ost.stage != "queued":
                        ost.status = canon_ost.status
                        ost.stage = canon_ost.stage
                        ost.adjudicated_state = canon_ost.adjudicated_state
                        ost.red_outcome = canon_ost.red_outcome
                        ost.verifier_stance = ost.verifier_stance or canon_ost.verifier_stance
                        ost.blue_stance = ost.blue_stance or canon_ost.blue_stance
                        ost.judge_verdict = ost.judge_verdict or canon_ost.judge_verdict
                        ost.poc_status = ost.poc_status or canon_ost.poc_status
                        ost.rationale = canon_ost.rationale or ost.rationale
                        for cid in canon_ost.claim_ids:
                            if cid not in ost.claim_ids:
                                ost.claim_ids.append(cid)
                        for fid in canon_ost.finding_ids:
                            if fid not in ost.finding_ids:
                                ost.finding_ids.append(fid)
                break

    # 5. PoC generation enrichment (source, slim_reproducer.json, compile.json, omitted_claims)
    if poc_att is not None:
        poc_path = poc_att.out_dir / "poc_generation_summary" / "poc-generation.json"
        poc_doc = safe_read_json(poc_path)
        if isinstance(poc_doc, Mapping):
            _record_digest(poc_path)
            snap.poc_execution = str(poc_doc.get("execution") or "not_performed_by_policy")
            snap.poc_execution_policy = str(poc_doc.get("execution_policy") or "").strip() or None
            snap.poc_runtime_verified = bool(poc_doc.get("runtime_verified", False))
            for ocid in poc_doc.get("omitted_claims") or ():
                if ocid:
                    ocid_s = str(ocid).strip()
                    if ocid_s:
                        snap.poc_omitted_claims.add(ocid_s)
                        crec = snap.claims.setdefault(ocid_s, ClaimDecisionRecord(claim_id=ocid_s))
                        crec.poc_omitted_by_budget = True

            if isinstance(poc_doc.get("candidates"), list):
                for cand in poc_doc["candidates"]:
                    if not isinstance(cand, Mapping):
                        continue
                    cid = str(cand.get("claim_id") or "").strip()
                    fp_blk = cand.get("finding_package") if isinstance(cand.get("finding_package"), Mapping) else {}
                    fid = str(fp_blk.get("finding_package_id") or cand.get("finding_package_id") or "").strip()
                    if not cid and not fid:
                        continue
                    p_status = str(cand.get("status") or "")
                    p_desc = clean_tracker_str(cand.get("description") or p_status)
                    detail = _ingest_poc_candidate_detail(
                        run_root,
                        poc_att,
                        cand,
                        top_execution=snap.poc_execution,
                        top_execution_policy=snap.poc_execution_policy,
                        top_runtime_verified=snap.poc_runtime_verified,
                    )
                    if cid and fid:
                        snap.link_claim_finding(cid, fid)
                    if cid:
                        snap.poc_by_claim[cid] = detail
                        crec = snap.claims.setdefault(cid, ClaimDecisionRecord(claim_id=cid))
                        crec.poc_status = p_status
                        crec.poc_summary = p_desc
                        crec.poc_omitted_by_budget = False
                        for ost in snap.obs_status.values():
                            if cid in ost.claim_ids:
                                ost.poc_status = p_status
                    if fid:
                        snap.poc_by_finding[fid] = detail

    # 5b. Remediation planning + validation + Dossier resolving source excerpts
    _collect_remediation_and_dossiers(
        run_root,
        snap,
        include_inflight=include_inflight,
        record_digest=_record_digest,
    )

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
                if fid:
                    snap.link_claim_finding(cid, fid)
                st = str(item.get("state") or ("confirmed" if bucket_label == "publishable" else ""))
                tri = _status_of(cid, st, bucket=bucket_label if bucket_label == "publishable" else None)
                crec = snap.claims.setdefault(cid, ClaimDecisionRecord(claim_id=cid))
                crec.status = tri
                crec.stage = f"final_report:{bucket_label}"
                if st:
                    crec.state = st
                if fid:
                    crec.finding_package_id = fid
                rating, floor = _extract_finding_severity(item)
                if floor:
                    crec.severity_floor = floor
                if rating:
                    crec.severity = rating
                elif floor and not crec.severity:
                    crec.severity = f"{floor} (floor)"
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


def _collect_inflight_isr_cells(run_root: Path, isr_att: JobAttemptRef, snap: DownstreamDecisionSnapshot) -> None:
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
    # Several configured verifiers answer a claim each: the last answer of each one counts.
    verifier_by_claim: dict[str, dict[str, tuple[str, str | None]]] = defaultdict(dict)
    verifiers_required = _verifiers_required(run_root, isr_att.attempt_dir)
    blue_by_claim: dict[str, list[tuple[str, str | None]]] = defaultdict(list)
    judge_by_claim: dict[str, list[tuple[str, str | None]]] = defaultdict(list)
    red_cells: list[tuple[str | None, Mapping[str, Any]]] = []

    if cells_dir.is_dir():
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
                answered_by = str(cdoc.get("model") or cf.parent.name)
                if verifiers_required is None:
                    answered_by = f"{answered_by} {cf.parent.name}"
                verifier_by_claim[cid]["" if verifiers_required == 1 else answered_by] = (
                    str(disp or res.get("proposed_disposition") or ""), rat)
            elif rschema == "appsec-review/blue-result/1" and res.get("claim_id"):
                cid = str(res["claim_id"])
                b_disp = str(res.get("disposition") or "")
                b_rat = normalize_redacted_text(str(res.get("rationale") or "").strip()) or None
                blue_by_claim[cid].append((b_disp, b_rat))
            elif rschema == "appsec-review/judge-result/1" and res.get("claim_id"):
                cid = str(res["claim_id"])
                j_verd = str(res.get("verdict") or "")
                j_rat = normalize_redacted_text(str(res.get("reason") or "").strip()) or None
                judge_by_claim[cid].append((j_verd, j_rat))

    adjudicated: set[str] = set()       # the caller takes their status from the same file afterwards
    if verifiers_required is None:
        adj_doc = safe_read_json(isr_att.out_dir / "review_decisions" / "adjudications.json")
        if isinstance(adj_doc, Mapping):
            adjudicated = {str(row.get("claim_id")) for row in adj_doc.get("adjudications") or adj_doc.get("items") or ()
                           if isinstance(row, Mapping)
                           and _status_from_claim_state(str(row.get("state") or "")) != STATUS_UNDETERMINED}

    all_cell_claims = set(verifier_by_claim) | set(blue_by_claim) | set(judge_by_claim)
    for cid in sorted(all_cell_claims):
        existing = snap.claims.get(cid)
        v_list = [*verifier_by_claim.get(cid, {}).values()]
        b_list = blue_by_claim.get(cid, [])
        j_list = judge_by_claim.get(cid, [])
        v_stance = (_joint_stance([item[0] for item in v_list]
                                  + [None] * ((verifiers_required or 0) - len(v_list))) if v_list else None)
        v_rat = v_list[-1][1] if v_list else None
        b_stance = b_list[-1][0] if b_list else None
        b_rat = b_list[-1][1] if b_list else None
        j_verd = j_list[-1][0] if j_list else None
        j_rat = j_list[-1][1] if j_list else None
        is_open = cid not in adjudicated and (existing is None or existing.status == STATUS_UNDETERMINED)
        if verifiers_required is None and is_open and (v_list or j_list):
            v_stance = "; ".join(part for part in (v_stance, _VERIFIER_COUNT_UNKNOWN) if part)

        b_rat_trim = (b_rat[:417].rstrip() + "...") if b_rat and len(b_rat) > 420 else b_rat
        j_rat_trim = (j_rat[:417].rstrip() + "...") if j_rat and len(j_rat) > 420 else j_rat
        rat = j_rat or v_rat or b_rat
        if rat and len(rat) > 420:
            rat = rat[:417].rstrip() + "..."

        if existing is not None and existing.stage not in ("pending", "cells_inflight"):
            if v_stance and not existing.verifier_stance:
                existing.verifier_stance = v_stance
            if b_stance and not existing.blue_stance:
                existing.blue_stance = b_stance
            if j_verd and not existing.judge_verdict:
                existing.judge_verdict = j_verd
            if rat and not existing.rationale:
                existing.rationale = rat
            if b_rat_trim and not existing.blue_rationale:
                existing.blue_rationale = b_rat_trim
            if j_rat_trim and not existing.judge_rationale:
                existing.judge_rationale = j_rat_trim
            continue

        v_norm = (v_stance or "").lower()
        b_norm = (b_stance or "").lower()
        j_norm = (j_verd or "").lower()

        if verifiers_required is None:
            c_status = STATUS_UNDETERMINED
        elif (verifiers_required > 1 and v_norm in {"contradicted", "refuted", "falsified"}) or (
            verifiers_required == 1 and b_norm == "contradicts" and j_norm == "blue_correct"
        ):
            c_status = STATUS_NOT_AN_ISSUE
        elif verifiers_required > 1:
            c_status = STATUS_UNDETERMINED      # whether the confirmations belong together is not decided yet
        elif v_norm in {"confirmed", "supported"} and not (
            b_norm == "contradicts" and j_norm in {"", "blue_correct"}
        ):
            c_status = STATUS_REAL_ISSUE
        elif j_norm == "red_correct" and v_norm in {"confirmed", "supported"}:
            c_status = STATUS_REAL_ISSUE
        else:
            c_status = STATUS_UNDETERMINED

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
            reason = normalize_redacted_text(str(la.get("reason") or "").strip()) or None
            linked_cids: list[str] = []
            if outcome in {"proposal", "proposed"}:
                linked_cids = list(spool_cids)
                for pid_local in la.get("proposal_ids") or ():
                    prop_obj = props_by_local.get(str(pid_local))
                    if prop_obj and isinstance(prop_obj.get("claim_id"), str):
                        if prop_obj["claim_id"] not in linked_cids:
                            linked_cids.append(prop_obj["claim_id"])
                    if prop_obj and not reason and prop_obj.get("statement"):
                        reason = normalize_redacted_text(str(prop_obj["statement"]))
            if is_lead_pkg or outcome in {"proposal", "proposed"}:
                obs_entries[oid].append((pkg_id, outcome, reason, linked_cids))

    if not red_cells:
        ll_doc = safe_read_json(isr_att.out_dir / "review_cells" / "lead-lane.json")
        if isinstance(ll_doc, Mapping) and isinstance(ll_doc.get("lead_accounting"), Mapping):
            for pkg_id_k, obs_map in ll_doc["lead_accounting"].items():
                if not isinstance(obs_map, Mapping):
                    continue
                for oid_k, entry_v in obs_map.items():
                    if not isinstance(entry_v, Mapping):
                        continue
                    outcome = str(entry_v.get("outcome") or "")
                    rsn = normalize_redacted_text(str(entry_v.get("reason") or "").strip()) or None
                    obs_entries[str(oid_k)].append((str(pkg_id_k), outcome, rsn, []))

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
            elif not reasons and not red_cells:
                ost.red_outcome = "no_proposal"
                ost.status = STATUS_NOT_AN_ISSUE
                ost.stage = "lead_review_refuted"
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
        "details>details{margin:.45rem 0;padding:.35rem .6rem;border-left:3px solid var(--line);background:var(--paper);border-radius:0 .3rem .3rem 0}",
        "pre{margin:.4rem 0;padding:.55rem .7rem;background:var(--paper);border:1px solid var(--line);border-radius:.35rem;overflow-x:auto;font:.8rem/1.4 ui-monospace,SFMono-Regular,Consolas,monospace;max-height:22rem}pre code{overflow-wrap:normal;white-space:pre}",
        "footer{border-top:1px solid var(--line);margin-top:2rem}a:focus-visible,summary:focus-visible,select:focus-visible,input:focus-visible,button:focus-visible{outline:3px solid var(--accent)}",
        "@media print{body{background:white;color:black}main{max-width:none;padding:0}.filters,#shown,nav{display:none!important}.scroll{overflow:visible}tr,.barrow{break-inside:avoid}thead{display:table-header-group}td,th{font-size:8pt}a{color:inherit}}",
    ])


def render_status_pill(status: str) -> str:
    norm = status if status in STATUS_LABELS else STATUS_UNDETERMINED
    return f'<span class="{STATUS_CSS_CLASS[norm]}">{esc(STATUS_LABELS[norm])}</span>'


def render_status_chips_html(
    poc_status: str | None,
    remediation: Mapping[str, Any] | None,
) -> str:
    parts: list[str] = []
    if poc_status:
        parts.append(f'<br><small><span class="tool-chip">PoC: <code>{esc(poc_status)}</code></span></small>')
    if isinstance(remediation, Mapping):
        rem_st = remediation.get("validation_status") or remediation.get("plan_status")
        if rem_st:
            parts.append(f'<br><small><span class="tool-chip">Rem: <code>{esc(rem_st)}</code></span></small>')
    return "".join(parts)


def render_poc_details_html(poc_detail: Mapping[str, Any] | None) -> str:
    if not isinstance(poc_detail, Mapping):
        return ""
    if poc_detail.get("omitted_by_budget") and not poc_detail.get("status"):
        return '<p class="muted"><small>PoC generation omitted by budget cap</small></p>'
    status = str(poc_detail.get("status") or "recorded")
    meta_bits: list[str] = [
        f"<strong>Execution:</strong> <code>{esc(poc_detail.get('execution') or 'not_performed_by_policy')}</code> "
        f"(runtime_verified=<code>{esc(str(bool(poc_detail.get('runtime_verified', False))).lower())}</code>)"
    ]
    if poc_detail.get("execution_policy"):
        meta_bits.append(f"<strong>Policy:</strong> {esc(poc_detail['execution_policy'])}")
    if poc_detail.get("entrypoint"):
        ctrl = f" (negative control: <code>{esc(poc_detail['control_entrypoint'])}</code>)" if poc_detail.get("control_entrypoint") else ""
        meta_bits.append(f"<strong>Entrypoint:</strong> <code>{esc(poc_detail['entrypoint'])}</code>{ctrl}")
    pol_blk = poc_detail.get("policy")
    if isinstance(pol_blk, Mapping) and pol_blk.get("verdict"):
        viols = "; ".join(str(x) for x in (pol_blk.get("violations") or ()))
        v_suf = f" &mdash; {esc(viols)}" if viols else ""
        meta_bits.append(f"<strong>Policy gate:</strong> <code>{esc(pol_blk['verdict'])}</code>{v_suf}")
    sc_blk = poc_detail.get("static_check")
    if isinstance(sc_blk, Mapping) and sc_blk.get("status"):
        meta_bits.append(
            f"<strong>Static check:</strong> <code>{esc(sc_blk['status'])}</code> "
            f"(compiler_verified=<code>{esc(str(bool(sc_blk.get('compiler_verified', False))).lower())}</code>)"
        )
    if poc_detail.get("reason"):
        meta_bits.append(f"<strong>Compile / gate reason:</strong> {esc(poc_detail['reason'])}")

    cmd_html = ""
    if poc_detail.get("one_line_command"):
        cmd_html = (
            "<p><strong>One-line reproducer command (<code>slim_reproducer.json</code>):</strong></p>"
            f"<pre><code>{esc(poc_detail['one_line_command'])}</code></pre>"
        )

    src_html = ""
    if poc_detail.get("source_code"):
        fname = poc_detail.get("source_file") or "poc_source"
        src_html = (
            f"<p><strong>Primary PoC harness (<code>{esc(fname)}</code>):</strong></p>"
            f"<pre><code>{esc(poc_detail['source_code'])}</code></pre>"
        )
    elif poc_detail.get("standalone_code"):
        fname = poc_detail.get("standalone_file") or "repro_standalone"
        src_html = (
            f"<p><strong>Standalone reproducer (<code>{esc(fname)}</code>):</strong></p>"
            f"<pre><code>{esc(poc_detail['standalone_code'])}</code></pre>"
        )

    return (
        f"<details><summary>PoC reproducer &amp; compile gate ({esc(status)})</summary>"
        f"<p>{'<br>'.join(meta_bits)}</p>"
        f"{cmd_html}{src_html}"
        "</details>"
    )


def render_remediation_details_html(remediation: Mapping[str, Any] | None) -> str:
    if not isinstance(remediation, Mapping):
        return ""
    status = str(remediation.get("validation_status") or remediation.get("plan_status") or "recorded")
    bits: list[str] = []
    if remediation.get("plan_status"):
        bits.append(f"<strong>Plan status:</strong> <code>{esc(remediation['plan_status'])}</code>")
    if remediation.get("validation_status"):
        bits.append(f"<strong>Validation status:</strong> <code>{esc(remediation['validation_status'])}</code>")
    rsn = remediation.get("validation_reason") or remediation.get("plan_reason")
    if rsn:
        bits.append(f"<strong>Summary:</strong> {esc(rsn)}")
    if remediation.get("violated_invariant"):
        bits.append(f"<strong>Violated invariant:</strong> {esc(remediation['violated_invariant'])}")
    if remediation.get("corrected_invariant"):
        bits.append(f"<strong>Corrected invariant:</strong> {esc(remediation['corrected_invariant'])}")

    bc = remediation.get("build_comparison")
    if isinstance(bc, Mapping) and (bc.get("status") or bc.get("reason")):
        bc_r = f" &mdash; {esc(bc['reason'])}" if bc.get("reason") else ""
        bits.append(f"<strong>Build comparison:</strong> <code>{esc(bc.get('status') or 'recorded')}</code>{bc_r}")

    sc = remediation.get("static_checks")
    if isinstance(sc, Mapping) and sc.get("status"):
        flags = []
        if sc.get("guard_pattern_detected") is not None:
            flags.append(f"guard={str(bool(sc['guard_pattern_detected'])).lower()}")
        if sc.get("function_names_preserved") is not None:
            flags.append(f"fn_preserved={str(bool(sc['function_names_preserved'])).lower()}")
        if sc.get("lexical_checks_passed") is not None:
            flags.append(f"lexical={str(bool(sc['lexical_checks_passed'])).lower()}")
        fl_s = f" ({', '.join(flags)})" if flags else ""
        bits.append(f"<strong>Static checks:</strong> <code>{esc(sc['status'])}</code>{esc(fl_s)}")

    sr = remediation.get("semantic_review")
    if isinstance(sr, Mapping) and (sr.get("decision") or sr.get("status")):
        dec_lbl = sr.get("decision") or sr.get("status")
        sr_r = f" &mdash; {esc(sr['reason'])}" if sr.get("reason") else ""
        bits.append(f"<strong>Semantic review:</strong> <code>{esc(dec_lbl)}</code>{sr_r}")

    diff_html = ""
    if remediation.get("unified_diff"):
        diff_html = (
            "<p><strong>Unified diff patch:</strong></p>"
            f"<pre><code>{esc(remediation['unified_diff'])}</code></pre>"
        )

    return (
        f"<details><summary>Remediation patch &amp; validation ({esc(status)})</summary>"
        f"<p>{'<br>'.join(bits)}</p>"
        f"{diff_html}"
        "</details>"
    )


def render_dossier_sources_html(sources: Sequence[Mapping[str, Any]] | None) -> str:
    if not sources:
        return ""
    valid = [s for s in sources if isinstance(s, Mapping) and s.get("excerpt")]
    if not valid:
        return ""
    blocks: list[str] = []
    for src in valid[:4]:
        p = src.get("path") or "source"
        sl = src.get("start_line")
        el = src.get("end_line")
        if sl and el and el != sl:
            loc = f"{p}:{sl}-{el}"
        elif sl:
            loc = f"{p}:{sl}"
        else:
            loc = str(p)
        blocks.append(f"<p><code>{esc(loc)}</code></p><pre><code>{esc(src['excerpt'])}</code></pre>")
    return f"<details><summary>Resolving source excerpts ({len(valid[:4])})</summary>{''.join(blocks)}</details>"


def render_sev_pill(severity: str) -> str:
    norm = (severity or "high").strip().lower()
    cls = "sev-pill sev-critical" if norm.startswith("critical") else "sev-pill sev-high"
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
