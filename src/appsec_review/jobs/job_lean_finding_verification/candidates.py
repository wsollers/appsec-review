"""Forked candidate finding selection and Lean formalization coverage intersection."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any

from appsec_review.config.limits import limit_count
from appsec_review.config.timeouts import retrieval_limits
from appsec_review.interchange import ProducerStatus
from appsec_review.jobs.accepted_review import open_source_context_core
from appsec_review.jobs.artifacts import (
    CLAIM_LEDGER,
    INDEPENDENT_CLUB_VERIFICATION,
    LEAN_BUILD_CACHE,
    LEAN_FORMALIZATION_COVERAGE,
    LEAN_FORMALIZATION_SUMMARY,
    REVIEW_INDEX_MANIFEST,
    SCORES_AND_FINDINGS,
)
from appsec_review.lean import (
    LeanCorrespondenceStatus,
    LeanFileCoverageStatus,
    LeanFindingVerificationSettings,
    LeanFormalizationStatus,
    LeanModelFidelity,
    LeanProofStrength,
    LeanVerdict,
    record_lean_gap,
)
from appsec_review.review.issue_stream import FilteredIssue, filtered_by_id
from appsec_review.review.models import IntegrityError
from appsec_review.runtime.artifacts import Artifact, ResolvedInput
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.units import UnitContext
from appsec_review.storage import atomic_json, file_sha256


def _safe_inputs(job_ctx: JobContext, artifact: Artifact) -> list[ResolvedInput]:
    try:
        return job_ctx.inputs(artifact)
    except FileNotFoundError:
        return []

_LOCATOR_RE = re.compile(r"^(?P<path>[^:#]+?)(?::(?P<start>\d+)(?:-(?P<end>\d+))?)?$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ELIGIBLE_STATES = frozenset({"confirmed", "supported"})


@dataclass(frozen=True, slots=True)
class CandidateFinding:
    claim_id: str
    finding_package_id: str | None
    finding_package_sha256: str | None
    state: str
    title: str
    statement: str
    weakness_cwe: str | None
    security_predicate: str
    affected_files: tuple[str, ...]
    line_spans: Mapping[str, tuple[tuple[int, int], ...]]
    modeled: bool
    modeled_files: tuple[str, ...]
    lean_modules: tuple[str, ...]
    laws: tuple[str, ...]
    initial_verdict: str | None
    initial_proof_strength: str | None
    initial_correspondence_status: str | None
    initial_summary: str | None
    source_gaps: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "finding_package_id": self.finding_package_id,
            "finding_package_sha256": self.finding_package_sha256,
            "state": self.state,
            "title": self.title,
            "statement": self.statement,
            "weakness_cwe": self.weakness_cwe,
            "security_predicate": self.security_predicate,
            "affected_files": list(self.affected_files),
            "line_spans": {
                path: [[start, end] for start, end in spans]
                for path, spans in sorted(self.line_spans.items())
            },
            "modeled": self.modeled,
            "modeled_files": list(self.modeled_files),
            "lean_modules": list(self.lean_modules),
            "laws": list(self.laws),
            "initial_verdict": self.initial_verdict,
            "initial_proof_strength": self.initial_proof_strength,
            "initial_correspondence_status": self.initial_correspondence_status,
            "initial_summary": self.initial_summary,
            **({"source_gaps": list(self.source_gaps)} if self.source_gaps else {}),
        }

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> "CandidateFinding":
        raw_spans = raw.get("line_spans")
        spans_map: dict[str, tuple[tuple[int, int], ...]] = {}
        if isinstance(raw_spans, Mapping):
            for path, pairs in sorted(raw_spans.items()):
                norm_p = normalize_target_path(str(path))
                if norm_p is None or not isinstance(pairs, Sequence):
                    continue
                cleaned_pairs: list[tuple[int, int]] = []
                for pair in pairs:
                    if isinstance(pair, Sequence) and len(pair) == 2:
                        s_val, e_val = int(pair[0]), int(pair[1])
                        if s_val >= 1 and e_val >= s_val:
                            cleaned_pairs.append((s_val, e_val))
                if cleaned_pairs:
                    spans_map[norm_p] = tuple(sorted(set(cleaned_pairs)))
        fp_sha = raw.get("finding_package_sha256")
        if not (isinstance(fp_sha, str) and _SHA256_RE.fullmatch(fp_sha)):
            fp_sha = None
        fp_id = raw.get("finding_package_id")
        fp_id_clean = str(fp_id).strip()[:200] if isinstance(fp_id, str) and fp_id.strip() else None
        return cls(
            claim_id=str(raw["claim_id"])[:200],
            finding_package_id=fp_id_clean,
            finding_package_sha256=fp_sha,
            state=str(raw.get("state") or "supported"),
            title=str(raw.get("title") or raw["claim_id"])[:240],
            statement=str(raw.get("statement") or raw.get("title") or raw["claim_id"])[:2000],
            weakness_cwe=(
                str(raw["weakness_cwe"]).strip()
                if isinstance(raw.get("weakness_cwe"), str) and raw["weakness_cwe"].strip()
                else None
            ),
            security_predicate=str(raw.get("security_predicate") or "other"),
            affected_files=tuple(
                norm_p
                for item in (raw.get("affected_files") or ())
                for norm_p in (normalize_target_path(str(item)),)
                if norm_p is not None
            ),
            line_spans=spans_map,
            modeled=bool(raw.get("modeled", False)),
            modeled_files=tuple(str(x) for x in (raw.get("modeled_files") or ())),
            lean_modules=tuple(str(x)[:128] for x in (raw.get("lean_modules") or ()))[:32],
            laws=tuple(str(x)[:64] for x in (raw.get("laws") or ()))[:32],
            initial_verdict=(
                str(raw["initial_verdict"]) if raw.get("initial_verdict") is not None else None
            ),
            initial_proof_strength=(
                str(raw["initial_proof_strength"])
                if raw.get("initial_proof_strength") is not None
                else None
            ),
            initial_correspondence_status=(
                str(raw["initial_correspondence_status"])
                if raw.get("initial_correspondence_status") is not None
                else None
            ),
            initial_summary=(
                str(raw["initial_summary"]) if raw.get("initial_summary") is not None else None
            ),
            source_gaps=tuple(str(gap) for gap in raw.get("source_gaps") or ()),
        )


def _named_files(files: Sequence[str], room: int = 1600) -> str:
    """The files as one text for a result's summary (2,000 characters); the ones without room are counted."""
    text = ", ".join(files)
    if len(text) <= room:
        return text
    shown = max(1, text.count(", ", 0, room))
    return f"{', '.join(files[:shown])} and {len(files) - shown} more"


def normalize_target_path(raw: str | None) -> str | None:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().replace("\\", "/")
    if (
        not cleaned
        or "://" in cleaned
        or cleaned.startswith(("binary:", "asr:"))
        or any(ch.isspace() or ch in {'"', "'", "<", ">", "|", "?", "*", ";"} for ch in cleaned)
    ):
        return None
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    if not cleaned or ":" in cleaned:
        return None
    pure = PurePosixPath(cleaned)
    if pure.is_absolute() or not pure.parts or any(part in {"", ".", ".."} for part in pure.parts):
        return None
    normalized = pure.as_posix()
    return normalized if len(normalized) <= 512 else None


def parse_locator(raw: str | None) -> tuple[str | None, tuple[int, int] | None]:
    if not isinstance(raw, str):
        return None, None
    head = raw.split("#", 1)[0].strip()
    if not head or "://" in head or head.startswith(("binary:", "asr:")):
        return None, None
    match = _LOCATOR_RE.fullmatch(head)
    if match is None:
        return normalize_target_path(head), None
    norm_path = normalize_target_path(match.group("path"))
    if norm_path is None:
        return None, None
    if match.group("start") is None:
        return norm_path, None
    start = int(match.group("start"))
    end = int(match.group("end")) if match.group("end") is not None else start
    if start < 1:
        return norm_path, None
    return norm_path, (start, max(start, end))


def run_relative_ref(run_root: Path, path: Path) -> dict[str, str]:
    resolved_run = Path(run_root).resolve()
    resolved_path = Path(path).resolve()
    if resolved_run in resolved_path.parents:
        rel = resolved_path.relative_to(resolved_run).as_posix()
    else:
        rel = Path(path).name
    return {"path": rel[:512], "sha256": file_sha256(resolved_path)}


def resolved_input_ref(run_root: Path, item: ResolvedInput) -> dict[str, str]:
    resolved_run = Path(run_root).resolve()
    resolved_path = item.path.resolve()
    if resolved_run in resolved_path.parents:
        rel = resolved_path.relative_to(resolved_run).as_posix()
    else:
        rel = f"jobs/{item.artifact.job}/{item.instance}/current/out/{item.artifact.name}/{item.relative_path}"
    return {"path": rel[:512], "sha256": file_sha256(resolved_path)}


def index_coverage_files(coverage_doc: Mapping[str, Any] | None) -> dict[str, dict[str, Any]]:
    by_path: dict[str, dict[str, Any]] = {}
    if not isinstance(coverage_doc, Mapping):
        return by_path
    for raw_entry in coverage_doc.get("files") or ():
        if not isinstance(raw_entry, Mapping):
            continue
        norm_p = normalize_target_path(str(raw_entry.get("path") or ""))
        if norm_p is not None:
            by_path[norm_p] = dict(raw_entry)
    return by_path


_MODELED_COVERAGE_STATUSES = frozenset({
    LeanFileCoverageStatus.MODELED.value,
    LeanFileCoverageStatus.PARTIAL.value,
})
_MODELED_FIDELITIES = frozenset({
    LeanModelFidelity.WHOLE_VALUE_MODEL.value,
    LeanModelFidelity.PROJECTION.value,
})
_SPAN_PROXIMITY_LINES = 25


def _valid_cov_ranges(raw_ranges: Any) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    if not isinstance(raw_ranges, Sequence) or isinstance(raw_ranges, (str, bytes)):
        return out
    for r in raw_ranges:
        if isinstance(r, Sequence) and not isinstance(r, (str, bytes)) and len(r) == 2:
            try:
                s_val, e_val = int(r[0]), int(r[1])
            except (TypeError, ValueError):
                continue
            if s_val >= 1 and e_val >= s_val:
                out.append((s_val, e_val))
    return out


def classify_safety_correspondence(
    affected_files: Sequence[str],
    line_spans: Mapping[str, Sequence[Sequence[int]]],
    coverage_by_path: Mapping[str, Mapping[str, Any]],
) -> tuple[bool, str]:
    """Return ``(is_source_property_proven_eligible, correspondence_status)``.

    ``SOURCE_PROPERTY_PROVEN`` requires that EVERY affected file has ``coverage_status in {'Modeled', 'Partial'}``,
    ``excerpt_verified == True``, ``model_fidelity == 'whole_value_model'``, and when candidate line
    numbers are known for that file, every span lies within ``modeled_line_ranges``.
    """
    if not affected_files:
        return False, LeanCorrespondenceStatus.UNMODELED.value

    partial_entries = [
        coverage_by_path[p]
        for p in affected_files
        if p in coverage_by_path
        and coverage_by_path[p].get("coverage_status") in _MODELED_COVERAGE_STATUSES
        and coverage_by_path[p].get("model_fidelity") != LeanModelFidelity.UNMODELED.value
    ]
    if not partial_entries:
        return False, LeanCorrespondenceStatus.UNMODELED.value

    any_excerpt_mismatch = any(not bool(entry.get("excerpt_verified", False)) for entry in partial_entries)

    all_whole_verified = True
    for path in affected_files:
        cov = coverage_by_path.get(path)
        if cov is None:
            all_whole_verified = False
            break
        if (
            cov.get("coverage_status") not in _MODELED_COVERAGE_STATUSES
            or cov.get("model_fidelity") != LeanModelFidelity.WHOLE_VALUE_MODEL.value
            or cov.get("excerpt_verified") is not True
        ):
            all_whole_verified = False
            break
        spans = line_spans.get(path) or ()
        if spans:
            valid_ranges = _valid_cov_ranges(cov.get("modeled_line_ranges"))
            if not valid_ranges:
                all_whole_verified = False
                break
            for span in spans:
                s_start, s_end = int(span[0]), int(span[1])
                if not any(r_start <= s_start and s_end <= r_end for r_start, r_end in valid_ranges):
                    all_whole_verified = False
                    break
            if not all_whole_verified:
                break

    if all_whole_verified:
        return True, LeanCorrespondenceStatus.EXCERPT_SHA256_VERIFIED.value
    if any_excerpt_mismatch:
        return False, LeanCorrespondenceStatus.EXCERPT_MISMATCH.value
    return False, LeanCorrespondenceStatus.SOURCE_CORRESPONDENCE_ASSUMED.value


def _collect_span(
    paths_set: set[str],
    spans_by_path: dict[str, set[tuple[int, int]]],
    raw_locator_or_path: str | None,
    *,
    start_line: Any = None,
    end_line: Any = None,
    allow_span: bool = True,
) -> None:
    path, span = parse_locator(raw_locator_or_path)
    if path is None:
        return
    paths_set.add(path)
    if not allow_span:
        return
    if span is not None:
        spans_by_path.setdefault(path, set()).add(span)
    elif isinstance(start_line, int) and not isinstance(start_line, bool) and start_line >= 1:
        end_val = (
            end_line
            if isinstance(end_line, int) and not isinstance(end_line, bool) and end_line >= start_line
            else start_line
        )
        spans_by_path.setdefault(path, set()).add((start_line, end_val))


def _extract_locations_from_mapping(
    record: Mapping[str, Any],
    paths_set: set[str],
    spans_by_path: dict[str, set[tuple[int, int]]],
    *,
    asr_entities: list[str] | None = None,
    primary_paths: set[str] | None = None,
    primary_spans: dict[str, set[tuple[int, int]]] | None = None,
) -> None:
    def _record_item(item: Any, *, is_primary: bool = False) -> None:
        if isinstance(item, str):
            cleaned = item.strip()
            if cleaned.startswith("asr:"):
                if asr_entities is not None:
                    asr_entities.append(cleaned)
                return
            _collect_span(paths_set, spans_by_path, cleaned)
            if is_primary and primary_paths is not None and primary_spans is not None:
                _collect_span(primary_paths, primary_spans, cleaned)
        elif isinstance(item, Mapping):
            eid = item.get("entity_id") or item.get("identity")
            if isinstance(eid, str) and eid.strip().startswith("asr:") and asr_entities is not None:
                asr_entities.append(eid.strip())
            raw_loc = str(item.get("path") or item.get("file") or item.get("locator") or item.get("where") or "")
            s_l = item.get("start_line") or item.get("line")
            e_l = item.get("end_line")
            allow_sp = str(item.get("entity_kind") or item.get("kind") or "") != "source_file"
            _collect_span(paths_set, spans_by_path, raw_loc, start_line=s_l, end_line=e_l, allow_span=allow_sp)
            if is_primary and primary_paths is not None and primary_spans is not None:
                _collect_span(primary_paths, primary_spans, raw_loc, start_line=s_l, end_line=e_l, allow_span=allow_sp)

    prim_loc = record.get("primary_location")
    if prim_loc is not None:
        _record_item(prim_loc, is_primary=True)

    for key in ("affected_files", "files", "locator_paths", "locators"):
        val = record.get(key)
        if isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
            for item in val:
                _record_item(item, is_primary=(key == "locators"))

    for key in ("locations", "source_spans", "spans", "evidence"):
        val = record.get(key)
        if isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
            for item in val:
                _record_item(item, is_primary=(key in {"locations", "source_spans"}))

    taint_paths = record.get("taint_paths")
    if isinstance(taint_paths, Sequence) and not isinstance(taint_paths, (str, bytes)):
        for tp in taint_paths:
            if isinstance(tp, Mapping):
                for sub_key in ("sink", "source"):
                    if tp.get(sub_key) is not None:
                        _record_item(tp[sub_key], is_primary=(sub_key == "sink"))
                for seq_key in ("nodes", "steps"):
                    seq_val = tp.get(seq_key)
                    if isinstance(seq_val, Sequence) and not isinstance(seq_val, (str, bytes)):
                        for node in seq_val:
                            _record_item(node, is_primary=False)

    poc_val = record.get("poc")
    if isinstance(poc_val, Mapping):
        brief = poc_val.get("brief") if isinstance(poc_val.get("brief"), Mapping) else poc_val
        if isinstance(brief, Mapping):
            for seq_key in ("entry", "path", "trigger"):
                seq_val = brief.get(seq_key)
                if isinstance(seq_val, Sequence) and not isinstance(seq_val, (str, bytes)):
                    for item in seq_val:
                        _record_item(item, is_primary=False)

    raw_line_spans = record.get("line_spans")
    if isinstance(raw_line_spans, Mapping):
        for raw_p, pairs in raw_line_spans.items():
            norm_p = normalize_target_path(str(raw_p))
            if norm_p is None or not isinstance(pairs, Sequence):
                continue
            paths_set.add(norm_p)
            for pair in pairs:
                if isinstance(pair, Sequence) and len(pair) == 2:
                    _collect_span(paths_set, spans_by_path, norm_p, start_line=pair[0], end_line=pair[1])
                    if primary_paths is not None and primary_spans is not None:
                        _collect_span(primary_paths, primary_spans, norm_p, start_line=pair[0], end_line=pair[1])
    if isinstance(record.get("locator"), str):
        _record_item(record["locator"], is_primary=True)


def _load_claim_ledger_index(
    job_ctx: JobContext,
) -> tuple[dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    claims_by_id: dict[str, dict[str, Any]] = {}
    relations_by_claim: dict[str, list[dict[str, Any]]] = {}

    for item in _safe_inputs(job_ctx, CLAIM_LEDGER):
        name = item.path.name
        if name.endswith(".jsonl"):
            try:
                # Not splitlines(): model text may hold U+2028, which would cut an event in two.
                for line in item.path.read_text(encoding="utf-8").split("\n"):
                    if not line.strip():
                        continue
                    ev = json.loads(line)
                    if not isinstance(ev, Mapping):
                        continue
                    kind = ev.get("kind")
                    body = ev.get("body") if isinstance(ev.get("body"), Mapping) else {}
                    if kind == "claim_proposed" and isinstance(body.get("claim"), Mapping):
                        c_doc = dict(body["claim"])
                        cid = str(c_doc.get("claim_id") or "")
                        if cid:
                            claims_by_id.setdefault(cid, c_doc)
                    elif kind == "state_transition":
                        cid = str(ev.get("subject_id") or "")
                        to_st = body.get("to_state")
                        if cid in claims_by_id and isinstance(to_st, str):
                            claims_by_id[cid]["state"] = to_st
                    elif kind == "relation_added" and isinstance(body.get("relation"), Mapping):
                        rel_doc = dict(body["relation"])
                        cid = str(rel_doc.get("claim_id") or "")
                        if cid:
                            relations_by_claim.setdefault(cid, []).append(rel_doc)
            except (OSError, ValueError):
                continue
            continue

        try:
            doc = item.read_json()
        except (OSError, ValueError):
            continue
        if not isinstance(doc, Mapping):
            continue
        if isinstance(doc.get("claims"), list):
            for raw_claim in doc["claims"]:
                if isinstance(raw_claim, Mapping) and isinstance(raw_claim.get("claim_id"), str):
                    claims_by_id[raw_claim["claim_id"]] = dict(raw_claim)
        if isinstance(doc.get("relations"), Mapping):
            for cid, rel_list in doc["relations"].items():
                if isinstance(cid, str) and isinstance(rel_list, list):
                    relations_by_claim[cid] = [
                        dict(r) for r in rel_list if isinstance(r, Mapping)
                    ]

    return claims_by_id, relations_by_claim


def _resolve_missing_entity_locations(
    job_ctx: JobContext,
    entity_ids: Iterable[str],
) -> dict[str, tuple[str, tuple[int, int] | None, str | None]]:
    wanted = sorted({eid for eid in entity_ids if isinstance(eid, str) and eid.startswith("asr:")})
    if not wanted:
        return {}

    manifest_arg: Mapping[str, Any] | Path | None = None
    if job_ctx.input_manifest_path is not None and job_ctx.input_manifest_path.is_file():
        manifest_arg = job_ctx.input_manifest_path
    else:
        idx_inputs = _safe_inputs(job_ctx, REVIEW_INDEX_MANIFEST)
        if idx_inputs:
            manifest_arg = idx_inputs[0].path
    if manifest_arg is None:
        return {}

    resolved_map: dict[str, tuple[str, tuple[int, int] | None, str | None]] = {}
    core = None
    try:
        core = open_source_context_core(job_ctx.run_root, manifest_arg,
                                        limits=retrieval_limits(job_ctx))
        for eid in wanted:
            try:
                resp = core.find(identity=eid, limit=1)
            except Exception:  # noqa: BLE001
                continue
            rows = resp.get("results") if isinstance(resp, Mapping) else None
            if not rows or not isinstance(rows[0], Mapping):
                continue
            loc = rows[0].get("location")
            if not isinstance(loc, Mapping):
                continue
            norm_p = normalize_target_path(str(loc.get("path") or ""))
            if norm_p is None:
                continue
            kind_val = str(rows[0].get("kind") or "").strip() or None
            s_line = loc.get("start_line") or loc.get("line")
            e_line = loc.get("end_line") or s_line
            span: tuple[int, int] | None = None
            if isinstance(s_line, int) and not isinstance(s_line, bool) and s_line >= 1:
                e_int = e_line if isinstance(e_line, int) and not isinstance(e_line, bool) and e_line >= s_line else s_line
                span = (s_line, e_int)
            resolved_map[eid] = (norm_p, span, kind_val)
    except Exception:  # noqa: BLE001
        return resolved_map
    finally:
        if core is not None and callable(getattr(core, "close", None)):
            try:
                core.close()
            except Exception:  # noqa: BLE001
                pass
    return resolved_map


def _work_list(job_ctx: JobContext, *, unit_id: str) -> dict[str, FilteredIssue]:
    """The confirmed and supported issues that later stages work on, one entry per claim."""
    try:
        return filtered_by_id(job_ctx, states=_ELIGIBLE_STATES)
    except (IntegrityError, KeyError, OSError, TypeError, ValueError) as exc:
        record_lean_gap(
            job_ctx,
            f"the filtered issue stream could not be read, so no finding was selected: {type(exc).__name__}: {exc}",
            unit_id=unit_id,
            category="missing_input" if isinstance(exc, FileNotFoundError) else "invalid_input",
        )
        return {}


def _raw_candidates_from_inputs(
    job_ctx: JobContext,
    *,
    unit_id: str,
) -> tuple[dict[str, str] | None, list[dict[str, Any]]]:
    run_root = Path(job_ctx.run_root).resolve()
    claims_by_id, relations_by_claim = _load_claim_ledger_index(job_ctx)
    work = _work_list(job_ctx, unit_id=unit_id)
    sast = {cid for cid, issue in work.items() if issue.source == "sast"}

    upstream_review_handoff: dict[str, str] | None = None
    raw_items: list[dict[str, Any]] = []
    seen_claims: set[str] = set()
    seen_packages: set[str] = set()
    poc_where_by_claim: dict[str, list[str]] = {}

    score_inputs = _safe_inputs(job_ctx, SCORES_AND_FINDINGS)
    direct_finding_docs: list[tuple[ResolvedInput, Mapping[str, Any]]] = []

    for item in score_inputs:
        try:
            doc = item.read_json()
        except (OSError, ValueError) as exc:
            record_lean_gap(
                job_ctx,
                f"unreadable scores_and_findings JSON {item.relative_path}: {exc}",
                unit_id=unit_id,
                category="invalid_input",
            )
            continue
        if not isinstance(doc, Mapping):
            continue
        schema = str(doc.get("schema") or "")
        if (
            schema in {"appsec-review/inference-review-handoff/3", "appsec-review/degraded-review-handoff/1"}
            or isinstance(doc.get("finding_packages"), list)
        ):
            if upstream_review_handoff is None:
                upstream_review_handoff = resolved_input_ref(run_root, item)
            for poc_cand in doc.get("poc_candidates") or ():
                if not isinstance(poc_cand, Mapping):
                    continue
                pcid = str(poc_cand.get("claim_id") or "")
                brief = ((poc_cand.get("poc_basis") or {}).get("brief") or {}) if isinstance(poc_cand.get("poc_basis"), Mapping) else {}
                if pcid and isinstance(brief, Mapping):
                    for trig in brief.get("trigger") or ():
                        if isinstance(trig, Mapping) and isinstance(trig.get("where"), str):
                            poc_where_by_claim.setdefault(pcid, []).append(trig["where"])

            for fp_ref in doc.get("finding_packages") or ():
                if not isinstance(fp_ref, Mapping):
                    continue
                fp_id = str(fp_ref.get("finding_package_id") or "").strip()
                if not fp_id or fp_id in seen_packages:
                    continue
                expected_sha = str(fp_ref.get("sha256") or "").strip() or None
                candidate_paths = [
                    item.path.parent / "findings" / f"{fp_id}.json",
                    item.path.parent / f"{fp_id}.json",
                ]
                if isinstance(fp_ref.get("path"), str) and fp_ref["path"].strip():
                    candidate_paths.insert(0, (run_root / fp_ref["path"]).resolve())
                fp_path = next((p for p in candidate_paths if p.is_file()), None)
                if fp_path is None:
                    record_lean_gap(
                        job_ctx,
                        f"listed finding package {fp_id} is missing on disk",
                        unit_id=unit_id,
                        scope_id=fp_id,
                        category="missing_input",
                    )
                    continue
                actual_sha = file_sha256(fp_path)
                if expected_sha is not None and _SHA256_RE.fullmatch(expected_sha) and actual_sha != expected_sha:
                    record_lean_gap(
                        job_ctx,
                        f"finding package {fp_id} SHA-256 mismatch against review handoff",
                        unit_id=unit_id,
                        scope_id=fp_id,
                        category="integrity_mismatch",
                    )
                    continue
                try:
                    fp_doc = json.loads(fp_path.read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    record_lean_gap(
                        job_ctx,
                        f"finding package {fp_id} is not valid JSON: {exc}",
                        unit_id=unit_id,
                        scope_id=fp_id,
                        category="invalid_input",
                    )
                    continue
                if not isinstance(fp_doc, Mapping):
                    continue
                cid = str(fp_doc.get("claim_id") or "").strip()
                if cid not in sast or cid in seen_claims:
                    continue
                seen_packages.add(fp_id)
                seen_claims.add(cid)
                raw_items.append({
                    "claim_id": cid,
                    "finding_package_id": fp_id,
                    "finding_package_sha256": actual_sha,
                    "finding_doc": dict(fp_doc),
                    "claim_doc": claims_by_id.get(cid, {}),
                    "relations": list(relations_by_claim.get(cid, ())),
                    "extra_locators": list(poc_where_by_claim.get(cid, ())),
                })
        elif schema == "appsec-review/finding-package/2" or (
            isinstance(doc.get("claim_id"), str) and "finding_package_id" in doc
        ):
            direct_finding_docs.append((item, doc))

    for item, fp_doc in direct_finding_docs:
        fp_id = str(fp_doc.get("finding_package_id") or "").strip() or None
        cid = str(fp_doc.get("claim_id") or "").strip()
        if cid not in sast or cid in seen_claims or (fp_id is not None and fp_id in seen_packages):
            continue
        actual_sha = file_sha256(item.path)
        if fp_id is not None:
            seen_packages.add(fp_id)
        seen_claims.add(cid)
        raw_items.append({
            "claim_id": cid,
            "finding_package_id": fp_id,
            "finding_package_sha256": actual_sha if fp_id is not None else None,
            "finding_doc": dict(fp_doc),
            "claim_doc": claims_by_id.get(cid, {}),
            "relations": list(relations_by_claim.get(cid, ())),
            "extra_locators": list(poc_where_by_claim.get(cid, ())),
        })

    # Independent Club Verification promoted findings
    club_inputs = _safe_inputs(job_ctx, INDEPENDENT_CLUB_VERIFICATION)
    club_prop_relations: dict[str, list[dict[str, Any]]] = {}
    promoted_manifests: list[Mapping[str, Any]] = []
    for item in club_inputs:
        if not item.path.name.endswith(".json"):
            continue
        try:
            c_doc = item.read_json()
        except (OSError, ValueError):
            continue
        if not isinstance(c_doc, Mapping):
            continue
        c_schema = str(c_doc.get("schema") or "")
        if c_schema == "appsec-review/independent-club-verification/1":
            for prop in c_doc.get("propositions") or ():
                if isinstance(prop, Mapping) and isinstance(prop.get("claim_id"), str):
                    rels = [
                        dict(r)
                        for r in (prop.get("resolved_relations") or ())
                        if isinstance(r, Mapping)
                    ]
                    if rels:
                        club_prop_relations.setdefault(prop["claim_id"], []).extend(rels)
            prom_ref = c_doc.get("promoted_downstream")
            if isinstance(prom_ref, Mapping) and isinstance(prom_ref.get("path"), str):
                prom_path = (run_root / prom_ref["path"]).resolve()
                if prom_path.is_file():
                    try:
                        prom_doc = json.loads(prom_path.read_text(encoding="utf-8"))
                        if isinstance(prom_doc, Mapping):
                            promoted_manifests.append(prom_doc)
                    except (OSError, ValueError):
                        pass
        elif c_schema == "appsec-review/independent-club-promoted-downstream/1":
            promoted_manifests.append(c_doc)

    for prom_doc in promoted_manifests:
        for prom_item in prom_doc.get("items") or ():
            if not isinstance(prom_item, Mapping):
                continue
            cid = str(prom_item.get("claim_id") or "").strip()
            st = str(prom_item.get("state") or "")
            if cid not in work or cid in sast or cid in seen_claims or st not in _ELIGIBLE_STATES:
                continue
            fp_id = str(prom_item.get("finding_package_id") or "").strip() or None
            fp_ref = prom_item.get("finding_package")
            fp_sha: str | None = None
            fp_doc_loaded: dict[str, Any] = dict(prom_item)
            if isinstance(fp_ref, Mapping) and isinstance(fp_ref.get("path"), str):
                fp_path = (run_root / fp_ref["path"]).resolve()
                if fp_path.is_file():
                    fp_sha = file_sha256(fp_path)
                    try:
                        loaded_f = json.loads(fp_path.read_text(encoding="utf-8"))
                        if isinstance(loaded_f, Mapping):
                            fp_doc_loaded = {**loaded_f, **dict(prom_item)}
                    except (OSError, ValueError):
                        pass
                elif isinstance(fp_ref.get("sha256"), str) and _SHA256_RE.fullmatch(fp_ref["sha256"]):
                    fp_sha = fp_ref["sha256"]

            item_rels = list(club_prop_relations.get(cid, ()))
            rel_ref = prom_item.get("relations")
            if isinstance(rel_ref, Mapping) and isinstance(rel_ref.get("path"), str):
                rel_path = (run_root / rel_ref["path"]).resolve()
                if rel_path.is_file():
                    try:
                        rel_bundle = json.loads(rel_path.read_text(encoding="utf-8"))
                        if isinstance(rel_bundle, Mapping) and isinstance(rel_bundle.get("relations"), list):
                            item_rels.extend(dict(r) for r in rel_bundle["relations"] if isinstance(r, Mapping))
                    except (OSError, ValueError):
                        pass

            extra_locs: list[str] = []
            pkg_ref = prom_item.get("package")
            if isinstance(pkg_ref, Mapping) and isinstance(pkg_ref.get("path"), str):
                pkg_path = (run_root / pkg_ref["path"]).resolve()
                if pkg_path.is_file():
                    try:
                        pkg_doc = json.loads(pkg_path.read_text(encoding="utf-8"))
                        if isinstance(pkg_doc, Mapping):
                            for lp in pkg_doc.get("locator_paths") or ():
                                if isinstance(lp, str):
                                    extra_locs.append(lp)
                    except (OSError, ValueError):
                        pass

            seen_claims.add(cid)
            if fp_id is not None:
                seen_packages.add(fp_id)
            raw_items.append({
                "claim_id": cid,
                "finding_package_id": fp_id,
                "finding_package_sha256": fp_sha,
                "finding_doc": fp_doc_loaded,
                "claim_doc": claims_by_id.get(cid, {}),
                "relations": item_rels,
                "extra_locators": extra_locs,
            })

    # Issues of the claim ledger that have no finding package
    for cid in sorted(sast - seen_claims):
        raw_items.append({
            "claim_id": cid,
            "finding_package_id": None,
            "finding_package_sha256": None,
            "finding_doc": {},
            "claim_doc": dict(claims_by_id.get(cid) or work[cid].claim),
            "relations": list(relations_by_claim.get(cid, ())),
            "extra_locators": [],
        })

    return upstream_review_handoff, raw_items


def _build_candidates(
    job_ctx: JobContext,
    raw_items: Sequence[Mapping[str, Any]],
    coverage_by_path: Mapping[str, Mapping[str, Any]],
    *,
    settings: LeanFindingVerificationSettings,
    formalization_usable: bool,
    formalization_degraded_reason: str | None,
    unit_id: str,
) -> tuple[list[CandidateFinding], list[str]]:
    """The candidates to verify in rank order, and the claim ids an integer ``max_candidates`` leaves waiting."""
    unresolved_entities: set[str] = set()
    staged: list[dict[str, Any]] = []

    for entry in raw_items:
        cid = str(entry["claim_id"])
        f_doc = entry.get("finding_doc") if isinstance(entry.get("finding_doc"), Mapping) else {}
        c_doc = entry.get("claim_doc") if isinstance(entry.get("claim_doc"), Mapping) else {}
        relations = entry.get("relations") or ()

        paths_set: set[str] = set()
        spans_by_path: dict[str, set[tuple[int, int]]] = {}
        primary_paths_set: set[str] = set()
        primary_spans_by_path: dict[str, set[tuple[int, int]]] = {}
        primary_asr_entities: list[str] = []
        supporting_asr_entities: list[str] = []

        _extract_locations_from_mapping(
            f_doc,
            paths_set,
            spans_by_path,
            asr_entities=supporting_asr_entities,
            primary_paths=primary_paths_set,
            primary_spans=primary_spans_by_path,
        )
        _extract_locations_from_mapping(
            c_doc,
            paths_set,
            spans_by_path,
            asr_entities=supporting_asr_entities,
            primary_paths=primary_paths_set,
            primary_spans=primary_spans_by_path,
        )

        direct_rel_ids = {
            str(rid)
            for rid in (*(f_doc.get("direct_evidence") or ()), *(f_doc.get("analyst_assessed_evidence") or ()))
            if isinstance(rid, str)
        }
        for rel in relations:
            if not isinstance(rel, Mapping):
                continue
            r_kind = str(rel.get("kind") or "supports")
            r_id = str(rel.get("relation_id") or "")
            if direct_rel_ids and r_id and r_id not in direct_rel_ids and r_kind != "supports":
                continue
            if r_kind in {"supports", "qualifies"}:
                ekind = str(rel.get("entity_kind") or "")
                allow_sp = ekind != "source_file"
                pred_name = rel.get("predicate")
                is_prim_rel = pred_name in {"affected_construct", None, ""}
                raw_loc = str(rel.get("locator") or "")
                _collect_span(paths_set, spans_by_path, raw_loc, allow_span=allow_sp)
                if is_prim_rel:
                    _collect_span(primary_paths_set, primary_spans_by_path, raw_loc, allow_span=allow_sp)
                rel_eid = rel.get("entity_id")
                if isinstance(rel_eid, str) and rel_eid.strip().startswith("asr:"):
                    if pred_name == "affected_construct":
                        primary_asr_entities.append(rel_eid.strip())
                    else:
                        supporting_asr_entities.append(rel_eid.strip())

        for loc_str in entry.get("extra_locators") or ():
            s_loc = str(loc_str).strip()
            if s_loc.startswith("asr:"):
                supporting_asr_entities.append(s_loc)
            else:
                _collect_span(paths_set, spans_by_path, s_loc)

        for src_doc in (c_doc, f_doc):
            for raw_ent in src_doc.get("affected_entities") or ():
                if isinstance(raw_ent, str):
                    cleaned_ent = raw_ent.strip()
                    if cleaned_ent.startswith("asr:"):
                        primary_asr_entities.append(cleaned_ent)
                    else:
                        _collect_span(paths_set, spans_by_path, cleaned_ent)
                        _collect_span(primary_paths_set, primary_spans_by_path, cleaned_ent)

        # Always resolve all `asr:` entity IDs so bare `affected_files` never mask exact line spans.
        unresolved_entities.update(primary_asr_entities)
        unresolved_entities.update(supporting_asr_entities)

        state_val = str(f_doc.get("state") or c_doc.get("state") or "supported")
        title_val = str(f_doc.get("title") or c_doc.get("statement") or cid).strip()[:240]
        statement_val = str(c_doc.get("statement") or f_doc.get("statement") or title_val).strip()[:2000]
        cwe_val = c_doc.get("weakness_cwe") or f_doc.get("weakness_cwe") or f_doc.get("cwe")
        cwe_clean = str(cwe_val).strip() if isinstance(cwe_val, str) and cwe_val.strip() else None
        pred_val = str(
            c_doc.get("security_predicate") or f_doc.get("security_predicate") or "other"
        ).strip()

        staged.append({
            "claim_id": cid,
            "finding_package_id": entry.get("finding_package_id"),
            "finding_package_sha256": entry.get("finding_package_sha256"),
            "state": state_val,
            "title": title_val,
            "statement": statement_val,
            "weakness_cwe": cwe_clean,
            "security_predicate": pred_val,
            "paths_set": paths_set,
            "spans_by_path": spans_by_path,
            "primary_paths_set": primary_paths_set,
            "primary_spans_by_path": primary_spans_by_path,
            "primary_asr_entities": primary_asr_entities,
            "supporting_asr_entities": supporting_asr_entities,
        })

    if unresolved_entities:
        resolved_locs = _resolve_missing_entity_locations(job_ctx, unresolved_entities)
        for item in staged:
            for eid in item["primary_asr_entities"]:
                hit = resolved_locs.get(eid)
                if hit is not None:
                    p_str, sp, kind_val = hit
                    item["paths_set"].add(p_str)
                    item["primary_paths_set"].add(p_str)
                    if sp is not None and kind_val != "source_file":
                        item["spans_by_path"].setdefault(p_str, set()).add(sp)
                        item["primary_spans_by_path"].setdefault(p_str, set()).add(sp)
            for eid in item["supporting_asr_entities"]:
                hit = resolved_locs.get(eid)
                if hit is not None:
                    p_str, sp, kind_val = hit
                    item["paths_set"].add(p_str)
                    if sp is not None and kind_val != "source_file":
                        item["spans_by_path"].setdefault(p_str, set()).add(sp)

    scored_candidates: list[tuple[tuple[int, int, int, str], CandidateFinding]] = []
    for item in staged:
        affected_files = tuple(sorted(item["paths_set"]))
        line_spans = {
            path: tuple(sorted(spans))
            for path, spans in sorted(item["spans_by_path"].items())
            if spans and path in item["paths_set"]
        }
        has_any_line_spans = bool(line_spans)
        modeled_files: list[str] = []
        lean_modules_list: list[str] = []
        laws_list: list[str] = []
        any_primary_exact = False
        any_exact_span = False
        any_span_modeled = False

        for path in affected_files:
            cov = coverage_by_path.get(path)
            if (
                cov is None
                or cov.get("coverage_status") not in _MODELED_COVERAGE_STATUSES
                or cov.get("model_fidelity") not in _MODELED_FIDELITIES
            ):
                continue

            mod_ranges = _valid_cov_ranges(cov.get("modeled_line_ranges"))
            c_spans = line_spans.get(path) or ()
            p_spans = tuple(sorted(item["primary_spans_by_path"].get(path, ())))

            if c_spans:
                exact_hit = (not mod_ranges) or any(
                    s0 <= r1 and s1 >= r0 for s0, s1 in c_spans for r0, r1 in mod_ranges
                )
                near_hit = (not mod_ranges) or any(
                    s0 <= r1 + _SPAN_PROXIMITY_LINES and s1 >= r0 - _SPAN_PROXIMITY_LINES
                    for s0, s1 in c_spans
                    for r0, r1 in mod_ranges
                )
                prim_exact = bool(p_spans) and (
                    (not mod_ranges)
                    or any(s0 <= r1 and s1 >= r0 for s0, s1 in p_spans for r0, r1 in mod_ranges)
                )
                if not near_hit:
                    continue
                any_span_modeled = True
                if exact_hit:
                    any_exact_span = True
                if prim_exact:
                    any_primary_exact = True
            else:
                # If the candidate already resolved concrete line spans on other files, an unspanned
                # file-level reference here is context only, not a modeled locus.
                if has_any_line_spans:
                    continue
                if item["primary_paths_set"] and path not in item["primary_paths_set"]:
                    continue

            modeled_files.append(path)
            for mod in cov.get("lean_modules") or ():
                mod_s = str(mod).strip()
                if mod_s and mod_s not in lean_modules_list:
                    lean_modules_list.append(mod_s)
            for law in cov.get("laws") or ():
                law_s = str(law).strip()
                if law_s and law_s not in laws_list:
                    laws_list.append(law_s)

        # Filter incidental call-chain entry through `src/main.cpp` (`[[16, 17]]`) when other
        # affected files carry the real finding locus outside modeled Lean files.
        if modeled_files == ["src/main.cpp"]:
            main_prim_spans = item["primary_spans_by_path"].get("src/main.cpp") or ()
            main_hits_entry = any(s0 <= 30 and s1 >= 1 for s0, s1 in main_prim_spans)
            other_files = [p for p in affected_files if p != "src/main.cpp"]
            other_primary = {p for p in item["primary_paths_set"] if p != "src/main.cpp"}
            if other_files and (not main_hits_entry or bool(other_primary)):
                modeled_files = []
                lean_modules_list = []
                laws_list = []
                any_primary_exact = False
                any_exact_span = False
                any_span_modeled = False

        if not formalization_usable:
            if coverage_by_path and affected_files and not modeled_files:
                init_verdict: str | None = LeanVerdict.UNMODELED_SCOPE.value
                init_strength: str | None = LeanProofStrength.NONE.value
                init_corr: str | None = LeanCorrespondenceStatus.UNMODELED.value
                init_sum: str | None = (
                    f"Affected files ({_named_files(affected_files)}) are outside modeled Lean coverage."
                )
                is_modeled = False
            else:
                init_verdict = LeanVerdict.INCONCLUSIVE.value
                init_strength = LeanProofStrength.NONE.value
                _, corr_val = classify_safety_correspondence(
                    affected_files, line_spans, coverage_by_path
                )
                init_corr = corr_val
                init_sum = (
                    formalization_degraded_reason
                    or "Upstream Lean formalization baseline was degraded or unavailable; verification inconclusive."
                )
                is_modeled = bool(modeled_files)
        elif not modeled_files:
            is_modeled = False
            init_verdict = LeanVerdict.UNMODELED_SCOPE.value
            init_strength = LeanProofStrength.NONE.value
            init_corr = LeanCorrespondenceStatus.UNMODELED.value
            files_desc = _named_files(affected_files) if affected_files else "unspecified paths"
            init_sum = (
                f"Candidate touches only Excluded/Unsupported or unmodeled files/spans ({files_desc}); "
                "passed through without refutation."
            )
        else:
            is_modeled = True
            init_verdict = None
            init_strength = None
            init_corr = None
            init_sum = None

        cand_obj = CandidateFinding(
            claim_id=item["claim_id"],
            finding_package_id=item["finding_package_id"],
            finding_package_sha256=item["finding_package_sha256"],
            state=item["state"],
            title=item["title"],
            statement=item["statement"],
            weakness_cwe=item["weakness_cwe"],
            security_predicate=item["security_predicate"],
            affected_files=affected_files,
            line_spans=line_spans,
            modeled=is_modeled,
            modeled_files=tuple(modeled_files),
            lean_modules=tuple(lean_modules_list[:32]),
            laws=tuple(laws_list[:32]),
            initial_verdict=init_verdict,
            initial_proof_strength=init_strength,
            initial_correspondence_status=init_corr,
            initial_summary=init_sum,
        )
        overlap_tier = (
            0
            if any_primary_exact
            else (1 if any_exact_span else (2 if any_span_modeled else 3))
        )
        sort_key = (
            0 if cand_obj.modeled else 1,
            overlap_tier if cand_obj.modeled else 4,
            0 if cand_obj.state == "confirmed" else 1,
            cand_obj.claim_id,
        )
        scored_candidates.append((sort_key, cand_obj))

    scored_candidates.sort(key=lambda pair: pair[0])
    candidates = [pair[1] for pair in scored_candidates]

    admitted = limit_count(settings.max_candidates, len(candidates))
    if len(candidates) > admitted:
        omitted = len(candidates) - admitted
        record_lean_gap(
            job_ctx,
            f"candidate finding count ({len(candidates)}) exceeded max_candidates ({settings.max_candidates}); omitted {omitted}",
            unit_id=unit_id,
            category="capacity_cap",
        )

    return candidates[:admitted], [candidate.claim_id for candidate in candidates[admitted:]]


def select_candidates_unit(
    unit: UnitContext,
    settings: LeanFindingVerificationSettings,
) -> dict[str, Any]:
    """Execute ``load.select_candidates``."""
    job_ctx = unit.job
    run_root = Path(job_ctx.run_root).resolve()

    if not settings.enabled:
        selection_doc = {
            "status": LeanFormalizationStatus.NOT_APPLICABLE.value,
            "formalization_status": LeanFormalizationStatus.NOT_APPLICABLE.value,
            "upstream_review_handoff": None,
            "upstream_formalization_summary": None,
            "candidates": [],
        }
        sel_path = unit.unit_root / "selection.json"
        atomic_json(sel_path, selection_doc)
        return {
            "artifact": run_relative_ref(run_root, sel_path),
            "status": LeanFormalizationStatus.NOT_APPLICABLE.value,
            "formalization_status": LeanFormalizationStatus.NOT_APPLICABLE.value,
            "total_candidates_count": 0,
            "modeled_candidates_count": 0,
            "gaps": [],
            "terminal_status": ProducerStatus.NOT_APPLICABLE.value,
        }

    form_inputs = job_ctx.inputs(LEAN_FORMALIZATION_SUMMARY)
    upstream_form_ref: dict[str, str] | None = None
    form_doc: Mapping[str, Any] | None = None
    if form_inputs:
        upstream_form_ref = resolved_input_ref(run_root, form_inputs[0])
        loaded_form = form_inputs[0].read_json()
        if isinstance(loaded_form, Mapping):
            form_doc = loaded_form

    if form_doc is not None and form_doc.get("status") == LeanFormalizationStatus.NOT_APPLICABLE.value:
        # Still record upstream_review_handoff if present, with zero candidate overhead.
        review_ref: dict[str, str] | None = None
        for item in _safe_inputs(job_ctx, SCORES_AND_FINDINGS):
            try:
                s_doc = item.read_json()
            except (OSError, ValueError):
                continue
            if isinstance(s_doc, Mapping) and (
                str(s_doc.get("schema") or "").startswith("appsec-review/inference-review-handoff/")
                or "finding_packages" in s_doc
            ):
                review_ref = resolved_input_ref(run_root, item)
                break
        selection_doc = {
            "status": LeanFormalizationStatus.NOT_APPLICABLE.value,
            "formalization_status": LeanFormalizationStatus.NOT_APPLICABLE.value,
            "upstream_review_handoff": review_ref,
            "upstream_formalization_summary": upstream_form_ref,
            "candidates": [],
        }
        sel_path = unit.unit_root / "selection.json"
        atomic_json(sel_path, selection_doc)
        return {
            "artifact": run_relative_ref(run_root, sel_path),
            "status": LeanFormalizationStatus.NOT_APPLICABLE.value,
            "formalization_status": LeanFormalizationStatus.NOT_APPLICABLE.value,
            "total_candidates_count": 0,
            "modeled_candidates_count": 0,
            "gaps": [],
            "terminal_status": ProducerStatus.NOT_APPLICABLE.value,
        }

    gaps: list[str] = []
    formalization_usable = True
    degraded_reason: str | None = None
    if form_doc is None:
        formalization_status = "unavailable"
        formalization_usable = False
        _, msg = record_lean_gap(
            job_ctx,
            "upstream job_lean_formalization summary is unavailable; skipping kernel verification",
            unit_id=unit.unit_id,
            category="upstream_unavailable",
        )
        gaps.append(msg)
        degraded_reason = msg
    else:
        raw_f_status = str(form_doc.get("status") or "degraded")
        formalization_status = (
            raw_f_status
            if raw_f_status in {"verified", "not_applicable", "degraded"}
            else "degraded"
        )
        cache_dirs = job_ctx.dir_inputs(LEAN_BUILD_CACHE)
        cache_ok = bool(form_doc.get("cache_published")) and bool(cache_dirs)
        if formalization_status != LeanFormalizationStatus.VERIFIED.value or not cache_ok:
            formalization_usable = False
            if formalization_status == LeanFormalizationStatus.VERIFIED.value:
                formalization_status = LeanFormalizationStatus.DEGRADED.value
            _, msg = record_lean_gap(
                job_ctx,
                (
                    f"upstream job_lean_formalization status={raw_f_status!r}, "
                    f"cache_published={bool(form_doc.get('cache_published'))}; "
                    "modeled obligations cannot be kernel-checked against a sealed cache"
                ),
                unit_id=unit.unit_id,
                category="upstream_degraded",
            )
            gaps.append(msg)
            degraded_reason = msg

    cov_doc: Mapping[str, Any] | None = None
    cov_inputs = job_ctx.inputs(LEAN_FORMALIZATION_COVERAGE)
    if cov_inputs:
        try:
            loaded_cov = cov_inputs[0].read_json()
            if isinstance(loaded_cov, Mapping):
                cov_doc = loaded_cov
        except (OSError, ValueError) as exc:
            formalization_usable = False
            _, msg = record_lean_gap(
                job_ctx,
                f"upstream lean_formalization_coverage JSON is unreadable: {exc}",
                unit_id=unit.unit_id,
                category="invalid_input",
            )
            gaps.append(msg)
            degraded_reason = msg
    elif formalization_usable:
        formalization_usable = False
        _, msg = record_lean_gap(
            job_ctx,
            "upstream lean_formalization_coverage artifact is missing",
            unit_id=unit.unit_id,
            category="missing_input",
        )
        gaps.append(msg)
        degraded_reason = msg

    coverage_by_path = index_coverage_files(cov_doc)
    upstream_review_handoff, raw_items = _raw_candidates_from_inputs(job_ctx, unit_id=unit.unit_id)
    candidates, omitted_claims = _build_candidates(
        job_ctx,
        raw_items,
        coverage_by_path,
        settings=settings,
        formalization_usable=formalization_usable,
        formalization_degraded_reason=degraded_reason,
        unit_id=unit.unit_id,
    )

    modeled_count = sum(1 for cand in candidates if cand.modeled)
    selection_doc = {
        "status": "degraded" if gaps else "ready",
        "formalization_status": formalization_status,
        "formalization_usable": formalization_usable,
        "upstream_review_handoff": upstream_review_handoff,
        "upstream_formalization_summary": upstream_form_ref,
        "candidates": [cand.to_dict() for cand in candidates],
        "omitted_claims": omitted_claims,
    }
    sel_path = unit.unit_root / "selection.json"
    atomic_json(sel_path, selection_doc)
    return {
        "artifact": run_relative_ref(run_root, sel_path),
        "status": selection_doc["status"],
        "formalization_status": formalization_status,
        "total_candidates_count": len(candidates),
        "modeled_candidates_count": modeled_count,
        "gaps": gaps,
        "terminal_status": (
            ProducerStatus.COMPLETED_WITH_GAPS.value if gaps else ProducerStatus.SUCCEEDED.value
        ),
    }
